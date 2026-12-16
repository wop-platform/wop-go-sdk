package wop

import (
	"bytes"
	"cmp"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

// 附录 O6：DTO 请求体编码保真。
// time.Time 保持静态类型不变，克隆时以唯一哨兵时刻占位，json.Marshal 后按字节替换为契约形态；
// 其余结构体、tag、内嵌、map 语义全部沿用 encoding/json。

// bodyIsZeroer 是 omitzero 零值判定的方法集契约。
type bodyIsZeroer interface {
	IsZero() bool
}

var (
	// bodyCST 是 O6.4 墙钟时区 +08:00。
	bodyCST = time.FixedZone("CST", 8*3600)

	// bodyTimeType 是 time.Time 的反射类型。
	bodyTimeType = reflect.TypeFor[time.Time]()
	// bodyTimePtrType 是 *time.Time 的反射类型。
	bodyTimePtrType = reflect.TypeFor[*time.Time]()
	// bodyJSONNumberType 是 json.Number 的反射类型。
	bodyJSONNumberType = reflect.TypeFor[json.Number]()
	// bodyJSONMarshalerType 是 json.Marshaler 的接口类型。
	bodyJSONMarshalerType = reflect.TypeFor[json.Marshaler]()
	// bodyTextMarshalerType 是 encoding.TextMarshaler 的接口类型。
	bodyTextMarshalerType = reflect.TypeFor[encoding.TextMarshaler]()
	// bodyIsZeroerType 是 bodyIsZeroer 的接口类型。
	bodyIsZeroerType = reflect.TypeFor[bodyIsZeroer]()

	// bodySentinelBase 是占位时刻起点，序号按纳秒递增。
	bodySentinelBase = time.Date(9000, 1, 1, 0, 0, 0, 0, bodyCST)
	// bodySentinelMark 是占位 token 的固定文本；原文出现同一文本即判冲突。
	bodySentinelMark = []byte(`9000-01-01T00:00:00.`)

	// errBodyCycle 表示同一指针在当前遍历路径上重复出现。
	errBodyCycle = errors.New("存在循环引用")
	// errBodyTooDeep 表示容器嵌套超过 bodyMaxDepth 层。
	errBodyTooDeep = fmt.Errorf("嵌套超过 %d 层", bodyMaxDepth)
	// errBodyUnwritableEmbed 表示时间位于未导出的匿名指针嵌入，无法写入副本。
	errBodyUnwritableEmbed = errors.New("未导出的匿名指针嵌入，无法改写其中的时间")
)

const (
	// bodyMaxDepth 是容器嵌套层数上限。
	bodyMaxDepth = 1000
	// bodyMaxPlainNumber 是展开后十进制数的最大字符数。
	bodyMaxPlainNumber = 4096
	// bodyWallLayout 是 O6.4 无小数时间布局。
	bodyWallLayout = "2006-01-02 15:04:05"
	// bodyWallMillis 是 O6.4 毫秒时间布局。
	bodyWallMillis = "2006-01-02 15:04:05.000"
)

// bodyVisit 是成环检测的访问键：类型加数据指针。
type bodyVisit struct {
	typ reflect.Type
	ptr uintptr
}

// bodyEncoder 持单次编码的状态。
type bodyEncoder struct {
	formats map[string]string // 哨兵字面量 → 契约字面量
	stack   map[bodyVisit]struct{}
	path    []string
	depth   int
}

// bodyEdit 是结构体副本上的一处改写：字段下标路径、新值。
type bodyEdit struct {
	path []int
	val  reflect.Value
}

// bodyMapEntry 是 map 的一个条目；时间键的契约文本记在 name。
type bodyMapEntry struct {
	key, val reflect.Value
	name     string
	isTime   bool
	changed  bool
}

// encodeBody 把 DTO 编码为请求 JSON 字节；无改写时线上字节与 json.Marshal(body) 逐字节相等。
func encodeBody(body any) ([]byte, error) {
	enc := &bodyEncoder{formats: map[string]string{}, stack: map[bodyVisit]struct{}{}}
	root := reflect.ValueOf(body)
	marked, changed, err := enc.mark(root, root.Kind() == reflect.Pointer)
	if err != nil {
		return nil, err
	}
	raw, err := marshalBodyJSON(marked.Interface())
	if err != nil || !changed {
		return raw, err
	}
	if len(enc.formats) == 0 {
		return raw, nil
	}
	out, conflict := replaceSentinelTokens(raw, enc.formats)
	if conflict {
		return nil, newError(CodeConfiguration, "请求 body JSON 编码失败：正文字符串与内部时间占位符冲突")
	}
	return out, nil
}

// marshalBodyJSON 调用 encoding/json 并把失败归为配置类错误。
func marshalBodyJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, newError(CodeConfiguration, "请求 body JSON 编码失败：%v", err)
	}
	return raw, nil
}

// mark 返回改写后的值与是否改写；未改写的子树复用原值。
// addr 表示 encoding/json 编码该值时能否取地址，决定指针接收者的 MarshalJSON、MarshalText 是否生效。
func (e *bodyEncoder) mark(v reflect.Value, addr bool) (reflect.Value, bool, error) {
	t := v.Type()
	switch {
	case t == bodyTimeType:
		return e.markTime(v)
	case t == bodyJSONNumberType:
		return e.markNumber(v)
	case bodyPointsToLeaf(t):
		return e.markPointer(v)
	case bodyOwnsJSONEncoding(t, addr):
		return v, false, nil
	case t.Kind() == reflect.Struct:
		return e.markStruct(v, addr)
	case t.Kind() == reflect.Pointer:
		return e.markPointer(v)
	case t.Kind() == reflect.Interface:
		return e.markInterface(v)
	case t.Kind() == reflect.Slice, t.Kind() == reflect.Array:
		return e.markElements(v, t.Kind() == reflect.Slice || addr)
	case t.Kind() == reflect.Map:
		return e.markMap(v)
	}
	return v, false, nil
}

// bodyOwnsJSONEncoding 判定 encoding/json 是否调用类型自带的方法编码该值（O6.7 逃生口）；
// 指针接收者的方法只在值可寻址时生效。
func bodyOwnsJSONEncoding(t reflect.Type, addr bool) bool {
	if t.Implements(bodyJSONMarshalerType) || t.Implements(bodyTextMarshalerType) {
		return true
	}
	pt := reflect.PointerTo(t)
	return addr && (pt.Implements(bodyJSONMarshalerType) || pt.Implements(bodyTextMarshalerType))
}

// bodyPointsToLeaf 判定指针逐层解引用后是否为 SDK 改写的叶子类型。
func bodyPointsToLeaf(t reflect.Type) bool {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t == bodyTimeType || t == bodyJSONNumberType
}

// markTime 把时间换成唯一占位时刻并登记契约文本。
func (e *bodyEncoder) markTime(v reflect.Value) (reflect.Value, bool, error) {
	formatted, err := bodyFormatTime(v.Interface().(time.Time))
	if err != nil {
		return v, false, e.locate(err)
	}
	return reflect.ValueOf(e.addSentinel(formatted)), true, nil
}

// markNumber 把带指数的 json.Number 展开为不带指数的字面量。
func (e *bodyEncoder) markNumber(v reflect.Value) (reflect.Value, bool, error) {
	plain, err := bodyExpandDecimal(v.String())
	if err != nil {
		return v, false, e.locate(err)
	}
	if plain == "" {
		return v, false, nil
	}
	return reflect.ValueOf(json.Number(plain)), true, nil
}

// addSentinel 登记一个唯一占位时刻及其对应的契约文本。
func (e *bodyEncoder) addSentinel(formatted string) time.Time {
	s := bodySentinelBase.Add(time.Duration(len(e.formats) + 1))
	e.formats[`"`+s.Format(time.RFC3339Nano)+`"`] = `"` + formatted + `"`
	return s
}

// bodyFormatTime 按 O6.4 输出 +08:00 墙钟：亚秒非零时带毫秒，更细部分截断。
func bodyFormatTime(t time.Time) (string, error) {
	local := t.In(bodyCST)
	if y := local.Year(); y < 1 || y > 9999 {
		return "", fmt.Errorf("time.Time 年份 %d 超出 yyyy 可表示范围 [1, 9999]", y)
	}
	if local.Nanosecond() == 0 {
		return local.Format(bodyWallLayout), nil
	}
	return local.Format(bodyWallMillis), nil
}

// bodyExpandDecimal 把带指数的 json.Number 字面量展开为不带指数的十进制形式，保留原 digits 与尾随 0；
// 无需展开时返回空串，非法字面量交给 encoding/json 报错。
func bodyExpandDecimal(s string) (string, error) {
	eIdx := strings.IndexAny(s, "eE")
	if eIdx < 0 || !json.Valid([]byte(s)) {
		return "", nil
	}
	neg := s[0] == '-'
	mantissa := strings.TrimPrefix(s[:eIdx], "-")
	intPart, fracPart := mantissa, ""
	if dot := strings.IndexByte(mantissa, '.'); dot >= 0 {
		intPart, fracPart = mantissa[:dot], mantissa[dot+1:]
	}
	digits := strings.TrimLeft(intPart+fracPart, "0")
	if digits == "" {
		if neg {
			return "-0", nil
		}
		return "0", nil
	}
	expPart := s[eIdx+1:]
	expDigits := strings.TrimLeft(expPart, "+-")
	if len(expDigits) > 6 {
		return "", fmt.Errorf("json.Number 指数超过 6 位数字：%q", s)
	}
	exp := 0
	for i := 0; i < len(expDigits); i++ {
		exp = exp*10 + int(expDigits[i]-'0')
	}
	if expPart[0] == '-' {
		exp = -exp
	}
	leading := len(intPart) + len(fracPart) - len(digits)
	// pointPos 是小数点相对 digits 起点的位置，不大于 0 时需要补前导零。
	pointPos := len(intPart) - leading + exp
	var out string
	switch {
	case pointPos <= 0:
		out = "0." + strings.Repeat("0", -pointPos) + digits
	case pointPos >= len(digits):
		out = digits + strings.Repeat("0", pointPos-len(digits))
	default:
		out = digits[:pointPos] + "." + digits[pointPos:]
	}
	if neg {
		out = "-" + out
	}
	if len(out) > bodyMaxPlainNumber {
		return "", fmt.Errorf("json.Number 展开后长度超过上限：%q", s)
	}
	return out, nil
}

// markStruct 改写结构体的字段后返回副本；未改写时复用原值。
func (e *bodyEncoder) markStruct(v reflect.Value, addr bool) (reflect.Value, bool, error) {
	if !e.enter() {
		return v, false, e.locate(errBodyTooDeep)
	}
	defer e.leave()
	var edits []bodyEdit
	if err := e.markFields(nil, v, addr, &edits); err != nil {
		return v, false, err
	}
	if len(edits) == 0 {
		return v, false, nil
	}
	out := reflect.New(v.Type()).Elem()
	out.Set(v)
	for _, ed := range edits {
		if name := bodySetPath(out, ed.path, ed.val); name != "" {
			e.path = append(e.path, "."+name)
			err := e.locate(errBodyUnwritableEmbed)
			e.path = e.path[:len(e.path)-1]
			return v, false, err
		}
	}
	return out, true, nil
}

// markFields 收集结构体中需要改写的字段：跳过 json:"-" 与未导出非匿名字段，
// 进入未导出匿名结构体字段提升出的可导出字段。path 是到达 v 的字段下标路径。
func (e *bodyEncoder) markFields(path []int, v reflect.Value, addr bool, edits *[]bodyEdit) error {
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if sf.Tag.Get("json") == "-" {
			continue
		}
		if sf.IsExported() {
			if err := e.markField(path, i, sf, v.Field(i), addr, edits); err != nil {
				return err
			}
			continue
		}
		if !sf.Anonymous {
			continue
		}
		sub, ok := bodyEmbeddedStruct(v.Field(i))
		if !ok {
			continue
		}
		embedPath := append(path, i)
		if err := e.markFields(embedPath, sub, addr || sf.Type.Kind() == reflect.Pointer, edits); err != nil {
			return err
		}
	}
	return nil
}

// bodyEmbeddedStruct 返回未导出匿名字段中可进入的结构体值；空指针与非结构体提升不出字段。
func bodyEmbeddedStruct(fv reflect.Value) (reflect.Value, bool) {
	if fv.Kind() == reflect.Pointer {
		if fv.IsNil() {
			return fv, false
		}
		fv = fv.Elem()
	}
	return fv, fv.Kind() == reflect.Struct
}

// markField 改写一个可导出字段；omitzero 零值字段会被 encoding/json 省略，保持原值不替换。
func (e *bodyEncoder) markField(path []int, index int, sf reflect.StructField, fv reflect.Value, addr bool, edits *[]bodyEdit) error {
	if bodyOmitZero(sf.Tag) && bodyIsZero(sf.Type, fv) {
		return nil
	}
	e.path = append(e.path, "."+sf.Name)
	nv, changed, err := e.mark(fv, addr)
	e.path = e.path[:len(e.path)-1]
	if err != nil || !changed {
		return err
	}
	*edits = append(*edits, bodyEdit{path: append(append(make([]int, 0, len(path)+1), path...), index), val: nv})
	return nil
}

// bodyOmitZero 判断 tag 是否带 omitzero 选项；选项列表中的完整一词才算。
func bodyOmitZero(tag reflect.StructTag) bool {
	_, opts, _ := strings.Cut(tag.Get("json"), ",")
	return strings.Contains(","+opts+",", ",omitzero,")
}

// bodyIsZero 判定 omitzero 字段是否被 encoding/json 省略：类型自带 IsZero 时以其为准，否则取反射零值。
func bodyIsZero(t reflect.Type, v reflect.Value) bool {
	switch {
	case t.Kind() == reflect.Interface && t.Implements(bodyIsZeroerType):
		return v.IsNil() || (v.Elem().Kind() == reflect.Pointer && v.Elem().IsNil()) ||
			v.Interface().(bodyIsZeroer).IsZero()
	case t.Kind() == reflect.Pointer && t.Implements(bodyIsZeroerType):
		return v.IsNil() || v.Interface().(bodyIsZeroer).IsZero()
	case t.Implements(bodyIsZeroerType):
		return v.Interface().(bodyIsZeroer).IsZero()
	case reflect.PointerTo(t).Implements(bodyIsZeroerType):
		boxed := reflect.New(t).Elem()
		boxed.Set(v)
		return boxed.Addr().Interface().(bodyIsZeroer).IsZero()
	}
	return v.IsZero()
}

// bodySetPath 沿字段路径把 val 写入副本 out，返回无法写入的字段名（空串表示写入成功）。
func bodySetPath(out reflect.Value, path []int, val reflect.Value) string {
	f := out.Field(path[0])
	if len(path) == 1 {
		f.Set(val)
		return ""
	}
	// 路径中间的指针字段只可能是未导出的匿名指针嵌入，无法写入。
	if f.Kind() == reflect.Pointer {
		return out.Type().Field(path[0]).Name
	}
	return bodySetPath(f, path[1:], val)
}

// markPointer 改写指针指向的值并返回新指针；nil 指针与未改写的指向保持原值。
func (e *bodyEncoder) markPointer(v reflect.Value) (reflect.Value, bool, error) {
	if v.IsNil() {
		return v, false, nil
	}
	return e.walk(bodyVisit{v.Type(), v.Pointer()}, func() (reflect.Value, bool, error) {
		elem, changed, err := e.mark(v.Elem(), true)
		if err != nil || !changed {
			return v, false, err
		}
		out := reflect.New(elem.Type())
		out.Elem().Set(elem)
		return out, true, nil
	})
}

// markInterface 改写接口内的动态值；接口取出的值不可寻址。
func (e *bodyEncoder) markInterface(v reflect.Value) (reflect.Value, bool, error) {
	if v.IsNil() {
		return v, false, nil
	}
	dyn, changed, err := e.mark(v.Elem(), false)
	if err != nil || !changed {
		return v, false, err
	}
	out := reflect.New(v.Type()).Elem()
	out.Set(dyn)
	return out, true, nil
}

// markElements 逐个改写切片或数组的元素；切片元素恒可寻址，数组元素继承数组自身的可寻址性。
func (e *bodyEncoder) markElements(v reflect.Value, elemAddr bool) (reflect.Value, bool, error) {
	enter := func() (reflect.Value, bool, error) {
		if !e.enter() {
			return v, false, e.locate(errBodyTooDeep)
		}
		defer e.leave()
		out, changed := v, false
		for i := 0; i < v.Len(); i++ {
			e.path = append(e.path, "["+strconv.Itoa(i)+"]")
			nv, c, err := e.mark(v.Index(i), elemAddr)
			e.path = e.path[:len(e.path)-1]
			if err != nil {
				return v, false, err
			}
			if !c {
				continue
			}
			if !changed {
				changed = true
				if v.Kind() == reflect.Slice {
					out = reflect.MakeSlice(v.Type(), v.Len(), v.Len())
					reflect.Copy(out, v)
				} else {
					out = reflect.New(v.Type()).Elem()
					out.Set(v)
				}
			}
			out.Index(i).Set(nv)
		}
		return out, changed, nil
	}
	if v.Kind() == reflect.Slice && v.Len() > 0 {
		return e.walk(bodyVisit{v.Type(), v.Pointer()}, enter)
	}
	return enter()
}

// markMap 改写 map 的时间键与时间值；时间键按契约文本升序分配占位符，保证同输入的线上键序确定。
func (e *bodyEncoder) markMap(v reflect.Value) (reflect.Value, bool, error) {
	return e.walk(bodyVisit{v.Type(), v.Pointer()}, func() (reflect.Value, bool, error) {
		if !e.enter() {
			return v, false, e.locate(errBodyTooDeep)
		}
		defer e.leave()
		var (
			entries = make([]bodyMapEntry, 0, v.Len())
			names   = map[string]bool{} // JSON 名称 → 是否时间键
		)
		for iter := v.MapRange(); iter.Next(); {
			ent := bodyMapEntry{key: iter.Key(), val: iter.Value()}
			e.path = append(e.path, "["+fmt.Sprint(ent.key)+"]")
			err := e.nameMapKey(ent.key, names, &ent)
			if err == nil {
				ent.val, ent.changed, err = e.mark(ent.val, false)
			}
			e.path = e.path[:len(e.path)-1]
			if err != nil {
				return v, false, err
			}
			entries = append(entries, ent)
		}
		return e.rebuildMap(v, entries)
	})
}

// nameMapKey 解析键的 JSON 名称并登记重名；时间键与任何同名键并存都会在 JSON 中相互覆盖。
func (e *bodyEncoder) nameMapKey(k reflect.Value, names map[string]bool, ent *bodyMapEntry) error {
	name, isTime, ok, err := bodyMapKeyName(k)
	if err != nil {
		return e.locate(err)
	}
	if prev, dup := names[name]; ok && dup && (prev || isTime) {
		return e.locate(fmt.Errorf("map 键 %q 在 JSON 中重复", name))
	}
	if ok {
		names[name] = isTime
		ent.name, ent.isTime = name, isTime
	}
	return nil
}

// bodyMapKeyName 按 encoding/json 的取名规则返回键的 JSON 名称，时间键另报 isTime；
// ok=false 表示该键不参与重名检查。
func bodyMapKeyName(k reflect.Value) (name string, isTime, ok bool, err error) {
	dyn := k
	if k.Kind() == reflect.Interface && !k.IsNil() {
		dyn = k.Elem()
	}
	if dyn.Type() == bodyTimePtrType && !dyn.IsNil() {
		dyn = dyn.Elem()
	}
	if dyn.Type() == bodyTimeType {
		name, err := bodyFormatTime(dyn.Interface().(time.Time))
		return name, true, err == nil, err
	}
	if dyn.Kind() == reflect.String {
		return dyn.String(), false, true, nil
	}
	tm, isText := k.Interface().(encoding.TextMarshaler)
	if !isText {
		return "", false, false, nil
	}
	if k.Kind() == reflect.Pointer && k.IsNil() {
		return "", false, true, nil
	}
	text, err := tm.MarshalText()
	return string(text), false, err == nil, err
}

// rebuildMap 按契约文本升序给时间键分配占位符并重建 map；无改写时返回原 map。
func (e *bodyEncoder) rebuildMap(v reflect.Value, entries []bodyMapEntry) (reflect.Value, bool, error) {
	slices.SortStableFunc(entries, func(a, b bodyMapEntry) int { return cmp.Compare(a.name, b.name) })
	changed := false
	for i := range entries {
		if entries[i].isTime {
			entries[i].key = bodySentinelKey(v.Type().Key(), e.addSentinel(entries[i].name))
			entries[i].changed = true
		}
		changed = changed || entries[i].changed
	}
	if !changed {
		return v, false, nil
	}
	out := reflect.MakeMapWithSize(v.Type(), len(entries))
	for _, ent := range entries {
		out.SetMapIndex(ent.key, ent.val)
	}
	return out, true, nil
}

// bodySentinelKey 生成占位键：值形态可作键时用占位时刻，否则用指向占位时刻的新指针。
func bodySentinelKey(keyType reflect.Type, sentinel time.Time) reflect.Value {
	sv := reflect.ValueOf(sentinel)
	if keyType == bodyTimeType || (keyType.Kind() == reflect.Interface && sv.Type().Implements(keyType)) {
		return sv
	}
	pv := reflect.New(bodyTimeType)
	pv.Elem().Set(sv)
	return pv
}

// walk 进入可能成环的引用：同一指针已在当前路径上即为循环引用。
func (e *bodyEncoder) walk(visit bodyVisit, enter func() (reflect.Value, bool, error)) (reflect.Value, bool, error) {
	if _, cycle := e.stack[visit]; cycle {
		return reflect.Value{}, false, e.locate(errBodyCycle)
	}
	e.stack[visit] = struct{}{}
	out, changed, err := enter()
	delete(e.stack, visit)
	return out, changed, err
}

// enter 进入一层 JSON 容器（结构体、数组、切片、map）；指针与接口不计层。
func (e *bodyEncoder) enter() bool {
	e.depth++
	return e.depth <= bodyMaxDepth
}

// leave 退出一层容器。
func (e *bodyEncoder) leave() {
	e.depth--
}

// locate 给错误补上位置（字段路径）并归为配置类错误；顶层位置记为根。
func (e *bodyEncoder) locate(err error) error {
	loc := strings.Join(e.path, "")
	if loc == "" {
		loc = "根"
	}
	return newError(CodeConfiguration, "请求 body JSON 编码失败（位置 %s）：%v", loc, err)
}

// replaceSentinelTokens 把 raw 中的占位 token 换成契约文本；正文里残留占位标记、
// 标记不是登记过的 token 或同一 token 出现多次，都判占位符冲突。
func replaceSentinelTokens(raw []byte, formats map[string]string) ([]byte, bool) {
	out := make([]byte, 0, len(raw))
	used := make(map[string]bool, len(formats))
	for {
		start := bytes.Index(raw, bodySentinelMark)
		if start < 0 {
			return append(out, raw...), false
		}
		tok, ok := bodyTokenAt(raw, start)
		lit, hit := formats[tok]
		if !ok || !hit || used[tok] {
			return nil, true
		}
		used[tok] = true
		out = append(out, raw[:start-1]...)
		out = append(out, lit...)
		raw = raw[start-1+len(tok):]
	}
}

// bodyTokenAt 返回以 start 处占位标记开头的带引号 token；前引号缺失或被转义时不是 token。
func bodyTokenAt(raw []byte, start int) (string, bool) {
	if start == 0 || raw[start-1] != '"' {
		return "", false
	}
	slashes := 0
	for i := start - 2; i >= 0 && raw[i] == '\\'; i-- {
		slashes++
	}
	if slashes%2 == 1 {
		return "", false
	}
	end := bytes.IndexByte(raw[start:], '"')
	if end < 0 {
		return "", false
	}
	return string(raw[start-1 : start+end+1]), true
}
