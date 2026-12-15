package wop

import (
	"bytes"
	"cmp"
	"encoding"
	"encoding/json"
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
	bodyTimeType = reflect.TypeOf(time.Time{})
	// bodyTimePtrType 是 *time.Time 的反射类型。
	bodyTimePtrType = reflect.TypeOf((*time.Time)(nil))
	// bodyJSONNumberType 是 json.Number 的反射类型。
	bodyJSONNumberType = reflect.TypeOf(json.Number(""))
	// bodyJSONMarshalerType 是 json.Marshaler 的接口类型。
	bodyJSONMarshalerType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	// bodyTextMarshalerType 是 encoding.TextMarshaler 的接口类型。
	bodyTextMarshalerType = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
	// bodyIsZeroerType 是 bodyIsZeroer 的接口类型。
	bodyIsZeroerType = reflect.TypeOf((*bodyIsZeroer)(nil)).Elem()

	// bodySentinelBase 是占位时刻起点，序号按纳秒递增。
	bodySentinelBase = time.Date(9000, 1, 1, 0, 0, 0, 0, bodyCST)
)

const (
	// bodyMaxDepth 是容器嵌套层数上限。
	bodyMaxDepth = 1000
	// bodyMaxPlainNumber 是展开后十进制数的最大字符数。
	bodyMaxPlainNumber = 4096
	// bodySentinelPrefix 是占位 token 的固定前缀。
	bodySentinelPrefix = `"9000-`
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
	isPtr    bool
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
	if !changed {
		return marshalBodyJSON(body)
	}
	raw, err := marshalBodyJSON(marked.Interface())
	if err != nil {
		return nil, err
	}
	orig, err := marshalBodyJSON(body)
	if err != nil {
		return nil, err
	}
	if tok := findSentinelToken(orig, enc.formats); tok != "" {
		return nil, newError(CodeConfiguration, "请求 body JSON 编码失败：正文字符串与内部时间占位符冲突：%s", tok)
	}
	return replaceSentinelTokens(raw, enc.formats), nil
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
	case bodyOwnsJSONEncoding(t, addr):
		return v, false, nil
	case t.Kind() == reflect.Struct:
		return e.markStruct(v, addr)
	case t.Kind() == reflect.Pointer:
		return e.markPointer(v)
	case t.Kind() == reflect.Interface:
		return e.markInterface(v)
	case t.Kind() == reflect.Slice && v.Len() > 0:
		return e.walk(bodyVisit{v.Type(), v.Pointer()}, func() (reflect.Value, bool, error) {
			return e.markElements(v, true)
		})
	case t.Kind() == reflect.Array:
		return e.markElements(v, addr)
	case t.Kind() == reflect.Map && v.Len() > 0:
		return e.markMap(v)
	}
	return v, false, nil
}

// bodyOwnsJSONEncoding 判定 encoding/json 是否调用类型自带的方法编码该值（O6.7 逃生口）。
// 指针接收者的方法只在值可寻址时生效；指向 time.Time、json.Number 的指针必须进入，才能改写被指向的值。
func bodyOwnsJSONEncoding(t reflect.Type, addr bool) bool {
	if t.Kind() == reflect.Pointer && bodyPointsToLeaf(t) {
		return false
	}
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

func (e *bodyEncoder) markTime(v reflect.Value) (reflect.Value, bool, error) {
	formatted, err := bodyFormatTime(v.Interface().(time.Time))
	if err != nil {
		return v, false, e.errorf("%v", err)
	}
	return reflect.ValueOf(e.addSentinel(formatted)), true, nil
}

func (e *bodyEncoder) markNumber(v reflect.Value) (reflect.Value, bool, error) {
	literal := v.String()
	plain, changed, err := bodyExpandDecimal(literal)
	if err != nil {
		return v, false, e.errorf("%v", err)
	}
	if !changed {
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

// bodyFormatTime 按 O6.4 返回 +08:00 墙钟形态。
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

// bodyExpandDecimal 把 json.Number 字面量展开为不带指数的十进制形式，保留原 digits 与尾随 0。
func bodyExpandDecimal(s string) (string, bool, error) {
	if !bodyValidJSONNumber(s) {
		return s, false, nil
	}
	eIdx := strings.IndexAny(s, "eE")
	if eIdx < 0 {
		return s, false, nil
	}
	neg := strings.HasPrefix(s, "-")
	mantissa := strings.TrimPrefix(s[:eIdx], "-")
	intPart, fracPart := mantissa, ""
	if dot := strings.IndexByte(mantissa, '.'); dot >= 0 {
		intPart, fracPart = mantissa[:dot], mantissa[dot+1:]
	}
	digits := strings.TrimLeft(intPart+fracPart, "0")
	if digits == "" {
		if neg {
			return "-0", true, nil
		}
		return "0", true, nil
	}
	expPart := s[eIdx+1:]
	expDigits := strings.TrimLeft(strings.TrimLeft(expPart, "+-"), "0")
	if len(expDigits) > 6 {
		return "", false, fmt.Errorf("json.Number 指数过大：%q", s)
	}
	exp := 0
	for i := 0; i < len(expDigits); i++ {
		exp = exp*10 + int(expDigits[i]-'0')
	}
	if strings.HasPrefix(expPart, "-") {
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
		return "", false, fmt.Errorf("json.Number 展开后长度超过上限：%q", s)
	}
	return out, true, nil
}

// bodyValidJSONNumber 判定 s 符合 JSON 十进制数字文法。
func bodyValidJSONNumber(s string) bool {
	i := 0
	if i < len(s) && s[i] == '-' {
		i++
	}
	if i >= len(s) {
		return false
	}
	switch {
	case s[i] == '0':
		i++
	case s[i] >= '1' && s[i] <= '9':
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	default:
		return false
	}
	if i < len(s) && s[i] == '.' {
		i++
		start := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == start {
			return false
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		start := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == start {
			return false
		}
	}
	return i == len(s)
}

// markStruct 改写结构体的字段后返回副本；未改写时复用原值。
func (e *bodyEncoder) markStruct(v reflect.Value, addr bool) (reflect.Value, bool, error) {
	if !e.enter() {
		return v, false, e.errorf("嵌套超过 %d 层", bodyMaxDepth)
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
			err := e.errorf("未导出的匿名指针嵌入，无法改写其中的时间")
			e.path = e.path[:len(e.path)-1]
			return v, false, err
		}
	}
	return out, true, nil
}

// markFields 收集结构体中需要改写的字段：跳过 json:"-" 与未导出字段，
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
	return slices.Contains(strings.Split(opts, ","), "omitzero")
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
// 路径中间的指针字段只可能是未导出的匿名指针嵌入，无法写入。
func bodySetPath(out reflect.Value, path []int, val reflect.Value) string {
	f := out.Field(path[0])
	if len(path) == 1 {
		f.Set(val)
		return ""
	}
	if f.Kind() == reflect.Pointer {
		return out.Type().Field(path[0]).Name
	}
	return bodySetPath(f, path[1:], val)
}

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
	if !e.enter() {
		return v, false, e.errorf("嵌套超过 %d 层", bodyMaxDepth)
	}
	defer e.leave()
	if v.Len() == 0 {
		return v, false, nil
	}
	out, copied := v, false
	for i := 0; i < v.Len(); i++ {
		e.path = append(e.path, "["+strconv.Itoa(i)+"]")
		nv, changed, err := e.mark(v.Index(i), elemAddr)
		e.path = e.path[:len(e.path)-1]
		if err != nil {
			return v, false, err
		}
		if !changed {
			continue
		}
		if !copied {
			copied = true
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
	return out, copied, nil
}

// markMap 改写 map 的时间键与时间值；时间键按契约文本升序分配占位符，保证同输入的线上键序确定。
func (e *bodyEncoder) markMap(v reflect.Value) (reflect.Value, bool, error) {
	return e.walk(bodyVisit{v.Type(), v.Pointer()}, func() (reflect.Value, bool, error) {
		if !e.enter() {
			return v, false, e.errorf("嵌套超过 %d 层", bodyMaxDepth)
		}
		defer e.leave()
		var (
			entries = make([]bodyMapEntry, 0, v.Len())
			names   = map[string]bool{} // JSON 名称 → 是否时间键
		)
		for iter := v.MapRange(); iter.Next(); {
			k, val := iter.Key(), iter.Value()
			e.path = append(e.path, "["+fmt.Sprint(k)+"]")
			ent := bodyMapEntry{key: k, val: val}
			err := e.markMapKey(k, names, &ent)
			if err == nil {
				ent.val, ent.changed, err = e.mark(val, false)
			}
			e.path = e.path[:len(e.path)-1]
			if err != nil {
				return v, false, err
			}
			entries = append(entries, ent)
		}
		var timeIdx []int
		for i := range entries {
			if entries[i].isTime {
				timeIdx = append(timeIdx, i)
			}
		}
		slices.SortFunc(timeIdx, func(a, b int) int { return cmp.Compare(entries[a].name, entries[b].name) })
		for _, i := range timeIdx {
			entries[i].key = bodySentinelKey(e.addSentinel(entries[i].name), entries[i].isPtr)
			entries[i].changed = true
		}
		changed := false
		for i := range entries {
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
	})
}

// markMapKey 解析键的 JSON 名称并登记；时间键记下契约文本，稍后按文本排序分配占位符。
func (e *bodyEncoder) markMapKey(k reflect.Value, names map[string]bool, ent *bodyMapEntry) error {
	name, isTime, isPtr, ok, err := bodyMapKeyName(k)
	if err != nil {
		return e.errorf("%v", err)
	}
	if !ok {
		return nil
	}
	if prev, dup := names[name]; dup && (prev || isTime) {
		return e.errorf("map 键 %q 在 JSON 中重复", name)
	}
	names[name] = isTime
	ent.name, ent.isTime, ent.isPtr = name, isTime, isPtr
	return nil
}

// bodyMapKeyName 按 encoding/json 的取名规则返回键的 JSON 名称。
// 时间键另返回契约文本；ok=false 表示编码器不支持该键，交给 encoding/json 报错。
func bodyMapKeyName(k reflect.Value) (name string, isTime, isPtr, ok bool, err error) {
	dyn := k
	if k.Kind() == reflect.Interface && !k.IsNil() {
		dyn = k.Elem()
	}
	switch dyn.Type() {
	case bodyTimeType:
	case bodyTimePtrType:
		if dyn.IsNil() {
			return "", false, false, true, nil
		}
		dyn, isPtr = dyn.Elem(), true
	default:
		if dyn.Kind() == reflect.String {
			return dyn.String(), false, false, true, nil
		}
		tm, isText := k.Interface().(encoding.TextMarshaler)
		if !isText {
			return "", false, false, false, nil
		}
		if k.Kind() == reflect.Pointer && k.IsNil() {
			return "", false, false, true, nil
		}
		text, err := tm.MarshalText()
		return string(text), false, false, err == nil, err
	}
	name, err = bodyFormatTime(dyn.Interface().(time.Time))
	return name, true, isPtr, err == nil, err
}

// bodySentinelKey 生成与原时间键同形态的占位键：值键换占位时刻，指针键换指向占位时刻的新指针。
func bodySentinelKey(sentinel time.Time, ptr bool) reflect.Value {
	if !ptr {
		return reflect.ValueOf(sentinel)
	}
	pv := reflect.New(bodyTimeType)
	pv.Elem().Set(reflect.ValueOf(sentinel))
	return pv
}

// walk 进入可能成环的引用：同一指针已在当前路径上即为循环引用。
func (e *bodyEncoder) walk(visit bodyVisit, enter func() (reflect.Value, bool, error)) (reflect.Value, bool, error) {
	if _, cycle := e.stack[visit]; cycle {
		return reflect.Value{}, false, e.errorf("存在循环引用")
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

func (e *bodyEncoder) leave() {
	e.depth--
}

func (e *bodyEncoder) errorf(format string, args ...any) error {
	loc := strings.Join(e.path, "")
	if loc == "" {
		loc = "根"
	}
	return newError(CodeConfiguration, "请求 body JSON 编码失败（位置 %s）：%s", loc, fmt.Sprintf(format, args...))
}

// escapedQuoteAt 判断 buf[pos] 的引号是否处在字符串内部（前面是奇数个反斜杠）。
func escapedQuoteAt(buf []byte, pos int) bool {
	n := 0
	for pos > 0 && buf[pos-1] == '\\' {
		n++
		pos--
	}
	return n%2 == 1
}

// sentinelTokenAt 判断 pos 是否为占位符 token 的起点，是则返回带引号的完整 token。
func sentinelTokenAt(buf []byte, pos int) (string, bool) {
	if !bytes.HasPrefix(buf[pos:], []byte(bodySentinelPrefix)) || escapedQuoteAt(buf, pos) {
		return "", false
	}
	end := bytes.IndexByte(buf[pos+len(bodySentinelPrefix):], '"')
	if end < 0 {
		return "", false
	}
	return string(buf[pos : pos+len(bodySentinelPrefix)+end+1]), true
}

// findSentinelToken 返回 buf 中首个被收录的占位符 token；未收录的同前缀文本不算命中。
func findSentinelToken(buf []byte, formats map[string]string) string {
	prefix := []byte(bodySentinelPrefix)
	for pos := 0; pos+len(prefix) <= len(buf); {
		start := bytes.Index(buf[pos:], prefix)
		if start < 0 {
			return ""
		}
		start += pos
		if tok, ok := sentinelTokenAt(buf, start); ok {
			if _, hit := formats[tok]; hit {
				return tok
			}
		}
		pos = start + len(prefix)
	}
	return ""
}

// replaceSentinelTokens 把 buf 中被收录的占位符 token 换成契约文本，其余字节原样保留。
func replaceSentinelTokens(buf []byte, formats map[string]string) []byte {
	prefix := []byte(bodySentinelPrefix)
	out := make([]byte, 0, len(buf))
	for pos := 0; pos < len(buf); {
		start := bytes.Index(buf[pos:], prefix)
		if start < 0 {
			return append(out, buf[pos:]...)
		}
		start += pos
		out = append(out, buf[pos:start]...)
		tok, ok := sentinelTokenAt(buf, start)
		if lit, hit := formats[tok]; ok && hit {
			out = append(out, lit...)
			pos = start + len(tok)
			continue
		}
		out = append(out, buf[start])
		pos = start + 1
	}
	return out
}
