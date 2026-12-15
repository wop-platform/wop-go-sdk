package wop

import (
	"bytes"
	"encoding"
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// 附录 O6：DTO 请求体编码保真。
// time.Time 保持静态类型不变，克隆时以唯一哨兵时刻占位，json.Marshal 后按字节替换为契约形态；
// 其余结构体、tag、内嵌、map 语义全部沿用 encoding/json。

var (
	bodyCST = time.FixedZone("CST", 8*3600)

	bodyTimeType          = reflect.TypeOf(time.Time{})
	bodyJSONNumberType    = reflect.TypeOf(json.Number(""))
	bodyJSONMarshalerType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	bodyTextMarshalerType = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()

	bodySentinelBase = time.Date(9000, 1, 1, 0, 0, 0, 0, bodyCST)
)

const (
	bodyMaxDepth       = 1000
	bodyMaxPlainNumber = 4096
	bodySentinelPrefix = `"9000-`
	bodyWallLayout     = "2006-01-02 15:04:05"
	bodyWallMillis     = "2006-01-02 15:04:05.000"
)

type bodyVisit struct {
	typ reflect.Type
	ptr uintptr
}

type bodyEncoder struct {
	formats map[string]string // 哨兵字面量 → 契约字面量
	stack   map[bodyVisit]struct{}
	path    []string
	depth   int
}

// encodeBody 把 DTO 编码为请求 JSON 字节；无改写时线上字节与 json.Marshal(body) 逐字节相等。
func encodeBody(body any) ([]byte, error) {
	enc := &bodyEncoder{formats: map[string]string{}, stack: map[bodyVisit]struct{}{}}
	marked, changed, err := enc.mark(reflect.ValueOf(body))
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
	if _, hit := findSentinelToken(raw, enc.formats); !hit {
		return raw, nil
	}
	orig, err := marshalBodyJSON(body)
	if err != nil {
		return nil, err
	}
	if tok, hit := findSentinelToken(orig, enc.formats); hit {
		return nil, newError(CodeConfiguration, "请求 body JSON 编码失败：正文字符串与内部时间占位符冲突：%s", tok)
	}
	return replaceSentinelTokens(raw, enc.formats), nil
}

func marshalBodyJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, newError(CodeConfiguration, "请求 body JSON 编码失败：%v", err)
	}
	return raw, nil
}

// mark 返回改写后的值；未触及 time.Time/json.Number 的子树复用原值。
func (e *bodyEncoder) mark(v reflect.Value) (reflect.Value, bool, error) {
	e.depth++
	out, changed, err := e.markValue(v)
	e.depth--
	return out, changed, err
}

func (e *bodyEncoder) markValue(v reflect.Value) (reflect.Value, bool, error) {
	if e.depth > bodyMaxDepth {
		return v, false, e.errorf("嵌套超过 %d 层", bodyMaxDepth)
	}
	t := v.Type()
	if t == bodyTimeType {
		return e.markTime(v)
	}
	if t == bodyJSONNumberType {
		return e.markNumber(v)
	}
	switch t.Kind() {
	case reflect.Struct, reflect.Pointer, reflect.Interface, reflect.Slice, reflect.Array, reflect.Map:
	default:
		return v, false, nil
	}
	// *time.Time 自身实现 json.Marshaler，需在逃生口判定前进入指针改写。
	if t.Kind() == reflect.Pointer && bodyPointsToTime(t) {
		return e.markPointer(v)
	}
	if bodyOwnsJSONEncoding(t) {
		return v, false, nil
	}
	switch t.Kind() {
	case reflect.Struct:
		return e.markStruct(v)
	case reflect.Pointer:
		return e.markPointer(v)
	case reflect.Interface:
		return e.markInterface(v)
	case reflect.Slice:
		return e.markSlice(v)
	case reflect.Array:
		return e.markArray(v)
	default:
		return e.markMap(v)
	}
}

// bodyOwnsJSONEncoding 判定类型自身或其指针类型是否接管编码（O6.7 逃生口）。
func bodyOwnsJSONEncoding(t reflect.Type) bool {
	if t.Implements(bodyJSONMarshalerType) || t.Implements(bodyTextMarshalerType) {
		return true
	}
	pt := reflect.PointerTo(t)
	return pt.Implements(bodyJSONMarshalerType) || pt.Implements(bodyTextMarshalerType)
}

func bodyPointsToTime(t reflect.Type) bool {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t == bodyTimeType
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

func (e *bodyEncoder) addSentinel(formatted string) time.Time {
	s := bodySentinelBase.Add(time.Duration(len(e.formats) + 1))
	e.formats[`"`+s.Format(time.RFC3339Nano)+`"`] = `"` + formatted + `"`
	return s
}

func bodyFormatTime(t time.Time) (string, error) {
	local := t.In(bodyCST)
	if y := local.Year(); y < 0 || y > 9999 {
		return "", fmt.Errorf("time.Time 年份 %d 超出 yyyy 可表示范围 [0, 9999]", y)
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
	expPart := s[eIdx+1:]
	negExp := strings.HasPrefix(expPart, "-")
	expDigits := strings.TrimLeft(strings.TrimPrefix(strings.TrimPrefix(expPart, "+"), "-"), "0")
	if len(expDigits) > 6 {
		return "", false, fmt.Errorf("json.Number 指数过大：%q", s)
	}
	exp := 0
	for i := 0; i < len(expDigits); i++ {
		exp = exp*10 + int(expDigits[i]-'0')
	}
	if negExp {
		exp = -exp
	}

	neg := strings.HasPrefix(s, "-")
	mantissa := strings.TrimPrefix(s[:eIdx], "-")
	intPart, fracPart := mantissa, ""
	if dot := strings.IndexByte(mantissa, '.'); dot >= 0 {
		intPart, fracPart = mantissa[:dot], mantissa[dot+1:]
	}
	digits := intPart + fracPart
	pointPos := len(intPart) + exp
	trimmed := strings.TrimLeft(digits, "0")
	if trimmed == "" {
		if neg {
			return "-0", true, nil
		}
		return "0", true, nil
	}
	pointPos -= len(digits) - len(trimmed)
	digits = trimmed

	var out string
	switch {
	case pointPos <= 0:
		if 2+(-pointPos)+len(digits) > bodyMaxPlainNumber {
			return "", false, fmt.Errorf("json.Number 展开后长度超过上限：%q", s)
		}
		out = "0." + strings.Repeat("0", -pointPos) + digits
	case pointPos >= len(digits):
		if pointPos > bodyMaxPlainNumber {
			return "", false, fmt.Errorf("json.Number 展开后长度超过上限：%q", s)
		}
		out = digits + strings.Repeat("0", pointPos-len(digits))
	default:
		out = digits[:pointPos] + "." + digits[pointPos:]
	}
	if neg {
		out = "-" + out
	}
	return out, true, nil
}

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

// bodyEncodedField 判定字段是否进入 encoding/json 输出：跳过 json:"-" 与未导出的非匿名/非结构体字段。
func bodyEncodedField(sf reflect.StructField) bool {
	if sf.Tag.Get("json") == "-" {
		return false
	}
	if sf.IsExported() {
		return true
	}
	if !sf.Anonymous {
		return false
	}
	t := sf.Type
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t.Kind() == reflect.Struct
}

func (e *bodyEncoder) markStruct(v reflect.Value) (reflect.Value, bool, error) {
	t := v.Type()
	var changedIdx []int
	var changedVals []reflect.Value
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if !bodyEncodedField(sf) {
			continue
		}
		e.path = append(e.path, "."+sf.Name)
		nv, changed, err := e.mark(v.Field(i))
		e.path = e.path[:len(e.path)-1]
		if err != nil {
			return v, false, err
		}
		if changed {
			changedIdx = append(changedIdx, i)
			changedVals = append(changedVals, nv)
		}
	}
	if len(changedIdx) == 0 {
		return v, false, nil
	}
	out := reflect.New(t).Elem()
	if v.CanInterface() {
		out.Set(v)
	} else if !cloneEncodedFields(out, v) {
		return v, false, e.errorf("无法复制含未导出匿名指针嵌入字段的结构体 %s", t)
	}
	for k, i := range changedIdx {
		e.path = append(e.path, "."+t.Field(i).Name)
		ok := installEncodedValue(out.Field(i), changedVals[k])
		if !ok {
			return v, false, e.errorf("无法改写未导出的匿名指针嵌入字段 %s", t.Field(i).Name)
		}
		e.path = e.path[:len(e.path)-1]
	}
	return out, true, nil
}

// cloneEncodedFields 逐导出字段重建结构体值；未导出的匿名结构体字段无法整体赋值，只能递归落位。
func cloneEncodedFields(dst, src reflect.Value) bool {
	t := src.Type()
	for i := 0; i < t.NumField(); i++ {
		if !bodyEncodedField(t.Field(i)) {
			continue
		}
		if !installEncodedValue(dst.Field(i), src.Field(i)) {
			return false
		}
	}
	return true
}

func installEncodedValue(dst, src reflect.Value) bool {
	if dst.CanSet() {
		dst.Set(src)
		return true
	}
	if dst.Kind() != reflect.Struct {
		return false
	}
	return cloneEncodedFields(dst, src)
}

func (e *bodyEncoder) markPointer(v reflect.Value) (reflect.Value, bool, error) {
	if v.IsNil() {
		return v, false, nil
	}
	key := bodyVisit{v.Type(), v.Pointer()}
	return e.walk(key, func() (reflect.Value, bool, error) {
		elem, changed, err := e.mark(v.Elem())
		if err != nil || !changed {
			return v, false, err
		}
		out := reflect.New(elem.Type())
		out.Elem().Set(elem)
		return out, true, nil
	})
}

func (e *bodyEncoder) markInterface(v reflect.Value) (reflect.Value, bool, error) {
	if v.IsNil() {
		return v, false, nil
	}
	dyn, changed, err := e.mark(v.Elem())
	if err != nil || !changed {
		return v, false, err
	}
	out := reflect.New(v.Type()).Elem()
	out.Set(dyn)
	return out, true, nil
}

func (e *bodyEncoder) markSlice(v reflect.Value) (reflect.Value, bool, error) {
	if v.Len() == 0 {
		return v, false, nil
	}
	key := bodyVisit{v.Type(), v.Pointer()}
	return e.walk(key, func() (reflect.Value, bool, error) {
		var changedIdx []int
		var changedVals []reflect.Value
		for i := 0; i < v.Len(); i++ {
			e.path = append(e.path, "["+strconv.Itoa(i)+"]")
			nv, changed, err := e.mark(v.Index(i))
			e.path = e.path[:len(e.path)-1]
			if err != nil {
				return v, false, err
			}
			if changed {
				changedIdx = append(changedIdx, i)
				changedVals = append(changedVals, nv)
			}
		}
		if len(changedIdx) == 0 {
			return v, false, nil
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		reflect.Copy(out, v)
		for k, i := range changedIdx {
			out.Index(i).Set(changedVals[k])
		}
		return out, true, nil
	})
}

func (e *bodyEncoder) markArray(v reflect.Value) (reflect.Value, bool, error) {
	if v.Len() == 0 {
		return v, false, nil
	}
	var changedIdx []int
	var changedVals []reflect.Value
	for i := 0; i < v.Len(); i++ {
		e.path = append(e.path, "["+strconv.Itoa(i)+"]")
		nv, changed, err := e.mark(v.Index(i))
		e.path = e.path[:len(e.path)-1]
		if err != nil {
			return v, false, err
		}
		if changed {
			changedIdx = append(changedIdx, i)
			changedVals = append(changedVals, nv)
		}
	}
	if len(changedIdx) == 0 {
		return v, false, nil
	}
	out := reflect.New(v.Type()).Elem()
	out.Set(v)
	for k, i := range changedIdx {
		out.Index(i).Set(changedVals[k])
	}
	return out, true, nil
}

func (e *bodyEncoder) markMap(v reflect.Value) (reflect.Value, bool, error) {
	if v.Len() == 0 {
		return v, false, nil
	}
	key := bodyVisit{v.Type(), v.Pointer()}
	return e.walk(key, func() (reflect.Value, bool, error) {
		type entry struct{ key, val reflect.Value }
		entries := make([]entry, 0, v.Len())
		stringKeys := map[string]struct{}{}
		timeKeys := map[string]struct{}{}
		changedAny := false
		iter := v.MapRange()
		for iter.Next() {
			k, val := iter.Key(), iter.Value()
			e.path = append(e.path, "["+e.mapKeyText(k)+"]")
			nk, keyChanged, err := e.markMapKey(k, stringKeys, timeKeys)
			if err != nil {
				e.path = e.path[:len(e.path)-1]
				return v, false, err
			}
			nv, valChanged, err := e.mark(val)
			e.path = e.path[:len(e.path)-1]
			if err != nil {
				return v, false, err
			}
			if keyChanged || valChanged {
				changedAny = true
				if !keyChanged {
					nk = k
				}
				if !valChanged {
					nv = val
				}
			} else {
				nk, nv = k, val
			}
			entries = append(entries, entry{nk, nv})
		}
		if !changedAny {
			return v, false, nil
		}
		out := reflect.MakeMapWithSize(v.Type(), len(entries))
		for _, ent := range entries {
			out.SetMapIndex(ent.key, ent.val)
		}
		return out, true, nil
	})
}

func (e *bodyEncoder) markMapKey(k reflect.Value, stringKeys, timeKeys map[string]struct{}) (reflect.Value, bool, error) {
	tk := k.Type()
	dyn := k
	if tk.Kind() == reflect.Interface {
		if k.IsNil() {
			return k, false, nil
		}
		dyn = k.Elem()
	}
	if dyn.Type() == bodyTimeType {
		formatted, err := bodyFormatTime(dyn.Interface().(time.Time))
		if err != nil {
			return k, false, e.errorf("%v", err)
		}
		if _, dup := timeKeys[formatted]; dup {
			return k, false, e.errorf("map 时间键格式化后重复：%q", formatted)
		}
		if _, dup := stringKeys[formatted]; dup {
			return k, false, e.errorf("map 时间键格式化后与字符串键重复：%q", formatted)
		}
		timeKeys[formatted] = struct{}{}
		sentinel := reflect.ValueOf(e.addSentinel(formatted))
		if tk.Kind() == reflect.Interface {
			out := reflect.New(tk).Elem()
			out.Set(sentinel)
			return out, true, nil
		}
		return sentinel, true, nil
	}
	if dyn.Kind() == reflect.String {
		id := dyn.String()
		if _, dup := timeKeys[id]; dup {
			return k, false, e.errorf("map 字符串键与时间键格式化后重复：%q", id)
		}
		stringKeys[id] = struct{}{}
	}
	return k, false, nil
}

func (e *bodyEncoder) walk(key bodyVisit, fn func() (reflect.Value, bool, error)) (reflect.Value, bool, error) {
	if _, ok := e.stack[key]; ok {
		return reflect.Value{}, false, e.errorf("存在循环引用（%s）", key.typ)
	}
	e.stack[key] = struct{}{}
	out, changed, err := fn()
	delete(e.stack, key)
	return out, changed, err
}

func (e *bodyEncoder) mapKeyText(k reflect.Value) string {
	dyn := k
	if k.Kind() == reflect.Interface {
		if k.IsNil() {
			return "nil"
		}
		dyn = k.Elem()
	}
	if dyn.Type() == bodyTimeType {
		if dyn.CanInterface() {
			if s, err := bodyFormatTime(dyn.Interface().(time.Time)); err == nil {
				return strconv.Quote(s)
			}
		}
		return dyn.Type().String()
	}
	switch dyn.Kind() {
	case reflect.String:
		return strconv.Quote(dyn.String())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(dyn.Int(), 10)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return strconv.FormatUint(dyn.Uint(), 10)
	case reflect.Bool:
		return strconv.FormatBool(dyn.Bool())
	case reflect.Float32, reflect.Float64:
		return strconv.FormatFloat(dyn.Float(), 'g', -1, 64)
	}
	return dyn.Type().String()
}

func (e *bodyEncoder) errorf(format string, args ...any) error {
	loc := strings.Join(e.path, "")
	if loc == "" {
		loc = "根"
	}
	return newError(CodeConfiguration, "请求 body JSON 编码失败（位置 %s）：%s", loc, fmt.Sprintf(format, args...))
}

func escapedQuoteAt(buf []byte, pos int) bool {
	n := 0
	for k := pos - 1; k >= 0 && buf[k] == '\\'; k-- {
		n++
	}
	return n%2 == 1
}

func sentinelTokenAt(buf []byte, pos int) (string, bool) {
	if escapedQuoteAt(buf, pos) {
		return "", false
	}
	end := bytes.IndexByte(buf[pos+1:], '"')
	if end < 0 {
		return "", false
	}
	return string(buf[pos : pos+2+end]), true
}

func findSentinelToken(buf []byte, formats map[string]string) (string, bool) {
	prefix := []byte(bodySentinelPrefix)
	for i := 0; ; {
		rel := bytes.Index(buf[i:], prefix)
		if rel < 0 {
			return "", false
		}
		pos := i + rel
		if tok, ok := sentinelTokenAt(buf, pos); ok {
			if _, hit := formats[tok]; hit {
				return tok, true
			}
		}
		i = pos + 1
	}
}

func replaceSentinelTokens(buf []byte, formats map[string]string) []byte {
	prefix := []byte(bodySentinelPrefix)
	out := make([]byte, 0, len(buf))
	for i := 0; i < len(buf); {
		rel := bytes.Index(buf[i:], prefix)
		if rel < 0 {
			out = append(out, buf[i:]...)
			break
		}
		pos := i + rel
		if tok, ok := sentinelTokenAt(buf, pos); ok {
			if repl, hit := formats[tok]; hit {
				out = append(out, buf[i:pos]...)
				out = append(out, repl...)
				i = pos + len(tok)
				continue
			}
		}
		out = append(out, buf[i:pos+1]...)
		i = pos + 1
	}
	return out
}
