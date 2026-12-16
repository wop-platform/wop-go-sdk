package wop

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type fidelityTimeDTO struct {
	At time.Time `json:"at"`
}

type fidelityNumberDTO struct {
	Amount json.Number `json:"amount"`
}

type fidelityIntDTO struct {
	Amount int64 `json:"amount"`
}

type fidelityFloatDTO struct {
	F float64 `json:"f"`
}

type fidelityFloat32DTO struct {
	F float32 `json:"f"`
}

// bodyWireClient 是断言线上字节用例共用的客户端；L0 线上 body 与套件无关，取签名开销最小的 SM2。
var bodyWireClient struct {
	sync.Once
	client *Client
}

func buildBodyWire(t *testing.T, body any) []byte {
	t.Helper()
	bodyWireClient.Do(func() {
		var err error
		bodyWireClient.client, err = NewClient(testConfig(t, "WOP-SM2-SM3"))
		if err != nil {
			t.Fatal(err)
		}
	})
	draft, err := bodyWireClient.client.BuildRequest("POST", "/gateway/x", body, Level0,
		WithTimestamp(1755900000000), WithNonce("n-enc"))
	if err != nil {
		t.Fatalf("BuildRequest: %v", err)
	}
	return draft.WireBody
}

func requireEncodingError(t *testing.T, err error) *Error {
	t.Helper()
	if err == nil {
		t.Fatal("应返回配置类错误")
	}
	var we *Error
	if !errors.As(err, &we) {
		t.Fatalf("错误类型 = %T, want *Error", err)
	}
	if we.Code != CodeConfiguration {
		t.Errorf("Code = %q, want %q", we.Code, CodeConfiguration)
	}
	if !strings.Contains(we.Message, "JSON") {
		t.Errorf("Message 应点名 JSON 编码失败: %q", we.Message)
	}
	return we
}

// assertEncodingRejected 断言编码失败发生在签名与网络 IO 之前。
func assertEncodingRejected(t *testing.T, body any) *Error {
	t.Helper()
	transportCalls := 0
	transport := TransportFunc(func(RequestDraft) (TransportResponse, error) {
		transportCalls++
		return TransportResponse{}, nil
	})
	client := newBodyTestClient(t, transport)

	draft, err := client.BuildRequest("POST", "/gateway/x", body, Level0, WithNonce("n-enc-err"))
	we := requireEncodingError(t, err)
	if draft.Method != "" || draft.Path != "" || draft.Headers != nil || draft.WireBody != nil {
		t.Errorf("编码失败不得产生请求草稿（未签名）: %+v", draft)
	}
	if _, _, err := client.Do("POST", "/gateway/x", body, Level0, WithNonce("n-enc-err")); err == nil {
		t.Error("Do 应返回编码错误")
	} else {
		requireEncodingError(t, err)
	}
	if _, err := client.Execute("POST", "/gateway/x", body, Level0, WithNonce("n-enc-err")); err == nil {
		t.Error("Execute 应返回编码错误")
	} else {
		requireEncodingError(t, err)
	}
	if transportCalls != 0 {
		t.Errorf("编码失败不得触网，transport 调用 %d 次", transportCalls)
	}
	return we
}

func TestBuildRequest_EncodingFidelityVectors(t *testing.T) {
	cst := time.FixedZone("CST", 8*3600)
	est := time.FixedZone("EST", -5*3600)
	// V7（纯日期）Go 无对应类型，按附录 O6.7 不适用；V12/V13/V14 单独成测。
	cases := []struct {
		id   string
		body any
		want string
	}{
		{"V1", fidelityTimeDTO{time.Date(2026, 12, 15, 17, 0, 0, 0, cst)}, `{"at":"2026-12-15 17:00:00"}`},
		{"V2", fidelityTimeDTO{time.Date(2026, 12, 15, 17, 0, 0, 123000000, cst)}, `{"at":"2026-12-15 17:00:00.123"}`},
		{"V3", fidelityTimeDTO{time.Date(2026, 12, 15, 17, 0, 0, 123456789, cst)}, `{"at":"2026-12-15 17:00:00.123"}`},
		{"V4", fidelityTimeDTO{time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)}, `{"at":"2026-12-15 17:00:00"}`},
		{"V5", fidelityTimeDTO{time.Date(2026, 12, 15, 4, 0, 0, 0, est)}, `{"at":"2026-12-15 17:00:00"}`},
		{"V6", fidelityTimeDTO{time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)}, `{"at":"2026-12-16 04:00:00"}`},
		{"V8", fidelityNumberDTO{json.Number("1.10")}, `{"amount":1.10}`},
		{"V9", fidelityNumberDTO{json.Number("0.0000001")}, `{"amount":0.0000001}`},
		{"V10", fidelityNumberDTO{json.Number("1E+21")}, `{"amount":1000000000000000000000}`},
		{"V11", fidelityIntDTO{1234567890123456789}, `{"amount":1234567890123456789}`},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			if got := string(buildBodyWire(t, tc.body)); got != tc.want {
				t.Errorf("wireBody = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestBuildRequest_V13BinaryFloatRoundTrip(t *testing.T) {
	wire := buildBodyWire(t, fidelityFloatDTO{F: 0.1})
	if string(wire) != `{"f":0.1}` {
		t.Errorf("wireBody = %s, want 标准库最短往返表示 {\"f\":0.1}", wire)
	}
	var got fidelityFloatDTO
	if err := json.Unmarshal(wire, &got); err != nil {
		t.Fatalf("wireBody 不是合法 JSON: %v", err)
	}
	if got.F != 0.1 {
		t.Errorf("读回 = %v, want %v", got.F, 0.1)
	}
}

type selfRef struct {
	Next *selfRef `json:"next"`
}

func TestBuildRequest_V12V14RejectsUnencodable(t *testing.T) {
	cycle := &selfRef{}
	cycle.Next = cycle
	cases := []struct {
		id   string
		body any
	}{
		{"V12 NaN float64", fidelityFloatDTO{F: math.NaN()}},
		{"V12 +Inf float64", fidelityFloatDTO{F: math.Inf(1)}},
		{"V12 -Inf float64", fidelityFloatDTO{F: math.Inf(-1)}},
		{"V12 NaN float32", fidelityFloat32DTO{F: float32(math.NaN())}},
		{"V14 chan", make(chan int)},
		{"V14 func", func() {}},
		{"V14 complex", complex(1, 2)},
		{"V14 指针环", cycle},
		{"V14 非法 json.Number", fidelityNumberDTO{json.Number("NaN")}},
		{"V14 map nil 接口键", map[any]int{nil: 1}},
		{"V14 map bool 键", map[bool]int{true: 1}},
		{"V14 map 结构体键", map[[2]int]int{{1, 2}: 1}},
		{"V14 数组内时间越界", [1]fidelityTimeDTO{{time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}}},
		{"V12 含时间的 NaN", struct {
			At time.Time `json:"at"`
			F  float64   `json:"f"`
		}{time.Date(2026, 12, 15, 17, 0, 0, 0, time.UTC), math.NaN()}},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			assertEncodingRejected(t, tc.body)
		})
	}
}

type bodyCountingReader struct {
	reads int
}

func (r *bodyCountingReader) Read([]byte) (int, error) {
	r.reads++
	return 0, io.ErrUnexpectedEOF
}

func TestBuildRequest_EncodingErrorPrecedesSigning(t *testing.T) {
	client, err := NewClient(testConfig(t, "WOP-SM2-SM3"))
	if err != nil {
		t.Fatal(err)
	}
	random := &bodyCountingReader{}
	draft, err := client.BuildRequest("POST", "/gateway/x", fidelityFloatDTO{F: math.NaN()}, Level0,
		WithNonce("n-nosign"), WithRandom(random))
	requireEncodingError(t, err)
	if draft.Headers != nil || draft.WireBody != nil {
		t.Errorf("编码失败不得产生请求草稿: %+v", draft)
	}
	if random.reads != 0 {
		t.Errorf("编码失败不得触发出向签名，随机源被读 %d 次", random.reads)
	}
}

type embeddedBase struct {
	Shared  time.Time `json:"shared"`
	Name    string    `json:"name"`
	Skipped string    `json:"-"`
	hidden  int
}

type embeddedHolder struct {
	embeddedBase
	Extra time.Time `json:"extra"`
}

type nestedTimeDTO struct {
	Inner fidelityTimeDTO `json:"inner"`
}

type namedTimes []time.Time

type namedTime time.Time

type escapeJSONTime struct {
	T time.Time
}

func (e escapeJSONTime) MarshalJSON() ([]byte, error) { return json.Marshal(e.T) }

type escapeTextTime time.Time

func (escapeTextTime) MarshalText() ([]byte, error) { return []byte("text"), nil }

type escapePtrJSON struct {
	T time.Time
}

func (*escapePtrJSON) MarshalJSON() ([]byte, error) { return []byte(`"ptr"`), nil }

type ptrEmbeddedBase struct {
	When time.Time `json:"when"`
}

type ptrEmbeddedHolder struct {
	*ptrEmbeddedBase
	Name string `json:"name"`
}

func TestBuildRequest_TimePositions(t *testing.T) {
	cst := time.FixedZone("CST", 8*3600)
	ts := time.Date(2026, 12, 15, 17, 0, 0, 123000000, cst)
	const formatted = `"2026-12-15 17:00:00.123"`
	cases := []struct {
		name string
		body any
		want string
	}{
		{"顶层 time.Time", ts, formatted},
		{"顶层 *time.Time", &ts, formatted},
		{"指针字段", struct {
			At *time.Time `json:"at"`
		}{&ts}, `{"at":` + formatted + `}`},
		{"nil 指针字段", struct {
			At *time.Time `json:"at,omitempty"`
		}{nil}, `{}`},
		{"slice 元素", []time.Time{ts}, `[` + formatted + `]`},
		{"空 slice", []time.Time{}, `[]`},
		{"命名 slice", namedTimes{ts}, `[` + formatted + `]`},
		{"array 元素", [1]time.Time{ts}, `[` + formatted + `]`},
		{"空 array", [0]time.Time{}, `[]`},
		{"interface 动态值", struct {
			Any any `json:"any"`
		}{ts}, `{"any":` + formatted + `}`},
		{"interface 内指针", []any{&ts}, `[` + formatted + `]`},
		{"map 值", map[string]time.Time{"at": ts}, `{"at":` + formatted + `}`},
		{"map 键", map[time.Time]int{ts: 1}, `{` + formatted + `:1}`},
		{"map int 键", map[int]time.Time{7: ts}, `{"7":` + formatted + `}`},
		{"map uint 键", map[uint]time.Time{7: ts}, `{"7":` + formatted + `}`},
		{"map 接口键", map[any]int{ts: 1}, `{` + formatted + `:1}`},
		{"map 指针时间键", map[*time.Time]int{&ts: 1}, `{` + formatted + `:1}`},
		{"map nil 指针时间键", map[*time.Time]int{nil: 1, &ts: 2}, `{"":1,` + formatted + `:2}`},
		{"map 接口内指针时间键", map[any]int{&ts: 1}, `{` + formatted + `:1}`},
		{"嵌套结构体", nestedTimeDTO{fidelityTimeDTO{ts}}, `{"inner":{"at":` + formatted + `}}`},
		{"未导出匿名值嵌入", embeddedHolder{embeddedBase{Shared: ts, Name: "n", Skipped: "s", hidden: 1}, ts},
			`{"shared":` + formatted + `,"name":"n","extra":` + formatted + `}`},
		{"json:\"-\" 跳过", struct {
			At   time.Time `json:"-"`
			Name string    `json:"name"`
		}{ts, "n"}, `{"name":"n"}`},
		{"json:\",string\" 不生效", struct {
			At time.Time `json:"at,string"`
		}{ts}, `{"at":` + formatted + `}`},
		{"Marshaler 逃生口", escapeJSONTime{ts}, `"2026-12-15T17:00:00.123+08:00"`},
		{"TextMarshaler 逃生口", escapeTextTime(ts), `"text"`},
		{"json:\"-\" 字段在前不截断后续字段", struct {
			Skipped time.Time `json:"-"`
			At      time.Time `json:"at"`
		}{ts, ts}, `{"at":` + formatted + `}`},
		{"未导出字段在前不截断后续字段", hiddenFirst{1, ts}, `{"at":` + formatted + `}`},
		{"slice 混合元素", []any{ts, "x"}, `[` + formatted + `,"x"]`},
		{"array 混合元素", [2]any{ts, "x"}, `[` + formatted + `,"x"]`},
		{"未导出匿名值嵌入内的指针接收 Marshaler", &hiddenEsc{escHolder{ptrEsc{&ptrEmbeddedBase{When: ts}}}}, `{"p":"esc"}`},
		{"指针内指针接收 Marshaler 字段", &struct {
			P ptrEsc `json:"p"`
		}{ptrEsc{&ptrEmbeddedBase{When: ts}}}, `{"p":"esc"}`},
		{"map 值 slice 内指针接收 Marshaler", map[string][]ptrEsc{"k": {{&ptrEmbeddedBase{When: ts}}}}, `{"k":["esc"]}`},
		{"指针 Marshaler 逃生口", struct {
			P *escapePtrJSON `json:"p"`
		}{&escapePtrJSON{ts}}, `{"p":"ptr"}`},
		{"最小年份放行", time.Date(1, 1, 1, 0, 0, 0, 0, cst), `"0001-01-01 00:00:00"`},
		{"年 9000 亚秒时间", fidelityTimeDTO{time.Date(9000, 1, 1, 0, 0, 0, 500000000, cst)}, `{"at":"9000-01-01 00:00:00.500"}`},
		{"年 9000 亚秒 UTC", fidelityTimeDTO{time.Date(9000, 1, 1, 0, 0, 0, 100000000, time.UTC)}, `{"at":"9000-01-01 08:00:00.100"}`},
		{"非 time.Time 命名类型不改写", namedTime(ts), `{}`},
		{"nil 未导出匿名指针嵌入", ptrEmbeddedHolder{nil, "n"}, `{"name":"n"}`},
		{"map TextMarshaler 键", map[textKey]int{textKey("k"): 1}, `{"k":1}`},
		{"map 指针 TextMarshaler 键", map[*textKey]int{tkPtr("k"): 1}, `{"k":1}`},
		{"map nil 指针 TextMarshaler 键", map[*textKey]int{nil: 1}, `{"":1}`},
		{"map 非字符串 TextMarshaler 键", map[textInt]int{1: 1}, `{"t":1}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(buildBodyWire(t, tc.body)); got != tc.want {
				t.Errorf("wireBody = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestBuildRequest_TimeInMapKeepsOrderedEntries(t *testing.T) {
	cst := time.FixedZone("CST", 8*3600)
	ts := time.Date(2026, 12, 15, 17, 0, 0, 0, cst)
	got := string(buildBodyWire(t, map[string]any{"a": ts, "b": 1, "c": "s"}))
	want := `{"a":"2026-12-15 17:00:00","b":1,"c":"s"}`
	if got != want {
		t.Errorf("wireBody = %s, want %s", got, want)
	}
}

func TestBuildRequest_TimeErrors(t *testing.T) {
	cst := time.FixedZone("CST", 8*3600)
	t.Run("年份超出 yyyy", func(t *testing.T) {
		we := assertEncodingRejected(t, fidelityTimeDTO{time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)})
		if !strings.Contains(we.Message, "年份") || !strings.Contains(we.Message, ".At") {
			t.Errorf("Message 应指明年份与位置: %q", we.Message)
		}
	})
	t.Run("年份 0 顶层拒绝", func(t *testing.T) {
		we := assertEncodingRejected(t, time.Date(0, 12, 15, 17, 0, 0, 0, cst))
		if !strings.Contains(we.Message, "年份") || !strings.Contains(we.Message, "位置 根）") {
			t.Errorf("Message 应指明年份与根位置: %q", we.Message)
		}
	})
	t.Run("年份 0 嵌套拒绝", func(t *testing.T) {
		we := assertEncodingRejected(t, fidelityTimeDTO{time.Date(0, 12, 15, 17, 0, 0, 0, cst)})
		if !strings.Contains(we.Message, "年份") || !strings.Contains(we.Message, ".At") {
			t.Errorf("Message 应指明年份与位置: %q", we.Message)
		}
	})
	t.Run("换算到 +08:00 后年份越界", func(t *testing.T) {
		we := assertEncodingRejected(t, fidelityTimeDTO{time.Date(9999, 12, 31, 20, 0, 0, 0, time.UTC)})
		if !strings.Contains(we.Message, "年份") {
			t.Errorf("Message 应指明年份: %q", we.Message)
		}
	})
	t.Run("顶层时间越界位置为根", func(t *testing.T) {
		we := assertEncodingRejected(t, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC))
		if !strings.Contains(we.Message, "位置 根）") {
			t.Errorf("Message 应指明根位置: %q", we.Message)
		}
	})
	t.Run("时间键年份越界", func(t *testing.T) {
		we := assertEncodingRejected(t, map[time.Time]int{time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC): 1})
		if !strings.Contains(we.Message, "年份") {
			t.Errorf("Message 应指明年份: %q", we.Message)
		}
	})
	t.Run("时间键格式化后重复", func(t *testing.T) {
		base := time.Date(2026, 12, 15, 17, 0, 0, 0, cst)
		we := assertEncodingRejected(t, map[time.Time]int{base.Add(1): 1, base.Add(2): 2})
		if !strings.Contains(we.Message, "重复") {
			t.Errorf("Message 应指明重复的键: %q", we.Message)
		}
	})
	t.Run("时间键与字符串键重复", func(t *testing.T) {
		ts := time.Date(2026, 12, 15, 17, 0, 0, 123000000, cst)
		we := assertEncodingRejected(t, map[any]int{ts: 1, "2026-12-15 17:00:00.123": 2})
		if !strings.Contains(we.Message, "重复") {
			t.Errorf("Message 应指明重复的键: %q", we.Message)
		}
	})
	t.Run("被内嵌冲突省略的字段仍然校验", func(t *testing.T) {
		body := reflect.New(conflictingTags).Elem()
		body.Field(0).Set(reflect.ValueOf(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)))
		body.Field(1).SetInt(1)
		we := assertEncodingRejected(t, body.Interface())
		if !strings.Contains(we.Message, "年份") {
			t.Errorf("Message 应指明年份: %q", we.Message)
		}
	})

	t.Run("未导出匿名值嵌入内的越界时间", func(t *testing.T) {
		we := assertEncodingRejected(t, embeddedHolder{embeddedBase{Shared: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), Name: "n"}, ts2026121517(cst)})
		if !strings.Contains(we.Message, ".Shared") {
			t.Errorf("Message 应指明位置: %q", we.Message)
		}
	})

	t.Run("导出指针字段内的未导出匿名指针嵌入", func(t *testing.T) {
		we := assertEncodingRejected(t, struct {
			P *ptrEmbeddedHolder `json:"p"`
		}{&ptrEmbeddedHolder{&ptrEmbeddedBase{When: ts2026121517(cst)}, "n"}})
		if !strings.Contains(we.Message, "匿名指针") {
			t.Errorf("Message 应指明原因: %q", we.Message)
		}
	})

	t.Run("未导出匿名指针嵌入", func(t *testing.T) {
		we := assertEncodingRejected(t, ptrEmbeddedHolder{&ptrEmbeddedBase{When: ts2026121517(cst)}, "n"})
		if !strings.Contains(we.Message, ".ptrEmbeddedBase") || !strings.Contains(we.Message, "匿名指针") {
			t.Errorf("Message 应指明位置与原因: %q", we.Message)
		}
	})
}

func ts2026121517(cst *time.Location) time.Time {
	return time.Date(2026, 12, 15, 17, 0, 0, 0, cst)
}

// conflictingTags 的两个字段同名，encoding/json 把两者都省略。
var conflictingTags = reflect.StructOf([]reflect.StructField{
	{Name: "A", Type: bodyTimeType, Tag: `json:"x"`},
	{Name: "B", Type: reflect.TypeOf(0), Tag: `json:"x"`},
})

type nestedPtrInner struct {
	*ptrEmbeddedBase
}

type nestedPtrOuter struct {
	nestedPtrInner
	At time.Time `json:"at"`
}

func TestBuildRequest_NestedUnexportedAnonPointerError(t *testing.T) {
	cst := time.FixedZone("CST", 8*3600)
	body := nestedPtrOuter{nestedPtrInner{&ptrEmbeddedBase{When: ts2026121517(cst)}}, ts2026121517(cst)}
	we := assertEncodingRejected(t, body)
	if !strings.Contains(we.Message, ".ptrEmbeddedBase") || !strings.Contains(we.Message, "匿名指针") {
		t.Errorf("Message 应指明位置与原因: %q", we.Message)
	}
}

func TestBuildRequest_CycleAndDepthErrors(t *testing.T) {
	t.Run("map 自引用", func(t *testing.T) {
		m := map[string]any{}
		m["self"] = m
		we := assertEncodingRejected(t, m)
		if !strings.Contains(we.Message, "循环引用") {
			t.Errorf("Message 应指明循环引用: %q", we.Message)
		}
	})
	t.Run("slice 自引用", func(t *testing.T) {
		s := make([]any, 1)
		s[0] = s
		we := assertEncodingRejected(t, s)
		if !strings.Contains(we.Message, "循环引用") {
			t.Errorf("Message 应指明循环引用: %q", we.Message)
		}
	})
	t.Run("结构体嵌套过深", func(t *testing.T) {
		we := assertEncodingRejected(t, wrapNested(fidelityTimeDTO{ts2026121517(time.FixedZone("CST", 8*3600))}, bodyMaxDepth))
		if !strings.Contains(we.Message, "嵌套超过") {
			t.Errorf("Message 应指明嵌套过深: %q", we.Message)
		}
	})
	t.Run("map 嵌套过深", func(t *testing.T) {
		we := assertEncodingRejected(t, wrapNested(map[string]int{"k": 1}, bodyMaxDepth))
		if !strings.Contains(we.Message, "嵌套超过") {
			t.Errorf("Message 应指明嵌套过深: %q", we.Message)
		}
	})
	t.Run("嵌套过深", func(t *testing.T) {
		we := assertEncodingRejected(t, nestedAny(1001))
		if !strings.Contains(we.Message, "嵌套超过") {
			t.Errorf("Message 应指明嵌套过深: %q", we.Message)
		}
	})
}

func TestBuildRequest_SentinelCollision(t *testing.T) {
	cst := time.FixedZone("CST", 8*3600)
	ts := time.Date(2026, 12, 15, 17, 0, 0, 123000000, cst)
	t.Run("同形字符串拒绝", func(t *testing.T) {
		we := assertEncodingRejected(t, struct {
			At time.Time `json:"at"`
			S  string    `json:"s"`
		}{ts, "9000-01-01T00:00:00.000000001+08:00"})
		if !strings.Contains(we.Message, "占位符") {
			t.Errorf("Message 应指明占位符冲突: %q", we.Message)
		}
	})
	t.Run("转义引号后的同类文本同样拒绝", func(t *testing.T) {
		we := assertEncodingRejected(t, struct {
			At time.Time `json:"at"`
			S  string    `json:"s"`
		}{ts, `x"9000-01-01T00:00:00.000000001+08:00`})
		if !strings.Contains(we.Message, "占位符") {
			t.Errorf("Message 应指明占位符冲突: %q", we.Message)
		}
	})
	t.Run("前缀相同但不含占位标记的字符串不改写", func(t *testing.T) {
		body := struct {
			At time.Time `json:"at"`
			S  string    `json:"s"`
		}{ts, `"9000-abc"`}
		want := `{"at":"2026-12-15 17:00:00.123","s":"\"9000-abc\""}`
		if got := string(buildBodyWire(t, body)); got != want {
			t.Errorf("wireBody = %s, want %s", got, want)
		}
	})
	t.Run("不含时间的 body 不做占位符检查", func(t *testing.T) {
		body := struct {
			N json.Number `json:"n"`
			S string      `json:"s"`
		}{"1E+21", "9000-01-01T00:00:00.000000001+08:00"}
		want := `{"n":1000000000000000000000,"s":"9000-01-01T00:00:00.000000001+08:00"}`
		if got := string(buildBodyWire(t, body)); got != want {
			t.Errorf("wireBody = %s, want %s", got, want)
		}
	})
}

func TestBodyExpandDecimal(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "123"},
		{in: "1.10"},
		{in: "0.0000001"},
		{in: "-123.4500"},
		{in: "1E+21", want: "1000000000000000000000"},
		{in: "1e3", want: "1000"},
		{in: "1e-7", want: "0.0000001"},
		{in: "1.23e2", want: "123"},
		{in: "1.230e2", want: "123.0"},
		{in: "-1.5E-2", want: "-0.015"},
		{in: "-0.001e3", want: "-1"},
		{in: "0e5", want: "0"},
		{in: "-0.0e-3", want: "-0"},
		{in: "1e0000001", wantErr: true},
		{in: "1e+0000001", wantErr: true},
		{in: "1e-0000001", wantErr: true},
		{in: "1e000000", want: "1"},
		{in: "1e+000006", want: "1000000"},
		{in: "1e-000006", want: "0.000001"},
		{in: "1E+0", want: "1"},
		{in: "12345e-3", want: "12.345"},
		{in: "12345e-9", want: "0.000012345"},
		{in: "1e5000", wantErr: true},
		{in: "1e1000000", wantErr: true},
		{in: "1e-5000", wantErr: true},
		{in: "1e4095", want: "1" + strings.Repeat("0", 4095)},
		{in: "0.1e4096", want: "1" + strings.Repeat("0", 4095)},
		{in: "12e-2", want: "0.12"},
		{in: "1e999999", wantErr: true},
		{in: "-1e4095", wantErr: true},
		{in: "0e1000000", want: "0"},
		{in: "NaN"},
		{in: "1e"},
		{in: "01"},
		{in: "1."},
		{in: "+1"},
		{in: "--1"},
		{in: "-"},
		{in: ""},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got, err := bodyExpandDecimal(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("应返回错误: got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("= %q, want %q", got, tc.want)
			}
		})
	}
}

type bodyFlakyMarshaler struct {
	calls *int
}

func (f bodyFlakyMarshaler) MarshalJSON() ([]byte, error) {
	*f.calls++
	if *f.calls > 1 {
		return nil, errors.New("boom")
	}
	return []byte(`"ok"`), nil
}

func TestBuildRequest_ChangedBodyMarshalsOnce(t *testing.T) {
	cst := time.FixedZone("CST", 8*3600)
	calls := 0
	body := struct {
		At time.Time          `json:"at"`
		F  bodyFlakyMarshaler `json:"f"`
	}{time.Date(2026, 12, 15, 17, 0, 0, 0, cst), bodyFlakyMarshaler{&calls}}
	if got, want := string(buildBodyWire(t, body)), `{"at":"2026-12-15 17:00:00","f":"ok"}`; got != want {
		t.Errorf("wireBody = %s, want %s", got, want)
	}
	if calls != 1 {
		t.Errorf("Marshaler 调用次数 = %d, want 1", calls)
	}
}

func TestBuildRequest_NumberErrorsAndPlacement(t *testing.T) {
	t.Run("指数过大", func(t *testing.T) {
		we := assertEncodingRejected(t, fidelityNumberDTO{json.Number("1e1000000")})
		if !strings.Contains(we.Message, ".Amount") || !strings.Contains(we.Message, "指数") {
			t.Errorf("Message 应指明位置与原因: %q", we.Message)
		}
	})
	t.Run("map 键位置的 json.Number 是字符串键", func(t *testing.T) {
		got := string(buildBodyWire(t, map[json.Number]int{json.Number("1E+21"): 1}))
		want := `{"1E+21":1}`
		if got != want {
			t.Errorf("wireBody = %s, want %s", got, want)
		}
	})
	t.Run("前导零指数位数超限", func(t *testing.T) {
		we := assertEncodingRejected(t, fidelityNumberDTO{json.Number("1e0000001")})
		if !strings.Contains(we.Message, ".Amount") || !strings.Contains(we.Message, "指数") {
			t.Errorf("Message 应指明位置与原因: %q", we.Message)
		}
	})
	t.Run("指针与二级指针 json.Number 同样去指数", func(t *testing.T) {
		n := json.Number("1E+21")
		np := &n
		if got := string(buildBodyWire(t, struct{ N *json.Number }{&n})); got != `{"N":1000000000000000000000}` {
			t.Errorf("wireBody = %s, want 指针指向的数字去指数", got)
		}
		if got := string(buildBodyWire(t, &np)); got != `1000000000000000000000` {
			t.Errorf("wireBody = %s, want 二级指针指向的数字去指数", got)
		}
	})
	t.Run("map 值与 slice 中的 json.Number", func(t *testing.T) {
		body := struct {
			M map[string]json.Number `json:"m"`
			S []json.Number          `json:"s"`
		}{
			M: map[string]json.Number{"a": "1E+2"},
			S: []json.Number{"1.10", "2e1"},
		}
		got := string(buildBodyWire(t, body))
		want := `{"m":{"a":100},"s":[1.10,20]}`
		if got != want {
			t.Errorf("wireBody = %s, want %s", got, want)
		}
	})
}

type diffNamed string

type diffInner struct {
	E string `json:"e,omitempty"`
	F int    `json:"f"`
}

type diffUnexportedEmbed struct {
	X int `json:"x"`
}

type diffJSONMarshaler struct {
	V string
}

func (d diffJSONMarshaler) MarshalJSON() ([]byte, error) {
	return []byte(`{"custom":"` + d.V + `"}`), nil
}

type diffTextMarshaler string

func (d diffTextMarshaler) MarshalText() ([]byte, error) { return []byte("txt:" + string(d)), nil }

type diffPtrMarshaler struct {
	V string
}

func (d *diffPtrMarshaler) MarshalJSON() ([]byte, error) {
	return []byte(`"ptr:` + d.V + `"`), nil
}

type diffDTO struct {
	diffInner
	diffUnexportedEmbed
	Tagged  string `json:"tagged,omitempty"`
	Skipped string `json:"-"`
	unexp   string
	Ptr     *int              `json:"ptr,omitempty"`
	PtrNil  *int              `json:"ptrNil,omitempty"`
	NilS    []string          `json:"nilS,omitempty"`
	NilM    map[string]int    `json:"nilM,omitempty"`
	Slice   []string          `json:"slice"`
	Map     map[string]int    `json:"map"`
	Any     any               `json:"any"`
	AnyNil  any               `json:"anyNil,omitempty"`
	Named   diffNamed         `json:"named"`
	Dur     time.Duration     `json:"dur"`
	Number  json.Number       `json:"number"`
	Marshal diffJSONMarshaler `json:"marshal"`
	Text    diffTextMarshaler `json:"text"`
	PtrM    *diffPtrMarshaler `json:"ptrM"`
	Empty   struct{}          `json:"empty"`
	Arr     [2]int            `json:"arr"`
	Dash    string            `json:"-,"`
}

func TestBuildRequest_DifferentialNoTime(t *testing.T) {
	one := 1
	cases := []struct {
		name string
		body any
	}{
		{"完整 DTO", diffDTO{
			diffInner:           diffInner{E: "e", F: 2},
			diffUnexportedEmbed: diffUnexportedEmbed{X: 3},
			Tagged:              "t",
			Skipped:             "s",
			unexp:               "u",
			Ptr:                 &one,
			Slice:               []string{"a", "b"},
			Map:                 map[string]int{"k": 1},
			Any:                 "str",
			Named:               "named",
			Dur:                 time.Second,
			Number:              json.Number("1.10"),
			Marshal:             diffJSONMarshaler{V: "v"},
			Text:                diffTextMarshaler("t"),
			PtrM:                &diffPtrMarshaler{V: "p"},
			Arr:                 [2]int{4, 5},
			Dash:                "d",
		}},
		{"零值 DTO", diffDTO{}},
		{"nil DTO 指针字段", struct {
			P *diffDTO `json:"p"`
		}{nil}},
		{"指针 DTO", &diffDTO{Named: "n"}},
		{"map DTO", map[string]string{"orderNo": "A001"}},
		{"slice DTO", []string{"a", "b"}},
		{"空对象", struct{}{}},
		{"空 slice", []int{}},
		{"空 map", map[string]int{}},
		{"接口内结构体", struct {
			Any any `json:"any"`
		}{bodyDTO{OrderNo: "A001", Items: []string{"x"}}}},
		{"接口内 nil", struct {
			Any any `json:"any"`
		}{nil}},
		{"顶层 Marshaler", diffJSONMarshaler{V: "top"}},
		{"浮点键 map", map[float64]int{1.5: 1}},
		{"嵌套 TextMarshaler", struct {
			S diffTextMarshaler `json:"s"`
		}{"top"}},
		{"嵌套命名字符串", struct {
			S diffNamed `json:"s"`
		}{"x"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want, err := json.Marshal(tc.body)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			got := buildBodyWire(t, tc.body)
			if !bytes.Equal(got, want) {
				t.Errorf("wireBody = %s, want %s", got, want)
			}
		})
	}
}

func TestBuildRequest_L2TimeBodyEncrypted(t *testing.T) {
	cst := time.FixedZone("CST", 8*3600)
	client := newBodyTestClient(t, nil)
	body := fidelityTimeDTO{time.Date(2026, 12, 15, 17, 0, 0, 123000000, cst)}
	draft, err := client.BuildRequest("POST", "/gateway/secure.api", body, Level2,
		WithTimestamp(1755900000000), WithNonce("n-l2-time"))
	if err != nil {
		t.Fatal(err)
	}
	got := decryptL2Plaintext(t, client, draft)
	want := []byte(`{"at":"2026-12-15 17:00:00.123"}`)
	if !bytes.Equal(got, want) {
		t.Errorf("L2 明文 = %q, want %q", got, want)
	}
}

func nestedAny(depth int) any {
	var v any = 0
	for i := 0; i < depth; i++ {
		v = []any{v}
	}
	return v
}

func TestBuildRequest_ExactMaxDepthPasses(t *testing.T) {
	body := nestedAny(1000)
	want, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if got := string(buildBodyWire(t, body)); got != string(want) {
		t.Errorf("wireBody 与 json.Marshal 不一致: 长度 %d vs %d", len(got), len(want))
	}
}

// TestBuildRequest_TimeMapKeyOrder 断言时间键 map 的线上键序由契约文本决定，不随 map 遍历序漂移。
func TestBuildRequest_TimeMapKeyOrder(t *testing.T) {
	cst := time.FixedZone("CST", 8*3600)
	base := time.Date(2026, 12, 15, 17, 0, 0, 0, cst)
	body := map[time.Time]int{
		base.Add(2 * time.Second):             1,
		base:                                  2,
		base.Add(time.Second):                 3,
		base.Add(123000000 * time.Nanosecond): 4,
	}
	const want = `{"2026-12-15 17:00:00":2,"2026-12-15 17:00:00.123":4,"2026-12-15 17:00:01":3,"2026-12-15 17:00:02":1}`
	for i := 0; i < 16; i++ {
		if got := string(buildBodyWire(t, body)); got != want {
			t.Fatalf("第 %d 次 wireBody = %s, want %s", i, got, want)
		}
	}
}

type textKey string

func (k textKey) MarshalText() ([]byte, error) { return []byte(k), nil }

func tkPtr(s string) *textKey {
	k := textKey(s)
	return &k
}

type textInt int

func (textInt) MarshalText() ([]byte, error) { return []byte("t"), nil }

type errKey int

func (errKey) MarshalText() ([]byte, error) { return nil, errors.New("bad key") }

func TestBuildRequest_MapKeyNameCollision(t *testing.T) {
	cst := time.FixedZone("CST", 8*3600)
	ts := time.Date(2026, 12, 15, 17, 0, 0, 123000000, cst)
	t.Run("时间键与 TextMarshaler 键同名拒绝", func(t *testing.T) {
		we := assertEncodingRejected(t, map[any]int{ts: 1, textKey("2026-12-15 17:00:00.123"): 2})
		if !strings.Contains(we.Message, "重复") {
			t.Errorf("Message 应指明重复的键: %q", we.Message)
		}
	})
	t.Run("TextMarshaler 键报错传到配置错误", func(t *testing.T) {
		we := assertEncodingRejected(t, map[errKey]int{1: 1})
		if !strings.Contains(we.Message, "bad key") {
			t.Errorf("Message 应带键编码错误: %q", we.Message)
		}
	})
	t.Run("非时间键同名沿用 encoding/json 行为", func(t *testing.T) {
		body := map[any]int{"a": 1, diffNamed("a"): 2}
		want, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		got := string(buildBodyWire(t, body))
		if len(got) != len(want) || strings.Count(got, `"a":1`) != 1 || strings.Count(got, `"a":2`) != 1 {
			t.Errorf("wireBody = %s, want 与 json.Marshal 同为重复键 %s", got, want)
		}
	})
}

// TestBuildRequest_UnaddressableMarshaler 断言指针接收者的编码方法只在可寻址的值上生效；
// 方法未生效时 encoding/json 逐字段编码，其中的时间按契约形态输出。
func TestBuildRequest_UnaddressableMarshaler(t *testing.T) {
	cst := time.FixedZone("CST", 8*3600)
	ts := time.Date(2026, 12, 15, 17, 0, 0, 123000000, cst)
	const formatted = `"2026-12-15 17:00:00.123"`
	cases := []struct {
		name string
		body any
		want string
	}{
		{"顶层值：逐字段编码", escapePtrJSON{ts}, `{"T":` + formatted + `}`},
		{"map 值：逐字段编码", struct {
			M map[string]escapePtrJSON `json:"m"`
		}{map[string]escapePtrJSON{"a": {ts}}}, `{"m":{"a":{"T":` + formatted + `}}}`},
		{"接口内：逐字段编码", struct {
			Any any `json:"any"`
		}{escapePtrJSON{ts}}, `{"any":{"T":` + formatted + `}}`},
		{"slice 元素：调用方法", []escapePtrJSON{{ts}}, `["ptr"]`},
		{"数组元素：逐字段编码", [1]escapePtrJSON{{ts}}, `[{"T":` + formatted + `}]`},
		{"值类型字段：逐字段编码", struct {
			P escapePtrJSON `json:"p"`
		}{escapePtrJSON{ts}}, `{"p":{"T":` + formatted + `}}`},
		{"指针结构体的数组元素：调用方法", &struct {
			A [1]escapePtrJSON `json:"a"`
		}{[1]escapePtrJSON{{ts}}}, `{"a":["ptr"]}`},
		{"指针结构体的值类型字段：调用方法", &struct {
			P escapePtrJSON `json:"p"`
		}{escapePtrJSON{ts}}, `{"p":"ptr"}`},
		{"顶层指针：调用方法", &escapePtrJSON{ts}, `"ptr"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(buildBodyWire(t, tc.body)); got != tc.want {
				t.Errorf("wireBody = %s, want %s", got, tc.want)
			}
		})
	}
}

type zeroableWindow struct {
	Start time.Time `json:"start"`
	Open  bool      `json:"open"`
}

func (w zeroableWindow) IsZero() bool { return w.Start.IsZero() && !w.Open }

type zeroableWindowPtr struct {
	Start time.Time `json:"start"`
}

func (w *zeroableWindowPtr) IsZero() bool { return w == nil || w.Start.IsZero() }

type isZeroable interface {
	IsZero() bool
}

// TestBuildRequest_OmitZeroFields 断言 omitzero 零值字段按 encoding/json 的四种判定省略，
// 不被占位时刻替换。
func TestBuildRequest_OmitZeroFields(t *testing.T) {
	cst := time.FixedZone("CST", 8*3600)
	ts := time.Date(2026, 12, 15, 17, 0, 0, 123000000, cst)
	const formatted = `"2026-12-15 17:00:00.123"`
	cases := []struct {
		name string
		body any
		want string
	}{
		{"零时间省略", struct {
			At time.Time `json:"at,omitzero"`
		}{}, `{}`},
		{"非零时间改写", struct {
			At time.Time `json:"at,omitzero"`
		}{ts}, `{"at":` + formatted + `}`},
		{"nil 指针省略", struct {
			At *time.Time `json:"at,omitzero"`
		}{}, `{}`},
		{"非零指针改写", struct {
			At *time.Time `json:"at,omitzero"`
		}{&ts}, `{"at":` + formatted + `}`},
		{"omitzerox 不是 omitzero", struct {
			At time.Time `json:"at,omitzerox"`
		}{}, `{"at":"0001-01-01 08:00:00"}`},
		{"值接收 IsZero：零值省略", struct {
			W zeroableWindow `json:"w,omitzero"`
		}{}, `{}`},
		{"值接收 IsZero：非零改写", struct {
			W zeroableWindow `json:"w,omitzero"`
		}{zeroableWindow{Start: ts, Open: true}}, `{"w":{"start":` + formatted + `,"open":true}}`},
		{"指针接收 IsZero：nil 省略", struct {
			W *zeroableWindowPtr `json:"w,omitzero"`
		}{}, `{}`},
		{"指针接收 IsZero：非零改写", struct {
			W *zeroableWindowPtr `json:"w,omitzero"`
		}{&zeroableWindowPtr{Start: ts}}, `{"w":{"start":` + formatted + `}}`},
		{"any 字段不按动态值判零", struct {
			W any `json:"w,omitzero"`
		}{zeroableWindow{}}, `{"w":{"start":"0001-01-01 08:00:00","open":false}}`},
		{"any 字段持 nil 指针不省略", struct {
			W any `json:"w,omitzero"`
		}{(*zeroableWindowPtr)(nil)}, `{"w":null}`},
		{"声明 IsZero 的接口：零值省略", struct {
			W isZeroable `json:"w,omitzero"`
		}{zeroableWindow{}}, `{}`},
		{"声明 IsZero 的接口：nil 指针省略", struct {
			W isZeroable `json:"w,omitzero"`
		}{(*zeroableWindowPtr)(nil)}, `{}`},
		{"声明 IsZero 的接口：非零改写", struct {
			W isZeroable `json:"w,omitzero"`
		}{zeroableWindow{Start: ts, Open: true}}, `{"w":{"start":` + formatted + `,"open":true}}`},
		{"接口 nil 省略", struct {
			W any `json:"w,omitzero"`
		}{nil}, `{}`},
		{"反射零值：零结构体省略", struct {
			W fidelityTimeDTO `json:"w,omitzero"`
		}{}, `{}`},
		{"指针接收 IsZero 的值字段：零值省略", struct {
			W zeroableWindowPtr `json:"w,omitzero"`
		}{}, `{}`},
		{"指针接收 IsZero 的值字段：非零改写", struct {
			W zeroableWindowPtr `json:"w,omitzero"`
		}{zeroableWindowPtr{Start: ts}}, `{"w":{"start":` + formatted + `}}`},
		{"反射零值：零 map 与零 slice 省略", struct {
			M map[string]time.Time `json:"m,omitzero"`
			S []time.Time          `json:"s,omitzero"`
		}{}, `{}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(buildBodyWire(t, tc.body)); got != tc.want {
				t.Errorf("wireBody = %s, want %s", got, tc.want)
			}
		})
	}
}

func wrapNested(v any, depth int) any {
	for i := 0; i < depth; i++ {
		v = []any{v}
	}
	return v
}

type ptrInner struct {
	At time.Time `json:"at"`
}

// TestBuildRequest_PointerFieldCopyOnWrite 断言经指针字段改写时间时复制被指向的值，调用方数据保持原样。
func TestBuildRequest_PointerFieldCopyOnWrite(t *testing.T) {
	cst := time.FixedZone("CST", 8*3600)
	ts := time.Date(2026, 12, 15, 17, 0, 0, 123000000, cst)
	inner := &ptrInner{At: ts}
	body := struct {
		Inner *ptrInner `json:"inner"`
	}{inner}
	if got := string(buildBodyWire(t, body)); got != `{"inner":{"at":"2026-12-15 17:00:00.123"}}` {
		t.Errorf("wireBody = %s, want 契约时间", got)
	}
	orig, err := json.Marshal(inner)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if string(orig) != `{"at":"2026-12-15T17:00:00.123+08:00"}` || !inner.At.Equal(ts) {
		t.Errorf("调用方数据被改写: %s", orig)
	}
}

type countMarshaler struct{ calls *int }

func (c countMarshaler) MarshalJSON() ([]byte, error) {
	*c.calls++
	return []byte(`"m"`), nil
}

// TestBuildRequest_UnchangedBodyMarshalsOnce 断言无改写的 body 只经一次 encoding/json，
// 各容器在子树未改写时不得上报改写。
func TestBuildRequest_UnchangedBodyMarshalsOnce(t *testing.T) {
	calls := 0
	n := 7
	body := struct {
		M      countMarshaler         `json:"m"`
		P      *int                   `json:"p"`
		S      []int                  `json:"s"`
		E      []int                  `json:"e"`
		A      [1]int                 `json:"a"`
		Map    map[string]*int        `json:"map"`
		Any    any                    `json:"any"`
		Num    json.Number            `json:"num"`
		Inner  diffInner              `json:"inner"`
		Nested []map[string]diffInner `json:"nested"`
	}{M: countMarshaler{&calls}, P: &n, S: []int{1}, Map: map[string]*int{"a": &n}, Any: diffInner{F: 1},
		Num: "1.10", Nested: []map[string]diffInner{{"k": {F: 1}}}}
	if got := string(buildBodyWire(t, body)); strings.Count(got, `:"m"`) != 1 {
		t.Errorf("wireBody = %s", got)
	}
	if calls != 1 {
		t.Errorf("MarshalJSON 调用次数 = %d, want 1", calls)
	}
	for _, b := range []any{
		&body, []any{body, &n, nil, 1.5, "s"}, map[string]any{"k": body, "p": &n},
	} {
		calls = 0
		buildBodyWire(t, b)
		if calls != 1 {
			t.Errorf("%T: MarshalJSON 调用次数 = %d, want 1", b, calls)
		}
	}
}

func TestBuildRequest_MaxYearPasses(t *testing.T) {
	body := fidelityTimeDTO{time.Date(9999, 12, 31, 15, 59, 59, 0, time.UTC)}
	if got, want := string(buildBodyWire(t, body)), `{"at":"9999-12-31 23:59:59"}`; got != want {
		t.Errorf("wireBody = %s, want %s", got, want)
	}
}

type hiddenFirst struct {
	hidden int
	At     time.Time `json:"at"`
}

type ptrEsc struct {
	*ptrEmbeddedBase
}

func (*ptrEsc) MarshalJSON() ([]byte, error) { return []byte(`"esc"`), nil }

type escHolder struct {
	P ptrEsc `json:"p"`
}

type hiddenEsc struct {
	escHolder
}

func TestBuildRequest_EncodingErrorPositions(t *testing.T) {
	bad := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		body any
		want string
	}{
		{"嵌套结构体", nestedTimeDTO{fidelityTimeDTO{bad}}, "位置 .Inner.At）"},
		{"slice 元素", []fidelityTimeDTO{{bad}}, "位置 [0].At）"},
		{"map 值", map[string]fidelityTimeDTO{"k": {bad}}, "位置 [k].At）"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			we := assertEncodingRejected(t, tc.body)
			if !strings.Contains(we.Message, tc.want) {
				t.Errorf("Message 应含 %q: %q", tc.want, we.Message)
			}
		})
	}
}

type firstFailMarshaler struct{ calls *int }

func (f firstFailMarshaler) MarshalJSON() ([]byte, error) {
	*f.calls++
	if *f.calls == 1 {
		return nil, errors.New("first call fails")
	}
	return []byte(`"ok"`), nil
}

// TestBuildRequest_MarkedBodyEncodeFailureIsError 断言改写后的 body 编码失败必须报错，不得带着空 body 继续。
func TestBuildRequest_MarkedBodyEncodeFailureIsError(t *testing.T) {
	calls, transportCalls := 0, 0
	transport := TransportFunc(func(RequestDraft) (TransportResponse, error) {
		transportCalls++
		return TransportResponse{}, nil
	})
	client := newBodyTestClient(t, transport)
	body := struct {
		At time.Time          `json:"at"`
		F  firstFailMarshaler `json:"f"`
	}{time.Date(2026, 12, 15, 17, 0, 0, 0, time.FixedZone("CST", 8*3600)), firstFailMarshaler{&calls}}
	draft, err := client.BuildRequest("POST", "/gateway/x", body, Level0, WithNonce("n-first-fail"))
	requireEncodingError(t, err)
	if draft.Method != "" || draft.WireBody != nil || transportCalls != 0 {
		t.Errorf("编码失败不得产生草稿或发起 IO: %+v calls=%d", draft, transportCalls)
	}
}

// TestBuildRequest_SliceCopyOnWrite 断言改写 slice 元素不触碰调用方的切片。
func TestBuildRequest_SliceCopyOnWrite(t *testing.T) {
	ts := time.Date(2026, 12, 15, 17, 0, 0, 123000000, time.FixedZone("CST", 8*3600))
	body := []time.Time{ts}
	if got, want := string(buildBodyWire(t, body)), `["2026-12-15 17:00:00.123"]`; got != want {
		t.Errorf("wireBody = %s, want %s", got, want)
	}
	after, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != `["2026-12-15T17:00:00.123+08:00"]` {
		t.Errorf("调用方 slice 被改写: %s", after)
	}
}

type hiddenMeta struct {
	At     time.Time
	Amount json.Number
}

type hiddenMetaSelf struct {
	S *hiddenMetaSelf
}

type hiddenMetaDeep struct {
	V any
}

// TestBuildRequest_UnexportedNonAnonFieldsSkipped 断言未导出非匿名字段不进入遍历：
// 不 panic、不对不可见内容报配置类错误，输出与 encoding/json 一致。
func TestBuildRequest_UnexportedNonAnonFieldsSkipped(t *testing.T) {
	cst := time.FixedZone("CST", 8*3600)
	self := &hiddenMetaSelf{}
	self.S = self
	cases := []struct {
		name string
		body any
	}{
		{"时间字段", struct{ m hiddenMeta }{hiddenMeta{At: time.Date(2026, 12, 15, 17, 0, 0, 123000000, cst)}}},
		{"年份 0", struct{ m hiddenMeta }{hiddenMeta{At: time.Date(0, 12, 15, 17, 0, 0, 0, cst)}}},
		{"超长指数 json.Number", struct{ m hiddenMeta }{hiddenMeta{Amount: json.Number("1e1000000")}}},
		{"环", struct{ m *hiddenMetaSelf }{self}},
		{"深嵌套", struct{ m hiddenMetaDeep }{hiddenMetaDeep{V: nestedAny(1001)}}},
		{"带导出字段的 DTO", struct {
			m    hiddenMeta
			Name string `json:"name"`
		}{hiddenMeta{At: time.Date(0, 1, 1, 0, 0, 0, 0, cst)}, "n"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want, err := json.Marshal(tc.body)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			if got := string(buildBodyWire(t, tc.body)); got != string(want) {
				t.Errorf("wireBody = %s, want %s", got, want)
			}
		})
	}
}

// TestBuildRequest_EmptySubSliceIsNotCycle 断言空切片别名不参与环判定，长度非零的子切片仍判环。
func TestBuildRequest_EmptySubSliceIsNotCycle(t *testing.T) {
	s := make([]any, 1)
	s[0] = s[:0]
	if got, want := string(buildBodyWire(t, s)), `[[]]`; got != want {
		t.Errorf("wireBody = %s, want %s", got, want)
	}
	s3 := make([]any, 2)
	s3[0] = s3[:0]
	s3[1] = 2
	if got, want := string(buildBodyWire(t, s3)), `[[],2]`; got != want {
		t.Errorf("wireBody = %s, want %s", got, want)
	}
	ts := time.Date(2026, 12, 15, 17, 0, 0, 0, time.FixedZone("CST", 8*3600))
	s4 := make([]any, 2)
	s4[0] = s4[:0]
	s4[1] = ts
	if got, want := string(buildBodyWire(t, s4)), `[[],"2026-12-15 17:00:00"]`; got != want {
		t.Errorf("wireBody = %s, want %s", got, want)
	}
	t.Run("长度非零的子切片仍判环", func(t *testing.T) {
		s2 := make([]any, 2)
		s2[0] = s2[:1]
		we := assertEncodingRejected(t, s2)
		if !strings.Contains(we.Message, "循环引用") {
			t.Errorf("Message 应指明循环引用: %q", we.Message)
		}
	})
}

func TestBodyTokenAt(t *testing.T) {
	cases := []struct {
		name  string
		raw   string
		start int
		want  string
		ok    bool
	}{
		{"标记在开头", "9000-01-01T00:00:00.1", 0, "", false},
		{"前引号缺失", `x9000-01-01T00:00:00.1"`, 1, "", false},
		{"缺少后引号", `"9000-01-01T00:00:00.1`, 1, "", false},
		{"前引号被转义", `\"9000-01-01T00:00:00.1"`, 2, "", false},
		{"前引号前偶数反斜杠", `\\"9000-01-01T00:00:00.1"`, 3, `"9000-01-01T00:00:00.1"`, true},
		{"完整 token", `"9000-01-01T00:00:00.1"`, 1, `"9000-01-01T00:00:00.1"`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := bodyTokenAt([]byte(tc.raw), tc.start)
			if got != tc.want || ok != tc.ok {
				t.Errorf("bodyTokenAt(%q, %d) = (%q, %v), want (%q, %v)", tc.raw, tc.start, got, ok, tc.want, tc.ok)
			}
		})
	}
}
