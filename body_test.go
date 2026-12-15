package wop

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// bodyDTO 带 json tag 的请求对象（DTO 传参用例）。
type bodyDTO struct {
	OrderNo string   `json:"orderNo"`
	Items   []string `json:"items"`
}

type namedStr string
type namedRaw []byte

func newBodyTestClient(t *testing.T, tr Transport) *Client {
	t.Helper()
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.Transport = tr
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestBuildRequest_BodyForms(t *testing.T) {
	client := newBodyTestClient(t, nil)
	dto := bodyDTO{OrderNo: "A001", Items: []string{"x", "y"}}
	dtoJSON, err := json.Marshal(dto)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		body    any
		want    []byte
		hasBody bool
	}{
		{"nil", nil, nil, false},
		{"空 []byte", []byte{}, []byte{}, false},
		{"空 string", "", []byte{}, false},
		{"[]byte 原文", []byte(`{"waybillNo":"W1"}`), []byte(`{"waybillNo":"W1"}`), true},
		{"string 原文", `{"waybillNo":"W1"}`, []byte(`{"waybillNo":"W1"}`), true},
		{"string 不包 JSON 引号", "plain text", []byte("plain text"), true},
		{"struct DTO", dto, dtoJSON, true},
		{"map DTO", map[string]string{"orderNo": "A001"}, []byte(`{"orderNo":"A001"}`), true},
		{"slice DTO", []string{"a", "b"}, []byte(`["a","b"]`), true},
		{"命名 string 原文", namedStr("plain named"), []byte("plain named"), true},
		{"空命名 string", namedStr(""), []byte{}, false},
		{"命名 []byte 原文", namedRaw(`{"k":1}`), []byte(`{"k":1}`), true},
		{"typed nil 指针", (*bodyDTO)(nil), nil, false},
		{"nil map", map[string]string(nil), nil, false},
		{"nil slice", []string(nil), nil, false},
		{"非 nil 指针 DTO", &dto, dtoJSON, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			draft, err := client.BuildRequest("POST", "/gateway/x", tc.body, Level0,
				WithTimestamp(1755900000000), WithNonce("n-body"))
			if err != nil {
				t.Fatalf("BuildRequest: %v", err)
			}
			if !bytes.Equal(draft.WireBody, tc.want) {
				t.Errorf("wireBody = %q, want %q", draft.WireBody, tc.want)
			}
			digest, hasDigest := draft.Headers[HeaderContentDigest]
			if !tc.hasBody {
				if hasDigest {
					t.Error("无 body 不应携带 x-wop-content-digest（D2）")
				}
				return
			}
			wantDigest := fmt.Sprintf("sha-256 %x", sha256.Sum256(tc.want))
			if !hasDigest {
				t.Fatal("有 body 必须携带 x-wop-content-digest（I1）")
			}
			if digest != wantDigest {
				t.Errorf("digest = %q, want %q", digest, wantDigest)
			}
		})
	}
}

func TestBuildRequest_DTOJSONRoundTrip(t *testing.T) {
	client := newBodyTestClient(t, nil)
	cases := []struct {
		name string
		body any
	}{
		{"struct", bodyDTO{OrderNo: "A001", Items: []string{"x", "y"}}},
		{"map", map[string]string{"orderNo": "A001"}},
		{"slice", []string{"a", "b"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			draft, err := client.BuildRequest("POST", "/gateway/x", tc.body, Level0,
				WithTimestamp(1755900000000), WithNonce("n-roundtrip"))
			if err != nil {
				t.Fatalf("BuildRequest: %v", err)
			}
			got := reflect.New(reflect.TypeOf(tc.body))
			if err := json.Unmarshal(draft.WireBody, got.Interface()); err != nil {
				t.Fatalf("wireBody 不是合法 JSON: %v", err)
			}
			if !reflect.DeepEqual(got.Elem().Interface(), tc.body) {
				t.Errorf("解码结果 = %#v, want %#v", got.Elem().Interface(), tc.body)
			}
		})
	}
}

func TestBuildRequest_UnserializableBodyIsLocalError(t *testing.T) {
	calls := 0
	transport := TransportFunc(func(RequestDraft) (TransportResponse, error) {
		calls++
		return TransportResponse{}, nil
	})
	client := newBodyTestClient(t, transport)
	bad := make(chan int)

	draft, err := client.BuildRequest("POST", "/gateway/x", bad, Level0, WithNonce("n-bad"))
	assertBodyEncodeError(t, err)
	if draft.Method != "" || draft.Path != "" || draft.Headers != nil || draft.WireBody != nil {
		t.Errorf("编码失败不得产生请求草稿: %+v", draft)
	}

	if _, _, err := client.Do("POST", "/gateway/x", bad, Level0, WithNonce("n-bad")); err == nil {
		t.Fatal("Do 应返回编码错误")
	} else {
		assertBodyEncodeError(t, err)
	}
	if _, err := client.Execute("POST", "/gateway/x", bad, Level0, WithNonce("n-bad")); err == nil {
		t.Fatal("Execute 应返回编码错误")
	} else {
		assertBodyEncodeError(t, err)
	}
	if calls != 0 {
		t.Errorf("编码失败不得触网，transport 调用 %d 次", calls)
	}
}

func assertBodyEncodeError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("应返回配置类错误")
	}
	we, ok := err.(*Error)
	if !ok {
		t.Fatalf("错误类型 = %T, want *Error", err)
	}
	if we.Code != CodeConfiguration {
		t.Errorf("Code = %q, want %q", we.Code, CodeConfiguration)
	}
	if !strings.Contains(we.Message, "JSON") {
		t.Errorf("Message 应点名编码失败原因: %q", we.Message)
	}
}

func TestBuildRequest_L2DTO(t *testing.T) {
	client := newBodyTestClient(t, nil)
	dto := bodyDTO{OrderNo: "A001", Items: []string{"x"}}
	want, err := json.Marshal(dto)
	if err != nil {
		t.Fatal(err)
	}

	draft, err := client.BuildRequest("POST", "/gateway/secure.api", dto, Level2,
		WithTimestamp(1755900000000), WithNonce("n-l2-dto"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(draft.WireBody, want) {
		t.Fatal("L2 wire body 泄漏 DTO 明文")
	}

	got := decryptL2Plaintext(t, client, draft)
	if !bytes.Equal(got, want) {
		t.Errorf("L2 明文 = %q, want JSON 字节 %q", got, want)
	}
}

func TestBuildRequest_L2TypedNilPointer(t *testing.T) {
	client := newBodyTestClient(t, nil)
	var p *bodyDTO
	draft, err := client.BuildRequest("POST", "/gateway/secure.api", p, Level2,
		WithTimestamp(1755900000000), WithNonce("n-l2-typed-nil"))
	assertL2EmptyBodyError(t, draft, err)

	draft, err = client.BuildRequest("POST", "/gateway/secure.api", []byte{}, Level2,
		WithTimestamp(1755900000000), WithNonce("n-l2-empty-bytes"))
	assertL2EmptyBodyError(t, draft, err)

	draft, err = client.BuildRequest("POST", "/gateway/secure.api", "", Level2,
		WithTimestamp(1755900000000), WithNonce("n-l2-empty-string"))
	assertL2EmptyBodyError(t, draft, err)
}

func assertL2EmptyBodyError(t *testing.T, draft RequestDraft, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("L2 空 body 应构造即拒")
	}
	we, ok := err.(*Error)
	if !ok {
		t.Fatalf("错误类型 = %T, want *Error", err)
	}
	if we.Code != CodeConfiguration {
		t.Errorf("Code = %q, want %q", we.Code, CodeConfiguration)
	}
	if !strings.Contains(we.Message, "L2 加密需要非空 body") {
		t.Errorf("Message = %q, want 含「L2 加密需要非空 body」", we.Message)
	}
	if draft.Method != "" || draft.Path != "" || draft.Headers != nil || draft.WireBody != nil {
		t.Errorf("L2 空 body 拒绝不得产生请求草稿: %+v", draft)
	}
}

func decryptL2Plaintext(t *testing.T, client *Client, draft RequestDraft) []byte {
	t.Helper()
	v := loadGoldenVectors(t)
	_, dekB64u, err := parseEncryptHeader(draft.Headers[HeaderEncrypt])
	if err != nil {
		t.Fatal(err)
	}
	platformPriv := &privKey{}
	if platformPriv.rsa, err = parseRSAPrivateKey(v.Keys.RSA3072.PrivatePkcs8B64); err != nil {
		t.Fatal(err)
	}
	payloadPlain, err := unwrapDEKPayload(client.suite, platformPriv, dekB64u)
	if err != nil {
		t.Fatalf("平台解包 DEK: %v", err)
	}
	payload, err := parseDekPayload(string(payloadPlain))
	if err != nil {
		t.Fatal(err)
	}
	cipherB64u, err := extractEncryptedBody(draft.WireBody)
	if err != nil {
		t.Fatal(err)
	}
	got, err := openMessage(client.suite, mustDecodeB64u(t, cipherB64u), payload.key, payload.iv)
	if err != nil {
		t.Fatalf("L2 回环解密: %v", err)
	}
	return got
}
