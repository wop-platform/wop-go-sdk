package wop

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// verifyAccessHeadersSignature 回环验签：按 signedHeaders 重建 canonical，用商户公钥验签。
func verifyAccessHeadersSignature(t *testing.T, client *Client, draft RequestDraft, pubB64 string) {
	t.Helper()
	parsed, err := ParseSignHeader(draft.Headers[HeaderSign])
	if err != nil {
		t.Fatalf("解析签名头失败: %v", err)
	}
	pub := &pubKey{}
	if pub.rsa, err = parseRSAPublicKey(pubB64); err != nil {
		t.Fatalf("解析商户公钥失败: %v", err)
	}
	signedMap := map[string]string{}
	for _, h := range parsed.signedHeaders {
		signedMap[h] = draft.Headers[h]
	}
	canonical := CanonicalRequest(parsed.authString(), draft.Method, draft.Path, "",
		CanonicalHeaders(signedMap))
	if err := verifyMessage(client.suite, pub, []byte(canonical), parsed.signature); err != nil {
		t.Fatalf("访问模式/版本号头入签后回环验签失败: %v", err)
	}
}

// TestAccessHeadersSigned 设置后必须写入请求头，且在 signedHeaders 中入签。
func TestAccessHeadersSigned(t *testing.T) {
	v := loadGoldenVectors(t)
	client, err := NewClient(testConfig(t, "WOP-RSA3072-SHA256"))
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		body []byte
		lvl  Level
		want []string
	}{
		{
			name: "L0 有 body",
			body: []byte(`{"k":1}`),
			lvl:  Level0,
			want: []string{HeaderAccessMode, HeaderAPIVersion, HeaderAppKey, HeaderContentDigest, HeaderNonce, HeaderTimestamp},
		},
		{
			name: "L0 无 body",
			body: nil,
			lvl:  Level0,
			want: []string{HeaderAccessMode, HeaderAPIVersion, HeaderAppKey, HeaderNonce, HeaderTimestamp},
		},
		{
			name: "L2 信封",
			body: []byte(`{"amount":1}`),
			lvl:  Level2,
			want: []string{HeaderAccessMode, HeaderAPIVersion, HeaderAppKey, HeaderContentDigest, HeaderEncrypt, HeaderNonce, HeaderTimestamp},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			draft, err := client.BuildRequest("POST", "/p", tc.body, tc.lvl,
				WithTimestamp(1755900000000), WithNonce("n"), WithRequestID("req-001"),
				WithAccessMode(AccessModePreview), WithAPIVersion(2))
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			if got := draft.Headers[HeaderAccessMode]; got != AccessModePreview {
				t.Fatalf("%s = %q, want %q", HeaderAccessMode, got, AccessModePreview)
			}
			if got := draft.Headers[HeaderAPIVersion]; got != "2" {
				t.Fatalf("%s = %q, want 2", HeaderAPIVersion, got)
			}
			parsed, err := ParseSignHeader(draft.Headers[HeaderSign])
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(parsed.signedHeaders, tc.want) {
				t.Fatalf("signedHeaders = %v, want %v", parsed.signedHeaders, tc.want)
			}
			for _, h := range parsed.signedHeaders {
				if h == HeaderRequestId {
					t.Fatalf("x-wop-request-id 不得进入 signedHeaders")
				}
			}
			verifyAccessHeadersSignature(t, client, draft, v.Keys.RSA3072.PublicSpkiB64)
		})
	}
}

// TestAccessHeadersTrim 访问模式 trim 后大小写敏感匹配。
func TestAccessHeadersTrim(t *testing.T) {
	client, err := NewClient(testConfig(t, "WOP-RSA3072-SHA256"))
	if err != nil {
		t.Fatal(err)
	}
	draft, err := client.BuildRequest("GET", "/p", nil, Level0,
		WithTimestamp(1), WithNonce("n"), WithAccessMode("  preview  "), WithAPIVersion(2))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if got := draft.Headers[HeaderAccessMode]; got != AccessModePreview {
		t.Fatalf("%s = %q, want preview（trim 后）", HeaderAccessMode, got)
	}
	if got := draft.Headers[HeaderAPIVersion]; got != "2" {
		t.Fatalf("%s = %q, want 2", HeaderAPIVersion, got)
	}
}

// TestAccessHeadersAbsentZeroRegression 不传/空白 = 头缺席，头集合与旧行为一致。
func TestAccessHeadersAbsentZeroRegression(t *testing.T) {
	client, err := NewClient(testConfig(t, "WOP-RSA3072-SHA256"))
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"k":1}`)
	baseline, err := client.BuildRequest("POST", "/p", body, Level0,
		WithTimestamp(1), WithNonce("n"), WithRequestID("req-001"))
	if err != nil {
		t.Fatalf("baseline: %v", err)
	}
	for _, blank := range []string{"", "   "} {
		draft, err := client.BuildRequest("POST", "/p", body, Level0,
			WithTimestamp(1), WithNonce("n"), WithRequestID("req-001"), WithAccessMode(blank))
		if err != nil {
			t.Fatalf("blank %q: %v", blank, err)
		}
		if _, has := draft.Headers[HeaderAccessMode]; has {
			t.Fatalf("blank %q: 访问模式头应缺席", blank)
		}
		if _, has := draft.Headers[HeaderAPIVersion]; has {
			t.Fatalf("blank %q: 版本号头应缺席", blank)
		}
		if !reflect.DeepEqual(baseline.Headers, draft.Headers) {
			t.Fatalf("blank %q: 头集合与旧行为不一致\n got %v\nwant %v", blank, draft.Headers, baseline.Headers)
		}
	}
}

// TestAccessHeadersValidation 非法模式/版本即拒；preview 必须携带版本号。
func TestAccessHeadersValidation(t *testing.T) {
	client, err := NewClient(testConfig(t, "WOP-RSA3072-SHA256"))
	if err != nil {
		t.Fatal(err)
	}
	build := func(opts ...RequestOption) (RequestDraft, error) {
		base := []RequestOption{WithTimestamp(1), WithNonce("n")}
		return client.BuildRequest("GET", "/p", nil, Level0, append(base, opts...)...)
	}

	t.Run("preview缺版本拒绝", func(t *testing.T) {
		_, err := build(WithAccessMode(AccessModePreview))
		if err == nil || !strings.Contains(err.Error(), "preview") || !strings.Contains(err.Error(), "apiVersion") {
			t.Fatalf("preview 缺版本应拒绝且消息含 preview/apiVersion, got %v", err)
		}
		if we, ok := err.(*Error); !ok || we.Code != CodeConfiguration {
			t.Errorf("err = %v, want configuration", err)
		}
	})

	t.Run("非法模式拒绝", func(t *testing.T) {
		for _, bad := range []string{"Preview", "PUBLIC", "public", "internal", "previewx", "pub lic", "publicx"} {
			_, err := build(WithAccessMode(bad), WithAPIVersion(1))
			if err == nil {
				t.Fatalf("accessMode %q 应拒绝", bad)
			}
			we, ok := err.(*Error)
			if !ok || we.Code != CodeConfiguration {
				t.Errorf("accessMode %q: err = %v, want configuration", bad, err)
			}
			if !strings.Contains(err.Error(), "仅接受 preview") {
				t.Errorf("accessMode %q: 消息须含「仅接受 preview」，got %q", bad, err.Error())
			}
		}
	})

	t.Run("非法版本拒绝", func(t *testing.T) {
		for _, bad := range []int{0, -1, -100} {
			_, err := build(WithAPIVersion(bad))
			if err == nil || !strings.Contains(err.Error(), "正整数") {
				t.Errorf("apiVersion %d 应拒绝且消息含「正整数」, got %v", bad, err)
			}
			if we, ok := err.(*Error); !ok || we.Code != CodeConfiguration {
				t.Errorf("apiVersion %d: err = %v, want configuration", bad, err)
			}
		}
	})

	t.Run("public拒绝", func(t *testing.T) {
		_, err := build(WithAccessMode("public"))
		if err == nil {
			t.Fatal("public 应拒绝（商户流量由网关分流规则控制）")
		}
		if we, ok := err.(*Error); !ok || we.Code != CodeConfiguration {
			t.Errorf("err = %v, want configuration", err)
		}
		if !strings.Contains(err.Error(), "网关分流规则") {
			t.Errorf("public 拒绝消息须含「网关分流规则」，got %q", err.Error())
		}
	})

	t.Run("版本可单独设置", func(t *testing.T) {
		d, err := build(WithAPIVersion(7))
		if err != nil {
			t.Fatalf("单独设置版本应通过: %v", err)
		}
		if got := d.Headers[HeaderAPIVersion]; got != "7" {
			t.Fatalf("%s = %q, want 7", HeaderAPIVersion, got)
		}
		if _, has := d.Headers[HeaderAccessMode]; has {
			t.Fatal("未设置 AccessMode 时不应发送访问模式头")
		}
	})

	t.Run("public带版本仍拒绝", func(t *testing.T) {
		_, err := build(WithAccessMode("public"), WithAPIVersion(1))
		if err == nil {
			t.Fatal("public 即使带版本也应拒绝")
		}
		if we, ok := err.(*Error); !ok || we.Code != CodeConfiguration {
			t.Errorf("err = %v, want configuration", err)
		}
	})
}

// TestAccessHeadersExecutePassthrough Execute/Do 透传：选项经一站式调用进入签名头。
func TestAccessHeadersExecutePassthrough(t *testing.T) {
	var captured RequestDraft
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.Transport = TransportFunc(func(d RequestDraft) (TransportResponse, error) {
		captured = d
		return TransportResponse{StatusCode: http.StatusOK, Headers: http.Header{}, Body: nil}, nil
	})
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// 空响应必验签失败，但请求已构造并发送——只断言捕获的 draft。
	_, err = client.Execute("POST", "/p", []byte(`{}`), Level0,
		WithTimestamp(1), WithNonce("n"), WithRequestID("req-001"),
		WithAccessMode(AccessModePreview), WithAPIVersion(3))
	if err == nil {
		t.Fatal("空响应应返回验签错误")
	}
	if got := captured.Headers[HeaderAccessMode]; got != AccessModePreview {
		t.Fatalf("%s = %q, want preview", HeaderAccessMode, got)
	}
	if got := captured.Headers[HeaderAPIVersion]; got != "3" {
		t.Fatalf("%s = %q, want 3", HeaderAPIVersion, got)
	}
	parsed, err := ParseSignHeader(captured.Headers[HeaderSign])
	if err != nil {
		t.Fatal(err)
	}
	signed := map[string]bool{}
	for _, h := range parsed.signedHeaders {
		signed[h] = true
	}
	if !signed[HeaderAccessMode] || !signed[HeaderAPIVersion] {
		t.Fatalf("Execute 路径访问模式/版本号头未全部入签: %v", parsed.signedHeaders)
	}
}
