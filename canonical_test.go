package wop

import "testing"

// F2：规范标头 = 名称 lowercase+Trimall+urlencode，值 Trimall+urlencode，
// ASCII 升序，'\n' 连接，尾行不加 '\n'（与网关 CanonicalRequestBuilder 对齐）。
func TestCanonicalHeaders(t *testing.T) {
	got := CanonicalHeaders(map[string]string{
		"X-Wop-Nonce":  "abc def",
		"x-wop-appkey": "  key1  ",
	})
	want := "x-wop-appkey:key1\nx-wop-nonce:abc%20def"
	if got != want {
		t.Fatalf("CanonicalHeaders = %q, want %q", got, want)
	}

	if got := CanonicalHeaders(nil); got != "" {
		t.Errorf("nil map → %q, want empty", got)
	}

	// 值含 '+'：canonical 用 %2B（非表单 '+'）
	got = CanonicalHeaders(map[string]string{"a": "1+2"})
	if got != "a:1%2B2" {
		t.Errorf("plus handling: %q", got)
	}

	// 重复名称折叠为单行：原始名称 ASCII 升序折叠，后者覆盖（"a" > "A" → 值 2）
	got = CanonicalHeaders(map[string]string{"A": "1", "a": "2"})
	if got != "a:2" {
		t.Errorf("case fold 应折叠为单行且定序: %q, want %q", got, "a:2")
	}
}

// 大小写碰撞折叠取值定序：按原始名称 ASCII 升序折叠，后者覆盖（同输入同输出）。
func TestCanonicalHeaders_CaseCollisionDeterministic(t *testing.T) {
	in := map[string]string{"X-A": "1", "x-a": "2"}
	const want = "x-a:2"
	for i := range 1000 {
		if got := CanonicalHeaders(in); got != want {
			t.Fatalf("call %d: CanonicalHeaders = %q, want %q（确定性）", i, got, want)
		}
	}
}

// F2：canonicalRequest = 5 段 '\n' 连接；POST 的 canonicalQueryString
// 为空串但分隔空行不可省略。
func TestCanonicalRequest(t *testing.T) {
	hdrs := CanonicalHeaders(map[string]string{"x-wop-nonce": "n1"})
	got := CanonicalRequest("v1/1800", "post", "/gateway/logistics.order.query", "", hdrs)
	want := "v1/1800\nPOST\n/gateway/logistics.order.query\n\nx-wop-nonce:n1"
	if got != want {
		t.Fatalf("CanonicalRequest = %q, want %q", got, want)
	}

	// 空段（无已签名头）时空行仍在
	got = CanonicalRequest("v1/1800", "GET", "/p", "", "")
	if got != "v1/1800\nGET\n/p\n\n" {
		t.Errorf("empty headers: %q", got)
	}

	// method 统一大写（先 trim）
	got = CanonicalRequest("v1/1", "  delete ", "/p", "", "")
	if want := "v1/1\nDELETE\n/p\n\n"; got != want {
		t.Errorf("method normalize: %q, want %q", got, want)
	}
}
