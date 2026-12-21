package wop

import "testing"

func TestAPIRoute(t *testing.T) {
	var sent RequestDraft
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.Transport = TransportFunc(func(d RequestDraft) (TransportResponse, error) {
		sent = d
		return TransportResponse{StatusCode: 200}, nil
	})
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	build := func(opts ...RequestOption) (RequestDraft, error) {
		opts = append(opts, WithTimestamp(1755900000000), WithNonce("n"), WithRequestID("fixed"))
		return client.BuildRequest("POST", "/api/order", []byte("{}"), Level0, opts...)
	}
	base, err := build()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		opt RequestOption
		env string
		ver string
	}{
		{WithAPIEnv("prod"), "prod", ""},
		{WithAPIEnv("gray"), "gray", ""},
		{WithAPIEnv("draft"), "draft", ""},
		{WithAPIVer(1), "", "1"},
		{WithAPIVer(2147483647), "", "2147483647"},
	} {
		d, err := build(tc.opt)
		if err != nil || d.Headers[HeaderAPIEnv] != tc.env || d.Headers[HeaderAPIVer] != tc.ver ||
			len(d.Headers) != len(base.Headers)+1 || d.Headers[HeaderSign] != base.Headers[HeaderSign] {
			t.Fatalf("unexpected route %s %s: %v", tc.env, tc.ver, err)
		}
		sent = RequestDraft{}
		_, _ = client.Execute("POST", "/api/order", []byte("{}"), Level0, tc.opt, WithTimestamp(1755900000000), WithNonce("n"))
		if sent.Headers[HeaderAPIEnv] != tc.env || sent.Headers[HeaderAPIVer] != tc.ver ||
			sent.Headers[HeaderSign] != base.Headers[HeaderSign] {
			t.Fatal("route or signature changed during send")
		}
	}
	sent = RequestDraft{}
	_, _ = client.Execute("POST", "/api/order", []byte("{}"), Level0)
	if len(sent.Headers) != len(base.Headers) || sent.Headers[HeaderAPIEnv] != "" || sent.Headers[HeaderAPIVer] != "" {
		t.Fatal("route leaked into next request")
	}
	for _, opts := range [][]RequestOption{
		{WithAPIEnv("prod"), WithAPIVer(8)}, {WithAPIEnv("")}, {WithAPIEnv("GRAY")},
		{WithAPIEnv(" draft")}, {WithAPIEnv("test")}, {WithAPIVer(-1)}, {WithAPIVer(0)},
	} {
		if _, err := build(opts...); err == nil {
			t.Fatal("invalid route accepted")
		}
	}
}
