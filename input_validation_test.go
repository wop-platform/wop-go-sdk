package wop

import (
	"bytes"
	"strings"
	"testing"
)

// AppKey 控制字符（CR/LF/NUL/DEL）构造即拒。
func TestNewClient_RejectsAppKeyControlChars(t *testing.T) {
	valid := testConfig(t, "WOP-RSA3072-SHA256")
	for _, key := range []string{"app\nkey", "app\rkey", "app\x00key", "app\x7fkey", "\nappkey"} {
		cfg := valid
		cfg.AppKey = key
		_, err := NewClient(cfg)
		if err == nil {
			t.Errorf("AppKey=%q 应拒绝", key)
			continue
		}
		if we, ok := err.(*Error); !ok || we.Code != CodeConfiguration {
			t.Errorf("AppKey=%q 错误 = %v, want configuration", key, err)
		}
	}
}

// 显式 Nonce 控制字符构造即拒。
func TestBuildRequest_RejectsNonceControlChars(t *testing.T) {
	c, err := NewClient(testConfig(t, "WOP-RSA3072-SHA256"))
	if err != nil {
		t.Fatal(err)
	}
	for _, nonce := range []string{"nonce\ninject", "n\x00", "n\x7f", "n\r"} {
		_, err := c.BuildRequest("POST", "/p", nil, Level0, WithTimestamp(1), WithNonce(nonce))
		if err == nil {
			t.Errorf("Nonce=%q 应拒绝", nonce)
			continue
		}
		if we, ok := err.(*Error); !ok || we.Code != CodeConfiguration {
			t.Errorf("Nonce=%q 错误 = %v, want configuration", nonce, err)
		}
	}
}

// 负时间戳构造即拒；0/正数保持原行为。
func TestBuildRequest_RejectsNegativeTimestamp(t *testing.T) {
	c, err := NewClient(testConfig(t, "WOP-RSA3072-SHA256"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ts := range []int64{-1, -1755900000000} {
		_, err := c.BuildRequest("POST", "/p", nil, Level0, WithTimestamp(ts), WithNonce("n"))
		if err == nil {
			t.Errorf("Timestamp=%d 应拒绝", ts)
			continue
		}
		if we, ok := err.(*Error); !ok || we.Code != CodeConfiguration {
			t.Errorf("Timestamp=%d 错误 = %v, want configuration", ts, err)
		}
	}
	d, err := c.BuildRequest("POST", "/p", nil, Level0, WithTimestamp(1755900000000), WithNonce("n"))
	if err != nil || d.Headers[HeaderTimestamp] != "1755900000000" {
		t.Errorf("正时间戳应保持原值: %v %q", err, d.Headers[HeaderTimestamp])
	}
	d, err = c.BuildRequest("POST", "/p", nil, Level0, WithNonce("n"))
	if err != nil || d.Headers[HeaderTimestamp] == "" || strings.HasPrefix(d.Headers[HeaderTimestamp], "-") {
		t.Errorf("0 → 当前时间: %v %q", err, d.Headers[HeaderTimestamp])
	}
}

// method/path 控制字符构造即拒，且不得写入出向日志。
func TestBuildRequest_RejectsControlMethodPath(t *testing.T) {
	c, err := NewClient(testConfig(t, "WOP-RSA3072-SHA256"))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	prev := outboundLog.Writer()
	SetOutboundLogOutput(&buf)
	defer SetOutboundLogOutput(prev)

	cases := []struct{ method, path string }{
		{"G\nT", "/p"},
		{"POST", "/a\nb"},
		{"POST", "/a\rb"},
		{"PO\x00ST", "/p"},
		{"POST", "/p\x7f"},
	}
	for _, tc := range cases {
		_, err := c.BuildRequest(tc.method, tc.path, nil, Level0, WithTimestamp(1), WithNonce("n"))
		if err == nil {
			t.Errorf("method=%q path=%q 应拒绝", tc.method, tc.path)
			continue
		}
		if we, ok := err.(*Error); !ok || we.Code != CodeConfiguration {
			t.Errorf("method=%q path=%q 错误 = %v, want configuration", tc.method, tc.path, err)
		}
	}
	if buf.Len() != 0 {
		t.Errorf("被拒输入不得写出向日志: %q", buf.String())
	}
	// 首尾空白按 G1 去除后仍合法（空白不属于控制字符集外的输入）
	if _, err := c.BuildRequest(" post ", "/p", nil, Level0, WithTimestamp(1), WithNonce("n")); err != nil {
		t.Errorf("首尾空白 method 应保持可用: %v", err)
	}
}
