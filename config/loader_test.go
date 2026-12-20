package config

import (
	"encoding/json"
	"github.com/wop-platform/wop-go-sdk/internal/testvectors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func testKeyMaterial(t *testing.T) (merchantPriv, platformPub string) {
	t.Helper()
	raw, err := os.ReadFile(testvectors.Path("crypto-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Keys struct {
			RSA3072 struct {
				PublicSpkiB64   string `json:"publicSpkiB64"`
				PrivatePkcs8B64 string `json:"privatePkcs8B64"`
			} `json:"rsa3072"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v.Keys.RSA3072.PrivatePkcs8B64, v.Keys.RSA3072.PublicSpkiB64
}

func writeValidConfig(t *testing.T, dir string, mutate func(map[string]any)) string {
	t.Helper()
	priv, pub := testKeyMaterial(t)
	doc := map[string]any{
		"appKey":             "app_test_001",
		"suite":              "WOP-RSA3072-SHA256",
		"merchantPrivateKey": priv,
		"platformPublicKey":  pub,
		"serverRoot":         "https://gw.example.com/gateway",
		"backupServerRoots":  []string{"https://gw-backup.example.com/gateway"},
		"expiredSeconds":     1800,
		"httpClient": map[string]any{
			"connectTimeout": 10000,
			"readTimeout":    30000,
			"maxRetryCount":  3,
		},
	}
	if mutate != nil {
		mutate(doc)
	}
	path := filepath.Join(dir, "wopSdkConfig.json")
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoad_ValidConfig(t *testing.T) {
	ClearCache()
	dir := t.TempDir()
	path := writeValidConfig(t, dir, nil)

	cfg1, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cfg2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg1, cfg2) {
		t.Fatal("缓存命中应返回等价 Config")
	}
	if cfg1.AppKey != "app_test_001" || cfg1.ServerRoot != "https://gw.example.com/gateway" {
		t.Fatalf("字段映射错误: %+v", cfg1)
	}
	if cfg1.HTTPClient.ConnectTimeout != 10000 || cfg1.HTTPClient.MaxRetryCount != 3 {
		t.Fatalf("httpClient 默认值错误: %+v", cfg1.HTTPClient)
	}
}

// 空 user-info（"@" 存在但无凭证）不视为携带凭证。
func TestLoad_EmptyUserInfoAccepted(t *testing.T) {
	ClearCache()
	path := writeValidConfig(t, t.TempDir(), func(doc map[string]any) {
		doc["serverRoot"] = " https://@gw.example.com/gateway "
	})

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ServerRoot != "https://@gw.example.com/gateway" {
		t.Fatalf("serverRoot = %q", cfg.ServerRoot)
	}
}

func TestLoad_ExplicitZeroMaxRetryCountKept(t *testing.T) {
	// §7.3：0 是合法非负整数，显式 0 须原样保留（不切换），不得被缺省值吞掉
	ClearCache()
	dir := t.TempDir()
	path := writeValidConfig(t, dir, func(doc map[string]any) {
		doc["httpClient"] = map[string]any{"maxRetryCount": 0}
	})

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.HTTPClient.MaxRetryCount != 0 {
		t.Fatalf("显式 0 应保留，实得 %d", cfg.HTTPClient.MaxRetryCount)
	}
	if cfg.HTTPClient.ConnectTimeout != 10000 || cfg.HTTPClient.ReadTimeout != 30000 {
		t.Fatalf("未写的超时字段应取缺省: %+v", cfg.HTTPClient)
	}
}

func TestLoad_ValidationErrors(t *testing.T) {
	dir := t.TempDir()
	priv, pub := testKeyMaterial(t)
	base := map[string]any{
		"appKey":             "app_test_001",
		"suite":              "WOP-RSA3072-SHA256",
		"merchantPrivateKey": priv,
		"platformPublicKey":  pub,
		"serverRoot":         "https://gw.example.com/gateway",
	}
	cases := []struct {
		name    string
		doc     map[string]any
		rawJSON string
		wantSub string
	}{
		{
			name: "缺少 appKey",
			doc: func() map[string]any {
				c := copyMap(base)
				delete(c, "appKey")
				return c
			}(),
			wantSub: "缺少必填项: appKey",
		},
		{
			name:    "重复 appKey",
			rawJSON: `{"appKey":"a","appKey":"b","suite":"WOP-RSA3072-SHA256","merchantPrivateKey":"k","platformPublicKey":"k","serverRoot":"https://gw.example.com/gateway"}`,
			wantSub: "配置字段 appKey 重复",
		},
		{
			name: "http 网关",
			doc: func() map[string]any {
				c := copyMap(base)
				c["serverRoot"] = "http://gw.example.com/gateway"
				return c
			}(),
			wantSub: "serverRoot 须为 HTTPS 绝对 URL",
		},
		{
			name: "serverRoot 含 query",
			doc: func() map[string]any {
				c := copyMap(base)
				c["serverRoot"] = "https://gw.example.com/gateway?x=1"
				return c
			}(),
			wantSub: "serverRoot 不得含 query 或 fragment",
		},
		{
			name: "backup 含 fragment",
			doc: func() map[string]any {
				c := copyMap(base)
				c["backupServerRoots"] = []string{"https://gw-backup.example.com/gateway#x"}
				return c
			}(),
			wantSub: "backupServerRoots[0] 不得含 query 或 fragment",
		},
		{
			name: "serverRoot 含 user-info",
			doc: func() map[string]any {
				c := copyMap(base)
				c["serverRoot"] = "https://user:pw@gw.example.com/gateway"
				return c
			}(),
			wantSub: "serverRoot 不得含 user-info: gw.example.com",
		},
		{
			// 无用户名、只有密码位，仍算携带凭证
			name: "serverRoot 仅密码分隔符",
			doc: func() map[string]any {
				c := copyMap(base)
				c["serverRoot"] = "https://:@gw.example.com/gateway"
				return c
			}(),
			wantSub: "serverRoot 不得含 user-info: gw.example.com",
		},
		{
			name: "serverRoot 含 user-info 且非 HTTPS",
			doc: func() map[string]any {
				c := copyMap(base)
				c["serverRoot"] = "http://user:pw@gw.example.com"
				return c
			}(),
			wantSub: "serverRoot 须为 HTTPS 绝对 URL: http://gw.example.com",
		},
		{
			name: "serverRoot 含 user-info 与 query",
			doc: func() map[string]any {
				c := copyMap(base)
				c["serverRoot"] = "https://user:pw@gw.example.com?x=1"
				return c
			}(),
			wantSub: "serverRoot 不得含 query 或 fragment: https://gw.example.com?x=1",
		},
		{
			name: "serverRoot 含 user-info 无 host",
			doc: func() map[string]any {
				c := copyMap(base)
				c["serverRoot"] = "https://user:pw@"
				return c
			}(),
			wantSub: "serverRoot 不得含 user-info",
		},
		{
			name: "serverRoot 含 user-info 且无法解析",
			doc: func() map[string]any {
				c := copyMap(base)
				c["serverRoot"] = "https://user:pw@bad host/gateway"
				return c
			}(),
			wantSub: "serverRoot 不是合法 URL",
		},
		{
			name: "serverRoot 含 user-info 且无 authority",
			doc: func() map[string]any {
				c := copyMap(base)
				c["serverRoot"] = "https:user:pw@gw.example.com/gateway"
				return c
			}(),
			wantSub: "serverRoot 不是合法 URL",
		},
		{
			name: "serverRoot 非 URL",
			doc: func() map[string]any {
				c := copyMap(base)
				c["serverRoot"] = "gw.example.com/gateway"
				return c
			}(),
			wantSub: "serverRoot 不是合法 URL: gw.example.com/gateway",
		},
		{
			name: "backup 含 user-info",
			doc: func() map[string]any {
				c := copyMap(base)
				c["backupServerRoots"] = []string{"https://user:pw@gw-backup.example.com/gateway"}
				return c
			}(),
			wantSub: "backupServerRoots[0] 不得含 user-info: gw-backup.example.com",
		},
		{
			name: "backup 含空项",
			doc: func() map[string]any {
				c := copyMap(base)
				c["backupServerRoots"] = []string{""}
				return c
			}(),
			wantSub: "backupServerRoots[0] 不是合法 URL: 空值",
		},
		{
			name: "缺少 serverRoot",
			doc: func() map[string]any {
				c := copyMap(base)
				delete(c, "serverRoot")
				return c
			}(),
			wantSub: "缺少必填项: serverRoot",
		},
		{
			name: "serverRoot 为空白",
			doc: func() map[string]any {
				c := copyMap(base)
				c["serverRoot"] = "  "
				return c
			}(),
			wantSub: "缺少必填项: serverRoot",
		},
		{
			name: "非法 suite",
			doc: func() map[string]any {
				c := copyMap(base)
				c["suite"] = "WOP-UNKNOWN-SHA256"
				return c
			}(),
			wantSub: "不支持的算法套件",
		},
		{
			name: "expiredSeconds 非正",
			doc: func() map[string]any {
				c := copyMap(base)
				c["expiredSeconds"] = 0
				return c
			}(),
			wantSub: "expiredSeconds 须为正整数",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ClearCache()
			path := filepath.Join(dir, tc.name+".json")
			var b []byte
			var err error
			if tc.rawJSON != "" {
				b = []byte(tc.rawJSON)
			} else {
				b, err = json.Marshal(tc.doc)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err = Load(path)
			if err == nil {
				t.Fatal("应失败")
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("err=%q want substring %q", err.Error(), tc.wantSub)
			}
			if strings.Contains(err.Error(), "user:pw") {
				t.Fatalf("拒绝消息不得回显凭据: %q", err.Error())
			}
		})
	}
}

// 解析不出 host 的畸形地址：原串含 @ 只报类别（不回显凭据），原串不含 @ 的拒绝文案与 main 相同。
func TestLoad_MalformedGatewayAddressEcho(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(map[string]any)
		wantMsg string
	}{
		{"serverRoot 少斜杠含 user-info", func(d map[string]any) { d["serverRoot"] = "https:/user:pw@host" }, "serverRoot 不是合法 URL"},
		{"serverRoot 多斜杠含 user-info", func(d map[string]any) { d["serverRoot"] = "https:///user:pw@host" }, "serverRoot 不是合法 URL"},
		{"serverRoot 无 scheme 含 user-info", func(d map[string]any) { d["serverRoot"] = "/user:pw@host" }, "serverRoot 不是合法 URL"},
		{"serverRoot 仅密码位少斜杠", func(d map[string]any) { d["serverRoot"] = "https:/:pw@gateway" }, "serverRoot 不是合法 URL"},
		{"serverRoot 空 user-info 无 host", func(d map[string]any) { d["serverRoot"] = "https://@" }, "serverRoot 不是合法 URL"},
		{"serverRoot 无 @ 空 host 照旧回显", func(d map[string]any) { d["serverRoot"] = "https:///gateway" }, "serverRoot 不是合法 URL: https:///gateway"},
		{"serverRoot 端口非法照旧回显", func(d map[string]any) { d["serverRoot"] = "https://gw.example.com:abc/gateway" }, "serverRoot 不是合法 URL: https://gw.example.com:abc/gateway"},
		{"serverRoot host 含空格照旧回显", func(d map[string]any) { d["serverRoot"] = "https://gw example.com/gateway" }, "serverRoot 不是合法 URL: https://gw example.com/gateway"},
		{"serverRoot IPv6 括号不闭合照旧回显", func(d map[string]any) { d["serverRoot"] = "https://[::1/gateway" }, "serverRoot 不是合法 URL: https://[::1/gateway"},
		{"backup 首项少斜杠含 user-info", func(d map[string]any) { d["backupServerRoots"] = []string{"https:/user:pw@host"} }, "backupServerRoots[0] 不是合法 URL"},
		{"backup 次项多斜杠含 user-info", func(d map[string]any) {
			d["backupServerRoots"] = []string{"https://gw-backup.example.com/gateway", "https:///user:pw@host"}
		}, "backupServerRoots[1] 不是合法 URL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ClearCache()
			path := writeValidConfig(t, t.TempDir(), tc.mutate)
			_, err := Load(path)
			if err == nil {
				t.Fatal("应失败")
			}
			if err.Error() != tc.wantMsg {
				t.Fatalf("err=%q, want %q", err.Error(), tc.wantMsg)
			}
		})
	}
}

// 解析出 host 且原串不含 @：拒绝消息照旧回显原地址，不转小写、不重排路径转义。
func TestLoad_GatewayAddressEchoRawWithoutUserInfo(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(map[string]any)
		wantMsg string
	}{
		{"serverRoot scheme 大写照旧回显", func(d map[string]any) { d["serverRoot"] = "HTTP://gw.example.com/gateway" }, "serverRoot 须为 HTTPS 绝对 URL: HTTP://gw.example.com/gateway"},
		{"serverRoot 路径含空格照旧回显", func(d map[string]any) { d["serverRoot"] = "http://gw.example.com/a b" }, "serverRoot 须为 HTTPS 绝对 URL: http://gw.example.com/a b"},
		{"backup 路径含空格照旧回显", func(d map[string]any) { d["backupServerRoots"] = []string{"http://gw-backup.example.com/a b"} }, "backupServerRoots[0] 须为 HTTPS 绝对 URL: http://gw-backup.example.com/a b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ClearCache()
			path := writeValidConfig(t, t.TempDir(), tc.mutate)
			_, err := Load(path)
			if err == nil {
				t.Fatal("应失败")
			}
			if err.Error() != tc.wantMsg {
				t.Fatalf("err=%q, want %q", err.Error(), tc.wantMsg)
			}
		})
	}
}

func TestLoadDefault_DiscoveryOrder(t *testing.T) {
	ClearCache()
	t.Setenv(EnvConfigFile, "")
	t.Setenv(EnvConfig, "")

	dir := t.TempDir()
	path := writeValidConfig(t, dir, nil)
	t.Setenv(EnvConfigFile, path)

	cfg, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	if cfg.AppKey != "app_test_001" {
		t.Fatalf("cfg=%+v", cfg)
	}
}

func TestLoadDefault_ExplicitUnreadable(t *testing.T) {
	ClearCache()
	t.Setenv(EnvConfigFile, filepath.Join(t.TempDir(), "missing.json"))
	_, err := LoadDefault()
	if err == nil || !strings.Contains(err.Error(), "配置文件不可读") {
		t.Fatalf("err=%v", err)
	}
}

func copyMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
