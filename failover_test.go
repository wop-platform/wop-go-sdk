package wop

import (
	"bytes"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
)

// closedServerURL 起一个 httptest TLS server 后立即关闭，返回其 URL——
// 端口不再监听，连接必然 ECONNREFUSED（真实 pre-send 失败，非 mock）。
// 用 TLS 是因为 NewClient 只收 HTTPS 根地址。
func closedServerURL(t *testing.T) string {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()
	return url
}

// okServer 返回一个 200 的 TLS server（用于给候选集提供一个可达地址）。
func okServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFailoverCandidates_TrailingSlashDeduped(t *testing.T) {
	// 程序化路径不经 config.parseConfigBytes：主网关带尾斜杠、备用同地址不带，
	// 归一后应视为同一台（否则会对同一网关多试一次）
	got := newFailoverPlan("https://a.example.com/gw/", []string{
		"https://a.example.com/gw",
		"https://b.example.com/gw/",
	}).roots
	want := []string{"https://a.example.com/gw", "https://b.example.com/gw"}
	if len(got) != len(want) {
		t.Fatalf("candidates=%v want %v（尾斜杠应归一后去重）", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("candidates[%d]=%q want %q", i, got[i], want[i])
		}
	}
}

func TestFailoverCandidates_PrimaryFirstDedupOrdered(t *testing.T) {
	got := newFailoverPlan("https://a.example.com/gw", []string{
		"https://a.example.com/gw", // 与主网关重复
		"https://b.example.com/gw",
		"https://b.example.com/gw", // 备用之间重复
		"",
	}).roots
	want := []string{"https://a.example.com/gw", "https://b.example.com/gw"}
	if len(got) != len(want) {
		t.Fatalf("candidates=%v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("candidates[%d]=%q want %q（主网关优先 + 备用有序）", i, got[i], want[i])
		}
	}
}

func TestCandidatesDedupEquivalentHostForms(t *testing.T) {
	// 同一台网关的大小写/显式默认端口写法不得各占一次重试预算
	plan := newFailoverPlan("https://GW.example.com:443/gw", []string{
		"https://gw.example.com/gw",
		"https://gw.example.com:8443/gw",
	})
	got := plan.roots
	if len(got) != 2 {
		t.Fatalf("等价写法应合并，实得 %v", got)
	}
	if got[0] != "https://GW.example.com:443/gw" || got[1] != "https://gw.example.com:8443/gw" {
		t.Fatalf("去重须保序且保留首个写法，实得 %v", got)
	}
}

func TestExecute_SwitchesToBackupOnConnectRefused(t *testing.T) {
	var urls []string
	var signs []string
	backup := okServer(t)
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.ServerRoot = closedServerURL(t)
	cfg.GatewayBaseURL = ""
	cfg.BackupServerRoots = []string{backup.URL}
	cfg.HTTPClient.MaxRetryCount = intPtr(3)
	cfg.Transport = TransportFunc(func(d RequestDraft) (TransportResponse, error) {
		urls = append(urls, d.BaseURL)
		signs = append(signs, d.Headers["x-wop-sign"])
		// 第一台（主）造真实 pre-send 失败，第二台（备用）返回 2xx
		if len(urls) == 1 {
			return TransportResponse{}, newErrorCause(CodeConfiguration, syscall.ECONNREFUSED, "HTTP 发送失败")
		}
		return TransportResponse{StatusCode: 200, Headers: http.Header{}, Body: []byte("{}")}, nil
	})
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// 入向验签会失败（假响应无签名头），但出向已成功切到备用——这正是本测试要断言的
	_, _ = client.Execute("POST", "/p", []byte(`{"a":1}`), Level0)

	if len(urls) != 2 {
		t.Fatalf("应投递两台，实得 %d：%v", len(urls), urls)
	}
	if urls[0] != cfg.ServerRoot || urls[1] != backup.URL {
		t.Fatalf("第一台须为主网关、第二台须为备用网关，实得 %v（主=%q 备=%q）", urls, cfg.ServerRoot, backup.URL)
	}
	if len(signs) != 2 || signs[0] == "" || signs[0] != signs[1] {
		t.Fatalf("两台应收到同一份签名头（签名覆盖 path 非 host），got %v", signs)
	}
}

func TestExecute_MaxRetryCountSemantics(t *testing.T) {
	// K11：nil 视为未设置（缺省 3），显式 0 生效（单次投递、不切备用）
	t.Run("nil+备用网关实际切换", func(t *testing.T) {
		var urls []string
		cfg := testConfig(t, "WOP-RSA3072-SHA256")
		cfg.ServerRoot = "https://primary.example.com/gw"
		cfg.GatewayBaseURL = ""
		cfg.BackupServerRoots = []string{"https://backup.example.com/gw"}
		cfg.Transport = TransportFunc(func(d RequestDraft) (TransportResponse, error) {
			urls = append(urls, d.BaseURL)
			if len(urls) == 1 {
				return TransportResponse{}, newErrorCause(CodeConfiguration, syscall.ECONNREFUSED, "HTTP 发送失败")
			}
			return TransportResponse{StatusCode: 200, Headers: http.Header{}, Body: []byte("{}")}, nil
		})
		client, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}

		_, _ = client.Execute("POST", "/p", []byte(`{"a":1}`), Level0)

		if len(urls) != 2 || urls[0] != cfg.ServerRoot || urls[1] != cfg.BackupServerRoots[0] {
			t.Fatalf("nil 应按缺省 3 切到备用网关，实得 %v", urls)
		}
	})
	t.Run("上限 1+min(3,n-1)", func(t *testing.T) {
		var urls []string
		cfg := testConfig(t, "WOP-RSA3072-SHA256")
		cfg.ServerRoot = "https://gw1.example.com/gw"
		cfg.GatewayBaseURL = ""
		cfg.BackupServerRoots = []string{
			"https://gw2.example.com/gw",
			"https://gw3.example.com/gw",
			"https://gw4.example.com/gw",
			"https://gw5.example.com/gw",
		}
		cfg.Transport = TransportFunc(func(d RequestDraft) (TransportResponse, error) {
			urls = append(urls, d.BaseURL)
			return TransportResponse{}, newErrorCause(CodeConfiguration, syscall.ECONNREFUSED, "HTTP 发送失败")
		})
		client, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}

		_, err = client.Execute("POST", "/p", []byte(`{"a":1}`), Level0)
		if err == nil {
			t.Fatal("全部候选不可达应失败")
		}
		if len(urls) != 4 {
			t.Fatalf("5 候选 + 缺省 3 应尝试 1+min(3,4)=4 次，实得 %d：%v", len(urls), urls)
		}
		if !strings.Contains(err.Error(), "网关地址不可用（已尝试 4 个，已达重试上限 3）") {
			t.Fatalf("K22 消息不符：%v", err)
		}
	})
	t.Run("显式 0 只投递一次", func(t *testing.T) {
		var urls []string
		cfg := testConfig(t, "WOP-RSA3072-SHA256")
		cfg.ServerRoot = "https://primary.example.com/gw"
		cfg.GatewayBaseURL = ""
		cfg.BackupServerRoots = []string{"https://backup.example.com/gw"}
		cfg.HTTPClient.MaxRetryCount = intPtr(0)
		cfg.Transport = TransportFunc(func(d RequestDraft) (TransportResponse, error) {
			urls = append(urls, d.BaseURL)
			return TransportResponse{}, newErrorCause(CodeConfiguration, syscall.ECONNREFUSED, "HTTP 发送失败")
		})
		client, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}

		_, err = client.Execute("POST", "/p", []byte(`{"a":1}`), Level0)
		if err == nil {
			t.Fatal("显式 0 时主网关不可达应失败，不得切备用")
		}
		if len(urls) != 1 || urls[0] != cfg.ServerRoot {
			t.Fatalf("显式 0 只应投递主网关一次，实得 %v", urls)
		}
		if !strings.Contains(err.Error(), "网关地址不可用（已尝试 1 个，已达重试上限 0）") {
			t.Fatalf("K22 消息不符：%v", err)
		}
	})
}

// intPtr 取整数字面量地址（MaxRetryCount 为 *int：nil 与显式 0 语义不同）。
func intPtr(v int) *int { return &v }

func TestExecute_ReadTimeoutNotRetried(t *testing.T) {
	// sent 阶段失败：用自定义 Transport 直接抛非 pre-send 错误，备用不应被尝试
	var backupHits int64
	backup := okServer(t)
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.ServerRoot = "https://primary.example.com/gw"
	cfg.GatewayBaseURL = ""
	cfg.BackupServerRoots = []string{backup.URL}
	cfg.HTTPClient.MaxRetryCount = intPtr(3)
	sentinel := newError(CodeConfiguration, "读超时")
	cfg.Transport = TransportFunc(func(RequestDraft) (TransportResponse, error) {
		atomic.AddInt64(&backupHits, 1)
		return TransportResponse{}, sentinel
	})
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.Execute("POST", "/p", []byte("x"), Level0)
	if !errors.Is(err, sentinel) {
		t.Fatalf("不可重试错误须原样上抛传输层错误，实得 %v", err)
	}
	if atomic.LoadInt64(&backupHits) != 1 {
		t.Fatalf("不可重试错误只应投递一次，实得 %d", backupHits)
	}
}

func TestExecute_AllCandidatesExhaustedMessage(t *testing.T) {
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.ServerRoot = closedServerURL(t)
	cfg.GatewayBaseURL = ""
	cfg.BackupServerRoots = []string{closedServerURL(t)}
	cfg.HTTPClient.MaxRetryCount = intPtr(3)
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.Execute("POST", "/p", []byte("x"), Level0)
	if err == nil {
		t.Fatal("全部候选不可达应失败")
	}
	if !strings.Contains(err.Error(), "全部网关地址不可用（已尝试 2 个）") {
		t.Fatalf("K22 消息不符：%v", err)
	}
}

func TestExecute_RetryLimitMessageWhenCandidatesRemain(t *testing.T) {
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.ServerRoot = closedServerURL(t)
	cfg.GatewayBaseURL = ""
	cfg.BackupServerRoots = []string{closedServerURL(t), closedServerURL(t)}
	cfg.HTTPClient.MaxRetryCount = intPtr(1)
	cfg.Transport = DefaultTransport{}
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.Execute("POST", "/p", []byte("x"), Level0)
	if err == nil {
		t.Fatal("应失败")
	}
	if !strings.Contains(err.Error(), "已达重试上限 1") || !strings.Contains(err.Error(), "已尝试 2 个") {
		t.Fatalf("K22 消息不符：%v", err)
	}
}

func TestExecute_ExhaustedErrorKeepsCause(t *testing.T) {
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.ServerRoot = closedServerURL(t)
	cfg.GatewayBaseURL = ""
	cfg.BackupServerRoots = []string{closedServerURL(t)}
	cfg.HTTPClient.MaxRetryCount = intPtr(3)
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.Execute("POST", "/p", []byte("x"), Level0)
	var wopErr *Error
	if !errors.As(err, &wopErr) {
		t.Fatalf("应为 *wop.Error，实得 %T", err)
	}
	if !errors.Is(wopErr.Cause, syscall.ECONNREFUSED) {
		t.Fatalf("耗尽错误 Cause 须为最后一次连接错误，实得 %v", wopErr.Cause)
	}
}

func TestExecute_NoBackupKeepsSingleAttempt(t *testing.T) {
	// 未配备用：单次投递，仍显式下发目标地址
	var urls []string
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.HTTPClient.MaxRetryCount = intPtr(3)
	cfg.Transport = TransportFunc(func(d RequestDraft) (TransportResponse, error) {
		urls = append(urls, d.BaseURL)
		return TransportResponse{StatusCode: 200, Headers: http.Header{}, Body: []byte("{}")}, nil
	})
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	_, _ = client.Execute("POST", "/p", []byte("x"), Level0)

	if len(urls) != 1 {
		t.Fatalf("单网关只应投递一次，实得 %v", urls)
	}
	// 未配备用仍显式下发目标地址（单候选），避免注入 Transport 未设 BaseURL 时无法拼 URL。
	// testConfig 走 GatewayBaseURL 别名，故与它比对。
	if urls[0] != cfg.GatewayBaseURL {
		t.Fatalf("应显式下发网关地址，实得 %q want %q", urls[0], cfg.GatewayBaseURL)
	}
}

// --- 连接超时 vs 读超时（K4：须可判别）---

// dialTimeoutErr 构造真实形态的连接超时：*url.Error → *net.OpError{Op:"dial"} → i/o timeout。
func dialTimeoutErr() error {
	return &url.Error{
		Op:  "Get",
		URL: "http://192.0.2.1:81/",
		Err: &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded},
	}
}

// headerTimeoutErr 模拟默认客户端 ResponseHeaderTimeout（http_client.go）的真实读超时形态：
// *url.Error → http.timeoutError（实现 net.Error 且 Timeout()==true，无 OpError 阶段信息）。
type headerTimeoutErr struct{}

func (headerTimeoutErr) Error() string   { return "net/http: timeout awaiting response headers" }
func (headerTimeoutErr) Timeout() bool   { return true }
func (headerTimeoutErr) Temporary() bool { return true }

// readTimeoutErr 构造真实形态的读超时：*url.Error → http.timeoutError。
func readTimeoutErr() error {
	return &url.Error{
		Op:  "Post",
		URL: "http://127.0.0.1:1/",
		Err: headerTimeoutErr{},
	}
}

func TestIsPreSendFailure_DialTimeoutRetryable(t *testing.T) {
	// 连接超时属 pre-send：请求体未写出，可切备用（与 Java Phase.CONNECT 一致）
	if !isPreSendFailure(dialTimeoutErr()) {
		t.Fatal("dial 阶段超时应可重试")
	}
}

func TestIsPreSendFailure_ReadTimeoutNotRetryable(t *testing.T) {
	// 读超时不可重试：请求体已发出，重复提交有副作用
	if isPreSendFailure(readTimeoutErr()) {
		t.Fatal("read 阶段超时不应重试")
	}
}

func TestExecute_SwitchesOnDialTimeout(t *testing.T) {
	// 主网关连接超时 → 切到备用（连接建立失败，请求体未写出）
	var urls []string
	backup := okServer(t)
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.ServerRoot = "https://192.0.2.1:81" // 黑洞地址
	cfg.GatewayBaseURL = ""
	cfg.BackupServerRoots = []string{backup.URL}
	cfg.HTTPClient.MaxRetryCount = intPtr(3)
	cfg.Transport = TransportFunc(func(d RequestDraft) (TransportResponse, error) {
		urls = append(urls, d.BaseURL)
		if len(urls) == 1 {
			return TransportResponse{}, newErrorCause(CodeConfiguration, dialTimeoutErr(), "HTTP 发送失败")
		}
		return TransportResponse{StatusCode: 200, Headers: http.Header{}, Body: []byte("{}")}, nil
	})
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	_, _ = client.Execute("POST", "/p", []byte(`{"a":1}`), Level0)

	if len(urls) != 2 {
		t.Fatalf("连接超时应切备用，实得 %d 次投递：%v", len(urls), urls)
	}
	if urls[0] != cfg.ServerRoot || urls[1] != backup.URL {
		t.Fatalf("第二台须为备用网关，实得 %v", urls)
	}
}

func TestExecute_NoSwitchOnReadTimeout(t *testing.T) {
	// 读超时 → 不切备用，原样上抛
	var urls []string
	backup := okServer(t)
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.ServerRoot = "https://127.0.0.1:81"
	cfg.GatewayBaseURL = ""
	cfg.BackupServerRoots = []string{backup.URL}
	cfg.HTTPClient.MaxRetryCount = intPtr(3)
	cfg.Transport = TransportFunc(func(d RequestDraft) (TransportResponse, error) {
		urls = append(urls, d.BaseURL)
		return TransportResponse{}, newErrorCause(CodeConfiguration, readTimeoutErr(), "HTTP 发送失败")
	})
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.Execute("POST", "/p", []byte(`{"a":1}`), Level0)
	if err == nil {
		t.Fatal("读超时应失败")
	}
	if len(urls) != 1 {
		t.Fatalf("读超时不应切备用，实得 %d 次投递", len(urls))
	}
}

// --- 阶段判定的边界（§7.3/K4）---

func TestIsPreSendFailure_NonDialOpErrorNotRetryable(t *testing.T) {
	// write/read 阶段的 OpError 说明请求体已开始或已写出：即使 errno 属白名单也不可切
	for _, op := range []string{"write", "read"} {
		err := &net.OpError{Op: op, Net: "tcp", Err: syscall.EHOSTUNREACH}
		if isPreSendFailure(err) {
			t.Fatalf("Op=%q 阶段不可重试", op)
		}
	}
}

func TestIsPreSendFailure_TimeoutDNSErrorRetryable(t *testing.T) {
	// 解析超时同样发生在请求写出之前；不能被通用的 Timeout() 分支拦下
	err := &net.DNSError{IsTimeout: true, Err: "i/o timeout"}
	if !isPreSendFailure(err) {
		t.Fatal("超时的 DNS 错误应可重试")
	}
}

func TestIsPreSendFailure_BareErrnoRetryable(t *testing.T) {
	if !isPreSendFailure(syscall.ECONNREFUSED) || !isPreSendFailure(syscall.EHOSTUNREACH) {
		t.Fatal("无阶段信息的连接拒绝/路由不可达应可重试")
	}
}

func TestExecute_NoGatewayConfiguredSendsThroughTransport(t *testing.T) {
	// 未配置任何网关根地址：不应 panic，交给 Transport 自行决定目标
	var urls []string
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.ServerRoot = ""
	cfg.GatewayBaseURL = ""
	cfg.BackupServerRoots = nil
	cfg.Transport = TransportFunc(func(d RequestDraft) (TransportResponse, error) {
		urls = append(urls, d.BaseURL)
		return TransportResponse{StatusCode: 200, Headers: http.Header{}, Body: []byte("{}")}, nil
	})
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	_, _ = client.Execute("POST", "/p", []byte("x"), Level0)

	if len(urls) != 1 || urls[0] != "" {
		t.Fatalf("无候选时须原样交给 Transport（BaseURL 留空），实得 %v", urls)
	}
}

func TestNewClient_RejectsNegativeMaxRetryCount(t *testing.T) {
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.HTTPClient.MaxRetryCount = intPtr(-1)
	if _, err := NewClient(cfg); err == nil {
		t.Fatal("负 maxRetryCount 应被拒绝（否则一次请求都不发）")
	}
}

// --- 请求级 serverRoot 覆盖（§7.3 K3）---

func TestExecute_ServerRootOverrideTargetsOverrideOnly(t *testing.T) {
	// 覆盖生效：本笔只投递覆盖地址一次（候选集 = [覆盖地址]）
	var urls []string
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.ServerRoot = "https://primary.example.com/gw"
	cfg.GatewayBaseURL = ""
	cfg.BackupServerRoots = []string{"https://backup.example.com/gw"}
	cfg.Transport = TransportFunc(func(d RequestDraft) (TransportResponse, error) {
		urls = append(urls, d.BaseURL)
		return TransportResponse{StatusCode: 200, Headers: http.Header{}, Body: []byte("{}")}, nil
	})
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	_, _ = client.Execute("POST", "/p", []byte(`{"a":1}`), Level0,
		WithServerRoot("https://override.example.com/gw/"))

	if len(urls) != 1 || urls[0] != "https://override.example.com/gw" {
		t.Fatalf("覆盖后应只投递归一化覆盖地址一次，实得 %v", urls)
	}
}

func TestExecute_ServerRootOverrideDisablesFailover(t *testing.T) {
	// K3：覆盖笔失败不切备用，异常原样上抛（无 K22「网关地址不可用」消息）
	var backupHits int
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.ServerRoot = "https://primary.example.com/gw"
	cfg.GatewayBaseURL = ""
	cfg.BackupServerRoots = []string{"https://backup.example.com/gw"}
	cfg.Transport = TransportFunc(func(d RequestDraft) (TransportResponse, error) {
		if d.BaseURL == "https://backup.example.com/gw" {
			backupHits++
		}
		return TransportResponse{}, newErrorCause(CodeConfiguration, syscall.ECONNREFUSED, "HTTP 发送失败")
	})
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.Execute("POST", "/p", []byte(`{"a":1}`), Level0,
		WithServerRoot("https://override.example.com/gw"))

	if err == nil {
		t.Fatal("覆盖地址失败应上抛")
	}
	if backupHits != 0 {
		t.Fatalf("覆盖笔不得切备用，备用被投递 %d 次", backupHits)
	}
	if we, ok := err.(*Error); !ok || we.Code != CodeConfiguration {
		t.Fatalf("底层异常须原样上抛，实得 %v", err)
	}
	if msg := err.Error(); strings.Contains(msg, "网关地址不可用") || strings.Contains(msg, "已尝试") {
		t.Fatalf("覆盖笔不发生 Failover，不得产出 K22 消息: %s", msg)
	}
}

func TestExecute_ServerRootOverrideRejected(t *testing.T) {
	// 非法覆盖值调用即拒（与构造期同口径 K20），且不发起任何投递
	calls := 0
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.ServerRoot = "https://primary.example.com/gw"
	cfg.GatewayBaseURL = ""
	cfg.Transport = TransportFunc(func(d RequestDraft) (TransportResponse, error) {
		calls++
		return TransportResponse{StatusCode: 200, Headers: http.Header{}, Body: []byte("{}")}, nil
	})
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, root, wantSub string }{
		{"http scheme", "http://override.example.com/gw", "serverRoot 须为 HTTPS 绝对 URL"},
		{"含 query", "https://override.example.com/gw?x=1", "serverRoot 不得含 query 或 fragment"},
		{"含 fragment", "https://override.example.com/gw#f", "serverRoot 不得含 query 或 fragment"},
		{"非 URL", "gw.example.com", "serverRoot 不是合法 URL"},
		{"缺 host", "https://", "serverRoot 不是合法 URL"},
		{"含 user-info", "https://user:pw@override.example.com/gw", "serverRoot 不得含 user-info: override.example.com"},
		{"user-info 无 host", "https://user:pw@", "serverRoot 不得含 user-info"},
		{"http 含 user-info", "http://user:pw@override.example.com/gw", "serverRoot 须为 HTTPS 绝对 URL: http://override.example.com/gw"},
		{"query 含 user-info", "https://user:pw@override.example.com/gw?x=1", "serverRoot 不得含 query 或 fragment: https://override.example.com/gw?x=1"},
	} {
		_, err := client.Execute("POST", "/p", []byte(`{"a":1}`), Level0, WithServerRoot(tc.root))
		if err == nil {
			t.Errorf("%s: 应拒绝", tc.name)
			continue
		}
		we, ok := err.(*Error)
		if !ok || we.Code != CodeConfiguration {
			t.Errorf("%s: 应为 configuration 错误，实得 %v", tc.name, err)
		}
		if !strings.Contains(err.Error(), tc.wantSub) {
			t.Errorf("%s: 消息须含 %q，实得 %q", tc.name, tc.wantSub, err.Error())
		}
		if strings.Contains(err.Error(), "user:pw") {
			t.Errorf("%s: 消息不得回显凭据，实得 %q", tc.name, err.Error())
		}
	}
	if calls != 0 {
		t.Fatalf("拒绝路径不得发起投递，实发 %d 次", calls)
	}
}

// 解析不出 host 的畸形覆盖值：原串含 @ 只报类别（不回显凭据），不含 @ 照旧回显；零投递。
func TestExecute_ServerRootOverrideMalformedAddressRejected(t *testing.T) {
	calls := 0
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.Transport = TransportFunc(func(d RequestDraft) (TransportResponse, error) {
		calls++
		return TransportResponse{StatusCode: 200, Headers: http.Header{}, Body: []byte("{}")}, nil
	})
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, root, wantMsg string }{
		{"少斜杠含 user-info", "https:/user:pw@override.example.com/gw", "serverRoot 不是合法 URL"},
		{"多斜杠含 user-info", "https:///user:pw@override.example.com/gw", "serverRoot 不是合法 URL"},
		{"无 scheme 含 user-info", "/user:pw@override.example.com/gw", "serverRoot 不是合法 URL"},
		{"仅密码位少斜杠", "https:/:pw@override.example.com/gw", "serverRoot 不是合法 URL"},
		{"空 user-info 无 host", "https://@", "serverRoot 不是合法 URL"},
		{"端口非法照旧回显", "https://override.example.com:abc/gw", "serverRoot 不是合法 URL: https://override.example.com:abc/gw"},
	} {
		_, err := client.Execute("POST", "/p", []byte(`{"a":1}`), Level0, WithServerRoot(tc.root))
		we, ok := err.(*Error)
		if !ok || we.Code != CodeConfiguration {
			t.Errorf("%s: 应为 configuration 错误，实得 %v", tc.name, err)
			continue
		}
		if we.Message != tc.wantMsg {
			t.Errorf("%s: Message = %q, want %q", tc.name, we.Message, tc.wantMsg)
		}
	}
	if calls != 0 {
		t.Fatalf("拒绝路径不得发起投递，实发 %d 次", calls)
	}
}

func TestExecute_ServerRootOverrideBlankIsNoop(t *testing.T) {
	// 空白 = 不覆盖：走构造期候选集（首台失败切备用），零回归
	var urls []string
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.ServerRoot = "https://primary.example.com/gw"
	cfg.GatewayBaseURL = ""
	cfg.BackupServerRoots = []string{"https://backup.example.com/gw"}
	cfg.Transport = TransportFunc(func(d RequestDraft) (TransportResponse, error) {
		urls = append(urls, d.BaseURL)
		if len(urls) == 1 {
			return TransportResponse{}, newErrorCause(CodeConfiguration, syscall.ECONNREFUSED, "HTTP 发送失败")
		}
		return TransportResponse{StatusCode: 200, Headers: http.Header{}, Body: []byte("{}")}, nil
	})
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	_, _ = client.Execute("POST", "/p", []byte(`{"a":1}`), Level0, WithServerRoot("  "))

	if len(urls) != 2 || urls[0] != cfg.ServerRoot || urls[1] != cfg.BackupServerRoots[0] {
		t.Fatalf("空白覆盖须与不覆盖完全一致，实得 %v", urls)
	}
}

func TestExecute_ServerRootOverrideReachesCustomTransportWithFullURL(t *testing.T) {
	// 自定义 transport 收到完整覆盖地址；端到端经真实 TLS server 证明不依赖构造期 BaseURL
	var got []string
	b := newPlatformBuilder(t, "WOP-RSA3072-SHA256")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.String())
		h, wire := b.build(t, "POST", r.URL.Path, []byte(`{"code":"SUCCESS","data":{"k":1}}`), Level2, nil)
		for _, name := range []string{HeaderSign, HeaderTimestamp, HeaderNonce, HeaderContentDigest, HeaderEncrypt} {
			if v := h.Get(name); v != "" {
				w.Header().Set(name, v)
			}
		}
		_, _ = w.Write(wire)
	}))
	t.Cleanup(srv.Close)
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.ServerRoot = "https://primary.example.com/gw"
	cfg.GatewayBaseURL = ""
	cfg.Transport = DefaultTransport{HTTPClient: srv.Client()}
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	res, err := client.Execute("POST", "/p", []byte(`{"a":1}`), Level0,
		WithServerRoot(srv.URL+"/"),
		WithTimestamp(1700000000000), WithNonce("n1"), WithRequestID("rid1"),
		WithRandom(bytes.NewReader(make([]byte, 128))))
	if err != nil {
		t.Fatalf("覆盖投递应成功: %v", err)
	}
	if !res.OK || string(res.Plaintext) != `{"code":"SUCCESS","data":{"k":1}}` {
		t.Fatalf("TLS server 响应应走完验签解密: ok=%v code=%s", res.OK, res.Code)
	}
	if len(got) != 1 || got[0] != "/p" {
		t.Fatalf("覆盖地址应恰好收到一次 /p，实得 %v", got)
	}
}

func TestBuildRequest_ServerRootOverrideKeepsDraftByteEqual(t *testing.T) {
	// 该笔只构建一次且与不覆盖逐字节等价：仅 BaseURL 承载覆盖，协议字节不动
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.ServerRoot = "https://primary.example.com/gw"
	cfg.GatewayBaseURL = ""
	client0, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	fixed := func(o ...RequestOption) RequestDraft {
		opts := append([]RequestOption{
			WithTimestamp(1700000000000), WithNonce("n1"), WithRequestID("rid1"),
			WithRandom(bytes.NewReader(make([]byte, 128))),
		}, o...)
		d, err := client0.BuildRequest("POST", "/p", []byte(`{"a":1}`), Level0, opts...)
		if err != nil {
			t.Fatalf("构建失败: %v", err)
		}
		return d
	}

	plain := fixed()
	overridden := fixed(WithServerRoot("https://override.example.com/gw"))

	if plain.BaseURL != "" {
		t.Fatalf("不覆盖时 BaseURL 须为空，实得 %q", plain.BaseURL)
	}
	if overridden.BaseURL != "https://override.example.com/gw" {
		t.Fatalf("覆盖值须落在 BaseURL，实得 %q", overridden.BaseURL)
	}
	if plain.Method != overridden.Method || plain.Path != overridden.Path {
		t.Fatal("Method/Path 不得因覆盖改变")
	}
	if len(plain.Headers) != len(overridden.Headers) {
		t.Fatalf("头数量不一致: %d vs %d", len(plain.Headers), len(overridden.Headers))
	}
	for k, v := range plain.Headers {
		if overridden.Headers[k] != v {
			t.Fatalf("头 %s 不一致: %q vs %q", k, v, overridden.Headers[k])
		}
	}
	if !bytes.Equal(plain.WireBody, overridden.WireBody) {
		t.Fatal("WireBody 逐字节不一致")
	}
}
