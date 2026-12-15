package wop

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
)

// closedServerURL 起一个 httptest server 后立即关闭，返回其 URL——
// 端口不再监听，连接必然 ECONNREFUSED（真实 pre-send 失败，非 mock）。
func closedServerURL(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()
	return url
}

// okServer 返回一个 200 的 server（用于给候选集提供一个可达地址）。
func okServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFailoverCandidates_PrimaryFirstDedupOrdered(t *testing.T) {
	got := failoverCandidates("https://a.example.com/gw", []string{
		"https://a.example.com/gw", // 与主网关重复
		"https://b.example.com/gw",
		"https://b.example.com/gw", // 备用之间重复
		"",
	})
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

func TestExecute_SwitchesToBackupOnConnectRefused(t *testing.T) {
	var urls []string
	var signs []string
	backup := okServer(t)
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.ServerRoot = closedServerURL(t)
	cfg.GatewayBaseURL = ""
	cfg.BackupServerRoots = []string{backup.URL}
	cfg.HTTPClient.MaxRetryCount = 3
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
	if urls[0] == urls[1] {
		t.Fatalf("第二台应为备用地址，实得 %v", urls)
	}
	if len(signs) != 2 || signs[0] == "" || signs[0] != signs[1] {
		t.Fatalf("两台应收到同一份签名头（签名覆盖 path 非 host），got %v", signs)
	}
}

func TestExecute_ReadTimeoutNotRetried(t *testing.T) {
	// sent 阶段失败：用自定义 Transport 直接抛非 pre-send 错误，备用不应被尝试
	var backupHits int64
	backup := okServer(t)
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.ServerRoot = "https://primary.example.com/gw"
	cfg.GatewayBaseURL = ""
	cfg.BackupServerRoots = []string{backup.URL}
	cfg.HTTPClient.MaxRetryCount = 3
	cfg.Transport = TransportFunc(func(RequestDraft) (TransportResponse, error) {
		atomic.AddInt64(&backupHits, 1)
		return TransportResponse{}, newError(CodeConfiguration, "读超时")
	})
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.Execute("POST", "/p", []byte("x"), Level0)
	if err == nil {
		t.Fatal("不可重试错误应原样上抛")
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
	cfg.HTTPClient.MaxRetryCount = 3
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
	cfg.HTTPClient.MaxRetryCount = 1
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
	cfg.HTTPClient.MaxRetryCount = 3
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.Execute("POST", "/p", []byte("x"), Level0)
	var wopErr *Error
	if !errors.As(err, &wopErr) {
		t.Fatalf("应为 *wop.Error，实得 %T", err)
	}
	if wopErr.Cause == nil {
		t.Fatal("耗尽错误应保留最后一次异常为 Cause")
	}
}

func TestExecute_NoBackupKeepsSingleAttempt(t *testing.T) {
	// 未配备用：不接管地址，直接走 Transport 构造期 BaseURL
	var urls []string
	cfg := testConfig(t, "WOP-RSA3072-SHA256")
	cfg.HTTPClient.MaxRetryCount = 3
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
	if urls[0] != "" {
		t.Fatalf("无备用时不应改写投递地址，实得 %q", urls[0])
	}
}
