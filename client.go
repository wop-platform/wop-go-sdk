package wop

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	sdkconfig "github.com/wop-platform/wop-go-sdk/config"
)

// Level 是报文加密级别：L0 明文、L2 全文数字信封。
type Level string

const (
	// Level0 明文级别（L0）：不上数字信封，报文原样传输。
	Level0 Level = "L0"
	// Level2 全文数字信封级别（L2）：随机 CEK + GCM 加密全文，CEK 经平台公钥包装。
	Level2 Level = "L2"
)

// RequestDraft 是协议核心产出的待发送请求：商户可直接消费自带 HTTP 栈，
// 或交给本 SDK Transport 发送。
type RequestDraft struct {
	Method   string
	Path     string
	Headers  map[string]string
	WireBody []byte
	// BaseURL 本次投递目标网关（Failover 候选之一）；空 = 用 Transport 构造期 BaseURL。
	// 签名覆盖的是 Path 而非 host，故同一份草稿可投递到任意候选网关，重试不改变签名语义。
	BaseURL string
}

// Config 商户接入配置。密钥材料为字符串（PEM 或 Base64 单行，D12）。
type Config struct {
	// AppKey 平台分配的应用唯一标识。
	AppKey string
	// SecurityReq 算法套件标识（如 WOP-RSA3072-SHA256）；JSON 字段名为 suite。
	SecurityReq string
	// MerchantPrivateKey 商户私钥（加签 / L2 入站解包）。
	MerchantPrivateKey string
	// PlatformPublicKey 平台公钥（验签 / L2 出站 DEK 包装）。
	PlatformPublicKey string
	// ServerRoot 主网关根地址（HTTPS 绝对 URL，含 context-path）。
	ServerRoot string
	// GatewayBaseURL 网关基地址（ServerRoot 的兼容别名，ServerRoot 优先）。
	GatewayBaseURL string
	// BackupServerRoots 备用网关根地址（有序，仅全局；仅连接阶段失败时依序切换）。
	BackupServerRoots []string
	// ExpiredSeconds 出站签名有效时长（秒），0 → 默认 1800，上限 86400。
	ExpiredSeconds int64
	// HTTPClient 全局 HTTP 客户端参数。
	HTTPClient HTTPClientSettings
	// Transport 发送适配器；nil → DefaultTransport（http.Client 默认实例）。
	Transport Transport
}

// Client 是线程安全的 WOP 协议客户端：BuildRequest 纯函数产线，
// VerifyResponse/VerifyCallback 消费 F6 管线，Do 一站式发送+校验。
type Client struct {
	suite          Suite
	appKey         string
	expiredSeconds int64
	merchantPriv   privKey
	platformPub    pubKey
	transport      Transport
	baseURL        string
	// candidates Failover 候选集：主网关固定优先 + 备用有序去重（§7.3）。
	candidates *failoverPlan
	// maxRetryCount 跨网关重试上限；构造期 nil 归一为缺省 defaultMaxRetryCount。
	maxRetryCount int
}

// NewClient 解析并校验配置（套件原子装配 + 密钥格式/位数校验 + 网关地址校验，错误均明确）。
func NewClient(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.AppKey) == "" {
		return nil, newError(CodeConfiguration, "AppKey 为空")
	}
	if containsControlChar(cfg.AppKey) {
		return nil, newError(CodeConfiguration, "AppKey 含控制字符（防头注入）")
	}
	suite, err := ParseSuite(cfg.SecurityReq)
	if err != nil {
		return nil, err
	}
	expired := cfg.ExpiredSeconds
	if expired == 0 {
		expired = SignExpiredSecondsDefault
	}
	if expired < 0 || expired > SignExpiredSecondsMax {
		return nil, newError(CodeConfiguration, "ExpiredSeconds 超出允许范围 (0, %d]", SignExpiredSecondsMax)
	}
	// 指针区分「未设置」与「显式 0」：未设置取缺省 3，显式 0 = 不切换（§7.3）
	maxRetryCount := defaultMaxRetryCount
	if cfg.HTTPClient.MaxRetryCount != nil {
		maxRetryCount = *cfg.HTTPClient.MaxRetryCount
		if maxRetryCount < 0 {
			// 负值会让 maxAttempts ≤ 0：一次请求都不发
			return nil, newError(CodeConfiguration, "HTTPClient.MaxRetryCount 须非负")
		}
	}

	baseURL := strings.TrimSpace(cfg.ServerRoot)
	if baseURL == "" {
		baseURL = strings.TrimSpace(cfg.GatewayBaseURL)
	}
	// 空根不带全局网关地址（K11），地址由 Transport 或请求级 WithServerRoot 提供
	if baseURL != "" {
		if err := sdkconfig.ValidateServerRoot(baseURL); err != nil {
			return nil, wrapConfigError(err)
		}
	}
	if err := sdkconfig.ValidateBackupServerRoots(cfg.BackupServerRoots); err != nil {
		return nil, wrapConfigError(err)
	}
	c := &Client{
		suite:          suite,
		appKey:         cfg.AppKey,
		expiredSeconds: expired,
		transport:      cfg.Transport,
		baseURL:        strings.TrimRight(baseURL, "/"),
		candidates:     newFailoverPlan(baseURL, cfg.BackupServerRoots),
		maxRetryCount:  maxRetryCount,
	}

	switch {
	case suite.IsSM2():
		if c.merchantPriv.sm2, err = parseSM2PrivateKey(cfg.MerchantPrivateKey); err != nil {
			return nil, err
		}
		if c.platformPub.sm2, err = parseSM2PublicKey(cfg.PlatformPublicKey); err != nil {
			return nil, err
		}
	default:
		if c.merchantPriv.rsa, err = parseRSAPrivateKey(cfg.MerchantPrivateKey); err != nil {
			return nil, err
		}
		if c.platformPub.rsa, err = parseRSAPublicKey(cfg.PlatformPublicKey); err != nil {
			return nil, err
		}
		if err := validateRSAKeySize(suite, c.merchantPriv.rsa); err != nil {
			return nil, err
		}
		if err := validateRSASize(suite, c.platformPub.rsa.N.BitLen()); err != nil {
			return nil, err
		}
	}

	if c.transport == nil {
		c.transport = DefaultTransport{
			HTTPClient: newDefaultHTTPClient(cfg.HTTPClient),
			BaseURL:    c.baseURL,
		}
	}
	return c, nil
}

// failoverPlan Failover 候选集。
type failoverPlan struct {
	roots []string
}

// newFailoverPlan 构建候选集：主网关固定优先 + 备用有序，去重保序（§7.3）。
//
// 先归一尾部斜杠再比对：配置层（config.parseConfigBytes）会 trim，但程序化路径
// NewClient(cfg) 不经该层，直接传 "https://gw/gw/" 与 "https://gw/gw" 会被
// 当成两个候选，导致对同一台网关多试一次。
func newFailoverPlan(primary string, backups []string) *failoverPlan {
	seen := make(map[string]struct{}, len(backups)+1)
	roots := make([]string, 0, len(backups)+1)
	add := func(root string) {
		root = strings.TrimRight(strings.TrimSpace(root), "/")
		if root == "" {
			return
		}
		key := candidateKey(root)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		roots = append(roots, root)
	}
	add(primary)
	for _, backup := range backups {
		add(backup)
	}
	return &failoverPlan{roots: roots}
}

// candidateKey 候选去重键：host 小写、去显式默认端口；解析失败时原样作键。
// 否则同一台网关的 https://gw:443/gw 与 https://GW/gw 会各占一次重试预算。
func candidateKey(root string) string {
	u, err := url.Parse(root)
	if err != nil || u.Host == "" {
		return root
	}
	host := strings.ToLower(u.Hostname())
	if u.Scheme == "https" && u.Port() == "443" {
		return "https://" + host + u.EscapedPath()
	}
	if u.Port() == "" {
		return strings.ToLower(u.Scheme) + "://" + host + u.EscapedPath()
	}
	return strings.ToLower(u.Scheme) + "://" + host + ":" + u.Port() + u.EscapedPath()
}

// sendWithFailover 按候选集投递，仅在 pre-send 失败时切下一台（§7.3/K4）。
//
// 签名覆盖的是 Path 而非 host，故同一份 draft 可投递到任意候选网关，
// 重试不改变签名语义。读超时（请求体已写出）、HTTP 状态码、协议类错误
// 一律不重试——非幂等 POST 重复提交风险。
func (c *Client) sendWithFailover(draft RequestDraft) (TransportResponse, error) {
	// 请求级 serverRoot 覆盖：本笔仅投递该地址，关闭 Failover（§7.3 K3）
	if draft.BaseURL != "" {
		return c.transport.Send(draft)
	}
	roots := c.candidates.roots
	// 未配置任何网关根地址：交给 Transport 按其自身 BaseURL 发送
	if len(roots) == 0 {
		return c.transport.Send(draft)
	}
	// 未配备用网关：单次投递，仍显式指定目标地址——避免「注入 Transport 但未设
	// BaseURL」时纯路径无法拼接（与其余五仓同口径）
	if len(roots) == 1 {
		attempt := draft
		attempt.BaseURL = roots[0]
		return c.transport.Send(attempt)
	}
	maxAttempts := 1 + min(c.maxRetryCount, max(0, len(roots)-1))
	var last error
	attempted := 0
	for _, root := range roots {
		if attempted >= maxAttempts {
			break
		}
		attempted++
		attempt := draft
		attempt.BaseURL = root
		resp, err := c.transport.Send(attempt)
		if err == nil {
			return resp, nil
		}
		if !isPreSendFailure(err) {
			return TransportResponse{}, err
		}
		last = err
	}
	return TransportResponse{}, newErrorCause(CodeConfiguration, last,
		"%s", exhaustedMessage(attempted, len(roots), c.maxRetryCount))
}

// exhaustedMessage K22：区分「全部候选已尝试」与「达重试上限」。
func exhaustedMessage(attempted, candidateCount, maxRetry int) string {
	if attempted < candidateCount {
		return "网关地址不可用（已尝试 " + strconv.Itoa(attempted) + " 个，已达重试上限 " + strconv.Itoa(maxRetry) + "）"
	}
	return "全部网关地址不可用（已尝试 " + strconv.Itoa(attempted) + " 个）"
}

// preSendCodes 连接阶段失败的系统错误码（请求字节未写出，切备用无重复副作用）。
var preSendCodes = []error{
	syscall.ECONNREFUSED, // 端口未监听
	syscall.EHOSTUNREACH, // 主机不可达
	syscall.ENETUNREACH,  // 网络不可达
}

// isPreSendFailure 判定 pre-send 失败（§7.3/K4）：仅连接阶段失败可切备用。
//
// 连接超时与读超时必须区分——两者在 Go 里同为 net.Error，只能靠阶段分辨：
//
//	连接超时  *net.OpError{Op:"dial"}           请求体未写出 → 可切
//	读超时    *url.Error → http.timeoutError   请求体已发出 → 不可切（非幂等风险）
//	         （http_client.go ResponseHeaderTimeout；无 OpError 阶段信息）
//
// 故只认 Op=="dial" 这一条：opErr 存在却非 dial（write/read）说明请求体已开始写出，
// 此时即使 errno 是 EHOSTUNREACH/ENETUNREACH 也不可重试。裸 DNSError（不经 OpError
// 包装）与裸连接错误码只在无 OpError 阶段信息时兜底。
func isPreSendFailure(err error) bool {
	if err == nil {
		return false
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		// 有阶段信息就只信阶段：非 dial 一律不可重试
		return opErr.Op == "dial"
	}
	// 无阶段信息：DNS 解析失败与连接拒绝/路由不可达都发生在请求写出之前。
	// 注意先于 net.Error.Timeout() 判定——DNSError 也实现 net.Error，超时 DNS 同样可切。
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	for _, code := range preSendCodes {
		if errors.Is(err, code) {
			return true
		}
	}
	return false
}

// Suite 返回已装配的算法套件（只读视图）。
func (c *Client) Suite() Suite { return c.suite }

// RequestOptions 是 BuildRequest/Do/Execute 的请求级可选项。
type RequestOptions struct {
	// TimestampMs 毫秒 Unix 时间戳；0 → 当前时间。
	TimestampMs int64
	// Nonce 防重放随机串；空 → CSPRNG 生成 32 位 hex。
	Nonce string
	// Random 随机源（nonce/CEK/IV 顺序消费）；nil → crypto/rand。
	Random io.Reader
	// RequestID 商户请求标识（wop-specs 附录 I：x-wop-request-id 透传头，恒不入签；
	// 须为不含个人数据的不透明关联标识）。空/空白 → 缺省生成 UUID 去连字符（头恒存在）；
	// 显式传值 trim 后原值上行；控制字符（trim 前扫描）与超长（trim 后 UTF-8 字节 > 128）即拒。
	RequestID string
	// SubMchID ISV 子商户身份（ISV D-13）：值 = 子商户 plf_co_id，签名前写入
	// x-wop-sub-mch-id 并自动纳入 signedHeaders；空/空白 = 应用自身身份（头缺席，AC-20）。
	// 须为可打印 ASCII、无内部空白、trim 后 ≤ 128 字符，违规构造即拒。
	SubMchID       string
	route          APIRoute
	routeSet       bool
	duplicateRoute bool
	// ServerRoot 请求级主网关覆盖（§7.3 K3）：非空 → 本笔仅投递该地址且关闭 Failover；
	// 空/空白 → 用客户端构造期候选集。
	ServerRoot string
}

// RequestOption 单个选项。
type RequestOption func(*RequestOptions)

// WithTimestamp 固定毫秒时间戳（重放/联调用）。
func WithTimestamp(ms int64) RequestOption {
	return func(o *RequestOptions) { o.TimestampMs = ms }
}

// WithNonce 固定 nonce（重放/联调用）。
func WithNonce(nonce string) RequestOption {
	return func(o *RequestOptions) { o.Nonce = nonce }
}

// WithRandom 注入确定性随机源（联调用；生产禁用——IV 复用即 I4 违规）。
func WithRandom(r io.Reader) RequestOption {
	return func(o *RequestOptions) { o.Random = r }
}

// WithRequestID 显式指定商户请求标识（附录 I 透传头；空/空白 → 缺省生成）。
func WithRequestID(id string) RequestOption {
	return func(o *RequestOptions) { o.RequestID = id }
}

// WithSubMchID 指定 ISV 子商户身份（ISV D-13；值 = plf_co_id；空/空白 → 头缺席）。
func WithSubMchID(id string) RequestOption {
	return func(o *RequestOptions) { o.SubMchID = id }
}

// APIRoute selects one API environment or business version per request.
type APIRoute interface {
	apiRoute()
}

// APIEnvironment selects a gateway environment.
type APIEnvironment int

const (
	// APIProd selects the production API environment.
	APIProd APIEnvironment = iota + 1
	// APIGray selects the gray API environment.
	APIGray
	// APIDraft selects the draft API environment.
	APIDraft
)

func (APIEnvironment) apiRoute() {}

// APIVersion is a business version number, not a database ID.
type APIVersion int

func (APIVersion) apiRoute() {}

// WithAPIRoute selects one route. Multiple selections are invalid.
func WithAPIRoute(route APIRoute) RequestOption {
	return func(o *RequestOptions) {
		if o.routeSet {
			o.duplicateRoute = true
			return
		}
		o.routeSet = true
		o.route = route
	}
}

func (o RequestOptions) routeHeader() (string, string, error) {
	if !o.routeSet {
		return "", "", nil
	}
	if o.duplicateRoute {
		return "", "", newError(CodeConfiguration, "只能指定一个 API 路由")
	}
	switch route := o.route.(type) {
	case APIEnvironment:
		switch route {
		case APIProd:
			return HeaderAPIEnv, "prod", nil
		case APIGray:
			return HeaderAPIEnv, "gray", nil
		case APIDraft:
			return HeaderAPIEnv, "draft", nil
		}
	case APIVersion:
		if route >= 1 && route <= 2147483647 {
			return HeaderAPIVer, strconv.Itoa(int(route)), nil
		}
	}
	return "", "", newError(CodeConfiguration, "请指定有效的 API 环境或 1 至 2147483647 的版本号")
}

// WithServerRoot 请求级覆盖主网关地址（§7.3 K3；空白 = 不覆盖）。
func WithServerRoot(serverRoot string) RequestOption {
	return func(o *RequestOptions) { o.ServerRoot = serverRoot }
}

// BuildRequest 构造已签名（L2 时已加密）的请求草稿（spec §2 buildRequest），纯计算、零网络 IO。
// body 三态：nil/空字节/空串 = 无 body；[]byte 与 string 按 UTF-8 原文发送（不包 JSON 引号）；
// 其余对象经 encoding/json 编码为 UTF-8 JSON（附录 O6：time.Time 输出 `yyyy-MM-dd HH:mm:ss[.SSS]`，
// json.Number 不带指数；实现 json.Marshaler/encoding.TextMarshaler 的类型交由自身方法），
// 编码失败返回配置类错误。
func (c *Client) BuildRequest(method, path string, body any, level Level, opts ...RequestOption) (RequestDraft, error) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		return RequestDraft{}, newError(CodeConfiguration, "HTTP method 为空")
	}
	if containsControlChar(method) {
		return RequestDraft{}, newError(CodeConfiguration, "HTTP method 含控制字符（防请求行/日志注入）")
	}
	if err := validateAPIPath(path); err != nil {
		return RequestDraft{}, err
	}
	rawBody, err := normalizeBody(body)
	if err != nil {
		return RequestDraft{}, err
	}

	options := RequestOptions{}
	for _, opt := range opts {
		opt(&options)
	}
	routeName, routeValue, routeErr := options.routeHeader()
	if routeErr != nil {
		return RequestDraft{}, routeErr
	}
	serverRootOverride := strings.TrimSpace(options.ServerRoot)
	if serverRootOverride != "" {
		serverRootOverride = strings.TrimRight(serverRootOverride, "/")
		if err := sdkconfig.ValidateServerRoot(serverRootOverride); err != nil {
			return RequestDraft{}, wrapConfigError(err)
		}
	}
	// 附录 I/I2：requestId 构造即校验（fail-fast，不延迟到发送前）
	resolvedRequestID, hasRequestID, err := resolveRequestID(options.RequestID)
	if err != nil {
		return RequestDraft{}, err
	}
	// ISV D-13：subMchId 同样构造即校验
	resolvedSubMchID, hasSubMchID, err := resolveSubMchID(options.SubMchID)
	if err != nil {
		return RequestDraft{}, err
	}
	random := options.Random
	if random == nil {
		random = rand.Reader
	}
	if options.TimestampMs < 0 {
		return RequestDraft{}, newError(CodeConfiguration, "timestamp 不能为负（实际 %d）", options.TimestampMs)
	}
	timestamp := options.TimestampMs
	if timestamp == 0 {
		timestamp = time.Now().UnixMilli()
	}

	headers := map[string]string{
		HeaderAppKey:    c.appKey,
		HeaderTimestamp: strconv.FormatInt(timestamp, 10),
	}
	if options.Nonce != "" {
		if containsControlChar(options.Nonce) {
			return RequestDraft{}, newError(CodeConfiguration, "nonce 含控制字符（防头注入）")
		}
		headers[HeaderNonce] = options.Nonce
	} else {
		nonceBytes := make([]byte, 16)
		if _, err := io.ReadFull(random, nonceBytes); err != nil {
			return RequestDraft{}, newError(CodeConfiguration, "nonce 生成失败：%v", err)
		}
		headers[HeaderNonce] = hex.EncodeToString(nonceBytes)
	}
	// ISV D-13：签名前写入，signedHeaders 自动包含；缺席时头集合与旧行为完全一致
	if hasSubMchID {
		headers[HeaderSubMchID] = resolvedSubMchID
	}

	var wireBody []byte
	switch level {
	case Level0:
		wireBody = rawBody
	case Level2:
		if len(rawBody) == 0 {
			return RequestDraft{}, newError(CodeConfiguration, "L2 加密需要非空 body")
		}
		wire, encryptHeader, err := c.sealEnvelope(rawBody, random)
		if err != nil {
			return RequestDraft{}, err
		}
		wireBody = wire
		headers[HeaderEncrypt] = encryptHeader
	default:
		return RequestDraft{}, newError(CodeConfiguration, "未知加密级别 %q（支持 L0/L2）", string(level))
	}

	// D2/D3/I1：有 body（wire 字节）必产 digest 且必入签名；无 body 缺席。
	if len(wireBody) > 0 {
		headers[HeaderContentDigest] = DigestHeaderValue(c.suite, wireBody)
	}

	signedMap := map[string]string{}
	for name, value := range headers {
		signedMap[name] = value
	}
	canonical := CanonicalRequest(
		SignProtocolVersion+"/"+strconv.FormatInt(c.expiredSeconds, 10), method, path, "",
		CanonicalHeaders(signedMap))

	// D14：出向签名 userId 必须 = x-wop-appkey 头值（= c.appKey），禁止静默回退默认值。
	signature, err := signMessage(c.suite, &c.merchantPriv, []byte(c.appKey), []byte(canonical), random)
	if err != nil {
		return RequestDraft{}, err
	}

	names := make([]string, 0, len(signedMap))
	for name := range signedMap {
		names = append(names, name)
	}
	sortStrings(names)
	headers[HeaderSign] = buildSignHeader(c.suite.SecurityReq(), c.expiredSeconds, names, signature)

	// requestId 透传头（附录 I）：在签名落盘**之后**写入，保证不在 signedHeaders 冻结清单中；
	// 商户未传（含 trim 后为空）→ 缺省生成，最终头恒存在
	if !hasRequestID {
		resolvedRequestID = requestIDGen()
	}
	headers[HeaderRequestId] = resolvedRequestID
	if routeName != "" {
		headers[routeName] = routeValue
	}
	// 附录 I/I3 日志义务：出向构造点打印最终透传头值（非敏感，豁免脱敏），供网关 AccessLog 关联排查
	outboundLog.Printf("x-wop-request-id=%s %s %s", resolvedRequestID, method, path)

	return RequestDraft{Method: method, Path: path, Headers: headers, WireBody: wireBody, BaseURL: serverRootOverride}, nil
}

// sealEnvelope 构造 L2 数字信封：CSPRNG CEK + IV（I4：IV 生成点唯一）→
// 套件报文策略全文加密 → JSON 信封 → 平台公钥包装 DEK。
func (c *Client) sealEnvelope(plaintext []byte, random io.Reader) (wireBody []byte, encryptHeader string, err error) {
	cek := make([]byte, c.suite.cekLen())
	if _, err := io.ReadFull(random, cek); err != nil {
		return nil, "", newError(CodeConfiguration, "CEK 生成失败：%v", err)
	}
	iv := make([]byte, gcmIVLen)
	if _, err := io.ReadFull(random, iv); err != nil {
		return nil, "", newError(CodeConfiguration, "IV 生成失败：%v", err)
	}

	ciphertext, err := sealMessage(c.suite, plaintext, cek, iv)
	if err != nil {
		return nil, "", err
	}
	wireBody = wrapEncryptedBody(EncodeB64URL(ciphertext))

	wrapped, err := wrapDEKPayload(c.suite, &c.platformPub, []byte(buildDekPayload(c.suite.MessageAlgorithm(), cek, iv)), random)
	if err != nil {
		return nil, "", err
	}
	return wireBody, buildEncryptHeader(wrapped), nil
}

// sortStrings 原地升序排序 signedHeaders（小规模专用，见内注释）。
func sortStrings(s []string) {
	// 小切片插入排序足够（元素个数 ≤ 6）
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// Do 一站式调用：BuildRequest → Transport.Send → VerifyResponse（F6）。
// 构建或发送失败返回错误；响应校验失败时 err 携带 wop.Error（Code 可编程处理），
// VerifyResult 同时返回完整判定。非 2xx 响应抛 GatewayResponseError（§7.5）。
func (c *Client) Do(method, path string, body any, level Level, opts ...RequestOption) (VerifyResult, TransportResponse, error) {
	return c.execute(method, path, body, level, opts...)
}

// Execute 一站式调用（spec execute 语义）：签名 → 发送 → 非 2xx 拦截 → 验签解密。
func (c *Client) Execute(method, path string, body any, level Level, opts ...RequestOption) (VerifyResult, error) {
	res, _, err := c.execute(method, path, body, level, opts...)
	return res, err
}

func (c *Client) execute(method, path string, body any, level Level, opts ...RequestOption) (VerifyResult, TransportResponse, error) {
	draft, err := c.BuildRequest(method, path, body, level, opts...)
	if err != nil {
		return VerifyResult{}, TransportResponse{}, err
	}
	resp, err := c.sendWithFailover(draft)
	if err != nil {
		return VerifyResult{}, TransportResponse{}, err
	}
	if !is2xx(resp.StatusCode) {
		return VerifyResult{}, resp, &GatewayResponseError{StatusCode: resp.StatusCode, Body: resp.Body}
	}
	res := c.VerifyResponse(method, path, resp.Headers, resp.Body)
	if !res.OK {
		return res, resp, &Error{Code: res.Code, Message: res.Reason}
	}
	return res, resp, nil
}

// normalizeBody 归一请求 body；nil 一律视为无 body。
func normalizeBody(body any) ([]byte, error) {
	switch b := body.(type) {
	case nil:
		return nil, nil
	case []byte:
		return b, nil
	case string:
		return []byte(b), nil
	}
	rv := reflect.ValueOf(body)
	switch rv.Kind() {
	case reflect.String:
		return []byte(rv.String()), nil
	case reflect.Slice:
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			return rv.Bytes(), nil
		}
	}
	switch rv.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Interface, reflect.Func, reflect.Chan:
		if rv.IsNil() {
			return nil, nil
		}
	}
	return encodeBody(body)
}
