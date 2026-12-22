# WOP Go SDK
[![Go Reference](https://pkg.go.dev/badge/github.com/wop-platform/wop-go-sdk.svg)](https://pkg.go.dev/github.com/wop-platform/wop-go-sdk)
[![CI](https://github.com/wop-platform/wop-go-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/wop-platform/wop-go-sdk/actions/workflows/ci.yml)
[![Mutation Gate](https://github.com/wop-platform/wop-go-sdk/actions/workflows/mutation.yml/badge.svg)](https://github.com/wop-platform/wop-go-sdk/actions/workflows/mutation.yml)
[![Release](https://img.shields.io/github/v/release/wop-platform/wop-go-sdk)](https://github.com/wop-platform/wop-go-sdk/releases)
[![License: MIT](https://img.shields.io/github/license/wop-platform/wop-go-sdk)](LICENSE)

[![Go 1.27+](https://img.shields.io/badge/go-1.27%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Coverage](https://img.shields.io/badge/coverage-99.1%25-brightgreen)](https://github.com/wop-platform/wop-go-sdk/actions/workflows/ci.yml)
[![Mutation Kill](https://img.shields.io/badge/mutation_kill-84.9%25%20(%E5%8F%A3%E5%BE%84B)-blueviolet)](https://github.com/wop-platform/wop-specs/pull/5)
[![Gherkin](https://img.shields.io/badge/bdd-18%20scenarios-orange)](features/wop_gateway.feature)
![CodeRabbit Pull Request Reviews](https://img.shields.io/coderabbit/prs/github/wop-platform/wop-go-sdk?utm_source=oss&utm_medium=github&utm_campaign=wop-platform%2Fwop-go-sdk&labelColor=171717&color=FF570A&link=https%3A%2F%2Fcoderabbit.ai&label=CodeRabbit+Reviews)

> **WOP · 万联易达开放平台** 官方 Go SDK —— 协议与黄金向量真源：[wop-specs](https://github.com/wop-platform/wop-specs)

WOP 网关商户侧官方 Go 客户端库：封装协议核心（套件解析、canonicalRequest、结构化签名、
content-digest、L2 数字信封、验签解密）与 HTTP 适配层，商户无需理解线上字节格式即可安全对接。

- 协议真源：[crypto-strategy-spec.md](https://github.com/wop-platform/wop-specs/blob/main/crypto/crypto-strategy-spec.md)（v0.3-reviewed）+ [wop-sdk-spec.md](https://github.com/wop-platform/wop-specs/blob/main/sdk/wop-sdk-spec.md)（v1.0-ratified）
- 向量真源：[crypto-vectors.json](https://github.com/wop-platform/wop-specs/blob/main/crypto/crypto-vectors.json)（本仓 fixture 为字节级副本，禁手改）
- 四套件全支持：`WOP-RSA2048-SHA256` / `WOP-RSA3072-SHA256` / `WOP-RSA4096-SHA256`（crypto/rsa）与 `WOP-SM2-SM3`（emmansun/gmsm）
- 零非白名单依赖：运行时依赖仅 [emmansun/gmsm](https://github.com/emmansun/gmsm)（国密算法唯一指定路径，勿用 tjfoc/gmsm——无 GCM）

## 快速开始

```go
package main

import (
	"fmt"

	wop "github.com/wop-platform/wop-go-sdk"
)

func main() {
	client, err := wop.NewClient(wop.Config{
		AppKey:             "app_test_001",
		SecurityReq:        "WOP-RSA2048-SHA256", // 或 WOP-RSA4096-SHA256 / WOP-SM2-SM3
		MerchantPrivateKey: merchantPrivateKeyPEM,
		PlatformPublicKey:  platformPublicKeyPEM,
		GatewayBaseURL:     "https://wop.example.com",
	})
	if err != nil {
		panic(err) // 配置类错误，语义明确，可直接用于接入自查
	}

	// 一站式：L2 加密 + 签名 → 发送 → F6 校验（验签→digest→DEK 解包→alg 族比对→解密）
	result, resp, err := client.Do("POST", "/gateway/logistics.order.query",
		[]byte(`{"waybillNo":"W202607200001"}`), wop.Level2)
	if err != nil {
		if we, ok := err.(*wop.Error); ok {
			fmt.Println("错误码:", we.Code) // 可编程处理；验签/解密类错误对外模糊（I7）
		}
		return
	}
	fmt.Println("HTTP", resp.StatusCode, "明文:", string(result.Plaintext))
}
```

自带 HTTP 栈时直接消费 `RequestDraft`（纯函数产出，零网络 IO）：

```go
draft, err := client.BuildRequest("POST", "/gateway/secure.api", body, wop.Level2)
// draft.Headers / draft.WireBody 交给任意 HTTP 客户端发送
```

回调校验（平台 → 商户，canonical URI 取回调 path）：

```go
res := client.VerifyCallback(callbackURL, http.Header(req.Header), body)
if !res.OK {
	log.Printf("回调校验失败: [%s] %s", res.Code, res.Reason)
	return
}
handle(res.Plaintext)
```

## 指定 API 环境或版本

已获 API 授权的商户可为单次请求选择以下一项。

- 按环境调用时，`x-wop-api-env` 可选 `prod`、`gray`、`draft`。例如 `wop.WithAPIRoute(wop.APIDraft)`。
- 按版本调用时，`x-wop-api-ver` 使用 API 业务版本号（1 至 2147483647），请勿填写版本记录 ID。例如 `wop.WithAPIRoute(wop.APIVersion(8))`。

SDK 在签名完成后追加所选请求头，两个头均不参与签名。重复传入 `WithAPIRoute` 会在发送前报错。省略路由时沿用默认路由。网关地址和 API 路径保持不变。

## ISV 子商户身份（ISV D-13）

代子商户调用业务 API 时，按请求传 `WithSubMchID`（值 = 子商户 `plf_co_id`）：

```go
_, err := client.BuildRequest("POST", "/gateway/order/create", body, wop.Level0,
	wop.WithSubMchID("PLF-SUB-001"))
// 一站式调用：
_, _, err = client.Do("POST", "/gateway/order/create", body, wop.Level0,
	wop.WithSubMchID("PLF-SUB-001"))
```

SDK 在签名前写入 `x-wop-sub-mch-id`，并自动纳入 `x-wop-sign` 的 signedHeaders。
首尾空白 trim 后发送；仅接受可打印 ASCII（0x20–0x7E）、无内部空白、≤128 字符，
违规返回 `wop.Error`（`CodeConfiguration`）。不传或纯空白 = 应用自身身份，头缺席，
请求头集合与签名与旧版逐字节一致（AC-20）。该头仅在网关子商户灰度放行且应用为
ISV 应用（`app_type=20`）时生效。

## 请求级 serverRoot 覆盖（config-spec §7.3 K3）

单笔请求投递到指定网关（如灰度/联调环境），按请求传 `WithServerRoot`：

```go
// 一站式调用：
_, _, err = client.Do("POST", "/gateway/order/create", body, wop.Level0,
	wop.WithServerRoot("https://gray.example.com/gateway"))
// 分步构建：
draft, err = client.BuildRequest("POST", "/gateway/order/create", body, wop.Level0,
	wop.WithServerRoot("https://gray.example.com/gateway"))
```

覆盖地址经与构造期相同的校验（HTTPS 绝对 URL、拒绝 query/fragment/user-info，K20）并归一
（trim、去尾斜杠），非法值调用即返回 `wop.Error`（`CodeConfiguration`）且不发起发送。
该笔候选集 = `[覆盖地址]`：单次投递并显式下发完整地址（自定义 `Transport` 经
`RequestDraft.BaseURL` 收到），**关闭 Failover**——失败异常原样上抛，不切备用、
不产生「网关地址不可用」消息；请求只构建一次，签名与不覆盖时逐字节等价。
传空白（`""`/空白串）= 不覆盖，行为与旧版完全一致。

## 密钥准备（D12 分发契约）

| 密钥 | 格式 | 说明 |
|---|---|---|
| RSA 商户私钥 | PKCS#8 DER，PEM 或 Base64 单行 | 位数须与套件一致（3072/4096），不符报配置类错误 |
| RSA 平台公钥 | X.509 SPKI DER，PEM 或 Base64 单行 | 平台下发格式 |
| SM2 商户私钥 | 32 字节大端标量 d，Base64 | `04‖X‖Y` 对应公钥由 d·G 派生校验 |
| SM2 平台公钥 | 未压缩点 `04‖X‖Y`（65 字节），Base64 | 解析时校验在 sm2p256v1 曲线上 |

密钥入参一律为字符串（PEM 块或 Base64 单行，容忍折行）；解析失败全部返回配置类
`wop.Error`（明确指出问题），帮助商户自查。RSA 公钥分发统一 SPKI；SM2 线上格式三钉：
签名裸 `r‖s` 64 字节、密文 `C1C3C2` 裸拼接、禁 ASN.1/DER。

## L0 / L2 示例

```go
// L0 明文：仅签名 + content-digest（无 body 时 digest 头缺席，D2）
draft, _ := client.BuildRequest("POST", "/gateway/open.api", body, wop.Level0)

// L2 全文数字信封：
//   CSPRNG CEK(32B AES / 16B SM4) + IV(12B) → GCM 加密 → {"encrypted":"<b64url>"} 信封
//   DEK 载荷 alg$key$iv 经平台公钥包装（RSA-OAEP 双 SHA-256+空 label / SM2）→ x-wop-encrypt: L2;dek=...
//   content-digest 覆盖密文载体（摘要对象 = 线上原始字节）
//   L2 需要非空 body：body 归一为 none（nil/空串/空字节/typed nil）时构造即拒，
//   返回配置类 wop.Error（相对旧版是可见行为变更）
draft, _ = client.BuildRequest("POST", "/gateway/secure.api", body, wop.Level2)
```

请求 body 接受三类输入（`BuildRequest` / `Do` / `Execute` 同一口径）：

```go
type OrderQuery struct {
	WaybillNo string `json:"waybillNo"`
}

// DTO：本地经 encoding/json 编码为 UTF-8 JSON，digest 与 L2 加密覆盖编码后的字节
client.Do("POST", "/gateway/logistics.order.query", OrderQuery{WaybillNo: "W202607200001"}, wop.Level2)
// string：UTF-8 原文发送，不包 JSON 引号
client.Do("POST", "/gateway/x", `{"waybillNo":"W1"}`, wop.Level0)
// []byte：原样发送（既有调用方线上字节不变）
client.Do("POST", "/gateway/x", []byte(`{"waybillNo":"W1"}`), wop.Level0)
// nil / 空串 / 空 []byte：无 body，x-wop-content-digest 缺席（D2）
client.Do("POST", "/gateway/x", nil, wop.Level0)
```

命名 string/[]byte 类型（如 `type MyStr string`、`type Raw []byte`）与 `string`/`[]byte`
同样按原文发送；typed nil 指针、nil map、nil slice 同样按无 body 处理。
编码失败（chan、func、循环引用等）在签名与任何网络 IO 之前返回配置类 `wop.Error`。
不承诺跨语言 JSON 字节一致：字段顺序、浮点格式与 Unicode 转义由各语言编码器决定。

DTO 编码保真（附录 O6）：

- 时间：`time.Time`（含 `*time.Time`）输出 `yyyy-MM-dd HH:mm:ss`，亚秒非零追加 `.SSS`（截断到
  毫秒），带时区值换算到 +08:00 墙钟；换算后年份须在 0001–9999 内，越界报配置类错误。Go 无纯日期类型。
- 十进制：`json.Number` 保留原 digits 且不带指数（`1.10` 输出 `1.10`，`1E+21` 输出
  `1000000000000000000000`，展开超 4096 字符报配置类错误）；`float32`/`float64` 保持标准库
  最短往返表示。
- 逃生口：实现 `json.Marshaler` 或 `encoding.TextMarshaler` 的类型不改写，由自身方法接管；
  指针接收者方法按 Go 1.27 `encoding/json` 规则仅在可寻址值上生效，未生效时逐字段编码并
  改写其中的时间。`omitzero` 零值字段保持省略。
- 错误：`NaN`/`±Inf`、chan、func、循环引用、嵌套超过 1000 层、格式化后重复的时间 map 键、
  未导出匿名指针嵌入等在签名与任何网络 IO 之前返回配置类 `wop.Error`（`Code == wop.CodeConfiguration`）。

可测试性钩子：`WithTimestamp` / `WithNonce` / `WithRandom` 注入确定性随机源后
`BuildRequest` 同输入字节级一致（幂等重放断言）；生产环境请勿固定随机源——
GCM 同密钥下 IV 复用即协议不变式 I4 违规。

## 向量自测（conformance）

黄金向量 fixture `internal/testdata/crypto-vectors.json` 是协议真源的字节副本（禁手改），
本地与 CI 消费同一副本：

```bash
go test ./... -covermode=atomic -coverprofile=cover.out -coverpkg=.   # 全量测试（含向量 conformance）
go tool cover -func=cover.out | grep total                # 语句覆盖率 ≥98%（当前 99.1%）
```

覆盖面（spec 附录 B.2 / D9）：

- 正向量字节级：SHA-256/SM3 摘要、RSA2048/3072/4096 签名（PKCS#1 v1.5 确定性）、
  SM2 fixed-k 签名（裸 r‖s）与加密（C1C3C2）、AES-256-GCM / SM4-GCM（ciphertext‖tag）、
  OAEP 解包、DEK 载荷组装
- 负向量全拒：MGF1-SHA1 陷阱密文（F2 头号跨语言漂移源）、C1C2C3 旧国标顺序、
  63/65 字节签名、DER 签名、带 `=` 的 base64url、跨族 digest 标签/securityReq、
  篡改签名/密文/摘要
- 不变式矩阵：`invariants_test.go` 以 `spec:<ID>` 注释索引逐条对账
  （D2/I1/I2/I3/I5/I7/F2/F7/D9），Go 无原生分支计数，以显式负向量清单替代（spec §3 约定）

## 错误处理与模糊化（I7）

| Code | 分类 | 对外语义 |
|---|---|---|
| `CONFIG` / `SUITE_PARSE` / `SUITE_UNSUPPORTED` / `PROTOCOL` | 配置/解析/支持/协议 | **明确**指出问题（鉴权前可判定的公开协议知识） |
| `DIGEST_MISMATCH` | 完整性 | 明确"摘要不匹配" |
| `VERIFY_FAILED` | 验签 | **模糊**："签名验证失败"（固定文案，无细节） |
| `DECRYPT_FAILED` | 解密 | **模糊**："解密失败"（不区分 tag 失败/密钥不符，防 oracle） |
| `ALG_MISMATCH` | 一致性 | 明确（公开映射知识，I3 允许提前拒） |

## Transport

```go
// 默认 net/http 适配器
wop.DefaultTransport{HTTPClient: http.DefaultClient, BaseURL: "https://wop.example.com"}

// 桥接自带 http.RoundTripper（连接池/中间件复用）
tr := wop.RoundTripperTransport(myRoundTripper, baseURL)

// 函数适配（测试 mock）
tr := wop.TransportFunc(func(d wop.RequestDraft) (wop.TransportResponse, error) { ... })
```

自定义 `Transport` 收到含本次目标 `RequestDraft.BaseURL` 的草稿；`DefaultTransport` 与
`RoundTripperTransport` 按它切换网关。若自写 `TransportFunc` 忽略 `BaseURL`（只认构造期或
固定地址），多候选时会重复投递同一地址——K22「已尝试 N 个」按**实际尝试次数**计（规格字面）。
禁跟随重定向（§7.4.1）由适配器自理，SDK 只保证上述两个默认适配器不跟随。

## 破坏性变更（0.x）

0.x 线累计改变三处默认行为，升级前须评估：

1. **Do/Execute 非 2xx 行为**：网关返回非 2xx 时，不再把响应体送入
   `VerifyResponse`，而是直接返回 `*GatewayResponseError`（携带 `StatusCode`
   与原始 `Body`，§7.5 K5）。原先"非 2xx 响应也走验签管线、以验签失败报错"
   的路径消失；依赖旧行为做错误分支的调用方须改为断言 `*GatewayResponseError`。
2. **默认 transport 超时**：`Config.Transport` 未注入时，默认 HTTP 客户端从
   零超时（无限等待）改为 **10s 连接超时 / 30s 响应头超时**（可通过配置
   `httpClient.connectTimeout` / `httpClient.readTimeout` 覆盖，缺省
   10000/30000ms）。慢网关调用**首字节 >30s 将超时报错**——长轮询/慢接口
   场景须显式调大 `readTimeout` 或自注入无超时 `Transport`。
3. **程序化构造校验网关地址**：`NewClient` / `NewFromConfig` 现在与 JSON 加载
   同口径校验 `ServerRoot`（别名 `GatewayBaseURL`）与 `BackupServerRoots`：须为
   HTTPS 绝对 URL，不得含 query、fragment 或 user-info，否则构造期返回
   `configuration` 类错误（如 `serverRoot 不得含 user-info: ...`，JSON 加载
   同样拒绝 user-info）。`ServerRoot` 留空仍合法：不带主网关地址，投递目标由
   `BackupServerRoots`、请求级 `WithServerRoot` 或自定义 `Transport` 的 `BaseURL` 提供。
   但 `BackupServerRoots` 中的空串/空白项不合法：构造期即报错
   （`backupServerRoots[0] 不是合法 URL: 空值`），与 JSON 加载及 Java SDK 同口径。
   备用网关错误消息里的索引是 JSON 数组下标，**从 0 起**：首项报 `backupServerRoots[0]`。
   拒绝消息不回显凭据：`user-info` 拒绝只报 host（解析不出 host 时不带后缀，
   如 `serverRoot 不得含 user-info`）；其他拒绝回显的是剥离 `user-info`
   后的地址，且解析不出 host 时原串含 `@` 不回显地址、只报类别（如 `serverRoot 不是合法 URL`），
   原串不含 `@` 照旧回显原地址。

## 能力边界与阶段（K9 诚实披露）

- **Failover（备用网关切换）已生效**（config-spec §7.3）：候选集 = `[serverRoot] ++ backupServerRoots`
  （去重保序），尝试上限 `1 + min(maxRetryCount, 候选数 - 1)`；`maxRetryCount` 缺省 **3**，
  显式 **0** 生效（只打主网关、不切备用；程序化以 `&0` 表达，`nil` 取缺省）；仅连接阶段失败切下一台
  （DNS 不可达 / 连接拒绝 / 路由不可达 / **连接超时**），读超时与任何 HTTP 状态码不重试。
  未配 `backupServerRoots` 时不发生 Failover，底层异常原样上抛；
  请求级覆盖 `serverRoot`（`WithServerRoot`，K3）时本笔仅投递覆盖地址，同样不切备用。
  密钥轮换重置请用 `config.ClearCache()` + `ResetDefault()`（K26）。
- **请求级覆盖（凭证/HTTP 超时）属 P1 目标，尚未实现**：当前请求级选项支持
  主网关地址覆盖（`WithServerRoot`，K3）、`x-wop-request-id` 透传（附录 I，
  `WithRequestID`）与 ISV 子商户身份头（D-13，`WithSubMchID`）。

## 🧩 WOP 生态导航 | Ecosystem

| 类别 | 组件 |
|------|------|
| 协议与向量真源 | [wop-specs](https://github.com/wop-platform/wop-specs) —— crypto-strategy-spec · wop-sdk-spec · 黄金测试向量 |
| 官方 SDK（六语言） | [Java](https://github.com/wop-platform/wop-java-sdk) · [Go](https://github.com/wop-platform/wop-go-sdk) · [Python](https://github.com/wop-platform/wop-python-sdk) · [PHP](https://github.com/wop-platform/wop-php-sdk) · [.NET](https://github.com/wop-platform/wop-dotnet-sdk) · [TypeScript](https://github.com/wop-platform/wop-typescript-sdk) |
| 浏览器工作台 | [wop-web-tools](https://github.com/wop-platform/wop-web-tools) —— 密钥生成 · 报文联调 · 国密 · 六语言代码片段 |
| Agent 技能包 | [wop-skills](https://github.com/wop-platform/wop-skills) —— 零代码调用 · 联调对拍 · 62 错误码排错 |
| 平台服务（企业内部） | 统一接入网关 · 核心逻辑服务 · 回调服务 · 开发者门户 · 文档中心 |

## License

MIT
