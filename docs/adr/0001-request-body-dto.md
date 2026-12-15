# ADR: 请求 body 支持 DTO 传参（Go）

- 状态: Accepted
- 基线: `0a57b67`（origin/main）
- 范围: `client.go`（`BuildRequest` / `Do` / `Execute` 签名与 `normalizeBody`）、
  `body_test.go`、`internal/api/api.golden`、`README.md`、`README.en.md`

跨语言契约见 wop-specs 附录 O（三类输入与 O5 L2 非空约束），本文只记本仓实现决策。

## 背景与裁决

商户此前必须自己 `json.Marshal` 成 `[]byte` 再调用请求入口，序列化口径容易与 digest
错位。裁决：`BuildRequest` / `Do` / `Execute` 的 body 参数从 `[]byte` 改为 `any`，
四个入口共用 `normalizeBody` 把输入归一为 wire 字节，之后进入既有 digest、签名与
L2 信封链路。归一化只用标准库 `encoding/json`，不新增运行时依赖。

### 1. 用 `reflect` 而非纯类型断言

`case []byte` 与 `case string` 匹配不到命名类型（`type MyStr string`、`type Raw []byte`），
纯类型断言会把它们送进 `json.Marshal`，线上字节变成 JSON 引号包裹的字符串或 base64。
`reflect` 按 `Kind` 判 `String` 与元素为 `uint8` 的 `Slice`，命名类型与基础类型走同一
原文路径；再用 `IsNil` 把 typed nil 指针、map、slice、interface、func、chan 归为无 body，
避免 `json.Marshal` 把它们编码成 `null`。nil 的 `func` 与 `chan` 提前归 none，非 nil
仍落入 `json.Marshal` 并报配置类错误。

### 2. 空 body 归一为无 body，不编码成 `null` 或 `{}`

`nil`、空 `[]byte`、空 `string`、typed nil 指针/map/slice 归一为 `nil` 或长度 0 的切片。
下游以 `len` 判定：`len(wireBody) > 0` 才产 `x-wop-content-digest`（D2），L2 以
`len(rawBody) == 0` 拒绝。若把 typed nil 交给 `json.Marshal`，线上会多出 4 字节
`null` 与对应 digest，违背空 body 语义。非 nil 的空 map `{}` 与非 nil 的空 slice
仍是值对象，按标准编码器输出 `{}` 与 `[]`。

### 3. L2 在 Level2 分支用 `len(rawBody) == 0` 判定（附录 O5）

`normalizeBody` 不接收 level，L0 与 L2 共用同一归一结果。L0 需要保留空 body 为合法
无 body 请求；只有 L2 要求非空 body，因此校验放在 `BuildRequest` 的 `Level2` 分支、
`sealEnvelope` 之前：拒绝发生在签名与任何网络 IO 之前，返回 `newError(CodeConfiguration,
"L2 加密需要非空 body")`。校验覆盖已归一后的全部 none 形态（含空字节、空串与 typed nil）。

### 4. body 参数改 `any` 是编译期破坏性变更

Go 没有方法重载，新增并存入口只会让调用点二选一。`body []byte` 改为 `any` 后，既有
`[]byte` 实参仍可编译且线上字节、头与签名不变；代价是方法类型改变：以 `(*Client).BuildRequest`
等方法值赋给具体函数类型的调用方会编译失败。apidiff 恰报告 3 处不兼容变更
（`BuildRequest`、`Do`、`Execute`），金样在同一 PR 重生成，提交以 `feat(api)!` 与
`BREAKING CHANGE:` footer 标记并触发 major 版本。

## 不做

- 不改 `VerifyResponse` / `VerifyCallback`，响应与回调方向仍只接收原始字节与字符串。
- 不做跨语言 JSON 字节一致承诺，不新增跨语言黄金向量。
- 不新增运行时依赖。
- 不改既有 `[]byte` 调用方的线上字节、头集合与签名结果。

## 证据

- `body_test.go`：`TestBuildRequest_BodyForms` 覆盖 nil、空 `[]byte`、空 `string`、
  原文 `[]byte`/`string`、struct/map/slice DTO、命名类型、typed nil 指针/map/slice；
  digest 用 `crypto/sha256` 独立复算。`TestBuildRequest_DTOJSONRoundTrip` 断言
  `wireBody` 反解 JSON 等于输入；`TestBuildRequest_UnserializableBodyIsLocalError`
  断言 chan 返回 `CodeConfiguration` 且不触网；`TestBuildRequest_L2DTO` 断言 L2 解密
  明文等于 JSON 字节；`TestBuildRequest_L2TypedNilPointer` 断言 L2 none 构造即拒。
- `go run golang.org/x/exp/cmd/apidiff -m -allow-internal internal/api/api.golden .`
  空报告；对 `origin/main` 旧金样报告 3 处不兼容变更，即上述三个方法。
- `go test ./... -covermode=atomic -coverprofile=cover.out -coverpkg=.` 224 用例通过，
  总语句覆盖率 98.6%，`normalizeBody` 100%。
