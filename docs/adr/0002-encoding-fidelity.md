# ADR: DTO 请求体编码保真（Go）

- 状态: Accepted
- 基线: `5c2838c`（origin/main）
- 范围: `body_encode.go`、`client.go`（`normalizeBody`）、`body_encoding_test.go`、`README.md`、`README.en.md`

跨语言契约见 wop-specs 附录 O6（F13 / A11，验收向量 V1–V14），本文只记本仓实现决策。

## 背景与裁决

原实现把 DTO 直接交给 `encoding/json`：`time.Time` 输出 RFC3339Nano（`T` 分隔、小数位可变、
保留原时区），不符合平台契约 `yyyy-MM-dd HH:mm:ss[.SSS]`（+08:00 墙钟）；`json.Number("1E+21")`
保留指数，不符合「原 digits、不带指数」。裁决：只在 `normalizeBody` 的 DTO → JSON 一条路径上
改写，其余签名、digest、L2 信封与 `[]byte`/`string` 原文路径不变。不含 `time.Time` 与
带指数 `json.Number` 的 body 原样交给 `json.Marshal`，线上字节逐字节不变。

### 1. 哨兵改写，而不是影子结构体类型

结构体字段的静态类型是 `time.Time`，无法用 `reflect` 塞入 `string`。曾评估用 `reflect.StructOf`
构造「同形影子结构体」（把 `time.Time` 字段换成 `string`），被否决：

- `StructOf` 生成的运行期类型不参与 GC，按请求构造即无界增长；缓存也不能消除下述形状问题。
- `StructOf` 在内嵌具名类型带方法且不在首字段、内嵌接口带未导出方法、`**T` 或指向接口的
  内嵌指针等常见形状直接 panic（reflect Issue 15924）。
- 递归类型（如树节点）构造不出有限的影子类型。
- 未导出的匿名结构体字段无法整体搬移到新类型。

采用哨兵改写：copy-on-write 克隆 body，静态类型保持不变，把每个 `time.Time` 叶子换成唯一哨兵
时刻（9000-01-01T00:00:00 + 08:00，纳秒 = 序号+1），`json.Marshal` 后把带引号的哨兵 token
替换为 O6.4 字面量。结构体字段解析、tag、`omitempty`、内嵌扁平化与冲突消解、map 排序与转义
全部仍由 `encoding/json` 原生完成。每个 `time.Time` 契约为从原始时刻计算，哨兵只作占位序号。

### 2. 占位符冲突检测

商户字符串可能恰好等于哨兵字面量。改写后的输出出现哨兵 token 时，再编码一次原始 body：
若同一 token 出现在原始输出中，判配置类错误（fail-closed），不猜测哪一个是时间值。
扫描按字节定位 `"9000-` 且跳过被奇数个反斜杠转义的引号，避免匹配字符串内部的 `\"9000-`。
同一哨兵序号不会被两处复用；未在输出中出现的哨兵（被结构体字段冲突丢弃）无害。

### 3. 时间形态与时区

`t.In(time.FixedZone("CST", 8*3600))` 后按截断到毫秒：秒的纳秒部分为 0 用
`2006-01-02 15:04:05`，非零用 `2006-01-02 15:04:05.000`（Go 的 `.000` 截断而非四舍五入）。
换算到 +08:00 后的年份必须落在 [0, 9999]：`time.Time.MarshalJSON` 本就拒绝越界年份，这里保持
同类配置类错误并带位置。Go 无纯日期类型，V7 不适用（附录 O6.7）。

### 4. json.Number 去指数

`json.Number` 值位置按 JSON 十进制文法校验后展开指数：保留原 digits 与尾随 0，`1.10` 不变，
`1E+21` → `1000000000000000000000`；展开结果超过 4096 字符判配置类错误，避免指数放大
内存。非法字面量（如 `NaN`）原样交给 `encoding/json` 报错。map 键位置的 `json.Number` 是
JSON 字符串键，不改写。二进制浮点（`float32`/`float64`）不改写，保持标准库最短往返表示，
`NaN`/`±Inf` 仍由 `encoding/json` 报配置类错误。

### 5. 遍历边界

- `time.Time` 与 `*time.Time`（含多级指针）在逃生口判定前改写；其余实现 `json.Marshaler` 或
  `encoding.TextMarshaler` 的类型（值或指针接收者）不进入，由自身方法接管（O6.7）。
- 进入遍历的字段与 `encoding/json` 一致：跳过 `json:"-"` 与未导出非匿名/非结构体字段；
  未导出匿名结构体（含指向结构体的指针）的导出字段参与输出，同样遍历。未导出匿名值嵌入
  可经赋值其导出子字段改写；未导出匿名指针嵌入无法替换指针，判配置类错误并指明位置。
- interface 取动态值；slice/array 逐元素；map 改写值、以及 `time.Time`（含 interface 内的）
  键。map 时间键格式化后与另一时间键或字符串键重复、或时间键年份越界时判配置类错误，
  不静默合并；`time.Duration` 与其他命名类型不改写。
- 指针环按当前路径上的指针/非空 slice 数据指针/map 指针识别；嵌套深度上限 1000；
  二者均为配置类错误并带位置。错误信息路径段为 `.Go字段名`、`[index]`、`[key]`。

### 6. 错误时机

全部编码失败（含 `encoding/json` 自身的不可编码类型与 `NaN`）在 `normalizeBody` 返回
`CodeConfiguration`，早于 nonce、digest、签名与任何网络 IO；`BuildRequest` 返回零值草稿。

## 不做

- 不改写自定义 `Marshaler` / `TextMarshaler` 内部的时间或十进制。
- 不识别 `time.Time` 的命名派生类型与 `time.Duration`。
- 不新增导出符号与运行时依赖，不改变 `[]byte`/`string` 原文路径。
