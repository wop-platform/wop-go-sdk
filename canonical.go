package wop

import (
	"sort"
	"strings"
)

// CanonicalHeaders 构造规范标头（F2）：名称 lowercase + TrimAll + urlencode，
// 值 TrimAll + urlencode，按名称 ASCII 升序，行间 '\n' 连接，尾行不加 '\n'。
func CanonicalHeaders(headers map[string]string) string {
	if len(headers) == 0 {
		return ""
	}
	// 先按原始名称 ASCII 升序定序再折叠：大小写碰撞时后写覆盖，输出确定（G2 取值不定义，§2 要求同输入同输出）。
	rawNames := make([]string, 0, len(headers))
	for name := range headers {
		rawNames = append(rawNames, name)
	}
	sort.Strings(rawNames)
	sorted := make(map[string]string, len(headers))
	names := make([]string, 0, len(headers))
	for _, rawName := range rawNames {
		key := strings.ToLower(TrimAll(rawName))
		if _, exists := sorted[key]; !exists {
			names = append(names, key)
		}
		sorted[key] = TrimAll(headers[rawName])
	}
	sort.Strings(names)
	var b strings.Builder
	for i, name := range names {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(URLEncodeJava(name))
		b.WriteByte(':')
		b.WriteString(URLEncodeJava(sorted[name]))
	}
	return b.String()
}

// CanonicalRequest 组装 5 段规范请求（F2）：
//
//	authString\nhttpRequestMethod\ncanonicalURI\ncanonicalQueryString\ncanonicalHeaders
//
// POST 的 canonicalQueryString 为空串，分隔空行不可省略；
// method 统一大写。Go string 零值即 ""，天然等价网关 build 的 null→"" 合并。
func CanonicalRequest(authString, method, canonicalURI, canonicalQueryString, canonicalHeaders string) string {
	return authString + "\n" +
		strings.ToUpper(strings.TrimSpace(method)) + "\n" +
		canonicalURI + "\n" +
		canonicalQueryString + "\n" +
		canonicalHeaders
}
