package wop

import (
	"strconv"
	"strings"
)

// 网关访问模式取值（x-wop-access-mode 头）。
// 商户流量由网关分流规则控制，SDK 仅接受运维预览通道的 preview。
const (
	// AccessModePreview 运维预览通道：必须同时指定 APIVersion。
	AccessModePreview = "preview"
)

// resolveAccessMode 校验并归一化网关访问模式头 x-wop-access-mode 的值：
//  1. trim（G2 TrimAll 同集）前为空或 trim 后为空 → 视为未设置（ok=false，头缺席）；
//  2. trim 后仅接受 preview，大小写敏感；其余值即拒（发布类配置错误）。
//
// 返回 trim 后上行值；ok=false 表示未设置。
func resolveAccessMode(raw string) (resolved string, ok bool, err error) {
	if raw == "" {
		return "", false, nil
	}
	trimmed := strings.Trim(raw, requestIDTrimChars)
	if trimmed == "" {
		return "", false, nil
	}
	if trimmed != AccessModePreview {
		return "", false, newError(CodeConfiguration,
			"accessMode 仅接受 preview（运维预览通道）；商户流量由网关分流规则控制")
	}
	return trimmed, true, nil
}

// resolveAPIVersion 校验网关 API 版本号头 x-wop-api-version 的值：
//  1. 未设置（零值且未显式传入）→ 头缺席；
//  2. 负数、或显式传入 0 → 拒（版本号必须为正整数）。
//
// 返回十进制字符串；ok=false 表示未设置。explicitlySet 区分「零值默认」与
// 「WithAPIVersion 显式传 0」，保证显式非法值不会被静默忽略。
func resolveAPIVersion(version int, explicitlySet bool) (resolved string, ok bool, err error) {
	if version < 0 || (version == 0 && explicitlySet) {
		return "", false, newError(CodeConfiguration, "apiVersion 必须为正整数（实际 %d）", version)
	}
	if version == 0 {
		return "", false, nil
	}
	return strconv.Itoa(version), true, nil
}
