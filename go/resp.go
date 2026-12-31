package main

import (
	"regexp"
	"strings"
)

// 响应侧敏感信息检测（防泄漏）：只对文本类响应、且不超过 resp_scan_limit 的正文做匹配。
var respPatterns = map[string]*regexp.Regexp{
	// 18 位身份证号（含出生日期合法性粗筛 + 末位校验位 X）
	"idcard": regexp.MustCompile(`[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]`),
	// 银行卡号（13-19 位，常见 BIN：62/4/5）
	"bankcard": regexp.MustCompile(`\b(?:62\d{14,17}|4\d{15}|5[1-5]\d{14})\b`),
	// 中国大陆手机号
	"mobile": regexp.MustCompile(`(?:\+?86[-\s]?)?\b1[3-9]\d{9}\b`),
}

// ScanResponse 返回命中的敏感类型列表。
func ScanResponse(body []byte, types []string) []string {
	var hits []string
	for _, t := range types {
		re := respPatterns[t]
		if re == nil {
			continue
		}
		if re.Match(body) {
			hits = append(hits, t)
		}
	}
	return hits
}

func parseRespTypes(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(strings.ToLower(p))
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func isTextContentType(ct string) bool {
	ct = strings.ToLower(ct)
	return strings.HasPrefix(ct, "text/") || strings.Contains(ct, "json") ||
		strings.Contains(ct, "xml") || strings.Contains(ct, "javascript")
}
