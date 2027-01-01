package main

import (
	"regexp"
	"strings"
)

const redactedValue = "[REDACTED]"

var (
	redactQuerySecretRe = regexp.MustCompile(`(?i)([?&][^=&]*(?:password|passwd|pwd|secret|token|access[_-]?key|api[_-]?key|authorization|auth)[^=&]*=)([^&]*)`)
	redactKVSecretRe    = regexp.MustCompile(`(?i)((?:password|passwd|pwd|secret|token|access[_-]?key|api[_-]?key|authorization|x-auth-token|x-api-key)[^=:\s]*[:=]\s*)([^\s&,;]+)`)
	redactBearerRe      = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+`)
	redactIDCardRe      = regexp.MustCompile(`\b\d{6}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9Xx]\b`)
	redactBankCardRe    = regexp.MustCompile(`\b\d{16,19}\b`)
	redactMobileRe      = regexp.MustCompile(`\b1[3-9]\d{9}\b`)
)

func luhnValid(digits string) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

func maskDigits(value string, keepLeft, keepRight int) string {
	if len(value) <= keepLeft+keepRight {
		return redactedValue
	}
	return value[:keepLeft] + strings.Repeat("*", len(value)-keepLeft-keepRight) + value[len(value)-keepRight:]
}

func redactQueryString(rawQuery string) string {
	return redactQuerySecretRe.ReplaceAllString(rawQuery, "$1"+redactedValue)
}

func redactURLPath(path string) string {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		query := redactQueryString(path[i+1:])
		query = redactText(query)
		return path[:i] + "?" + query
	}
	return redactText(path)
}

// redactText 用于事件详情、审计详情、UA 等自由文本。它只做日志展示/落盘脱敏，
// 不参与规则检测；规则引擎仍在请求处理阶段使用原始请求。
func redactText(input string) string {
	if input == "" {
		return ""
	}
	out := redactBearerRe.ReplaceAllString(input, "$1"+redactedValue)
	out = redactKVSecretRe.ReplaceAllString(out, "$1"+redactedValue)

	out = redactIDCardRe.ReplaceAllStringFunc(out, func(s string) string {
		return maskDigits(s, 6, 4)
	})
	out = redactBankCardRe.ReplaceAllStringFunc(out, func(s string) string {
		if luhnValid(s) {
			return maskDigits(s, 6, 4)
		}
		return s
	})
	out = redactMobileRe.ReplaceAllStringFunc(out, func(s string) string {
		return maskDigits(s, 3, 4)
	})
	return out
}

func redactEvent(e Event) Event {
	e.Path = redactURLPath(e.Path)
	e.UA = redactText(e.UA)
	e.Detail = redactText(e.Detail)
	return e
}

func redactAuditEntry(e AuditEntry) AuditEntry {
	e.Target = redactText(e.Target)
	e.Detail = redactText(e.Detail)
	return e
}

// redactURLUserInfo 脱敏 URL 中的 user:pass@host，例如联邦节点地址误带凭据。
func redactURLUserInfo(raw string) string {
	if raw == "" {
		return ""
	}
	scheme := ""
	rest := raw
	if i := strings.Index(raw, "://"); i >= 0 {
		scheme = raw[:i+3]
		rest = raw[i+3:]
	}
	at := strings.Index(rest, "@")
	if at <= 0 {
		return redactText(raw)
	}
	slash := strings.IndexAny(rest[at:], "/?#")
	end := at + 1
	if slash >= 0 {
		end = at + slash
	}
	return scheme + redactedValue + "@" + rest[at+1:end] + rest[end:]
}
