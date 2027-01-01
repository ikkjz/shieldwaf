package main

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	secretScanEnabledSetting = "secret_scan_enabled"
	secretScanActionSetting  = "secret_scan_action"
	secretScanTypesSetting   = "secret_scan_types"
	secretScanLimitSetting   = "secret_scan_limit"
	secretScanHostsSetting   = "secret_scan_hosts"

	secretScanRuleID       = "RESP-SECRET-LEAK"
	maxSecretScanBytes     = 4 << 20
	defaultSecretScanLimit = 524288
	defaultSecretTypes     = "aws,github,jwt,bearer,private_key"
)

type secretPattern struct {
	id          string
	re          *regexp.Regexp
	replacement string
}

// secretPatterns 只包含高置信、可离线识别的凭据形态。通用长 token 赋值默认不启用，
// 避免把普通业务字段（如长 UUID、占位符）大量误报为密钥。
var secretPatterns = []secretPattern{
	{
		id:          "aws_access_key",
		re:          regexp.MustCompile(`(?i)(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16,}`),
		replacement: "[REDACTED:AWS_ACCESS_KEY]",
	},
	{
		id:          "aws_secret_key",
		re:          regexp.MustCompile(`(?i)(aws_secret_access_key["']?\s*[:=]\s*["']?)([A-Za-z0-9/+=]{40,})`),
		replacement: "$1[REDACTED:AWS_SECRET_KEY]",
	},
	{
		id:          "github_token",
		re:          regexp.MustCompile(`(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{82,})`),
		replacement: "[REDACTED:GITHUB_TOKEN]",
	},
	{
		id:          "jwt",
		re:          regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
		replacement: "[REDACTED:JWT]",
	},
	{
		id:          "bearer_token",
		re:          regexp.MustCompile(`(?i)(bearer\s+)([A-Za-z0-9._~+/=-]{20,})`),
		replacement: "$1[REDACTED:BEARER_TOKEN]",
	},
	{
		id:          "private_key",
		re:          regexp.MustCompile(`(?s)-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----.*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`),
		replacement: "[REDACTED:PRIVATE_KEY]",
	},
	{
		id:          "generic_secret_assignment",
		re:          regexp.MustCompile(`(?i)((?:api[_-]?key|access[_-]?token|secret[_-]?key|password|passwd|pwd)["']?\s*[:=]\s*["']?)([A-Za-z0-9._~+/=-]{16,})`),
		replacement: "$1[REDACTED:GENERIC_SECRET]",
	},
}

var secretPatternByID = func() map[string]secretPattern {
	out := make(map[string]secretPattern, len(secretPatterns))
	for _, p := range secretPatterns {
		out[p.id] = p
	}
	return out
}()

var secretTypeAliases = map[string]string{
	"aws":     "aws_access_key",
	"github":  "github_token",
	"bearer":  "bearer_token",
	"generic": "generic_secret_assignment",
}

func canonicalSecretType(item string) (string, bool) {
	item = strings.ToLower(strings.TrimSpace(item))
	if item == "" {
		return "", false
	}
	if _, ok := secretPatternByID[item]; ok {
		return item, true
	}
	canonical, ok := secretTypeAliases[item]
	return canonical, ok
}

func parseSecretScanTypes(raw string) []string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		raw = defaultSecretTypes
	}
	var out []string
	seen := map[string]struct{}{}
	for _, item := range strings.Split(raw, ",") {
		canonical, ok := canonicalSecretType(item)
		if !ok {
			continue
		}
		if _, exists := seen[canonical]; exists {
			continue
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
	}
	return out
}

func validateSecretScanTypes(raw string) error {
	for _, item := range strings.Split(raw, ",") {
		if strings.TrimSpace(item) == "" {
			continue
		}
		if _, ok := canonicalSecretType(item); !ok {
			return fmt.Errorf("未知凭据扫描类型: %s", strings.TrimSpace(item))
		}
	}
	return nil
}

func normalizeSecretScanHosts(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		item = strings.ToLower(strings.TrimSpace(item))
		item = strings.TrimPrefix(item, "*.")
		item = strings.TrimSuffix(item, ".")
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func secretHostAllowed(host string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	host = strings.ToLower(hostOnly(host))
	for _, candidate := range allowed {
		if host == candidate || strings.HasSuffix(host, "."+candidate) {
			return true
		}
	}
	return false
}

// scanSecretBody 返回命中的规则 ID 和脱敏后的正文。未启用的规则不会参与匹配；
// 脱敏只替换命中的凭据值，保留 JSON/HTML 结构和非敏感业务文本。
func scanSecretBody(body []byte, types []string) ([]string, []byte) {
	if len(body) == 0 || len(types) == 0 {
		return nil, body
	}
	enabled := make(map[string]struct{}, len(types))
	for _, t := range types {
		enabled[t] = struct{}{}
	}
	out := body
	var hits []string
	for _, p := range secretPatterns {
		if _, ok := enabled[p.id]; !ok {
			continue
		}
		if p.re.Match(out) {
			hits = append(hits, p.id)
			out = p.re.ReplaceAll(out, []byte(p.replacement))
		}
	}
	return hits, out
}

func validateSecretScanSettings(action, types, limit, hosts string) error {
	action = strings.ToLower(strings.TrimSpace(action))
	if action == "" {
		action = "observe"
	}
	if action != "observe" && action != "block" && action != "redact" {
		return errors.New("secret_scan_action 仅支持 observe/block/redact")
	}
	if err := validateSecretScanTypes(types); err != nil {
		return err
	}
	if limit != "" {
		n, err := strconv.ParseInt(strings.TrimSpace(limit), 10, 64)
		if err != nil || n <= 0 || n > maxSecretScanBytes {
			return fmt.Errorf("secret_scan_limit 必须是 1-%d 之间的整数", maxSecretScanBytes)
		}
	}
	for _, h := range normalizeSecretScanHosts(hosts) {
		if len(h) > 253 || strings.ContainsAny(h, " \t\r\n/") {
			return fmt.Errorf("secret_scan_hosts 包含非法主机名: %s", h)
		}
	}
	return nil
}
