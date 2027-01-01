package main

import (
	"fmt"
	"mime"
	"regexp"
	"strings"
)

const (
	bodyAttackEnabledSetting = "body_attack_scan_enabled"
	bodyAttackActionSetting  = "body_attack_action"
	bodyAttackTypesSetting   = "body_attack_content_types"
	bodyAttackIncludeSetting = "body_attack_include_fields"
	bodyAttackExcludeSetting = "body_attack_exclude_fields"

	defaultBodyAttackContentTypes = "application/json,application/x-www-form-urlencoded,multipart/form-data"
	defaultBodyAttackAction       = "observe"
)

type bodyAttackRule struct {
	ID       string
	Name     string
	Category string
	Pattern  *regexp.Regexp
}

var bodyAttackRules = []bodyAttackRule{
	{
		ID:       "BODY-SQL-INJECTION",
		Name:     "请求体 SQL 注入特征",
		Category: "body_attack",
		Pattern:  regexp.MustCompile(`(?is)\bunion\b\s+[A-Za-z0-9_.*(),\s` + "`" + `]{0,80}?\bselect\b|\bselect\b\s+[A-Za-z0-9_.*(),\s` + "`" + `]{0,100}?\bfrom\b|\b(?:or|and)\b\s*['"]?\d+(?:\.\d+)?['"]?\s*=\s*['"]?\d+|\b(?:sleep|benchmark|waitfor\s+delay)\s*\(`),
	},
	{
		ID:       "BODY-XSS-INJECTION",
		Name:     "请求体 XSS 注入特征",
		Category: "body_attack",
		Pattern:  regexp.MustCompile(`(?is)<\s*script\b[^>]*>[\s\S]*?<\s*/\s*script\s*>|\bon(?:error|load|click|mouseover|focus)\s*=\s*(?:["']?\s*)(?:javascript:|alert\s*\(|eval\s*\(|fetch\s*\(|XMLHttpRequest|import\s*\()|javascript\s*:\s*(?:alert|eval|fetch|document\.cookie)`),
	},
	{
		ID:       "BODY-CMD-INJECTION",
		Name:     "请求体命令注入特征",
		Category: "body_attack",
		Pattern:  regexp.MustCompile(`(?i)(?:^|[\s;&|` + "`" + `$()])\s*(?:rm\s+-rf?|cat\s+/etc/passwd|wget\s+https?://|curl\s+https?://|nc\s+-e\b|bash\s+-i\b|/bin/sh\b)|\$\s*\(\s*(?:cat|id|whoami|uname|rm|wget|curl)\b|` + "`" + `\s*(?:cat|id|whoami|rm|wget|curl)\b`),
	},
	{
		ID:       "BODY-PATH-TRAVERSAL",
		Name:     "请求体目录穿越特征",
		Category: "body_attack",
		Pattern:  regexp.MustCompile(`(?i)(?:\.\.(?:/|\\)+(?:etc/passwd|win\.ini|proc/self/environ)|(?:/etc/passwd|c:\\windows\\win\.ini))`),
	},
}

func bodyAttackEnabled(st *Store) bool {
	return st != nil && st.SettingBool(bodyAttackEnabledSetting, false)
}

func bodyAttackAction(st *Store) string {
	if st == nil {
		return defaultBodyAttackAction
	}
	action := strings.ToLower(strings.TrimSpace(st.Setting(bodyAttackActionSetting)))
	if action != "block" {
		return defaultBodyAttackAction
	}
	return "block"
}

var bodyAttackMediaTypePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+.-]*/(?:[A-Za-z0-9][A-Za-z0-9+.-]*|\*)$`)

func validBodyAttackMediaType(mediaType string) bool {
	return bodyAttackMediaTypePattern.MatchString(strings.TrimSpace(mediaType))
}

func bodyAttackMediaType(headers map[string]string) string {
	contentType := strings.TrimSpace(headers["content-type"])
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	}
	return strings.ToLower(mediaType)
}

func fieldPathListed(patterns []string, fieldPath string) bool {
	fieldPath = strings.ToLower(strings.TrimSpace(fieldPath))
	if fieldPath == "" {
		return false
	}
	for _, pattern := range patterns {
		p := strings.ToLower(strings.TrimSpace(pattern))
		if p == "" {
			continue
		}
		if fieldPath == p || strings.HasPrefix(fieldPath, p+".") || strings.HasPrefix(fieldPath, p+"[") {
			return true
		}
	}
	return false
}

func bodyFieldAllowed(entry BodyFieldEntry, mediaType, bodyKind string, allowedTypes, includeFields, excludeFields []string) bool {
	if entry.Name == "" || entry.Value == "" {
		return false
	}
	// multipart 上传文件的二进制内容不按文本注入规则扫描；文件名元信息仍扫描。
	if entry.File && entry.FileName != "" && !strings.HasSuffix(entry.Name, ".filename") {
		return false
	}
	if len(allowedTypes) > 0 {
		matchedType := false
		for _, allowed := range allowedTypes {
			if allowed == mediaType || (strings.HasSuffix(allowed, "/*") && strings.HasPrefix(mediaType, strings.TrimSuffix(allowed, "/*")+"/")) {
				matchedType = true
				break
			}
		}
		if !matchedType {
			return false
		}
	}
	if len(includeFields) > 0 && !fieldPathListed(includeFields, entry.Name) {
		return false
	}
	if len(excludeFields) > 0 && fieldPathListed(excludeFields, entry.Name) {
		return false
	}
	return true
}

// detectBodyAttacks 对 JSON/form/multipart 解析后的字段值执行高置信注入检测。
// 命中事件只包含字段路径和规则名，不记录原始字段值；字段级白名单/豁免优先。
func detectBodyAttacks(st *Store, path, ip string, headers map[string]string, entries []BodyFieldEntry, bodyKind string) []Match {
	if !bodyAttackEnabled(st) || len(entries) == 0 {
		return nil
	}
	mediaType := bodyAttackMediaType(headers)
	allowedTypes := splitList(st.Setting(bodyAttackTypesSetting))
	if len(allowedTypes) == 0 {
		allowedTypes = splitList(defaultBodyAttackContentTypes)
	}
	includeFields := splitList(st.Setting(bodyAttackIncludeSetting))
	excludeFields := splitList(st.Setting(bodyAttackExcludeSetting))

	var matches []Match
	seen := map[string]bool{}
	for _, entry := range entries {
		if !bodyFieldAllowed(entry, mediaType, bodyKind, allowedTypes, includeFields, excludeFields) {
			continue
		}
		value := decodeValue(entry.Value)
		if len(value) > 131072 {
			value = value[:131072]
		}
		for _, rule := range bodyAttackRules {
			if seen[rule.ID] || !rule.Pattern.MatchString(value) {
				continue
			}
			if ok, _ := ruleExempt(st.Whitelist(), rule.ID, path); ok {
				continue
			}
			exemptValues := map[string][]string{entry.Name: {value}}
			if ok, hitID := fieldExempt(st.Whitelist(), rule.ID, path, nil, exemptValues, bodyKind); ok {
				st.RecordWhitelistHit(hitID, path, rule.ID, ip)
				continue
			}
			seen[rule.ID] = true
			matches = append(matches, Match{
				RuleID:   rule.ID,
				Name:     fmt.Sprintf("%s（字段 %s）", rule.Name, entry.Name),
				Category: rule.Category,
				Severity: 4,
				Action:   bodyAttackAction(st),
				Target:   "body:" + entry.Name,
			})
		}
	}
	return matches
}
