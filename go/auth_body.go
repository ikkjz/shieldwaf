package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

var authBodyIDRegex = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

const (
	authSeqBodyEnabledSetting  = "auth_seq_body_enabled"
	authSeqBodyStatusesSetting = "auth_seq_body_statuses"
	authSeqBodyLimitSetting    = "auth_seq_body_limit"
	authSeqBodyRulesSetting    = "auth_seq_body_rules"

	defaultAuthSeqBodyStatuses = "200"
	defaultAuthSeqBodyLimit    = 524288
	maxAuthSeqBodyLimit        = 4194304
	maxAuthBodyRules           = 16
)

// AuthBodyRule 描述 HTTP 200 + 业务错误码/错误文案的登录失败响应规则。
// 所有范围字段均为空时：路径沿用登录端点正则，状态码沿用全局 body 状态码配置。
type AuthBodyRule struct {
	ID         string   `json:"id"`
	Name       string   `json:"name,omitempty"`
	Enabled    *bool    `json:"enabled,omitempty"`
	Paths      []string `json:"paths,omitempty"`
	Statuses   []int    `json:"statuses,omitempty"`
	JSONFields []string `json:"json_fields,omitempty"`
	Values     []string `json:"values,omitempty"`
	Keywords   []string `json:"keywords,omitempty"`
	Regex      string   `json:"regex,omitempty"`
	Match      string   `json:"match,omitempty"`

	re *regexp.Regexp `json:"-"`
}

type authBodyMatch struct {
	RuleID string
	Kind   string
}

func normalizeAuthBodyRules(raw string) ([]AuthBodyRule, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []AuthBodyRule{}, nil
	}
	var rules []AuthBodyRule
	if err := json.Unmarshal([]byte(raw), &rules); err != nil {
		return nil, fmt.Errorf("登录响应体规则 JSON 无法解析: %w", err)
	}
	if len(rules) > maxAuthBodyRules {
		return nil, fmt.Errorf("最多配置 %d 条登录响应体规则", maxAuthBodyRules)
	}

	seen := map[string]struct{}{}
	for i := range rules {
		rule := &rules[i]
		if rule.ID == "" {
			rule.ID = fmt.Sprintf("AUTH-BODY-%02d", i+1)
		}
		rule.ID = strings.TrimSpace(rule.ID)
		if !authBodyIDRegex.MatchString(rule.ID) {
			return nil, fmt.Errorf("第 %d 条规则 ID 只能包含字母、数字、下划线和连字符（1-64 位）", i+1)
		}
		if _, ok := seen[rule.ID]; ok {
			return nil, fmt.Errorf("登录响应体规则 ID 重复: %s", rule.ID)
		}
		seen[rule.ID] = struct{}{}

		if rule.Enabled == nil {
			enabled := true
			rule.Enabled = &enabled
		}
		rule.Paths = cleanNonEmptyList(rule.Paths)
		rule.JSONFields = cleanNonEmptyList(rule.JSONFields)
		rule.Values = cleanNonEmptyList(rule.Values)
		rule.Keywords = cleanNonEmptyList(rule.Keywords)
		rule.Regex = strings.TrimSpace(rule.Regex)
		rule.Match = strings.ToLower(strings.TrimSpace(rule.Match))
		if rule.Match == "" {
			rule.Match = "any"
		}
		if rule.Match != "any" && rule.Match != "all" {
			return nil, fmt.Errorf("规则 %s 的 match 仅支持 any/all", rule.ID)
		}
		if len(rule.Statuses) == 0 {
			rule.Statuses = nil
		}
		for _, status := range rule.Statuses {
			if status < 100 || status > 599 {
				return nil, fmt.Errorf("规则 %s 包含非法 HTTP 状态码 %d", rule.ID, status)
			}
		}
		if len(rule.Paths) == 0 && len(rule.Statuses) == 0 &&
			len(rule.JSONFields) == 0 && len(rule.Values) == 0 &&
			len(rule.Keywords) == 0 && rule.Regex == "" {
			return nil, fmt.Errorf("规则 %s 至少需要一个匹配条件（JSON 字段值、关键字或正则）", rule.ID)
		}
		if len(rule.JSONFields) > 0 && len(rule.Values) == 0 {
			return nil, fmt.Errorf("规则 %s 配置了 JSON 字段但缺少 values", rule.ID)
		}
		if len(rule.Values) > 0 && len(rule.JSONFields) == 0 {
			rule.JSONFields = []string{"code", "status", "ret", "error.code", "error_code", "errno"}
		}
		if rule.Regex != "" {
			re, err := regexp.Compile("(?i)" + rule.Regex)
			if err != nil {
				return nil, fmt.Errorf("规则 %s 正则无效: %w", rule.ID, err)
			}
			rule.re = re
		}
	}
	return rules, nil
}

func canonicalAuthBodyRulesJSON(rules []AuthBodyRule) (string, error) {
	if rules == nil {
		rules = []AuthBodyRule{}
	}
	data, err := json.Marshal(rules)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func cleanNonEmptyList(items []string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Server) authBodyRules() []AuthBodyRule {
	raw := s.store.Setting(authSeqBodyRulesSetting)
	s.authBodyMu.Lock()
	defer s.authBodyMu.Unlock()
	if s.authBodyRaw == raw {
		return s.authBodyRulesCache
	}
	rules, err := normalizeAuthBodyRules(raw)
	if err != nil {
		// 管理 API 已阻止非法 JSON；运行时损坏时不影响主流程，只跳过响应体规则。
		rules = nil
	}
	s.authBodyRaw = raw
	s.authBodyRulesCache = rules
	return rules
}

func (s *Server) authBodyInspectionEligible(resp *http.Response) bool {
	if resp == nil || resp.Request == nil || !s.store.SettingBool(authSeqEnabledSetting, false) ||
		!s.store.SettingBool(authSeqBodyEnabledSetting, false) {
		return false
	}
	if len(s.authBodyRules()) == 0 {
		return false
	}
	if s.loginRegexp() == nil || !s.loginRegexp().MatchString(resp.Request.URL.Path) {
		return false
	}
	if resp.Header.Get("Content-Encoding") != "" &&
		!strings.EqualFold(resp.Header.Get("Content-Encoding"), "identity") {
		return false
	}
	if !isTextContentType(resp.Header.Get("Content-Type")) {
		return false
	}
	limit := s.store.SettingInt(authSeqBodyLimitSetting, defaultAuthSeqBodyLimit)
	if limit <= 0 {
		limit = defaultAuthSeqBodyLimit
	}
	if limit > maxAuthSeqBodyLimit {
		limit = maxAuthSeqBodyLimit
	}
	return resp.Body != nil && resp.ContentLength >= 0 && resp.ContentLength <= int64(limit)
}

func readAuthResponseBody(resp *http.Response) ([]byte, bool) {
	if resp == nil || resp.Body == nil {
		return nil, false
	}
	limit := int64(defaultAuthSeqBodyLimit)
	if resp.ContentLength > 0 {
		limit = resp.ContentLength
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	_ = resp.Body.Close()
	if err != nil || int64(len(data)) > limit {
		return nil, false
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	resp.ContentLength = int64(len(data))
	resp.Header.Set("Content-Length", strconv.Itoa(len(data)))
	return data, true
}

func (s *Server) matchAuthBody(r *http.Request, status int, body []byte) authBodyMatch {
	if r == nil || len(body) == 0 {
		return authBodyMatch{}
	}
	for _, rule := range s.authBodyRules() {
		if rule.Enabled == nil || !*rule.Enabled {
			continue
		}
		if len(rule.Statuses) > 0 {
			if !statusInIntList(status, rule.Statuses) {
				continue
			}
		} else if !statusCodeInList(status, s.store.Setting(authSeqBodyStatusesSetting)) {
			continue
		}
		if len(rule.Paths) > 0 && !pathMatchesPrefixList(r.URL.Path, strings.Join(rule.Paths, ",")) {
			continue
		}
		if kind := rule.matchBody(body); kind != "" {
			return authBodyMatch{RuleID: rule.ID, Kind: kind}
		}
	}
	return authBodyMatch{}
}

func (rule *AuthBodyRule) matchBody(body []byte) string {
	bodyLower := strings.ToLower(string(body))
	jsonMatched := false
	keywordMatched := false
	regexMatched := false
	jsonConfigured := len(rule.JSONFields) > 0 && len(rule.Values) > 0
	keywordConfigured := len(rule.Keywords) > 0
	regexConfigured := rule.re != nil

	if jsonConfigured {
		fields, _ := parseBodyFields(map[string]string{"content-type": "application/json"}, body)
		for _, field := range rule.JSONFields {
			for key, values := range fields {
				if !jsonFieldMatches(key, field) {
					continue
				}
				for _, value := range values {
					for _, wanted := range rule.Values {
						if strings.EqualFold(strings.TrimSpace(value), strings.TrimSpace(wanted)) {
							jsonMatched = true
						}
					}
				}
			}
		}
	}
	if keywordConfigured {
		for _, keyword := range rule.Keywords {
			if keyword != "" && strings.Contains(bodyLower, strings.ToLower(keyword)) {
				keywordMatched = true
				break
			}
		}
	}
	if regexConfigured && rule.re.Match(body) {
		regexMatched = true
	}

	if rule.Match == "all" {
		if jsonConfigured && !jsonMatched {
			return ""
		}
		if keywordConfigured && !keywordMatched {
			return ""
		}
		if regexConfigured && !regexMatched {
			return ""
		}
	} else {
		if jsonMatched {
			return "json"
		}
		if keywordMatched {
			return "keyword"
		}
		if regexMatched {
			return "regex"
		}
		return ""
	}

	if jsonMatched {
		return "json"
	}
	if keywordMatched {
		return "keyword"
	}
	if regexMatched {
		return "regex"
	}
	return ""
}

func jsonFieldMatches(actual, wanted string) bool {
	actual = strings.ToLower(strings.TrimSpace(actual))
	wanted = strings.ToLower(strings.TrimSpace(wanted))
	if actual == wanted {
		return true
	}
	// 允许配置 data.code，同时匹配嵌套对象中的 code；数组字段仍使用 flatten 后的完整键。
	return strings.HasSuffix(actual, "."+wanted)
}

func statusInIntList(status int, values []int) bool {
	for _, wanted := range values {
		if status == wanted {
			return true
		}
	}
	return false
}

func validHTTPStatusList(raw string) bool {
	for _, item := range splitList(raw) {
		n, err := strconv.Atoi(item)
		if err != nil || n < 100 || n > 599 {
			return false
		}
	}
	return true
}
