package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
)

const (
	secretScanSiteRulesSetting = "secret_scan_site_rules"
	maxSecretSiteRules         = 12
	maxSecretSiteRulesBytes    = 8192
	secretSiteRuleIDPattern    = `^[A-Za-z0-9_-]{1,64}$`
)

var secretSiteRuleIDRe = regexp.MustCompile(secretSiteRuleIDPattern)

var (
	secretSiteRulesCacheMu sync.Mutex
	secretSiteRulesRaw     string
	secretSiteRulesCache   []SecretSiteRule
)

// SecretSiteRule 是可选的按 Host 覆盖策略。未填写的 action/types/limit 继承全局配置；
// enabled=false 可对指定 Host 关闭凭据扫描。规则按数组顺序首条匹配生效。
type SecretSiteRule struct {
	ID      string   `json:"id"`
	Name    string   `json:"name,omitempty"`
	Enabled *bool    `json:"enabled,omitempty"`
	Hosts   []string `json:"hosts"`
	Action  string   `json:"action,omitempty"`
	Types   []string `json:"types,omitempty"`
	Limit   *int64   `json:"limit,omitempty"`
}

type secretSiteRuleJSON struct {
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	Enabled *bool           `json:"enabled"`
	Hosts   json.RawMessage `json:"hosts"`
	Host    json.RawMessage `json:"host"`
	Action  string          `json:"action"`
	Types   json.RawMessage `json:"types"`
	Limit   *int64          `json:"limit"`
}

func parseSecretStringOrList(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || strings.TrimSpace(string(raw)) == "null" {
		return nil, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "[") {
		var items []string
		if err := json.Unmarshal(raw, &items); err != nil {
			return nil, fmt.Errorf("数组字段必须是字符串数组: %w", err)
		}
		return items, nil
	}
	var one string
	if err := json.Unmarshal(raw, &one); err != nil {
		return nil, fmt.Errorf("字段必须是字符串或字符串数组: %w", err)
	}
	return strings.Split(one, ","), nil
}

func (r *SecretSiteRule) UnmarshalJSON(data []byte) error {
	var aux secretSiteRuleJSON
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	r.ID = strings.TrimSpace(aux.ID)
	r.Name = strings.TrimSpace(aux.Name)
	r.Enabled = aux.Enabled
	r.Action = strings.ToLower(strings.TrimSpace(aux.Action))
	r.Limit = aux.Limit

	hosts, err := parseSecretStringOrList(aux.Hosts)
	if err != nil {
		return err
	}
	singularHosts, err := parseSecretStringOrList(aux.Host)
	if err != nil {
		return err
	}
	hosts = append(hosts, singularHosts...)
	r.Hosts = normalizeSecretScanHosts(strings.Join(hosts, ","))

	if strings.TrimSpace(string(aux.Types)) == "[]" {
		return fmt.Errorf("types 不能为空；如要关闭该 Host 扫描请设置 enabled=false")
	}
	types, err := parseSecretStringOrList(aux.Types)
	if err != nil {
		return err
	}
	for _, item := range types {
		canonical, ok := canonicalSecretType(item)
		if !ok {
			return fmt.Errorf("未知凭据扫描类型: %s", strings.TrimSpace(item))
		}
		r.Types = append(r.Types, canonical)
	}
	return nil
}

func normalizeSecretSiteRules(raw string) ([]SecretSiteRule, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []SecretSiteRule{}, nil
	}
	if len(raw) > maxSecretSiteRulesBytes {
		return nil, fmt.Errorf("凭据扫描站点规则不能超过 %d 字节", maxSecretSiteRulesBytes)
	}
	var rules []SecretSiteRule
	if err := json.Unmarshal([]byte(raw), &rules); err != nil {
		return nil, fmt.Errorf("凭据扫描站点规则 JSON 无法解析: %w", err)
	}
	if len(rules) > maxSecretSiteRules {
		return nil, fmt.Errorf("最多配置 %d 条凭据扫描站点规则", maxSecretSiteRules)
	}

	seen := map[string]struct{}{}
	for i := range rules {
		rule := &rules[i]
		if rule.ID == "" {
			rule.ID = fmt.Sprintf("SECRET-SITE-%02d", i+1)
		}
		if !secretSiteRuleIDRe.MatchString(rule.ID) {
			return nil, fmt.Errorf("第 %d 条站点规则 ID 只能包含字母、数字、下划线和连字符（1-64 位）", i+1)
		}
		if _, exists := seen[rule.ID]; exists {
			return nil, fmt.Errorf("凭据扫描站点规则 ID 重复: %s", rule.ID)
		}
		seen[rule.ID] = struct{}{}

		if rule.Name == "" {
			rule.Name = fmt.Sprintf("站点规则-%d", i+1)
		}
		if len(rule.Name) > 64 {
			rule.Name = rule.Name[:64]
		}
		if len(rule.Hosts) == 0 {
			return nil, fmt.Errorf("站点规则 %s 至少需要一个 host", rule.ID)
		}
		for _, h := range rule.Hosts {
			if len(h) > 253 || strings.ContainsAny(h, " \t\r\n/") {
				return nil, fmt.Errorf("站点规则 %s 包含非法主机名: %s", rule.ID, h)
			}
		}
		if rule.Action != "" && rule.Action != "observe" && rule.Action != "block" && rule.Action != "redact" {
			return nil, fmt.Errorf("站点规则 %s 的 action 仅支持 observe/block/redact", rule.ID)
		}
		if rule.Limit != nil && (*rule.Limit <= 0 || *rule.Limit > maxSecretScanBytes) {
			return nil, fmt.Errorf("站点规则 %s 的 limit 必须在 1-%d 之间", rule.ID, maxSecretScanBytes)
		}
		if rule.Types != nil && len(rule.Types) == 0 {
			return nil, fmt.Errorf("站点规则 %s 的 types 不能为空；如需关闭请设置 enabled=false", rule.ID)
		}
		if rule.Enabled == nil {
			enabled := true
			rule.Enabled = &enabled
		}
	}
	return rules, nil
}

func canonicalSecretSiteRulesJSON(rules []SecretSiteRule) (string, error) {
	if rules == nil {
		rules = []SecretSiteRule{}
	}
	data, err := json.Marshal(rules)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func secretSiteRulesForRaw(raw string) []SecretSiteRule {
	raw = strings.TrimSpace(raw)
	secretSiteRulesCacheMu.Lock()
	defer secretSiteRulesCacheMu.Unlock()
	if secretSiteRulesRaw == raw && secretSiteRulesCache != nil {
		return secretSiteRulesCache
	}
	rules, err := normalizeSecretSiteRules(raw)
	if err != nil {
		rules = []SecretSiteRule{}
	}
	secretSiteRulesRaw = raw
	secretSiteRulesCache = rules
	return rules
}

type secretScanPolicy struct {
	enabled bool
	action  string
	types   []string
	limit   int64
	source  string
}

func effectiveSecretScanPolicy(host string, globalEnabled bool, globalAction string, globalTypes []string,
	globalLimit int64, globalHosts []string, rules []SecretSiteRule) secretScanPolicy {
	if !globalEnabled {
		return secretScanPolicy{enabled: false, source: "disabled"}
	}
	globalAction = strings.ToLower(strings.TrimSpace(globalAction))
	if globalAction == "" {
		globalAction = "observe"
	}
	if len(globalTypes) == 0 {
		globalTypes = parseSecretScanTypes(defaultSecretTypes)
	}
	if globalLimit <= 0 {
		globalLimit = defaultSecretScanLimit
	}
	if globalLimit > maxSecretScanBytes {
		globalLimit = int64(maxSecretScanBytes)
	}

	for _, rule := range rules {
		if !secretHostAllowed(host, rule.Hosts) {
			continue
		}
		if rule.Enabled != nil && !*rule.Enabled {
			return secretScanPolicy{enabled: false, source: rule.ID}
		}
		action := globalAction
		if rule.Action != "" {
			action = rule.Action
		}
		types := globalTypes
		if len(rule.Types) > 0 {
			types = rule.Types
		}
		limit := globalLimit
		if rule.Limit != nil {
			limit = *rule.Limit
		}
		return secretScanPolicy{enabled: true, action: action, types: types, limit: limit, source: rule.ID}
	}

	if !secretHostAllowed(host, globalHosts) {
		return secretScanPolicy{enabled: false, source: "global-host-scope"}
	}
	return secretScanPolicy{enabled: true, action: globalAction, types: globalTypes, limit: globalLimit, source: "global"}
}

func (s *Server) secretScanPolicyForHost(host string) secretScanPolicy {
	if s == nil || s.store == nil {
		return secretScanPolicy{enabled: false, source: "no-store"}
	}
	rules := secretSiteRulesForRaw(s.store.Setting(secretScanSiteRulesSetting))
	return effectiveSecretScanPolicy(
		host,
		s.store.SettingBool(secretScanEnabledSetting, false),
		s.store.Setting(secretScanActionSetting),
		parseSecretScanTypes(s.store.Setting(secretScanTypesSetting)),
		int64(s.store.SettingInt(secretScanLimitSetting, 524288)),
		normalizeSecretScanHosts(s.store.Setting(secretScanHostsSetting)),
		rules,
	)
}
