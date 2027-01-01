package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
)

const (
	apiRateRulesSetting  = "api_rate_rules"
	apiRateRulesEnabled  = "api_rate_rules_enabled"
	maxAPIRateRules      = 32
	apiRateRuleIDPattern = `^[A-Za-z0-9_-]{1,32}$`
)

var apiRateRuleIDRe = regexp.MustCompile(apiRateRuleIDPattern)

// APIRateRule 是一条独立的 API 配额策略。结构化规则启用后，命中规则的请求使用
// 独立键和阈值；未命中结构化规则时仍回退到 2.14 的单条兼容配置。
type APIRateRule struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Enabled    bool     `json:"enabled"`
	Paths      []string `json:"paths"`
	Methods    []string `json:"methods"`
	Scope      string   `json:"scope"`
	CountMode  string   `json:"count_mode"`
	Statuses   []int    `json:"statuses"`
	Threshold  int      `json:"threshold"`
	Window     float64  `json:"window"`
	BanMinutes *int     `json:"ban_minutes"`
}

// UnmarshalJSON 让省略 enabled 的新规则默认为启用，避免 JSON 零值导致规则静默关闭。
func (r *APIRateRule) UnmarshalJSON(data []byte) error {
	type alias APIRateRule
	var aux struct {
		alias
		Enabled    *bool `json:"enabled"`
		BanMinutes *int  `json:"ban_minutes"`
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	*r = APIRateRule(aux.alias)
	if aux.Enabled == nil {
		r.Enabled = true
	} else {
		r.Enabled = *aux.Enabled
	}
	if aux.BanMinutes != nil {
		r.BanMinutes = aux.BanMinutes
	}
	return nil
}

func newAPIRateRuleID() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("ar_%d", os.Getpid())
	}
	return "ar_" + hex.EncodeToString(b)
}

func normalizeAPIRateRules(raw string) ([]APIRateRule, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []APIRateRule{}, nil
	}
	var rules []APIRateRule
	if err := json.Unmarshal([]byte(raw), &rules); err != nil {
		return nil, fmt.Errorf("API 配额规则 JSON 格式错误: %w", err)
	}
	if len(rules) > maxAPIRateRules {
		return nil, fmt.Errorf("最多配置 %d 条 API 配额规则，当前 %d", maxAPIRateRules, len(rules))
	}

	seen := make(map[string]bool, len(rules))
	for i := range rules {
		r := &rules[i]
		r.ID = strings.TrimSpace(r.ID)
		if r.ID == "" {
			r.ID = newAPIRateRuleID()
		}
		if !apiRateRuleIDRe.MatchString(r.ID) {
			return nil, fmt.Errorf("第 %d 条规则 ID 只能使用 1-32 位字母、数字、下划线或连字符", i+1)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("API 配额规则 ID 重复: %s", r.ID)
		}
		seen[r.ID] = true

		r.Name = strings.TrimSpace(r.Name)
		if r.Name == "" {
			r.Name = fmt.Sprintf("规则-%d", i+1)
		}
		if len(r.Name) > 64 {
			r.Name = r.Name[:64]
		}

		if len(r.Paths) == 0 {
			return nil, fmt.Errorf("规则 %s 至少需要一个路径前缀", r.ID)
		}
		paths := make([]string, 0, len(r.Paths))
		for _, p := range r.Paths {
			p = strings.ToLower(strings.TrimSpace(p))
			if p == "" || !strings.HasPrefix(p, "/") || strings.Contains(p, "?") {
				return nil, fmt.Errorf("规则 %s 的路径前缀非法: %q", r.ID, p)
			}
			if p != "/" {
				p = strings.TrimRight(p, "/")
			}
			paths = append(paths, p)
		}
		r.Paths = paths

		methods := make([]string, 0, len(r.Methods))
		for _, m := range r.Methods {
			m = strings.ToUpper(strings.TrimSpace(m))
			if m == "" {
				continue
			}
			if !validHTTPMethod(m) {
				return nil, fmt.Errorf("规则 %s 包含不支持的 HTTP 方法: %s", r.ID, m)
			}
			methods = append(methods, m)
		}
		r.Methods = methods

		r.Scope = strings.ToLower(strings.TrimSpace(r.Scope))
		if r.Scope == "" {
			r.Scope = "prefix"
		}
		switch r.Scope {
		case pathGroupExact, "exact", pathGroupTemplate, "normalized", "prefix":
		default:
			return nil, fmt.Errorf("规则 %s 的 scope 只能是 prefix/path/template", r.ID)
		}

		r.CountMode = strings.ToLower(strings.TrimSpace(r.CountMode))
		if r.CountMode == "" {
			r.CountMode = "request"
		}
		if r.CountMode != "request" && r.CountMode != "response" {
			return nil, fmt.Errorf("规则 %s 的 count_mode 只能是 request/response", r.ID)
		}

		if len(r.Statuses) == 0 {
			r.Statuses = []int{401, 403, 404, 429}
		}
		for _, code := range r.Statuses {
			if code < 100 || code > 599 {
				return nil, fmt.Errorf("规则 %s 的状态码必须在 100-599 之间", r.ID)
			}
		}

		if r.Threshold < 0 {
			return nil, fmt.Errorf("规则 %s 的阈值不能为负数", r.ID)
		}
		if r.Threshold == 0 {
			r.Threshold = 120
		}
		if r.Window <= 0 {
			r.Window = 60
		}
		if r.BanMinutes == nil {
			defaultBanMinutes := 10
			r.BanMinutes = &defaultBanMinutes
		}
		if *r.BanMinutes < 0 {
			return nil, fmt.Errorf("规则 %s 的封禁时长不能为负数", r.ID)
		}
	}
	return rules, nil
}

func validHTTPMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
		return true
	default:
		return false
	}
}

func canonicalAPIRateRulesJSON(rules []APIRateRule) (string, error) {
	data, err := json.MarshalIndent(rules, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func (s *Server) apiRateRules() []APIRateRule {
	raw := s.store.Setting(apiRateRulesSetting)
	s.apiRulesMu.RLock()
	if s.apiRulesRaw == raw {
		rules := s.apiRulesCache
		s.apiRulesMu.RUnlock()
		return rules
	}
	s.apiRulesMu.RUnlock()

	s.apiRulesMu.Lock()
	defer s.apiRulesMu.Unlock()
	if s.apiRulesRaw == raw {
		return s.apiRulesCache
	}
	rules, err := normalizeAPIRateRules(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "shieldwaf: 忽略非法 API 配额规则: %v\n", err)
		rules = nil
	}
	s.apiRulesRaw = raw
	s.apiRulesCache = rules
	return rules
}

func apiRateRuleKey(ruleID, dimension, ip, host string) string {
	return "api-rate-rule|" + ruleID + "|" + dimension + "|" + ip + "|" + host
}

func apiRateRuleBanMinutes(rule APIRateRule) int {
	if rule.BanMinutes == nil {
		return 10
	}
	return *rule.BanMinutes
}

// selectAPIRateRule 选择最具体的匹配规则（最长路径前缀）。同一请求只进入一条结构化配额，
// 避免多条重叠规则对同一请求重复计数。
func (s *Server) selectAPIRateRule(r *http.Request, mode string, status int) (APIRateRule, string, bool) {
	if r == nil || !s.store.SettingBool(apiRateRulesEnabled, false) {
		return APIRateRule{}, "", false
	}
	return chooseAPIRateRule(s.apiRateRules(), r, mode, status, s.store.Setting("api_path_normalize"), s.pathTemplateRules())
}

func chooseAPIRateRule(rules []APIRateRule, r *http.Request, mode string, status int, normalizeMode string, customRules []PathTemplateRule) (APIRateRule, string, bool) {
	if r == nil {
		return APIRateRule{}, "", false
	}
	best := APIRateRule{}
	bestPrefix := ""
	bestLen := -1
	for _, rule := range rules {
		if !rule.Enabled || rule.CountMode != mode {
			continue
		}
		if !methodAllowed(r.Method, strings.Join(rule.Methods, ",")) {
			continue
		}
		prefix, ok := matchAPIRatePrefix(r.URL.Path, strings.Join(rule.Paths, ","))
		if !ok {
			continue
		}
		if mode == "response" && !statusCodeInList(status, strings.Join(intsToStrings(rule.Statuses), ",")) {
			continue
		}
		if len(prefix) > bestLen {
			best = rule
			bestPrefix = prefix
			bestLen = len(prefix)
		}
	}
	if bestLen < 0 {
		return APIRateRule{}, "", false
	}
	dimension := apiRateDimension(r, bestPrefix, best.Scope, normalizeMode, customRules)
	return best, dimension, true
}

func intsToStrings(values []int) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		out = append(out, fmt.Sprintf("%d", v))
	}
	return out
}

func (s *Server) enforceAPIRateRuleRequest(w http.ResponseWriter, r *http.Request, rule APIRateRule, dimension string) bool {
	ip := s.clientIP(r)
	if ip == "" || s.store.IsBanned(ip) {
		return true
	}
	host := hostOnly(r.Host)
	key := apiRateRuleKey(rule.ID, dimension, ip, host)
	count := s.limit.Hit(key, rule.Window)
	if rule.Threshold <= 0 || count <= rule.Threshold {
		return true
	}

	ua := r.Header.Get("User-Agent")
	banMinutes := apiRateRuleBanMinutes(rule)
	if banMinutes > 0 {
		reason := fmt.Sprintf("API 多规则配额超限 %d 次（规则 %s/%s，%s %s，维度 %s）",
			count, rule.ID, rule.Name, r.Method, r.URL.Path, dimension)
		s.ban(ip, banMinutes, reason, "api-rate")
		eid := s.record(ip, host, r, "API_RATE", "api_rate", "ban", 429, ua, reason)
		s.bump("blocked")
		s.block(w, r, 429, "API_RATE", "API 请求过于频繁，已临时封禁", eid)
		return false
	}

	detail := fmt.Sprintf("API 多规则配额超限 %d 次（规则 %s/%s，%s %s，维度 %s）",
		count, rule.ID, rule.Name, r.Method, r.URL.Path, dimension)
	eid := s.record(ip, host, r, "API_RATE", "api_rate", "rate", 429, ua, detail)
	s.bump("cc")
	s.bump("blocked")
	s.block(w, r, 429, "API_RATE", "API 请求过于频繁", eid)
	return false
}

func (s *Server) enforceAPIRateRuleResponse(r *http.Request, status int, rule APIRateRule, dimension string) {
	ip := s.clientIP(r)
	if ip == "" || s.store.IsBanned(ip) {
		return
	}
	host := hostOnly(r.Host)
	key := apiRateRuleKey(rule.ID, dimension, ip, host)
	count := s.limit.Hit(key, rule.Window)
	if rule.Threshold <= 0 || count <= rule.Threshold {
		return
	}

	detail := fmt.Sprintf("API 多规则异常响应配额超限 %d 次（规则 %s/%s，最近状态 %d，维度 %s）",
		count, rule.ID, rule.Name, status, dimension)
	banMinutes := apiRateRuleBanMinutes(rule)
	if banMinutes > 0 {
		s.ban(ip, banMinutes, detail, "api-rate")
		s.record(ip, host, r, "API_RATE", "api_rate", "ban", status, "", detail)
		s.bump("blocked")
		return
	}
	s.record(ip, host, r, "API_RATE", "api_rate", "observe", status, "", detail)
}
