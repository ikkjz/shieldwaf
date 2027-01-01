package main

import (
	"fmt"
	"net/http"
	"strings"
)

// apiRateDimension 返回当前请求用于配额的路径维度：
// prefix 模式使用最长匹配的配置前缀；path 模式使用不含 query 的实际路径；
// template 模式将数字/UUID 路径参数归一化为模板。
func apiRateDimension(r *http.Request, prefix string, scope string, normalizeMode string, customRules ...[]PathTemplateRule) string {
	if r == nil {
		return ""
	}
	var rules []PathTemplateRule
	if len(customRules) > 0 {
		rules = customRules[0]
	}
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case pathGroupExact, "exact":
		return cleanPathForGrouping(r.URL.Path)
	case pathGroupTemplate, "normalized":
		return normalizePathTemplateWithRules(r.URL.Path, normalizeMode, rules)
	default:
		return strings.ToLower(prefix)
	}
}

func matchAPIRatePrefix(path, rawList string) (string, bool) {
	path = strings.ToLower(strings.TrimSpace(path))
	if path == "" {
		return "", false
	}
	matched := ""
	for _, raw := range splitList(rawList) {
		prefix := strings.ToLower(strings.TrimRight(strings.TrimSpace(raw), "/"))
		if prefix == "" {
			continue
		}
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			if len(prefix) > len(matched) {
				matched = prefix
			}
		}
	}
	return matched, matched != ""
}

func methodAllowed(method, rawMethods string) bool {
	if strings.TrimSpace(rawMethods) == "" {
		return true
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	for _, wanted := range splitList(rawMethods) {
		if strings.EqualFold(strings.TrimSpace(wanted), method) {
			return true
		}
	}
	return false
}

func statusCodeInList(status int, raw string) bool {
	for _, item := range splitList(raw) {
		var wanted int
		if _, err := fmt.Sscanf(item, "%d", &wanted); err == nil && wanted == status {
			return true
		}
	}
	return false
}

func apiRateKey(dimension, ip, host string) string {
	return "api-rate|" + dimension + "|" + ip + "|" + host
}

func (s *Server) apiRateThreshold() int {
	return s.store.SettingInt("api_rate_threshold", 120)
}

func (s *Server) apiRateWindow() float64 {
	return s.store.SettingFloat("api_rate_window", 60)
}

func (s *Server) apiRateBanMinutes() int {
	return s.store.SettingInt("api_rate_ban_minutes", 10)
}

// checkAPIRateRequest 在请求进入规则引擎和回源前执行路径级请求配额。
// 返回 false 表示已经写入拦截响应，调用方应终止处理。
func (s *Server) checkAPIRateRequest(w http.ResponseWriter, r *http.Request) bool {
	if r == nil || !s.store.SettingBool("api_rate_enabled", false) {
		return true
	}
	if !strings.EqualFold(strings.TrimSpace(s.store.Setting("api_rate_count_mode")), "request") {
		return true
	}
	if s.store.SettingBool(apiRateRulesEnabled, false) {
		if rule, dimension, ok := s.selectAPIRateRule(r, "request", 0); ok {
			return s.enforceAPIRateRuleRequest(w, r, rule, dimension)
		}
	}
	return s.checkLegacyAPIRateRequest(w, r)
}

func (s *Server) checkLegacyAPIRateRequest(w http.ResponseWriter, r *http.Request) bool {
	prefix, ok := matchAPIRatePrefix(r.URL.Path, s.store.Setting("api_rate_paths"))
	if !ok || !methodAllowed(r.Method, s.store.Setting("api_rate_methods")) {
		return true
	}

	ip := s.clientIP(r)
	if ip == "" || s.store.IsBanned(ip) {
		return true
	}
	host := hostOnly(r.Host)
	dimension := apiRateDimension(r, prefix, s.store.Setting("api_rate_scope"), s.store.Setting("api_path_normalize"), s.pathTemplateRules())
	key := apiRateKey(dimension, ip, host)
	count := s.limit.Hit(key, s.apiRateWindow())
	threshold := s.apiRateThreshold()
	if threshold <= 0 || count <= threshold {
		return true
	}

	ua := r.Header.Get("User-Agent")
	banMinutes := s.apiRateBanMinutes()
	if banMinutes > 0 {
		reason := fmt.Sprintf("API 路径配额超限 %d 次（%s %s，维度 %s）", count, r.Method, r.URL.Path, dimension)
		s.ban(ip, banMinutes, reason, "api-rate")
		eid := s.record(ip, host, r, "API_RATE", "api_rate", "ban", 429, ua, reason)
		s.bump("blocked")
		s.block(w, r, 429, "API_RATE", "API 请求过于频繁，已临时封禁", eid)
		return false
	}

	detail := fmt.Sprintf("API 路径配额超限 %d 次（%s %s，维度 %s）", count, r.Method, r.URL.Path, dimension)
	eid := s.record(ip, host, r, "API_RATE", "api_rate", "rate", 429, ua, detail)
	s.bump("cc")
	s.bump("blocked")
	s.block(w, r, 429, "API_RATE", "API 请求过于频繁", eid)
	return false
}

// observeAPIRateResponse 在源站响应后按状态码统计；达到阈值后封禁后续请求。
func (s *Server) observeAPIRateResponse(r *http.Request, status int) {
	if r == nil || !s.store.SettingBool("api_rate_enabled", false) {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(s.store.Setting("api_rate_count_mode")), "response") {
		return
	}
	if s.store.SettingBool(apiRateRulesEnabled, false) {
		if rule, dimension, ok := s.selectAPIRateRule(r, "response", status); ok {
			s.enforceAPIRateRuleResponse(r, status, rule, dimension)
			return
		}
	}
	s.observeLegacyAPIRateResponse(r, status)
}

func (s *Server) observeLegacyAPIRateResponse(r *http.Request, status int) {
	prefix, ok := matchAPIRatePrefix(r.URL.Path, s.store.Setting("api_rate_paths"))
	if !ok || !methodAllowed(r.Method, s.store.Setting("api_rate_methods")) {
		return
	}
	if !statusCodeInList(status, s.store.Setting("api_rate_statuses")) {
		return
	}

	ip := s.clientIP(r)
	if ip == "" || s.store.IsBanned(ip) {
		return
	}
	host := hostOnly(r.Host)
	dimension := apiRateDimension(r, prefix, s.store.Setting("api_rate_scope"), s.store.Setting("api_path_normalize"), s.pathTemplateRules())
	key := apiRateKey(dimension, ip, host)
	count := s.limit.Hit(key, s.apiRateWindow())
	threshold := s.apiRateThreshold()
	if threshold <= 0 || count <= threshold {
		return
	}

	detail := fmt.Sprintf("API 异常响应配额超限 %d 次（最近状态 %d，维度 %s）", count, status, dimension)
	banMinutes := s.apiRateBanMinutes()
	if banMinutes > 0 {
		s.ban(ip, banMinutes, detail, "api-rate")
		s.record(ip, host, r, "API_RATE", "api_rate", "ban", status, "", detail)
		s.bump("blocked")
		return
	}
	s.record(ip, host, r, "API_RATE", "api_rate", "observe", status, "", detail)
}
