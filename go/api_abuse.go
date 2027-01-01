package main

import (
	"fmt"
	"net/http"
	"strings"
)

// observeUpstreamResponse 根据源站真实响应状态识别 API 枚举/认证失败爆发。
// 仅统计已经通过 WAF 并到达源站的请求；WAF 自身拦截不会进入该钩子。
func (s *Server) observeUpstreamResponse(r *http.Request, status int) {
	if r == nil || !s.store.SettingBool("api_abuse_enabled", true) {
		return
	}
	if !statusCodeInList(status, s.store.Setting("api_abuse_statuses")) {
		return
	}
	if !pathMatchesPrefixList(r.URL.Path, s.store.Setting("api_abuse_paths")) {
		return
	}

	ip := s.clientIP(r)
	if ip == "" || s.store.IsBanned(ip) {
		return
	}
	host := hostOnly(r.Host)
	groupScope := strings.ToLower(strings.TrimSpace(s.store.Setting("api_abuse_path_scope")))
	group := ""
	if groupScope == pathGroupTemplate || groupScope == pathGroupExact || groupScope == "exact" {
		group, _ = pathGroupForRequest(r.URL.Path, groupScope, s.store.Setting("api_path_normalize"), s.pathTemplateRules())
	}
	key := "api-abuse|" + group + "|" + ip + "|" + host
	if groupScope == pathGroupOff || groupScope == "" {
		key = "api-abuse|" + ip + "|" + host
	}
	window := s.store.SettingFloat("api_abuse_window", 60)
	count := s.limit.Hit(key, window)
	threshold := s.store.SettingInt("api_abuse_threshold", 100)
	if threshold <= 0 || count < threshold {
		return
	}
	if !s.store.SettingBool("api_abuse_ban_enabled", true) {
		s.record(ip, host, r, "APIABUSE", "api_abuse", "observe", status, "",
			fmt.Sprintf("API 异常响应 %d 次（阈值 %d），仅观察", count, threshold))
		return
	}

	minutes := s.store.SettingInt("api_abuse_ban_minutes", 10)
	reason := fmt.Sprintf("API 异常响应爆发 %d 次（最近状态 %d）", count, status)
	s.ban(ip, minutes, reason, "api-abuse")
	s.bump("blocked")
	s.record(ip, host, r, "APIABUSE", "api_abuse", "ban", status, "", reason)
}

func pathMatchesPrefixList(path, rawList string) bool {
	path = strings.ToLower(strings.TrimSpace(path))
	if path == "" {
		return false
	}
	for _, raw := range splitList(rawList) {
		prefix := strings.ToLower(strings.TrimSpace(raw))
		prefix = strings.TrimRight(prefix, "/")
		if prefix == "" {
			continue
		}
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}
