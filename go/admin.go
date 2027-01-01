package main

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func (s *Server) adminHandler() http.Handler {
	return http.HandlerFunc(s.serveAdmin)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func fail(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func okJSON(w http.ResponseWriter, v any) {
	out, ok := v.(map[string]any)
	if !ok {
		out = map[string]any{}
		if v != nil {
			raw, err := json.Marshal(v)
			if err == nil {
				_ = json.Unmarshal(raw, &out)
			}
		}
	}
	if out == nil {
		out = map[string]any{}
	}
	out["ok"] = true
	writeJSON(w, 200, out)
}

func readBodyJSON(r *http.Request) map[string]any {
	defer r.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
	out := map[string]any{}
	if len(data) > 0 {
		_ = json.Unmarshal(data, &out)
	}
	return out
}

func (s *Server) importWhitelist(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, 8*1024*1024))
	if err != nil {
		fail(w, 400, "读取导入内容失败")
		return
	}
	var req struct {
		Items     []WhitelistConfig `json:"items"`
		Whitelist []WhitelistConfig `json:"whitelist"`
		Replace   bool              `json:"replace"`
	}
	if err := json.Unmarshal(data, &req); err != nil {
		fail(w, 400, "导入 JSON 解析失败: "+err.Error())
		return
	}
	configs := req.Items
	if len(configs) == 0 {
		configs = req.Whitelist
	}
	if len(configs) == 0 {
		fail(w, 400, "没有可导入的 items/whitelist 数组")
		return
	}
	result, err := s.store.ImportWhitelist(configs, req.Replace)
	if err != nil {
		s.store.RecordAudit("admin", "whitelist.import.failed", "", err.Error())
		fail(w, 400, err.Error())
		return
	}
	detail := fmt.Sprintf("added=%d skipped=%d failed=%d replace=%t", result.Added, result.Skipped, result.Failed, result.Replaced)
	if len(result.Errors) > 0 {
		detail += " first_errors=" + strings.Join(result.Errors[:min(3, len(result.Errors))], "; ")
	}
	s.store.RecordAudit("admin", "whitelist.import", "", detail)
	okJSON(w, map[string]any{
		"added":    result.Added,
		"skipped":  result.Skipped,
		"failed":   result.Failed,
		"replaced": result.Replaced,
		"errors":   result.Errors,
		"items":    result.Items,
	})
}

func str(m map[string]any, key string) string {
	if v, ok := m[key]; ok {
		switch t := v.(type) {
		case string:
			return t
		case float64:
			return strconv.FormatFloat(t, 'f', -1, 64)
		case bool:
			if t {
				return "true"
			}
			return "false"
		case nil:
			return ""
		}
	}
	return ""
}

func num(m map[string]any, key string) float64 {
	if v, ok := m[key]; ok {
		switch t := v.(type) {
		case float64:
			return t
		case string:
			f, _ := strconv.ParseFloat(t, 64)
			return f
		}
	}
	return 0
}

func truthy(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case float64:
		return t != 0
	case string:
		s := strings.ToLower(strings.TrimSpace(t))
		return s == "1" || s == "true" || s == "yes" || s == "on"
	}
	return false
}

func (s *Server) serveAdmin(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path == "/api/health" {
		writeJSON(w, 200, map[string]any{"ok": true, "version": Version, "time": float64(time.Now().UnixNano()) / 1e9})
		return
	}
	// Prometheus 指标（管理端口，默认只监听 127.0.0.1；不需要管理员 token）
	if path == "/metrics" && r.Method == http.MethodGet {
		s.handleMetrics(w)
		return
	}
	// 多机联防：对等节点用 X-Federation-Token 推送封禁 / 心跳，不走管理员 token
	if path == "/api/federation/ban" && r.Method == http.MethodPost {
		s.handleFederationBan(w, r)
		return
	}
	if path == "/api/federation/ping" && r.Method == http.MethodPost {
		if s.fedTokenOK(r.Header.Get("X-Federation-Token")) {
			okJSON(w, map[string]any{"pong": true, "name": s.store.Setting("federation_name")})
			return
		}
		// 没有联邦 token 时继续走管理员 token 校验（管理员点“测试联防”会调用 federationPing）
	}
	if s.serveClusterNode(w, r) {
		return
	}
	clientIP := adminClientIP(r)
	if allowed, retryAfter := s.adminAuthAllowed(clientIP); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"ok": false, "error": "管理接口失败次数过多，请稍后再试", "retry_after": retryAfter,
		})
		return
	}
	token := r.Header.Get("X-Waf-Token")
	if !s.checkAdminToken(token) {
		if locked := s.recordAdminAuthFailure(clientIP); locked {
			s.store.RecordAudit("admin", "admin.auth.locked", clientIP, "管理 token 连续失败达到阈值，已临时锁定")
		}
		writeJSON(w, 401, map[string]any{"ok": false, "error": "unauthorized"})
		return
	}
	s.clearAdminAuthFailures(clientIP)
	q := r.URL.Query()
	if r.Method == http.MethodGet {
		s.adminGet(w, r, path, q)
		return
	}
	if r.Method == http.MethodPost {
		s.adminPost(w, r, path)
		return
	}
	fail(w, 405, "method not allowed")
}

// ---------------------------------------------------------------- GET

func (s *Server) adminGet(w http.ResponseWriter, r *http.Request, path string, q map[string][]string) {
	q1 := func(k, def string) string {
		if v, ok := q[k]; ok && len(v) > 0 {
			return v[0]
		}
		return def
	}
	if s.adminGetEnhance(w, r, path, q1) {
		return
	}
	if s.adminGetV235(w, r, path, q1) {
		return
	}
	switch path {
	case "/api/overview":
		okJSON(w, s.overview())
	case "/api/sites":
		complex := make([]map[string]any, 0)
		for _, site := range ListSites(s.cfg.VhostDir) {
			complex = append(complex, map[string]any{
				"host": site.Host, "file": site.File, "ssl": site.SSL, "root": site.Root,
				"listens": site.Listens, "taken_over": site.TakenOver, "mode": s.siteMode(site.Host),
			})
		}
		okJSON(w, map[string]any{"sites": complex})
	case "/api/events", "/api/event-report", "/api/export/events", "/api/export/events.json":
		f := EventFilter{IP: q1("ip", ""), Rule: q1("rule", ""), Action: q1("action", ""),
			Host: q1("host", ""), Category: q1("category", ""), URI: q1("uri", ""), UA: q1("ua", ""),
			Country: strings.ToUpper(strings.TrimSpace(q1("country", ""))), ExactURI: q1("exact_uri", "") == "1", geo: s.geo}
		if f.Country != "" && (!validCountryCode(f.Country) || s.geoCount() == 0) {
			fail(w, 400, "地域筛选需要已加载的 GeoIP 库和两位地区代码")
			return
		}
		f.Limit = 100
		if path != "/api/events" {
			f.Limit = maxEventsInMemory
		}
		if raw := q1("limit", ""); raw != "" {
			f.Limit, _ = strconv.Atoi(raw)
		}
		if raw := q1("status", ""); raw != "" {
			status, err := strconv.Atoi(raw)
			if err != nil || status < 100 || status > 599 {
				fail(w, 400, "status must be an HTTP status code (100–599)")
				return
			}
			f.Status = status
		}
		for _, bound := range []struct {
			key string
			dst *int64
		}{{"since", &f.Since}, {"until", &f.Until}} {
			if raw := q1(bound.key, ""); raw != "" {
				v, err := strconv.ParseInt(raw, 10, 64)
				if err != nil || v <= 0 || v > 253402300799 {
					fail(w, 400, bound.key+" must be a positive Unix timestamp in seconds")
					return
				}
				*bound.dst = v
			}
		}
		if f.Until != 0 && f.Since >= f.Until {
			fail(w, 400, "since must be earlier than until")
			return
		}
		switch path {
		case "/api/events":
			okJSON(w, map[string]any{"events": s.store.Events(f)})
		case "/api/event-report":
			f.Limit = maxEventsInMemory
			okJSON(w, eventReport(s.store.filteredEvents(f, maxEventsInMemory)))
		case "/api/export/events":
			s.exportEventsCSV(w, f)
		case "/api/export/events.json":
			s.exportEventsJSON(w, f)
		}
	case "/api/bans":
		okJSON(w, map[string]any{"bans": s.store.Bans(false)})
	case "/api/rules":
		okJSON(w, map[string]any{"rules": s.store.Rules(), "targets": []string{"url", "path", "query", "body", "ua", "headers", "cookie", "method"}})
	case "/api/settings":
		okJSON(w, map[string]any{"settings": s.store.PublicSettings()})
	case "/api/whitelist":
		okJSON(w, map[string]any{"items": s.store.Whitelist()})
	case "/api/whitelist/export":
		okJSON(w, map[string]any{
			"version":     1,
			"exported_at": float64(time.Now().Unix()),
			"items":       ExportWhitelistConfigs(s.store.Whitelist()),
		})
	case "/api/whitelist/hits":
		okJSON(w, map[string]any{"items": s.store.WhitelistHits()})
	case "/api/audit":
		limit, _ := strconv.Atoi(q1("limit", "100"))
		okJSON(w, map[string]any{"items": s.store.AuditLogs(limit)})
	case "/api/admin/token":
		s.adminTokenStatus(w)
	case "/api/rules/validate":
		kind := q1("kind", "")
		ruleID := q1("rule_id", "")
		value := q1("value", "")
		if kind == "rule" && strings.TrimSpace(value) != "" {
			rid, prefix, err := s.store.ValidateSimpleRuleReference(value)
			if err != nil {
				fail(w, 400, err.Error())
				return
			}
			ruleID = rid
			value = rid + ":" + prefix
		} else if err := s.store.ValidateExemptionRuleID(kind, ruleID); err != nil {
			fail(w, 400, err.Error())
			return
		}
		rule, _ := s.store.GetRule(ruleID)
		okJSON(w, map[string]any{"valid": true, "rule_id": ruleID, "value": value, "rule": rule})
	case "/api/stats":
		hours, _ := strconv.Atoi(q1("hours", "24"))
		if hours <= 0 || hours > 720 {
			hours = 24
		}
		since := float64(time.Now().Unix() - int64(hours)*3600)
		okJSON(w, map[string]any{"hourly": s.store.HourlyStats(hours), "top_rules": s.store.TopRules(since, 10),
			"top_ips": s.store.TopIPs(since, 10), "summary": s.store.EventSummary(since),
			"rollup": s.store.RollupInfo()})
	case "/api/path-stats":
		hours, _ := strconv.Atoi(q1("hours", "24"))
		if hours <= 0 || hours > 720 {
			hours = 24
		}
		since := float64(time.Now().Unix() - int64(hours)*3600)
		normalize := q1("normalize", "numeric")
		if normalize == "0" || strings.EqualFold(normalize, pathNormOff) {
			normalize = pathNormOff
		}
		okJSON(w, map[string]any{"paths": s.store.TopPaths(since, 50, normalize), "normalize": normalize})
	case "/api/behavior-seq/state":
		okJSON(w, s.behaviorSeqStatus())
	case "/api/geo":
		okJSON(w, map[string]any{"enabled": s.store.SettingBool("geoip_enabled", false), "entries": s.geoCount(),
			"mode": s.store.Setting("geoip_mode"), "countries": s.store.Setting("geoip_countries")})
	case "/api/rulepacks":
		okJSON(w, map[string]any{"packs": s.store.RulepackList(),
			"url": s.store.Setting("rulepack_url"), "auto": s.store.SettingBool("rulepack_auto", false),
			"last_check": s.store.Setting("rulepack_last_check"), "last_result": s.store.Setting("rulepack_last_result")})
	case "/api/screen":
		okJSON(w, s.screenData())
	case "/api/mirror":
		okJSON(w, s.mirrorStats())
	case "/api/federation":
		okJSON(w, s.fedStats())
	case "/api/tlsfp":
		okJSON(w, map[string]any{"enabled": s.store.SettingBool("tls_fp_enabled", false),
			"block": s.store.Setting("tls_fp_block"), "tracked": s.fp.size()})
	case "/api/crs/status":
		okJSON(w, s.crsStatus())
	default:
		fail(w, 404, "not found")
	}
}

func (s *Server) geoCount() int {
	if s.geo == nil {
		return 0
	}
	return s.geo.Count()
}

func (s *Server) exportEventsCSV(w http.ResponseWriter, f EventFilter) {
	evs := s.store.filteredEvents(f, maxEventsInMemory)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="shieldwaf-events.csv"`)
	w.WriteHeader(200)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"time", "ip", "host", "method", "path", "rule", "category", "action", "status", "ua", "detail", "country"})
	for i := len(evs) - 1; i >= 0; i-- {
		e := evs[i]
		row := []string{time.Unix(int64(e.Ts), 0).Format("2006-01-02 15:04:05"), e.IP, e.Host, e.Method, e.Path,
			e.RuleID, e.Category, e.Action, strconv.Itoa(e.Status), e.UA, e.Detail, e.Country}
		for j, cell := range row {
			trimmed := strings.TrimSpace(cell)
			if strings.HasPrefix(cell, "\t") || strings.HasPrefix(cell, "\r") || strings.HasPrefix(cell, "\n") ||
				len(trimmed) > 0 && strings.ContainsRune("=+-@", rune(trimmed[0])) {
				row[j] = "'" + cell
			}
		}
		_ = cw.Write(row)
	}
	cw.Flush()
}

func (s *Server) exportEventsJSON(w http.ResponseWriter, f EventFilter) {
	evs := s.store.filteredEvents(f, maxEventsInMemory)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="shieldwaf-events.json"`)
	w.WriteHeader(200)
	_ = json.NewEncoder(w).Encode(map[string]any{"events": evs})
}

func (s *Server) overview() map[string]any {
	now := float64(time.Now().Unix())
	dayAgo := now - 86400
	sites := ListSites(s.cfg.VhostDir)
	protected := 0
	for _, site := range sites {
		if m := s.siteMode(site.Host); m == "block" || m == "observe" {
			protected++
		}
	}
	rules := s.store.Rules()
	enabled := 0
	for _, r := range rules {
		if r.Enabled {
			enabled++
		}
	}
	stats := map[string]int64{}
	for k, v := range s.StatsSnapshot() {
		stats[k] = v
	}
	return map[string]any{
		"version": Version, "uptime": int64(time.Since(s.startT).Seconds()), "stats": stats,
		"bans_active": len(s.store.Bans(true)), "sites_total": len(sites), "sites_protected": protected,
		"rules_enabled": enabled, "rules_total": len(rules),
		"events_total": s.store.CountEvents(0, ""), "events_today": s.store.CountEvents(dayAgo, ""),
		"blocked_today": s.store.CountEvents(dayAgo, "block"),
		"limiter":       s.limit.Stats(),
		"listen":        map[string]any{"http": s.cfg.HTTPPort, "https": httpsOrNil(s.cfg)},
		"waf_listen": map[string]any{
			"host":  s.cfg.EffectiveListenHost(),
			"http":  s.cfg.HTTPPort,
			"https": httpsOrNil(s.cfg),
		},
		"integration_mode":    s.cfg.IntegrationMode,
		"listen_host":         s.cfg.EffectiveListenHost(),
		"upstream_scheme":     s.cfg.UpstreamScheme,
		"trusted_proxy_cidrs": s.cfg.TrustedProxyCIDRs,
		"real_ip_header":      s.cfg.RealIPHeader,
		"trust_proxy":         s.cfg.TrustProxy,
		"upstream":            map[string]any{"http": []any{s.cfg.UpHost, s.cfg.UpHTTPPort}, "https": []any{s.cfg.UpHost, s.cfg.UpHTTPSPort}},
		"mode_default":        s.store.Setting("mode_default"),
		"taken_over":          TakenOverCount(s.cfg.VhostDir),
		"geoip_entries":       s.geoCount(),
	}
}

func httpsOrNil(cfg Config) any {
	if cfg.EnableHTTPS {
		return cfg.HTTPSPort
	}
	return nil
}

// ---------------------------------------------------------------- POST

func (s *Server) adminPost(w http.ResponseWriter, r *http.Request, path string) {
	if s.adminPostEnhance(w, r, path) {
		return
	}
	if s.adminPostV235(w, r, path) {
		return
	}
	switch path {
	case "/api/admin/token/rotate":
		token, err := s.rotateAdminToken()
		if err != nil {
			fail(w, 500, "token 写入失败: "+err.Error())
			return
		}
		okJSON(w, map[string]any{"token": token, "rotated": true, "note": "旧 token 已立即失效；请安全保存新 token"})
	case "/api/sites/mode":
		body := readBodyJSON(r)
		host := strings.ToLower(strings.TrimSpace(str(body, "host")))
		mode := strings.ToLower(strings.TrimSpace(str(body, "mode")))
		if err := s.store.SetSiteMode(host, mode); err != nil {
			fail(w, 400, err.Error())
			return
		}
		okJSON(w, map[string]any{"host": host, "mode": mode})
	case "/api/bans/add":
		body := readBodyJSON(r)
		ip := strings.TrimSpace(str(body, "ip"))
		if !validIPOrCIDR(ip) {
			fail(w, 400, "IP 格式无效")
			return
		}
		minutes := int(num(body, "minutes"))
		if minutes <= 0 {
			minutes = s.store.SettingInt("ban_default_minutes", 60)
		}
		reason := str(body, "reason")
		if reason == "" {
			reason = "manual"
		}
		s.ban(ip, minutes, reason, "manual")
		okJSON(w, map[string]any{"ip": ip, "minutes": minutes})
	case "/api/bans/remove":
		body := readBodyJSON(r)
		ip := strings.TrimSpace(str(body, "ip"))
		s.store.Unban(ip)
		resetKeys := s.limit.ResetIP(ip)
		_ = s.limit.Save()
		okJSON(w, map[string]any{"ip": ip, "reset_rate_keys": resetKeys})
	case "/api/rules/save":
		body := readBodyJSON(r)
		in := Rule{RuleID: str(body, "rule_id"), Name: str(body, "name"), Category: str(body, "category"),
			Target: str(body, "target"), Pattern: str(body, "pattern"), Action: str(body, "action"),
			Severity: int(num(body, "severity")), Enabled: true}
		if v, ok := body["enabled"]; ok {
			in.Enabled = truthy(v)
		}
		rule, err := s.store.SaveRule(in)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		okJSON(w, map[string]any{"rule": rule})
	case "/api/rules/delete":
		body := readBodyJSON(r)
		ok := s.store.DeleteRule(str(body, "rule_id"))
		okJSON(w, map[string]any{"deleted": ok})
	case "/api/rules/test":
		body := readBodyJSON(r)
		s.ruleTest(w, body)
	case "/api/api-rate/preview":
		body := readBodyJSON(r)
		req, err := decodeAPIRatePreviewRequest(body)
		if err != nil {
			fail(w, 400, "请求参数格式错误")
			return
		}
		result, err := s.PreviewAPIRateRule(req)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		okJSON(w, result)
	case "/api/behavior-seq/reset":
		s.resetBehaviorSeqState()
		s.store.RecordAudit("admin", "behavior_seq_reset", "清空敏感路径序列与登录失败关联检测状态", "")
		okJSON(w, map[string]any{"ok": true, "cleared": []string{"behavior_seq", "auth_sequence"}})
	case "/api/settings":
		body := readBodyJSON(r)
		allowed := DefaultSettings()
		changed := map[string]string{}
		changedKeys := make([]string, 0)
		for k, v := range body {
			if _, ok := allowed[k]; !ok {
				continue
			}
			value := str(map[string]any{"v": v}, "v")
			if k == apiRateRulesSetting || k == secretScanSiteRulesSetting {
				switch typed := v.(type) {
				case string:
					value = typed
				case []any, map[string]any:
					encoded, marshalErr := json.Marshal(typed)
					if marshalErr != nil {
						fail(w, 400, "JSON 规则配置无法序列化")
						return
					}
					value = string(encoded)
				}
			}
			// 面板回显的是固定掩码；留空表示保持原密钥不变，避免保存其他设置时误清空。
			// 显式提交 __CLEAR_SECRET__ 才会清空敏感字段。
			if isSensitiveSettingKey(k) && (value == secretMask || value == "") {
				continue
			}
			if value == "__CLEAR_SECRET__" {
				value = ""
			}
			// 联邦节点 URL 可能内嵌 userinfo 凭据；面板回显脱敏后，未修改时不要把占位符写回。
			if k == "federation_peers" && value == s.store.PublicSettings()[k] {
				continue
			}
			if k == "mode_default" && value != "off" && value != "observe" && value != "block" {
				fail(w, 400, "mode_default 只能是 off/observe/block")
				return
			}
			if k == apiRateRulesEnabled && value != "0" && value != "1" &&
				!strings.EqualFold(value, "true") && !strings.EqualFold(value, "false") {
				fail(w, 400, "api_rate_rules_enabled 只能是 0/1/true/false")
				return
			}
			if k == apiRateRulesSetting {
				rules, normalizeErr := normalizeAPIRateRules(value)
				if normalizeErr != nil {
					fail(w, 400, normalizeErr.Error())
					return
				}
				value, _ = canonicalAPIRateRulesJSON(rules)
			}
			if k == pathCustomRulesSetting {
				rules, normalizeErr := normalizePathTemplateRules(value)
				if normalizeErr != nil {
					fail(w, 400, normalizeErr.Error())
					return
				}
				value, _ = canonicalPathTemplateRulesJSON(rules)
			}
			if k == secretScanSiteRulesSetting {
				rules, normalizeErr := normalizeSecretSiteRules(value)
				if normalizeErr != nil {
					fail(w, 400, normalizeErr.Error())
					return
				}
				value, _ = canonicalSecretSiteRulesJSON(rules)
			}
			if k == authSeqBodyRulesSetting {
				rules, normalizeErr := normalizeAuthBodyRules(value)
				if normalizeErr != nil {
					fail(w, 400, normalizeErr.Error())
					return
				}
				value, _ = canonicalAuthBodyRulesJSON(rules)
			}
			switch k {
			case behaviorSeqActionSetting:
				value = strings.ToLower(strings.TrimSpace(value))
				if value != "" && value != "observe" && value != "block" {
					fail(w, 400, "behavior_seq_action 仅支持 observe/block")
					return
				}
			case behaviorSeqScopeSetting:
				value = strings.ToLower(strings.TrimSpace(value))
				if value != "" && value != "ip" && value != "ip_session" {
					fail(w, 400, "behavior_seq_scope 仅支持 ip/ip_session")
					return
				}
			case behaviorSeqSessionCookieSetting:
				value = strings.TrimSpace(value)
				if value != "" && !behaviorSessionCookieNameRE.MatchString(value) {
					fail(w, 400, "会话 Cookie 名仅允许字母、数字、下划线和连字符，长度不超过 64")
					return
				}
			case behaviorSeqWindowSetting, behaviorSeqThresholdSetting, behaviorSeqBanMinutesSetting:
				if value != "" {
					n, parseErr := strconv.Atoi(value)
					if parseErr != nil || n < 0 {
						fail(w, 400, "序列检测数值配置必须是非负整数")
						return
					}
				}
			case authSeqActionSetting:
				value = strings.ToLower(strings.TrimSpace(value))
				if value != "" && value != "observe" && value != "block" {
					fail(w, 400, "auth_seq_action 仅支持 observe/block")
					return
				}
			case authSeqScopeSetting:
				value = strings.ToLower(strings.TrimSpace(value))
				if value != "" && value != "ip" && value != "ip_session" {
					fail(w, 400, "auth_seq_scope 仅支持 ip/ip_session")
					return
				}
			case authSeqSessionCookieSetting:
				value = strings.TrimSpace(value)
				if value != "" && !behaviorSessionCookieNameRE.MatchString(value) {
					fail(w, 400, "会话 Cookie 名仅允许字母、数字、下划线和连字符，长度不超过 64")
					return
				}
			case authSeqWindowSetting, authSeqThresholdSetting, authSeqBanMinutesSetting:
				if value != "" {
					n, parseErr := strconv.Atoi(value)
					if parseErr != nil || n < 0 {
						fail(w, 400, "登录失败关联数值配置必须是非负整数")
						return
					}
				}
			case authSeqStatusesSetting:
				if value != "" {
					for _, item := range splitList(value) {
						n, parseErr := strconv.Atoi(item)
						if parseErr != nil || n < 100 || n > 599 {
							fail(w, 400, "auth_seq_fail_statuses 必须是 100-599 的 HTTP 状态码列表")
							return
						}
					}
				}
			case authSeqBodyStatusesSetting:
				if value != "" {
					if !validHTTPStatusList(value) {
						fail(w, 400, "auth_seq_body_statuses 必须是 100-599 的 HTTP 状态码列表")
						return
					}
				}
			case authSeqBodyLimitSetting:
				if value != "" {
					n, parseErr := strconv.Atoi(value)
					if parseErr != nil || n <= 0 || n > maxAuthSeqBodyLimit {
						fail(w, 400, fmt.Sprintf("auth_seq_body_limit 需为 1-%d 字节", maxAuthSeqBodyLimit))
						return
					}
				}
			case secretScanActionSetting:
				value = strings.ToLower(strings.TrimSpace(value))
				if value != "" && value != "observe" && value != "block" && value != "redact" {
					fail(w, 400, "secret_scan_action 仅支持 observe/block/redact")
					return
				}
			case secretScanTypesSetting:
				if err := validateSecretScanTypes(value); err != nil {
					fail(w, 400, err.Error())
					return
				}
			case secretScanLimitSetting:
				if value != "" {
					n, parseErr := strconv.Atoi(value)
					if parseErr != nil || n <= 0 || n > maxSecretScanBytes {
						fail(w, 400, fmt.Sprintf("secret_scan_limit 需为 1-%d 字节", maxSecretScanBytes))
						return
					}
				}
			case secretScanHostsSetting:
				for _, h := range normalizeSecretScanHosts(value) {
					if len(h) > 253 || strings.ContainsAny(h, " \t\r\n/") {
						fail(w, 400, "secret_scan_hosts 包含非法主机名: "+h)
						return
					}
				}
			case bodyAttackActionSetting:
				value = strings.ToLower(strings.TrimSpace(value))
				if value != "" && value != "observe" && value != "block" {
					fail(w, 400, "body_attack_action 仅支持 observe/block")
					return
				}
			case bodyAttackTypesSetting:
				for _, mediaType := range splitList(value) {
					if !validBodyAttackMediaType(mediaType) {
						fail(w, 400, "body_attack_content_types 包含非法 Content-Type: "+mediaType)
						return
					}
				}
			case bodyAttackIncludeSetting, bodyAttackExcludeSetting:
				for _, fieldPath := range splitList(value) {
					if len(fieldPath) > 128 || strings.ContainsAny(fieldPath, " \t\r\n") {
						fail(w, 400, "字段路径需为逗号分隔且每项不超过 128 字符: "+fieldPath)
						return
					}
				}
			case uploadSecurityActionSetting:
				value = strings.ToLower(strings.TrimSpace(value))
				if value != "" && value != "observe" && value != "block" {
					fail(w, 400, "upload_security_action 仅支持 observe/block")
					return
				}
			case uploadSecurityExtSetting:
				if !validUploadExtensionList(value) {
					fail(w, 400, "upload_security_dangerous_ext 需为逗号分隔的合法扩展名")
					return
				}
			case uploadSecurityDoubleExtSetting, uploadSecurityMagicSetting, uploadSecurityContentTypeSetting,
				uploadArchiveEnabledSetting, uploadArchivePathCheckSetting, uploadArchiveExtCheckSetting, uploadArchiveBombCheckSetting:
				value = strings.TrimSpace(value)
				if value != "0" && value != "1" {
					fail(w, 400, "上传检测开关仅支持 0/1")
					return
				}
			case uploadArchiveMaxBytesSetting:
				value = strings.TrimSpace(value)
				if value != "" {
					n, parseErr := strconv.ParseInt(value, 10, 64)
					if parseErr != nil || n <= 0 || n > maxUploadArchiveParseBytes {
						fail(w, 400, fmt.Sprintf("压缩包解析上限需为 1-%d 字节", maxUploadArchiveParseBytes))
						return
					}
				}
			case uploadArchiveMaxUncompressedSetting:
				value = strings.TrimSpace(value)
				if value != "" {
					n, parseErr := strconv.ParseInt(value, 10, 64)
					if parseErr != nil || n <= 0 || n > maxUploadArchiveUncompressedBytes {
						fail(w, 400, fmt.Sprintf("压缩包解压体积上限需为 1-%d 字节", maxUploadArchiveUncompressedBytes))
						return
					}
				}
			case uploadArchiveMaxEntriesSetting:
				value = strings.TrimSpace(value)
				if value != "" {
					n, parseErr := strconv.ParseInt(value, 10, 64)
					if parseErr != nil || n <= 0 || n > maxUploadArchiveEntries {
						fail(w, 400, fmt.Sprintf("压缩包条目上限需为 1-%d", maxUploadArchiveEntries))
						return
					}
				}
			case uploadArchiveMaxRatioSetting:
				value = strings.TrimSpace(value)
				if value != "" {
					n, parseErr := strconv.ParseInt(value, 10, 64)
					if parseErr != nil || n <= 0 || n > maxUploadArchiveRatio {
						fail(w, 400, fmt.Sprintf("压缩比上限需为 1-%d", maxUploadArchiveRatio))
						return
					}
				}
			case "crs_enabled":
				value = strings.TrimSpace(value)
				if value != "0" && value != "1" {
					fail(w, 400, "crs_enabled 仅支持 0/1")
					return
				}
			case "crs_action":
				value = strings.ToLower(strings.TrimSpace(value))
				if value != crsActionObserve && value != crsActionBlock {
					fail(w, 400, "crs_action 仅支持 observe/block")
					return
				}
			case "crs_paranoia_level":
				value = strings.TrimSpace(value)
				n, parseErr := strconv.Atoi(value)
				if parseErr != nil || n < 1 || n > 4 {
					fail(w, 400, "crs_paranoia_level 仅支持 1-4")
					return
				}
				value = strconv.Itoa(n)
			case "crs_inbound_threshold":
				value = strings.TrimSpace(value)
				n, parseErr := strconv.Atoi(value)
				if parseErr != nil || n < 1 || n > 100 {
					fail(w, 400, "crs_inbound_threshold 仅支持 1-100")
					return
				}
				value = strconv.Itoa(n)
			case "crs_exclude_rule_ids":
				cleaned := make([]string, 0)
				seen := map[int]bool{}
				for _, item := range splitList(value) {
					n, parseErr := strconv.Atoi(item)
					if parseErr != nil || n < 900000 || n > 999999 {
						fail(w, 400, "crs_exclude_rule_ids 需为逗号分隔的 6 位 CRS 规则 ID")
						return
					}
					if !seen[n] {
						seen[n] = true
						cleaned = append(cleaned, strconv.Itoa(n))
					}
				}
				value = strings.Join(cleaned, ",")
			}
			if err := s.store.SetSetting(k, value); err != nil {
				fail(w, 400, err.Error())
				return
			}
			changedKeys = append(changedKeys, k)
			if isSensitiveSettingKey(k) && value != "" {
				changed[k] = secretMask
			} else {
				changed[k] = value
			}
		}
		if len(changedKeys) > 0 {
			s.store.RecordAudit("admin", "settings.update", "", "updated keys: "+strings.Join(changedKeys, ","))
		}
		okJSON(w, map[string]any{"changed": changed})
	case "/api/whitelist/add":
		body := readBodyJSON(r)
		kind := str(body, "kind")
		note := str(body, "note")
		var item Whitelist
		var err error
		if kind == "param" {
			pathPrefix := str(body, "path_prefix")
			if pathPrefix == "" {
				pathPrefix = str(body, "path")
			}
			ruleID := str(body, "rule_id")
			if ruleID == "" {
				ruleID = str(body, "rule")
			}
			if err := s.store.ValidateExemptionRuleID("param", ruleID); err != nil {
				fail(w, 400, err.Error())
				return
			}
			item, err = s.store.AddParamWhitelist(
				pathPrefix, str(body, "param_name"),
				ruleID, str(body, "value_pattern"), note)
		} else if kind == "field" || kind == "body_field" {
			pathPrefix := str(body, "path_prefix")
			if pathPrefix == "" {
				pathPrefix = str(body, "path")
			}
			fieldName := str(body, "field_name")
			if fieldName == "" {
				fieldName = str(body, "param_name")
			}
			ruleID := str(body, "rule_id")
			if ruleID == "" {
				ruleID = str(body, "rule")
			}
			location := str(body, "location")
			if location == "" {
				location = "body"
			}
			if err := s.store.ValidateExemptionRuleID("field", ruleID); err != nil {
				fail(w, 400, err.Error())
				return
			}
			item, err = s.store.AddFieldWhitelist(
				location, pathPrefix, fieldName,
				ruleID, str(body, "value_pattern"), note)
		} else {
			value := str(body, "value")
			if kind == "rule" {
				if _, _, err := s.store.ValidateSimpleRuleReference(value); err != nil {
					fail(w, 400, err.Error())
					return
				}
			}
			item, err = s.store.AddWhitelist(kind, value, note)
		}
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		s.store.RecordAudit("admin", "whitelist.add", strconv.Itoa(item.ID), auditWhitelistDetail(item))
		okJSON(w, map[string]any{"item": item})
	case "/api/whitelist/delete":
		body := readBodyJSON(r)
		id := int(num(body, "id"))
		var before Whitelist
		for _, w := range s.store.Whitelist() {
			if w.ID == id {
				before = w
				break
			}
		}
		ok := s.store.DeleteWhitelist(id)
		if ok {
			s.store.RecordAudit("admin", "whitelist.delete", strconv.Itoa(id), auditWhitelistDetail(before))
		}
		okJSON(w, map[string]any{"item_deleted": ok, "deleted": ok})
	case "/api/whitelist/import":
		s.importWhitelist(w, r)
	case "/api/whitelist/hits/reset":
		s.store.ResetWhitelistHits()
		s.store.RecordAudit("admin", "whitelist.hits.reset", "", "清空豁免命中计数")
		okJSON(w, map[string]any{"reset": true})
	case "/api/simulate":
		body := readBodyJSON(r)
		headers := map[string]string{}
		if hv, ok := body["headers"].(map[string]any); ok {
			for k, v := range hv {
				headers[k] = str(map[string]any{"v": v}, "v")
			}
		}
		verdict := Simulate(s.store, str(body, "method"), str(body, "url"), str(body, "body"), headers, str(body, "ip"))
		okJSON(w, map[string]any{"verdict": verdict})
	case "/api/reload":
		okJSON(w, nil)
	case "/api/emergency":
		restored, _ := Restore(s.cfg.VhostDir)
		if restored == nil {
			restored = []string{}
		}
		okJSON(w, map[string]any{"restored": restored, "note": "已还原 Nginx 站点配置文件；请重载 Nginx（nginx -s reload）"})
	case "/api/rulepacks/import":
		s.rulepackImport(w, readBodyJSON(r))
	case "/api/rulepacks/sync":
		n, err := s.syncRulepack()
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		okJSON(w, map[string]any{"imported": n})
	case "/api/crs/reload":
		s.crsReload()
		s.store.RecordAudit("admin", "crs_reload", "重新加载 OWASP CRS 规则引擎", "")
		okJSON(w, s.crsStatus())
	case "/api/mirror/test":
		s.mirrorTest(w)
	case "/api/federation/ping":
		s.federationPing(w)
	case "/api/federation/ban":
		s.handleFederationBan(w, r)
	case "/api/shutdown":
		okJSON(w, map[string]any{"stopping": true})
		go func() {
			time.Sleep(150 * time.Millisecond)
			if s.shutdown != nil {
				s.shutdown()
			}
		}()
	default:
		fail(w, 404, "not found")
	}
}

func (s *Server) ruleTest(w http.ResponseWriter, body map[string]any) {
	pattern := strings.TrimSpace(str(body, "pattern"))
	if pattern == "" {
		if rule, ok := s.store.GetRule(str(body, "rule_id")); ok {
			pattern = rule.Pattern
		} else {
			fail(w, 404, "规则不存在")
			return
		}
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		fail(w, 400, "正则无法编译: "+err.Error())
		return
	}
	url := str(body, "url")
	if url == "" {
		url = "/"
	}
	sample := decodeValue(url)
	if len(sample) > 300 {
		sample = sample[:300]
	}
	okJSON(w, map[string]any{"matched": re.MatchString(sample), "pattern": pattern, "sample": sample})
}

func (s *Server) rulepackImport(w http.ResponseWriter, body map[string]any) {
	content := str(body, "content")
	if content == "" {
		fail(w, 400, "content 必填（规则包 JSON 文本）")
		return
	}
	var pack RulePack
	if err := json.Unmarshal([]byte(content), &pack); err != nil {
		fail(w, 400, "规则包 JSON 解析失败: "+err.Error())
		return
	}
	pubStr := str(body, "pubkey")
	if pubStr == "" {
		pubStr = s.cfg.RulepackPub
	}
	var pub ed25519.PublicKey
	if pubStr != "" {
		p, err := ParsePublicKey(pubStr)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		pub = p
	}
	n, err := s.store.ImportPack(pack, pub, s.store.SettingBool("rulepack_allow_unsigned", false))
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	okJSON(w, map[string]any{"imported": n})
}

// ---------------------------------------------------------------- v2.1 新接口实现

// handleFederationBan 接收对等节点推送的封禁（X-Federation-Token 校验）。
func (s *Server) handleFederationBan(w http.ResponseWriter, r *http.Request) {
	if !s.store.SettingBool("federation_enabled", false) {
		fail(w, 403, "federation disabled")
		return
	}
	if !s.fedTokenOK(r.Header.Get("X-Federation-Token")) {
		fail(w, 403, "bad federation token")
		return
	}
	body := readBodyJSON(r)
	ip := strings.TrimSpace(str(body, "ip"))
	if !validIPOrCIDR(ip) {
		fail(w, 400, "IP 格式无效")
		return
	}
	minutes := int(num(body, "minutes"))
	if minutes <= 0 {
		minutes = s.store.SettingInt("ban_default_minutes", 60)
	}
	reason := str(body, "reason")
	if reason == "" {
		reason = "federation"
	}
	from := str(body, "from")
	if from != "" {
		reason = "federation(" + from + "): " + reason
	}
	s.ban(ip, minutes, reason, "federation")
	s.fed.mu.Lock()
	s.fed.received++
	s.fed.mu.Unlock()
	okJSON(w, map[string]any{"banned": ip, "minutes": minutes})
}

// mirrorTest 往镜像上游发一条测试请求。
func (s *Server) mirrorTest(w http.ResponseWriter) {
	up := strings.TrimSpace(s.store.Setting("mirror_upstream"))
	if up == "" {
		fail(w, 400, "未配置 mirror_upstream")
		return
	}
	req, err := http.NewRequest("GET", strings.TrimRight(up, "/")+"/.swaf_mirror_test", nil)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	req.Header.Set("X-ShieldWAF-Mirror", "1")
	resp, err := s.mirror.client.Do(req)
	if err != nil {
		fail(w, 502, "镜像上游请求失败: "+err.Error())
		return
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 65536))
	resp.Body.Close()
	okJSON(w, map[string]any{"mirror_status": resp.StatusCode, "verdict": resp.Header.Get("X-ShieldWAF-Verdict")})
}

// federationPing 向每个对等节点发 /api/federation/ping，返回各自结果。
func (s *Server) federationPing(w http.ResponseWriter) {
	peers := splitList(s.store.Setting("federation_peers"))
	token := strings.TrimSpace(s.store.Setting("federation_token"))
	client := &http.Client{Timeout: 5 * time.Second}
	results := []map[string]any{}
	for _, peer := range peers {
		req, _ := http.NewRequest("POST", strings.TrimRight(peer, "/")+"/api/federation/ping", strings.NewReader(`{"ping":true}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Federation-Token", token)
		start := time.Now()
		resp, err := client.Do(req)
		item := map[string]any{"peer": peer}
		if err != nil {
			item["ok"] = false
			item["error"] = err.Error()
		} else {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			item["ok"] = resp.StatusCode == 200
			item["status"] = resp.StatusCode
		}
		item["ms"] = time.Since(start).Milliseconds()
		results = append(results, item)
	}
	okJSON(w, map[string]any{"results": results})
}

// fedTokenOK 校验对等节点的联邦令牌（空令牌一律拒绝）。
func (s *Server) fedTokenOK(got string) bool {
	want := strings.TrimSpace(s.store.Setting("federation_token"))
	got = strings.TrimSpace(got)
	return want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}
