package main

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/csv"
	"encoding/json"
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

func okJSON(w http.ResponseWriter, v map[string]any) {
	if v == nil {
		v = map[string]any{}
	}
	v["ok"] = true
	writeJSON(w, 200, v)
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
	token := r.Header.Get("X-Waf-Token")
	if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(s.adminToken)) != 1 {
		writeJSON(w, 401, map[string]any{"ok": false, "error": "unauthorized"})
		return
	}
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
	case "/api/events":
		limit, _ := strconv.Atoi(q1("limit", "100"))
		evs := s.store.Events(EventFilter{Limit: limit, IP: q1("ip", ""), Rule: q1("rule", ""),
			Action: q1("action", ""), Host: q1("host", "")})
		okJSON(w, map[string]any{"events": evs})
	case "/api/export/events":
		limit, _ := strconv.Atoi(q1("limit", "5000"))
		s.exportEvents(w, EventFilter{Limit: limit, IP: q1("ip", ""), Rule: q1("rule", ""),
			Action: q1("action", ""), Host: q1("host", "")})
	case "/api/bans":
		okJSON(w, map[string]any{"bans": s.store.Bans(false)})
	case "/api/rules":
		okJSON(w, map[string]any{"rules": s.store.Rules(), "targets": []string{"url", "path", "query", "body", "ua", "headers", "cookie", "method"}})
	case "/api/settings":
		okJSON(w, map[string]any{"settings": s.store.AllSettings()})
	case "/api/whitelist":
		okJSON(w, map[string]any{"items": s.store.Whitelist()})
	case "/api/stats":
		hours, _ := strconv.Atoi(q1("hours", "24"))
		if hours <= 0 || hours > 720 {
			hours = 24
		}
		since := float64(time.Now().Unix() - int64(hours)*3600)
		okJSON(w, map[string]any{"hourly": s.store.HourlyStats(hours), "top_rules": s.store.TopRules(since, 10),
			"top_ips": s.store.TopIPs(since, 10)})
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

func (s *Server) exportEvents(w http.ResponseWriter, f EventFilter) {
	evs := s.store.Events(f)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="shieldwaf-events.csv"`)
	w.WriteHeader(200)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"time", "ip", "host", "method", "path", "rule", "category", "action", "status", "ua", "detail"})
	for i := len(evs) - 1; i >= 0; i-- {
		e := evs[i]
		_ = cw.Write([]string{time.Unix(int64(e.Ts), 0).Format("2006-01-02 15:04:05"), e.IP, e.Host, e.Method, e.Path,
			e.RuleID, e.Category, e.Action, strconv.Itoa(e.Status), e.UA, e.Detail})
	}
	cw.Flush()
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
		"upstream":      map[string]any{"http": []any{s.cfg.UpHost, s.cfg.UpHTTPPort}, "https": []any{s.cfg.UpHost, s.cfg.UpHTTPSPort}},
		"mode_default":  s.store.Setting("mode_default"),
		"taken_over":    TakenOverCount(s.cfg.VhostDir),
		"geoip_entries": s.geoCount(),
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
	switch path {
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
		s.limit.Reset(ip + "|")
		okJSON(w, map[string]any{"ip": ip})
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
	case "/api/settings":
		body := readBodyJSON(r)
		allowed := DefaultSettings()
		changed := map[string]string{}
		for k, v := range body {
			if _, ok := allowed[k]; !ok {
				continue
			}
			value := str(map[string]any{"v": v}, "v")
			if k == "mode_default" && value != "off" && value != "observe" && value != "block" {
				fail(w, 400, "mode_default 只能是 off/observe/block")
				return
			}
			if err := s.store.SetSetting(k, value); err != nil {
				fail(w, 400, err.Error())
				return
			}
			changed[k] = value
		}
		okJSON(w, map[string]any{"changed": changed})
	case "/api/whitelist/add":
		body := readBodyJSON(r)
		item, err := s.store.AddWhitelist(str(body, "kind"), str(body, "value"), str(body, "note"))
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		okJSON(w, map[string]any{"item": item})
	case "/api/whitelist/delete":
		body := readBodyJSON(r)
		ok := s.store.DeleteWhitelist(int(num(body, "id")))
		okJSON(w, map[string]any{"item_deleted": ok, "deleted": ok})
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
