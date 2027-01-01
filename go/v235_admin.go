package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------- v2.35 管理接口

// serveClusterNode 处理节点侧集群接口（HMAC 鉴权，不走管理员 token）；返回 true 表示已处理。
func (s *Server) serveClusterNode(w http.ResponseWriter, r *http.Request) bool {
	path := r.URL.Path
	if path != "/api/cluster/stat" && path != "/api/cluster/policy" {
		return false
	}
	var body []byte
	if r.Method == http.MethodPost {
		body, _ = io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
	}
	if !s.clusterAuthOK(r, body) {
		writeJSON(w, 401, map[string]any{"ok": false, "error": "cluster auth failed"})
		return true
	}
	if path == "/api/cluster/stat" && r.Method == http.MethodGet {
		writeJSON(w, 200, s.clusterStat())
		return true
	}
	if path == "/api/cluster/policy" && r.Method == http.MethodPost {
		var p clusterPolicy
		if err := json.Unmarshal(body, &p); err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "bad policy json: " + err.Error()})
			return true
		}
		res := s.applyClusterPolicy(p)
		res["ok"] = true
		writeJSON(w, 200, res)
		return true
	}
	fail(w, 405, "method not allowed")
	return true
}

func (s *Server) adminGetV235(w http.ResponseWriter, r *http.Request, path string, q func(string, string) string) bool {
	switch path {
	case "/api/lists":
		okJSON(w, map[string]any{
			"ua_blacklist_enabled":  s.store.SettingBool("ua_blacklist_enabled", false),
			"ua_blacklist":          s.store.Setting("ua_blacklist"),
			"ua_blacklist_action":   s.store.Setting("ua_blacklist_action"),
			"url_blacklist_enabled": s.store.SettingBool("url_blacklist_enabled", false),
			"url_blacklist":         s.store.Setting("url_blacklist"),
			"url_blacklist_action":  s.store.Setting("url_blacklist_action"),
			"bad_ua":                map[string]any{"enabled": s.store.SettingBool("bad_ua_list_enabled", false), "action": s.store.Setting("bad_ua_action"), "count": badUACount()},
			"idc_builtin":           map[string]any{"enabled": s.store.SettingBool("idc_builtin", false), "action": s.store.Setting("idc_builtin_action"), "count": builtinIDCCount()},
		})
		return true
	case "/api/patches":
		items := s.patchesList()
		okJSON(w, map[string]any{"items": items, "count": len(items), "corpus_cases": len(benignReplayCorpus()),
			"redos_max_ms": patchRedosMaxMS})
		return true
	case "/api/shadow":
		okJSON(w, s.shadowStatus())
		return true
	case "/api/breaker":
		okJSON(w, s.breakerStatus())
		return true
	case "/api/crs/online":
		okJSON(w, s.crsOnlineStatus())
		return true
	case "/api/stack":
		okJSON(w, s.stackStatus())
		return true
	case "/api/cluster":
		okJSON(w, s.clusterStatus())
		return true
	case "/api/cluster/overview":
		okJSON(w, s.clusterOverview())
		return true
	case "/api/conflicts":
		okJSON(w, s.conflictStatus())
		return true
	case "/api/rulepacks/repo":
		okJSON(w, s.repoStatus())
		return true
	}
	return false
}

var v235PostPaths = map[string]bool{
	"/api/lists/save": true, "/api/patches/save": true, "/api/patches/build": true, "/api/patches/delete": true,
	"/api/patches/toggle": true, "/api/patches/replay": true, "/api/shadow/save": true, "/api/crs/online/sync": true,
	"/api/cluster/save": true, "/api/cluster/push_policy": true, "/api/rulepacks/repo/sync": true,
	"/api/rulepacks/repo/install": true,
}

func (s *Server) adminPostV235(w http.ResponseWriter, r *http.Request, path string) bool {
	if !v235PostPaths[path] {
		return false
	}
	body := readBodyJSON(r)
	switch path {
	case "/api/lists/save":
		keys := []string{"ua_blacklist_enabled", "ua_blacklist", "ua_blacklist_action", "url_blacklist_enabled",
			"url_blacklist", "url_blacklist_action", "bad_ua_list_enabled", "bad_ua_action", "idc_builtin", "idc_builtin_action"}
		changed := 0
		for _, k := range keys {
			if v, ok := body[k]; ok {
				if s.store.SetSetting(k, str(map[string]any{"v": v}, "v")) == nil {
					changed++
				}
			}
		}
		s.store.RecordAudit("admin", "lists.save", "", "保存 UA/URL 黑名单与内置库开关")
		okJSON(w, map[string]any{"changed": changed})
	case "/api/patches/save":
		raw, _ := json.Marshal(body["patch"])
		var p virtualPatch
		if err := json.Unmarshal(raw, &p); err != nil || strings.TrimSpace(p.ID) == "" {
			fail(w, 400, "缺少 patch 或 patch 格式不对（需要 id / title / patterns）")
			return true
		}
		saved, err := s.savePatch(p)
		if err != nil {
			fail(w, 400, err.Error())
			return true
		}
		okJSON(w, map[string]any{"patch": saved, "ok_build": saved.Build != nil && saved.Build.OK, "build": saved.Build})
	case "/api/patches/build":
		id := strings.TrimSpace(str(body, "id"))
		p, ok := s.rebuildPatch(id)
		if !ok {
			fail(w, 404, "补丁不存在: "+id)
			return true
		}
		okJSON(w, map[string]any{"patch": p, "build": p.Build})
	case "/api/patches/delete":
		id := strings.TrimSpace(str(body, "id"))
		okJSON(w, map[string]any{"deleted": s.deletePatch(id), "id": id})
	case "/api/patches/toggle":
		id := strings.TrimSpace(str(body, "id"))
		p, ok := s.getPatch(id)
		if !ok {
			fail(w, 404, "补丁不存在: "+id)
			return true
		}
		if v, has := body["enabled"]; has {
			p.Enabled = truthy(v)
		}
		if v, has := body["shadow"]; has {
			p.Shadow = truthy(v)
		}
		// 切换影子/启用会改变规则动作，重新构建一次
		saved, _ := s.savePatch(p)
		okJSON(w, map[string]any{"patch": saved})
	case "/api/patches/replay":
		id := strings.TrimSpace(str(body, "id"))
		p, ok := s.getPatch(id)
		if !ok {
			fail(w, 404, "补丁不存在: "+id)
			return true
		}
		rules, errs := compilePatch(&p)
		cases, fp, hits := replayRules(rules)
		okJSON(w, map[string]any{"id": id, "cases": cases, "fp": fp, "hits": hits, "errors": errs})
	case "/api/shadow/save":
		keys := []string{"shadow_mode", "canary_sites", "canary_percent", "circuit_breaker_enabled",
			"circuit_breaker_block_ratio", "circuit_breaker_window_seconds", "circuit_breaker_min_requests", "circuit_breaker_cooldown"}
		for _, k := range keys {
			if v, ok := body[k]; ok {
				_ = s.store.SetSetting(k, str(map[string]any{"v": v}, "v"))
			}
		}
		// 手动解除熔断
		if truthy(body["clear_breaker"]) {
			s.breakerMu.Lock()
			s.breakerUntil = 0
			s.breakerMu.Unlock()
			_ = s.store.SetSetting("breaker_until", "0")
		}
		okJSON(w, s.shadowStatus())
	case "/api/crs/online/sync":
		okJSON(w, s.syncCRSOnline())
	case "/api/cluster/save":
		keys := []string{"cluster_enabled", "cluster_nodes", "cluster_name"}
		for _, k := range keys {
			if v, ok := body[k]; ok {
				_ = s.store.SetSetting(k, str(map[string]any{"v": v}, "v"))
			}
		}
		if v, ok := body["cluster_token"]; ok {
			tok := str(map[string]any{"v": v}, "v")
			if tok != secretMask && tok != "" {
				_ = s.store.SetSetting("cluster_token", tok)
			}
		}
		okJSON(w, s.clusterStatus())
	case "/api/cluster/push_policy":
		if len(s.clusterNodes()) == 0 {
			fail(w, 400, "未配置 cluster_nodes")
			return true
		}
		okJSON(w, s.clusterPushPolicy())
	case "/api/rulepacks/repo/sync":
		okJSON(w, s.syncRepo())
	case "/api/rulepacks/repo/install":
		name := strings.TrimSpace(str(body, "name"))
		if name == "" {
			fail(w, 400, "缺少 name")
			return true
		}
		okJSON(w, s.installRepoPack(name))
	default:
		return false
	}
	return true
}

var _ = strconv.Itoa
