package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------- v2.34 管理接口（GET）

// adminGetEnhance 处理 v2.34 新增的 GET 接口；返回 true 表示已处理。
func (s *Server) adminGetEnhance(w http.ResponseWriter, r *http.Request, path string, q func(string, string) string) bool {
	switch path {
	case "/api/latency/series":
		minutes, _ := strconv.Atoi(q("minutes", "1440"))
		s.handleLatencySeries(w, map[string][]string{"minutes": {strconv.Itoa(minutes)}})
		return true
	case "/api/threat-intel":
		okJSON(w, map[string]any{
			"enabled": s.store.SettingBool("threat_intel_enabled", false),
			"action":  s.store.Setting("threat_intel_action"), "urls": s.store.Setting("threat_intel_urls"),
			"status": s.intel.status(), "items": s.intel.list(500),
		})
		return true
	case "/api/idc":
		okJSON(w, map[string]any{
			"enabled": s.store.SettingBool("idc_enabled", false),
			"action":  s.store.Setting("idc_action"), "urls": s.store.Setting("idc_urls"),
			"status": s.idc.status(), "items": s.idc.list(500),
		})
		return true
	case "/api/province":
		okJSON(w, map[string]any{
			"enabled": s.store.SettingBool("province_enabled", false),
			"mode":    s.store.Setting("province_mode"), "list": s.store.Setting("province_list"),
			"file": s.store.Setting("province_file"), "count": s.province.count(),
			"format": "每行：CIDR<TAB>省<TAB>市（或 CIDR 省 市 / CIDR,省,市）",
		})
		return true
	case "/api/sensitive":
		words := s.sensitiveList()
		okJSON(w, map[string]any{
			"enabled": s.store.SettingBool("sensitive_enabled", false),
			"action":  s.store.Setting("sensitive_action"), "scope": s.store.Setting("sensitive_scope"),
			"words": s.store.Setting("sensitive_words"), "count": len(words),
		})
		return true
	case "/api/compose-rules":
		rules := s.composeRulesList()
		okJSON(w, map[string]any{"dims": composeDims, "ops": composeOps, "count": len(rules), "items": rules})
		return true
	case "/api/bots":
		okJSON(w, map[string]any{
			"fake_spider": map[string]any{"enabled": s.store.SettingBool("fake_spider_enabled", false), "action": s.store.Setting("fake_spider_action"),
				"ban_minutes": s.store.SettingInt("fake_spider_ban_minutes", 60), "cache": len(s.spiderCache)},
			"crawler": map[string]any{"enabled": s.store.SettingBool("crawler_enabled", false), "action": s.store.Setting("crawler_action"),
				"ua_list": s.store.Setting("crawler_ua_list"), "good_bots": s.store.Setting("crawler_good_bots"),
				"ban_minutes": s.store.SettingInt("crawler_ban_minutes", 0)},
			"non_browser": map[string]any{"enabled": s.store.SettingBool("non_browser_enabled", false), "action": s.store.Setting("non_browser_action"),
				"paths": s.store.Setting("non_browser_paths"), "exempt": s.store.Setting("non_browser_exempt")},
		})
		return true
	case "/api/waiting-room":
		okJSON(w, s.waitingRoomStatus())
		return true
	case "/api/hw":
		okJSON(w, s.hwStatus())
		return true
	case "/api/ai/status":
		okJSON(w, s.aiStatus())
		return true
	case "/api/support":
		okJSON(w, s.supportInfo())
		return true
	case "/api/support/bundles":
		okJSON(w, map[string]any{"items": s.listSupportBundles()})
		return true
	case "/api/support/bundle/download":
		name := filepath.Base(q("name", ""))
		if name == "" || name == "." || name == ".." || !strings.HasSuffix(name, ".json") {
			fail(w, 400, "文件名无效")
			return true
		}
		path := filepath.Join(s.cfg.DataDir, "support", name)
		data, err := os.ReadFile(path)
		if err != nil {
			fail(w, 404, "诊断包不存在")
			return true
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.WriteHeader(200)
		_, _ = w.Write(data)
		return true
	case "/api/webshell/last":
		rep := s.loadLastWebshellScan()
		if rep == nil {
			okJSON(w, map[string]any{"report": nil, "note": "还没有扫描记录"})
			return true
		}
		okJSON(w, map[string]any{"report": rep})
		return true
	case "/api/enhance":
		okJSON(w, map[string]any{
			"threat_intel": map[string]any{"enabled": s.store.SettingBool("threat_intel_enabled", false), "count": s.intelCount(), "status": s.intel.status()},
			"idc":          map[string]any{"enabled": s.store.SettingBool("idc_enabled", false), "count": s.idcCount(), "status": s.idc.status()},
			"province":     map[string]any{"enabled": s.store.SettingBool("province_enabled", false), "count": s.province.count(), "mode": s.store.Setting("province_mode"), "list": s.store.Setting("province_list")},
			"sensitive":    map[string]any{"enabled": s.store.SettingBool("sensitive_enabled", false), "count": len(s.sensitiveList()), "action": s.store.Setting("sensitive_action")},
			"compose":      map[string]any{"count": len(s.composeRulesList())},
			"hw":           s.hwStatus(),
			"waiting_room": s.waitingRoomStatus(),
			"ai":           s.aiStatus(),
			"webshell":     s.loadLastWebshellScan()["finding_count"],
			"metrics_url":  "http://" + s.cfg.AdminHost + ":" + strconv.Itoa(s.cfg.AdminPort) + "/metrics",
			"support":      s.supportInfo(),
		})
		return true
	}
	return false
}

// ---------------------------------------------------------------- v2.34 管理接口（POST）

// enhancePostPaths 是 v2.34 新增的 POST 路径集合；只有命中才读取请求体（避免消耗掉其它接口的 body）。
var enhancePostPaths = map[string]bool{
	"/api/threat-intel/import": true, "/api/threat-intel/sync": true, "/api/threat-intel/clear": true,
	"/api/threat-intel/remove": true, "/api/idc/import": true, "/api/idc/sync": true, "/api/idc/clear": true,
	"/api/province/reload": true, "/api/sensitive/test": true, "/api/compose-rules/save": true,
	"/api/compose-rules/test": true, "/api/waiting-room/reset": true, "/api/hw/enable": true, "/api/hw/disable": true,
	"/api/ai/summarize": true, "/api/webshell/scan": true, "/api/webshell/quarantine": true,
	"/api/config/export": true, "/api/config/import": true, "/api/support/bundle": true,
}

func (s *Server) adminPostEnhance(w http.ResponseWriter, r *http.Request, path string) bool {
	if !enhancePostPaths[path] {
		return false
	}
	body := readBodyJSON(r)
	switch path {
	case "/api/threat-intel/import":
		n := s.intel.addMany(str(body, "text"), "manual")
		s.store.RecordAudit("admin", "intel.import", "", "威胁情报导入 "+strconv.Itoa(n)+" 条")
		okJSON(w, map[string]any{"added": n, "count": s.intelCount()})
	case "/api/threat-intel/sync":
		urls := splitList(s.store.Setting("threat_intel_urls"))
		if len(urls) == 0 {
			fail(w, 400, "未配置 threat_intel_urls")
			return true
		}
		added, errs := s.intel.syncFromURLs(urls, "intel", 30*time.Second)
		okJSON(w, map[string]any{"added": added, "count": s.intelCount(), "errors": errs})
	case "/api/threat-intel/clear":
		s.intel.clear()
		okJSON(w, map[string]any{"count": 0})
	case "/api/threat-intel/remove":
		removed := s.intel.remove(str(body, "cidr"))
		okJSON(w, map[string]any{"removed": removed, "count": s.intelCount()})
	case "/api/idc/import":
		n := s.idc.addMany(str(body, "text"), "manual")
		okJSON(w, map[string]any{"added": n, "count": s.idcCount()})
	case "/api/idc/sync":
		urls := splitList(s.store.Setting("idc_urls"))
		if len(urls) == 0 {
			fail(w, 400, "未配置 idc_urls")
			return true
		}
		added, errs := s.idc.syncFromURLs(urls, "idc", 60*time.Second)
		okJSON(w, map[string]any{"added": added, "count": s.idcCount(), "errors": errs})
	case "/api/idc/clear":
		s.idc.clear()
		okJSON(w, map[string]any{"count": 0})
	case "/api/province/reload":
		path := strings.TrimSpace(s.store.Setting("province_file"))
		if path == "" {
			path = str(body, "file")
		}
		if path == "" {
			fail(w, 400, "未设置 province_file（先在设置里填写省市数据文件路径）")
			return true
		}
		n, err := s.province.loadFile(path)
		if err != nil {
			fail(w, 400, "加载失败: "+err.Error())
			return true
		}
		okJSON(w, map[string]any{"count": n, "file": path})
	case "/api/sensitive/test":
		text := strings.ToLower(str(body, "text"))
		hits := []string{}
		for _, sw := range s.sensitiveList() {
			if strings.Contains(text, strings.ToLower(sw.Word)) {
				hits = append(hits, sw.Word+"("+sw.Category+")")
			}
		}
		okJSON(w, map[string]any{"hits": hits, "count": len(hits)})
	case "/api/compose-rules/save":
		raw := ""
		if arr, ok := body["items"].([]any); ok {
			enc, err := json.Marshal(arr)
			if err != nil {
				fail(w, 400, "规则无法序列化")
				return true
			}
			raw = string(enc)
			var rules []composeRule
			if err := json.Unmarshal(enc, &rules); err != nil {
				fail(w, 400, "规则 JSON 格式不对: "+err.Error())
				return true
			}
			seen := map[string]bool{}
			for _, rule := range rules {
				if err := validateComposeRule(rule); err != nil {
					fail(w, 400, err.Error())
					return true
				}
				if seen[rule.ID] {
					fail(w, 400, "规则 id 重复: "+rule.ID)
					return true
				}
				seen[rule.ID] = true
			}
		} else if v, ok := body["rules"].(string); ok {
			raw = v
			var rules []composeRule
			if err := json.Unmarshal([]byte(v), &rules); err != nil {
				fail(w, 400, "规则 JSON 解析失败: "+err.Error())
				return true
			}
			for _, rule := range rules {
				if err := validateComposeRule(rule); err != nil {
					fail(w, 400, err.Error())
					return true
				}
			}
		} else {
			fail(w, 400, "缺少 items 或 rules")
			return true
		}
		if err := s.store.SetSetting("compose_rules", raw); err != nil {
			fail(w, 500, err.Error())
			return true
		}
		s.store.RecordAudit("admin", "compose.save", "", "保存 16 维度编排规则")
		okJSON(w, map[string]any{"count": len(s.composeRulesList())})
	case "/api/compose-rules/test":
		// 用一个样例请求测试一条规则（不写任何状态）
		rawRule, _ := json.Marshal(body["rule"])
		var rule composeRule
		if err := json.Unmarshal(rawRule, &rule); err != nil {
			fail(w, 400, "规则格式不对")
			return true
		}
		if err := validateComposeRule(rule); err != nil {
			fail(w, 400, err.Error())
			return true
		}
		sample := map[string]any{}
		if m, ok := body["sample"].(map[string]any); ok {
			sample = m
		}
		method := str(sample, "method")
		if method == "" {
			method = "GET"
		}
		req, _ := http.NewRequest(method, "http://example.com"+defaultStr(str(sample, "path"), "/"), strings.NewReader(str(sample, "body")))
		req.Header.Set("User-Agent", defaultStr(str(sample, "ua"), "Mozilla/5.0"))
		if ref := str(sample, "referer"); ref != "" {
			req.Header.Set("Referer", ref)
		}
		ctx := &composeCtx{s: s, r: req, ip: defaultStr(str(sample, "ip"), "203.0.113.9"),
			host: defaultStr(str(sample, "host"), "example.com"), ua: req.Header.Get("User-Agent"),
			body: []byte(str(sample, "body")), now: time.Now()}
		okJSON(w, map[string]any{"matched": composeRuleMatches(&rule, ctx)})
	case "/api/waiting-room/reset":
		wr := &s.waitingRoom
		wr.mu.Lock()
		wr.admittedTotal, wr.rejectedTotal, wr.lastAdmit = 0, 0, 0
		wr.mu.Unlock()
		okJSON(w, s.waitingRoomStatus())
	case "/api/hw/enable":
		minutes := int(num(body, "minutes"))
		okJSON(w, s.enableHW(minutes))
	case "/api/hw/disable":
		okJSON(w, s.disableHW())
	case "/api/ai/summarize":
		hours := int(num(body, "hours"))
		if hours <= 0 {
			hours = 24
		}
		okJSON(w, s.aiSummarize(hours))
	case "/api/webshell/scan":
		var explicit []string
		if arr, ok := body["paths"].([]any); ok {
			for _, it := range arr {
				if s, ok := it.(string); ok {
					explicit = append(explicit, s)
				}
			}
		}
		if p := str(body, "path"); p != "" {
			explicit = append(explicit, p)
		}
		roots := s.webshellRoots(explicit)
		if len(roots) == 0 {
			fail(w, 400, "没有可扫描的目录：请填写 path，或在设置里配置 webshell_roots")
			return true
		}
		maxFiles := int(num(body, "max_files"))
		report := s.webshellScanAndStore(roots, maxFiles)
		okJSON(w, report)
	case "/api/webshell/quarantine":
		path := strings.TrimSpace(str(body, "path"))
		if path == "" {
			fail(w, 400, "缺少 path")
			return true
		}
		manifest, err := s.quarantineFile(path)
		if err != nil {
			fail(w, 400, "隔离失败: "+err.Error())
			return true
		}
		s.store.RecordAudit("admin", "webshell.quarantine", path, "隔离可疑文件")
		okJSON(w, manifest)
	case "/api/config/export":
		okJSON(w, map[string]any{"export": s.exportConfig(true)})
	case "/api/config/import":
		data, ok := body["data"].(map[string]any)
		if !ok {
			// 允许直接把导出对象放在顶层（带 schema 字段）
			if _, has := body["schema"]; has {
				data = body
			} else {
				fail(w, 400, "缺少 data")
				return true
			}
		}
		res, err := s.importConfig(data, str(body, "mode"))
		if err != nil {
			fail(w, 400, err.Error())
			return true
		}
		okJSON(w, res)
	case "/api/support/bundle":
		info, err := s.buildSupportBundle()
		if err != nil {
			fail(w, 500, "生成诊断包失败: "+err.Error())
			return true
		}
		okJSON(w, info)
	default:
		return false
	}
	return true
}

func defaultStr(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}
