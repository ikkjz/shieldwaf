package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ---------------------------------------------------------------- 商业支持 / 诊断包

// supportInfo 返回支持渠道信息与诊断包状态。
// 说明：ShieldWAF 是 Apache-2.0 开源软件，社区支持走 GitHub Issues；
// 「商业支持」是可选的服务合约（邮件/远程协助/SLA），联系渠道与计划由设置项 support_contact / support_plan / support_license 描述。
func (s *Server) supportInfo() map[string]any {
	plan := strings.TrimSpace(s.store.Setting("support_plan"))
	if plan == "" {
		plan = "community"
	}
	contact := strings.TrimSpace(s.store.Setting("support_contact"))
	license := strings.TrimSpace(s.store.Setting("support_license"))
	return map[string]any{
		"version":            Version,
		"edition":            "Apache-2.0 开源版",
		"plan":               plan,
		"contact":            contact,
		"license_configured": license != "",
		"channels": []map[string]string{
			{"name": "GitHub Issues", "url": "https://github.com/ikkjz/shieldwaf/issues", "sla": "社区支持：工作日 1-2 个工作日响应"},
			{"name": "邮件", "url": "mailto:" + contact, "sla": "商业支持：见支持计划"},
		},
		"plans": []map[string]string{
			{"name": "community", "desc": "免费：GitHub Issues 社区支持，无 SLA"},
			{"name": "business", "desc": "商业支持：邮件 + 远程协助 + 工作日 SLA（需联系 support_contact 签约）"},
			{"name": "enterprise", "desc": "企业支持：专属对接人 + 应急响应 + 定制规则包（需联系 support_contact 签约）"},
		},
		"bundle_hint": "生成诊断包（不含请求体、不含完整 IP）：POST /api/support/bundle；下载：GET /api/support/bundle/download?name=<file>",
	}
}

func maskIP(ip string) string {
	parts := strings.Split(ip, ".")
	if len(parts) == 4 {
		return parts[0] + "." + parts[1] + ".x.x"
	}
	if len(ip) > 6 {
		return ip[:3] + "…"
	}
	return "x"
}

// buildSupportBundle 生成诊断包 JSON 文件（data/support_bundle_<ts>.json），返回文件信息与摘要。
func (s *Server) buildSupportBundle() (map[string]any, error) {
	errs, warns := ValidateConfig(s.cfg)
	stats := s.StatsSnapshot()
	lat := s.latencySnapshot(time.Now())
	events := s.store.Events(EventFilter{Limit: 50})
	masked := make([]map[string]any, 0, len(events))
	for _, e := range events {
		masked = append(masked, map[string]any{
			"ts": e.Ts, "ip": maskIP(e.IP), "host": e.Host, "method": e.Method, "rule": e.RuleID,
			"category": e.Category, "action": e.Action, "status": e.Status,
		})
	}
	settings := map[string]string{}
	for k, v := range s.store.PublicSettings() {
		if isSensitiveSettingKey(k) && v != "" {
			v = secretMask
		}
		if len(v) > 300 {
			v = v[:300] + "…"
		}
		settings[k] = v
	}
	s.aiMu.Lock()
	lastAI := s.lastAI
	s.aiMu.Unlock()
	bundle := map[string]any{
		"generated_at":    float64(time.Now().Unix()),
		"version":         Version,
		"config_errors":   errs,
		"config_warnings": warns,
		"stats":           stats,
		"latency":         lat,
		"bans_active":     len(s.store.Bans(true)),
		"events_total":    s.store.CountEvents(0, ""),
		"threat_intel":    s.intel.status(),
		"idc":             s.idc.status(),
		"province":        map[string]any{"count": s.province.count()},
		"hw":              s.hwStatus(),
		"waiting_room":    s.waitingRoomStatus(),
		"crs":             s.crsStatusSnapshot(),
		"last_ai":         lastAI,
		"recent_events":   masked,
		"settings":        settings,
		"env_hints": map[string]any{
			"integration_mode": s.cfg.IntegrationMode,
			"listen_host":      s.cfg.EffectiveListenHost(),
			"http_port":        s.cfg.HTTPPort,
			"https_enabled":    s.cfg.EnableHTTPS,
			"admin_port":       s.cfg.AdminPort,
		},
	}
	dir := filepath.Join(s.cfg.DataDir, "support")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	name := "support_bundle_" + time.Now().Format("20060102-150405") + ".json"
	path := filepath.Join(dir, name)
	data, err := json.MarshalIndent(bundle, "", " ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return nil, err
	}
	s.store.RecordAudit("admin", "support.bundle", name, "生成诊断包")
	return map[string]any{"file": name, "size": len(data), "path": path,
		"summary": map[string]any{"version": Version, "config_errors": len(errs), "config_warnings": len(warns),
			"events_total": bundle["events_total"], "bans_active": bundle["bans_active"]}}, nil
}

// crsStatusSnapshot 返回 CRS 状态（供诊断包与 /api/enhance 使用）；crsStatus 的实现见 crs.go。
func (s *Server) crsStatusSnapshot() map[string]any {
	if snap := s.crsStatus(); snap != nil {
		return snap
	}
	return map[string]any{"enabled": s.store.SettingBool("crs_enabled", false)}
}

// listSupportBundles 列出已生成的诊断包文件名。
func (s *Server) listSupportBundles() []string {
	dir := filepath.Join(s.cfg.DataDir, "support")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []string{}
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			out = append(out, e.Name())
		}
	}
	return out
}
