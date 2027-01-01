package main

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------- 配置导出 / 导入

type configExport struct {
	Schema      string            `json:"schema"`
	ExportedAt  float64           `json:"exported_at"`
	Version     string            `json:"version"`
	Settings    map[string]string `json:"settings"`
	CustomRules []Rule            `json:"custom_rules"`
	Overrides   map[string]any    `json:"rule_overrides"`
	Whitelist   []Whitelist       `json:"whitelist"`
	SiteModes   map[string]string `json:"site_modes"`
	ThreatIntel []map[string]any  `json:"threat_intel"`
	IDC         []map[string]any  `json:"idc"`
}

// 导出时跳过的运行期状态键（不应跨机复制）
var configExportSkipKeys = map[string]bool{
	"hw_enabled": true, "hw_until": true, "hw_started": true,
	"rulepack_last_check": true, "rulepack_last_result": true,
	"waiting_room_force": true,
}

func (s *Server) exportConfig(maskSecrets bool) configExport {
	exp := configExport{Schema: "shieldwaf-config/1", ExportedAt: float64(time.Now().Unix()), Version: Version}
	exp.Settings = map[string]string{}
	pub := s.store.PublicSettings()
	for k, v := range pub {
		if configExportSkipKeys[k] {
			continue
		}
		if maskSecrets && isSensitiveSettingKey(k) && v != "" {
			v = secretMask
		}
		exp.Settings[k] = v
	}
	s.store.mu.RLock()
	exp.CustomRules = append([]Rule(nil), s.store.custom...)
	exp.Overrides = map[string]any{}
	for id, ov := range s.store.overrides {
		exp.Overrides[id] = map[string]any{"enabled": ov.Enabled, "action": ov.Action}
	}
	exp.Whitelist = append([]Whitelist(nil), s.store.whitelist...)
	s.store.mu.RUnlock()
	exp.SiteModes = s.store.SiteModes()
	exp.ThreatIntel = s.intel.list(0)
	exp.IDC = s.idc.list(0)
	if exp.CustomRules == nil {
		exp.CustomRules = []Rule{}
	}
	if exp.Whitelist == nil {
		exp.Whitelist = []Whitelist{}
	}
	if exp.ThreatIntel == nil {
		exp.ThreatIntel = []map[string]any{}
	}
	if exp.IDC == nil {
		exp.IDC = []map[string]any{}
	}
	return exp
}

type configImportResult struct {
	Settings    int      `json:"settings"`
	Rules       int      `json:"rules"`
	Overrides   int      `json:"overrides"`
	Whitelist   int      `json:"whitelist"`
	SiteModes   int      `json:"site_modes"`
	ThreatIntel int      `json:"threat_intel"`
	IDC         int      `json:"idc"`
	Skipped     []string `json:"skipped"`
}

// importConfig 导入配置。mode=merge 时叠加（同名覆盖），replace 时先清空自定义规则/白名单/站点模式/名单再导入。
func (s *Server) importConfig(data map[string]any, mode string) (configImportResult, error) {
	var res configImportResult
	res.Skipped = []string{}
	if mode != "replace" {
		mode = "merge"
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return res, err
	}
	var exp configExport
	if err := json.Unmarshal(raw, &exp); err != nil {
		return res, err
	}
	if exp.Schema != "" && !strings.HasPrefix(exp.Schema, "shieldwaf-config/") {
		return res, errBadSchema
	}
	allowed := DefaultSettings()

	if mode == "replace" {
		// 清空自定义规则
		for _, r := range append([]Rule(nil), s.store.custom...) {
			s.store.DeleteRule(r.RuleID)
		}
		for _, w := range append([]Whitelist(nil), s.store.Whitelist()...) {
			s.store.DeleteWhitelist(w.ID)
		}
		for host := range s.store.SiteModes() {
			_ = s.store.SetSiteMode(host, "")
		}
		s.intel.clear()
		s.idc.clear()
	}

	// 1) 设置
	for k, v := range exp.Settings {
		if _, ok := allowed[k]; !ok {
			res.Skipped = append(res.Skipped, "settings."+k)
			continue
		}
		if configExportSkipKeys[k] {
			res.Skipped = append(res.Skipped, "settings."+k)
			continue
		}
		if isSensitiveSettingKey(k) && (v == secretMask || v == "") {
			continue
		}
		if err := s.store.SetSetting(k, v); err != nil {
			res.Skipped = append(res.Skipped, "settings."+k)
			continue
		}
		res.Settings++
	}

	// 2) 自定义规则
	for _, r := range exp.CustomRules {
		r.Builtin = false
		if _, err := s.store.SaveRule(r); err != nil {
			res.Skipped = append(res.Skipped, "rule."+r.RuleID)
			continue
		}
		res.Rules++
	}

	// 3) 内置规则覆盖（启用/动作）
	for id, v := range exp.Overrides {
		m, ok := v.(map[string]any)
		if !ok {
			continue
		}
		en := true
		if b, ok := m["enabled"].(bool); ok {
			en = b
		}
		action := ""
		if a, ok := m["action"].(string); ok {
			action = a
		}
		if _, err := s.store.SaveRule(Rule{RuleID: id, Enabled: en, Action: action}); err != nil {
			res.Skipped = append(res.Skipped, "override."+id)
			continue
		}
		res.Overrides++
	}

	// 4) 白名单
	for _, w := range exp.Whitelist {
		if _, err := s.store.AddWhitelist(w.Kind, w.Value, w.Note); err != nil {
			res.Skipped = append(res.Skipped, "whitelist."+w.Kind+":"+w.Value)
			continue
		}
		res.Whitelist++
	}

	// 5) 站点模式
	for host, m := range exp.SiteModes {
		if strings.TrimSpace(host) == "" {
			continue
		}
		if err := s.store.SetSiteMode(host, m); err != nil {
			res.Skipped = append(res.Skipped, "site_mode."+host)
			continue
		}
		res.SiteModes++
	}

	// 6) 名单
	var sb strings.Builder
	for _, it := range exp.ThreatIntel {
		if cidr, ok := it["cidr"].(string); ok {
			label, _ := it["label"].(string)
			if label == "" {
				label = "imported"
			}
			sb.WriteString(cidr + " " + label + "\n")
		}
	}
	if sb.Len() > 0 {
		res.ThreatIntel = s.intel.addMany(sb.String(), "imported")
	}
	sb.Reset()
	for _, it := range exp.IDC {
		if cidr, ok := it["cidr"].(string); ok {
			label, _ := it["label"].(string)
			if label == "" {
				label = "imported"
			}
			sb.WriteString(cidr + " " + label + "\n")
		}
	}
	if sb.Len() > 0 {
		res.IDC = s.idc.addMany(sb.String(), "imported")
	}
	s.store.RecordAudit("admin", "config.import", mode, "导入配置：设置 "+strconv.Itoa(res.Settings)+" 项，规则 "+strconv.Itoa(res.Rules)+" 条")
	return res, nil
}

type schemaError string

func (e schemaError) Error() string { return string(e) }

const errBadSchema = schemaError("不是 ShieldWAF 导出的配置（schema 不匹配）")
