package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecretSiteRulesNormalizeAndValidation(t *testing.T) {
	raw := `[
		{"id":"api","name":"API 站点","host":"api.example.com","hosts":["*.api.example.com"],"action":"redact","types":["jwt","bearer"],"limit":1048576},
		{"id":"off","enabled":false,"hosts":["legacy.example.com"]}
	]`
	rules, err := normalizeSecretSiteRules(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 {
		t.Fatalf("规则数错误: %d", len(rules))
	}
	if got := rules[0].Hosts; len(got) != 2 || got[0] != "api.example.com" || got[1] != "api.example.com" {
		t.Fatalf("host 单数/复数合并错误: %v", got)
	}
	if rules[0].Action != "redact" || len(rules[0].Types) != 2 || rules[0].Types[0] != "jwt" {
		t.Fatalf("action/types 规范化错误: %+v", rules[0])
	}
	if rules[0].Limit == nil || *rules[0].Limit != 1048576 {
		t.Fatalf("limit 错误: %+v", rules[0].Limit)
	}
	if rules[1].Enabled == nil || *rules[1].Enabled {
		t.Fatal("显式 enabled=false 应保留")
	}

	for _, bad := range []string{
		`[{"hosts":["a.example.com"],"action":"audit"}]`,
		`[{"hosts":["a.example.com"],"types":["not-a-type"]}]`,
		`[{"hosts":["a.example.com"],"limit":99999999}]`,
		`[{"hosts":["bad host"]}]`,
		`[{"id":"dup","hosts":["a.example.com"]},{"id":"dup","hosts":["b.example.com"]}]`,
		`[{"id":"bad id","hosts":["a.example.com"]}]`,
		`[{"id":"empty-types","hosts":["a.example.com"],"types":[]}]`,
	} {
		if _, err := normalizeSecretSiteRules(bad); err == nil {
			t.Fatalf("非法规则应被拒绝: %s", bad)
		}
	}

	canonical, err := canonicalSecretSiteRulesJSON(rules)
	if err != nil || !json.Valid([]byte(canonical)) {
		t.Fatalf(" canonical JSON 非法: %s %v", canonical, err)
	}
}

func TestSecretSitePolicyPrecedenceAndInheritance(t *testing.T) {
	rules, err := normalizeSecretSiteRules(`[
		{"id":"api-redact","hosts":["api.example.com","*.api.example.com"],"action":"redact","types":["jwt"],"limit":1024},
		{"id":"legacy-off","hosts":["legacy.example.com"],"enabled":false},
		{"id":"wide","hosts":["*.example.com"],"action":"block"}
	]`)
	if err != nil {
		t.Fatal(err)
	}
	globalTypes := []string{"bearer_token", "private_key"}

	p := effectiveSecretScanPolicy("api.example.com", true, "observe", globalTypes, 524288, nil, rules)
	if !p.enabled || p.action != "redact" || len(p.types) != 1 || p.types[0] != "jwt" || p.limit != 1024 || p.source != "api-redact" {
		t.Fatalf("首条匹配规则覆盖错误: %+v", p)
	}

	p = effectiveSecretScanPolicy("www.example.com", true, "observe", globalTypes, 524288, nil, rules)
	if p.action != "block" || p.source != "wide" {
		t.Fatalf("第二条匹配规则应生效: %+v", p)
	}

	p = effectiveSecretScanPolicy("legacy.example.com", true, "redact", globalTypes, 524288, nil, rules)
	if p.enabled || p.source != "legacy-off" {
		t.Fatalf("禁用规则应关闭扫描: %+v", p)
	}

	p = effectiveSecretScanPolicy("other.example.org", true, "observe", globalTypes, 524288, []string{"example.com"}, rules)
	if p.enabled || p.source != "global-host-scope" {
		t.Fatalf("全局 Host 范围外且无站点规则应跳过: %+v", p)
	}

	p = effectiveSecretScanPolicy("api.example.com", false, "observe", globalTypes, 524288, nil, rules)
	if p.enabled {
		t.Fatal("全局开关关闭时站点规则不应隐式启用")
	}

	p = effectiveSecretScanPolicy("unknown.example.com", true, "", nil, 0, nil, nil)
	if !p.enabled || p.action != "observe" || len(p.types) == 0 || p.limit != 524288 || p.source != "global" {
		t.Fatalf("全局默认值兜底错误: %+v", p)
	}
}

func TestSecretSiteRulesResponseOverrideAndSkip(t *testing.T) {
	s := newAPIRateServer(t)
	enableSecretScan(t, s, "observe", "")
	rules := `[
		{"id":"api-redact","hosts":["api.example.com"],"action":"redact","types":["bearer"]},
		{"id":"api-small","hosts":["small.example.com"],"action":"redact","limit":16},
		{"id":"legacy-off","hosts":["legacy.example.com"],"enabled":false}
	]`
	if err := s.store.SetSetting(secretScanSiteRulesSetting, rules); err != nil {
		t.Fatal(err)
	}
	original := `{"token":"Bearer abcdefghijklmnopqrstuvwxyz0123456789"}`

	resp := newSecretScanResponse(t, "api.example.com", "application/json", "", original, int64(len(original)))
	if err := s.modifyResponse(resp); err != nil {
		t.Fatal(err)
	}
	body := readSecretResponse(t, resp)
	if strings.Contains(body, "abcdefghijklmnopqrstuvwxyz0123456789") || !bytes.Contains([]byte(body), []byte("[REDACTED:BEARER_TOKEN]")) {
		t.Fatalf("站点 redact 未生效: %s", body)
	}
	events := s.store.Events(EventFilter{Limit: 10})
	if len(events) == 0 || events[0].RuleID != secretScanRuleID || events[0].Action != "redact" ||
		!strings.Contains(events[0].Detail, "policy=api-redact") {
		t.Fatalf("站点覆盖事件字段错误: %+v", events)
	}

	resp = newSecretScanResponse(t, "www.example.com", "application/json", "", original, int64(len(original)))
	if err := s.modifyResponse(resp); err != nil {
		t.Fatal(err)
	}
	if got := readSecretResponse(t, resp); got != original {
		t.Fatalf("未命中站点规则应保持全局 observe 原文: %s", got)
	}

	resp = newSecretScanResponse(t, "legacy.example.com", "application/json", "", original, int64(len(original)))
	if err := s.modifyResponse(resp); err != nil {
		t.Fatal(err)
	}
	if got := readSecretResponse(t, resp); got != original {
		t.Fatalf("enabled=false 站点不应扫描: %s", got)
	}

	resp = newSecretScanResponse(t, "small.example.com", "application/json", "", original, int64(len(original)))
	if err := s.modifyResponse(resp); err != nil {
		t.Fatal(err)
	}
	if got := readSecretResponse(t, resp); got != original {
		t.Fatalf("超过站点 limit 应跳过且不改写: %s", got)
	}
}

func TestSecretSiteRulesAdminValidation(t *testing.T) {
	s := newAPIRateServer(t)
	s.adminToken = "unit-token"
	post := func(payload map[string]any) *httptest.ResponseRecorder {
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewReader(body))
		req.Header.Set("X-Waf-Token", "unit-token")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.adminHandler().ServeHTTP(w, req)
		return w
	}

	valid := `[{"id":"api","hosts":["api.example.com"],"action":"redact","types":["jwt"]}]`
	if w := post(map[string]any{secretScanSiteRulesSetting: valid}); w.Code != http.StatusOK {
		t.Fatalf("合法站点规则应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if got := s.store.Setting(secretScanSiteRulesSetting); !strings.Contains(got, `"id":"api"`) {
		t.Fatalf("合法规则未持久化: %s", got)
	}

	before := s.store.Setting(secretScanSiteRulesSetting)
	if w := post(map[string]any{secretScanSiteRulesSetting: `[{"hosts":["a.example.com"],"action":"audit"}]`}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法 action 应 400，实际 %d", w.Code)
	}
	if got := s.store.Setting(secretScanSiteRulesSetting); got != before {
		t.Fatalf("非法配置不应覆盖旧值: before=%s after=%s", before, got)
	}
}

func TestSecretSitePolicyForHostUsesStore(t *testing.T) {
	s := newAPIRateServer(t)
	enableSecretScan(t, s, "block", "")
	if err := s.store.SetSetting(secretScanSiteRulesSetting, `[{"id":"api","hosts":["api.example.com"],"action":"redact"}]`); err != nil {
		t.Fatal(err)
	}
	p := s.secretScanPolicyForHost("api.example.com")
	if !p.enabled || p.action != "redact" || p.source != "api" {
		t.Fatalf("store 策略读取错误: %+v", p)
	}
	p = s.secretScanPolicyForHost("other.example.com")
	if !p.enabled || p.action != "block" || p.source != "global" {
		t.Fatalf("未命中应回退全局: %+v", p)
	}
}
