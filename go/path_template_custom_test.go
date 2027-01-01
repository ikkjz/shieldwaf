package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCustomPathTemplateRules(t *testing.T) {
	rules, err := normalizePathTemplateRules(`[
		{"id":"slug","pattern":"^/users/[^/]+","template":"/users/{slug}"},
		{"id":"prefix-id","pattern":"^/items/(usr_[0-9]+)","template":"/items/{id:$1}","enabled":false},
		{"id":"token","pattern":"^/tokens/([A-Za-z0-9_-]{16,})","template":"/tokens/{token}"}
	]`)
	if err != nil {
		t.Fatal(err)
	}
	if got := normalizePathTemplateWithRules("/users/abc123", "numeric", rules); got != "/users/{slug}" {
		t.Fatalf("slug 正则应优先聚合，实际 %q", got)
	}
	if got := normalizePathTemplateWithRules("/tokens/abcdefghijklmnop", "numeric", rules); got != "/tokens/{token}" {
		t.Fatalf("长 token 应按自定义规则聚合，实际 %q", got)
	}
	if got := normalizePathTemplateWithRules("/items/usr_123", "numeric", rules); got != "/items/usr_123" {
		t.Fatalf("禁用规则不应生效，实际 %q", got)
	}
	if got := normalizePathTemplateWithRules("/users/123?a=b", "numeric", rules); got != "/users/{slug}" {
		t.Fatalf("query 不应参与聚合，实际 %q", got)
	}
	if got := normalizePathTemplateWithRules("/users/abc123", pathNormOff, rules); got != "/users/abc123" {
		t.Fatalf("归一化关闭时自定义规则也应保持关闭，实际 %q", got)
	}
	if got := normalizePathTemplateWithRules("/users/123", "numeric", nil); got != "/users/{id}" {
		t.Fatalf("无自定义规则时应保留内置数字聚合，实际 %q", got)
	}

	disabled := false
	rules[0].Enabled = &disabled
	if got := normalizePathTemplateWithRules("/users/abc123", "numeric", rules); got != "/users/abc123" {
		t.Fatalf("显式禁用的规则不应生效，实际 %q", got)
	}
}

func TestCustomPathTemplateRuleValidation(t *testing.T) {
	if _, err := normalizePathTemplateRules(`{"not":"array"}`); err == nil {
		t.Fatal("非数组配置应报错")
	}
	if _, err := normalizePathTemplateRules(`[{"id":"bad","pattern":"["}]`); err == nil {
		t.Fatal("无效正则应报错")
	}
	if _, err := normalizePathTemplateRules(`[{"id":"a","pattern":"/x","template":""}]`); err == nil {
		t.Fatal("缺少 template 应报错")
	}
	if _, err := normalizePathTemplateRules(`[{"id":"a","pattern":"/x","template":"/y"},{"id":"a","pattern":"/z","template":"/w"}]`); err == nil {
		t.Fatal("重复规则 ID 应报错")
	}
	rules, err := normalizePathTemplateRules(`[{"pattern":"/x","template":"/y"}]`)
	if err != nil {
		t.Fatal(err)
	}
	if rules[0].ID != "PATH-TPL-01" || rules[0].Enabled == nil || !*rules[0].Enabled {
		t.Fatalf("缺省 ID/启用状态错误: %+v", rules[0])
	}
	canonical, err := canonicalPathTemplateRulesJSON(rules)
	if err != nil || !strings.Contains(canonical, `"id":"PATH-TPL-01"`) {
		t.Fatalf("规范化 JSON 错误: %q %v", canonical, err)
	}
}

func TestAPIRateCustomPathTemplateGroupsSlug(t *testing.T) {
	s := newAPIRateServer(t)
	if err := s.store.SetSetting("api_rate_scope", "template"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSetting("api_rate_threshold", "2"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSetting(pathCustomRulesSetting, `[{"id":"slug","pattern":"^/api/users/[^/]+","template":"/api/users/{slug}"}]`); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/users/abc", "/api/users/def"} {
		r, w := apiRateRequest(http.MethodGet, path)
		if !s.checkAPIRateRequest(w, r) {
			t.Fatalf("前两次不同 slug 应共享配额并放行: %s %d", path, w.Code)
		}
	}
	r, w := apiRateRequest(http.MethodGet, "/api/users/ghi")
	if s.checkAPIRateRequest(w, r) {
		t.Fatal("第三次应因同一自定义模板配额被拦截")
	}
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("期望 429，实际 %d", w.Code)
	}
}

func TestCustomPathTemplateAdminValidation(t *testing.T) {
	s := newAuthSeqServer(t, "observe")
	s.adminToken = "unit-token"
	postJSON := func(payload map[string]any) *httptest.ResponseRecorder {
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewReader(body))
		req.Header.Set("X-Waf-Token", "unit-token")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.adminHandler().ServeHTTP(w, req)
		return w
	}

	before := s.store.Setting(pathCustomRulesSetting)
	if w := postJSON(map[string]any{pathCustomRulesSetting: `[{"id":"bad","pattern":"["}]`}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法自定义模板应返回 400，实际 %d: %s", w.Code, w.Body.String())
	}
	if got := s.store.Setting(pathCustomRulesSetting); got != before {
		t.Fatalf("非法配置不应覆盖旧值: before=%q after=%q", before, got)
	}
	valid := `[{"id":"slug","pattern":"^/api/users/[^/]+","template":"/api/users/{slug}"}]`
	if w := postJSON(map[string]any{pathCustomRulesSetting: valid}); w.Code != http.StatusOK {
		t.Fatalf("合法配置应返回 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if got := s.store.Setting(pathCustomRulesSetting); !strings.Contains(got, `"id":"slug"`) {
		t.Fatalf("合法配置未持久化: %q", got)
	}
}
