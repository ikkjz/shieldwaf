package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func setAPIRateRulesForTest(t *testing.T, s *Server, raw string) {
	t.Helper()
	if err := s.store.SetSetting(apiRateRulesEnabled, "1"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSetting(apiRateRulesSetting, raw); err != nil {
		t.Fatal(err)
	}
	s.apiRulesRaw = ""
	s.apiRulesCache = nil
}

func TestNormalizeAPIRateRulesDefaultsAndValidation(t *testing.T) {
	rules, err := normalizeAPIRateRules(`[{"paths":["/api/users/"],"methods":["get","GET"],"scope":"template"}]`)
	if err != nil {
		t.Fatalf("合法规则被拒绝: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("应保留 1 条规则，实际 %d", len(rules))
	}
	r := rules[0]
	if r.ID == "" {
		t.Fatal("省略 ID 时应自动生成")
	}
	if !r.Enabled {
		t.Fatal("省略 enabled 时应默认启用")
	}
	if r.Paths[0] != "/api/users" {
		t.Fatalf("路径尾部斜杠应规范化，实际 %q", r.Paths[0])
	}
	if r.Methods[0] != "GET" || r.Methods[1] != "GET" {
		t.Fatalf("方法应大写: %+v", r.Methods)
	}
	if r.Scope != "template" || r.CountMode != "request" || r.Threshold != 120 ||
		r.Window != 60 || r.BanMinutes == nil || *r.BanMinutes != 10 || len(r.Statuses) != 4 {
		t.Fatalf("默认值异常: %+v", r)
	}

	for _, raw := range []string{
		`[{"id":"bad id","paths":["/api"]}]`,
		`[{"id":"dup","paths":["/api"]},{"id":"dup","paths":["/other"]}]`,
		`[{"paths":["not-a-path"]}]`,
		`[{"paths":["/api"],"methods":["FOO"]}]`,
		`[{"paths":["/api"],"scope":"nope"}]`,
		`[{"paths":["/api"],"count_mode":"weird"}]`,
		`[{"paths":["/api"],"statuses":[99]}]`,
		`[{"paths":["/api"],"threshold":-1}]`,
	} {
		if _, err := normalizeAPIRateRules(raw); err == nil {
			t.Fatalf("非法规则应被拒绝: %s", raw)
		}
	}
}

func TestStructuredAPIRateRuleLongestPrefixAndIndependentQuota(t *testing.T) {
	s := newAPIRateServer(t)
	setAPIRateRulesForTest(t, s, `[
		{"id":"users","name":"用户接口","enabled":true,"paths":["/api/users"],"scope":"template","threshold":1,"window":60,"ban_minutes":0},
		{"id":"api-all","name":"API 总配额","enabled":true,"paths":["/api/"],"threshold":100,"window":60,"ban_minutes":0}
	]`)

	r1, w1 := apiRateRequest("GET", "/api/users/123")
	if !s.checkAPIRateRequest(w1, r1) {
		t.Fatal("第 1 次命中具体规则应放行")
	}
	r2, w2 := apiRateRequest("GET", "/api/users/456")
	if s.checkAPIRateRequest(w2, r2) {
		t.Fatal("第 2 次应被具体规则限流")
	}
	if w2.Code != 429 {
		t.Fatalf("期望 429，实际 %d", w2.Code)
	}
	if s.store.IsBanned("203.0.113.88") {
		t.Fatal("ban_minutes=0 不应写入封禁")
	}

	other, otherW := apiRateRequest("GET", "/api/orders")
	if !s.checkAPIRateRequest(otherW, other) {
		t.Fatal("未命中具体规则的 /api/orders 应使用独立宽规则配额")
	}
}

func TestStructuredAPIRateRuleMethodFilter(t *testing.T) {
	s := newAPIRateServer(t)
	setAPIRateRulesForTest(t, s, `[
		{"id":"users-get","paths":["/api/users"],"methods":["GET"],"threshold":1,"window":60,"ban_minutes":0}
	]`)

	post, postW := apiRateRequest("POST", "/api/users")
	if !s.checkAPIRateRequest(postW, post) {
		t.Fatal("POST 不应计入 GET 规则")
	}
	get1, get1W := apiRateRequest("GET", "/api/users")
	if !s.checkAPIRateRequest(get1W, get1) {
		t.Fatal("第 1 次 GET 应放行")
	}
	get2, get2W := apiRateRequest("GET", "/api/users")
	if s.checkAPIRateRequest(get2W, get2) {
		t.Fatal("第 2 次 GET 应限流")
	}
}

func TestStructuredAPIRateResponseRuleRecordsOnlyConfiguredStatus(t *testing.T) {
	s := newAPIRateServer(t)
	if err := s.store.SetSetting("api_rate_count_mode", "response"); err != nil {
		t.Fatal(err)
	}
	setAPIRateRulesForTest(t, s, `[
		{"id":"users-errors","paths":["/api/users"],"count_mode":"response","statuses":[404],"threshold":1,"window":60,"ban_minutes":0}
	]`)

	r1, _ := apiRateRequest("GET", "/api/users")
	s.observeAPIRateResponse(r1, 404)
	if evs := s.store.Events(EventFilter{Limit: 10}); len(evs) != 0 {
		t.Fatalf("未超阈值不应产生事件，实际 %d", len(evs))
	}
	r2, _ := apiRateRequest("GET", "/api/users")
	s.observeAPIRateResponse(r2, 200)
	if evs := s.store.Events(EventFilter{Limit: 10}); len(evs) != 0 {
		t.Fatal("200 不应计入 response 规则")
	}
	r3, _ := apiRateRequest("GET", "/api/users")
	s.observeAPIRateResponse(r3, 404)
	evs := s.store.Events(EventFilter{Limit: 10})
	if len(evs) != 1 || !strings.Contains(evs[0].Detail, "users-errors") {
		t.Fatalf("应记录一条包含规则 ID 的响应配额事件，实际 %+v", evs)
	}
}

func TestStructuredAPIRateRulesFallbackToLegacyWhenNoMatch(t *testing.T) {
	s := newAPIRateServer(t)
	setAPIRateRulesForTest(t, s, `[
		{"id":"special","paths":["/api/special"],"threshold":100,"window":60,"ban_minutes":0}
	]`)

	for i := 0; i < 3; i++ {
		r, w := apiRateRequest("GET", "/api/users")
		if !s.checkAPIRateRequest(w, r) {
			t.Fatalf("第 %d 次应放行", i+1)
		}
	}
	r, w := apiRateRequest("GET", "/api/users")
	if s.checkAPIRateRequest(w, r) {
		t.Fatal("第 4 次应回退到旧单规则并限流")
	}
}

func TestAPIRateRulesAdminAPIValidateAndCanonicalize(t *testing.T) {
	s := newAPIRateServer(t)
	s.adminToken = "admin-test-token"
	postAdmin := func(body any) (int, map[string]any) {
		var reader *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			reader = bytes.NewReader(b)
		} else {
			reader = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/settings", reader)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Waf-Token", "admin-test-token")
		rec := httptest.NewRecorder()
		s.adminHandler().ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	code, resp := postAdmin(map[string]any{
		"api_rate_rules_enabled": "1",
		"api_rate_rules":         []any{map[string]any{"name": "用户接口", "paths": []any{"/api/users/"}, "threshold": 2}},
	})
	if code != http.StatusOK {
		t.Fatalf("合法规则保存失败: %d %v", code, resp)
	}
	var rules []APIRateRule
	if err := json.Unmarshal([]byte(s.store.Setting(apiRateRulesSetting)), &rules); err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 || rules[0].ID == "" || rules[0].Paths[0] != "/api/users" || rules[0].Threshold != 2 {
		t.Fatalf("保存后的规范化规则异常: %+v", rules)
	}

	before := s.store.Setting(apiRateRulesSetting)
	code, resp = postAdmin(map[string]any{"api_rate_rules": `[{"paths":["bad"]}]`})
	if code != http.StatusBadRequest {
		t.Fatalf("非法规则应返回 400，实际 %d %v", code, resp)
	}
	if got := s.store.Setting(apiRateRulesSetting); got != before {
		t.Fatalf("校验失败不应覆盖旧规则，before=%s after=%s", before, got)
	}
}
