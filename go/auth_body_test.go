package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func setAuthBodyRules(t *testing.T, s *Server, raw string) {
	t.Helper()
	if err := s.store.SetSetting(authSeqBodyEnabledSetting, "1"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSetting(authSeqBodyRulesSetting, raw); err != nil {
		t.Fatal(err)
	}
}

func TestNormalizeAuthBodyRules(t *testing.T) {
	rules, err := normalizeAuthBodyRules(`[
		{"name":"业务码","json_fields":["data.code"],"values":["401"]},
		{"id":"BAD-REGEX","regex":"["},
		{"id":"dup","keywords":["x"]},
		{"id":"dup","keywords":["y"]}
	]`)
	if err == nil {
		t.Fatal("非法正则和重复 ID 应被拒绝")
	}
	if rules != nil {
		t.Fatal("非法配置不应返回规范化规则")
	}

	rules, err = normalizeAuthBodyRules(`[
		{"id":"biz","name":"业务码","paths":["/login"],"statuses":[200],"json_fields":["data.code","error.code"],"values":["401","INVALID_CREDENTIALS"],"match":"any"},
		{"id":"kw","keywords":["用户名或密码错误"],"match":"all"},
		{"id":"re","regex":"bad|failed"}
	]`)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 3 {
		t.Fatalf("应保留 3 条规则，实际 %d", len(rules))
	}
	if rules[0].ID != "biz" || rules[0].Match != "any" {
		t.Fatalf("规则默认值异常: %+v", rules[0])
	}
	if rules[1].Match != "all" {
		t.Fatal("all 匹配模式应保留")
	}

	canonical, err := canonicalAuthBodyRulesJSON(rules)
	if err != nil || !strings.Contains(canonical, `"id":"biz"`) {
		t.Fatalf("规范化 JSON 异常: %s %v", canonical, err)
	}

	if _, err := normalizeAuthBodyRules(`[{"id":"empty"}]`); err == nil {
		t.Fatal("没有任何匹配条件的规则应被拒绝")
	}
	if _, err := normalizeAuthBodyRules(`[{"id":"bad status","statuses":[99]}]`); err == nil {
		t.Fatal("非法状态码应被拒绝")
	}
	if _, err := normalizeAuthBodyRules(`[{"id":"bad match","keywords":["x"],"match":"xor"}]`); err == nil {
		t.Fatal("非法 match 应被拒绝")
	}
}

func TestAuthBodyRuleMatchJSONKeywordRegexAndScope(t *testing.T) {
	rule := &AuthBodyRule{
		JSONFields: []string{"data.code", "error.code"},
		Values:     []string{"401", "INVALID_CREDENTIALS"},
	}
	if got := rule.matchBody([]byte(`{"data":{"code":401}}`)); got != "json" {
		t.Fatalf("数字业务码应按标量匹配，实际 %q", got)
	}
	if got := rule.matchBody([]byte(`{"error":{"code":"invalid_credentials"}}`)); got != "json" {
		t.Fatalf("字符串业务码应大小写不敏感匹配，实际 %q", got)
	}
	if got := rule.matchBody([]byte(`{"data":{"code":200}}`)); got != "" {
		t.Fatalf("成功业务码不应命中，实际 %q", got)
	}

	keyword := &AuthBodyRule{Keywords: []string{"用户名或密码错误", "LOGIN FAILED"}}
	if got := keyword.matchBody([]byte(`{"msg":"用户名或密码错误"}`)); got != "keyword" {
		t.Fatalf("关键字应匹配，实际 %q", got)
	}

	reRule := &AuthBodyRule{Regex: `invalid credential|bad password`}
	re, err := regexp.Compile("(?i)" + reRule.Regex)
	if err != nil {
		t.Fatal(err)
	}
	reRule.re = re
	if got := reRule.matchBody([]byte(`{"message":"Invalid Credential"}`)); got != "regex" {
		t.Fatalf("正则应大小写不敏感匹配，实际 %q", got)
	}

	all := &AuthBodyRule{
		JSONFields: []string{"code"}, Values: []string{"401"},
		Keywords: []string{"密码错误"}, Match: "all",
	}
	if got := all.matchBody([]byte(`{"code":401}`)); got != "" {
		t.Fatal("all 模式缺少关键字时不应命中")
	}
	if got := all.matchBody([]byte(`{"code":401,"msg":"密码错误"}`)); got != "json" {
		t.Fatalf("all 模式全部满足时应命中，实际 %q", got)
	}
}

func TestAuthBodyMatchPathAndStatusBoundary(t *testing.T) {
	s := newAuthSeqServer(t, "observe")
	setAuthBodyRules(t, s, `[
		{"id":"login-only","paths":["/api/login"],"statuses":[200],"json_fields":["code"],"values":["401"]},
		{"id":"any-status","json_fields":["code"],"values":["401"]}
	]`)

	r := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"code":401}`))
	if m := s.matchAuthBody(r, http.StatusOK, []byte(`{"code":401}`)); m.RuleID != "login-only" {
		t.Fatalf("登录路径应命中指定规则，实际 %+v", m)
	}
	r = httptest.NewRequest(http.MethodPost, "/api/loginx", strings.NewReader(`{"code":401}`))
	if m := s.matchAuthBody(r, http.StatusOK, []byte(`{"code":401}`)); m.RuleID != "any-status" {
		t.Fatalf("路径段边界外不应命中 login-only，但无路径限制规则可命中，实际 %+v", m)
	}

	s.store.SetSetting(authSeqBodyStatusesSetting, "200")
	r = httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"code":401}`))
	if m := s.matchAuthBody(r, http.StatusBadRequest, []byte(`{"code":401}`)); m.RuleID != "" {
		t.Fatalf("全局状态范围外不应命中，实际 %+v", m)
	}
}

func TestAuthBodyFailureCountsAndResets(t *testing.T) {
	s := newAuthSeqServer(t, "block")
	s.store.SetSetting(authSeqThresholdSetting, "2")
	setAuthBodyRules(t, s, `[{"id":"BIZ401","json_fields":["code"],"values":["401"]}]`)
	body := []byte(`{"code":401,"msg":"用户名或密码错误"}`)

	r, _ := authSeqRequest(http.MethodPost, "/login.php")
	s.observeAuthFailure(r, http.StatusOK, body)
	r, _ = authSeqRequest(http.MethodPost, "/login.php")
	s.observeAuthFailure(r, http.StatusOK, body)

	key := "behavior-seq|203.0.113.77|www.example.com"
	s.behaviorSeqMu.Lock()
	b := s.behaviorSeq[key]
	if b == nil || b.authFailures != 2 {
		s.behaviorSeqMu.Unlock()
		t.Fatalf("响应体业务失败应计入登录失败: %+v", b)
	}
	if !strings.HasPrefix(b.lastAuthMatch, "body:BIZ401:") {
		s.behaviorSeqMu.Unlock()
		t.Fatalf("应记录命中规则信号，实际 %q", b.lastAuthMatch)
	}
	s.behaviorSeqMu.Unlock()

	r2, w2 := authSeqRequest(http.MethodGet, "/api/account")
	if s.checkAuthSequence(w2, r2) {
		t.Fatal("达到阈值后应触发登录关联拦截")
	}
	if !strings.Contains(w2.Body.String(), "AUTH_FAIL_SEQ") {
		t.Fatalf("拦截页应包含 AUTH_FAIL_SEQ: %s", w2.Body.String())
	}
	var eventDetail string
	for _, ev := range s.store.Events(EventFilter{Limit: 20}) {
		if ev.RuleID == "AUTH_FAIL_SEQ" {
			eventDetail = ev.Detail
		}
	}
	if !strings.Contains(eventDetail, "body:BIZ401:") {
		t.Fatalf("事件详情应包含响应体命中规则，实际 %q", eventDetail)
	}

	s.resetBehaviorSeqState()
	s.behaviorSeqMu.Lock()
	b = s.behaviorSeq[key]
	s.behaviorSeqMu.Unlock()
	if b != nil && (b.authFailures != 0 || b.lastAuthMatch != "") {
		t.Fatalf("重置应清空响应体命中信号: %+v", b)
	}
}

func TestAuthBodyFailurePersistsMatch(t *testing.T) {
	s := newAuthSeqServer(t, "observe")
	setAuthBodyRules(t, s, `[{"id":"KW","keywords":["密码错误"]}]`)
	r, _ := authSeqRequest(http.MethodPost, "/login.php")
	s.observeAuthFailure(r, http.StatusOK, []byte(`{"msg":"密码错误"}`))
	if err := s.SaveBehaviorSeqState(); err != nil {
		t.Fatal(err)
	}

	s2 := NewServer(s.cfg, s.store)
	status := s2.behaviorSeqStatus()
	if status["auth_failure_count"].(int) != 1 {
		t.Fatalf("重启后失败次数应恢复: %v", status)
	}
	raw, err := os.ReadFile(filepath.Join(s.cfg.DataDir, "behavior_seq_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var data behaviorSeqStateFile
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, bucket := range data.Buckets {
		if strings.HasPrefix(bucket.LastAuthMatch, "body:KW:") {
			found = true
		}
	}
	if !found {
		t.Fatalf("持久化状态应包含响应体命中规则: %+v", data.Buckets)
	}
}

func TestAuthBodyAdminSettingsValidation(t *testing.T) {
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

	if w := postJSON(map[string]any{authSeqBodyRulesSetting: `[{"id":"bad","regex":"["}]`}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法响应体规则应返回 400，实际 %d: %s", w.Code, w.Body.String())
	}
	if got := s.store.Setting(authSeqBodyRulesSetting); !strings.Contains(got, `"id":"biz"`) && got != "[]" {
		t.Fatalf("非法配置不应覆盖旧规则，实际 %q", got)
	}
	if w := postJSON(map[string]any{authSeqBodyStatusesSetting: "200,999"}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法响应状态码应返回 400，实际 %d", w.Code)
	}
	if w := postJSON(map[string]any{authSeqBodyLimitSetting: "999999999"}); w.Code != http.StatusBadRequest {
		t.Fatalf("超大 body 限制应返回 400，实际 %d", w.Code)
	}
	valid := `[{"id":"biz","paths":["/api/login"],"statuses":[200],"json_fields":["code"],"values":["401"]}]`
	if w := postJSON(map[string]any{
		authSeqBodyEnabledSetting:  "1",
		authSeqBodyStatusesSetting: "200",
		authSeqBodyLimitSetting:    "1048576",
		authSeqBodyRulesSetting:    valid,
	}); w.Code != http.StatusOK {
		t.Fatalf("合法响应体配置应返回 200，实际 %d: %s", w.Code, w.Body.String())
	}
	rules := s.authBodyRules()
	if len(rules) != 1 || rules[0].ID != "biz" {
		t.Fatalf("运行时应加载规范化规则: %+v", rules)
	}
}

func TestAuthBodyResponseHookRestoresBody(t *testing.T) {
	s := newAuthSeqServer(t, "observe")
	setAuthBodyRules(t, s, `[{"id":"BIZ401","json_fields":["code"],"values":["401"]}]`)
	req := httptest.NewRequest(http.MethodPost, "/login.php", nil)
	req.RemoteAddr = "203.0.113.77:51001"
	req.Host = "www.example.com"
	original := `{"code":401,"msg":"bad credentials"}`
	resp := &http.Response{
		Status:        "200 OK",
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		Body:          io.NopCloser(strings.NewReader(original)),
		ContentLength: int64(len(original)),
		Request:       req,
	}
	if err := s.modifyResponse(resp); err != nil {
		t.Fatal(err)
	}
	restored, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != original {
		t.Fatalf("响应体必须原样恢复，实际 %q", restored)
	}
	if resp.ContentLength != int64(len(original)) {
		t.Fatalf("Content-Length 应保持 %d，实际 %d", len(original), resp.ContentLength)
	}
	key := "behavior-seq|203.0.113.77|www.example.com"
	s.behaviorSeqMu.Lock()
	b := s.behaviorSeq[key]
	s.behaviorSeqMu.Unlock()
	if b == nil || b.authFailures != 1 || !strings.HasPrefix(b.lastAuthMatch, "body:BIZ401:") {
		t.Fatalf("响应钩子应完成业务失败计数: %+v", b)
	}
}
