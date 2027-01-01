package main

import (
	"strings"
	"testing"
)

func newParamExemptStore(t *testing.T) *Store {
	t.Helper()
	st := testStore(t)
	if _, err := st.SaveRule(Rule{
		RuleID: "PARAM-EXEMPT-TEST", Name: "参数豁免测试规则", Category: "custom",
		Target: "query", Pattern: `PARAMEXEMPTMARKER`, Action: "block", Severity: 4, Enabled: true,
	}); err != nil {
		t.Fatalf("SaveRule: %v", err)
	}
	return st
}

func TestParamExemptionExactPathParamRule(t *testing.T) {
	st := newParamExemptStore(t)
	url := "/api/search?q=PARAMEXEMPTMARKER"

	if v := Simulate(st, "GET", url, "", nil, "1.2.3.4"); v.Action != "block" {
		t.Fatalf("豁免前应拦截，实际 %+v", v)
	}
	if _, err := st.AddParamWhitelist("/api/search", "q", "PARAM-EXEMPT-TEST", "", "搜索参数误拦治理"); err != nil {
		t.Fatalf("AddParamWhitelist: %v", err)
	}
	if v := Simulate(st, "GET", url, "", nil, "1.2.3.4"); v.Action != "pass" {
		t.Fatalf("精确路径/参数/规则豁免应放行，实际 %+v", v)
	}

	// 其他路径不豁免。
	if v := Simulate(st, "GET", "/other?q=PARAMEXEMPTMARKER", "", nil, "1.2.3.4"); v.Action != "block" {
		t.Fatalf("其他路径不应豁免，实际 %+v", v)
	}
	// 其他参数不豁免。
	if v := Simulate(st, "GET", "/api/search?other=PARAMEXEMPTMARKER", "", nil, "1.2.3.4"); v.Action != "block" {
		t.Fatalf("其他参数不应豁免，实际 %+v", v)
	}
}

func TestParamExemptionSegmentPathAndRuleScope(t *testing.T) {
	st := newParamExemptStore(t)
	if _, err := st.AddParamWhitelist("/api/*", "q", "PARAM-EXEMPT-TEST", "", "段前缀"); err != nil {
		t.Fatal(err)
	}
	if v := Simulate(st, "GET", "/api/search/123?q=PARAMEXEMPTMARKER", "", nil, "1.2.3.4"); v.Action != "pass" {
		t.Fatalf("/api/* 应匹配子路径，实际 %+v", v)
	}
	if v := Simulate(st, "GET", "/api-evil/search?q=PARAMEXEMPTMARKER", "", nil, "1.2.3.4"); v.Action != "block" {
		t.Fatalf("/api/* 不应匹配 /api-evil，实际 %+v", v)
	}

	// 豁免指定规则时，其他规则不受影响。
	if _, err := st.AddParamWhitelist("/api/search", "q", "OTHER-RULE", "", "错误规则"); err != nil {
		t.Fatal(err)
	}
	if v := Simulate(st, "GET", "/api/search?q=PARAMEXEMPTMARKER", "", nil, "1.2.3.4"); v.Action != "pass" {
		t.Fatalf("已存在正确规则豁免时应放行，实际 %+v", v)
	}
}

func TestParamExemptionValuePattern(t *testing.T) {
	st := newParamExemptStore(t)
	if _, err := st.AddParamWhitelist("/api/search", "q", "PARAM-EXEMPT-TEST", `^safe-`, "仅安全前缀"); err != nil {
		t.Fatal(err)
	}
	if v := Simulate(st, "GET", "/api/search?q=safe-PARAMEXEMPTMARKER", "", nil, "1.2.3.4"); v.Action != "pass" {
		t.Fatalf("值模式匹配时应豁免，实际 %+v", v)
	}
	if v := Simulate(st, "GET", "/api/search?q=unsafe-PARAMEXEMPTMARKER", "", nil, "1.2.3.4"); v.Action != "block" {
		t.Fatalf("值模式不匹配时不应豁免，实际 %+v", v)
	}
}

func TestAddParamWhitelistValidation(t *testing.T) {
	st := testStore(t)
	if _, err := st.AddParamWhitelist("api/search", "q", "RULE", "", ""); err == nil {
		t.Fatal("非 / 开头路径应拒绝")
	}
	if _, err := st.AddParamWhitelist("/api", "", "RULE", "", ""); err == nil {
		t.Fatal("空参数名应拒绝")
	}
	if _, err := st.AddParamWhitelist("/api", "q", "", "", ""); err == nil {
		t.Fatal("空规则 ID 应拒绝")
	}
	if _, err := st.AddParamWhitelist("/api", "q", "RULE", "[bad", ""); err == nil {
		t.Fatal("非法正则应拒绝")
	}
	w, err := st.AddParamWhitelist("/api/*", "q", "*", `^https?://`, "全规则显式豁免")
	if err != nil {
		t.Fatal(err)
	}
	if w.Kind != "param" || w.PathPrefix != "/api/*" || w.ParamName != "q" || w.RuleID != "*" {
		t.Fatalf("结构化字段未保存: %+v", w)
	}
	if !strings.Contains(w.Value, "param:/api/*:q:*:") {
		t.Fatalf("规范化 value 异常: %s", w.Value)
	}
}

func TestParamExemptionPersistsAndReloads(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{DataDir: dir, VhostDir: dir}
	st, err := NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddParamWhitelist("/api/search", "q", "SQLI-001", `^https?://`, "持久化"); err != nil {
		t.Fatal(err)
	}
	st2, err := NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	wl := st2.Whitelist()
	if len(wl) != 1 || wl[0].Kind != "param" || wl[0].ValueRegex == nil {
		t.Fatalf("重载后参数豁免或正则未恢复: %+v", wl)
	}
}
