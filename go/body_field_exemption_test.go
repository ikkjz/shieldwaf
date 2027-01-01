package main

import (
	"strings"
	"testing"
)

func newBodyFieldExemptStore(t *testing.T) *Store {
	t.Helper()
	st := testStore(t)
	if _, err := st.SaveRule(Rule{
		RuleID: "BODY-FIELD-EXEMPT-TEST", Name: "body 字段豁免测试规则", Category: "custom",
		Target: "body", Pattern: `PARAMEXEMPTMARKER`, Action: "block", Severity: 4, Enabled: true,
	}); err != nil {
		t.Fatalf("SaveRule: %v", err)
	}
	return st
}

func TestJSONFieldExemption(t *testing.T) {
	st := newBodyFieldExemptStore(t)
	body := `{"title":"hello","content":"PARAMEXEMPTMARKER"}`
	headers := map[string]string{"Content-Type": "application/json"}

	if v := Simulate(st, "POST", "/api/article", body, headers, "1.2.3.4"); v.Action != "block" {
		t.Fatalf("豁免前 JSON body 应拦截，实际 %+v", v)
	}
	if _, err := st.AddFieldWhitelist("json", "/api/article", "content", "BODY-FIELD-EXEMPT-TEST", "", "JSON 字段"); err != nil {
		t.Fatal(err)
	}
	if v := Simulate(st, "POST", "/api/article", body, headers, "1.2.3.4"); v.Action != "pass" {
		t.Fatalf("JSON 顶层字段豁免应放行，实际 %+v", v)
	}

	nested := `{"user":{"content":"PARAMEXEMPTMARKER"}}`
	if v := Simulate(st, "POST", "/api/article", nested, headers, "1.2.3.4"); v.Action != "block" {
		t.Fatalf("未配置嵌套路径时不应豁免，实际 %+v", v)
	}
	if _, err := st.AddFieldWhitelist("json", "/api/article", "user.content", "BODY-FIELD-EXEMPT-TEST", "", "嵌套字段"); err != nil {
		t.Fatal(err)
	}
	if v := Simulate(st, "POST", "/api/article", nested, headers, "1.2.3.4"); v.Action != "pass" {
		t.Fatalf("JSON 点号嵌套字段应豁免，实际 %+v", v)
	}
}

func TestFormAndMultipartFieldExemption(t *testing.T) {
	st := newBodyFieldExemptStore(t)
	if _, err := st.AddFieldWhitelist("form", "/api/form", "content", "BODY-FIELD-EXEMPT-TEST", "", "表单字段"); err != nil {
		t.Fatal(err)
	}
	formBody := "content=PARAMEXEMPTMARKER"
	if v := Simulate(st, "POST", "/api/form", formBody,
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, "1.2.3.4"); v.Action != "pass" {
		t.Fatalf("urlencoded form 字段应豁免，实际 %+v", v)
	}

	multipartBody := strings.Join([]string{
		"--TESTBOUNDARY",
		`Content-Disposition: form-data; name="content"`,
		"",
		"PARAMEXEMPTMARKER",
		"--TESTBOUNDARY--",
		"",
	}, "\r\n")
	if v := Simulate(st, "POST", "/api/upload", multipartBody,
		map[string]string{"Content-Type": "multipart/form-data; boundary=TESTBOUNDARY"}, "1.2.3.4"); v.Action != "block" {
		t.Fatalf("未配置 multipart 位置时应拦截，实际 %+v", v)
	}
	if _, err := st.AddFieldWhitelist("multipart", "/api/upload", "content", "BODY-FIELD-EXEMPT-TEST", "", "multipart 字段"); err != nil {
		t.Fatal(err)
	}
	if v := Simulate(st, "POST", "/api/upload", multipartBody,
		map[string]string{"Content-Type": "multipart/form-data; boundary=TESTBOUNDARY"}, "1.2.3.4"); v.Action != "pass" {
		t.Fatalf("multipart 字段应豁免，实际 %+v", v)
	}
}

func TestBodyFieldLocationAndValueScope(t *testing.T) {
	st := newBodyFieldExemptStore(t)
	jsonHeaders := map[string]string{"Content-Type": "application/json"}
	formHeaders := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	jsonBody := `{"content":"PARAMEXEMPTMARKER"}`
	formBody := "content=PARAMEXEMPTMARKER"

	// JSON 专属豁免不能用于 form。
	if _, err := st.AddFieldWhitelist("json", "/api/article", "content", "BODY-FIELD-EXEMPT-TEST", "", "仅 JSON"); err != nil {
		t.Fatal(err)
	}
	if v := Simulate(st, "POST", "/api/article", formBody, formHeaders, "1.2.3.4"); v.Action != "block" {
		t.Fatalf("JSON 豁免不应作用于 form，实际 %+v", v)
	}
	if v := Simulate(st, "POST", "/api/article", jsonBody, jsonHeaders, "1.2.3.4"); v.Action != "pass" {
		t.Fatalf("JSON 豁免应生效，实际 %+v", v)
	}

	// 值正则不匹配时仍拦截。
	st2 := newBodyFieldExemptStore(t)
	if _, err := st2.AddFieldWhitelist("body", "/api/article", "content", "BODY-FIELD-EXEMPT-TEST", `^safe-`, "仅安全前缀"); err != nil {
		t.Fatal(err)
	}
	if v := Simulate(st2, "POST", "/api/article", `{"content":"safe-PARAMEXEMPTMARKER"}`, jsonHeaders, "1.2.3.4"); v.Action != "pass" {
		t.Fatalf("匹配值正则时应豁免，实际 %+v", v)
	}
	if v := Simulate(st2, "POST", "/api/article", `{"content":"unsafe-PARAMEXEMPTMARKER"}`, jsonHeaders, "1.2.3.4"); v.Action != "block" {
		t.Fatalf("不匹配值正则时应拦截，实际 %+v", v)
	}
}

func TestAddFieldWhitelistValidation(t *testing.T) {
	st := testStore(t)
	if _, err := st.AddFieldWhitelist("query", "/api", "content", "RULE", "", ""); err != nil {
		t.Fatalf("合法 query location 应通过: %v", err)
	}
	if _, err := st.AddFieldWhitelist("xml", "/api", "content", "RULE", "", ""); err == nil {
		t.Fatal("非法 location 应失败")
	}
	if _, err := st.AddFieldWhitelist("json", "api", "content", "RULE", "", ""); err == nil {
		t.Fatal("缺少前导斜杠的 path 应失败")
	}
	if _, err := st.AddFieldWhitelist("json", "/api", "", "RULE", "", ""); err == nil {
		t.Fatal("空字段名应失败")
	}
	if _, err := st.AddFieldWhitelist("json", "/api", "content", "", "", ""); err == nil {
		t.Fatal("空规则 ID 应失败")
	}
	if _, err := st.AddFieldWhitelist("json", "/api", "content", "RULE", "[bad", ""); err == nil {
		t.Fatal("非法正则应失败")
	}
}

func TestFieldExemptionQueryAndPersistence(t *testing.T) {
	st := newParamExemptStore(t)
	if _, err := st.AddFieldWhitelist("query", "/api/search", "q", "PARAM-EXEMPT-TEST", "", "query 字段"); err != nil {
		t.Fatal(err)
	}
	if v := Simulate(st, "GET", "/api/search?q=PARAMEXEMPTMARKER", "", nil, "1.2.3.4"); v.Action != "pass" {
		t.Fatalf("field location=query 应豁免，实际 %+v", v)
	}

	dir := t.TempDir()
	cfg := Config{DataDir: dir, VhostDir: dir}
	persist, err := NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := persist.AddFieldWhitelist("json", "/api/article", "content", "RULE-1", `^https?://`, "持久化"); err != nil {
		t.Fatal(err)
	}
	reloaded, err := NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	wl := reloaded.Whitelist()
	if len(wl) != 1 || wl[0].Kind != "field" || wl[0].Location != "json" || wl[0].FieldName != "content" || wl[0].ValueRegex == nil {
		t.Fatalf("字段豁免重载异常: %+v", wl)
	}
}
