package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func setBodyAttackSettings(t *testing.T, st *Store, enabled, action, types, include, exclude string) {
	t.Helper()
	values := map[string]string{
		bodyAttackEnabledSetting: enabled,
		bodyAttackActionSetting:  action,
		bodyAttackTypesSetting:   types,
		bodyAttackIncludeSetting: include,
		bodyAttackExcludeSetting: exclude,
	}
	for k, v := range values {
		if err := st.SetSetting(k, v); err != nil {
			t.Fatalf("SetSetting(%s): %v", k, err)
		}
	}
}

func bodyAttackEntries(t *testing.T, contentType, body string) ([]BodyFieldEntry, string) {
	t.Helper()
	entries, kind := parseBodyFieldEntries(map[string]string{"content-type": contentType}, []byte(body))
	if entries == nil {
		t.Fatalf("未解析出字段，kind=%q body=%s", kind, body)
	}
	return entries, kind
}

func TestBodyAttackNestedJSONDetectionAndPath(t *testing.T) {
	st := testStore(t)
	setBodyAttackSettings(t, st, "1", "observe", "", "", "")
	body := `{"user":{"id":123,"content":"1' OR '1'='1 UNION SELECT password FROM users"},"items":[{"title":"<script>alert(1)</script>"}]}`
	entries, kind := bodyAttackEntries(t, "application/json", body)
	matches := detectBodyAttacks(st, "/api/articles", "10.0.0.1",
		map[string]string{"content-type": "application/json"}, entries, kind)
	if len(matches) < 2 {
		t.Fatalf("应命中 SQL/XSS 两类规则，实际 %+v", matches)
	}
	targets := map[string]bool{}
	for _, m := range matches {
		targets[m.Target] = true
		if strings.Contains(m.Name, "1' OR") || strings.Contains(m.Name, "<script>") {
			t.Fatalf("事件名称不得包含原始值: %+v", m)
		}
	}
	if !targets["body:user.content"] || !targets["body:items[0].title"] {
		t.Fatalf("应保留嵌套字段路径，实际 %+v", targets)
	}
}

func TestBodyAttackFalsePositiveBoundaries(t *testing.T) {
	st := testStore(t)
	setBodyAttackSettings(t, st, "1", "observe", "", "", "")
	bodies := []string{
		`{"title":"Hello <em>world</em>","content":"我们在讨论 select 字段，但没有 from 子句"}`,
		`{"code":200,"message":"ok","ids":[1,2,3],"query":"how to select rows without sql"}`,
		`{"comment":"please cat the document attached below"}`,
		`{"name":"正常业务字段","avatar":"data:image/png;base64,abc="}`,
	}
	for i, body := range bodies {
		entries, kind := bodyAttackEntries(t, "application/json", body)
		if matches := detectBodyAttacks(st, "/api/items", "10.0.0.1",
			map[string]string{"content-type": "application/json"}, entries, kind); len(matches) != 0 {
			t.Fatalf("样本 %d 不应命中，实际 %+v body=%s", i, matches, body)
		}
	}
}

func TestBodyAttackFieldIncludeExcludeAndBoundary(t *testing.T) {
	st := testStore(t)
	body := `{"user":{"content":"union select password from users"},"username":"union select x from y","profile":{"bio":"safe text"}}`
	entries, kind := bodyAttackEntries(t, "application/json", body)

	setBodyAttackSettings(t, st, "1", "observe", "", "user.content", "")
	if matches := detectBodyAttacks(st, "/api/users", "10.0.0.1",
		map[string]string{"content-type": "application/json"}, entries, kind); len(matches) != 1 ||
		matches[0].Target != "body:user.content" {
		t.Fatalf("include 应只匹配 user.content，实际 %+v", matches)
	}

	setBodyAttackSettings(t, st, "1", "observe", "", "user", "")
	if matches := detectBodyAttacks(st, "/api/users", "10.0.0.1",
		map[string]string{"content-type": "application/json"}, entries, kind); len(matches) != 1 {
		t.Fatalf("user 前缀应按字段段边界匹配 user.content，且不能匹配 username，实际 %+v", matches)
	}

	setBodyAttackSettings(t, st, "1", "observe", "", "", "user.content")
	if matches := detectBodyAttacks(st, "/api/users", "10.0.0.1",
		map[string]string{"content-type": "application/json"}, entries, kind); len(matches) != 1 ||
		matches[0].Target != "body:username" {
		t.Fatalf("exclude 应跳过 user.content，实际 %+v", matches)
	}
}

func TestBodyAttackContentTypeFilter(t *testing.T) {
	st := testStore(t)
	setBodyAttackSettings(t, st, "1", "observe", "application/json", "", "")
	entries := []BodyFieldEntry{{Name: "raw", Value: "union select password from users", Kind: "text"}}
	if matches := detectBodyAttacks(st, "/api/raw", "10.0.0.1",
		map[string]string{"content-type": "text/plain"}, entries, "text"); len(matches) != 0 {
		t.Fatalf("未配置的 Content-Type 不应扫描，实际 %+v", matches)
	}
}

func TestBodyAttackFieldWhitelistReusesExemption(t *testing.T) {
	st := testStore(t)
	setBodyAttackSettings(t, st, "1", "observe", "", "", "")
	if _, err := st.AddFieldWhitelist("json", "/api/articles", "user.content", "BODY-SQL-INJECTION", "", "业务富文本豁免"); err != nil {
		t.Fatal(err)
	}
	body := `{"user":{"content":"union select password from users"}}`
	entries, kind := bodyAttackEntries(t, "application/json", body)
	matches := detectBodyAttacks(st, "/api/articles", "10.0.0.1",
		map[string]string{"content-type": "application/json"}, entries, kind)
	if len(matches) != 0 {
		t.Fatalf("字段豁免应跳过命中，实际 %+v", matches)
	}
	items := st.Whitelist()
	if len(items) != 1 || items[0].HitCount != 1 {
		t.Fatalf("应记录一次豁免命中，实际 %+v", items)
	}
}

func TestBodyAttackMultipartTextAndFileContent(t *testing.T) {
	st := testStore(t)
	setBodyAttackSettings(t, st, "1", "observe", "", "", "")

	var textBuf bytes.Buffer
	mw := multipart.NewWriter(&textBuf)
	if err := mw.WriteField("comment", "1' OR '1'='1"); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	entries, kind := bodyAttackEntries(t, mw.FormDataContentType(), textBuf.String())
	if matches := detectBodyAttacks(st, "/api/upload", "10.0.0.1",
		map[string]string{"content-type": mw.FormDataContentType()}, entries, kind); len(matches) != 1 {
		t.Fatalf("multipart 文本字段应检测，实际 %+v", matches)
	}

	var fileBuf bytes.Buffer
	mw = multipart.NewWriter(&fileBuf)
	part, err := mw.CreateFormFile("upload", "notes.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte("union select password from users")); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	entries, kind = bodyAttackEntries(t, mw.FormDataContentType(), fileBuf.String())
	if matches := detectBodyAttacks(st, "/api/upload", "10.0.0.1",
		map[string]string{"content-type": mw.FormDataContentType()}, entries, kind); len(matches) != 0 {
		t.Fatalf("上传文件二进制内容不应按文本字段扫描，实际 %+v", matches)
	}
}

func TestBodyAttackEngineObserveAndBlock(t *testing.T) {
	st := testStore(t)
	st.compiled = nil // 隔离内置原始 body 规则，仅验证字段层接入。
	headers := map[string]string{"content-type": "application/json"}
	body := `{"content":"<script>alert(1)</script>"}`

	setBodyAttackSettings(t, st, "1", "observe", "", "", "")
	v := Simulate(st, "POST", "/api/articles", body, headers, "10.0.0.1")
	if v.Action != "log" || v.RuleID != "BODY-XSS-INJECTION" {
		t.Fatalf("observe 应产生日志裁决，实际 %+v", v)
	}
	if strings.Contains(v.Name, "alert(1)") || strings.Contains(fmt.Sprint(v.Matches), "<script>") {
		t.Fatalf("事件详情不得包含原始请求值: %+v", v)
	}

	setBodyAttackSettings(t, st, "1", "block", "", "", "")
	v = Simulate(st, "POST", "/api/articles", body, headers, "10.0.0.1")
	if v.Action != "block" || v.RuleID != "BODY-XSS-INJECTION" {
		t.Fatalf("block 应拦截，实际 %+v", v)
	}
}

func TestBodyAttackAdminSettingsValidation(t *testing.T) {
	s := newAdminAuthTestServer(t)
	post := func(payload map[string]any) *httptest.ResponseRecorder {
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewReader(body))
		req.Header.Set("X-Waf-Token", "old-token")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.adminHandler().ServeHTTP(w, req)
		return w
	}

	if w := post(map[string]any{bodyAttackActionSetting: "redact"}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法 action 应 400，实际 %d: %s", w.Code, w.Body.String())
	}
	if w := post(map[string]any{bodyAttackTypesSetting: "bad type"}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法 Content-Type 应 400，实际 %d: %s", w.Code, w.Body.String())
	}
	if w := post(map[string]any{
		bodyAttackEnabledSetting: "1",
		bodyAttackActionSetting:  "observe",
		bodyAttackTypesSetting:   "application/json,multipart/form-data",
		bodyAttackIncludeSetting: "user.content,items[0].title",
		bodyAttackExcludeSetting: "profile.bio",
	}); w.Code != http.StatusOK {
		t.Fatalf("合法配置应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if got := s.store.Setting(bodyAttackIncludeSetting); got != "user.content,items[0].title" {
		t.Fatalf("include 配置未持久化: %q", got)
	}
}
