package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestScanSecretBodyHighConfidencePatterns(t *testing.T) {
	body := []byte(`{
  "aws": "AKIAIOSFODNN7EXAMPLE",
  "github": "ghp_1234567890abcdefghijklmnopqrstuvwxyz0123456789",
  "jwt": "eyJabcdefghijklmnop.qrstuvwxyz1234567890.abcdefghijklmnop",
  "bearer": "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789",
  "pem": "-----BEGIN RSA PRIVATE KEY-----\nFAKE\n-----END RSA PRIVATE KEY-----\n"
}`)
	types := parseSecretScanTypes(defaultSecretTypes)
	hits, redacted := scanSecretBody(body, types)
	want := []string{"aws_access_key", "github_token", "jwt", "bearer_token", "private_key"}
	if len(hits) != len(want) {
		t.Fatalf("命中数错误: got=%v want=%v redacted=%s", hits, want, redacted)
	}
	for _, id := range want {
		found := false
		for _, got := range hits {
			if got == id {
				found = true
			}
		}
		if !found {
			t.Fatalf("缺少命中类型 %s: %v", id, hits)
		}
	}
	for _, secret := range []string{
		"AKIAIOSFODNN7EXAMPLE",
		"ghp_1234567890abcdefghijklmnopqrstuvwxyz0123456789",
		"eyJabcdefghijklmnop.qrstuvwxyz1234567890.abcdefghijklmnop",
		"abcdefghijklmnopqrstuvwxyz0123456789",
		"FAKE",
	} {
		if bytes.Contains(redacted, []byte(secret)) {
			t.Fatalf("脱敏后仍包含原始凭据片段 %q: %s", secret, redacted)
		}
	}
	if !bytes.Contains(redacted, []byte(`"aws": "[REDACTED:AWS_ACCESS_KEY]"`)) {
		t.Fatalf("JSON 结构或字段名被破坏: %s", redacted)
	}
	var decoded map[string]any
	if err := json.Unmarshal(redacted, &decoded); err != nil {
		t.Fatalf("脱敏后不是合法 JSON: %v\n%s", err, redacted)
	}
}

func TestScanSecretBodyConservativeFalsePositivesAndOptionalGeneric(t *testing.T) {
	body := []byte(`{
  "name": "普通用户",
  "token": "<your_token>",
  "short": "Bearer abc",
  "jwt": "eyJshort.short.short",
  "pemText": "请复制 -----BEGIN PRIVATE KEY----- 到密钥管理器，当前没有 END。",
  "requestId": "req_01HABCDEFGHIJKLMNOPQRSTUVWXYZ"
}`)
	hits, redacted := scanSecretBody(body, parseSecretScanTypes(defaultSecretTypes))
	if len(hits) != 0 {
		t.Fatalf("保守默认规则不应命中普通文本: %v\n%s", hits, redacted)
	}

	generic := parseSecretScanTypes("generic_secret_assignment")
	withSecret := []byte(`{"password":"this-is-a-long-fake-password-123"}`)
	hits, redacted = scanSecretBody(withSecret, generic)
	if len(hits) != 1 || hits[0] != "generic_secret_assignment" {
		t.Fatalf("可选通用赋值规则应命中: %v", hits)
	}
	if bytes.Contains(redacted, []byte("this-is-a-long-fake-password-123")) {
		t.Fatalf("通用密钥未脱敏: %s", redacted)
	}
}

func TestSecretHostScope(t *testing.T) {
	allowed := normalizeSecretScanHosts("example.com,*.api.example.com")
	if !secretHostAllowed("www.example.com", allowed) {
		t.Fatal("根域名应匹配子域名")
	}
	if !secretHostAllowed("api.example.com", allowed) {
		t.Fatal("显式子域名应匹配")
	}
	if secretHostAllowed("evil.example.org", allowed) {
		t.Fatal("未配置域名不应匹配")
	}
	if !secretHostAllowed("anything.example.org", nil) {
		t.Fatal("空主机列表应表示全部站点")
	}
}

func newSecretScanResponse(t *testing.T, host, contentType, encoding, body string, contentLength int64) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/profile", strings.NewReader(body))
	req.Host = host
	resp := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        make(http.Header),
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: contentLength,
		Request:       req,
	}
	resp.Header.Set("Content-Type", contentType)
	if encoding != "" {
		resp.Header.Set("Content-Encoding", encoding)
	}
	return resp
}

func readSecretResponse(t *testing.T, resp *http.Response) string {
	t.Helper()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func enableSecretScan(t *testing.T, s *Server, action, hosts string) {
	t.Helper()
	settings := map[string]string{
		secretScanEnabledSetting: "1",
		secretScanActionSetting:  action,
		secretScanTypesSetting:   defaultSecretTypes,
		secretScanLimitSetting:   "524288",
		secretScanHostsSetting:   hosts,
	}
	for k, v := range settings {
		if err := s.store.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSecretScanObserveRedactBlockAndSkipping(t *testing.T) {
	s := newAPIRateServer(t)
	original := `{"ok":true,"bearer":"Bearer abcdefghijklmnopqrstuvwxyz0123456789"}`

	enableSecretScan(t, s, "observe", "")
	resp := newSecretScanResponse(t, "a.test", "application/json", "", original, int64(len(original)))
	if err := s.modifyResponse(resp); err != nil {
		t.Fatal(err)
	}
	if got := readSecretResponse(t, resp); got != original {
		t.Fatalf("observe 不应改写响应: %s", got)
	}
	events := s.store.Events(EventFilter{Limit: 10})
	if len(events) == 0 || events[0].RuleID != secretScanRuleID || events[0].Action != "observe" {
		t.Fatalf("应有 observe 凭据事件: %+v", events)
	}
	if logs := s.store.AuditLogs(10); len(logs) == 0 || logs[0].Action != "response.secret_scan" {
		t.Fatalf("应有系统审计: %+v", logs)
	}

	enableSecretScan(t, s, "redact", "")
	resp = newSecretScanResponse(t, "a.test", "application/json", "", original, int64(len(original)))
	if err := s.modifyResponse(resp); err != nil {
		t.Fatal(err)
	}
	redacted := readSecretResponse(t, resp)
	if strings.Contains(redacted, "abcdefghijklmnopqrstuvwxyz0123456789") {
		t.Fatalf("redact 后仍含原始 token: %s", redacted)
	}
	if !json.Valid([]byte(redacted)) || resp.ContentLength != int64(len(redacted)) {
		t.Fatalf("脱敏响应 JSON 或 Content-Length 错误: len=%d body=%s", resp.ContentLength, redacted)
	}

	enableSecretScan(t, s, "block", "")
	resp = newSecretScanResponse(t, "a.test", "application/json", "", original, int64(len(original)))
	if err := s.modifyResponse(resp); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnavailableForLegalReasons {
		t.Fatalf("block 应返回 451，实际 %d", resp.StatusCode)
	}
	if body := readSecretResponse(t, resp); !strings.Contains(body, "已被 ShieldWAF 拦截") {
		t.Fatalf("拦截页错误: %s", body)
	}

	// 压缩、非文本和超长度响应均跳过，且不读取/改写原 body。
	enableSecretScan(t, s, "redact", "")
	for _, skip := range []struct {
		name        string
		contentType string
		encoding    string
		length      int64
	}{
		{name: "gzip", contentType: "application/json", encoding: "gzip", length: int64(len(original))},
		{name: "binary", contentType: "image/png", encoding: "", length: int64(len(original))},
		{name: "oversize", contentType: "application/json", encoding: "", length: 524289},
	} {
		t.Run(skip.name, func(t *testing.T) {
			resp := newSecretScanResponse(t, "a.test", skip.contentType, skip.encoding, original, skip.length)
			if err := s.modifyResponse(resp); err != nil {
				t.Fatal(err)
			}
			if got := readSecretResponse(t, resp); got != original {
				t.Fatalf("跳过场景不应改写 body: %s", got)
			}
		})
	}
}

func TestSecretScanHostScopeAndAdminValidation(t *testing.T) {
	s := newAPIRateServer(t)
	original := `{"token":"Bearer abcdefghijklmnopqrstuvwxyz0123456789"}`
	enableSecretScan(t, s, "redact", "allowed.example.com")

	resp := newSecretScanResponse(t, "other.example.com", "application/json", "", original, int64(len(original)))
	if err := s.modifyResponse(resp); err != nil {
		t.Fatal(err)
	}
	if got := readSecretResponse(t, resp); got != original {
		t.Fatalf("不在站点范围的 Host 不应扫描: %s", got)
	}

	resp = newSecretScanResponse(t, "allowed.example.com", "application/json", "", original, int64(len(original)))
	if err := s.modifyResponse(resp); err != nil {
		t.Fatal(err)
	}
	if got := readSecretResponse(t, resp); strings.Contains(got, "abcdefghijklmnopqrstuvwxyz0123456789") {
		t.Fatalf("范围内站点应脱敏: %s", got)
	}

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
	if w := post(map[string]any{secretScanActionSetting: "audit"}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法 action 应 400，实际 %d", w.Code)
	}
	if w := post(map[string]any{secretScanTypesSetting: "not-a-rule"}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法类型应 400，实际 %d", w.Code)
	}
	if w := post(map[string]any{secretScanLimitSetting: "99999999"}); w.Code != http.StatusBadRequest {
		t.Fatalf("超大 limit 应 400，实际 %d", w.Code)
	}
	if w := post(map[string]any{secretScanHostsSetting: "bad host"}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法 Host 应 400，实际 %d", w.Code)
	}
	if w := post(map[string]any{
		secretScanEnabledSetting: "1",
		secretScanActionSetting:  "redact",
		secretScanTypesSetting:   "jwt,bearer",
		secretScanLimitSetting:   "1048576",
		secretScanHostsSetting:   "example.com",
	}); w.Code != http.StatusOK {
		t.Fatalf("合法配置应 200，实际 %d: %s", w.Code, w.Body.String())
	}
}
