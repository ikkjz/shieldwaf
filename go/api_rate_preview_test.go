package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const requestPreviewRulesJSON = `[
  {"id":"wide","name":"宽前缀","paths":["/api"],"methods":["GET"],"scope":"prefix","threshold":100,"window":60},
  {"id":"users","name":"用户详情","paths":["/api/users"],"methods":["GET"],"scope":"template","count_mode":"request","threshold":30,"window":60,"ban_minutes":5}
]`

const responsePreviewRulesJSON = `[
  {"id":"users-resp","name":"用户详情响应异常","paths":["/api/users"],"methods":["GET"],"scope":"template","count_mode":"response","threshold":30,"window":60,"ban_minutes":5,"statuses":[401,403]}
]`

func TestAPIRatePreviewSelectsLongestTemplateRuleWithoutCounting(t *testing.T) {
	s := newAPIAbuseServer(t)
	if err := s.store.SetSetting("api_path_normalize", "numeric"); err != nil {
		t.Fatal(err)
	}
	res, err := s.PreviewAPIRateRule(APIRatePreviewRequest{
		Method:    "get",
		Path:      "/api/users/123?include=orders",
		CountMode: "request",
		RulesJSON: requestPreviewRulesJSON,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Matched || res.Rule == nil {
		t.Fatalf("expected match, got %+v", res)
	}
	if res.Rule.ID != "users" {
		t.Fatalf("rule id = %s, want users", res.Rule.ID)
	}
	if res.Dimension != "/api/users/{id}" {
		t.Fatalf("dimension = %q, want normalized template", res.Dimension)
	}
	if !strings.Contains(res.KeyTemplate, "users") || !strings.Contains(res.KeyTemplate, "{ip}") {
		t.Fatalf("key template = %q", res.KeyTemplate)
	}
	if res.Threshold != 30 || res.Window != 60 || res.BanMinutes == nil || *res.BanMinutes != 5 {
		t.Fatalf("limits not copied: %+v", res)
	}
	if res.EnforcementEnabled {
		t.Fatal("feature disabled should not report enforcement enabled")
	}
	if res.Reason == "" {
		t.Fatal("disabled global switch should explain preview-only state")
	}
}

func TestAPIRatePreviewHonorsGlobalSwitchResponseStatusAndInvalidRules(t *testing.T) {
	s := newAPIAbuseServer(t)
	if err := s.store.SetSetting(apiRateRulesEnabled, "1"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSetting("api_path_normalize", "numeric"); err != nil {
		t.Fatal(err)
	}

	res, err := s.PreviewAPIRateRule(APIRatePreviewRequest{
		Method: "GET", Path: "/api/users/123", Status: 401, CountMode: "response", RulesJSON: responsePreviewRulesJSON,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Matched || !res.EnforcementEnabled {
		t.Fatalf("response 401 should match and enforce: %+v", res)
	}

	noStatus, err := s.PreviewAPIRateRule(APIRatePreviewRequest{
		Method: "GET", Path: "/api/users/123", Status: 200, CountMode: "response", RulesJSON: responsePreviewRulesJSON,
	})
	if err != nil {
		t.Fatal(err)
	}
	if noStatus.Matched {
		t.Fatalf("status 200 should not match users response rule: %+v", noStatus)
	}

	_, err = s.PreviewAPIRateRule(APIRatePreviewRequest{
		Method: "GET", Path: "/api/users/123", CountMode: "response", RulesJSON: responsePreviewRulesJSON,
	})
	if err == nil || !strings.Contains(err.Error(), "status") {
		t.Fatalf("missing response status error = %v", err)
	}
	if _, err := s.PreviewAPIRateRule(APIRatePreviewRequest{
		Method: "GET", Path: "/api/users/123", RulesJSON: `[{"id":"bad","threshold":-1}]`,
	}); err == nil {
		t.Fatal("invalid rule JSON should be rejected")
	}

	empty, err := s.PreviewAPIRateRule(APIRatePreviewRequest{Method: "GET", Path: "/health"})
	if err != nil {
		t.Fatal(err)
	}
	if empty.Matched || empty.Reason != "no_rules" {
		t.Fatalf("empty rules = %+v", empty)
	}
}

func TestAPIRatePreviewAdminAPI(t *testing.T) {
	s := newAPIAbuseServer(t)
	s.adminToken = "preview-token"
	body, _ := json.Marshal(map[string]any{
		"method":     "GET",
		"path":       "/api/users/123",
		"count_mode": "request",
		"rules_json": requestPreviewRulesJSON,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/api-rate/preview", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Waf-Token", "preview-token")
	rec := httptest.NewRecorder()
	s.adminHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["ok"] != true || out["matched"] != true {
		t.Fatalf("unexpected response: %v", out)
	}
	if out["dimension"] != "/api/users/{id}" {
		t.Fatalf("dimension = %v", out["dimension"])
	}

	badReq := httptest.NewRequest(http.MethodPost, "/api/api-rate/preview", bytes.NewReader([]byte(`{"path":"/x","count_mode":"response"}`)))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.Header.Set("X-Waf-Token", "preview-token")
	badRec := httptest.NewRecorder()
	s.adminHandler().ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid preview status = %d body=%s", badRec.Code, badRec.Body.String())
	}
}
