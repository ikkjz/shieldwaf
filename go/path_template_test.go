package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNormalizePathTemplate(t *testing.T) {
	cases := []struct {
		path string
		mode string
		want string
	}{
		{"/users/123", pathNormNumeric, "/users/{id}"},
		{"/users/456/posts/789", pathNormNumeric, "/users/{id}/posts/{id}"},
		{"/users/abc", pathNormNumeric, "/users/abc"},
		{"/users/123?token=secret", pathNormNumeric, "/users/{id}"},
		{"/users/123", pathNormOff, "/users/123"},
		{"/users/123", "", "/users/123"},
		{"/items/550e8400-e29b-41d4-a716-446655440000", pathNormNumeric, "/items/550e8400-e29b-41d4-a716-446655440000"},
		{"/items/550e8400-e29b-41d4-a716-446655440000", pathNormNumericUUID, "/items/{uuid}"},
		{"/api/v2/users/123", pathNormNumericUUID, "/api/v2/users/{id}"},
	}
	for _, tc := range cases {
		if got := normalizePathTemplate(tc.path, tc.mode); got != tc.want {
			t.Fatalf("normalizePathTemplate(%q,%q)=%q want %q", tc.path, tc.mode, got, tc.want)
		}
	}
}

func TestAPIRateTemplateScopeAggregatesNumericIDs(t *testing.T) {
	s := newAPIRateServer(t)
	if err := s.store.SetSetting("api_rate_scope", "template"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSetting("api_rate_threshold", "2"); err != nil {
		t.Fatal(err)
	}

	r1, w1 := apiRateRequest("GET", "/api/users/123")
	if !s.checkAPIRateRequest(w1, r1) {
		t.Fatal("第一个数字 ID 应放行")
	}
	r2, w2 := apiRateRequest("GET", "/api/users/456")
	if !s.checkAPIRateRequest(w2, r2) {
		t.Fatal("不同数字 ID 应聚合到同一模板配额，第二次应放行")
	}
	r3, w3 := apiRateRequest("GET", "/api/users/789")
	if s.checkAPIRateRequest(w3, r3) {
		t.Fatal("第三次命中同一模板应限流")
	}
	if w3.Code != 429 {
		t.Fatalf("期望 429，实际 %d", w3.Code)
	}
}

func TestAPIRateExactPathScopeDoesNotAggregateNumericIDs(t *testing.T) {
	s := newAPIRateServer(t)
	if err := s.store.SetSetting("api_rate_scope", "path"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSetting("api_rate_threshold", "1"); err != nil {
		t.Fatal(err)
	}

	r1, w1 := apiRateRequest("GET", "/api/users/123")
	if !s.checkAPIRateRequest(w1, r1) {
		t.Fatal("第一个实际路径应放行")
	}
	r2, w2 := apiRateRequest("GET", "/api/users/456")
	if !s.checkAPIRateRequest(w2, r2) {
		t.Fatal("path 模式下不同 ID 不应共享配额")
	}
}

func TestAPIAbuseTemplateScopeAggregatesNumericIDs(t *testing.T) {
	s := newAPIAbuseServer(t)
	if err := s.store.SetSetting("api_abuse_path_scope", "template"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/users/123", "/api/users/456", "/api/users/789"} {
		s.observeUpstreamResponse(apiAbuseRequest(path), 404)
	}
	if !s.store.IsBanned("203.0.113.77") {
		t.Fatal("同一模板下的数字 ID 应聚合触发异常检测封禁")
	}
}

func TestTopPathsNormalizesTemplatesAndKeepsRawEvents(t *testing.T) {
	st := testStore(t)
	now := float64(1000000000)
	for _, path := range []string{"/api/users/123?a=1", "/api/users/456?b=2", "/api/orders"} {
		st.AddEvent(Event{Ts: now, IP: "1.2.3.4", Host: "example.com", Method: "GET", Path: path, Action: "block"})
	}

	exact := st.TopPaths(now-1, 10, pathNormOff)
	if len(exact) != 3 {
		t.Fatalf("精确路径统计应有 3 组，实际 %d: %+v", len(exact), exact)
	}
	templates := st.TopPaths(now-1, 10, pathNormNumeric)
	if len(templates) != 2 {
		t.Fatalf("模板统计应有 2 组，实际 %d: %+v", len(templates), templates)
	}
	var foundUser bool
	for _, pc := range templates {
		if pc.Template == "/api/users/{id}" && pc.Count == 2 && pc.Blocked == 2 {
			foundUser = true
		}
		if pc.Path == "/api/users/123?a=1" {
			t.Fatal("统计分组应去除 query，且原始事件不应作为聚合键")
		}
	}
	if !foundUser {
		t.Fatalf("未找到聚合后的 /api/users/{id}: %+v", templates)
	}

	events := st.Events(EventFilter{Limit: 10})
	var rawFound bool
	for _, e := range events {
		if e.Path == "/api/users/123?a=1" {
			rawFound = true
		}
	}
	if !rawFound {
		t.Fatal("事件详情必须保留原始 path/query")
	}
}

func TestPathGroupForRequest(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/users/123?x=1", nil)
	got, ok := pathGroupForRequest(r.URL.Path, "template", "numeric")
	if !ok || got != "/users/{id}" {
		t.Fatalf("template group=%q ok=%v", got, ok)
	}
	got, ok = pathGroupForRequest(r.URL.Path, "path", "numeric")
	if !ok || got != "/users/123" {
		t.Fatalf("exact group=%q ok=%v", got, ok)
	}
	got, ok = pathGroupForRequest(r.URL.Path, "off", "numeric")
	if ok || got != "" {
		t.Fatalf("off should return empty, got %q %v", got, ok)
	}
}
