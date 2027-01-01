package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func newAPIAbuseServer(t *testing.T) *Server {
	t.Helper()
	st := testStore(t)
	s := NewServer(st.cfg, st)
	if err := st.SetSetting("api_abuse_threshold", "3"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting("api_abuse_window", "60"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting("api_abuse_ban_minutes", "10"); err != nil {
		t.Fatal(err)
	}
	return s
}

func apiAbuseRequest(path string) *http.Request {
	r := httptest.NewRequest("GET", path, nil)
	r.RemoteAddr = "203.0.113.77:51000"
	r.Host = "api.example.com"
	return r
}

func TestAPIAbuseResponseBurstBans(t *testing.T) {
	s := newAPIAbuseServer(t)
	for i := 0; i < 3; i++ {
		s.observeUpstreamResponse(apiAbuseRequest("/api/users"), 401)
	}
	if !s.store.IsBanned("203.0.113.77") {
		t.Fatal("达到 API 异常响应阈值后应封禁")
	}
}

func TestAPIAbuseIgnoresNonAPIAndUnsupportedStatus(t *testing.T) {
	s := newAPIAbuseServer(t)
	for i := 0; i < 5; i++ {
		s.observeUpstreamResponse(apiAbuseRequest("/index.html"), 404)
		s.observeUpstreamResponse(apiAbuseRequest("/api/users"), 200)
	}
	if s.store.IsBanned("203.0.113.77") {
		t.Fatal("静态页面 404 或正常 200 不应触发 API 滥用封禁")
	}
}

func TestAPIAbuseObserveModeDoesNotBan(t *testing.T) {
	s := newAPIAbuseServer(t)
	if err := s.store.SetSetting("api_abuse_ban_enabled", "0"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		s.observeUpstreamResponse(apiAbuseRequest("/api/users"), 403)
	}
	if s.store.IsBanned("203.0.113.77") {
		t.Fatal("观察模式不应封禁")
	}
}

func TestPathMatchesPrefixList(t *testing.T) {
	cases := []struct {
		path string
		list string
		want bool
	}{
		{"/api/users", "/api/", true},
		{"/api", "/api/", true},
		{"/ajax/login", "/api/,/ajax/", true},
		{"/public/api-doc", "/api/", false},
		{"/wp-json/wp/v2/posts", "/wp-json/", true},
	}
	for _, tc := range cases {
		if got := pathMatchesPrefixList(tc.path, tc.list); got != tc.want {
			t.Fatalf("pathMatchesPrefixList(%q,%q)=%v want %v", tc.path, tc.list, got, tc.want)
		}
	}
}
