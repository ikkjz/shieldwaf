package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func newAPIRateServer(t *testing.T) *Server {
	t.Helper()
	st := testStore(t)
	s := NewServer(st.cfg, st)
	settings := map[string]string{
		"api_rate_enabled":     "1",
		"api_rate_count_mode":  "request",
		"api_rate_scope":       "prefix",
		"api_rate_paths":       "/api/",
		"api_rate_methods":     "",
		"api_rate_statuses":    "401,403,404,429",
		"api_rate_threshold":   "3",
		"api_rate_window":      "60",
		"api_rate_ban_minutes": "10",
	}
	for k, v := range settings {
		if err := st.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func apiRateRequest(method, path string) (*http.Request, *httptest.ResponseRecorder) {
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = "203.0.113.88:51000"
	r.Host = "api.example.com"
	return r, httptest.NewRecorder()
}

func TestAPIRatePrefixSharesQuotaAcrossEndpoints(t *testing.T) {
	s := newAPIRateServer(t)
	paths := []string{"/api/users", "/api/orders", "/api/users"}
	for _, path := range paths {
		r, w := apiRateRequest("GET", path)
		if !s.checkAPIRateRequest(w, r) {
			t.Fatalf("前 3 次请求应放行: %s", path)
		}
	}
	r, w := apiRateRequest("GET", "/api/orders")
	if s.checkAPIRateRequest(w, r) {
		t.Fatal("第 4 次命中同一 API 前缀配额应拦截")
	}
	if w.Code != 429 {
		t.Fatalf("期望 429，实际 %d", w.Code)
	}
	if !s.store.IsBanned("203.0.113.88") {
		t.Fatal("达到配额后应自动封禁")
	}
}

func TestAPIRatePathScopeSeparatesEndpoints(t *testing.T) {
	s := newAPIRateServer(t)
	if err := s.store.SetSetting("api_rate_scope", "path"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		r, w := apiRateRequest("GET", "/api/users")
		if !s.checkAPIRateRequest(w, r) {
			t.Fatal(" /api/users 前 3 次应放行")
		}
	}
	r, w := apiRateRequest("GET", "/api/orders")
	if !s.checkAPIRateRequest(w, r) {
		t.Fatal("不同实际路径应有独立配额")
	}
}

func TestAPIRateMethodFilterAndPathBoundary(t *testing.T) {
	s := newAPIRateServer(t)
	if err := s.store.SetSetting("api_rate_threshold", "1"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSetting("api_rate_methods", "GET"); err != nil {
		t.Fatal(err)
	}

	post, postW := apiRateRequest("POST", "/api/users")
	if !s.checkAPIRateRequest(postW, post) {
		t.Fatal("非配置方法不应计入 GET 配额")
	}
	get1, get1W := apiRateRequest("GET", "/api/users")
	if !s.checkAPIRateRequest(get1W, get1) {
		t.Fatal("第 1 次 GET 应放行")
	}
	get2, get2W := apiRateRequest("GET", "/api/users")
	if s.checkAPIRateRequest(get2W, get2) {
		t.Fatal("第 2 次 GET 应超限")
	}

	boundary, boundaryW := apiRateRequest("GET", "/api-evil/users")
	if !s.checkAPIRateRequest(boundaryW, boundary) {
		t.Fatal("路径段边界外的 /api-evil 不应命中 /api/ 配额")
	}
}

func TestAPIRateResponseModeCountsConfiguredStatuses(t *testing.T) {
	s := newAPIRateServer(t)
	if err := s.store.SetSetting("api_rate_count_mode", "response"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		r, _ := apiRateRequest("GET", "/api/users")
		s.observeAPIRateResponse(r, 404)
	}
	if s.store.IsBanned("203.0.113.88") {
		t.Fatal("未超过阈值不应封禁")
	}
	r, _ := apiRateRequest("GET", "/api/users")
	s.observeAPIRateResponse(r, 200)
	if s.store.IsBanned("203.0.113.88") {
		t.Fatal("200 不应计入异常响应配额")
	}
	r, _ = apiRateRequest("GET", "/api/users")
	s.observeAPIRateResponse(r, 401)
	if !s.store.IsBanned("203.0.113.88") {
		t.Fatal("达到响应异常阈值后应封禁")
	}
}

func TestAPIRateZeroBanMinutesOnlyRateLimits(t *testing.T) {
	s := newAPIRateServer(t)
	if err := s.store.SetSetting("api_rate_ban_minutes", "0"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSetting("api_rate_threshold", "1"); err != nil {
		t.Fatal(err)
	}
	r1, w1 := apiRateRequest("GET", "/api/users")
	if !s.checkAPIRateRequest(w1, r1) {
		t.Fatal("第 1 次应放行")
	}
	r2, w2 := apiRateRequest("GET", "/api/users")
	if s.checkAPIRateRequest(w2, r2) {
		t.Fatal("第 2 次应限流")
	}
	if s.store.IsBanned("203.0.113.88") {
		t.Fatal("封禁时长为 0 时不应写封禁")
	}
}
