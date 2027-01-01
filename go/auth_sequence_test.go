package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newAuthSeqServer(t *testing.T, action string) *Server {
	t.Helper()
	st := testStore(t)
	s := NewServer(st.cfg, st)
	settings := map[string]string{
		authSeqEnabledSetting:       "1",
		authSeqActionSetting:        action,
		authSeqScopeSetting:         "ip",
		authSeqWindowSetting:        "300",
		authSeqThresholdSetting:     "3",
		authSeqStatusesSetting:      "401,403",
		authSeqPathsSetting:         "/api/account,/api/users",
		authSeqBanEnabledSetting:    "0",
		authSeqBanMinutesSetting:    "0",
		authSeqSessionCookieSetting: "",
	}
	for k, v := range settings {
		if err := st.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func authSeqRequest(method, path string) (*http.Request, *httptest.ResponseRecorder) {
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = "203.0.113.77:51001"
	r.Host = "www.example.com"
	return r, httptest.NewRecorder()
}

func recordAuthFailure(t *testing.T, s *Server, account string) {
	t.Helper()
	r, _ := authSeqRequest(http.MethodPost, "/login.php")
	if account != "" {
		r = authSeqWithAccount(r, hashAuthAccount(account))
	}
	s.observeAuthFailure(r, http.StatusUnauthorized, nil)
}

func TestAuthSequenceBlocksSensitiveAccessAfterFailures(t *testing.T) {
	s := newAuthSeqServer(t, "block")
	recordAuthFailure(t, s, "alice")
	recordAuthFailure(t, s, "alice")

	r1, w1 := authSeqRequest(http.MethodGet, "/api/account")
	if !s.checkAuthSequence(w1, r1) {
		t.Fatal("未达阈值时敏感操作应放行")
	}
	if w1.Code != http.StatusOK {
		t.Fatalf("放行响应码异常: %d", w1.Code)
	}

	recordAuthFailure(t, s, "alice")
	r2, w2 := authSeqRequest(http.MethodGet, "/api/account/profile")
	if s.checkAuthSequence(w2, r2) {
		t.Fatal("达到阈值后访问敏感路径应拦截")
	}
	if w2.Code != http.StatusForbidden {
		t.Fatalf("拦截状态码异常: %d", w2.Code)
	}
	if !strings.Contains(w2.Body.String(), "AUTH_FAIL_SEQ") {
		t.Fatalf("拦截页应包含规则 ID: %s", w2.Body.String())
	}

	r3, w3 := authSeqRequest(http.MethodGet, "/api/account")
	if s.checkAuthSequence(w3, r3) {
		t.Fatal("已触发后的后续请求应继续拦截")
	}
	if w3.Code != http.StatusForbidden {
		t.Fatalf("重复拦截状态码异常: %d", w3.Code)
	}
}

func TestAuthSequenceObserveAndNonSensitivePath(t *testing.T) {
	s := newAuthSeqServer(t, "observe")
	for i := 0; i < 3; i++ {
		recordAuthFailure(t, s, "bob")
	}
	r, w := authSeqRequest(http.MethodGet, "/api/account")
	if !s.checkAuthSequence(w, r) {
		t.Fatal("观察模式不应终止请求")
	}
	if w.Code != http.StatusOK {
		t.Fatalf("观察模式应放行，实际 %d", w.Code)
	}

	r2, w2 := authSeqRequest(http.MethodGet, "/blog/public")
	if !s.checkAuthSequence(w2, r2) {
		t.Fatal("非敏感路径不应被关联检测拦截")
	}
}

func TestAuthSequenceExpiredWindowResets(t *testing.T) {
	s := newAuthSeqServer(t, "block")
	recordAuthFailure(t, s, "carol")
	recordAuthFailure(t, s, "carol")

	key := "behavior-seq|203.0.113.77|www.example.com"
	s.behaviorSeqMu.Lock()
	b := s.behaviorSeq[key]
	if b == nil {
		s.behaviorSeqMu.Unlock()
		t.Fatal("应存在失败窗口")
	}
	b.authFirst = behaviorSeqNow() - 301
	b.lastAuthFailure = behaviorSeqNow() - 301
	s.behaviorSeqMu.Unlock()

	r, w := authSeqRequest(http.MethodGet, "/api/account")
	if !s.checkAuthSequence(w, r) {
		t.Fatal("过期失败窗口不应触发拦截")
	}
	if w.Code != http.StatusOK {
		t.Fatalf("过期窗口应放行，实际 %d", w.Code)
	}
}

func TestAuthSequencePersistsWithoutPlainAccount(t *testing.T) {
	s := newAuthSeqServer(t, "block")
	recordAuthFailure(t, s, "secret-user")
	if err := s.SaveBehaviorSeqState(); err != nil {
		t.Fatal(err)
	}
	if s.behaviorSeqPath == "" {
		t.Fatal("状态文件路径未初始化")
	}
	raw, err := os.ReadFile(s.behaviorSeqPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "secret-user") {
		t.Fatal("持久化状态不得包含明文账号")
	}
	var data behaviorSeqStateFile
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	if len(data.Buckets) != 1 {
		t.Fatalf("应持久化 1 个主体，实际 %d", len(data.Buckets))
	}

	s2 := NewServer(s.cfg, s.store)
	status := s2.behaviorSeqStatus()
	if status["auth_active_subjects"].(int) != 1 {
		t.Fatalf("重启后应恢复登录失败窗口: %v", status)
	}
	if status["auth_failure_count"].(int) != 1 {
		t.Fatalf("重启后失败次数应为 1: %v", status)
	}
}

func TestAuthSequenceAccountHashFromBody(t *testing.T) {
	s := newAuthSeqServer(t, "observe")
	r := httptest.NewRequest(http.MethodPost, "/login.php", strings.NewReader(`{"username":"dave","password":"do-not-store"}`))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "203.0.113.77:51001"
	r.Host = "www.example.com"
	hash := s.authSeqAccountHashFromBody(r, []byte(`{"username":"dave","password":"do-not-store"}`))
	if hash != hashAuthAccount("dave") {
		t.Fatalf("账号摘要不匹配: %q", hash)
	}
	if strings.Contains(hash, "dave") {
		t.Fatal("摘要不应包含明文账号")
	}
}

func TestAuthSequenceResetClearsState(t *testing.T) {
	s := newAuthSeqServer(t, "block")
	recordAuthFailure(t, s, "erin")
	s.resetBehaviorSeqState()
	if status := s.behaviorSeqStatus(); status["auth_active_subjects"].(int) != 0 {
		t.Fatalf("重置后应清空登录关联状态: %v", status)
	}
	path := filepath.Join(s.cfg.DataDir, "behavior_seq_state.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var data behaviorSeqStateFile
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	if len(data.Buckets) != 0 {
		t.Fatalf("重置落盘后不应有桶，实际 %d", len(data.Buckets))
	}
}
