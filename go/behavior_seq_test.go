package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func newBehaviorSeqServer(t *testing.T, action string) *Server {
	t.Helper()
	st := testStore(t)
	s := NewServer(st.cfg, st)
	settings := map[string]string{
		behaviorSeqEnabledSetting:       "1",
		behaviorSeqActionSetting:        action,
		behaviorSeqScopeSetting:         "ip",
		behaviorSeqWindowSetting:        "60",
		behaviorSeqThresholdSetting:     "3",
		behaviorSeqPathsSetting:         "/admin,/login.php",
		behaviorSeqBanEnabledSetting:    "0",
		behaviorSeqBanMinutesSetting:    "0",
		behaviorSeqSessionCookieSetting: "PHPSESSID",
	}
	for k, v := range settings {
		if err := st.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func behaviorSeqRequest(path, cookie string) (*http.Request, *httptest.ResponseRecorder) {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.RemoteAddr = "203.0.113.91:51001"
	r.Host = "www.example.com"
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: "PHPSESSID", Value: cookie})
	}
	return r, httptest.NewRecorder()
}

func TestBehaviorSequenceDistinctPathsTriggersAndRepeatsBlock(t *testing.T) {
	s := newBehaviorSeqServer(t, "block")

	first, w1 := behaviorSeqRequest("/admin/dashboard", "")
	if !s.checkBehaviorSequence(w1, first) {
		t.Fatal("第 1 个敏感路径应放行")
	}
	second, w2 := behaviorSeqRequest("/login.php", "")
	if !s.checkBehaviorSequence(w2, second) {
		t.Fatal("第 2 个不同敏感路径应放行")
	}
	third, w3 := behaviorSeqRequest("/admin/users", "")
	if s.checkBehaviorSequence(w3, third) {
		t.Fatal("第 3 个不同敏感路径模板应拦截")
	}
	if w3.Code != http.StatusForbidden {
		t.Fatalf("拦截状态码异常: %d", w3.Code)
	}

	fourth, w4 := behaviorSeqRequest("/admin/settings", "")
	if s.checkBehaviorSequence(w4, fourth) {
		t.Fatal("命中后的后续请求应继续拦截")
	}
	if w4.Code != http.StatusForbidden {
		t.Fatalf("重复拦截状态码异常: %d", w4.Code)
	}
}

func TestBehaviorSequenceSamePathAndNonSensitiveDoNotTrigger(t *testing.T) {
	s := newBehaviorSeqServer(t, "block")
	for i := 0; i < 6; i++ {
		r, w := behaviorSeqRequest("/admin/dashboard", "")
		if !s.checkBehaviorSequence(w, r) {
			t.Fatalf("重复同一路径不应触发序列检测，第 %d 次被拦截", i+1)
		}
	}
	for i := 0; i < 6; i++ {
		r, w := behaviorSeqRequest("/blog/article/"+string(rune('a'+i)), "")
		if !s.checkBehaviorSequence(w, r) {
			t.Fatalf("非敏感路径不应触发，第 %d 次被拦截", i+1)
		}
	}
}

func TestBehaviorSequenceNormalizesNumericPathSegments(t *testing.T) {
	s := newBehaviorSeqServer(t, "block")
	if err := s.store.SetSetting(behaviorSeqThresholdSetting, "2"); err != nil {
		t.Fatal(err)
	}
	paths := []string{"/admin/users/101", "/admin/users/202", "/login.php"}
	for i, path := range paths {
		r, w := behaviorSeqRequest(path, "")
		if i < 2 && !s.checkBehaviorSequence(w, r) {
			t.Fatalf("同一模板的数字 ID 不应消耗不同路径计数: %s", path)
		}
		if i == 2 && s.checkBehaviorSequence(w, r) {
			t.Fatal("不同敏感路径模板达到阈值后应拦截")
		}
	}
}

func TestBehaviorSequenceObserveDoesNotBlockButRecords(t *testing.T) {
	s := newBehaviorSeqServer(t, "observe")
	for _, path := range []string{"/admin/a", "/admin/b", "/login.php"} {
		r, w := behaviorSeqRequest(path, "")
		if !s.checkBehaviorSequence(w, r) {
			t.Fatalf("观察模式不应拦截 %s", path)
		}
		if w.Code != http.StatusOK {
			t.Fatalf("观察模式应继续代理，状态码=%d", w.Code)
		}
	}
	events := s.store.Events(EventFilter{Limit: 20})
	found := false
	for _, ev := range events {
		if ev.RuleID == "BEHAVIOR_SEQ" && ev.Action == "observe" {
			found = true
		}
	}
	if !found {
		t.Fatal("观察模式应写入 BEHAVIOR_SEQ observe 事件")
	}
}

func TestBehaviorSequenceSessionScopeIsolation(t *testing.T) {
	s := newBehaviorSeqServer(t, "block")
	if err := s.store.SetSetting(behaviorSeqScopeSetting, "ip_session"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSetting(behaviorSeqThresholdSetting, "4"); err != nil {
		t.Fatal(err)
	}

	// 同一 IP 下两个不同会话各自访问 3 个路径，均不应因另一串联而误拦。
	for _, session := range []string{"session-a", "session-b"} {
		for _, path := range []string{"/admin/a", "/admin/b", "/admin/c"} {
			r, w := behaviorSeqRequest(path, session)
			if !s.checkBehaviorSequence(w, r) {
				t.Fatalf("会话 %s 的第 3 个路径不应被另一会话影响: %s", session, path)
			}
		}
	}

	// 同一会话达到阈值后拦截。
	r, w := behaviorSeqRequest("/login.php", "session-a")
	if s.checkBehaviorSequence(w, r) {
		t.Fatal("同一会话第 4 个敏感路径应拦截")
	}
}

func TestBehaviorSequenceResetAndStatus(t *testing.T) {
	s := newBehaviorSeqServer(t, "block")
	for _, path := range []string{"/admin/a", "/admin/b", "/login.php"} {
		r, _ := behaviorSeqRequest(path, "")
		s.checkBehaviorSequence(httptest.NewRecorder(), r)
	}
	status := s.behaviorSeqStatus()
	if status["fired_subjects"].(int) != 1 {
		t.Fatalf("应统计 1 个命中主体，实际 %v", status)
	}
	s.resetBehaviorSeqState()
	status = s.behaviorSeqStatus()
	if status["active_subjects"].(int) != 0 || status["fired_subjects"].(int) != 0 {
		t.Fatalf("重置后应清空状态: %v", status)
	}
}

func TestBehaviorSequencePersistenceAcrossRestartAndReset(t *testing.T) {
	s := newBehaviorSeqServer(t, "block")
	for _, path := range []string{"/admin/a", "/admin/b", "/login.php"} {
		r, w := behaviorSeqRequest(path, "")
		if !s.checkBehaviorSequence(w, r) && w.Code != http.StatusForbidden {
			t.Fatalf("第 %s 次请求状态异常: %d", path, w.Code)
		}
	}
	if err := s.SaveBehaviorSeqState(); err != nil {
		t.Fatalf("保存序列状态失败: %v", err)
	}

	s2 := NewServer(s.cfg, s.store)
	status := s2.behaviorSeqStatus()
	if status["fired_subjects"].(int) != 1 {
		t.Fatalf("重启后应恢复 1 个已触发主体，实际 %v", status)
	}
	r, w := behaviorSeqRequest("/admin/after-restart", "")
	if s2.checkBehaviorSequence(w, r) {
		t.Fatal("重启后命中状态应继续拦截")
	}
	if w.Code != http.StatusForbidden {
		t.Fatalf("重启后拦截状态码异常: %d", w.Code)
	}

	s2.behaviorSeqMu.Lock()
	for _, b := range s2.behaviorSeq {
		b.first = 1
	}
	s2.behaviorSeqDirty = true
	s2.behaviorSeqRev++
	s2.behaviorSeqMu.Unlock()
	if err := s2.SaveBehaviorSeqState(); err != nil {
		t.Fatal(err)
	}
	s3 := NewServer(s.cfg, s.store)
	if got := s3.behaviorSeqStatus()["active_subjects"].(int); got != 0 {
		t.Fatalf("过期窗口不应在重启后恢复，实际 active=%d", got)
	}

	s3.resetBehaviorSeqState()
	s4 := NewServer(s.cfg, s.store)
	if got := s4.behaviorSeqStatus()["active_subjects"].(int); got != 0 {
		t.Fatalf("重置并重启后应为空，实际 %d", got)
	}
}

func TestBehaviorSequenceAdminResetAndSettingsValidation(t *testing.T) {
	s := newBehaviorSeqServer(t, "block")
	s.adminToken = "unit-token"

	postJSON := func(path string, payload map[string]any) *httptest.ResponseRecorder {
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		req.Header.Set("X-Waf-Token", "unit-token")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.adminHandler().ServeHTTP(w, req)
		return w
	}

	if w := postJSON("/api/behavior-seq/reset", map[string]any{}); w.Code != http.StatusOK {
		t.Fatalf("重置接口应返回 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if w := postJSON("/api/settings", map[string]any{"behavior_seq_action": "nope"}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法动作应返回 400，实际 %d", w.Code)
	}
	if w := postJSON("/api/settings", map[string]any{
		"behavior_seq_scope":          "ip_session",
		"behavior_seq_session_cookie": "PHPSESSID",
		"behavior_seq_threshold":      "5",
	}); w.Code != http.StatusOK {
		t.Fatalf("合法配置应返回 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if got := s.store.Setting(behaviorSeqScopeSetting); got != "ip_session" {
		t.Fatalf("scope 未保存: %q", got)
	}
	if w := postJSON("/api/settings", map[string]any{"behavior_seq_session_cookie": "bad name"}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法 Cookie 名应返回 400，实际 %d", w.Code)
	}
	if w := postJSON("/api/settings", map[string]any{"auth_seq_action": "nope"}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法登录关联动作应返回 400，实际 %d", w.Code)
	}
	if w := postJSON("/api/settings", map[string]any{
		"auth_seq_enabled":       "1",
		"auth_seq_action":        "block",
		"auth_seq_scope":         "ip_session",
		"auth_seq_fail_statuses": "401,403",
		"auth_seq_threshold":     "4",
	}); w.Code != http.StatusOK {
		t.Fatalf("合法登录关联配置应返回 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if w := postJSON("/api/settings", map[string]any{"auth_seq_fail_statuses": "999"}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法状态码应返回 400，实际 %d", w.Code)
	}
}
