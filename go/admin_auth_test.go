package main

import (
	"os"
	"path/filepath"
	"testing"
)

func newAdminAuthTestServer(t *testing.T) *Server {
	t.Helper()
	st := testStore(t)
	cfg := st.cfg
	cfg.TokenFile = filepath.Join(cfg.DataDir, "token")
	if err := os.WriteFile(cfg.TokenFile, []byte("old-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewServer(cfg, st)
	s.adminToken = "old-token"
	return s
}

func TestAdminAuthFailureLockoutAndReset(t *testing.T) {
	s := newAdminAuthTestServer(t)
	if err := s.store.SetSetting("admin_auth_burst", "3"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSetting("admin_auth_window", "60"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSetting("admin_auth_ban_minutes", "15"); err != nil {
		t.Fatal(err)
	}

	for i := 1; i <= 3; i++ {
		locked := s.recordAdminAuthFailure("203.0.113.7")
		if i < 3 && locked {
			t.Fatalf("第 %d 次失败不应锁定", i)
		}
		if i == 3 && !locked {
			t.Fatal("第 3 次失败应触发锁定")
		}
	}
	allowed, retry := s.adminAuthAllowed("203.0.113.7")
	if allowed || retry <= 0 {
		t.Fatalf("锁定后应拒绝并返回重试秒数: allowed=%v retry=%d", allowed, retry)
	}
	if allowed, _ := s.adminAuthAllowed("198.51.100.9"); !allowed {
		t.Fatal("不同 IP 不应共享锁定状态")
	}
	s.clearAdminAuthFailures("203.0.113.7")
	if allowed, _ := s.adminAuthAllowed("203.0.113.7"); !allowed {
		t.Fatal("成功认证后应清除失败计数")
	}
}

func TestRotateAdminTokenInvalidatesOldAndWritesFile(t *testing.T) {
	s := newAdminAuthTestServer(t)
	old := s.adminToken
	token, err := s.rotateAdminToken()
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if token == "" || token == old {
		t.Fatal("新 token 必须非空且不同于旧 token")
	}
	if !s.checkAdminToken(token) || s.checkAdminToken(old) {
		t.Fatal("轮换后新 token 应通过、旧 token 应失效")
	}
	data, err := os.ReadFile(s.cfg.TokenFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != token {
		t.Fatal("token 文件内容与新 token 不一致")
	}
	info, err := os.Stat(s.cfg.TokenFile)
	if err != nil {
		t.Fatal(err)
	}
	if permAssertions && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("token 文件权限过宽: %o", info.Mode().Perm())
	}
	logs := s.store.AuditLogs(10)
	found := false
	for _, a := range logs {
		if a.Action == "admin.token.rotate" {
			found = true
		}
	}
	if !found {
		t.Fatal("轮换应写入审计")
	}
}
