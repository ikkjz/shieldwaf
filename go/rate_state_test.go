package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRateLimiterPersistAndRestore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rate_state.json")

	l := NewRateLimiter()
	l.SetPersistPath(path)
	key := "cc|203.0.113.10|example.com"
	if !l.Allow(key, 1, 2) {
		t.Fatal("首次令牌桶请求应放行")
	}
	if n := l.Hit(key, 60); n != 1 {
		t.Fatalf("Hit 计数应为 1，实际 %d", n)
	}
	if err := l.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if permAssertions && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("rate_state.json 权限过宽: %o", info.Mode().Perm())
	}

	l2 := NewRateLimiter()
	if err := l2.Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if n := l2.Count(key, 60); n != 1 {
		t.Fatalf("重启恢复后窗口计数应为 1，实际 %d", n)
	}
	if !l2.Allow(key, 1, 2) {
		t.Fatal("恢复后的令牌桶应仍有剩余令牌")
	}
}

func TestServerRestartRestoresRateWindowsAndBans(t *testing.T) {
	st := testStore(t)
	cfg := st.cfg
	ccKey := "cc|198.51.100.20|a.example"

	s1 := NewServer(cfg, st)
	s1.limit.Hit(ccKey, 60)
	if err := s1.limit.Save(); err != nil {
		t.Fatal(err)
	}
	s1.ban("198.51.100.20", 30, "cc test", "test")

	s2 := NewServer(cfg, st)
	if n := s2.limit.Count(ccKey, 60); n != 1 {
		t.Fatalf("服务重启后 CC 窗口未恢复: %d", n)
	}
	if !s2.store.IsBanned("198.51.100.20") {
		t.Fatal("服务重启后有效封禁未恢复")
	}
}

func TestRateLimiterResetIPClearsAllHostDimensions(t *testing.T) {
	l := NewRateLimiter()
	l.Hit("cc|10.0.0.1|a.example", 60)
	l.Hit("login|10.0.0.1|b.example", 60)
	l.Hit("cc|10.0.0.2|a.example", 60)

	if n := l.ResetIP("10.0.0.1"); n != 2 {
		t.Fatalf("应清除该 IP 的 2 个维度，实际 %d", n)
	}
	if l.Count("cc|10.0.0.1|a.example", 60) != 0 {
		t.Fatal("第一个 host 维度未清除")
	}
	if l.Count("login|10.0.0.1|b.example", 60) != 0 {
		t.Fatal("第二个 host 维度未清除")
	}
	if l.Count("cc|10.0.0.2|a.example", 60) != 1 {
		t.Fatal("不应清除其他 IP 的计数")
	}
}
