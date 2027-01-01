package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type adminAuthFailure struct {
	count       int
	firstAt     float64
	lockedUntil float64
}

func adminClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}

func (s *Server) adminAuthSettings() (burst, windowSeconds, banSeconds int) {
	burst = s.store.SettingInt("admin_auth_burst", 10)
	windowSeconds = s.store.SettingInt("admin_auth_window", 300)
	banSeconds = s.store.SettingInt("admin_auth_ban_minutes", 15) * 60
	if burst <= 0 {
		burst = 10
	}
	if windowSeconds <= 0 {
		windowSeconds = 300
	}
	if banSeconds <= 0 {
		banSeconds = 900
	}
	return
}

// adminAuthAllowed 检查当前 IP 是否仍可尝试；锁定到期后自动进入新窗口。
func (s *Server) adminAuthAllowed(ip string) (bool, int) {
	_, window, _ := s.adminAuthSettings()
	now := float64(time.Now().UnixNano()) / 1e9
	s.adminAuthMu.Lock()
	defer s.adminAuthMu.Unlock()
	f := s.adminFails[ip]
	if f == nil {
		return true, 0
	}
	if f.lockedUntil > now {
		return false, int(f.lockedUntil - now + 1)
	}
	if now-f.firstAt > float64(window) {
		delete(s.adminFails, ip)
		return true, 0
	}
	return true, 0
}

func (s *Server) recordAdminAuthFailure(ip string) bool {
	burst, window, ban := s.adminAuthSettings()
	now := float64(time.Now().UnixNano()) / 1e9
	s.adminAuthMu.Lock()
	defer s.adminAuthMu.Unlock()
	f := s.adminFails[ip]
	if f == nil || now-f.firstAt > float64(window) {
		f = &adminAuthFailure{firstAt: now}
		s.adminFails[ip] = f
	}
	f.count++
	if f.count >= burst && f.lockedUntil < now {
		f.lockedUntil = now + float64(ban)
		return true
	}
	return false
}

func (s *Server) clearAdminAuthFailures(ip string) {
	s.adminAuthMu.Lock()
	delete(s.adminFails, ip)
	s.adminAuthMu.Unlock()
}

func (s *Server) checkAdminToken(got string) bool {
	s.adminTokenMu.RLock()
	want := s.adminToken
	s.adminTokenMu.RUnlock()
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func writeNewAdminToken(cfg Config) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := hex.EncodeToString(buf)
	if err := os.MkdirAll(filepath.Dir(cfg.TokenFile), 0o700); err != nil {
		return "", err
	}
	tmp := cfg.TokenFile + ".tmp"
	if err := os.WriteFile(tmp, []byte(token), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, cfg.TokenFile); err != nil {
		return "", err
	}
	_ = os.Chmod(cfg.TokenFile, 0o600)
	return token, nil
}

// rotateAdminToken 生成新 token、原子替换本地 token 文件并立即让旧 token 失效。
// 审计只记录轮换动作，不记录 token 明文或哈希。
func (s *Server) rotateAdminToken() (string, error) {
	token, err := writeNewAdminToken(s.cfg)
	if err != nil {
		return "", err
	}
	s.adminTokenMu.Lock()
	s.adminToken = token
	s.adminTokenMu.Unlock()
	if s.store != nil {
		s.store.RecordAudit("admin", "admin.token.rotate", "", "管理 token 已轮换，旧 token 立即失效")
	}
	return token, nil
}

func (s *Server) adminTokenStatus(w http.ResponseWriter) {
	s.adminTokenMu.RLock()
	configured := s.adminToken != ""
	s.adminTokenMu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "configured": configured, "token_file": s.cfg.TokenFile})
}

func cmdResetAdminToken() int {
	cfg := LoadConfig()
	token, err := writeNewAdminToken(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "写入 token 失败: %v\n", err)
		return 1
	}
	fmt.Println(token)
	return 0
}
