package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

const (
	authSeqEnabledSetting       = "auth_seq_enabled"
	authSeqActionSetting        = "auth_seq_action"
	authSeqScopeSetting         = "auth_seq_scope"
	authSeqWindowSetting        = "auth_seq_window"
	authSeqThresholdSetting     = "auth_seq_fail_threshold"
	authSeqStatusesSetting      = "auth_seq_fail_statuses"
	authSeqPathsSetting         = "auth_seq_sensitive_paths"
	authSeqBanEnabledSetting    = "auth_seq_ban_enabled"
	authSeqBanMinutesSetting    = "auth_seq_ban_minutes"
	authSeqSessionCookieSetting = "auth_seq_session_cookie"
	authSeqAccountFieldsSetting = "auth_seq_account_fields"

	defaultAuthSeqWindow        = 300.0
	defaultAuthSeqThreshold     = 5
	defaultAuthSeqStatuses      = "401,403,404"
	defaultAuthSeqSensitive     = "/api/account,/api/user,/api/users,/api/settings,/api/password,/api/token,/api/session,/admin,/wp-admin"
	defaultAuthSeqBanMinutes    = 10
	defaultAuthSeqAccountFields = "username,user,uname,login,account,email"
)

type authSeqAccountContextKey struct{}

func authSeqWithAccount(r *http.Request, accountHash string) *http.Request {
	if r == nil || accountHash == "" {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), authSeqAccountContextKey{}, accountHash))
}

func authSeqAccountFromContext(r *http.Request) string {
	if r == nil {
		return ""
	}
	if v, ok := r.Context().Value(authSeqAccountContextKey{}).(string); ok {
		return v
	}
	return ""
}

func hashAuthAccount(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])[:16]
}

// authSeqAccountHashFromBody 从常见 JSON/form/multipart 登录字段提取账号摘要。
// 只返回 SHA-256 截断值，不把明文账号写入状态或事件。
func (s *Server) authSeqAccountHashFromBody(r *http.Request, body []byte) string {
	if r == nil || len(body) == 0 {
		return ""
	}
	fields, _ := parseBodyFields(map[string]string{"content-type": r.Header.Get("Content-Type")}, body)
	if len(fields) == 0 {
		return ""
	}
	keys := splitList(s.store.Setting(authSeqAccountFieldsSetting))
	if len(keys) == 0 {
		keys = splitList(defaultAuthSeqAccountFields)
	}
	for _, key := range keys {
		for _, value := range fields[strings.ToLower(strings.TrimSpace(key))] {
			if hash := hashAuthAccount(value); hash != "" {
				return hash
			}
		}
	}
	return ""
}

func authSeqSubject(s *Server, r *http.Request) string {
	ip := s.clientIP(r)
	host := hostOnly(r.Host)
	scope := strings.ToLower(strings.TrimSpace(s.store.Setting(authSeqScopeSetting)))
	cookieName := strings.TrimSpace(s.store.Setting(authSeqSessionCookieSetting))
	if cookieName == "" {
		cookieName = strings.TrimSpace(s.store.Setting(behaviorSeqSessionCookieSetting))
	}
	if scope == "ip_session" && cookieName != "" {
		if cookie, err := r.Cookie(cookieName); err == nil && strings.TrimSpace(cookie.Value) != "" {
			sum := sha256.Sum256([]byte(cookie.Value))
			sessionHash := hex.EncodeToString(sum[:])[:16]
			return ip + "|" + host + "|sess-" + sessionHash
		}
	}
	return ip + "|" + host
}

func (b *behaviorSeqBucket) resetBehaviorWindow(now float64) {
	b.paths = nil
	b.set = map[string]struct{}{}
	b.first = now
	b.fired = false
	b.lastEventID = 0
}

func (b *behaviorSeqBucket) resetAuthWindow() {
	b.authFailures = 0
	b.authFirst = 0
	b.lastAuthFailure = 0
	b.authFired = false
	b.authLastEventID = 0
	b.lastAccountHash = ""
	b.lastAuthMatch = ""
}

// observeAuthFailure 在源站返回认证失败状态，或响应体规则命中业务失败特征后更新失败窗口。
// 响应体规则默认关闭且默认 observe；规则只在登录端点、文本/JSON 响应和大小限制内执行。
func (s *Server) observeAuthFailure(r *http.Request, status int, body []byte) {
	if r == nil || !s.store.SettingBool(authSeqEnabledSetting, false) {
		return
	}
	if s.loginRegexp() == nil || !s.loginRegexp().MatchString(r.URL.Path) {
		return
	}
	statusHit := statusCodeInList(status, s.store.Setting(authSeqStatusesSetting))
	bodyHit := authBodyMatch{}
	if len(body) > 0 {
		bodyHit = s.matchAuthBody(r, status, body)
	}
	if !statusHit && bodyHit.RuleID == "" {
		return
	}
	ip := s.clientIP(r)
	if ip == "" || s.store.IsBanned(ip) {
		return
	}

	window := s.store.SettingFloat(authSeqWindowSetting, defaultAuthSeqWindow)
	if window <= 0 {
		return
	}
	now := behaviorSeqNow()
	key := "behavior-seq|" + authSeqSubject(s, r)
	accountHash := authSeqAccountFromContext(r)
	matchReason := "status:" + strconv.Itoa(status)
	if bodyHit.RuleID != "" {
		matchReason = "body:" + bodyHit.RuleID + ":" + bodyHit.Kind
	}

	s.behaviorSeqMu.Lock()
	bucket, exists := s.behaviorSeq[key]
	if !exists {
		bucket = &behaviorSeqBucket{set: map[string]struct{}{}}
		s.behaviorSeq[key] = bucket
	}
	if bucket.authFirst <= 0 || now-bucket.authFirst > window {
		bucket.resetAuthWindow()
		bucket.authFirst = now
	}
	bucket.authFailures++
	bucket.lastAuthFailure = now
	bucket.lastAuthMatch = matchReason
	if accountHash != "" {
		bucket.lastAccountHash = accountHash
	}
	s.behaviorSeqDirty = true
	s.behaviorSeqRev++
	s.behaviorSeqMu.Unlock()
}

// checkAuthSequence 在登录失败窗口内访问敏感操作路径时执行关联检测。
// 未达到阈值、窗口过期或路径不匹配时放行；命中后观察模式不阻断，拦截模式可自动封禁。
func (s *Server) checkAuthSequence(w http.ResponseWriter, r *http.Request) bool {
	if r == nil || !s.store.SettingBool(authSeqEnabledSetting, false) {
		return true
	}
	ip := s.clientIP(r)
	if ip == "" || s.store.IsBanned(ip) {
		return true
	}
	if s.loginRegexp() != nil && s.loginRegexp().MatchString(r.URL.Path) {
		return true
	}
	normalized := normalizePathTemplateWithRules(r.URL.Path, s.store.Setting("api_path_normalize"), s.pathTemplateRules())
	if !pathMatchesPrefixList(normalized, s.store.Setting(authSeqPathsSetting)) {
		return true
	}

	window := s.store.SettingFloat(authSeqWindowSetting, defaultAuthSeqWindow)
	threshold := s.store.SettingInt(authSeqThresholdSetting, defaultAuthSeqThreshold)
	if window <= 0 || threshold <= 0 {
		return true
	}
	now := behaviorSeqNow()
	key := "behavior-seq|" + authSeqSubject(s, r)

	s.behaviorSeqMu.Lock()
	bucket := s.behaviorSeq[key]
	if bucket == nil || bucket.authFailures <= 0 || bucket.lastAuthFailure <= 0 ||
		now-bucket.lastAuthFailure > window || now-bucket.authFirst > window {
		s.behaviorSeqMu.Unlock()
		return true
	}
	if bucket.authFired {
		lastEventID := bucket.authLastEventID
		s.behaviorSeqMu.Unlock()
		if strings.EqualFold(strings.TrimSpace(s.store.Setting(authSeqActionSetting)), "observe") {
			return true
		}
		s.block(w, r, http.StatusForbidden, "AUTH_FAIL_SEQ", "登录失败后访问敏感操作路径，已拦截", lastEventID)
		return false
	}
	failures := bucket.authFailures
	accountHash := bucket.lastAccountHash
	lastMatch := bucket.lastAuthMatch
	if failures < threshold {
		s.behaviorSeqMu.Unlock()
		return true
	}
	bucket.authFired = true
	s.behaviorSeqDirty = true
	s.behaviorSeqRev++
	s.behaviorSeqMu.Unlock()

	host := hostOnly(r.Host)
	ua := r.Header.Get("User-Agent")
	action := strings.ToLower(strings.TrimSpace(s.store.Setting(authSeqActionSetting)))
	detail := fmt.Sprintf("登录失败窗口内访问敏感操作路径（%gs 内失败 %d 次，路径 %s",
		window, failures, normalized)
	if accountHash != "" {
		detail += "，账号摘要 " + accountHash
	}
	if lastMatch != "" {
		detail += "，最近失败信号 " + lastMatch
	}
	detail += "）"

	if action != "block" {
		eid := s.record(ip, host, r, "AUTH_FAIL_SEQ", "auth_sequence", "observe", http.StatusForbidden, ua, detail+"，仅观察")
		s.bump("observe")
		s.behaviorSeqMu.Lock()
		bucket.authLastEventID = eid
		s.behaviorSeqDirty = true
		s.behaviorSeqRev++
		s.behaviorSeqMu.Unlock()
		return true
	}

	if s.store.SettingBool(authSeqBanEnabledSetting, true) {
		minutes := s.store.SettingInt(authSeqBanMinutesSetting, defaultAuthSeqBanMinutes)
		if minutes > 0 {
			s.ban(ip, minutes, fmt.Sprintf("登录失败后访问敏感操作路径：%d 次失败后访问 %s", failures, normalized), "auth-seq")
		}
	}
	eid := s.record(ip, host, r, "AUTH_FAIL_SEQ", "auth_sequence", "ban", http.StatusForbidden, ua, detail)
	s.bump("blocked")
	s.behaviorSeqMu.Lock()
	bucket.authLastEventID = eid
	s.behaviorSeqDirty = true
	s.behaviorSeqRev++
	s.behaviorSeqMu.Unlock()
	s.block(w, r, http.StatusForbidden, "AUTH_FAIL_SEQ", "登录失败后访问敏感操作路径，已拦截", eid)
	return false
}
