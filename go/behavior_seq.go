package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var behaviorSessionCookieNameRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

const (
	behaviorSeqEnabledSetting       = "behavior_seq_enabled"
	behaviorSeqActionSetting        = "behavior_seq_action"
	behaviorSeqScopeSetting         = "behavior_seq_scope"
	behaviorSeqWindowSetting        = "behavior_seq_window"
	behaviorSeqThresholdSetting     = "behavior_seq_threshold"
	behaviorSeqPathsSetting         = "behavior_seq_paths"
	behaviorSeqBanEnabledSetting    = "behavior_seq_ban_enabled"
	behaviorSeqBanMinutesSetting    = "behavior_seq_ban_minutes"
	behaviorSeqSessionCookieSetting = "behavior_seq_session_cookie"
)

type behaviorSeqBucket struct {
	paths       []string
	set         map[string]struct{}
	first       float64
	fired       bool
	lastEventID int64

	authFailures    int
	authFirst       float64
	lastAuthFailure float64
	authFired       bool
	authLastEventID int64
	lastAccountHash string
	lastAuthMatch   string
}

type behaviorSeqBucketState struct {
	Paths           []string `json:"paths,omitempty"`
	First           float64  `json:"first"`
	Fired           bool     `json:"fired"`
	LastEventID     int64    `json:"last_event_id,omitempty"`
	AuthFailures    int      `json:"auth_failures,omitempty"`
	AuthFirst       float64  `json:"auth_first,omitempty"`
	LastAuthFailure float64  `json:"last_auth_failure,omitempty"`
	AuthFired       bool     `json:"auth_fired,omitempty"`
	AuthLastEventID int64    `json:"auth_last_event_id,omitempty"`
	LastAccountHash string   `json:"last_account_hash,omitempty"`
	LastAuthMatch   string   `json:"last_auth_match,omitempty"`
}

type behaviorSeqStateFile struct {
	Version int                               `json:"version"`
	SavedAt float64                           `json:"saved_at"`
	Buckets map[string]behaviorSeqBucketState `json:"buckets,omitempty"`
}

const behaviorSeqStateVersion = 1

func newBehaviorSeqBucket(now float64) *behaviorSeqBucket {
	return &behaviorSeqBucket{set: map[string]struct{}{}, first: now}
}

func behaviorSeqNow() float64 {
	return float64(time.Now().UnixNano()) / 1e9
}

func behaviorSeqSubject(s *Server, r *http.Request) string {
	ip := s.clientIP(r)
	host := hostOnly(r.Host)
	scope := strings.ToLower(strings.TrimSpace(s.store.Setting(behaviorSeqScopeSetting)))
	cookieName := strings.TrimSpace(s.store.Setting(behaviorSeqSessionCookieSetting))
	if scope == "ip_session" && cookieName != "" {
		if cookie, err := r.Cookie(cookieName); err == nil && strings.TrimSpace(cookie.Value) != "" {
			sum := sha256.Sum256([]byte(cookie.Value))
			sessionHash := hex.EncodeToString(sum[:])[:16]
			return ip + "|" + host + "|sess-" + sessionHash
		}
	}
	return ip + "|" + host
}

func behaviorSeqMatchedPath(s *Server, r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	group := normalizePathTemplateWithRules(r.URL.Path, s.store.Setting("api_path_normalize"), s.pathTemplateRules())
	return group, pathMatchesPrefixList(group, s.store.Setting(behaviorSeqPathsSetting))
}

// checkBehaviorSequence 统计同一 IP/会话在滑动窗口内访问的不同敏感路径模板数。
// 它只处理请求阶段；响应状态异常仍由 API 异常检测负责，避免重复计数。
func (s *Server) checkBehaviorSequence(w http.ResponseWriter, r *http.Request) bool {
	if r == nil || !s.store.SettingBool(behaviorSeqEnabledSetting, false) {
		return true
	}
	ip := s.clientIP(r)
	if ip == "" || s.store.IsBanned(ip) {
		return true
	}
	group, ok := behaviorSeqMatchedPath(s, r)
	if !ok {
		return true
	}

	window := s.store.SettingFloat(behaviorSeqWindowSetting, 60)
	authWindow := s.store.SettingFloat(authSeqWindowSetting, defaultAuthSeqWindow)
	threshold := s.store.SettingInt(behaviorSeqThresholdSetting, 8)
	if window <= 0 || threshold <= 0 {
		return true
	}

	now := behaviorSeqNow()
	subject := behaviorSeqSubject(s, r)
	key := "behavior-seq|" + subject

	s.behaviorSeqMu.Lock()
	if len(s.behaviorSeq) > 10000 {
		for k, b := range s.behaviorSeq {
			authActive := b.lastAuthFailure > 0 && now-b.lastAuthFailure <= authWindow
			if now-b.first > window && !authActive {
				delete(s.behaviorSeq, k)
			}
		}
	}
	bucket, exists := s.behaviorSeq[key]
	if !exists {
		bucket = newBehaviorSeqBucket(now)
		s.behaviorSeq[key] = bucket
		s.behaviorSeqDirty = true
		s.behaviorSeqRev++
	} else if now-bucket.first > window {
		// 行为路径窗口过期时只重置路径序列；登录失败关联使用独立窗口，不能被一并清掉。
		bucket.resetBehaviorWindow(now)
		s.behaviorSeqDirty = true
		s.behaviorSeqRev++
	}

	if bucket.fired {
		lastEventID := bucket.lastEventID
		s.behaviorSeqMu.Unlock()
		if strings.EqualFold(strings.TrimSpace(s.store.Setting(behaviorSeqActionSetting)), "observe") {
			return true
		}
		s.block(w, r, http.StatusForbidden, "BEHAVIOR_SEQ", "敏感路径访问序列异常", lastEventID)
		return false
	}

	if _, seen := bucket.set[group]; !seen {
		bucket.set[group] = struct{}{}
		bucket.paths = append(bucket.paths, group)
		s.behaviorSeqDirty = true
		s.behaviorSeqRev++
	}
	count := len(bucket.paths)
	if count < threshold {
		s.behaviorSeqMu.Unlock()
		return true
	}

	bucket.fired = true
	s.behaviorSeqDirty = true
	s.behaviorSeqRev++
	samples := make([]string, 0, 3)
	for i := 0; i < len(bucket.paths) && i < 3; i++ {
		samples = append(samples, bucket.paths[i])
	}
	s.behaviorSeqMu.Unlock()

	host := hostOnly(r.Host)
	ua := r.Header.Get("User-Agent")
	action := strings.ToLower(strings.TrimSpace(s.store.Setting(behaviorSeqActionSetting)))
	if action != "block" {
		detail := fmt.Sprintf("敏感路径访问序列异常（窗口 %gs 内 %d 个不同路径模板，样本 %s），仅观察",
			window, count, strings.Join(samples, ", "))
		eid := s.record(ip, host, r, "BEHAVIOR_SEQ", "behavior_seq", "observe", http.StatusForbidden, ua, detail)
		s.bump("observe")
		s.behaviorSeqMu.Lock()
		bucket.lastEventID = eid
		s.behaviorSeqDirty = true
		s.behaviorSeqRev++
		s.behaviorSeqMu.Unlock()
		return true
	}

	banEnabled := s.store.SettingBool(behaviorSeqBanEnabledSetting, true)
	banMinutes := s.store.SettingInt(behaviorSeqBanMinutesSetting, 10)
	reason := fmt.Sprintf("敏感路径访问序列异常：%gs 内访问 %d 个不同敏感路径模板（样本 %s）",
		window, count, strings.Join(samples, ", "))
	if banEnabled && banMinutes > 0 {
		s.ban(ip, banMinutes, reason, "behavior-seq")
	}
	eid := s.record(ip, host, r, "BEHAVIOR_SEQ", "behavior_seq", "ban", http.StatusForbidden, ua, reason)
	s.bump("blocked")
	s.behaviorSeqMu.Lock()
	bucket.lastEventID = eid
	s.behaviorSeqMu.Unlock()
	s.block(w, r, http.StatusForbidden, "BEHAVIOR_SEQ", "敏感路径访问序列异常，已拦截", eid)
	return false
}

func (s *Server) resetBehaviorSeqState() {
	s.behaviorSeqMu.Lock()
	s.behaviorSeq = map[string]*behaviorSeqBucket{}
	s.behaviorSeqDirty = true
	s.behaviorSeqRev++
	s.behaviorSeqMu.Unlock()
	_ = s.SaveBehaviorSeqState()
}

func (s *Server) loadBehaviorSeqState(path string) error {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var state behaviorSeqStateFile
	if err := json.Unmarshal(data, &state); err != nil {
		return err
	}
	if state.Version != behaviorSeqStateVersion {
		return nil
	}

	behaviorWindow := s.store.SettingFloat(behaviorSeqWindowSetting, 60)
	authWindow := s.store.SettingFloat(authSeqWindowSetting, 300)
	now := behaviorSeqNow()
	s.behaviorSeqMu.Lock()
	defer s.behaviorSeqMu.Unlock()
	s.behaviorSeqPath = path
	if s.behaviorSeq == nil {
		s.behaviorSeq = map[string]*behaviorSeqBucket{}
	}
	for key, saved := range state.Buckets {
		behaviorActive := saved.First > 0 && now-saved.First <= behaviorWindow && len(saved.Paths) > 0
		authActive := saved.LastAuthFailure > 0 && now-saved.LastAuthFailure <= authWindow && saved.AuthFailures > 0
		if !behaviorActive && !authActive {
			continue
		}
		bucket := &behaviorSeqBucket{set: make(map[string]struct{})}
		if behaviorActive {
			bucket.first = saved.First
			bucket.paths = append([]string(nil), saved.Paths...)
			for _, p := range bucket.paths {
				if p != "" {
					bucket.set[p] = struct{}{}
				}
			}
			bucket.fired = saved.Fired
			bucket.lastEventID = saved.LastEventID
		}
		if authActive {
			bucket.authFailures = saved.AuthFailures
			bucket.authFirst = saved.AuthFirst
			bucket.lastAuthFailure = saved.LastAuthFailure
			bucket.authFired = saved.AuthFired
			bucket.authLastEventID = saved.AuthLastEventID
			bucket.lastAccountHash = saved.LastAccountHash
			bucket.lastAuthMatch = saved.LastAuthMatch
		}
		s.behaviorSeq[key] = bucket
	}
	s.behaviorSeqDirty = false
	return nil
}

func (s *Server) SaveBehaviorSeqState() error {
	s.behaviorSeqMu.Lock()
	path := s.behaviorSeqPath
	dirty := s.behaviorSeqDirty
	rev := s.behaviorSeqRev
	behaviorWindow := s.store.SettingFloat(behaviorSeqWindowSetting, 60)
	authWindow := s.store.SettingFloat(authSeqWindowSetting, 300)
	now := behaviorSeqNow()
	buckets := make(map[string]behaviorSeqBucketState, len(s.behaviorSeq))
	if path != "" && dirty {
		for key, b := range s.behaviorSeq {
			if b == nil {
				continue
			}
			behaviorActive := b.first > 0 && now-b.first <= behaviorWindow && len(b.paths) > 0
			authActive := b.lastAuthFailure > 0 && now-b.lastAuthFailure <= authWindow && b.authFailures > 0
			if !behaviorActive && !authActive {
				continue
			}
			state := behaviorSeqBucketState{
				LastAccountHash: b.lastAccountHash,
			}
			if behaviorActive {
				state.Paths = append([]string(nil), b.paths...)
				state.First = b.first
				state.Fired = b.fired
				state.LastEventID = b.lastEventID
			}
			if authActive {
				state.AuthFailures = b.authFailures
				state.AuthFirst = b.authFirst
				state.LastAuthFailure = b.lastAuthFailure
				state.AuthFired = b.authFired
				state.AuthLastEventID = b.authLastEventID
				state.LastAuthMatch = b.lastAuthMatch
			}
			buckets[key] = state
		}
	}
	s.behaviorSeqMu.Unlock()

	if path == "" || !dirty {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	state := behaviorSeqStateFile{Version: behaviorSeqStateVersion, SavedAt: now, Buckets: buckets}
	data, err := json.MarshalIndent(state, "", " ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}

	s.behaviorSeqMu.Lock()
	if s.behaviorSeqRev == rev {
		s.behaviorSeqDirty = false
	}
	s.behaviorSeqMu.Unlock()
	return nil
}

func (s *Server) behaviorSeqPersistLoop(stop <-chan struct{}) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			_ = s.SaveBehaviorSeqState()
		case <-stop:
			_ = s.SaveBehaviorSeqState()
			return
		}
	}
}

func (s *Server) behaviorSeqStatus() map[string]any {
	now := behaviorSeqNow()
	window := s.store.SettingFloat(behaviorSeqWindowSetting, 60)
	authWindow := s.store.SettingFloat(authSeqWindowSetting, defaultAuthSeqWindow)
	active, fired := 0, 0
	authActive, authFired, authFailures := 0, 0, 0
	s.behaviorSeqMu.Lock()
	defer s.behaviorSeqMu.Unlock()
	for _, b := range s.behaviorSeq {
		behaviorActive := b.first > 0 && now-b.first <= window && len(b.paths) > 0
		authLive := b.lastAuthFailure > 0 && now-b.lastAuthFailure <= authWindow && b.authFailures > 0
		if behaviorActive || authLive {
			active++
		}
		if behaviorActive && b.fired {
			fired++
		}
		if authLive {
			authActive++
			authFailures += b.authFailures
			if b.authFired {
				authFired++
			}
		}
	}
	return map[string]any{
		"active_subjects":      active,
		"fired_subjects":       fired,
		"threshold":            s.store.SettingInt(behaviorSeqThresholdSetting, 8),
		"window_seconds":       window,
		"action":               s.store.Setting(behaviorSeqActionSetting),
		"enabled":              s.store.SettingBool(behaviorSeqEnabledSetting, false),
		"auth_active_subjects": authActive,
		"auth_fired_subjects":  authFired,
		"auth_failure_count":   authFailures,
		"auth_threshold":       s.store.SettingInt(authSeqThresholdSetting, defaultAuthSeqThreshold),
		"auth_window_seconds":  authWindow,
		"auth_action":          s.store.Setting(authSeqActionSetting),
		"auth_enabled":         s.store.SettingBool(authSeqEnabledSetting, false),
		"auth_body_enabled":    s.store.SettingBool(authSeqBodyEnabledSetting, false),
		"auth_body_rule_count": len(s.authBodyRules()),
	}
}
