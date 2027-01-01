package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- 蜜罐 / 蜜饵

var (
	honeypotMu    sync.Mutex
	honeypotRe    *regexp.Regexp
	honeypotRePat string
)

// honeypotPathHit 命中蜜罐路径（如 /.git/、phpmyadmin）→ 直接封禁。
func honeypotPathHit(st *Store, path string) bool {
	if !st.SettingBool("honeypot_enabled", false) {
		return false
	}
	pat := st.Setting("honeypot_paths")
	if strings.TrimSpace(pat) == "" {
		return false
	}
	honeypotMu.Lock()
	if honeypotRePat != pat {
		re, err := regexp.Compile(pat)
		if err != nil {
			re = nil
		}
		honeypotRe, honeypotRePat = re, pat
	}
	re := honeypotRe
	honeypotMu.Unlock()
	if re == nil {
		return false
	}
	return re.MatchString(decodeValue(path))
}

// honeypotCredHit 蜜饵凭据：登录表单里出现“诱饵用户名”→ 直接封禁。
func honeypotCredHit(st *Store, body []byte) string {
	if !st.SettingBool("honeypot_enabled", false) || len(body) == 0 {
		return ""
	}
	users := strings.Split(st.Setting("honeypot_users"), ",")
	if len(users) == 0 {
		return ""
	}
	lower := strings.ToLower(string(body))
	for _, u := range users {
		u = strings.ToLower(strings.TrimSpace(u))
		if u == "" {
			continue
		}
		for _, key := range []string{"username=", "user=", "uname=", "login=", "account=", "email="} {
			if strings.Contains(lower, key+u) {
				return u
			}
		}
	}
	return ""
}

// ---------------------------------------------------------------- 旁路镜像（shadow / mirror）

type mirrorState struct {
	mu      sync.Mutex
	sent    int64
	failed  int64
	blocked int64
	lastAt  float64
	recent  []map[string]any
	client  *http.Client
}

func newMirrorState() *mirrorState {
	return &mirrorState{client: &http.Client{Timeout: 6 * time.Second}, recent: []map[string]any{}}
}

func (s *Server) mirrorMaybe(r *http.Request, body []byte, ip, host string) {
	if s.mirror == nil || !s.store.SettingBool("mirror_enabled", false) {
		return
	}
	up := strings.TrimSpace(s.store.Setting("mirror_upstream"))
	if up == "" || r.Header.Get("X-ShieldWAF-Mirror") != "" {
		return
	}
	sample := s.store.SettingInt("mirror_sample", 100)
	if sample <= 0 {
		return
	}
	if sample < 100 && rand.Intn(100) >= sample {
		return
	}
	// 复制请求（异步，不阻塞真实响应）
	method := r.Method
	uri := r.URL.RequestURI()
	hdrs := r.Header.Clone()
	bodyCopy := append([]byte(nil), body...)
	target := strings.TrimRight(up, "/") + uri
	go func() {
		req, err := http.NewRequest(method, target, bytes.NewReader(bodyCopy))
		if err != nil {
			s.mirrorFail(err)
			return
		}
		for k, vs := range hdrs {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		req.Header.Set("X-ShieldWAF-Mirror", "1")
		req.Header.Set("X-ShieldWAF-Mirror-IP", ip)
		req.Header.Set("X-ShieldWAF-Mirror-Host", host)
		req.Host = r.Host
		resp, err := s.mirror.client.Do(req)
		if err != nil {
			s.mirrorFail(err)
			return
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		verdict := resp.Header.Get("X-ShieldWAF-Verdict")
		blocked := resp.StatusCode == 403 || verdict == "block"
		s.mirror.mu.Lock()
		s.mirror.sent++
		s.mirror.lastAt = float64(time.Now().Unix())
		if blocked {
			s.mirror.blocked++
		}
		s.mirror.recent = append(s.mirror.recent, map[string]any{
			"ts": time.Now().Unix(), "ip": ip, "host": host, "method": method, "uri": uri,
			"mirror_status": resp.StatusCode, "verdict": verdict, "blocked": blocked,
		})
		if len(s.mirror.recent) > 30 {
			s.mirror.recent = s.mirror.recent[len(s.mirror.recent)-30:]
		}
		s.mirror.mu.Unlock()
	}()
}

func (s *Server) mirrorFail(err error) {
	s.mirror.mu.Lock()
	s.mirror.failed++
	s.mirror.mu.Unlock()
	s.bump("mirror_failed")
}

func (s *Server) mirrorStats() map[string]any {
	s.mirror.mu.Lock()
	defer s.mirror.mu.Unlock()
	recent := append([]map[string]any(nil), s.mirror.recent...)
	return map[string]any{
		"enabled":  s.store.SettingBool("mirror_enabled", false),
		"upstream": s.store.Setting("mirror_upstream"),
		"sample":   s.store.SettingInt("mirror_sample", 100),
		"sent":     s.mirror.sent, "failed": s.mirror.failed, "blocked": s.mirror.blocked,
		"last_at": s.mirror.lastAt, "recent": recent,
	}
}

// ---------------------------------------------------------------- 多机联防（federation）

type fedState struct {
	mu       sync.Mutex
	sent     int64
	failed   int64
	received int64
	lastAt   float64
}

func newFedState() *fedState { return &fedState{} }

// federateBan 把封禁推送给对等节点（异步）。fromFederation=true 时不回推，避免环路。
func (s *Server) federateBan(ip string, minutes int, reason, by string) {
	if s.fed == nil || !s.store.SettingBool("federation_enabled", false) || !s.store.SettingBool("federation_push", true) {
		return
	}
	token := strings.TrimSpace(s.store.Setting("federation_token"))
	peers := splitList(s.store.Setting("federation_peers"))
	if token == "" || len(peers) == 0 {
		return
	}
	payload, _ := json.Marshal(map[string]any{"ip": ip, "minutes": minutes, "reason": reason, "by": by,
		"from": s.store.Setting("federation_name")})
	go func() {
		client := &http.Client{Timeout: 5 * time.Second}
		for _, peer := range peers {
			url := strings.TrimRight(peer, "/") + "/api/federation/ban"
			req, err := http.NewRequest("POST", url, bytes.NewReader(payload))
			if err != nil {
				s.fedFail()
				continue
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Federation-Token", token)
			resp, err := client.Do(req)
			if err != nil {
				s.fedFail()
				continue
			}
			io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			s.fed.mu.Lock()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				s.fed.sent++
				s.fed.lastAt = float64(time.Now().Unix())
			} else {
				s.fed.failed++
			}
			s.fed.mu.Unlock()
		}
	}()
}

func (s *Server) fedFail() {
	s.fed.mu.Lock()
	s.fed.failed++
	s.fed.mu.Unlock()
}

func (s *Server) fedStats() map[string]any {
	s.fed.mu.Lock()
	defer s.fed.mu.Unlock()
	return map[string]any{
		"enabled": s.store.SettingBool("federation_enabled", false),
		"name":    s.store.Setting("federation_name"),
		"peers":   splitList(s.store.Setting("federation_peers")),
		"push":    s.store.SettingBool("federation_push", true),
		"sent":    s.fed.sent, "failed": s.fed.failed, "received": s.fed.received, "last_at": s.fed.lastAt,
	}
}

func splitList(v string) []string {
	out := []string{}
	for _, x := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' || r == ';' }) {
		x = strings.TrimSpace(x)
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

// ---------------------------------------------------------------- 规则包在线订阅

// syncRulepack 从 rulepack_url 下载规则包，验签后导入。
func (s *Server) syncRulepack() (int, error) {
	url := strings.TrimSpace(s.store.Setting("rulepack_url"))
	if url == "" {
		return 0, fmt.Errorf("未配置 rulepack_url")
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return 0, fmt.Errorf("下载规则包失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, fmt.Errorf("下载规则包失败: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return 0, err
	}
	var pack RulePack
	if err := json.Unmarshal(data, &pack); err != nil {
		return 0, fmt.Errorf("规则包解析失败: %w", err)
	}
	var pub ed25519.PublicKey
	if strings.TrimSpace(s.cfg.RulepackPub) != "" {
		p, err := ParsePublicKey(s.cfg.RulepackPub)
		if err != nil {
			return 0, err
		}
		pub = p
	}
	n, err := s.store.ImportPack(pack, pub, s.store.SettingBool("rulepack_allow_unsigned", false))
	if err != nil {
		return 0, err
	}
	now := time.Now()
	s.lastRulepack = now
	_ = s.store.SetSetting("rulepack_last_check", fmt.Sprintf("%d", now.Unix()))
	_ = s.store.SetSetting("rulepack_last_result", fmt.Sprintf("ok: 导入 %d 条（%s v%s）", n, pack.Name, pack.Version))
	return n, nil
}

// rulepackLoop 后台轮询：rulepack_auto=1 时按间隔自动同步。
func (s *Server) rulepackLoop(stop <-chan struct{}) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if !s.store.SettingBool("rulepack_auto", false) {
				continue
			}
			url := strings.TrimSpace(s.store.Setting("rulepack_url"))
			if url == "" {
				continue
			}
			interval := time.Duration(s.store.SettingInt("rulepack_interval_minutes", 1440)) * time.Minute
			last := s.store.SettingInt("rulepack_last_check", 0)
			if last > 0 && time.Since(time.Unix(int64(last), 0)) < interval {
				continue
			}
			if n, err := s.syncRulepack(); err != nil {
				_ = s.store.SetSetting("rulepack_last_check", fmt.Sprintf("%d", time.Now().Unix()))
				_ = s.store.SetSetting("rulepack_last_result", "error: "+err.Error())
			} else {
				s.bump("rulepack_sync")
				_ = n
			}
		}
	}
}

// ---------------------------------------------------------------- 大屏数据（攻击地图）

// ScreenData 返回大屏需要的聚合数据：概览计数、小时趋势、TOP 规则/IP、最近事件、镜像/联防状态。
func (s *Server) screenData() map[string]any {
	now := float64(time.Now().Unix())
	since := now - 3600
	feed := s.store.Events(EventFilter{Limit: 40, geo: s.geo})
	return map[string]any{
		"latency":    s.latencySnapshot(time.Now()),
		"overview":   s.overview(),
		"hourly":     s.store.HourlyStats(24),
		"top_rules":  s.store.TopRules(since, 8),
		"top_ips":    s.store.TopIPs(since, 8),
		"events":     feed,
		"geo_ready":  s.geoCount() > 0,
		"mirror":     s.mirrorStats(),
		"federation": s.fedStats(),
	}
}
