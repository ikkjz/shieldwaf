package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- 假蜘蛛校验

type spiderVerdict struct {
	fake   bool
	reason string
	at     time.Time
}

// 可替换的 DNS 查询函数（测试注入用）。
var (
	lookupAddrFunc = func(ctx context.Context, ip string) ([]string, error) { return net.DefaultResolver.LookupAddr(ctx, ip) }
	lookupHostFunc = func(ctx context.Context, host string) ([]string, error) {
		return net.DefaultResolver.LookupHost(ctx, host)
	}
)

var spiderRules = []struct {
	uaToken string
	domains []string
}{
	{"googlebot", []string{"googlebot.com", "google.com"}},
	{"bingbot", []string{"search.msn.com", "microsoft.com"}},
	{"msnbot", []string{"search.msn.com"}},
	{"baiduspider", []string{"baidu.com", "baidu.jp"}},
	{"sogou", []string{"sogou.com"}},
	{"360spider", []string{"360.cn", "haosou.com", "so.com"}},
	{"haosouspider", []string{"haosou.com", "360.cn"}},
	{"yandex", []string{"yandex.ru", "yandex.net", "yandex.com"}},
	{"bytespider", []string{"bytedance.com"}},
	{"petalbot", []string{"petalbot.com", "huawei.com"}},
	{"applebot", []string{"apple.com"}},
	{"duckduckbot", []string{"duckduckgo.com"}},
	{"slurp", []string{"inktomisearch.com", "yahoo.net"}},
	{"yisouspider", []string{"yisou.com"}},
	{"sosospider", []string{"soso.com"}},
	{"exabot", []string{"exabot.com"}},
}

// spiderNameForUA 返回 UA 对应的蜘蛛名（没有则空串）。
func spiderNameForUA(ua string) (string, []string) {
	l := strings.ToLower(ua)
	for _, r := range spiderRules {
		if strings.Contains(l, r.uaToken) {
			return r.uaToken, r.domains
		}
	}
	return "", nil
}

func isSearchSpiderUA(ua string) bool {
	name, _ := spiderNameForUA(ua)
	return name != ""
}

func hostHasSuffix(host string, suffixes []string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, s := range suffixes {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

// verifySpider 反查 PTR 并做正向确认（FCrDNS）：PTR 域名必须属于该蜘蛛的官方域，且再解析回同一 IP。
func verifySpider(ip string, domains []string) (bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	names, err := lookupAddrFunc(ctx, ip)
	if err != nil || len(names) == 0 {
		return false, "无 PTR 记录"
	}
	for _, n := range names {
		if !hostHasSuffix(n, domains) {
			continue
		}
		ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
		ips, err := lookupHostFunc(ctx2, n)
		cancel2()
		if err != nil {
			continue
		}
		for _, got := range ips {
			if got == ip {
				return true, n
			}
		}
	}
	return false, "PTR 不匹配或正向解析不一致"
}

// checkFakeSpider 假蜘蛛校验：UA 自称是搜索蜘蛛但 PTR/FCrDNS 验证不通过。
func (s *Server) checkFakeSpider(w http.ResponseWriter, r *http.Request, ip, host, ua, mode string) bool {
	if !s.store.SettingBool("fake_spider_enabled", false) {
		return false
	}
	name, domains := spiderNameForUA(ua)
	if name == "" || isInternalIP(ip) {
		return false
	}
	s.spiderMu.Lock()
	v, ok := s.spiderCache[ip]
	if !ok || time.Since(v.at) > 10*time.Minute {
		verified, reason := verifySpider(ip, domains)
		v = spiderVerdict{fake: !verified, reason: reason, at: time.Now()}
		s.spiderCache[ip] = v
	}
	s.spiderMu.Unlock()
	if !v.fake {
		return false
	}
	action := strings.ToLower(strings.TrimSpace(s.store.Setting("fake_spider_action")))
	if s.hwActive() {
		action = "block"
	}
	detail := fmt.Sprintf("假蜘蛛 %s（%s）", name, v.reason)
	switch action {
	case "log", "observe":
		s.record(ip, host, r, "FAKESPIDER", "bot", "observe", 0, ua, detail)
		return false
	}
	if mode == "observe" {
		s.record(ip, host, r, "FAKESPIDER", "bot", "observe", 0, ua, detail+"（观察模式）")
		return false
	}
	if m := s.store.SettingInt("fake_spider_ban_minutes", 60); m > 0 {
		s.ban(ip, m, "假蜘蛛 "+name, "fakespider")
	}
	s.bump("blocked")
	eid := s.record(ip, host, r, "FAKESPIDER", "bot", "block", 403, ua, detail)
	s.block(w, r, 403, "FAKESPIDER", "假蜘蛛请求已拦截", eid)
	return true
}

// ---------------------------------------------------------------- 爬虫防护 / 非浏览器拦截

func isGoodBot(ua string, good []string) bool {
	l := strings.ToLower(ua)
	for _, g := range good {
		if g != "" && strings.Contains(l, strings.ToLower(g)) {
			return true
		}
	}
	return false
}

// checkCrawler 恶意爬虫 UA 列表：命中且不在好蜘蛛名单里 → 按动作处理。返回 true 表示请求已处理。
func (s *Server) checkCrawler(w http.ResponseWriter, r *http.Request, ip, host, ua, mode string) bool {
	if !s.store.SettingBool("crawler_enabled", false) {
		return false
	}
	good := splitList(s.store.Setting("crawler_good_bots"))
	if isGoodBot(ua, good) {
		return false
	}
	l := strings.ToLower(ua)
	hit := ""
	for _, bad := range splitList(s.store.Setting("crawler_ua_list")) {
		if bad != "" && strings.Contains(l, strings.ToLower(bad)) {
			hit = bad
			break
		}
	}
	if hit == "" {
		return false
	}
	action := strings.ToLower(strings.TrimSpace(s.store.Setting("crawler_action")))
	if s.hwActive() {
		action = "block"
	}
	detail := "爬虫 UA 命中: " + hit
	if mode == "observe" {
		action = "observe"
	}
	switch action {
	case "observe", "log":
		s.bump("observe")
		s.record(ip, host, r, "CRAWLER", "bot", "observe", 0, ua, detail)
		return false
	case "challenge":
		s.powChallenge(w, r, ip, host, ua, "bot", detail)
		return true
	}
	if m := s.store.SettingInt("crawler_ban_minutes", 0); m > 0 {
		s.ban(ip, m, "恶意爬虫 "+hit, "crawler")
	}
	s.bump("blocked")
	eid := s.record(ip, host, r, "CRAWLER", "bot", "block", 403, ua, detail)
	s.block(w, r, 403, "CRAWLER", "爬虫请求已拦截", eid)
	return true
}

// isBrowserUA 粗略判断是否浏览器 UA（Mozilla/ 或 Opera/）。
func isBrowserUA(ua string) bool {
	l := strings.ToLower(strings.TrimSpace(ua))
	if l == "" {
		return false
	}
	return strings.Contains(l, "mozilla/") || strings.Contains(l, "opera/") || strings.Contains(l, "gecko/") ||
		strings.Contains(l, "applewebkit") || strings.Contains(l, "chrome/") || strings.Contains(l, "safari/")
}

// checkNonBrowser 非浏览器拦截：UA 为空或不是浏览器 UA，且不在豁免名单（微信/小程序/App SDK 等）里。
func (s *Server) checkNonBrowser(w http.ResponseWriter, r *http.Request, ip, host, ua, mode string) bool {
	if !s.store.SettingBool("non_browser_enabled", false) {
		return false
	}
	paths := splitList(s.store.Setting("non_browser_paths"))
	if len(paths) > 0 {
		matched := false
		for _, p := range paths {
			if p != "" && strings.HasPrefix(r.URL.Path, p) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if isBrowserUA(ua) {
		return false
	}
	l := strings.ToLower(ua)
	for _, ex := range splitList(s.store.Setting("non_browser_exempt")) {
		if ex != "" && strings.Contains(l, strings.ToLower(ex)) {
			return false
		}
	}
	action := strings.ToLower(strings.TrimSpace(s.store.Setting("non_browser_action")))
	if s.hwActive() {
		action = "block"
	}
	if mode == "observe" {
		action = "observe"
	}
	detail := "非浏览器 UA: " + ua
	switch action {
	case "observe", "log":
		s.bump("observe")
		s.record(ip, host, r, "NONBROWSER", "bot", "observe", 0, ua, detail)
		return false
	case "challenge":
		s.powChallenge(w, r, ip, host, ua, "bot", detail)
		return true
	}
	s.bump("blocked")
	eid := s.record(ip, host, r, "NONBROWSER", "bot", "block", 403, ua, detail)
	s.block(w, r, 403, "NONBROWSER", "非浏览器请求已拦截", eid)
	return true
}

// ---------------------------------------------------------------- 等待室

type waitingRoomState struct {
	mu            sync.Mutex
	admitted      map[string]float64 // key → 通行证到期时间（unix 秒）
	lastAdmit     float64            // 上次放行时间（unix 秒）
	admittedTotal int64
	rejectedTotal int64
	activeSince   float64
}

func (wr *waitingRoomState) init() {
	wr.mu.Lock()
	if wr.admitted == nil {
		wr.admitted = map[string]float64{}
	}
	wr.mu.Unlock()
}

func (s *Server) waitingRoomActive() bool {
	if !s.store.SettingBool("waiting_room_enabled", false) {
		return false
	}
	if s.store.SettingBool("waiting_room_force", false) {
		return true
	}
	threshold := int64(s.store.SettingInt("waiting_room_inflight", 80))
	return threshold > 0 && s.inflight.Load() > threshold
}

func (s *Server) wrPassToken(ip string, until int64) string {
	key := []byte(s.adminToken)
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "wr|%s|%d", ip, until)
	return fmt.Sprintf("%d.%s", until, hex.EncodeToString(m.Sum(nil))[:24])
}

func (s *Server) wrPassValid(ip, value string) bool {
	parts := strings.SplitN(value, ".", 2)
	if len(parts) != 2 {
		return false
	}
	until, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || time.Now().Unix() > until {
		return false
	}
	expect := s.wrPassToken(ip, until)
	return hmac.Equal([]byte(expect), []byte(value))
}

// checkWaitingRoom 等待室：压力大（或手动强制）时按 admit_per_second 限速放行，
// 未放行的请求返回 503 + Retry-After 的等待页（浏览器会自动重试）。
func (s *Server) checkWaitingRoom(w http.ResponseWriter, r *http.Request, ip, host, ua string) bool {
	if !s.waitingRoomActive() {
		return false
	}
	if c, err := r.Cookie("swaf_wr"); err == nil && s.wrPassValid(ip, c.Value) {
		return false
	}
	rate := s.store.SettingFloat("waiting_room_admit_per_second", 20)
	if rate <= 0 {
		rate = 20
	}
	now := float64(time.Now().UnixNano()) / 1e9
	wr := &s.waitingRoom
	wr.mu.Lock()
	allowed := now-wr.lastAdmit >= 1.0/rate
	if allowed {
		wr.lastAdmit = now
		wr.admittedTotal++
	}
	wr.rejectedTotal++
	wr.mu.Unlock()

	if allowed {
		passMin := s.store.SettingInt("waiting_room_pass_minutes", 15)
		until := time.Now().Unix() + int64(passMin*60)
		http.SetCookie(w, &http.Cookie{Name: "swaf_wr", Value: s.wrPassToken(ip, until), Path: "/", HttpOnly: true,
			SameSite: http.SameSiteLaxMode, MaxAge: passMin * 60})
		s.record(ip, host, r, "WAITINGROOM", "waiting_room", "admit", 0, ua, "等待室放行")
		return false
	}
	s.bump("waiting_room")
	s.record(ip, host, r, "WAITINGROOM", "waiting_room", "queue", 503, ua, "等待室排队（inflight="+strconv.FormatInt(s.inflight.Load(), 10)+"）")
	retry := 3
	if rate < 1 {
		retry = int(1 / rate)
	}
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	w.Header().Set("X-ShieldWAF", "1")
	if wantsJSON(r) {
		writeJSON(w, 503, map[string]any{"ok": false, "error": "系统繁忙，请稍后重试", "retry_after": retry})
		return true
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(503)
	_, _ = io.WriteString(w, fmt.Sprintf(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta http-equiv="refresh" content="%d"><title>排队中</title></head>
<body style="font-family:system-ui;text-align:center;padding:80px 20px;color:#123">
<h2>访问人数较多，正在排队</h2><p>页面将在 %d 秒后自动重试。</p></body></html>`, retry, retry))
	return true
}

func (s *Server) waitingRoomStatus() map[string]any {
	wr := &s.waitingRoom
	wr.mu.Lock()
	defer wr.mu.Unlock()
	return map[string]any{
		"enabled":          s.store.SettingBool("waiting_room_enabled", false),
		"force":            s.store.SettingBool("waiting_room_force", false),
		"active":           s.waitingRoomActive(),
		"inflight":         s.inflight.Load(),
		"threshold":        s.store.SettingInt("waiting_room_inflight", 80),
		"admit_per_second": s.store.SettingFloat("waiting_room_admit_per_second", 20),
		"admitted_total":   wr.admittedTotal, "rejected_total": wr.rejectedTotal,
		"passes": len(wr.admitted),
	}
}
