package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Server 持有全部运行时状态：存储、限流、PoW、GeoIP、证书、统计。
type Server struct {
	cfg    Config
	store  *Store
	limit  *RateLimiter
	pow    *PowManager
	geo    *GeoDB
	certs  *certStore
	startT time.Time

	statMu sync.Mutex
	stats  map[string]int64

	proxyHTTP  *httputil.ReverseProxy
	proxyHTTPS *httputil.ReverseProxy

	loginMu  sync.Mutex
	loginRe  *regexp.Regexp
	loginPat string

	fp           *fpMap
	mirror       *mirrorState
	fed          *fedState
	lastRulepack time.Time

	adminToken string
	shutdown   func()
}

func NewServer(cfg Config, st *Store) *Server {
	s := &Server{cfg: cfg, store: st, limit: NewRateLimiter(), pow: NewPowManager(), startT: time.Now(),
		stats: map[string]int64{"requests": 0, "blocked": 0, "cc": 0, "banned": 0, "errors": 0, "observe": 0, "challenge": 0},
		certs: newCertStore(cfg), fp: newFpMap(), mirror: newMirrorState(), fed: newFedState()}
	if cfg.GeoFile != "" {
		g := NewGeoDB()
		if _, err := g.LoadFile(cfg.GeoFile); err == nil {
			s.geo = g
		}
	}
	s.proxyHTTP = s.buildProxy(false)
	s.proxyHTTPS = s.buildProxy(true)
	return s
}

func (s *Server) bump(k string) {
	s.statMu.Lock()
	s.stats[k]++
	s.statMu.Unlock()
}

func (s *Server) StatsSnapshot() map[string]int64 {
	s.statMu.Lock()
	defer s.statMu.Unlock()
	out := make(map[string]int64, len(s.stats))
	for k, v := range s.stats {
		out[k] = v
	}
	return out
}

func (s *Server) ban(ip string, minutes int, reason, by string) {
	s.store.Ban(ip, minutes, reason, by)
	s.bump("banned")
	if by != "federation" {
		s.federateBan(ip, minutes, reason, by)
	}
}

// clientIP 取客户端 IP；默认不采信 X-Forwarded-For（防止伪造绕过封禁）。
func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if first != "" {
				return first
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func hostOnly(h string) string {
	h = strings.TrimSpace(h)
	if i := strings.Index(h, ":"); i >= 0 && !strings.Contains(h, "]") {
		h = h[:i]
	}
	return strings.ToLower(h)
}

func wantsHTML(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

func wantsJSON(r *http.Request) bool {
	acc := r.Header.Get("Accept")
	return strings.Contains(acc, "application/json") && !strings.Contains(acc, "text/html")
}

const blockPageHTML = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>403 请求被拦截</title>
<style>body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh}
.box{max-width:560px;padding:36px 40px;background:#1e293b;border-radius:14px;border:1px solid #334155}
h1{margin:0 0 6px;font-size:28px}p{margin:8px 0;line-height:1.7;color:#94a3b8}
code{color:#fbbf24;font-family:ui-monospace,Consolas,monospace}.id{font-size:12px;color:#64748b;margin-top:18px}</style>
</head><body><div class="box"><h1>__STATUS__</h1>
<p>您的请求被 <strong>ShieldWAF</strong> 防火墙拦截。</p>
<p>命中规则：<code>__RULE__</code> — __NAME__</p>
<p>如为误报，请联系站点管理员在 WAF 后台按规则/路径添加白名单。</p>
<p class="id">Request ID: __EID__</p></div></body></html>`

func (s *Server) writeBlock(w http.ResponseWriter, status int, code, name, detail string, eid int64, retry int) {
	if code == "" {
		code = "BLOCKED"
	}
	if retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
	}
	w.Header().Set("X-ShieldWAF", "1")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	title := map[int]string{403: "403 Forbidden", 429: "429 Too Many Requests", 413: "413 Payload Too Large", 451: "451 Unavailable"}[status]
	if title == "" {
		title = fmt.Sprintf("%d", status)
	}
	html := strings.NewReplacer("__STATUS__", title, "__RULE__", code, "__NAME__", name, "__EID__", strconv.FormatInt(eid, 10)).Replace(blockPageHTML)
	io.WriteString(w, html)
}

// writeBlockJSON 给 API 客户端返回 JSON 拦截体。
func (s *Server) writeBlockJSON(w http.ResponseWriter, status int, code, name string, eid int64) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-ShieldWAF", "1")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"error": "blocked", "rule": code, "message": name, "request_id": eid})
}

// record 写事件并返回事件 ID。
func (s *Server) record(ip, host string, r *http.Request, ruleID, category, action string, status int, ua, detail string) int64 {
	method, path := "", ""
	if r != nil {
		method = r.Method
		path = r.URL.RequestURI()
	}
	e := s.store.AddEvent(Event{IP: ip, Host: host, Method: method, Path: path, RuleID: ruleID, Category: category,
		Action: action, Status: status, UA: ua, Detail: detail})
	return e.ID
}

func (s *Server) siteMode(host string) string {
	def := strings.TrimSpace(s.store.Setting("mode_default"))
	if def == "" {
		def = "block"
	}
	return s.store.SiteMode(host, def)
}

// ---------------------------------------------------------------- ServeHTTP（数据面主流程）

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/.swaf_challenge" {
		s.handleChallenge(w, r)
		return
	}
	s.bump("requests")
	ip := s.clientIP(r)
	host := hostOnly(r.Host)
	ua := r.Header.Get("User-Agent")

	// 0) 封禁
	if s.store.IsBanned(ip) {
		s.bump("blocked")
		eid := s.record(ip, host, r, "", "ban", "ban", 403, ua, "IP 在封禁列表")
		s.block(w, r, 403, "BANNED", "IP 已被封禁", eid)
		return
	}

	mode := s.siteMode(host)
	if mode == "off" {
		s.forward(w, r, false)
		return
	}

	// 0.2) TLS 指纹黑名单（JA3/JA4，HTTPS 连接才有）
	fp := s.fingerprintFor(r)
	if fp != nil && s.tlsFPBlocked(fp) {
		s.bump("blocked")
		eid := s.record(ip, host, r, "TLSFP", "tlsfp", "block", 403, ua, "TLS 指纹命中黑名单 ja3="+fp.JA3+" ja4="+fp.JA4)
		s.block(w, r, 403, "TLSFP", "TLS 指纹被拦截", eid)
		return
	}

	// 0.3) 蜜罐路径：直接封禁
	if honeypotPathHit(s.store, r.URL.Path) {
		minutes := s.store.SettingInt("honeypot_ban_minutes", 1440)
		s.ban(ip, minutes, "蜜罐路径 "+r.URL.Path, "honeypot")
		s.bump("blocked")
		eid := s.record(ip, host, r, "HONEYPOT", "honeypot", "ban", 403, ua, "蜜罐路径 "+r.URL.Path)
		s.block(w, r, 403, "HONEYPOT", "蜜罐路径，已封禁", eid)
		return
	}

	// 0.5) 地域拦截
	if blocked, cc := geoBlocked(s.store, s.geo, ip); blocked {
		s.bump("blocked")
		eid := s.record(ip, host, r, "GEO", "geo", "block", 403, ua, "地域拦截: "+cc)
		s.block(w, r, 403, "GEO", "该地区访问受限 ("+cc+")", eid)
		return
	}

	// 1) CC 限流（带通行证的跳过）
	if s.store.SettingBool("cc_enabled", true) {
		passOK := false
		if ck, err := r.Cookie("swaf_pass"); err == nil {
			passOK = s.pow.PassOK(ck.Value)
		}
		if !passOK {
			rate := s.store.SettingFloat("cc_rate", 20)
			burst := s.store.SettingFloat("cc_burst", 40)
			key := ip + "|" + host
			if !s.limit.Allow(key, rate, burst) {
				s.bump("cc")
				s.bump("blocked")
				violations := s.limit.Hit("cc|"+ip+"|"+host, s.store.SettingFloat("cc_window_seconds", 60))
				if violations >= s.store.SettingInt("cc_violations", 5) && s.store.SettingBool("cc_ban_enabled", true) {
					s.ban(ip, s.store.SettingInt("cc_ban_minutes", 30), fmt.Sprintf("CC 超限 %d 次", violations), "cc")
				}
				if s.store.SettingBool("pow_enabled", false) && wantsHTML(r) && (r.Method == "GET" || r.Method == "HEAD") {
					ch := s.pow.Issue(s.store.SettingInt("pow_difficulty", 12), 1000, 300)
					s.bump("challenge")
					s.record(ip, host, r, "", "cc", "challenge", 429, ua, "CC 超限，下发 PoW 挑战")
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					w.Header().Set("Retry-After", "30")
					w.Header().Set("X-ShieldWAF", "1")
					w.WriteHeader(429)
					io.WriteString(w, renderChallenge(ch))
					return
				}
				eid := s.record(ip, host, r, "", "cc", "cc", 429, ua, fmt.Sprintf("rate=%g/s burst=%g", rate, burst))
				s.block(w, r, 429, "CC", "请求过于频繁", eid)
				return
			}
		}
	}

	// 2) 登录爆破
	if r.Method == "POST" && s.store.Setting("login_paths") != "" {
		if loginRe := s.loginRegexp(); loginRe != nil && loginRe.MatchString(r.URL.Path) {
			n := s.limit.Hit("login|"+ip+"|"+host, s.store.SettingFloat("login_window", 300))
			if n > s.store.SettingInt("login_burst", 8) {
				minutes := s.store.SettingInt("login_ban_minutes", 30)
				s.ban(ip, minutes, fmt.Sprintf("登录爆破 %d 次", n), "login")
				s.bump("blocked")
				eid := s.record(ip, host, r, "", "bruteforce", "ban", 403, ua, fmt.Sprintf("POST x%d", n))
				s.block(w, r, 403, "BRUTE", "疑似登录爆破，已封禁", eid)
				return
			}
		}
	}

	// 3) 读取请求体（有上限）
	var body []byte
	if r.ContentLength > s.cfg.BodyHardLimit {
		eid := s.record(ip, host, r, "", "protocol", "block", 413, ua, fmt.Sprintf("content-length %d", r.ContentLength))
		s.block(w, r, 413, "BODY", "请求体过大", eid)
		return
	}
	if r.Body != nil && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
		data, err := io.ReadAll(io.LimitReader(r.Body, s.cfg.BodyHardLimit+1))
		r.Body.Close()
		if err != nil {
			s.bump("errors")
			http.Error(w, "400 Bad Request", 400)
			return
		}
		if int64(len(data)) > s.cfg.BodyHardLimit {
			eid := s.record(ip, host, r, "", "protocol", "block", 413, ua, "body too large")
			s.block(w, r, 413, "BODY", "请求体过大", eid)
			return
		}
		body = data
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.TransferEncoding = nil
	}

	// 3.5) 蜜饵凭据：登录请求里用了诱饵用户名 → 直接封禁
	if user := honeypotCredHit(s.store, body); user != "" {
		minutes := s.store.SettingInt("honeypot_ban_minutes", 1440)
		s.ban(ip, minutes, "蜜饵凭据 "+user, "honeypot")
		s.bump("blocked")
		eid := s.record(ip, host, r, "HONEYPOT", "honeypot", "ban", 403, ua, "蜜饵凭据 "+user)
		s.block(w, r, 403, "HONEYPOT", "蜜饵凭据，已封禁", eid)
		return
	}

	// 4) 规则引擎
	hdrs := make(map[string]string, len(r.Header))
	for k, v := range r.Header {
		hdrs[strings.ToLower(k)] = strings.Join(v, ", ")
	}
	verdict := InspectRequest(s.store, Req{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery,
		Headers: hdrs, Body: body, IP: ip, Host: host, TLS: fpText(fp)})

	if verdict.Action == "block" {
		if mode == "observe" {
			s.bump("observe")
			s.record(ip, host, r, verdict.RuleID, verdict.Category, "observe", 0, ua, verdict.Name+"（观察模式，未拦截）")
			s.mirrorMaybe(r, body, ip, host)
			s.forward(w, r, false)
			return
		}
		s.bump("blocked")
		eid := s.record(ip, host, r, verdict.RuleID, verdict.Category, "block", 403, ua, verdict.Name)
		s.block(w, r, 403, verdict.RuleID, verdict.Name, eid)
		return
	}
	if verdict.Action == "log" {
		s.record(ip, host, r, verdict.RuleID, verdict.Category, "log", 0, ua, verdict.Name)
	}
	s.mirrorMaybe(r, body, ip, host)
	s.forward(w, r, false)
}

// fingerprintFor 取本连接的 TLS 指纹（HTTP 连接返回 nil）。
func (s *Server) fingerprintFor(r *http.Request) *tlsFingerprint {
	if r.TLS == nil || s.fp == nil {
		return nil
	}
	return s.fp.get(r.RemoteAddr)
}

func fpText(fp *tlsFingerprint) string {
	if fp == nil {
		return ""
	}
	return "ja3=" + fp.JA3 + " ja4=" + fp.JA4
}

// tlsFPBlocked 检查 TLS 指纹是否命中黑名单（tls_fp_block：JA3 md5 或 JA4 前缀，逗号分隔）。
func (s *Server) tlsFPBlocked(fp *tlsFingerprint) bool {
	if !s.store.SettingBool("tls_fp_enabled", false) || fp == nil {
		return false
	}
	for _, item := range splitList(s.store.Setting("tls_fp_block")) {
		item = strings.ToLower(item)
		if strings.HasPrefix(fp.JA3, item) || strings.HasPrefix(strings.ToLower(fp.JA4), item) {
			return true
		}
	}
	return false
}

// block 统一拦截输出（HTML 或 JSON）。
func (s *Server) block(w http.ResponseWriter, r *http.Request, status int, code, name string, eid int64) {
	if wantsJSON(r) {
		s.writeBlockJSON(w, status, code, name, eid)
		return
	}
	s.writeBlock(w, status, code, name, "", eid, 0)
}

func (s *Server) handleChallenge(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	nStr := r.URL.Query().Get("n")
	n, err := strconv.ParseUint(nStr, 10, 32)
	if id == "" || err != nil {
		http.Error(w, "bad challenge", 400)
		return
	}
	passMinutes := s.store.SettingInt("pow_pass_minutes", 30)
	if !s.pow.Check(id, uint32(n), passMinutes*60) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(403)
		io.WriteString(w, `{"ok":false,"error":"verification failed"}`)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "swaf_pass", Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: passMinutes * 60})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	io.WriteString(w, `{"ok":true}`)
}

// loginRegexp 编译并缓存 login_paths 正则。
func (s *Server) loginRegexp() *regexp.Regexp {
	pat := s.store.Setting("login_paths")
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.loginPat == pat && s.loginRe != nil {
		return s.loginRe
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		re = nil
	}
	s.loginRe, s.loginPat = re, pat
	return re
}

// ---------------------------------------------------------------- 反向代理

func (s *Server) buildProxy(useTLS bool) *httputil.ReverseProxy {
	cfg := s.cfg
	port := cfg.UpHTTPPort
	scheme := "http"
	if useTLS {
		port = cfg.UpHTTPSPort
		scheme = "https"
	}
	tr := &http.Transport{
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: cfg.UpstreamTimeout,
		DisableCompression:    true,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	}
	return &httputil.ReverseProxy{
		Transport: tr,
		Director: func(out *http.Request) {
			out.URL.Scheme = scheme
			out.URL.Host = net.JoinHostPort(cfg.UpHost, strconv.Itoa(port))
			out.Header.Set("X-Forwarded-Proto", scheme)
			out.Header.Set("X-ShieldWAF", "1")
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s.bump("errors")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(502)
			io.WriteString(w, "<h1>502 Bad Gateway</h1><p>ShieldWAF 无法连接上游 Nginx</p>")
		},
		ModifyResponse: s.modifyResponse,
	}
}

func (s *Server) forward(w http.ResponseWriter, r *http.Request, useTLS bool) {
	if useTLS || r.TLS != nil {
		s.proxyHTTPS.ServeHTTP(w, r)
		return
	}
	s.proxyHTTP.ServeHTTP(w, r)
}

// modifyResponse 做响应侧敏感信息检测（按设置启用）。
func (s *Server) modifyResponse(resp *http.Response) error {
	if !s.store.SettingBool("resp_scan_enabled", false) {
		return nil
	}
	if resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity" {
		return nil
	}
	ct := resp.Header.Get("Content-Type")
	if !isTextContentType(ct) {
		return nil
	}
	limit := int64(s.store.SettingInt("resp_scan_limit", 524288))
	if resp.ContentLength < 0 || resp.ContentLength > limit || resp.Body == nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	resp.Body.Close()
	if err != nil {
		return nil
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	resp.ContentLength = int64(len(data))
	resp.Header.Set("Content-Length", strconv.Itoa(len(data)))

	types := parseRespTypes(s.store.Setting("resp_scan_types"))
	hits := ScanResponse(data, types)
	if len(hits) == 0 {
		return nil
	}
	action := s.store.Setting("resp_scan_action")
	if action == "" {
		action = "log"
	}
	ip := ""
	if resp.Request != nil {
		ip = s.clientIP(resp.Request)
	}
	host := ""
	if resp.Request != nil {
		host = hostOnly(resp.Request.Host)
	}
	detail := "响应包含敏感信息: " + strings.Join(hits, ",")
	if action == "block" {
		s.bump("blocked")
		s.record(ip, host, resp.Request, "RESP-LEAK", "response", "block", 451, "", detail)
		msg := "<h1>451 Unavailable For Legal Reasons</h1><p>响应包含敏感信息，已被 ShieldWAF 拦截</p>"
		resp.StatusCode = 451
		resp.Status = "451 Unavailable"
		resp.Body = io.NopCloser(strings.NewReader(msg))
		resp.ContentLength = int64(len(msg))
		resp.Header.Set("Content-Length", strconv.Itoa(len(msg)))
		resp.Header.Set("Content-Type", "text/html; charset=utf-8")
		return nil
	}
	s.record(ip, host, resp.Request, "RESP-LEAK", "response", "log", resp.StatusCode, "", detail)
	return nil
}
