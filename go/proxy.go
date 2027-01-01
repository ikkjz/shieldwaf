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
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

	statMu  sync.Mutex
	stats   map[string]int64
	latency latencyHistogram

	proxyHTTP  *httputil.ReverseProxy
	proxyHTTPS *httputil.ReverseProxy

	loginMu  sync.Mutex
	loginRe  *regexp.Regexp
	loginPat string

	fp           *fpMap
	mirror       *mirrorState
	fed          *fedState
	lastRulepack time.Time

	adminToken   string
	adminTokenMu sync.RWMutex

	apiRulesMu    sync.RWMutex
	apiRulesRaw   string
	apiRulesCache []APIRateRule

	behaviorSeqMu    sync.Mutex
	behaviorSeq      map[string]*behaviorSeqBucket
	behaviorSeqPath  string
	behaviorSeqDirty bool
	behaviorSeqRev   uint64

	authBodyMu         sync.Mutex
	authBodyRaw        string
	authBodyRulesCache []AuthBodyRule

	adminAuthMu sync.Mutex
	adminFails  map[string]*adminAuthFailure

	crs crsState

	shutdown func()

	// ---- v2.34 ----
	intel    *ipList
	idc      *ipList
	province *provinceDB

	waitingRoom waitingRoomState
	inflight    atomic.Int64

	sensitiveMu    sync.Mutex
	sensitiveWords []sensitiveWord
	sensitiveRaw   string

	composeMu    sync.Mutex
	composeRaw   string
	composeRules []composeRule

	spiderMu    sync.Mutex
	spiderCache map[string]spiderVerdict

	aiMu       sync.Mutex
	lastAI     map[string]any
	webshellMu sync.Mutex
	lastScan   map[string]any

	// ---- v2.35 ----
	uaBlack  blackList
	urlBlack blackList

	stackMu    sync.Mutex
	stackCache map[string]stackInfo

	patchMu    sync.RWMutex
	patches    []virtualPatch
	patchesRaw string

	crsOnline crsOnlineState

	breakerMu    sync.Mutex
	breakerUntil float64
}

func NewServer(cfg Config, st *Store) *Server {
	cfg.IntegrationMode = normalizeIntegrationMode(cfg.IntegrationMode)
	s := &Server{cfg: cfg, store: st, limit: NewRateLimiter(), pow: NewPowManager(), startT: time.Now(),
		adminFails:  map[string]*adminAuthFailure{},
		behaviorSeq: map[string]*behaviorSeqBucket{},
		stats:       map[string]int64{"requests": 0, "blocked": 0, "cc": 0, "banned": 0, "errors": 0, "observe": 0, "challenge": 0},
		certs:       newCertStore(cfg), fp: newFpMap(), mirror: newMirrorState(), fed: newFedState()}
	if cfg.GeoFile != "" {
		g := NewGeoDB()
		if _, err := g.LoadFile(cfg.GeoFile); err == nil {
			s.geo = g
		}
	}
	rateStatePath := filepath.Join(cfg.DataDir, "rate_state.json")
	s.limit.SetPersistPath(rateStatePath)
	// 损坏文件不阻断启动；下一次保存会原子覆盖。
	_ = s.limit.Load(rateStatePath)

	behaviorSeqPath := filepath.Join(cfg.DataDir, "behavior_seq_state.json")
	s.behaviorSeqPath = behaviorSeqPath
	// 损坏或过期文件不阻断启动；下一次保存会原子覆盖。
	_ = s.loadBehaviorSeqState(behaviorSeqPath)

	s.initEnhancements(cfg)

	s.proxyHTTP = s.buildProxy(false)
	s.proxyHTTPS = s.buildProxy(true)
	return s
}

// initEnhancements 初始化 v2.34 新增的增强组件（威胁情报 / IDC / 省市 / 等待室 / AI / 扫描结果）。
func (s *Server) initEnhancements(cfg Config) {
	s.intel = newIPList(filepath.Join(cfg.DataDir, "threat_intel.json"))
	s.idc = newIPList(filepath.Join(cfg.DataDir, "idc.json"))
	s.province = newProvinceDB(filepath.Join(cfg.DataDir, "province.json"))
	s.spiderCache = map[string]spiderVerdict{}
	s.waitingRoom.init()

	// v2.35
	s.uaBlack.url = false
	s.urlBlack.url = true
	s.stackCache = map[string]stackInfo{}
	s.loadPatches()
	s.loadCRSOnline()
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
	// 影子模式 / 熔断期间不封禁（只记录）。
	if s.store.SettingBool("shadow_mode", false) || s.breakerTripped() {
		return
	}
	s.store.Ban(ip, minutes, reason, by)
	s.bump("banned")
	if by != "federation" {
		s.federateBan(ip, minutes, reason, by)
	}
}

// remoteHost 从 TCP 对端地址取 IP；无法解析时原样返回。
func remoteHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

// normalizeIP 去掉 XFF/IPv6 中的方括号和空白；无法解析时返回空串。
func normalizeIP(raw string) string {
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(raw), "[]"))
	if ip == nil {
		return ""
	}
	return ip.String()
}

// ipInTrustedCIDRs 判断 IP 是否属于配置的可信代理/CDN/LB 网段。
func (c Config) ipInTrustedCIDRs(host string) bool {
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(host), "[]"))
	if ip == nil {
		return false
	}
	for _, network := range c.TrustedProxyNetworks {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// isTrustedProxyIP 判断代理链中的某个 IP 是否可跳过。
// sidecar 默认信任本机 loopback；显式配置的 CIDR 在两种集成模式下都生效。
func (s *Server) isTrustedProxyIP(ip string) bool {
	if ip == "127.0.0.1" || ip == "::1" {
		return true
	}
	return s.cfg.ipInTrustedCIDRs(ip)
}

// trustedProxy 判断当前请求是否来自可信任的直接 TCP 对端。
//
// sidecar 模式下，WAF 仅应被本机 Nginx 或显式配置的 CDN/LB 网段访问：
// 除 TrustProxy 开关外，还要求直连对端是 loopback 或命中可信 CIDR，
// 防止外部直连 WAF 伪造 X-Real-IP/X-Forwarded-For 绕过封禁。
// takeover 模式未配置 CIDR 时保持 v2.1.0 行为：显式开启 TrustProxy 后
// 采信所有直连代理头；配置 CIDR 后则只信任命中网段的直接对端。
func (s *Server) trustedProxy(r *http.Request) bool {
	if r == nil || !s.cfg.TrustProxy {
		return false
	}
	host := remoteHost(r.RemoteAddr)
	if s.cfg.IsSidecar() {
		return host == "127.0.0.1" || host == "::1" || s.cfg.ipInTrustedCIDRs(host)
	}
	if len(s.cfg.TrustedProxyNetworks) == 0 {
		return true
	}
	return s.cfg.ipInTrustedCIDRs(host)
}

// firstValidIPHeader 读取可能包含逗号链的真实 IP 头，返回第一个合法 IP。
func firstValidIPHeader(value string) string {
	for _, part := range strings.Split(value, ",") {
		if ip := normalizeIP(part); ip != "" {
			return ip
		}
	}
	return ""
}

// clientIPFromXFF 按 XFF 链从右向左校验：跳过位于可信代理 CIDR/loopback
// 中的中间代理，返回第一个不可信地址。这样攻击者在最左侧注入的假 IP
// 不会覆盖 Nginx/CDN 在右侧追加的真实客户端 IP。若整条链都属于可信
// 代理，则回退为最左侧地址；非法条目不会被当作可信客户端。
func (s *Server) clientIPFromXFF(xff string) string {
	parts := strings.Split(xff, ",")
	leftmostValid := firstValidIPHeader(xff)
	for i := len(parts) - 1; i >= 0; i-- {
		ip := normalizeIP(parts[i])
		if ip == "" {
			continue
		}
		if s.isTrustedProxyIP(ip) {
			continue
		}
		return ip
	}
	// 整条链都是可信代理时，按 XFF 约定保留最左侧原始客户端。
	return leftmostValid
}

// clientIP 取客户端 IP；默认不采信代理头（防止伪造绕过封禁）。
// 可信直连场景下优先读取 SHIELDWAF_REAL_IP_HEADER（默认 X-Real-IP），
// 为空或非法时再按 XFF 右向左校验；不可信时始终使用 TCP 直连对端。
func (s *Server) clientIP(r *http.Request) string {
	if s.trustedProxy(r) {
		if hdr := strings.TrimSpace(s.cfg.RealIPHeader); hdr != "" {
			if ip := firstValidIPHeader(r.Header.Get(hdr)); ip != "" {
				return ip
			}
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			if ip := s.clientIPFromXFF(xff); ip != "" {
				return ip
			}
		}
	}
	return remoteHost(r.RemoteAddr)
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

// isUpgradeRequest 判断是否为 Connection: Upgrade + Upgrade 头的协议升级请求
// （如 WebSocket）。这类请求不能缓冲请求体，需保留原始连接交给 ReverseProxy 升级。
func isUpgradeRequest(r *http.Request) bool {
	if r == nil || strings.TrimSpace(r.Header.Get("Upgrade")) == "" {
		return false
	}
	for _, tok := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
			return true
		}
	}
	return false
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
	if shadowOn(r) {
		if action == "block" || action == "ban" || action == "cc" || action == "challenge" {
			action = "observe"
			status = 0
		}
		if !strings.Contains(detail, "影子模式") {
			detail = detail + "（影子模式，仅记录）"
		}
	}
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
	start := time.Now()
	defer func() {
		end := time.Now()
		s.latency.observe(end, end.Sub(start))
	}()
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
	mode = s.hwEffectiveMode(mode)

	// 0.05) 影子模式 / 灰度发布 / 自动熔断：只记录不拦截（block 改为转发、事件降级为 observe、不封禁）
	if s.shadowFor(host) || s.breakerTripped() {
		r = withShadow(r)
		mode = "observe"
	}

	// 0.1) 等待室：压力大（或手动强制）时按速率放行，其余 503 + Retry-After 排队
	if s.waitingRoomActive() {
		if s.checkWaitingRoom(w, r, ip, host, ua) {
			return
		}
	}
	s.inflight.Add(1)
	defer s.inflight.Add(-1)

	// 0.2) TLS 指纹黑名单（JA3/JA4，HTTPS 连接才有）
	fp := s.fingerprintFor(r)
	if fp != nil && s.tlsFPBlocked(fp) {
		s.bump("blocked")
		eid := s.record(ip, host, r, "TLSFP", "tlsfp", "block", 403, ua, "TLS 指纹命中黑名单 ja3="+fp.JA3+" ja4="+fp.JA4)
		s.block(w, r, 403, "TLSFP", "TLS 指纹被拦截", eid)
		return
	}

	// 0.25) 假蜘蛛校验（UA 自称搜索蜘蛛 → PTR + 正向确认）
	if s.checkFakeSpider(w, r, ip, host, ua, mode) {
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

	// 0.6) 威胁情报 / 禁 IDC / 省市地域（名单命中：block 或 observe）
	if s.ipListCheck(w, r, ip, host, ua) {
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

	// 1.5) 按 API 路径/前缀的独立配额；与全局 CC 使用不同计数键，互不覆盖。
	if !s.checkAPIRateRequest(w, r) {
		return
	}

	// 1.6) 敏感路径/认证端点访问序列检测；观察模式只记录，拦截模式在请求进入源站前终止。
	if !s.checkBehaviorSequence(w, r) {
		return
	}

	// 1.7) 登录失败后访问敏感操作路径的关联检测；状态来自上游真实响应，本阶段只做请求侧关联。
	if !s.checkAuthSequence(w, r) {
		return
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

	// 2.5) 爬虫防护（恶意爬虫 UA / 好蜘蛛放行）与非浏览器拦截
	if s.checkCrawler(w, r, ip, host, ua, mode) {
		return
	}
	if s.checkNonBrowser(w, r, ip, host, ua, mode) {
		return
	}

	// 2.6) 独立 UA 黑名单 / 内置 373 条恶意 UA / 独立 URL 黑名单
	if s.checkUAList(w, r, ip, host, ua, mode) {
		return
	}
	if s.checkBadUA(w, r, ip, host, ua, mode) {
		return
	}
	if s.checkURLList(w, r, ip, host, ua, mode) {
		return
	}

	// 3) 读取请求体（有上限）
	var body []byte
	upgrade := isUpgradeRequest(r)
	if r.ContentLength > s.cfg.BodyHardLimit {
		eid := s.record(ip, host, r, "", "protocol", "block", 413, ua, fmt.Sprintf("content-length %d", r.ContentLength))
		s.block(w, r, 413, "BODY", "请求体过大", eid)
		return
	}
	// WebSocket/Upgrade 握手不能全量读取并重放 body，否则会破坏连接升级与
	// 后续双向流式转发；升级请求按空 body 做规则检查后直接交给反向代理。
	if !upgrade && r.Body != nil && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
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

	// 3.4) 登录失败关联：仅提取账号摘要供响应钩子归因，不保存明文账号。
	if s.store.SettingBool(authSeqEnabledSetting, false) && r.Method == "POST" &&
		s.loginRegexp() != nil && s.loginRegexp().MatchString(r.URL.Path) {
		if accountHash := s.authSeqAccountHashFromBody(r, body); accountHash != "" {
			r = authSeqWithAccount(r, accountHash)
		}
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

	// 3.6) 16 维度自定义规则编排（AND / OR 条件）
	if s.checkCompose(w, r, ip, host, ua, body, fp, mode) {
		return
	}

	// 3.7) 敏感词 / 违禁词
	if s.checkSensitive(w, r, ip, host, ua, body, mode) {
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

	// 4.5) OWASP CRS 第二层规则引擎（Coraza）：原生规则放行的请求再跑一遍 CRS。
	//      crs_action=observe 只记录事件；block 时拦截（站点 observe 模式下仍只记录）。
	if s.store.SettingBool("crs_enabled", false) {
		if hit := s.crsInspect(r, body, ip, host); hit != nil {
			s.bump("crs_hits")
			crsAction := strings.ToLower(strings.TrimSpace(s.store.Setting("crs_action")))
			if crsAction == crsActionBlock && mode != "observe" {
				s.bump("blocked")
				s.bump("crs_blocked")
				eid := s.record(ip, host, r, hit.RuleID, crsCategory, "block", 403, ua, hit.Name)
				s.block(w, r, 403, hit.RuleID, hit.Name, eid)
				return
			}
			s.bump("observe")
			s.record(ip, host, r, hit.RuleID, crsCategory, "observe", 0, ua, hit.Name+"（CRS 观察模式，未拦截）")
		}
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
	// 影子模式 / 灰度 / 熔断：拦截改为放行（事件已在 record 里降级为 observe）
	if shadowOn(r) {
		s.forward(w, r, false)
		return
	}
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

// upstreamScheme 决定 WAF 回源使用的协议：
//   - 显式 SHIELDWAF_UPSTREAM_SCHEME=http/https 时强制使用，忽略入站协议与 XFP；
//   - auto 时沿用旧逻辑：本连接是 TLS（takeover 终止 TLS），或可信代理通过
//     X-Forwarded-Proto=https 告知原始请求为 HTTPS（sidecar 由 Nginx 终止 TLS）。
func (s *Server) upstreamScheme(r *http.Request, useTLS bool) string {
	switch strings.ToLower(strings.TrimSpace(s.cfg.UpstreamScheme)) {
	case "http":
		return "http"
	case "https":
		return "https"
	}
	if useTLS || (r != nil && r.TLS != nil) {
		return "https"
	}
	if r != nil && s.trustedProxy(r) &&
		strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		return "https"
	}
	return "http"
}

// upstreamTarget 返回回源 scheme 与对应端口（HTTP 18080 / HTTPS 18443，可被环境变量覆盖）。
func (s *Server) upstreamTarget(r *http.Request, useTLS bool) (scheme string, port int) {
	scheme = s.upstreamScheme(r, useTLS)
	if scheme == "https" {
		return "https", s.cfg.UpHTTPSPort
	}
	return "http", s.cfg.UpHTTPPort
}

func (s *Server) buildProxy(useTLS bool) *httputil.ReverseProxy {
	cfg := s.cfg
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
			scheme, port := s.upstreamTarget(out, useTLS)
			out.URL.Scheme = scheme
			out.URL.Host = net.JoinHostPort(cfg.UpHost, strconv.Itoa(port))
			if s.trustedProxy(out) {
				// 可信代理（sidecar 回环直连，或 takeover 显式开启 TrustProxy）：
				// 保留 Nginx 传来的原始协议；缺失时才用实际回源 scheme 补齐。
				if xfp := strings.TrimSpace(out.Header.Get("X-Forwarded-Proto")); xfp != "" {
					out.Header.Set("X-Forwarded-Proto", xfp)
				} else {
					out.Header.Set("X-Forwarded-Proto", scheme)
				}
				// 保留已有 X-Forwarded-Host；没有则用原始 Host 补齐。
				if strings.TrimSpace(out.Header.Get("X-Forwarded-Host")) == "" {
					if h := strings.TrimSpace(out.Host); h != "" {
						out.Header.Set("X-Forwarded-Host", h)
					}
				}
			} else {
				out.Header.Set("X-Forwarded-Proto", scheme)
			}
			out.Header.Set("X-ShieldWAF", "1")
			// X-Forwarded-For 由 httputil.ReverseProxy 自动追加，不要手工重复写入。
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
	scheme, _ := s.upstreamTarget(r, useTLS)
	if scheme == "https" {
		s.proxyHTTPS.ServeHTTP(w, r)
		return
	}
	s.proxyHTTP.ServeHTTP(w, r)
}

// modifyResponse 做响应侧敏感信息检测（按设置启用）。
func (s *Server) modifyResponse(resp *http.Response) error {
	if resp != nil && resp.Request != nil {
		s.observeUpstreamResponse(resp.Request, resp.StatusCode)
		s.observeAPIRateResponse(resp.Request, resp.StatusCode)
		if s.authBodyInspectionEligible(resp) {
			if body, ok := readAuthResponseBody(resp); ok {
				s.observeAuthFailure(resp.Request, resp.StatusCode, body)
			} else {
				s.observeAuthFailure(resp.Request, resp.StatusCode, nil)
			}
		} else {
			s.observeAuthFailure(resp.Request, resp.StatusCode, nil)
		}
	}
	oldScanEnabled := s.store.SettingBool("resp_scan_enabled", false)
	secretScanEnabled := s.store.SettingBool(secretScanEnabledSetting, false)
	if !oldScanEnabled && !secretScanEnabled {
		return nil
	}
	if resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity" {
		return nil
	}
	ct := resp.Header.Get("Content-Type")
	if !isTextContentType(ct) {
		return nil
	}
	if resp.Body == nil || resp.ContentLength < 0 {
		return nil
	}

	oldLimit := int64(s.store.SettingInt("resp_scan_limit", 524288))
	secretHost := ""
	if resp.Request != nil {
		secretHost = hostOnly(resp.Request.Host)
	}
	secretPolicy := s.secretScanPolicyForHost(secretHost)

	maxLimit := int64(0)
	if oldScanEnabled && resp.ContentLength <= oldLimit {
		maxLimit = oldLimit
	}
	if secretPolicy.enabled && resp.ContentLength <= secretPolicy.limit {
		if secretPolicy.limit > maxLimit {
			maxLimit = secretPolicy.limit
		}
	}
	if maxLimit == 0 {
		return nil
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxLimit+1))
	resp.Body.Close()
	if err != nil {
		return nil
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	resp.ContentLength = int64(len(data))
	resp.Header.Set("Content-Length", strconv.Itoa(len(data)))

	if oldScanEnabled && int64(len(data)) <= oldLimit {
		types := parseRespTypes(s.store.Setting("resp_scan_types"))
		hits := ScanResponse(data, types)
		if len(hits) > 0 {
			action := s.store.Setting("resp_scan_action")
			if action == "" {
				action = "log"
			}
			ip := ""
			if resp.Request != nil {
				ip = s.clientIP(resp.Request)
			}
			host := hostOnly(secretHost)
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
		}
	}

	if secretPolicy.enabled && int64(len(data)) <= secretPolicy.limit {
		s.scanSecretResponse(resp, data, secretPolicy)
	}
	return nil
}

func (s *Server) scanSecretResponse(resp *http.Response, data []byte, policy secretScanPolicy) []byte {
	types := policy.types
	if len(types) == 0 {
		types = parseSecretScanTypes(defaultSecretTypes)
	}
	hits, redacted := scanSecretBody(data, types)
	if len(hits) == 0 {
		return data
	}
	action := policy.action
	if action == "" {
		action = "observe"
	}
	ip := ""
	host := ""
	if resp.Request != nil {
		ip = s.clientIP(resp.Request)
		host = hostOnly(resp.Request.Host)
	}
	detail := "响应包含疑似凭据: " + strings.Join(hits, ",") + " action=" + action + " policy=" + policy.source
	s.record(ip, host, resp.Request, secretScanRuleID, "response", action, resp.StatusCode, "", detail)
	if s.store != nil {
		s.store.RecordAudit("system", "response.secret_scan", host, detail)
	}

	if action == "block" {
		s.bump("blocked")
		msg := "<h1>451 Unavailable For Legal Reasons</h1><p>响应包含疑似凭据或私钥，已被 ShieldWAF 拦截</p>"
		resp.StatusCode = 451
		resp.Status = "451 Unavailable"
		resp.Body = io.NopCloser(strings.NewReader(msg))
		resp.ContentLength = int64(len(msg))
		resp.Header.Set("Content-Length", strconv.Itoa(len(msg)))
		resp.Header.Set("Content-Type", "text/html; charset=utf-8")
		return []byte(msg)
	}
	if action == "redact" {
		resp.Body = io.NopCloser(bytes.NewReader(redacted))
		resp.ContentLength = int64(len(redacted))
		resp.Header.Set("Content-Length", strconv.Itoa(len(redacted)))
		return redacted
	}
	return data
}
