package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type v234Env struct {
	t         *testing.T
	app       *App
	httpBase  string
	adminBase string
	token     string
	client    *http.Client
	dir       string
}

func setupV234(t *testing.T) *v234Env {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "UPSTREAM %s %s", r.Method, r.URL.RequestURI())
	}))
	t.Cleanup(up.Close)
	u := mustParseURL(t, up.URL)

	dir := t.TempDir()
	vh := filepath.Join(dir, "vhosts")
	_ = os.MkdirAll(vh, 0o755)
	writeFile(t, filepath.Join(vh, "a.test.conf"), "server {\n    listen 80;\n    server_name a.test;\n    root "+dir+";\n}\n")

	cfg := Config{
		Home: dir, DataDir: filepath.Join(dir, "data"), TokenFile: filepath.Join(dir, "data", "token"),
		PIDFile: filepath.Join(dir, "data", "pid"), VhostDir: vh,
		HTTPPort: 0, HTTPSPort: 0, EnableHTTPS: false,
		UpHost: u.Hostname(), UpHTTPPort: portNum(t, u), UpHTTPSPort: 0,
		AdminHost: "127.0.0.1", AdminPort: 0,
		BodyInspectLimit: 128 * 1024, BodyHardLimit: 16 * 1024 * 1024, UpstreamTimeout: 10 * time.Second,
		CertRefresh: time.Hour,
	}
	app, err := StartApp(cfg)
	if err != nil {
		t.Fatalf("StartApp: %v", err)
	}
	t.Cleanup(app.Stop)
	tb, _ := os.ReadFile(cfg.TokenFile)
	env := &v234Env{t: t, app: app, dir: dir, token: strings.TrimSpace(string(tb)),
		httpBase:  fmt.Sprintf("http://127.0.0.1:%d", app.httpPortActual),
		adminBase: fmt.Sprintf("http://127.0.0.1:%d", app.adminPortActual)}
	env.client = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return env
}

func (e *v234Env) do(method, path, host string, hdrs map[string]string, body string) (int, string) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.httpBase+path, strings.NewReader(body))
	req.Host = host
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

func (e *v234Env) admin(method, path string, payload map[string]any) (int, map[string]any) {
	e.t.Helper()
	var rdr io.Reader
	if payload != nil {
		b, _ := json.Marshal(payload)
		rdr = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.adminBase+path, rdr)
	req.Header.Set("X-Waf-Token", e.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatalf("admin %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(data, &out)
	return resp.StatusCode, out
}

func (e *v234Env) setSetting(k, v string) {
	e.t.Helper()
	if err := e.app.srv.store.SetSetting(k, v); err != nil {
		e.t.Fatalf("SetSetting(%s): %v", k, err)
	}
}

// ---------------------------------------------------------------- 监控

func TestV234MetricsAndLatencySeries(t *testing.T) {
	env := setupV234(t)
	st, _ := env.do("GET", "/hello", "a.test", nil, "")
	if st != 200 {
		t.Fatalf("良性请求应 200: %d", st)
	}
	// /metrics 不需要 token
	resp, err := env.client.Get(env.adminBase + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	text := string(body)
	if resp.StatusCode != 200 || !strings.Contains(text, "shieldwaf_build_info") ||
		!strings.Contains(text, "shieldwaf_requests_total") || !strings.Contains(text, "shieldwaf_latency_ms") {
		t.Fatalf("/metrics 输出不对: %d %.200s", resp.StatusCode, text)
	}
	if !strings.Contains(text, `shieldwaf_requests_total{kind="requests"}`) {
		t.Fatalf("/metrics 缺请求计数: %.300s", text)
	}
	// 24h 曲线
	code, res := env.admin("GET", "/api/latency/series?minutes=60", nil)
	if code != 200 {
		t.Fatalf("/api/latency/series: %d", code)
	}
	pts, _ := res["points"].([]any)
	if len(pts) != 60 {
		t.Fatalf("应返回 60 个分钟点，实际 %d", len(pts))
	}
	// 最后一分钟应有样本
	last, _ := pts[len(pts)-1].(map[string]any)
	if last == nil || last["count"].(float64) < 1 {
		t.Fatalf("最后一分钟应有样本: %v", last)
	}
}

// ---------------------------------------------------------------- 威胁情报 / IDC / 省市

func TestV234ThreatIntelIDCProvince(t *testing.T) {
	env := setupV234(t)
	s := env.app.srv

	// 威胁情报导入 + 命中拦截
	code, res := env.admin("POST", "/api/threat-intel/import", map[string]any{"text": "# 测试\n203.0.113.0/24 恶意扫描\n198.51.100.7 bad-ip\n"})
	if code != 200 || res["added"].(float64) != 2 {
		t.Fatalf("导入失败: %d %v", code, res)
	}
	if hit, _ := s.intel.contains("203.0.113.9"); !hit {
		t.Fatalf("CIDR 应命中 203.0.113.9")
	}
	if hit, _ := s.intel.contains("8.8.8.8"); hit {
		t.Fatalf("8.8.8.8 不应命中")
	}
	env.setSetting("threat_intel_enabled", "1")
	env.setSetting("threat_intel_action", "block")
	rr := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/x", nil)
	if !s.ipListCheck(rr, req, "203.0.113.9", "a.test", "Mozilla/5.0") || rr.Code != 403 {
		t.Fatalf("威胁情报命中应 403，实际 %d", rr.Code)
	}
	// observe 模式只记录不拦
	env.setSetting("threat_intel_action", "observe")
	rr = httptest.NewRecorder()
	if s.ipListCheck(rr, req, "203.0.113.9", "a.test", "Mozilla/5.0") {
		t.Fatalf("observe 模式不应拦截")
	}
	env.setSetting("threat_intel_action", "block")

	// 远程同步（本地 httptest 提供纯文本列表）
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "192.0.2.0/24\n# comment\n192.0.2.55\n")
	}))
	defer feed.Close()
	env.setSetting("threat_intel_urls", feed.URL)
	code, res = env.admin("POST", "/api/threat-intel/sync", map[string]any{})
	if code != 200 || res["added"].(float64) < 1 {
		t.Fatalf("同步失败: %d %v", code, res)
	}
	if hit, _ := s.intel.contains("192.0.2.200"); !hit {
		t.Fatalf("同步后应命中 192.0.2.200")
	}

	// IDC 同步：AWS ip-ranges.json 格式
	awsFeed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"prefixes":[{"ip_prefix":"52.94.0.0/16","service":"EC2"},{"ip_prefix":"13.32.0.0/15"}]}`)
	}))
	defer awsFeed.Close()
	env.setSetting("idc_urls", awsFeed.URL)
	code, res = env.admin("POST", "/api/idc/sync", map[string]any{})
	if code != 200 || res["count"].(float64) != 2 {
		t.Fatalf("IDC 同步失败: %d %v", code, res)
	}
	env.setSetting("idc_enabled", "1")
	env.setSetting("idc_action", "block")
	rr = httptest.NewRecorder()
	if !s.ipListCheck(rr, req, "52.94.1.2", "a.test", "Mozilla/5.0") || rr.Code != 403 {
		t.Fatalf("IDC 命中应 403，实际 %d", rr.Code)
	}

	// 省市：加载数据文件 + block 模式
	pf := filepath.Join(env.dir, "province.txt")
	writeFile(t, pf, "# CIDR\t省\t市\n203.0.113.0/24\t广东\t深圳\n198.51.100.0/24 北京 海淀\n")
	env.setSetting("province_file", pf)
	code, res = env.admin("POST", "/api/province/reload", map[string]any{})
	if code != 200 || res["count"].(float64) != 2 {
		t.Fatalf("省市加载失败: %d %v", code, res)
	}
	env.setSetting("province_enabled", "1")
	env.setSetting("province_mode", "block")
	env.setSetting("province_list", "广东")
	if blocked, label := s.provinceBlocked("203.0.113.9"); !blocked || !strings.Contains(label, "广东") {
		t.Fatalf("广东应被拦截: %v %s", blocked, label)
	}
	if blocked, _ := s.provinceBlocked("198.51.100.5"); blocked {
		t.Fatalf("北京不应被拦截")
	}
	// allow 模式：只放行北京
	env.setSetting("province_mode", "allow")
	env.setSetting("province_list", "北京")
	if blocked, _ := s.provinceBlocked("203.0.113.9"); !blocked {
		t.Fatalf("allow 模式：广东应被拦")
	}
	if blocked, _ := s.provinceBlocked("198.51.100.5"); blocked {
		t.Fatalf("allow 模式：北京应放行")
	}
	// 未知 IP 放行
	if blocked, _ := s.provinceBlocked("8.8.8.8"); blocked {
		t.Fatalf("无省市数据的 IP 应放行")
	}
}

// ---------------------------------------------------------------- 敏感词

func TestV234SensitiveWords(t *testing.T) {
	env := setupV234(t)
	env.setSetting("sensitive_enabled", "1")
	env.setSetting("sensitive_action", "block")
	env.setSetting("sensitive_words", "违禁词A=政治\n敏感词B")
	env.setSetting("sensitive_scope", "url,body")

	st, body := env.do("POST", "/comment", "a.test", nil, "这里有违禁词A 出现")
	if st != 403 || !strings.Contains(body, "SENSITIVE") {
		t.Fatalf("敏感词应拦截: %d %.100s", st, body)
	}
	st, _ = env.do("POST", "/comment", "a.test", nil, "正常评论内容")
	if st != 200 {
		t.Fatalf("正常内容应放行: %d", st)
	}
	// 观察模式不拦
	env.setSetting("sensitive_action", "observe")
	st, _ = env.do("POST", "/comment", "a.test", nil, "这里有违禁词A 出现")
	if st != 200 {
		t.Fatalf("observe 模式应放行: %d", st)
	}
	// 测试接口
	code, res := env.admin("POST", "/api/sensitive/test", map[string]any{"text": "包含敏感词B和违禁词A"})
	if code != 200 || res["count"].(float64) != 2 {
		t.Fatalf("敏感词测试接口: %d %v", code, res)
	}
}

// ---------------------------------------------------------------- 16 维度编排

func TestV234ComposeRules(t *testing.T) {
	env := setupV234(t)
	// 维度与操作符齐全
	if len(composeDims) != 16 {
		t.Fatalf("应有 16 个维度，实际 %d", len(composeDims))
	}
	// 非法维度被拒
	bad := composeRule{ID: "C1", Name: "bad", Enabled: true, Logic: "and", Action: "block",
		Conditions: []composeCond{{Dim: "nope", Op: "eq", Value: "x"}}}
	if err := validateComposeRule(bad); err == nil {
		t.Fatalf("非法维度应报错")
	}
	// 非法正则在保存时被拒
	code, res := env.admin("POST", "/api/compose-rules/save", map[string]any{"items": []any{
		map[string]any{"id": "C1", "name": "bad regex", "enabled": true, "logic": "and", "action": "block",
			"conditions": []any{map[string]any{"dim": "path", "op": "regex", "value": "("}}},
	}})
	if code != 400 {
		t.Fatalf("非法正则应 400: %d %v", code, res)
	}
	// 保存 AND 规则：path 前缀 + method
	code, res = env.admin("POST", "/api/compose-rules/save", map[string]any{"items": []any{
		map[string]any{"id": "C1", "name": "禁后台", "enabled": true, "logic": "and", "action": "block", "status": 403,
			"message": "编排拦截",
			"conditions": []any{
				map[string]any{"dim": "path", "op": "prefix", "value": "/secret-admin"},
				map[string]any{"dim": "method", "op": "in", "value": "GET,POST"},
			}},
	}})
	if code != 200 || res["count"].(float64) != 1 {
		t.Fatalf("保存编排规则失败: %d %v", code, res)
	}
	st, body := env.do("GET", "/secret-admin/x", "a.test", nil, "")
	if st != 403 || !strings.Contains(body, "COMPOSE:C1") {
		t.Fatalf("编排规则应拦截: %d %.120s", st, body)
	}
	st, _ = env.do("PUT", "/secret-admin/x", "a.test", nil, "")
	if st == 403 {
		t.Fatalf("method 不在 in 列表里不应命中")
	}
	// 直接测条件匹配：OR 逻辑、cidr、time、header.x、between
	req, _ := http.NewRequest("GET", "/x", nil)
	req.Header.Set("X-Debug", "1")
	ctx := &composeCtx{s: env.app.srv, r: req, ip: "203.0.113.5", host: "a.test", ua: "Mozilla/5.0", now: time.Date(2027, 1, 1, 23, 0, 0, 0, time.Local)}
	orRule := &composeRule{ID: "C2", Name: "or", Enabled: true, Logic: "or", Action: "block", Conditions: []composeCond{
		{Dim: "ip", Op: "cidr", Value: "203.0.113.0/24"},
		{Dim: "header.x-debug", Op: "eq", Value: "nope"},
	}}
	if !composeRuleMatches(orRule, ctx) {
		t.Fatalf("OR 规则应命中（ip cidr）")
	}
	timeRule := &composeRule{ID: "C3", Name: "night", Enabled: true, Logic: "and", Action: "block", Conditions: []composeCond{
		{Dim: "time", Op: "between", Value: "22-6"},
	}}
	if !composeRuleMatches(timeRule, ctx) {
		t.Fatalf("time between 22-6 应命中 23 点")
	}
	ctx.now = time.Date(2027, 1, 1, 12, 0, 0, 0, time.Local)
	if composeRuleMatches(timeRule, ctx) {
		t.Fatalf("time between 22-6 不应命中 12 点")
	}
	// 测试接口
	code, res = env.admin("POST", "/api/compose-rules/test", map[string]any{
		"rule": map[string]any{"id": "T", "name": "t", "enabled": true, "logic": "and", "action": "block",
			"conditions": []any{map[string]any{"dim": "path", "op": "prefix", "value": "/secret-admin"}}},
		"sample": map[string]any{"method": "GET", "path": "/secret-admin/1"},
	})
	if code != 200 || res["matched"] != true {
		t.Fatalf("编排测试接口: %d %v", code, res)
	}
	// 删除规则（保存空列表）
	code, _ = env.admin("POST", "/api/compose-rules/save", map[string]any{"items": []any{}})
	if code != 200 {
		t.Fatalf("清空编排规则失败: %d", code)
	}
	st, _ = env.do("GET", "/secret-admin/x", "a.test", nil, "")
	if st != 200 {
		t.Fatalf("删除规则后应放行: %d", st)
	}
}

// ---------------------------------------------------------------- 假蜘蛛 / 爬虫 / 非浏览器

func TestV234Bots(t *testing.T) {
	env := setupV234(t)
	s := env.app.srv

	// 假蜘蛛：PTR 指向 googlebot 域且正向解析一致 → 真
	origAddr, origHost := lookupAddrFunc, lookupHostFunc
	defer func() { lookupAddrFunc, lookupHostFunc = origAddr, origHost }()
	lookupAddrFunc = func(ctx context.Context, ip string) ([]string, error) {
		return []string{"crawl-203-0-113-7.googlebot.com."}, nil
	}
	lookupHostFunc = func(ctx context.Context, host string) ([]string, error) {
		return []string{"203.0.113.7"}, nil
	}
	domains := []string{"googlebot.com", "google.com"}
	if ok, _ := verifySpider("203.0.113.7", domains); !ok {
		t.Fatalf("正向确认一致的 PTR 应通过")
	}
	// PTR 域名不在官方域 → 假
	lookupAddrFunc = func(ctx context.Context, ip string) ([]string, error) { return []string{"spider.evil.example."}, nil }
	if ok, _ := verifySpider("203.0.113.8", domains); ok {
		t.Fatalf("非官方域 PTR 应判为假蜘蛛")
	}
	// PTR 域名正确但正向解析不一致 → 假
	lookupAddrFunc = func(ctx context.Context, ip string) ([]string, error) {
		return []string{"crawl-1.googlebot.com."}, nil
	}
	lookupHostFunc = func(ctx context.Context, host string) ([]string, error) { return []string{"198.51.100.1"}, nil }
	if ok, _ := verifySpider("203.0.113.9", domains); ok {
		t.Fatalf("正向解析不一致应判为假蜘蛛")
	}
	// 拦截
	env.setSetting("fake_spider_enabled", "1")
	env.setSetting("fake_spider_action", "block")
	env.setSetting("fake_spider_ban_minutes", "0")
	s.spiderCache = map[string]spiderVerdict{}
	rr := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/", nil)
	if !s.checkFakeSpider(rr, req, "203.0.113.9", "a.test", "Mozilla/5.0 (compatible; Googlebot/2.1)", "block") || rr.Code != 403 {
		t.Fatalf("假蜘蛛应被拦截: %d", rr.Code)
	}
	// 真实蜘蛛放行
	lookupAddrFunc = func(ctx context.Context, ip string) ([]string, error) {
		return []string{"crawl-1.googlebot.com."}, nil
	}
	lookupHostFunc = func(ctx context.Context, host string) ([]string, error) { return []string{"203.0.113.7"}, nil }
	s.spiderCache = map[string]spiderVerdict{}
	rr = httptest.NewRecorder()
	if s.checkFakeSpider(rr, req, "203.0.113.7", "a.test", "Googlebot/2.1", "block") {
		t.Fatalf("真实蜘蛛不应被拦截")
	}
	env.setSetting("fake_spider_enabled", "0")

	// 爬虫：恶意 UA 拦截，好蜘蛛放行
	env.setSetting("crawler_enabled", "1")
	env.setSetting("crawler_action", "block")
	rr = httptest.NewRecorder()
	if !s.checkCrawler(rr, req, "203.0.113.20", "a.test", "python-requests/2.31", "block") || rr.Code != 403 {
		t.Fatalf("恶意爬虫 UA 应被拦截: %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	if s.checkCrawler(rr, req, "203.0.113.21", "a.test", "Mozilla/5.0 (compatible; Baiduspider/2.0)", "block") {
		t.Fatalf("好蜘蛛不应被拦截")
	}
	env.setSetting("crawler_enabled", "0")

	// 非浏览器拦截
	env.setSetting("non_browser_enabled", "1")
	env.setSetting("non_browser_action", "block")
	rr = httptest.NewRecorder()
	if !s.checkNonBrowser(rr, req, "203.0.113.30", "a.test", "curl/8.0", "block") || rr.Code != 403 {
		t.Fatalf("curl UA 应被拦截: %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	if s.checkNonBrowser(rr, req, "203.0.113.31", "a.test", "Mozilla/5.0 (X11; Linux)", "block") {
		t.Fatalf("浏览器 UA 不应被拦截")
	}
	rr = httptest.NewRecorder()
	if s.checkNonBrowser(rr, req, "203.0.113.32", "a.test", "Mozilla/5.0 MicroMessenger/8.0", "block") {
		t.Fatalf("豁免 UA（微信）不应被拦截")
	}
	env.setSetting("non_browser_enabled", "0")
}

// ---------------------------------------------------------------- 等待室

func TestV234WaitingRoom(t *testing.T) {
	env := setupV234(t)
	env.setSetting("waiting_room_enabled", "1")
	env.setSetting("waiting_room_force", "1")
	env.setSetting("waiting_room_admit_per_second", "0.0001")
	env.setSetting("waiting_room_pass_minutes", "5")

	// 第一个请求被放行并拿到通行证
	req, _ := http.NewRequest("GET", env.httpBase+"/hello", nil)
	req.Host = "a.test"
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("第一个请求应被放行: %d", resp.StatusCode)
	}
	pass := ""
	for _, c := range resp.Cookies() {
		if c.Name == "swaf_wr" {
			pass = c.Value
		}
	}
	if pass == "" {
		t.Fatalf("应下发 swaf_wr 通行证 Cookie")
	}
	// 第二个请求（无通行证）→ 503 + Retry-After
	req2, _ := http.NewRequest("GET", env.httpBase+"/hello", nil)
	req2.Host = "a.test"
	req2.Header.Set("User-Agent", "Mozilla/5.0")
	resp2, err := env.client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != 503 || resp2.Header.Get("Retry-After") == "" || !strings.Contains(string(body2), "排队") {
		t.Fatalf("应进入等待室 503: %d %.100s", resp2.StatusCode, body2)
	}
	// 带通行证 → 放行
	req3, _ := http.NewRequest("GET", env.httpBase+"/hello", nil)
	req3.Host = "a.test"
	req3.Header.Set("User-Agent", "Mozilla/5.0")
	req3.AddCookie(&http.Cookie{Name: "swaf_wr", Value: pass})
	resp3, err := env.client.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != 200 {
		t.Fatalf("带通行证应放行: %d", resp3.StatusCode)
	}
	// 伪造通行证 → 仍 503
	req4, _ := http.NewRequest("GET", env.httpBase+"/hello", nil)
	req4.Host = "a.test"
	req4.Header.Set("User-Agent", "Mozilla/5.0")
	req4.AddCookie(&http.Cookie{Name: "swaf_wr", Value: "9999999999.deadbeef"})
	resp4, err := env.client.Do(req4)
	if err != nil {
		t.Fatal(err)
	}
	resp4.Body.Close()
	if resp4.StatusCode != 503 {
		t.Fatalf("伪造通行证应仍排队: %d", resp4.StatusCode)
	}
	// 关闭后恢复
	env.setSetting("waiting_room_force", "0")
	env.setSetting("waiting_room_enabled", "0")
	st, _ := env.do("GET", "/hello", "a.test", nil, "")
	if st != 200 {
		t.Fatalf("关闭等待室后应恢复: %d", st)
	}
}

// ---------------------------------------------------------------- 护网模式

func TestV234HWMode(t *testing.T) {
	env := setupV234(t)
	s := env.app.srv
	if s.hwActive() {
		t.Fatalf("默认不应处于护网模式")
	}
	// 站点 observe 模式：护网开启后升级为 block
	code, res := env.admin("POST", "/api/sites/mode", map[string]any{"host": "a.test", "mode": "observe"})
	if code != 200 {
		t.Fatalf("设置站点 observe 失败: %d %v", code, res)
	}
	if s.hwEffectiveMode("observe") != "observe" {
		t.Fatalf("未开启护网时 observe 应保持")
	}
	code, res = env.admin("POST", "/api/hw/enable", map[string]any{"minutes": 30})
	if code != 200 || res["active"] != true {
		t.Fatalf("开启护网失败: %d %v", code, res)
	}
	if s.hwEffectiveMode("observe") != "block" {
		t.Fatalf("护网模式下 observe 应升级为 block")
	}
	// 观察模式的站点在护网期间：攻击请求应被拦截
	env.setSetting("hw_enabled", "1")
	st, body := env.do("GET", "/item?id=1%20union%20select%201,2,3", "a.test", nil, "")
	if st != 403 {
		t.Fatalf("护网模式下 observe 站点应拦截: %d %.80s", st, body)
	}
	code, res = env.admin("POST", "/api/hw/disable", map[string]any{})
	if code != 200 || res["active"] != false {
		t.Fatalf("关闭护网失败: %d %v", code, res)
	}
	if s.hwActive() {
		t.Fatalf("关闭后不应处于护网模式")
	}
}

// ---------------------------------------------------------------- 木马查杀

func TestV234WebshellScan(t *testing.T) {
	env := setupV234(t)
	site := filepath.Join(env.dir, "site")
	_ = os.MkdirAll(filepath.Join(site, "uploads"), 0o755)
	writeFile(t, filepath.Join(site, "index.php"), "<?php echo 'hello world';\n")
	writeFile(t, filepath.Join(site, "uploads", "shell.php"), "<?php\n// normal comment\n@eval($_POST['cmd']);\n")
	writeFile(t, filepath.Join(site, "uploads", "x.jpg"), "not a php file")

	code, res := env.admin("POST", "/api/webshell/scan", map[string]any{"path": site})
	if code != 200 {
		t.Fatalf("扫描失败: %d %v", code, res)
	}
	findings, _ := res["findings"].([]any)
	if len(findings) == 0 {
		t.Fatalf("应至少发现 1 个可疑文件: %v", res)
	}
	found := false
	for _, f := range findings {
		m := f.(map[string]any)
		if strings.HasSuffix(m["path"].(string), "shell.php") && m["rule"] == "WS-PHP-004" {
			found = true
		}
	}
	if !found {
		t.Fatalf("应命中 WS-PHP-004（一句话木马）: %v", findings)
	}
	// 隔离
	code, res = env.admin("POST", "/api/webshell/quarantine", map[string]any{"path": filepath.Join(site, "uploads", "shell.php")})
	if code != 200 {
		t.Fatalf("隔离失败: %d %v", code, res)
	}
	if _, err := os.Stat(filepath.Join(site, "uploads", "shell.php")); err == nil {
		t.Fatalf("隔离后原文件应不存在")
	}
	// 最近一次扫描结果可查
	code, res = env.admin("GET", "/api/webshell/last", nil)
	if code != 200 || res["report"] == nil {
		t.Fatalf("/api/webshell/last 应有报告: %d", code)
	}
}

// ---------------------------------------------------------------- 配置导出 / 导入

func TestV234ConfigExportImport(t *testing.T) {
	env := setupV234(t)
	env.setSetting("mode_default", "observe")
	env.setSetting("hw_enabled", "0")
	code, res := env.admin("POST", "/api/config/export", map[string]any{})
	if code != 200 {
		t.Fatalf("导出失败: %d %v", code, res)
	}
	exp, ok := res["export"].(map[string]any)
	if !ok || exp["schema"] != "shieldwaf-config/1" {
		t.Fatalf("导出结构不对: %v", res)
	}
	settings, _ := exp["settings"].(map[string]any)
	if settings["mode_default"] != "observe" {
		t.Fatalf("导出应包含 mode_default=observe: %v", settings["mode_default"])
	}
	if _, has := settings["hw_enabled"]; has {
		t.Fatalf("导出不应包含运行期状态 hw_enabled")
	}
	// 改掉设置后导入恢复
	env.setSetting("mode_default", "block")
	code, res = env.admin("POST", "/api/config/import", map[string]any{"data": exp, "mode": "merge"})
	if code != 200 {
		t.Fatalf("导入失败: %d %v", code, res)
	}
	if env.app.srv.store.Setting("mode_default") != "observe" {
		t.Fatalf("导入后 mode_default 应恢复为 observe")
	}
	// 非法 schema 拒绝
	code, _ = env.admin("POST", "/api/config/import", map[string]any{"data": map[string]any{"schema": "other/1"}})
	if code != 400 {
		t.Fatalf("非法 schema 应 400: %d", code)
	}
}

// ---------------------------------------------------------------- AI 研判 / 商业支持 / 诊断包

func TestV234AISummarizeAndSupport(t *testing.T) {
	env := setupV234(t)
	s := env.app.srv
	// 制造一些事件
	env.do("GET", "/item?id=1%20union%20select%201,2,3", "a.test", nil, "")
	env.do("GET", "/x?q=<script>alert(1)</script>", "a.test", nil, "")

	// 未配置 → 本地规则研判
	res := s.aiSummarize(24)
	if res["source"] != "heuristic" || !strings.Contains(res["summary"].(string), "拦截") {
		t.Fatalf("应使用本地规则研判: %v", res["summary"])
	}
	// 配置假 LLM 服务 → source=llm
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			http.Error(w, "bad", 400)
			return
		}
		fmt.Fprint(w, `{"choices":[{"message":{"content":"风险等级：中。主要攻击为 SQL 注入，建议封禁来源 IP。"}}]}`)
	}))
	defer llm.Close()
	env.setSetting("ai_enabled", "1")
	env.setSetting("ai_api_base", llm.URL)
	env.setSetting("ai_api_key", "test-key")
	res = s.aiSummarize(24)
	if res["source"] != "llm" || !strings.Contains(res["summary"].(string), "风险等级") {
		t.Fatalf("应调用模型: %v", res)
	}
	// 状态接口
	code, status := env.admin("GET", "/api/ai/status", nil)
	if code != 200 || status["configured"] != true {
		t.Fatalf("AI 状态接口: %d %v", code, status)
	}
	// 支持信息
	code, sup := env.admin("GET", "/api/support", nil)
	if code != 200 || sup["plan"] != "community" {
		t.Fatalf("支持信息: %d %v", code, sup)
	}
	// 诊断包
	code, b := env.admin("POST", "/api/support/bundle", map[string]any{})
	if code != 200 || b["file"] == "" {
		t.Fatalf("生成诊断包失败: %d %v", code, b)
	}
	if _, err := os.Stat(filepath.Join(env.app.srv.cfg.DataDir, "support", b["file"].(string))); err != nil {
		t.Fatalf("诊断包文件不存在: %v", err)
	}
}

// ---------------------------------------------------------------- CMS 专属规则

func TestV234CMSRules(t *testing.T) {
	env := setupV234(t)
	cases := []struct {
		path, cookie, body, ua string
		want                   bool
	}{
		{path: "/wp-admin/load-scripts.php?c=1&load[]=jquery", want: true},
		{path: "/wp-content/plugins/duplicator/installer/", want: true},
		{path: "/index.php?s=index/think\\app/invokefunction&function=call_user_func_array&vars[0]=system", want: true},
		{path: "/index.php?s=/index/think\\Request/input&filter=phpinfo", want: true},
		{path: "/user/register?name[%23post_render][]=system", want: true},
		{path: "/?q=user/password&_format=hal_json", want: true},
		{path: "/x", ua: "}__test|O:21:\"JDatabaseDriverMysqli\":3:{}", want: true},
		{path: "/x", cookie: "rememberMe=4rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH2sHDFEQCAAGxAAJmYQ==", want: true},
		{path: "/x", body: `{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://x"}`, want: true},
		{path: "/%24%7B%28%23a%3D%40java.lang.Runtime%40getRuntime%28%29%7D", want: true},
		{path: "/weaver/bsh.servlet.BshServlet", want: true},
		{path: "/seeyon/htmlofficeservlet", want: true},
		{path: "/dede/tpl.php", want: true},
		{path: "/console/login/LoginForm.jsp", want: true},
		{path: "/index.php?m=attachment&c=attachment&a=upload", want: true},
		{path: "/wp-content/themes/twentytwenty/style.css", want: false},
		{path: "/index.php?m=home&c=article&a=index", want: false},
		{path: "/hello", want: false},
	}
	for _, c := range cases {
		hdrs := map[string]string{}
		if c.cookie != "" {
			hdrs["Cookie"] = c.cookie
		}
		if c.ua != "" {
			hdrs["User-Agent"] = c.ua
		}
		st, _ := env.do("GET", c.path, "a.test", hdrs, c.body)
		got := st == 403
		if got != c.want {
			t.Errorf("path=%q cookie=%q body=%q ua=%q: 期望拦截=%v，实际 %d", c.path, c.cookie, c.body, c.ua, c.want, st)
		}
	}
}
