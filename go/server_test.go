package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestProxyEndToEnd(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/leak" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<html><body>客户 11010119900307123X 手机 13800138000</body></html>")
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "UPSTREAM host=%s path=%s xff=%s", r.Host, r.URL.RequestURI(), r.Header.Get("X-Forwarded-For"))
	}))
	defer up.Close()
	upURL := mustParseURL(t, up.URL)

	upTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "TLS-UPSTREAM host=%s path=%s", r.Host, r.URL.RequestURI())
	}))
	defer upTLS.Close()
	upTLSURL := mustParseURL(t, upTLS.URL)

	dir := t.TempDir()
	vh := filepath.Join(dir, "vhosts")
	if err := os.MkdirAll(vh, 0o755); err != nil {
		t.Fatal(err)
	}
	certA, keyA := makeTestCert(t, "a.test", dir)
	certB, keyB := makeTestCert(t, "b.test", dir)
	writeFile(t, filepath.Join(vh, "a.test.conf"), "server {\n    listen 80;\n    listen 443 ssl http2;\n    server_name a.test;\n    ssl_certificate "+certA+";\n    ssl_certificate_key "+keyA+";\n}\n")
	writeFile(t, filepath.Join(vh, "b.test.conf"), "server {\n    listen 443 ssl;\n    server_name b.test;\n    ssl_certificate "+certB+";\n    ssl_certificate_key "+keyB+";\n}\n")

	geoFile := filepath.Join(dir, "geo.txt")
	writeFile(t, geoFile, "# CIDR 国家码\n127.0.0.0/8 ZZ\n10.0.0.0/8 CN\n")

	cfg := Config{
		Home: dir, DataDir: filepath.Join(dir, "data"), TokenFile: filepath.Join(dir, "data", "token"),
		PIDFile: filepath.Join(dir, "data", "pid"), VhostDir: vh,
		HTTPPort: 0, HTTPSPort: 0, EnableHTTPS: true,
		UpHost: upURL.Hostname(), UpHTTPPort: portNum(t, upURL), UpHTTPSPort: portNum(t, upTLSURL),
		AdminHost: "127.0.0.1", AdminPort: 0,
		BodyInspectLimit: 128 * 1024, BodyHardLimit: 16 * 1024 * 1024, UpstreamTimeout: 10 * time.Second,
		GeoFile: geoFile, CertRefresh: time.Hour,
	}
	app, err := StartApp(cfg)
	if err != nil {
		t.Fatalf("StartApp: %v", err)
	}
	defer app.Stop()

	httpBase := fmt.Sprintf("http://127.0.0.1:%d", app.httpPortActual)
	httpsPort := app.httpsPortActual
	adminBase := fmt.Sprintf("http://127.0.0.1:%d", app.adminPortActual)
	tokenBytes, _ := os.ReadFile(cfg.TokenFile)
	token := strings.TrimSpace(string(tokenBytes))
	if token == "" {
		t.Fatal("token 文件为空")
	}

	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}

	do := func(method, path, host string, hdrs map[string]string, body string) (int, string) {
		req, _ := http.NewRequest(method, httpBase+path, strings.NewReader(body))
		req.Host = host
		req.Header.Set("User-Agent", "Mozilla/5.0")
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(data)
	}
	admin := func(method, path string, payload map[string]any, tok string) (int, map[string]any) {
		var rdr io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			rdr = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, adminBase+path, rdr)
		req.Header.Set("X-Waf-Token", tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("admin %s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		out := map[string]any{}
		_ = json.Unmarshal(data, &out)
		return resp.StatusCode, out
	}

	// 1) 良性请求回源
	st, body := do("GET", "/hello", "a.test", nil, "")
	if st != 200 || !strings.Contains(body, "UPSTREAM") || !strings.Contains(body, "path=/hello") {
		t.Fatalf("良性 GET 应回源 200: %d %s", st, body)
	}
	if !strings.Contains(body, "xff=127.0.0.1") {
		t.Fatalf("应带 X-Forwarded-For: %s", body)
	}

	// 2) 攻击拦截
	st, body = do("GET", "/item?id=1%20union%20select%201,2,3", "a.test", nil, "")
	if st != 403 || !strings.Contains(body, "SQLI-001") {
		t.Fatalf("UNION SELECT 应 403 并含规则号: %d %.80s", st, body)
	}
	st, body = do("GET", "/item?id=1%20union%20select%201", "a.test", map[string]string{"Accept": "application/json"}, "")
	if st != 403 || !strings.HasPrefix(strings.TrimSpace(body), "{") || !strings.Contains(body, "blocked") {
		t.Fatalf("JSON 拦截体不对: %d %.80s", st, body)
	}
	if st, _ := do("GET", "/.env", "a.test", nil, ""); st != 403 {
		t.Fatalf("/.env 应 403: %d", st)
	}
	if st, _ := do("GET", "/x?q=<script>alert(1)</script>", "a.test", nil, ""); st != 403 {
		t.Fatalf("XSS 应 403: %d", st)
	}

	// 3) 事件落库
	code, res := admin("GET", "/api/events?limit=10", nil, token)
	if code != 200 || res["ok"] != true {
		t.Fatalf("events 接口失败: %d %v", code, res)
	}
	evs, _ := res["events"].([]any)
	found := false
	for _, e := range evs {
		m := e.(map[string]any)
		if m["rule_id"] == "SQLI-001" && m["action"] == "block" {
			found = true
		}
	}
	if !found {
		t.Fatalf("应记录 SQLI-001 拦截事件: %v", evs)
	}

	// 4) 站点模式
	if code, r := admin("POST", "/api/sites/mode", map[string]any{"host": "a.test", "mode": "observe"}, token); code != 200 || r["ok"] != true {
		t.Fatalf("切换 observe 失败: %d %v", code, r)
	}
	if st, body := do("GET", "/item?id=1%20union%20select%201", "a.test", nil, ""); st != 200 || !strings.Contains(body, "UPSTREAM") {
		t.Fatalf("observe 应放行: %d", st)
	}
	if code, _ := admin("POST", "/api/sites/mode", map[string]any{"host": "a.test", "mode": "off"}, token); code != 200 {
		t.Fatalf("切换 off 失败")
	}
	if st, _ := do("GET", "/item?id=1%20union%20select%201", "a.test", nil, ""); st != 200 {
		t.Fatalf("off 应放行: %d", st)
	}
	admin("POST", "/api/sites/mode", map[string]any{"host": "a.test", "mode": "block"}, token)
	if st, _ := do("GET", "/item?id=1%20union%20select%201", "a.test", nil, ""); st != 403 {
		t.Fatalf("切回 block 应 403: %d", st)
	}

	// 5) 路径白名单
	code, res = admin("POST", "/api/whitelist/add", map[string]any{"kind": "path", "value": "/safe", "note": "测试"}, token)
	if code != 200 || res["ok"] != true {
		t.Fatalf("白名单添加失败: %v", res)
	}
	if st, _ := do("GET", "/safe/item?id=1%20union%20select%201", "a.test", nil, ""); st != 200 {
		t.Fatalf("白名单路径应放行: %d", st)
	}
	_, wl := admin("GET", "/api/whitelist", nil, token)
	if items, _ := wl["items"].([]any); len(items) > 0 {
		id := int(items[0].(map[string]any)["id"].(float64))
		admin("POST", "/api/whitelist/delete", map[string]any{"id": id}, token)
	}

	// 6) CC 限流 → 429 → 自动封禁 → 403 BANNED
	admin("POST", "/api/settings", map[string]any{"cc_rate": "1", "cc_burst": "2", "cc_violations": "2",
		"cc_ban_minutes": "5", "cc_window_seconds": "60"}, token)
	codes := []int{}
	for i := 0; i < 6; i++ {
		st, _ := do("GET", "/cc-test", "cc.test", nil, "")
		codes = append(codes, st)
	}
	seen429 := false
	for _, c := range codes {
		if c == 429 {
			seen429 = true
		}
	}
	if !seen429 {
		t.Fatalf("应出现 429: %v", codes)
	}
	st, body = do("GET", "/cc-test", "cc.test", nil, "")
	if st != 403 || !strings.Contains(body, "BANNED") {
		t.Fatalf("应触发封禁 403 BANNED: %d", st)
	}
	admin("POST", "/api/bans/remove", map[string]any{"ip": "127.0.0.1"}, token)
	admin("POST", "/api/settings", map[string]any{"cc_rate": "20", "cc_burst": "40", "cc_violations": "5"}, token)

	// 7) 登录爆破
	admin("POST", "/api/settings", map[string]any{"login_burst": "2", "login_window": "300", "login_ban_minutes": "5"}, token)
	lcodes := []int{}
	for i := 0; i < 4; i++ {
		st, _ := do("POST", "/login", "login.test", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, "user=a&pass=b")
		lcodes = append(lcodes, st)
	}
	if lcodes[len(lcodes)-1] != 403 {
		t.Fatalf("登录爆破应触发 403: %v", lcodes)
	}
	admin("POST", "/api/bans/remove", map[string]any{"ip": "127.0.0.1"}, token)
	admin("POST", "/api/settings", map[string]any{"login_burst": "8"}, token)

	// 8) 管理 API
	if code, _ := admin("GET", "/api/overview", nil, "wrong-token"); code != 401 {
		t.Fatalf("错误 token 应 401: %d", code)
	}
	code, ov := admin("GET", "/api/overview", nil, token)
	if code != 200 || ov["version"] != Version {
		t.Fatalf("overview 失败: %d %v", code, ov)
	}
	code, sim := admin("POST", "/api/simulate", map[string]any{"method": "GET", "url": "/x?a=1' or '1'='1"}, token)
	if code != 200 {
		t.Fatalf("simulate: %d", code)
	}
	verd, _ := sim["verdict"].(map[string]any)
	if verd["action"] != "block" || verd["rule_id"] != "SQLI-002" {
		t.Fatalf("simulate 判定不对: %v", sim)
	}
	code, _ = admin("POST", "/api/rules/save", map[string]any{"rule_id": "BAD-1", "pattern": "([unclosed", "target": "url"}, token)
	if code != 400 {
		t.Fatalf("非法正则应以 400 拒绝: %d", code)
	}
	code, rr := admin("POST", "/api/rules/save", map[string]any{"rule_id": "CUSTOM-100", "name": "拦截 /internal",
		"target": "path", "pattern": "^/internal/", "action": "block", "severity": 4}, token)
	if code != 200 || rr["ok"] != true {
		t.Fatalf("保存自定义规则失败: %d %v", code, rr)
	}
	if st, _ := do("GET", "/internal/x", "a.test", nil, ""); st != 403 {
		t.Fatalf("自定义规则应生效: %d", st)
	}
	admin("POST", "/api/rules/delete", map[string]any{"rule_id": "CUSTOM-100"}, token)
	if st, _ := do("GET", "/internal/x", "a.test", nil, ""); st != 200 {
		t.Fatalf("删除后应放行: %d", st)
	}
	// CSV 导出
	req, _ := http.NewRequest("GET", adminBase+"/api/export/events?limit=50", nil)
	req.Header.Set("X-Waf-Token", token)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	csvText, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.HasPrefix(string(csvText), "time,ip,host") || !strings.Contains(string(csvText), "SQLI-001") {
		t.Fatalf("CSV 导出不对: %.80s", csvText)
	}

	// 9) HTTPS + SNI 证书选择
	if httpsPort == 0 {
		t.Fatal("HTTPS 监听未启动")
	}
	tlsClient := func(sni string) *http.Client {
		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: sni}}
		return &http.Client{Transport: tr, Timeout: 10 * time.Second}
	}
	checkCN := func(sni string) {
		dial, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", httpsPort), &tls.Config{InsecureSkipVerify: true, ServerName: sni})
		if err != nil {
			t.Fatalf("TLS 连接 %s 失败: %v", sni, err)
		}
		leaf := dial.ConnectionState().PeerCertificates[0]
		dial.Close()
		if leaf.Subject.CommonName != sni {
			t.Fatalf("SNI %s 选到错误证书: CN=%s", sni, leaf.Subject.CommonName)
		}
	}
	checkCN("a.test")
	checkCN("b.test")
	hreq, _ := http.NewRequest("GET", fmt.Sprintf("https://127.0.0.1:%d/hello", httpsPort), nil)
	hreq.Host = "a.test"
	hresp, err := tlsClient("a.test").Do(hreq)
	if err != nil {
		t.Fatalf("HTTPS 请求失败: %v", err)
	}
	hbody, _ := io.ReadAll(hresp.Body)
	hresp.Body.Close()
	if hresp.StatusCode != 200 || !strings.Contains(string(hbody), "TLS-UPSTREAM") {
		t.Fatalf("HTTPS 回源失败: %d %.80s", hresp.StatusCode, hbody)
	}

	// 10) PoW 挑战：CC 超限 → 429 挑战页 → 计算 nonce → 通过 → 携带 Cookie 放行
	admin("POST", "/api/settings", map[string]any{"cc_rate": "1", "cc_burst": "1", "cc_violations": "99",
		"pow_enabled": "1", "pow_difficulty": "6"}, token)
	do("GET", "/pow-test", "pow.test", nil, "")
	st, body = do("GET", "/pow-test", "pow.test", map[string]string{"Accept": "text/html"}, "")
	if st != 429 || !strings.Contains(body, "swaf_challenge") {
		t.Fatalf("应返回 PoW 挑战页: %d %.120s", st, body)
	}
	m := regexp.MustCompile(`var id="([0-9a-f]+)", bits=(\d+), iter=(\d+)`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("挑战页缺少参数: %.200s", body)
	}
	chID, _ := strconv.Atoi(m[2])
	iters, _ := strconv.Atoi(m[3])
	var nonce uint32
	for !powVerify(m[1], nonce, chID, iters) {
		nonce++
	}
	cresp, err := client.Get(fmt.Sprintf("%s/.swaf_challenge?id=%s&n=%d", httpBase, m[1], nonce))
	if err != nil {
		t.Fatal(err)
	}
	cresp.Body.Close()
	if cresp.StatusCode != 200 {
		t.Fatalf("挑战校验应 200: %d", cresp.StatusCode)
	}
	var passCookie *http.Cookie
	for _, c := range cresp.Cookies() {
		if c.Name == "swaf_pass" {
			passCookie = c
		}
	}
	if passCookie == nil {
		t.Fatalf("应下发 swaf_pass Cookie")
	}
	preq, _ := http.NewRequest("GET", httpBase+"/pow-test", nil)
	preq.Host = "pow.test"
	preq.Header.Set("User-Agent", "Mozilla/5.0")
	preq.AddCookie(passCookie)
	presp, err := client.Do(preq)
	if err != nil {
		t.Fatal(err)
	}
	presp.Body.Close()
	if presp.StatusCode != 200 {
		t.Fatalf("持通行证应放行: %d", presp.StatusCode)
	}
	admin("POST", "/api/settings", map[string]any{"pow_enabled": "0", "cc_rate": "20", "cc_burst": "40", "cc_violations": "5"}, token)

	// 11) GeoIP 地域拦截
	admin("POST", "/api/settings", map[string]any{"geoip_enabled": "1", "geoip_whitelist_local": "0",
		"geoip_countries": "ZZ", "geoip_mode": "block"}, token)
	if st, body := do("GET", "/geo-test", "geo.test", nil, ""); st != 403 || !strings.Contains(body, "GEO") {
		t.Fatalf("地域拦截应 403 GEO: %d %s", st, body)
	}
	admin("POST", "/api/settings", map[string]any{"geoip_mode": "allow", "geoip_countries": "CN"}, token)
	if st, _ := do("GET", "/geo-test", "geo.test", nil, ""); st != 403 {
		t.Fatalf("allow 模式：非列表国家应拦截: %d", st)
	}
	admin("POST", "/api/settings", map[string]any{"geoip_enabled": "0"}, token)
	if st, _ := do("GET", "/geo-test", "geo.test", nil, ""); st != 200 {
		t.Fatalf("关闭地域拦截后应放行: %d", st)
	}

	// 12) 响应侧敏感信息检测
	admin("POST", "/api/settings", map[string]any{"resp_scan_enabled": "1", "resp_scan_action": "block",
		"resp_scan_types": "idcard,mobile"}, token)
	if st, _ := do("GET", "/leak", "a.test", nil, ""); st != 451 {
		t.Fatalf("响应泄漏应 451: %d", st)
	}
	admin("POST", "/api/settings", map[string]any{"resp_scan_action": "log"}, token)
	if st, _ := do("GET", "/leak", "a.test", nil, ""); st != 200 {
		t.Fatalf("log 模式应放行: %d", st)
	}
	_, evRes := admin("GET", "/api/events?rule=RESP-LEAK&limit=10", nil, token)
	if evs, _ := evRes["events"].([]any); len(evs) == 0 {
		t.Fatalf("应有 RESP-LEAK 事件")
	}
	admin("POST", "/api/settings", map[string]any{"resp_scan_enabled": "0"}, token)

	// 13) 规则包签名导入
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pack := RulePack{Name: "test-pack", Version: "1.0", Rules: []Rule{
		{RuleID: "PACK-001", Name: "pack 规则", Category: "custom", Target: "path", Pattern: `^/packed/`, Action: "block", Severity: 4, Enabled: true},
	}}
	SignPack(&pack, priv)
	content, _ := json.Marshal(pack)
	code, imp := admin("POST", "/api/rulepacks/import", map[string]any{"content": string(content), "pubkey": fmt.Sprintf("%x", pub)}, token)
	if code != 200 || imp["ok"] != true {
		t.Fatalf("规则包导入失败: %d %v", code, imp)
	}
	if st, _ := do("GET", "/packed/x", "a.test", nil, ""); st != 403 {
		t.Fatalf("规则包规则应生效: %d", st)
	}
	// 篡改规则后验签应失败
	pack.Rules[0].Pattern = `^/other/`
	bad, _ := json.Marshal(pack)
	code, _ = admin("POST", "/api/rulepacks/import", map[string]any{"content": string(bad), "pubkey": fmt.Sprintf("%x", pub)}, token)
	if code != 400 {
		t.Fatalf("篡改的规则包应被拒绝: %d", code)
	}
	// 无公钥且未允许无签名 → 拒绝
	code, _ = admin("POST", "/api/rulepacks/import", map[string]any{"content": string(content)}, token)
	if code != 400 {
		t.Fatalf("无公钥导入应被拒绝: %d", code)
	}

	// 14) reload / emergency 接口
	if code, _ := admin("POST", "/api/reload", map[string]any{}, token); code != 200 {
		t.Fatalf("reload 失败")
	}
	if code, _ := admin("POST", "/api/shutdown", map[string]any{}, token); code != 200 {
		t.Fatalf("shutdown 接口失败")
	}
}

// ---------------------------------------------------------------- 测试辅助

func portNum(t *testing.T, u *url.URL) int {
	t.Helper()
	p, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("port: %v", err)
	}
	return p
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url: %v", err)
	}
	return u
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func makeTestCert(t *testing.T, cn, dir string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	certPath := filepath.Join(dir, cn+".crt")
	keyPath := filepath.Join(dir, cn+".key")
	writeFile(t, certPath, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	writeFile(t, keyPath, string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})))
	return certPath, keyPath
}

