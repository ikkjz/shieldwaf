package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestBuiltinRulesAllCompile(t *testing.T) {
	st := testStore(t)
	rules := st.Rules()
	if len(rules) < 150 {
		t.Fatalf("内置规则数量偏少: %d", len(rules))
	}
	bad := 0
	for _, r := range rules {
		if _, err := regexp.Compile(r.Pattern); err != nil {
			t.Errorf("规则 %s 正则无法编译: %v", r.RuleID, err)
			bad++
		}
	}
	if bad == 0 {
		t.Logf("全部 %d 条内置规则正则编译通过", len(rules))
	}
}

// TestV21Features 覆盖 v2.1：TLS 指纹（JA3/JA4）、蜜罐、旁路镜像、多机联防、规则包在线同步、大屏数据。
func TestV21Features(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "UPSTREAM %s %s", r.Method, r.URL.RequestURI())
	}))
	defer up.Close()
	upURL := mustParseURL(t, up.URL)

	upTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "TLS-UPSTREAM %s", r.URL.Path)
	}))
	defer upTLS.Close()
	upTLSURL := mustParseURL(t, upTLS.URL)

	// 规则包签名密钥
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	vh := filepath.Join(dir, "vhosts")
	if err := os.MkdirAll(vh, 0o755); err != nil {
		t.Fatal(err)
	}
	certA, keyA := makeTestCert(t, "a.test", dir)
	writeFile(t, filepath.Join(vh, "a.test.conf"),
		"server {\n    listen 80;\n    listen 443 ssl;\n    server_name a.test;\n    ssl_certificate "+certA+";\n    ssl_certificate_key "+keyA+";\n}\n")

	cfg := Config{
		Home: dir, DataDir: filepath.Join(dir, "data"), TokenFile: filepath.Join(dir, "data", "token"),
		PIDFile: filepath.Join(dir, "data", "pid"), VhostDir: vh,
		HTTPPort: 0, HTTPSPort: 0, EnableHTTPS: true,
		UpHost: upURL.Hostname(), UpHTTPPort: portNum(t, upURL), UpHTTPSPort: portNum(t, upTLSURL),
		AdminHost: "127.0.0.1", AdminPort: 0,
		BodyInspectLimit: 128 * 1024, BodyHardLimit: 16 * 1024 * 1024, UpstreamTimeout: 10 * time.Second,
		RulepackPub: base64.StdEncoding.EncodeToString(pub), CertRefresh: time.Hour,
	}
	app, err := StartApp(cfg)
	if err != nil {
		t.Fatalf("StartApp: %v", err)
	}
	defer app.Stop()

	httpBase := fmt.Sprintf("http://127.0.0.1:%d", app.httpPortActual)
	httpsBase := fmt.Sprintf("https://127.0.0.1:%d", app.httpsPortActual)
	adminBase := fmt.Sprintf("http://127.0.0.1:%d", app.adminPortActual)
	tb, _ := os.ReadFile(cfg.TokenFile)
	token := strings.TrimSpace(string(tb))

	client := &http.Client{Timeout: 10 * time.Second}
	admin := func(method, path string, payload map[string]any) (int, map[string]any) {
		var rdr io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			rdr = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, adminBase+path, rdr)
		req.Header.Set("X-Waf-Token", token)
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
	setSetting := func(k, v string) {
		if code, r := admin("POST", "/api/settings", map[string]any{k: v}); code != 200 {
			t.Fatalf("设置 %s 失败: %d %v", k, code, r)
		}
	}
	unbanAll := func() {
		_, r := admin("GET", "/api/bans", nil)
		if list, ok := r["bans"].([]any); ok {
			for _, it := range list {
				if m, ok := it.(map[string]any); ok {
					admin("POST", "/api/bans/remove", map[string]any{"ip": str(m, "ip")})
				}
			}
		}
	}

	// ---------- 1) TLS 指纹：抓 ClientHello → JA3/JA4 ----------
	tlsClient := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "a.test"}}}
	resp, err := tlsClient.Get(httpsBase + "/hello")
	if err != nil {
		t.Fatalf("HTTPS 请求失败: %v", err)
	}
	// 不能在读取指纹前关闭响应体：fpConn.Close 会立即删除该连接的指纹。
	defer resp.Body.Close()
	// 指纹在连接建立时写入，等一会
	var fp *tlsFingerprint
	for i := 0; i < 50 && fp == nil; i++ {
		for _, v := range app.srv.fp.m {
			fp = v
		}
		if fp == nil {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if fp == nil || fp.JA3 == "" || !strings.HasPrefix(fp.JA4, "t13d") {
		t.Fatalf("未拿到 TLS 指纹: %+v", fp)
	}
	t.Logf("JA3=%s JA4=%s", fp.JA3, fp.JA4)
	// 黑名单：把这条 JA3 拉黑 → HTTPS 请求 403 TLSFP
	setSetting("tls_fp_enabled", "1")
	setSetting("tls_fp_block", fp.JA3)
	resp, err = tlsClient.Get(httpsBase + "/hello")
	if err != nil {
		t.Fatalf("HTTPS 请求失败: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || !strings.Contains(string(body), "TLS 指纹") {
		t.Fatalf("TLS 指纹黑名单未生效: %d %s", resp.StatusCode, string(body)[:120])
	}
	setSetting("tls_fp_enabled", "0")
	setSetting("tls_fp_block", "")

	// ---------- 2) 蜜罐路径 ----------
	setSetting("honeypot_enabled", "1")
	req, _ := http.NewRequest("GET", httpBase+"/.git/config", nil)
	req.Host = "a.test"
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("蜜罐路径应 403，实际 %d", resp.StatusCode)
	}
	_, r := admin("GET", "/api/bans", nil)
	if !strings.Contains(fmt.Sprint(r["bans"]), "蜜罐") {
		t.Fatalf("蜜罐命中后应封禁: %v", r["bans"])
	}
	unbanAll()

	// ---------- 3) 蜜饵凭据 ----------
	req, _ = http.NewRequest("POST", httpBase+"/login", strings.NewReader("username=root&password=whatever"))
	req.Host = "a.test"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("蜜饵凭据应 403，实际 %d", resp.StatusCode)
	}
	unbanAll()
	setSetting("honeypot_enabled", "0")

	// ---------- 4) 旁路镜像 ----------
	mirrorHits := make(chan string, 8)
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mirrorHits <- r.Header.Get("X-ShieldWAF-Mirror") + " " + r.URL.Path
		w.Header().Set("X-ShieldWAF-Verdict", "block")
		w.WriteHeader(403)
	}))
	defer mirror.Close()
	setSetting("mirror_enabled", "1")
	setSetting("mirror_upstream", mirror.URL)
	req, _ = http.NewRequest("GET", httpBase+"/mirror-me", nil)
	req.Host = "a.test"
	resp, _ = client.Do(req)
	resp.Body.Close()
	select {
	case hit := <-mirrorHits:
		if hit != "1 /mirror-me" {
			t.Fatalf("镜像请求头不对: %q", hit)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("镜像上游没收到请求")
	}
	time.Sleep(100 * time.Millisecond)
	_, mr := admin("GET", "/api/mirror", nil)
	if mr["sent"].(float64) < 1 || mr["blocked"].(float64) < 1 {
		t.Fatalf("镜像统计不对: %v", mr)
	}
	setSetting("mirror_enabled", "0")

	// ---------- 5) 多机联防 ----------
	peerDir := t.TempDir()
	peerCfg := Config{
		Home: peerDir, DataDir: filepath.Join(peerDir, "data"), TokenFile: filepath.Join(peerDir, "data", "token"),
		PIDFile: filepath.Join(peerDir, "data", "pid"), VhostDir: filepath.Join(peerDir, "vhosts"),
		HTTPPort: 0, HTTPSPort: 0, EnableHTTPS: false,
		UpHost: "127.0.0.1", UpHTTPPort: 1, UpHTTPSPort: 1,
		AdminHost: "127.0.0.1", AdminPort: 0,
		BodyInspectLimit: 128 * 1024, BodyHardLimit: 16 * 1024 * 1024, UpstreamTimeout: 5 * time.Second,
	}
	peer, err := StartApp(peerCfg)
	if err != nil {
		t.Fatalf("peer StartApp: %v", err)
	}
	defer peer.Stop()
	peerAdmin := fmt.Sprintf("http://127.0.0.1:%d", peer.adminPortActual)
	peerTokenBytes, _ := os.ReadFile(peerCfg.TokenFile)
	peerToken := strings.TrimSpace(string(peerTokenBytes))
	peerSet := func(k, v string) {
		b, _ := json.Marshal(map[string]any{k: v})
		req, _ := http.NewRequest("POST", peerAdmin+"/api/settings", bytes.NewReader(b))
		req.Header.Set("X-Waf-Token", peerToken)
		resp, err := client.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("peer 设置 %s 失败: %v", k, err)
		}
		resp.Body.Close()
	}
	peerSet("federation_enabled", "1")
	peerSet("federation_token", "fed-secret")
	peerSet("federation_name", "node-b")

	setSetting("federation_enabled", "1")
	setSetting("federation_token", "fed-secret")
	setSetting("federation_name", "node-a")
	setSetting("federation_peers", peerAdmin)
	// 本机手动封禁 9.9.9.9 → 应推送给 peer
	admin("POST", "/api/bans/add", map[string]any{"ip": "9.9.9.9", "minutes": 10, "reason": "federation test"})
	got := false
	for i := 0; i < 60; i++ {
		req, _ := http.NewRequest("GET", peerAdmin+"/api/bans", nil)
		req.Header.Set("X-Waf-Token", peerToken)
		resp, err := client.Do(req)
		if err == nil {
			data, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if strings.Contains(string(data), "9.9.9.9") {
				got = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !got {
		t.Fatal("联防：peer 没有收到封禁")
	}
	// 错误的 federation token 应被拒绝
	req, _ = http.NewRequest("POST", peerAdmin+"/api/federation/ban", strings.NewReader(`{"ip":"8.8.8.8","minutes":5}`))
	req.Header.Set("X-Federation-Token", "wrong")
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("错误联邦 token 应 403，实际 %d", resp.StatusCode)
	}
	// ping
	code, pr := admin("POST", "/api/federation/ping", map[string]any{})
	if code != 200 || !strings.Contains(fmt.Sprint(pr["results"]), "ok") {
		t.Fatalf("federation ping 失败: %d %v", code, pr)
	}
	setSetting("federation_enabled", "0")

	// ---------- 6) 规则包在线同步 ----------
	pack := RulePack{Name: "test-pack", Version: "1.0", Rules: []Rule{{
		RuleID: "TP-001", Name: "测试包规则", Category: "custom", Target: "path", Pattern: "^/from-pack/",
		Severity: 4, Action: "block", Enabled: true,
	}}}
	SignPack(&pack, priv)
	packSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(pack)
	}))
	defer packSrv.Close()
	setSetting("rulepack_url", packSrv.URL)
	code, sr := admin("POST", "/api/rulepacks/sync", map[string]any{})
	if code != 200 || sr["ok"] != true {
		t.Fatalf("规则包同步失败: %d %v", code, sr)
	}
	_, rr := admin("GET", "/api/rules", nil)
	if !strings.Contains(fmt.Sprint(rr["rules"]), "TP-001") {
		t.Fatal("规则包导入后规则不存在")
	}
	// 同步后 /from-pack/ 应被拦截
	req, _ = http.NewRequest("GET", httpBase+"/from-pack/x", nil)
	req.Host = "a.test"
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("规则包规则应生效: %d", resp.StatusCode)
	}
	admin("POST", "/api/rules/delete", map[string]any{"rule_id": "TP-001"})

	// ---------- 7) 大屏数据 ----------
	code, sc := admin("GET", "/api/screen", nil)
	if code != 200 {
		t.Fatalf("/api/screen: %d", code)
	}
	for _, k := range []string{"overview", "hourly", "top_rules", "top_ips", "events", "mirror", "federation"} {
		if _, ok := sc[k]; !ok {
			t.Errorf("/api/screen 缺少字段 %s", k)
		}
	}
	// TLS 指纹统计接口
	code, tf := admin("GET", "/api/tlsfp", nil)
	if code != 200 || tf["enabled"] == nil {
		t.Fatalf("/api/tlsfp: %d %v", code, tf)
	}
}

// TestEventLogRotation 事件日志轮转：把上限压到 1MB 以内写满触发轮转（用环境变量控制）。
func TestEventLogRotation(t *testing.T) {
	t.Setenv("SHIELDWAF_EVENT_LOG_MAX_MB", "1")
	if eventLogMaxBytes() != 1<<20 {
		t.Fatalf("eventLogMaxBytes 应为 1MB，实际 %d", eventLogMaxBytes())
	}
	dir := t.TempDir()
	st, err := NewStore(Config{DataDir: dir, VhostDir: filepath.Join(dir, "v")})
	if err != nil {
		t.Fatal(err)
	}
	pad := strings.Repeat("x", 4000)
	for i := 0; i < 600; i++ { // 600 * ~4KB > 1MB，且在 512 条时触发检查
		st.AddEvent(Event{IP: "1.2.3.4", Host: "h", Path: "/p", RuleID: "R", Category: "c", Action: "block", Detail: pad})
	}
	if _, err := os.Stat(filepath.Join(dir, "events.jsonl.1")); err != nil {
		t.Fatalf("应生成轮转文件 events.jsonl.1: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "events.jsonl")); err != nil {
		t.Fatalf("轮转后应继续写新文件: %v", err)
	}
}
