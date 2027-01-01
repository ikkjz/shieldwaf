package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// sidecarEnvKeys 是本测试会改动的全部环境变量；clearSidecarEnv 负责还原。
var sidecarEnvKeys = []string{
	"SHIELDWAF_INTEGRATION_MODE",
	"SHIELDWAF_LISTEN_HOST",
	"SHIELDWAF_HTTP_PORT",
	"SHIELDWAF_HTTPS_PORT",
	"SHIELDWAF_ENABLE_HTTPS",
	"SHIELDWAF_TRUST_PROXY",
	"SHIELDWAF_UPSTREAM_SCHEME",
	"SHIELDWAF_REAL_IP_HEADER",
	"SHIELDWAF_UPSTREAM_HTTP_PORT",
	"SHIELDWAF_UPSTREAM_HTTPS_PORT",
	"SHIELDWAF_VHOST_DIR",
}

// setEnvForTest 设置环境变量；值为空串表示显式 unset（区别于“设置为空串”）。
func setEnvForTest(t *testing.T, kv map[string]string) {
	t.Helper()
	for k, v := range kv {
		old, had := os.LookupEnv(k)
		if v == "" {
			_ = os.Unsetenv(k)
		} else {
			_ = os.Setenv(k, v)
		}
		t.Cleanup(func() {
			if had {
				_ = os.Setenv(k, old)
			} else {
				_ = os.Unsetenv(k)
			}
		})
	}
}

func clearSidecarEnv(t *testing.T) {
	t.Helper()
	setEnvForTest(t, map[string]string{
		"SHIELDWAF_INTEGRATION_MODE":    "",
		"SHIELDWAF_LISTEN_HOST":         "",
		"SHIELDWAF_HTTP_PORT":           "",
		"SHIELDWAF_HTTPS_PORT":          "",
		"SHIELDWAF_ENABLE_HTTPS":        "",
		"SHIELDWAF_TRUST_PROXY":         "",
		"SHIELDWAF_UPSTREAM_SCHEME":     "",
		"SHIELDWAF_REAL_IP_HEADER":      "",
		"SHIELDWAF_UPSTREAM_HTTP_PORT":  "",
		"SHIELDWAF_UPSTREAM_HTTPS_PORT": "",
		"SHIELDWAF_VHOST_DIR":           "",
	})
}

// ---------------------------------------------------------------- 配置默认值

func TestSidecarConfigDefaults(t *testing.T) {
	clearSidecarEnv(t)
	setEnvForTest(t, map[string]string{"SHIELDWAF_INTEGRATION_MODE": "nginx-sidecar"})

	cfg := LoadConfig()
	if cfg.IntegrationMode != IntegrationSidecar {
		t.Fatalf("nginx-sidecar 别名应归一化为 sidecar，实际 %q", cfg.IntegrationMode)
	}
	if cfg.ListenHost != "127.0.0.1" {
		t.Errorf("sidecar 默认 ListenHost 应为 127.0.0.1，实际 %q", cfg.ListenHost)
	}
	if cfg.HTTPPort != 18081 {
		t.Errorf("sidecar 默认 HTTP 端口应为 18081，实际 %d", cfg.HTTPPort)
	}
	if cfg.EnableHTTPS {
		t.Errorf("sidecar 默认不应启动 HTTPS listener，实际 EnableHTTPS=true")
	}
	if !cfg.TrustProxy {
		t.Errorf("sidecar 默认应信任本机 Nginx 代理头，实际 TrustProxy=false")
	}
	if cfg.UpHTTPPort != 18080 {
		t.Errorf("sidecar 回源 HTTP 端口应保持 18080，实际 %d", cfg.UpHTTPPort)
	}
	if cfg.UpHTTPSPort != 18443 {
		t.Errorf("sidecar 回源 HTTPS 端口应保持 18443，实际 %d", cfg.UpHTTPSPort)
	}
	if cfg.UpstreamScheme != "auto" {
		t.Errorf("UpstreamScheme 默认应为 auto，实际 %q", cfg.UpstreamScheme)
	}
	if cfg.RealIPHeader != "X-Real-IP" {
		t.Errorf("RealIPHeader 默认应为 X-Real-IP，实际 %q", cfg.RealIPHeader)
	}
}

func TestSidecarConfigExplicitOverride(t *testing.T) {
	clearSidecarEnv(t)
	setEnvForTest(t, map[string]string{
		"SHIELDWAF_INTEGRATION_MODE": "sidecar",
		"SHIELDWAF_LISTEN_HOST":      "0.0.0.0",
		"SHIELDWAF_HTTP_PORT":        "19001",
		"SHIELDWAF_ENABLE_HTTPS":     "true",
		"SHIELDWAF_TRUST_PROXY":      "false",
		"SHIELDWAF_UPSTREAM_SCHEME":  "https",
		"SHIELDWAF_REAL_IP_HEADER":   "X-Custom-Real-IP",
	})

	cfg := LoadConfig()
	if cfg.ListenHost != "0.0.0.0" {
		t.Errorf("显式 ListenHost 应覆盖默认值，实际 %q", cfg.ListenHost)
	}
	if cfg.HTTPPort != 19001 {
		t.Errorf("显式 HTTP 端口应覆盖 18081，实际 %d", cfg.HTTPPort)
	}
	if !cfg.EnableHTTPS {
		t.Errorf("显式 ENABLE_HTTPS=true 应启动 HTTPS")
	}
	if cfg.TrustProxy {
		t.Errorf("显式 TRUST_PROXY=false 应关闭可信代理")
	}
	if cfg.UpstreamScheme != "https" {
		t.Errorf("UpstreamScheme 应被覆盖为 https，实际 %q", cfg.UpstreamScheme)
	}
	if cfg.RealIPHeader != "X-Custom-Real-IP" {
		t.Errorf("RealIPHeader 应被覆盖，实际 %q", cfg.RealIPHeader)
	}
}

func TestSidecarConfigExplicitEmptyRealIPHeader(t *testing.T) {
	clearSidecarEnv(t)
	setEnvForTest(t, map[string]string{"SHIELDWAF_INTEGRATION_MODE": "sidecar"})
	// 显式置空（环境变量存在但值为空串）：表示不使用 RealIP 头，不能回退成 X-Real-IP。
	if err := os.Setenv("SHIELDWAF_REAL_IP_HEADER", ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Unsetenv("SHIELDWAF_REAL_IP_HEADER") })

	cfg := LoadConfig()
	if cfg.RealIPHeader != "" {
		t.Errorf("显式空 RealIPHeader 应保留为空（禁用该头），实际 %q", cfg.RealIPHeader)
	}
}

func TestTakeoverConfigDefaultsUnchanged(t *testing.T) {
	clearSidecarEnv(t)
	cfg := LoadConfig()

	if cfg.IntegrationMode != IntegrationTakeover {
		t.Errorf("未设置模式时应为 takeover，实际 %q", cfg.IntegrationMode)
	}
	if cfg.ListenHost != "0.0.0.0" {
		t.Errorf("takeover 默认 ListenHost 应为 0.0.0.0，实际 %q", cfg.ListenHost)
	}
	if cfg.HTTPPort != 80 {
		t.Errorf("takeover 默认 HTTP 端口应为 80，实际 %d", cfg.HTTPPort)
	}
	if cfg.HTTPSPort != 443 {
		t.Errorf("takeover 默认 HTTPS 端口应为 443，实际 %d", cfg.HTTPSPort)
	}
	if !cfg.EnableHTTPS {
		t.Errorf("takeover 默认应启用 HTTPS")
	}
	if cfg.TrustProxy {
		t.Errorf("takeover 默认 TrustProxy 应为 false")
	}
	if cfg.UpHTTPPort != 18080 || cfg.UpHTTPSPort != 18443 {
		t.Errorf("上游端口默认值被改变: http=%d https=%d", cfg.UpHTTPPort, cfg.UpHTTPSPort)
	}
	if cfg.UpstreamScheme != "auto" || cfg.RealIPHeader != "X-Real-IP" {
		t.Errorf("新字段默认值异常: scheme=%q realIP=%q", cfg.UpstreamScheme, cfg.RealIPHeader)
	}

	// 显式空模式等价于 takeover。
	if err := os.Setenv("SHIELDWAF_INTEGRATION_MODE", ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Unsetenv("SHIELDWAF_INTEGRATION_MODE") })
	if got := LoadConfig().IntegrationMode; got != IntegrationTakeover {
		t.Errorf("显式空模式应归一化为 takeover，实际 %q", got)
	}
}

// ---------------------------------------------------------------- 启动监听地址

func newSidecarTestServer(t *testing.T, mutate func(*Config)) *Server {
	t.Helper()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	vhostDir := filepath.Join(dir, "vhosts")
	st, err := NewStore(Config{DataDir: dataDir, VhostDir: vhostDir})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := Config{
		Home: dir, DataDir: dataDir, VhostDir: vhostDir,
		IntegrationMode: IntegrationSidecar, ListenHost: "127.0.0.1",
		HTTPPort: 18081, EnableHTTPS: false, TrustProxy: true,
		UpHost: "127.0.0.1", UpHTTPPort: 18080, UpHTTPSPort: 18443,
		UpstreamScheme: "auto", RealIPHeader: "X-Real-IP",
		AdminHost: "127.0.0.1", AdminPort: 0,
		BodyInspectLimit: 128 * 1024, BodyHardLimit: 16 * 1024 * 1024, UpstreamTimeout: 5 * time.Second,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	return NewServer(cfg, st)
}

func TestSidecarStartBindsLoopbackOnly(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Home: dir, DataDir: filepath.Join(dir, "data"), VhostDir: filepath.Join(dir, "vhosts"),
		IntegrationMode: IntegrationSidecar, ListenHost: "127.0.0.1",
		HTTPPort: 0, EnableHTTPS: false, TrustProxy: true,
		UpHost: "127.0.0.1", UpHTTPPort: 1, UpHTTPSPort: 1,
		AdminHost: "127.0.0.1", AdminPort: 0,
		BodyInspectLimit: 128 * 1024, BodyHardLimit: 16 * 1024 * 1024, UpstreamTimeout: 5 * time.Second,
	}
	app, err := StartApp(cfg)
	if err != nil {
		t.Fatalf("StartApp: %v", err)
	}
	defer app.Stop()

	tcpAddr, ok := app.httpLn.Addr().(*net.TCPAddr)
	if !ok || !tcpAddr.IP.IsLoopback() {
		t.Fatalf("sidecar HTTP 监听器必须绑定回环，实际 %v", app.httpLn.Addr())
	}
	if app.httpsSrv != nil {
		t.Fatal("sidecar 默认不应启动 HTTPS listener")
	}
}

func TestTakeoverStartBindsAllInterfaces(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Home: dir, DataDir: filepath.Join(dir, "data"), VhostDir: filepath.Join(dir, "vhosts"),
		IntegrationMode: IntegrationTakeover, ListenHost: "0.0.0.0",
		HTTPPort: 0, EnableHTTPS: false, TrustProxy: false,
		UpHost: "127.0.0.1", UpHTTPPort: 1, UpHTTPSPort: 1,
		AdminHost: "127.0.0.1", AdminPort: 0,
		BodyInspectLimit: 128 * 1024, BodyHardLimit: 16 * 1024 * 1024, UpstreamTimeout: 5 * time.Second,
	}
	app, err := StartApp(cfg)
	if err != nil {
		t.Fatalf("StartApp: %v", err)
	}
	defer app.Stop()

	tcpAddr, ok := app.httpLn.Addr().(*net.TCPAddr)
	if !ok || !tcpAddr.IP.IsUnspecified() {
		t.Fatalf("takeover HTTP 监听器应绑定 0.0.0.0（未指定地址），实际 %v", app.httpLn.Addr())
	}
}

// ---------------------------------------------------------------- 可信代理与 clientIP

func requestWithRemote(remote string, headers map[string]string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = remote
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	return r
}

func TestClientIPTrustedProxy(t *testing.T) {
	// 1) sidecar + 回环直连：X-Real-IP 优先，为空再取 XFF 第一段。
	s := newSidecarTestServer(t, nil)
	r := requestWithRemote("127.0.0.1:54321", map[string]string{
		"X-Real-IP":         "203.0.113.9",
		"X-Forwarded-For":   "203.0.113.10, 127.0.0.1",
		"X-Forwarded-Proto": "https",
	})
	if got := s.clientIP(r); got != "203.0.113.9" {
		t.Errorf("X-Real-IP 应优先，实际 %q", got)
	}

	r = requestWithRemote("[::1]:54322", map[string]string{
		"X-Forwarded-For": "203.0.113.10, 127.0.0.1",
	})
	if got := s.clientIP(r); got != "203.0.113.10" {
		t.Errorf("X-Real-IP 为空时应回退 XFF 第一段，实际 %q", got)
	}

	// 2) 自定义 RealIP 头。
	sCustom := newSidecarTestServer(t, func(c *Config) { c.RealIPHeader = "X-Custom-IP" })
	r = requestWithRemote("127.0.0.1:1", map[string]string{
		"X-Custom-IP": "198.51.100.7",
		"X-Real-IP":   "203.0.113.9",
	})
	if got := sCustom.clientIP(r); got != "198.51.100.7" {
		t.Errorf("应使用自定义 RealIP 头，实际 %q", got)
	}

	// 3) 非回环直连：即使带 X-Real-IP/XFF 也不能影响 clientIP。
	r = requestWithRemote("192.0.2.50:40000", map[string]string{
		"X-Real-IP":       "203.0.113.9",
		"X-Forwarded-For": "203.0.113.10",
	})
	if got := s.clientIP(r); got != "192.0.2.50" {
		t.Errorf("非回环直连应使用 RemoteAddr，实际 %q", got)
	}

	// 4) sidecar 显式关闭 TrustProxy：回环也不采信代理头。
	sNoTrust := newSidecarTestServer(t, func(c *Config) { c.TrustProxy = false })
	r = requestWithRemote("127.0.0.1:1", map[string]string{"X-Real-IP": "203.0.113.9"})
	if got := sNoTrust.clientIP(r); got != "127.0.0.1" {
		t.Errorf("TrustProxy=false 时应使用 RemoteAddr，实际 %q", got)
	}

	// 5) takeover 显式开启 TrustProxy：保持旧行为，非回环也采信 XFF。
	sTakeover := newSidecarTestServer(t, func(c *Config) {
		c.IntegrationMode = IntegrationTakeover
		c.TrustProxy = true
	})
	r = requestWithRemote("192.0.2.50:40000", map[string]string{"X-Forwarded-For": "203.0.113.10, 127.0.0.1"})
	if got := sTakeover.clientIP(r); got != "203.0.113.10" {
		t.Errorf("takeover+TrustProxy 应保持旧的 XFF 行为，实际 %q", got)
	}
}

// ---------------------------------------------------------------- 回源协议

func TestUpstreamSchemeForcedHTTP(t *testing.T) {
	var gotPath, gotXFP, gotXFH, gotXFF string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RequestURI()
		gotXFP = r.Header.Get("X-Forwarded-Proto")
		gotXFH = r.Header.Get("X-Forwarded-Host")
		gotXFF = r.Header.Get("X-Forwarded-For")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "http-upstream-ok")
	}))
	defer up.Close()
	u := mustParseURL(t, up.URL)

	s := newSidecarTestServer(t, func(c *Config) {
		c.UpHTTPPort = portNum(t, u)
		c.UpstreamScheme = "http"
	})

	req := httptest.NewRequest(http.MethodGet, "http://example.test/hello?a=1", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "example.test")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "http-upstream-ok") {
		t.Fatalf("强制 HTTP 回源应 200，实际 %d %s", rec.Code, rec.Body.String())
	}
	if gotPath != "/hello?a=1" {
		t.Errorf("路径/查询串丢失: %q", gotPath)
	}
	// 可信代理且原始 XFP 非空时保留原值（表示客户端→Nginx 为 https），
	// 但 WAF→Nginx 内部连接确实走了 HTTP 上游。
	if gotXFP != "https" {
		t.Errorf("原始 X-Forwarded-Proto 应保留为 https，实际 %q", gotXFP)
	}
	if gotXFH != "example.test" {
		t.Errorf("X-Forwarded-Host 应保留，实际 %q", gotXFH)
	}
	if gotXFF == "" {
		t.Error("X-Forwarded-For 应由 ReverseProxy 自动追加")
	}
}

func TestUpstreamSchemeAutoXFPHTTPS(t *testing.T) {
	var gotXFP string
	upTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotXFP = r.Header.Get("X-Forwarded-Proto")
		fmt.Fprint(w, "https-upstream-ok")
	}))
	defer upTLS.Close()
	u := mustParseURL(t, upTLS.URL)

	s := newSidecarTestServer(t, func(c *Config) {
		c.UpHTTPSPort = portNum(t, u)
		c.UpstreamScheme = "auto"
	})

	req := httptest.NewRequest(http.MethodGet, "http://example.test/tls", nil)
	req.RemoteAddr = "127.0.0.1:50001"
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "https-upstream-ok") {
		t.Fatalf("auto + 可信 XFP=https 应走 HTTPS 上游，实际 %d %s", rec.Code, rec.Body.String())
	}
	if gotXFP != "https" {
		t.Errorf("XFP 应透传为 https，实际 %q", gotXFP)
	}

	// 非回环直连伪造 XFP=https 时，auto 不应切换到 HTTPS 上游（仍走 HTTP）。
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "plain-ok")
	}))
	defer plain.Close()
	pu := mustParseURL(t, plain.URL)
	s2 := newSidecarTestServer(t, func(c *Config) {
		c.UpHTTPPort = portNum(t, pu)
		c.UpstreamScheme = "auto"
	})
	req2 := httptest.NewRequest(http.MethodGet, "http://example.test/plain", nil)
	req2.RemoteAddr = "192.0.2.50:40000"
	req2.Header.Set("X-Forwarded-Proto", "https")
	rec2 := httptest.NewRecorder()
	s2.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), "plain-ok") {
		t.Fatalf("非可信请求不应因 XFP 切换协议，实际 %d %s", rec2.Code, rec2.Body.String())
	}
}

// ---------------------------------------------------------------- Upgrade 识别

func TestIsUpgradeRequest(t *testing.T) {
	cases := []struct {
		name   string
		header map[string]string
		want   bool
	}{
		{"标准 websocket", map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"}, true},
		{"多 token Connection", map[string]string{"Connection": "keep-alive, Upgrade", "Upgrade": "h2c"}, true},
		{"缺少 Upgrade 头", map[string]string{"Connection": "Upgrade"}, false},
		{"缺少 Connection", map[string]string{"Upgrade": "websocket"}, false},
		{"普通请求", map[string]string{"Connection": "keep-alive"}, false},
		{"空请求", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/ws", nil)
			for k, v := range c.header {
				r.Header.Set(k, v)
			}
			if got := isUpgradeRequest(r); got != c.want {
				t.Errorf("isUpgradeRequest() = %v，want %v", got, c.want)
			}
		})
	}
}

// ---------------------------------------------------------------- overview 字段

func TestSidecarOverviewFields(t *testing.T) {
	s := newSidecarTestServer(t, nil)
	ov := s.overview()

	if ov["integration_mode"] != IntegrationSidecar {
		t.Errorf("overview.integration_mode 错误: %v", ov["integration_mode"])
	}
	if ov["listen_host"] != "127.0.0.1" {
		t.Errorf("overview.listen_host 错误: %v", ov["listen_host"])
	}
	if ov["upstream_scheme"] != "auto" {
		t.Errorf("overview.upstream_scheme 错误: %v", ov["upstream_scheme"])
	}
	wl, ok := ov["waf_listen"].(map[string]any)
	if !ok {
		t.Fatalf("overview.waf_listen 应为对象，实际 %T", ov["waf_listen"])
	}
	if wl["http"] != 18081 {
		t.Errorf("waf_listen.http 应为 18081，实际 %v", wl["http"])
	}
	if wl["https"] != nil {
		t.Errorf("sidecar 默认 waf_listen.https 应为 null，实际 %v", wl["https"])
	}
	// 既有字段不得删除。
	if _, ok := ov["listen"]; !ok {
		t.Error("overview.listen 字段被删除")
	}
	if _, ok := ov["sites_total"]; !ok {
		t.Error("overview.sites_total 字段被删除")
	}
}

// ---------------------------------------------------------------- CLI 保护

func TestCmdTakeoverBlockedInSidecar(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "a.test.conf")
	original := "server {\n    listen 80;\n    server_name a.test;\n}\n"
	writeFile(t, conf, original)

	setEnvForTest(t, map[string]string{
		"SHIELDWAF_INTEGRATION_MODE": "sidecar",
		"SHIELDWAF_VHOST_DIR":        dir,
	})

	code := cmdTakeover()
	if code != 1 {
		t.Fatalf("sidecar 模式下 takeover 应返回 1，实际 %d", code)
	}
	data, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != original {
		t.Fatalf("sidecar 模式下不应改写 Nginx 配置:\n%s", data)
	}
	if _, err := os.Stat(filepath.Join(dir, ".shieldwaf-backup")); !os.IsNotExist(err) {
		t.Fatal("sidecar 模式下不应创建接管备份目录")
	}
}

func TestCmdRestoreAllowedInSidecar(t *testing.T) {
	dir := t.TempDir()
	setEnvForTest(t, map[string]string{
		"SHIELDWAF_INTEGRATION_MODE": "nginx-sidecar",
		"SHIELDWAF_VHOST_DIR":        dir,
	})
	// restore/emergency 在两种模式下都必须可调用（空目录返回 restored=[]）。
	if code := cmdRestore(); code != 0 {
		t.Fatalf("sidecar 模式下 restore 应返回 0，实际 %d", code)
	}
}
