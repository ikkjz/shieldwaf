package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Version 由 -ldflags "-X main.Version=..." 覆盖（见 .github/workflows/release.yml）。
var Version = "2.1.0"

// ---------------------------------------------------------------- App

type App struct {
	cfg                                              Config
	srv                                              *Server
	httpLn, httpsLn, adminLn                         net.Listener
	httpSrv, httpsSrv, adminSrv                      *http.Server
	stopOnce                                         sync.Once
	stopCh                                           chan struct{}
	httpPortActual, httpsPortActual, adminPortActual int
}

func ensureToken(cfg Config) string {
	if b, err := os.ReadFile(cfg.TokenFile); err == nil {
		if t := strings.TrimSpace(string(b)); t != "" {
			return t
		}
	}
	_ = os.MkdirAll(filepath.Dir(cfg.TokenFile), 0o700)
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	token := hex.EncodeToString(buf)
	_ = os.WriteFile(cfg.TokenFile, []byte(token), 0o600)
	return token
}

// StartApp 启动 HTTP 代理、HTTPS 代理（按 SNI 选证书）与管理 API。
func StartApp(cfg Config) (*App, error) {
	st, err := NewStore(cfg)
	if err != nil {
		return nil, err
	}
	srv := NewServer(cfg, st)
	srv.adminToken = ensureToken(cfg)
	a := &App{cfg: cfg, srv: srv, stopCh: make(chan struct{})}
	srv.shutdown = a.Stop

	httpLn, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", cfg.HTTPPort))
	if err != nil {
		return nil, fmt.Errorf("监听 HTTP 端口失败: %w", err)
	}
	a.httpLn = httpLn
	a.httpPortActual = httpLn.Addr().(*net.TCPAddr).Port
	a.httpSrv = &http.Server{Handler: srv, ReadHeaderTimeout: 15 * time.Second}
	go func() { _ = a.httpSrv.Serve(httpLn) }()

	if cfg.EnableHTTPS {
		if httpsLn, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", cfg.HTTPSPort)); err == nil {
			a.httpsLn = httpsLn
			a.httpsPortActual = httpsLn.Addr().(*net.TCPAddr).Port
			tlsCfg := &tls.Config{GetCertificate: srv.certs.GetCertificate, MinVersion: tls.VersionTLS12}
			a.httpsSrv = &http.Server{Handler: srv, TLSConfig: tlsCfg, ReadHeaderTimeout: 15 * time.Second}
			// 在 TLS 握手之前先嗅探 ClientHello 算 JA3/JA4 指纹（fpListener 把字节原样交回）
			fpLn := &fpListener{Listener: httpsLn, fp: srv.fp}
			go func() { _ = a.httpsSrv.ServeTLS(fpLn, "", "") }()
		}
	}

	adminLn, err := net.Listen("tcp", net.JoinHostPort(cfg.AdminHost, strconv.Itoa(cfg.AdminPort)))
	if err != nil {
		_ = a.httpSrv.Close()
		return nil, fmt.Errorf("监听管理端口失败: %w", err)
	}
	a.adminLn = adminLn
	a.adminPortActual = adminLn.Addr().(*net.TCPAddr).Port
	a.adminSrv = &http.Server{Handler: srv.adminHandler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = a.adminSrv.Serve(adminLn) }()

	go srv.certs.RefreshLoop(a.stopCh)
	go srv.rulepackLoop(a.stopCh)
	_ = os.MkdirAll(filepath.Dir(cfg.PIDFile), 0o700)
	_ = os.WriteFile(cfg.PIDFile, []byte(strconv.Itoa(os.Getpid())), 0o600)
	return a, nil
}

// Stop 关闭全部监听（可重复调用）。
func (a *App) Stop() {
	a.stopOnce.Do(func() {
		close(a.stopCh)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		for _, srv := range []*http.Server{a.httpSrv, a.httpsSrv, a.adminSrv} {
			if srv != nil {
				_ = srv.Shutdown(ctx)
			}
		}
		_ = os.Remove(a.cfg.PIDFile)
	})
}

// ---------------------------------------------------------------- admin client

func adminCall(method, path string, payload map[string]any) (map[string]any, error) {
	cfg := LoadConfig()
	url := fmt.Sprintf("http://%s:%d%s", cfg.AdminHost, cfg.AdminPort, path)
	var body io.Reader
	if payload != nil {
		b, _ := json.Marshal(payload)
		body = strings.NewReader(string(b))
	}
	req, _ := http.NewRequest(method, url, body)
	req.Header.Set("Content-Type", "application/json")
	if tok, err := os.ReadFile(cfg.TokenFile); err == nil {
		req.Header.Set("X-Waf-Token", strings.TrimSpace(string(tok)))
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	if err := json.Unmarshal(data, &out); err != nil {
		return map[string]any{"ok": false, "error": fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))}, nil
	}
	return out, nil
}

// ---------------------------------------------------------------- CLI

func main() {
	args := os.Args[1:]
	cmd := "run"
	if len(args) > 0 {
		cmd = args[0]
		args = args[1:]
	}
	var code int
	switch cmd {
	case "run", "serve":
		code = cmdRun()
	case "status":
		code = cmdStatus()
	case "stop":
		code = cmdStop()
	case "ban":
		code = cmdBan(args)
	case "unban":
		code = cmdUnban(args)
	case "simulate":
		code = cmdSimulate(args)
	case "sites":
		code = cmdSites()
	case "events":
		code = cmdEvents(args)
	case "takeover", "take-over":
		code = cmdTakeover()
	case "restore", "emergency":
		code = cmdRestore()
	case "watchdog":
		code = cmdWatchdog(args)
	case "rulepack-keygen":
		code = cmdRulepackKeygen()
	case "rulepack-sign":
		code = cmdRulepackSign(args)
	case "rulepack-import":
		code = cmdRulepackImport(args)
	case "rulepack-sync":
		code = cmdRulepackSync()
	case "version", "-v", "--version":
		fmt.Println("shieldwafd", Version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "未知命令: %s\n", cmd)
		usage()
		code = 2
	}
	os.Exit(code)
}

func usage() {
	fmt.Println("用法: shieldwafd <run|status|stop|sites|events|ban|unban|simulate|takeover|restore|watchdog|rulepack-keygen|rulepack-sign|rulepack-import|rulepack-sync|version>")
}

// cmdRulepackSync 通过管理 API 触发一次规则包在线同步（POST /api/rulepacks/sync）。
func cmdRulepackSync() int {
	res, err := adminCall("POST", "/api/rulepacks/sync", map[string]any{})
	if err != nil {
		fmt.Println("同步失败:", err)
		return 1
	}
	if okv, _ := res["ok"].(bool); !okv {
		fmt.Println("同步失败:", res["error"])
		return 1
	}
	fmt.Println("规则包同步完成，导入", res["imported"], "条")
	return 0
}

func cmdRun() int {
	cfg := LoadConfig()
	app, err := StartApp(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "启动失败:", err)
		return 1
	}
	httpsDesc := "-"
	if app.httpsSrv != nil {
		httpsDesc = ":" + strconv.Itoa(app.httpsPortActual)
	}
	fmt.Printf("shieldwafd %s 已启动：HTTP :%d  HTTPS %s  管理 API :%d\n", Version, app.httpPortActual, httpsDesc, app.adminPortActual)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	app.Stop()
	return 0
}

func cmdStatus() int {
	health, err := adminCall("GET", "/api/health", nil)
	if err != nil {
		fmt.Println("stopped:", err)
		return 1
	}
	if ok, _ := health["ok"].(bool); !ok {
		fmt.Println("stopped")
		return 1
	}
	ov, err := adminCall("GET", "/api/overview", nil)
	if err != nil {
		fmt.Println("overview error:", err)
		return 1
	}
	fmt.Printf("shieldwafd %v 运行中，已运行 %v 秒\n", ov["version"], ov["uptime"])
	fmt.Printf("  站点 %v 个，受保护 %v 个，已接管 %v 个\n", ov["sites_total"], ov["sites_protected"], ov["taken_over"])
	fmt.Printf("  规则 %v / %v 启用\n", ov["rules_enabled"], ov["rules_total"])
	fmt.Printf("  今日事件 %v，拦截 %v，封禁中 IP %v\n", ov["events_today"], ov["blocked_today"], ov["bans_active"])
	return 0
}

func cmdStop() int {
	res, err := adminCall("POST", "/api/shutdown", map[string]any{})
	if err != nil || res["ok"] != true {
		fmt.Println("stop failed:", err, res)
		return 1
	}
	fmt.Println("stopped")
	return 0
}

func cmdBan(args []string) int {
	if len(args) == 0 {
		fmt.Println("用法: ban <ip> [minutes] [reason]")
		return 2
	}
	minutes := 60
	if len(args) > 1 {
		if n, err := strconv.Atoi(args[1]); err == nil {
			minutes = n
		}
	}
	reason := "manual"
	if len(args) > 2 {
		reason = strings.Join(args[2:], " ")
	}
	res, err := adminCall("POST", "/api/bans/add", map[string]any{"ip": args[0], "minutes": minutes, "reason": reason})
	fmt.Println(mustJSON(res, err))
	return boolCode(res)
}

func cmdUnban(args []string) int {
	if len(args) == 0 {
		fmt.Println("用法: unban <ip>")
		return 2
	}
	res, err := adminCall("POST", "/api/bans/remove", map[string]any{"ip": args[0]})
	fmt.Println(mustJSON(res, err))
	return boolCode(res)
}

func cmdSimulate(args []string) int {
	url := "/"
	if len(args) > 0 {
		url = args[0]
	}
	res, err := adminCall("POST", "/api/simulate", map[string]any{"method": "GET", "url": url})
	if err != nil {
		fmt.Println(err)
		return 1
	}
	if v, ok := res["verdict"].(map[string]any); ok {
		fmt.Printf("%v  规则=%v  %v\n", strings.ToUpper(fmt.Sprint(v["action"])), v["rule_id"], v["name"])
		return 0
	}
	fmt.Println(mustJSON(res, nil))
	return 1
}

func cmdSites() int {
	res, err := adminCall("GET", "/api/sites", nil)
	if err != nil {
		fmt.Println(err)
		return 1
	}
	list, _ := res["sites"].([]any)
	for _, it := range list {
		m, _ := it.(map[string]any)
		fmt.Printf("%-32v mode=%-8v ssl=%-5v taken_over=%v\n", m["host"], m["mode"], m["ssl"], m["taken_over"])
	}
	return 0
}

func cmdEvents(args []string) int {
	limit := "20"
	if len(args) > 0 {
		limit = args[0]
	}
	res, err := adminCall("GET", "/api/events?limit="+limit, nil)
	if err != nil {
		fmt.Println(err)
		return 1
	}
	list, _ := res["events"].([]any)
	for _, it := range list {
		m, _ := it.(map[string]any)
		ts, _ := m["ts"].(float64)
		fmt.Printf("%s %-15v %-7v %-12v %v\n", time.Unix(int64(ts), 0).Format("01-02 15:04:05"), m["ip"], m["action"], m["rule_id"], m["path"])
	}
	return 0
}

func cmdTakeover() int {
	cfg := LoadConfig()
	changed, skipped, err := Takeover(cfg.VhostDir, cfg.UpHTTPPort, cfg.UpHTTPSPort)
	if err != nil {
		fmt.Println("takeover failed:", err)
		return 1
	}
	fmt.Printf("changed=%v skipped=%v http=%d https=%d\n", changed, skipped, cfg.UpHTTPPort, cfg.UpHTTPSPort)
	fmt.Println("接下来：nginx -s reload，然后启动 shieldwafd")
	return 0
}

func cmdRestore() int {
	cfg := LoadConfig()
	restored, err := Restore(cfg.VhostDir)
	if err != nil {
		fmt.Println("restore failed:", err)
		return 1
	}
	fmt.Printf("restored=%v\n", restored)
	fmt.Println("接下来：nginx -s reload")
	return 0
}

// cmdWatchdog 简易看门狗：轮询 /api/health，连续失败达到阈值执行重启命令。
func cmdWatchdog(args []string) int {
	cfg := LoadConfig()
	target := cfg.WatchTarget
	if target == "" {
		target = fmt.Sprintf("http://%s:%d/api/health", cfg.AdminHost, cfg.AdminPort)
	}
	cmd := cfg.WatchCommand
	if cmd == "" {
		cmd = "systemctl restart shieldwafd"
	}
	failures := 0
	client := &http.Client{Timeout: 5 * time.Second}
	for {
		resp, err := client.Get(target)
		ok := false
		if err == nil {
			ok = resp.StatusCode == 200
			resp.Body.Close()
		}
		if ok {
			failures = 0
		} else {
			failures++
			if failures >= 3 {
				fmt.Printf("[watchdog] %s 连续失败 %d 次，执行: %s\n", time.Now().Format("15:04:05"), failures, cmd)
				_ = exec.Command("bash", "-c", cmd).Run()
				failures = 0
			}
		}
		time.Sleep(10 * time.Second)
	}
}

func cmdRulepackKeygen() int {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Println(err)
		return 1
	}
	fmt.Println("private (hex):", hex.EncodeToString(priv))
	fmt.Println("public  (hex):", hex.EncodeToString(pub))
	return 0
}

func cmdRulepackSign(args []string) int {
	if len(args) < 2 {
		fmt.Println("用法: rulepack-sign <pack.json> <privkey-hex>")
		return 2
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Println(err)
		return 1
	}
	var pack RulePack
	if err := json.Unmarshal(data, &pack); err != nil {
		fmt.Println("JSON 解析失败:", err)
		return 1
	}
	privBytes, err := hex.DecodeString(args[1])
	if err != nil || len(privBytes) != ed25519.PrivateKeySize {
		fmt.Println("私钥格式无效（需要 64 字节 hex）")
		return 1
	}
	SignPack(&pack, ed25519.PrivateKey(privBytes))
	out, _ := json.MarshalIndent(pack, "", " ")
	fmt.Println(string(out))
	return 0
}

func cmdRulepackImport(args []string) int {
	if len(args) < 1 {
		fmt.Println("用法: rulepack-import <pack.json> [pubkey-base64|hex]")
		return 2
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Println(err)
		return 1
	}
	payload := map[string]any{"content": string(data)}
	if len(args) > 1 {
		payload["pubkey"] = args[1]
	}
	res, err := adminCall("POST", "/api/rulepacks/import", payload)
	fmt.Println(mustJSON(res, err))
	return boolCode(res)
}

func mustJSON(v any, err error) string {
	if err != nil {
		return err.Error()
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

func boolCode(v map[string]any) int {
	if v != nil {
		if ok, _ := v["ok"].(bool); ok {
			return 0
		}
	}
	return 1
}
