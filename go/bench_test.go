package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// BenchmarkLoadEventHistory measures restart with a log that exceeds the in-memory window.
func BenchmarkLoadEventHistory(b *testing.B) {
	dir := b.TempDir()
	cfg := Config{DataDir: dir, VhostDir: filepath.Join(dir, "v")}
	line := `{"id":1,"ts":1700000000,"action":"block","host":"example.test","status":403}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), []byte(strings.Repeat(line, 4*maxEventsInMemory)), 0600); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		st := Store{cfg: cfg}
		st.loadEvents()
	}
}

// BenchmarkInspectRequest 只测规则引擎（无网络）。
func BenchmarkInspectRequest(b *testing.B) {
	dir := b.TempDir()
	st, _ := NewStore(Config{DataDir: dir, VhostDir: filepath.Join(dir, "v")})
	req := Req{Method: "GET", Path: "/api/items", Query: "id=42&page=2", Headers: map[string]string{
		"user-agent": "Mozilla/5.0", "accept": "text/html", "host": "example.com", "cookie": "sid=abc",
	}, Body: []byte(""), IP: "203.0.113.5", Host: "example.com"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		InspectRequest(st, req)
	}
}

// BenchmarkInspectRequestAttack 命中攻击规则时的开销。
func BenchmarkInspectRequestAttack(b *testing.B) {
	dir := b.TempDir()
	st, _ := NewStore(Config{DataDir: dir, VhostDir: filepath.Join(dir, "v")})
	req := Req{Method: "GET", Path: "/item", Query: "id=1%20union%20select%201,2,3",
		Headers: map[string]string{"user-agent": "Mozilla/5.0"}, IP: "203.0.113.5", Host: "example.com"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		InspectRequest(st, req)
	}
}

// BenchmarkProxyEndToEnd 走完整链路：客户端 → WAF(HTTP) → 上游（loopback），不使用 keep-alive 不算 DNS。
func BenchmarkProxyEndToEnd(b *testing.B) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	upPort, _ := strconv.Atoi(u.Port())

	dir := b.TempDir()
	cfg := Config{
		Home: dir, DataDir: filepath.Join(dir, "data"), TokenFile: filepath.Join(dir, "data", "token"),
		PIDFile: filepath.Join(dir, "data", "pid"), VhostDir: filepath.Join(dir, "vhosts"),
		HTTPPort: 0, HTTPSPort: 0, EnableHTTPS: false,
		UpHost: "127.0.0.1", UpHTTPPort: upPort, UpHTTPSPort: 1,
		AdminHost: "127.0.0.1", AdminPort: 0,
		BodyInspectLimit: 128 * 1024, BodyHardLimit: 16 * 1024 * 1024, UpstreamTimeout: 10_000_000_000,
	}
	app, err := StartApp(cfg)
	if err != nil {
		b.Fatal(err)
	}
	defer app.Stop()
	_ = os.Remove(cfg.PIDFile)
	app.srv.store.SetSetting("cc_enabled", "0") // 压测期间关闭 CC 限流，避免把 429 算进来

	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 64}}
	target := fmt.Sprintf("http://127.0.0.1:%d/hello", app.httpPortActual)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req, _ := http.NewRequest("GET", target, nil)
		req.Host = "example.com"
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := client.Do(req)
		if err != nil {
			b.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			b.Fatalf("status %d", resp.StatusCode)
		}
	}
}

func BenchmarkProxyEndToEndParallel(b *testing.B) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	upPort, _ := strconv.Atoi(u.Port())

	dir := b.TempDir()
	cfg := Config{
		Home: dir, DataDir: filepath.Join(dir, "data"), TokenFile: filepath.Join(dir, "data", "token"),
		PIDFile: filepath.Join(dir, "data", "pid"), VhostDir: filepath.Join(dir, "vhosts"),
		HTTPPort: 0, HTTPSPort: 0, EnableHTTPS: false,
		UpHost: "127.0.0.1", UpHTTPPort: upPort, UpHTTPSPort: 1,
		AdminHost: "127.0.0.1", AdminPort: 0,
		BodyInspectLimit: 128 * 1024, BodyHardLimit: 16 * 1024 * 1024, UpstreamTimeout: 10_000_000_000,
	}
	app, err := StartApp(cfg)
	if err != nil {
		b.Fatal(err)
	}
	defer app.Stop()
	_ = os.Remove(cfg.PIDFile)
	app.srv.store.SetSetting("cc_enabled", "0")

	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 128, MaxConnsPerHost: 0}}
	target := fmt.Sprintf("http://127.0.0.1:%d/hello", app.httpPortActual)
	b.SetParallelism(8)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req, _ := http.NewRequest("GET", target, nil)
			req.Host = "example.com"
			req.Header.Set("User-Agent", "Mozilla/5.0")
			resp, err := client.Do(req)
			if err != nil {
				b.Fatal(err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	})
}

var _ = strings.TrimSpace

// BenchmarkDirectUpstream 直连上游（不经 WAF），用来对比 WAF 的额外开销。
func BenchmarkDirectUpstream(b *testing.B) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	defer up.Close()
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 64}}
	target := up.URL + "/hello"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req, _ := http.NewRequest("GET", target, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := client.Do(req)
		if err != nil {
			b.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

// BenchmarkDirectUpstreamParallel 直连上游（并行），与 BenchmarkProxyEndToEndParallel 对照。
func BenchmarkDirectUpstreamParallel(b *testing.B) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	defer up.Close()
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 128}}
	target := up.URL + "/hello"
	b.SetParallelism(8)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req, _ := http.NewRequest("GET", target, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0")
			resp, err := client.Do(req)
			if err != nil {
				b.Fatal(err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	})
}
