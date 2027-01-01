package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStartAppBindFailure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		busyAdmin bool
		wantError string
	}{
		{name: "HTTPS", wantError: "HTTPS"},
		{name: "Admin", busyAdmin: true, wantError: "管理"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// 同时预留不同的回环端口，仅在启动前释放应由 StartApp 绑定的端口。
			reserve := func() net.Listener {
				t.Helper()
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = ln.Close() })
				return ln
			}
			httpLn, busy := reserve(), reserve()
			dir := t.TempDir()
			cfg := Config{
				Home: dir, DataDir: filepath.Join(dir, "data"), VhostDir: filepath.Join(dir, "vhosts"),
				TokenFile: filepath.Join(dir, "token"), PIDFile: filepath.Join(dir, "pid"),
				ListenHost: "127.0.0.1", AdminHost: "127.0.0.1", EnableHTTPS: true,
				HTTPPort: httpLn.Addr().(*net.TCPAddr).Port, HTTPSPort: busy.Addr().(*net.TCPAddr).Port,
			}
			free := []net.Listener{httpLn}
			if tc.busyAdmin {
				httpsLn := reserve()
				cfg.AdminPort = busy.Addr().(*net.TCPAddr).Port
				cfg.HTTPSPort = httpsLn.Addr().(*net.TCPAddr).Port
				free = append(free, httpsLn)
			}
			for _, ln := range free {
				if err := ln.Close(); err != nil {
					t.Fatal(err)
				}
			}

			app, err := StartApp(cfg)
			if app != nil {
				defer app.Stop()
				t.Fatal("端口被占用时不应返回运行中的 App")
			}
			var opErr *net.OpError
			if !errors.As(err, &opErr) || opErr.Op != "listen" || opErr.Addr.String() != busy.Addr().String() || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("应报告 %s 端口 %s 监听失败，实际: %v", tc.name, busy.Addr(), err)
			}
			if _, err := os.Stat(cfg.PIDFile); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("启动失败不应写入 PID 文件，stat: %v", err)
			}
			for _, ln := range free {
				rebound, err := net.Listen("tcp", ln.Addr().String())
				if err != nil {
					t.Errorf("启动失败后端口 %s 未释放: %v", ln.Addr(), err)
					continue
				}
				_ = rebound.Close()
			}
		})
	}
}
