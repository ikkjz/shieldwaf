package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ---------------------------------------------------------------- btwaf / ModSecurity 冲突检测
//
// 只做检测与提示，不自动隔离或修改第三方配置（与宝塔 WAF、ModSecurity 的隔离/恢复必须由人工决定）。

type conflictItem struct {
	Type       string `json:"type"`     // btwaf / modsecurity / port
	Severity   string `json:"severity"` // high / medium / low
	Path       string `json:"path,omitempty"`
	Message    string `json:"message"`
	Suggestion string `json:"suggestion"`
}

type conflictEnv struct {
	NginxConf string   // nginx 主配置路径
	VhostDir  string   // 站点配置目录
	BtwafDir  string   // 宝塔 WAF 安装目录（默认 /www/server/btwaf）
	ExtraDirs []string // 额外的模块目录，例如 /etc/nginx/modules-enabled
	HTTPPort  int      // 本 WAF 对外 HTTP 端口（用于判断端口占用是否是自己）
	HTTPSPort int
	ProbePort bool // 是否实际探测端口（测试里关掉）
}

func defaultConflictEnv(cfg Config) conflictEnv {
	env := conflictEnv{
		NginxConf: "/etc/nginx/nginx.conf",
		VhostDir:  cfg.VhostDir,
		BtwafDir:  "/www/server/btwaf",
		ExtraDirs: []string{"/etc/nginx/modules-enabled", "/www/server/nginx/conf", "/usr/lib/nginx/modules"},
		HTTPPort:  cfg.HTTPPort, HTTPSPort: cfg.HTTPSPort, ProbePort: true,
	}
	if _, err := os.Stat("/www/server/nginx/conf/nginx.conf"); err == nil {
		env.NginxConf = "/www/server/nginx/conf/nginx.conf"
	}
	return env
}

func scanFileForMarkers(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.ToLower(string(data))
}

// detectConflicts 扫描 nginx 配置与模块目录，找 btwaf / ModSecurity 的痕迹与端口占用。
func detectConflicts(env conflictEnv) []conflictItem {
	var items []conflictItem
	add := func(it conflictItem) { items = append(items, it) }

	// 1) nginx 主配置 / 站点配置里引用 btwaf 或 modsecurity
	files := []string{}
	if env.NginxConf != "" {
		files = append(files, env.NginxConf)
	}
	if env.VhostDir != "" {
		if entries, err := os.ReadDir(env.VhostDir); err == nil {
			for _, e := range entries {
				if !e.IsDir() {
					files = append(files, filepath.Join(env.VhostDir, e.Name()))
				}
			}
		}
	}
	btwafHit, modsecHit := "", ""
	for _, f := range files {
		lower := scanFileForMarkers(f)
		if lower == "" {
			continue
		}
		if btwafHit == "" && (strings.Contains(lower, "btwaf") || strings.Contains(lower, "bt_waf")) {
			btwafHit = f
		}
		if modsecHit == "" && (strings.Contains(lower, "modsecurity") || strings.Contains(lower, "ngx_http_modsecurity")) {
			modsecHit = f
		}
	}
	if btwafHit != "" {
		add(conflictItem{Type: "btwaf", Severity: "high", Path: btwafHit,
			Message:    "检测到 nginx 配置引用了宝塔 WAF（btwaf），与本 WAF 同时接管 80/443 会冲突或双重检测",
			Suggestion: "二者只保留一个：停用宝塔 WAF 的 nginx 钩子（面板里关闭 WAF）后再启用本 WAF；隔离/恢复请人工确认，本工具不会自动修改第三方配置"})
	}
	if modsecHit != "" {
		add(conflictItem{Type: "modsecurity", Severity: "high", Path: modsecHit,
			Message:    "检测到 ModSecurity（ngx_http_modsecurity）配置，可能与 CRS 第二层规则重复检测",
			Suggestion: "保留其一，或在 ModSecurity 里关闭对应规则；修改前先备份配置"})
	}

	// 2) 宝塔 WAF 目录 / 模块文件
	if env.BtwafDir != "" {
		if _, err := os.Stat(env.BtwafDir); err == nil {
			add(conflictItem{Type: "btwaf", Severity: "medium", Path: env.BtwafDir,
				Message:    "存在宝塔 WAF 安装目录（/www/server/btwaf），可能仍在运行",
				Suggestion: "确认宝塔 WAF 已停用；不要直接删除目录，先在面板里关闭"})
		}
	}
	for _, dir := range env.ExtraDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := strings.ToLower(e.Name())
			if strings.Contains(name, "modsecurity") || strings.Contains(name, "btwaf") {
				kind := "modsecurity"
				if strings.Contains(name, "btwaf") {
					kind = "btwaf"
				}
				add(conflictItem{Type: kind, Severity: "medium", Path: filepath.Join(dir, e.Name()),
					Message:    "发现相关模块/配置：" + e.Name(),
					Suggestion: "确认该模块是否已被 nginx 加载；如不使用请人工停用"})
			}
		}
	}

	// 3) 端口占用（80/443 已被别的进程监听）
	if env.ProbePort {
		check := func(port int, proto string) {
			if port <= 0 {
				return
			}
			c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
			if err != nil {
				return
			}
			c.Close()
			add(conflictItem{Type: "port", Severity: "medium", Path: fmt.Sprintf("tcp/%d", port),
				Message:    fmt.Sprintf("端口 %d（%s）已有进程在监听；如果这不是本 WAF 自己，说明被 nginx 或其它服务占用", port, proto),
				Suggestion: "确认监听进程（ss -lntp / netstat -ano），接管 80/443 前先停掉占用方或改用 sidecar 模式"})
		}
		check(env.HTTPPort, "HTTP")
		check(env.HTTPSPort, "HTTPS")
	}
	return items
}

// conflictStatus 供 API 调用。
func (s *Server) conflictStatus() map[string]any {
	env := defaultConflictEnv(s.cfg)
	items := detectConflicts(env)
	if items == nil {
		items = []conflictItem{}
	}
	return map[string]any{
		"items": items, "count": len(items),
		"checked_at": float64(time.Now().Unix()),
		"note":       "只做检测与提示，不自动隔离第三方 WAF",
		"env":        map[string]any{"nginx_conf": env.NginxConf, "vhost_dir": env.VhostDir, "btwaf_dir": env.BtwafDir},
	}
}
