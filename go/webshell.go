package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// ---------------------------------------------------------------- 木马查杀（WebShell 静态扫描）

type webshellPattern struct {
	Rule     string
	Name     string
	Severity int
	re       *regexp.Regexp
}

var webshellPatterns = []webshellPattern{
	{"WS-PHP-001", "PHP eval 执行外部输入", 5, regexp.MustCompile(`(?i)\b(eval|assert)\s*\(\s*(\$_(POST|GET|REQUEST|COOKIE|SERVER)|base64_decode\s*\(\s*\$_|gzinflate\s*\(\s*base64_decode)`)},
	{"WS-PHP-002", "PHP 动态函数执行（$_POST 直接调用）", 5, regexp.MustCompile(`(?i)(call_user_func|array_map|preg_replace\s*\(\s*['"]/.*/e['"]|create_function)\s*\(\s*(\$_(POST|GET|REQUEST|COOKIE)|base64_decode)`)},
	{"WS-PHP-003", "PHP 系统命令执行", 4, regexp.MustCompile(`(?i)\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*(\$_(POST|GET|REQUEST|COOKIE)|base64_decode)`)},
	{"WS-PHP-004", "PHP 一句话木马特征（@eval/$_POST）", 5, regexp.MustCompile(`(?i)@?\s*eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\s*\[`)},
	{"WS-PHP-005", "PHP 混淆解码链（gzinflate/base64_decode/str_rot13）", 4, regexp.MustCompile(`(?i)(gzinflate|gzuncompress|str_rot13)\s*\(\s*(base64_decode|str_rot13)\s*\(`)},
	{"WS-PHP-006", "PHP 文件写入/上传后门（move_uploaded_file/file_put_contents 外部输入）", 4, regexp.MustCompile(`(?i)(file_put_contents|fwrite)\s*\(\s*(\$_FILES|php://input)`)},
	{"WS-JSP-001", "JSP Runtime.exec 外部输入", 5, regexp.MustCompile(`(?i)Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(`)},
	{"WS-JSP-002", "JSP 反射调用 / ScriptEngine 执行", 4, regexp.MustCompile(`(?i)(defineClass|new\s+ScriptEngineManager|ProcessBuilder\s*\(\s*request\.getParameter)`)},
	{"WS-ASP-001", "ASP/ASPX eval(request) 一句话", 5, regexp.MustCompile(`(?i)(eval\s*\(\s*Request|eval\s*\(\s*request\s*\(|Execute\s*\(\s*Request\s*\()`)},
	{"WS-ASP-002", "ASP/ASPX 命令执行", 4, regexp.MustCompile(`(?i)CreateObject\s*\(\s*["']WScript\.Shell["']`)},
}

var webshellSuspiciousExt = map[string]bool{".php": true, ".php3": true, ".php5": true, ".phtml": true, ".jsp": true, ".jspx": true, ".asp": true, ".aspx": true, ".ashx": true, ".cer": true}

const (
	wsMaxFileBytes = 2 * 1024 * 1024
	wsMaxFiles     = 20000
)

func isWebshellExt(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	if webshellSuspiciousExt[ext] {
		return true
	}
	// 双扩展名（.php.jpg / .php.xxx）
	lower := strings.ToLower(path)
	for e := range webshellSuspiciousExt {
		if strings.Contains(lower, e+".") && !strings.HasSuffix(lower, e) {
			return true
		}
	}
	return false
}

// scanWebshell 扫描给定目录/文件，返回报告（不修改任何文件）。
func (s *Server) scanWebshell(roots []string, maxFiles int) map[string]any {
	if maxFiles <= 0 || maxFiles > wsMaxFiles {
		maxFiles = wsMaxFiles
	}
	start := time.Now()
	report := map[string]any{"started_at": float64(start.Unix()), "roots": roots}
	findings := make([]map[string]any, 0)
	filesScanned, filesSkipped := 0, 0
	var sizeTotal int64
	seen := map[string]bool{}

	addFinding := func(path string, p webshellPattern, lineNo int, snippet string) {
		findings = append(findings, map[string]any{
			"path": path, "rule": p.Rule, "name": p.Name, "severity": p.Severity, "line": lineNo, "snippet": snippet,
		})
	}

	scanFile := func(path string) {
		if seen[path] {
			return
		}
		seen[path] = true
		if filesScanned >= maxFiles {
			filesSkipped++
			return
		}
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			return
		}
		if info.Size() > wsMaxFileBytes {
			filesSkipped++
			return
		}
		if !isWebshellExt(path) {
			return
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return
		}
		filesScanned++
		sizeTotal += int64(len(data))
		lines := strings.Split(string(data), "\n")
		for i, ln := range lines {
			for _, p := range webshellPatterns {
				if p.re.MatchString(ln) {
					snippet := strings.TrimSpace(ln)
					if len(snippet) > 160 {
						snippet = snippet[:160]
					}
					addFinding(path, p, i+1, snippet)
				}
			}
		}
	}

	for _, root := range roots {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		info, err := os.Stat(root)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			scanFile(root)
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			name := d.Name()
			if d.IsDir() {
				switch name {
				case ".git", "node_modules", "vendor", ".svn", "__pycache__":
					return filepath.SkipDir
				}
				return nil
			}
			scanFile(path)
			return nil
		})
	}

	report["files_scanned"] = filesScanned
	report["files_skipped"] = filesSkipped
	report["bytes_scanned"] = sizeTotal
	report["findings"] = findings
	report["finding_count"] = len(findings)
	report["elapsed_ms"] = time.Since(start).Milliseconds()
	report["finished_at"] = float64(time.Now().Unix())
	return report
}

// webshellRoots 决定扫描范围：显式传入 > 设置 webshell_roots > 站点根目录（来自 vhost 解析）。
func (s *Server) webshellRoots(explicit []string) []string {
	var roots []string
	for _, r := range explicit {
		if strings.TrimSpace(r) != "" {
			roots = append(roots, strings.TrimSpace(r))
		}
	}
	if len(roots) > 0 {
		return roots
	}
	if raw := strings.TrimSpace(s.store.Setting("webshell_roots")); raw != "" {
		for _, r := range splitList(raw) {
			if r != "" {
				roots = append(roots, r)
			}
		}
	}
	if len(roots) > 0 {
		return roots
	}
	for _, site := range ListSites(s.cfg.VhostDir) {
		if site.Root != "" {
			roots = append(roots, site.Root)
		}
	}
	return roots
}

// quarantineFile 隔离可疑文件：移动到 <data>/quarantine/ 并写清单。
func (s *Server) quarantineFile(path string) (map[string]any, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("只能隔离文件，不能隔离目录")
	}
	dir := filepath.Join(s.cfg.DataDir, "quarantine")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	name := fmt.Sprintf("%d-%s", time.Now().UnixNano(), filepath.Base(path))
	dst := filepath.Join(dir, name)
	if err := os.Rename(path, dst); err != nil {
		return nil, err
	}
	manifest := map[string]any{"original": path, "quarantined": dst, "at": float64(time.Now().Unix()), "size": info.Size()}
	data, _ := json.MarshalIndent(manifest, "", " ")
	_ = os.WriteFile(dst+".json", data, 0o600)
	return manifest, nil
}

// webshellScanAndStore 执行扫描并保存最近一次结果（供 GET /api/webshell/last 读取）。
func (s *Server) webshellScanAndStore(roots []string, maxFiles int) map[string]any {
	report := s.scanWebshell(roots, maxFiles)
	s.webshellMu.Lock()
	s.lastScan = report
	s.webshellMu.Unlock()
	if data, err := json.MarshalIndent(report, "", " "); err == nil {
		_ = writeFileAtomic(filepath.Join(s.cfg.DataDir, "webshell_report.json"), data, 0o600)
	}
	return report
}

// loadLastWebshellScan 从磁盘恢复最近一次扫描结果（进程重启后仍可查）。
func (s *Server) loadLastWebshellScan() map[string]any {
	s.webshellMu.Lock()
	defer s.webshellMu.Unlock()
	if s.lastScan != nil {
		return s.lastScan
	}
	data, err := os.ReadFile(filepath.Join(s.cfg.DataDir, "webshell_report.json"))
	if err != nil {
		return nil
	}
	var report map[string]any
	if json.Unmarshal(data, &report) != nil {
		return nil
	}
	s.lastScan = report
	return report
}

// 防止 bufio 未使用（保留给大文件逐行读取的扩展）
var _ = bufio.NewScanner
