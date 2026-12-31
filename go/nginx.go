package main

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	vhostMarker     = "# shieldwaf-managed"
	vhostMarkerNote = "# shieldwaf-managed：由 ShieldWAF 接管 80/443，回源到本机回环端口（不要手动删除本行）"
	backupSuffix    = ".swaf.bak"
)

var (
	reListen     = regexp.MustCompile(`^(\s*)listen\s+([^;]+);\s*$`)
	reServerName = regexp.MustCompile(`^\s*server_name\s+([^;]+);`)
	reSSLCert    = regexp.MustCompile(`^\s*ssl_certificate\s+([^;]+);`)
	reSSLKey     = regexp.MustCompile(`^\s*ssl_certificate_key\s+([^;]+);`)
	reRoot       = regexp.MustCompile(`^\s*root\s+([^;]+);`)
	reProxyPass  = regexp.MustCompile(`^\s*proxy_pass\s+([^;]+);`)
)

type vhostInfo struct {
	Names    []string
	Listens  []string
	SSLCert  string
	SSLKey   string
	Root     string
	Proxies  []string
	Hijacked bool
}

// Site 是 /api/sites 的返回项（与 v1.0 的字段保持一致）。
type Site struct {
	Host      string   `json:"host"`
	File      string   `json:"file"`
	SSL       bool     `json:"ssl"`
	Root      string   `json:"root"`
	Listens   []string `json:"listens"`
	TakenOver bool     `json:"taken_over"`
	Mode      string   `json:"mode"`
	Names     []string `json:"names,omitempty"`
}

func splitHostPort(token string) (string, string) {
	if strings.HasPrefix(token, "[") {
		if i := strings.Index(token, "]"); i >= 0 {
			rest := strings.TrimPrefix(token[i+1:], ":")
			return token[:i+1], rest
		}
	}
	if i := strings.LastIndex(token, ":"); i >= 0 {
		return token[:i], token[i+1:]
	}
	return "", token
}

func parseVhost(text string) vhostInfo {
	v := vhostInfo{Hijacked: strings.Contains(text, vhostMarker)}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if m := reServerName.FindStringSubmatch(raw); m != nil {
			for _, n := range strings.Fields(m[1]) {
				if n != "_" {
					v.Names = append(v.Names, n)
				}
			}
			continue
		}
		if m := reListen.FindStringSubmatch(strings.TrimRight(raw, "\r")); m != nil {
			tokens := strings.Fields(m[2])
			if len(tokens) > 0 {
				_, port := splitHostPort(tokens[0])
				ssl := false
				for _, t := range tokens[1:] {
					if t == "ssl" {
						ssl = true
					}
				}
				label := tokens[0]
				if ssl {
					label += " ssl"
				}
				v.Listens = append(v.Listens, label)
				_ = port
			}
			continue
		}
		if m := reSSLCert.FindStringSubmatch(raw); m != nil && v.SSLCert == "" {
			v.SSLCert = strings.Trim(strings.TrimSpace(m[1]), `"'`)
			continue
		}
		if m := reSSLKey.FindStringSubmatch(raw); m != nil && v.SSLKey == "" {
			v.SSLKey = strings.Trim(strings.TrimSpace(m[1]), `"'`)
			continue
		}
		if m := reRoot.FindStringSubmatch(raw); m != nil && v.Root == "" {
			v.Root = strings.Trim(strings.TrimSpace(m[1]), `"'`)
			continue
		}
		if m := reProxyPass.FindStringSubmatch(raw); m != nil {
			v.Proxies = append(v.Proxies, strings.TrimSpace(m[1]))
		}
	}
	return v
}

func siteFiles(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		if strings.HasSuffix(name, ".conf") || strings.HasSuffix(name, ".txt") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out
}

// ListSites 解析宝塔站点配置目录。
func ListSites(dir string) []Site {
	var out []Site
	for _, p := range siteFiles(dir) {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		info := parseVhost(string(data))
		if len(info.Names) == 0 && len(info.Listens) == 0 {
			continue
		}
		names := info.Names
		if len(names) == 0 {
			names = []string{"(未命名)"}
		}
		for _, n := range names {
			out = append(out, Site{Host: n, File: filepath.Base(p), SSL: info.SSLCert != "", Root: info.Root,
				Listens: info.Listens, TakenOver: info.Hijacked, Names: names})
		}
	}
	return out
}

// SSLCerts 返回 host → (证书, 私钥) 的映射（按 SNI 选证书用）。
func SSLCerts(dir string) map[string][2]string {
	out := map[string][2]string{}
	for _, p := range siteFiles(dir) {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		info := parseVhost(string(data))
		if info.SSLCert == "" || info.SSLKey == "" {
			continue
		}
		for _, n := range info.Names {
			key := strings.ToLower(n)
			if _, exists := out[key]; !exists {
				out[key] = [2]string{info.SSLCert, info.SSLKey}
			}
		}
	}
	return out
}

// rewriteListenLine 把 listen 80 / 443 改到回环端口；其他端口返回原样。
func rewriteListenLine(raw string, httpPort, httpsPort int) (string, bool) {
	m := reListen.FindStringSubmatch(raw)
	if m == nil {
		return raw, false
	}
	indent, body := m[1], m[2]
	tokens := strings.Fields(body)
	if len(tokens) == 0 {
		return raw, false
	}
	_, port := splitHostPort(tokens[0])
	rest := tokens[1:]
	join := func(newPort string) string {
		head := indent + "listen 127.0.0.1:" + newPort
		if len(rest) > 0 {
			head += " " + strings.Join(rest, " ")
		}
		return head + ";"
	}
	switch port {
	case "443":
		return join(itoa(httpsPort)), true
	case "80":
		return join(itoa(httpPort)), true
	}
	return raw, false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func backupDir(dir string) string { return filepath.Join(dir, ".shieldwaf-backup") }

// Takeover 把站点 listen 80/443 改到回环端口并备份原文件；幂等。
func Takeover(dir string, httpPort, httpsPort int) (changed, skipped []string, err error) {
	if err = os.MkdirAll(backupDir(dir), 0o700); err != nil {
		return nil, nil, err
	}
	for _, p := range siteFiles(dir) {
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			continue
		}
		lines := strings.Split(string(data), "\n")
		touched := false
		for i, raw := range lines {
			trimmed := strings.TrimRight(raw, "\r")
			if nl, ok := rewriteListenLine(trimmed, httpPort, httpsPort); ok && nl != trimmed {
				lines[i] = nl
				touched = true
			}
		}
		if !touched {
			skipped = append(skipped, filepath.Base(p))
			continue
		}
		bak := filepath.Join(backupDir(dir), filepath.Base(p)+backupSuffix)
		if _, err := os.Stat(bak); os.IsNotExist(err) {
			_ = os.WriteFile(bak, data, 0o600)
		}
		body := strings.Join(lines, "\n")
		if !strings.Contains(body, vhostMarker) {
			body = vhostMarkerNote + "\n" + body
		}
		tmp := p + ".swaf.tmp"
		if werr := os.WriteFile(tmp, []byte(body), 0o644); werr != nil {
			return changed, skipped, werr
		}
		if rerr := os.Rename(tmp, p); rerr != nil {
			return changed, skipped, rerr
		}
		changed = append(changed, filepath.Base(p))
	}
	return changed, skipped, nil
}

// Restore 用备份覆盖回原始配置（应急恢复 / 卸载）。
func Restore(dir string) ([]string, error) {
	entries, err := os.ReadDir(backupDir(dir))
	if err != nil {
		return nil, nil
	}
	var restored []string
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, backupSuffix) {
			continue
		}
		target := filepath.Join(dir, strings.TrimSuffix(name, backupSuffix))
		src := filepath.Join(backupDir(dir), name)
		data, rerr := os.ReadFile(src)
		if rerr != nil {
			continue
		}
		if werr := os.WriteFile(target, data, 0o644); werr != nil {
			continue
		}
		_ = os.Remove(src)
		restored = append(restored, filepath.Base(target))
	}
	sort.Strings(restored)
	return restored, nil
}

// TakenOverCount 已接管（被改写 listen）的站点配置数。
func TakenOverCount(dir string) int {
	n := 0
	for _, p := range siteFiles(dir) {
		if data, err := os.ReadFile(p); err == nil && strings.Contains(string(data), vhostMarker) {
			n++
		}
	}
	return n
}
