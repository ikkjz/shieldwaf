package main

import (
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
)

// Req 是检测引擎看到的规范化请求。
type Req struct {
	Method  string
	Path    string
	Query   string
	Headers map[string]string // key 全小写
	Body    []byte
	IP      string
	Host    string
	TLS     string // "ja3=<md5> ja4=<...>"（HTTPS 连接才有）
}

type Match struct {
	RuleID   string `json:"rule_id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Severity int    `json:"severity"`
	Action   string `json:"action"`
	Target   string `json:"target"`
}

type Verdict struct {
	Action   string  `json:"action"` // block / log / pass
	RuleID   string  `json:"rule_id"`
	Name     string  `json:"name"`
	Category string  `json:"category"`
	Severity int     `json:"severity"`
	Matches  []Match `json:"matches"`
	Note     string  `json:"note"`
}

// decodeValue 最多两层 URL 解码，并去掉空字节（防 %2527 这类编码绕过）。
func decodeValue(raw string) string {
	s := raw
	for i := 0; i < 2; i++ {
		next, err := url.QueryUnescape(s)
		if err != nil || next == s {
			break
		}
		s = next
	}
	return strings.ReplaceAll(s, "\x00", "")
}

func headerText(h map[string]string) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(h[k])
		b.WriteString("\n")
	}
	return b.String()
}

func ipIn(ip, value string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	if strings.Contains(value, "/") {
		p, err := netip.ParsePrefix(value)
		if err != nil {
			return false
		}
		return p.Contains(addr)
	}
	v, err := netip.ParseAddr(value)
	if err != nil {
		return false
	}
	return v == addr
}

func validIPOrCIDR(value string) bool {
	if strings.Contains(value, "/") {
		_, err := netip.ParsePrefix(value)
		return err == nil
	}
	_, err := netip.ParseAddr(value)
	return err == nil
}

func isInternalIP(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast()
}

func whitelisted(list []Whitelist, ip, path string) (bool, string) {
	for _, w := range list {
		switch w.Kind {
		case "ip":
			if ipIn(ip, w.Value) {
				return true, "ip:" + w.Value
			}
		case "path":
			if strings.HasPrefix(path, w.Value) {
				return true, "path:" + w.Value
			}
		}
	}
	return false, ""
}

func ruleExempt(list []Whitelist, ruleID, path string) bool {
	for _, w := range list {
		if w.Kind != "rule" {
			continue
		}
		rid, prefix, _ := strings.Cut(w.Value, ":")
		if rid == ruleID && strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// InspectRequest 跑一遍规则引擎：白名单 → 规则匹配 → 处置建议。
func InspectRequest(st *Store, r Req) Verdict {
	pathDec := decodeValue(r.Path)
	queryDec := decodeValue(r.Query)
	body := r.Body
	if int64(len(body)) > 131072 {
		body = body[:131072]
	}
	headerPre := decodeValue(headerText(r.Headers))
	ua := r.Headers["user-agent"]
	cookie := r.Headers["cookie"]

	fields := map[string]string{
		"url":     pathDec + map[bool]string{true: "?" + queryDec, false: ""}[queryDec != ""],
		"path":    pathDec,
		"query":   queryDec,
		"body":    decodeValue(string(body)),
		"ua":      ua,
		"headers": headerPre,
		"cookie":  decodeValue(cookie),
		"method":  strings.ToUpper(r.Method),
		"tls":     r.TLS,
	}

	wl := st.Whitelist()
	if ok, note := whitelisted(wl, r.IP, pathDec); ok {
		return Verdict{Action: "pass", Note: "白名单放行（" + note + "）"}
	}

	rules := st.Compiled()
	matches := make([]Match, 0, 2)
	var blockIdx = -1
	for i := range rules {
		cr := &rules[i]
		text, ok := fields[cr.Target]
		if !ok {
			text = fields["url"]
		}
		if !cr.re.MatchString(text) {
			continue
		}
		if ruleExempt(wl, cr.RuleID, pathDec) {
			continue
		}
		matches = append(matches, Match{RuleID: cr.RuleID, Name: cr.Name, Category: cr.Category,
			Severity: cr.Severity, Action: cr.Action, Target: cr.Target})
		if cr.Action == "block" && blockIdx < 0 {
			blockIdx = i
		}
	}
	if blockIdx >= 0 {
		cr := &rules[blockIdx]
		return Verdict{Action: "block", RuleID: cr.RuleID, Name: cr.Name, Category: cr.Category,
			Severity: cr.Severity, Matches: matches}
	}
	if len(matches) > 0 {
		top := matches[0]
		for _, m := range matches {
			if m.Severity > top.Severity {
				top = m
			}
		}
		return Verdict{Action: "log", RuleID: top.RuleID, Name: top.Name, Category: top.Category,
			Severity: top.Severity, Matches: matches, Note: "仅记录（规则动作为 log）"}
	}
	return Verdict{Action: "pass", Matches: []Match{}}
}

// Simulate 攻击演练：对一条手工构造的请求跑规则引擎。
func Simulate(st *Store, method, rawURL, body string, headers map[string]string, ip string) Verdict {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.HasPrefix(rawURL, "/") {
		u, _ = url.Parse("/" + rawURL)
	}
	hdrs := map[string]string{}
	for k, v := range headers {
		hdrs[strings.ToLower(k)] = v
	}
	if ip == "" {
		ip = "127.0.0.1"
	}
	req := Req{Method: method, Path: u.Path, Query: u.RawQuery, Headers: hdrs, Body: []byte(body), IP: ip, Host: u.Hostname()}
	if req.Method == "" {
		req.Method = "GET"
	}
	req.Path = strings.ReplaceAll(req.Path, " ", "%20")
	return InspectRequest(st, req)
}

// IsIP 判断字符串是否是 IP。
func IsIP(s string) bool {
	return net.ParseIP(strings.TrimSpace(s)) != nil
}
