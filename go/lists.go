package main

import (
	_ "embed"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
)

// ---------------------------------------------------------------- 内置恶意 UA 列表（373 条）

//go:embed assets/bad_ua.txt
var badUARaw string

var (
	badUAOnce sync.Once
	badUAList []string
)

// badUATokens 返回内置恶意 UA 关键词（小写、去重、373 条）。
func badUATokens() []string {
	badUAOnce.Do(func() {
		for _, line := range strings.Split(badUARaw, "\n") {
			t := strings.ToLower(strings.TrimSpace(line))
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			badUAList = append(badUAList, t)
		}
	})
	return badUAList
}

func badUACount() int { return len(badUATokens()) }

// ---------------------------------------------------------------- 内置 IDC 网段库

//go:embed assets/idc_cidrs.txt
var idcBuiltinRaw string

var (
	idcBuiltinOnce sync.Once
	idcBuiltinSet  ipRangeSet
)

// builtinIDC 解析内置 IDC 库（AWS / GCP / DigitalOcean 公开网段，每行 `CIDR 来源`）。
func builtinIDC() *ipRangeSet {
	idcBuiltinOnce.Do(func() {
		var set ipRangeSet
		for _, line := range strings.Split(idcBuiltinRaw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			label := "idc"
			if len(fields) > 1 {
				label = fields[1]
			}
			if cidr, ok := normalizeCIDR(fields[0]); ok {
				if p, err := netip.ParsePrefix(cidr); err == nil {
					set.addPrefix(p, label)
				}
			}
		}
		set.build()
		idcBuiltinSet = set
	})
	return &idcBuiltinSet
}

func builtinIDCCount() int {
	set := builtinIDC()
	return len(set.v4)
}

// ---------------------------------------------------------------- UA / URL 黑名单

type listEntry struct {
	Raw   string
	Re    *regexp.Regexp
	Sub   string // 小写子串（UA 用）或路径前缀（URL 用）
	Exact bool   // URL 用：`=` 开头表示精确匹配
}

type blackList struct {
	mu    sync.Mutex
	raw   string
	entry []listEntry
	url   bool
}

func parseBlackList(raw string, urlMode bool) []listEntry {
	var out []listEntry
	seen := map[string]bool{}
	for _, item := range strings.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
		item = strings.TrimSpace(item)
		if item == "" || strings.HasPrefix(item, "#") || seen[item] {
			continue
		}
		seen[item] = true
		e := listEntry{Raw: item}
		switch {
		case strings.HasPrefix(item, "re:"):
			re, err := regexp.Compile(strings.TrimPrefix(item, "re:"))
			if err != nil {
				continue
			}
			e.Re = re
		case urlMode && strings.HasPrefix(item, "="):
			e.Exact = true
			e.Sub = strings.TrimPrefix(item, "=")
		case urlMode:
			e.Sub = item
		default:
			e.Sub = strings.ToLower(item)
		}
		out = append(out, e)
	}
	return out
}

func (b *blackList) list(raw string) []listEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	if raw == b.raw && b.entry != nil {
		return b.entry
	}
	b.raw = raw
	b.entry = parseBlackList(raw, b.url)
	return b.entry
}

// match 返回命中的条目原文（空串表示未命中）。
func (b *blackList) match(raw, ua, path, uri string) string {
	entries := b.list(raw)
	for _, e := range entries {
		if e.Re != nil {
			target := ua
			if b.url {
				target = uri
			}
			if e.Re.MatchString(target) {
				return e.Raw
			}
			continue
		}
		if b.url {
			if e.Exact {
				if path == e.Sub {
					return e.Raw
				}
				continue
			}
			if strings.HasPrefix(path, e.Sub) {
				return e.Raw
			}
			continue
		}
		if e.Sub != "" && strings.Contains(strings.ToLower(ua), e.Sub) {
			return e.Raw
		}
	}
	return ""
}

// checkUAList 独立 UA 黑名单（ua_blacklist 设置）。
func (s *Server) checkUAList(w http.ResponseWriter, r *http.Request, ip, host, ua, mode string) bool {
	if !s.store.SettingBool("ua_blacklist_enabled", false) {
		return false
	}
	raw := s.store.Setting("ua_blacklist")
	if strings.TrimSpace(raw) == "" {
		return false
	}
	hit := s.uaBlack.match(raw, ua, r.URL.Path, r.URL.RequestURI())
	if hit == "" {
		return false
	}
	return s.listBlock(w, r, ip, host, ua, mode, "UALIST", "bot", "UA 黑名单命中: "+hit)
}

// checkURLList 独立 URL 黑名单（url_blacklist 设置；前缀或 `=` 精确或 `re:` 正则）。
func (s *Server) checkURLList(w http.ResponseWriter, r *http.Request, ip, host, ua, mode string) bool {
	if !s.store.SettingBool("url_blacklist_enabled", false) {
		return false
	}
	raw := s.store.Setting("url_blacklist")
	if strings.TrimSpace(raw) == "" {
		return false
	}
	hit := s.urlBlack.match(raw, ua, r.URL.Path, r.URL.RequestURI())
	if hit == "" {
		return false
	}
	return s.listBlock(w, r, ip, host, ua, mode, "URLLIST", "blacklist", "URL 黑名单命中: "+hit)
}

// checkBadUA 内置 373 条恶意 UA 列表。
func (s *Server) checkBadUA(w http.ResponseWriter, r *http.Request, ip, host, ua, mode string) bool {
	if !s.store.SettingBool("bad_ua_list_enabled", false) || strings.TrimSpace(ua) == "" {
		return false
	}
	l := strings.ToLower(ua)
	for _, tok := range badUATokens() {
		if tok != "" && strings.Contains(l, tok) {
			return s.listBlock(w, r, ip, host, ua, mode, "BADUA", "bot", "内置恶意 UA 命中: "+tok)
		}
	}
	return false
}

// listBlock 名单类命中的统一处置（block / observe / 挑战 由 action 设置决定）。
func (s *Server) listBlock(w http.ResponseWriter, r *http.Request, ip, host, ua, mode, ruleID, category, detail string) bool {
	action := ""
	switch ruleID {
	case "UALIST":
		action = strings.ToLower(strings.TrimSpace(s.store.Setting("ua_blacklist_action")))
	case "URLLIST":
		action = strings.ToLower(strings.TrimSpace(s.store.Setting("url_blacklist_action")))
	case "BADUA":
		action = strings.ToLower(strings.TrimSpace(s.store.Setting("bad_ua_action")))
	}
	if action == "" {
		action = "block"
	}
	if s.hwActive() {
		action = "block"
	}
	if mode == "observe" {
		action = "observe"
	}
	switch action {
	case "observe", "log":
		s.bump("observe")
		s.record(ip, host, r, ruleID, category, "observe", 0, ua, detail+"（观察模式）")
		return false
	case "challenge":
		s.powChallenge(w, r, ip, host, ua, category, detail)
		return true
	}
	s.bump("blocked")
	eid := s.record(ip, host, r, ruleID, category, "block", 403, ua, detail)
	s.block(w, r, 403, ruleID, "命中黑名单", eid)
	return true
}
