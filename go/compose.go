package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// 16 维度自定义规则编排：条件字段（维度）× 操作符 × 值，AND / OR 组合，命中后执行动作。
var composeDims = []string{
	"ip", "method", "path", "query", "host", "ua", "referer", "header",
	"cookie", "body", "content_type", "country", "province", "idc", "tls_fp", "time",
}

var composeOps = []string{"eq", "ne", "contains", "prefix", "suffix", "regex", "in", "cidr", "between", "exists", "gt", "lt"}

type composeCond struct {
	Dim   string `json:"dim"`
	Op    string `json:"op"`
	Value string `json:"value"`
}

type composeRule struct {
	ID         string        `json:"id"`
	Name       string        `json:"name"`
	Enabled    bool          `json:"enabled"`
	Logic      string        `json:"logic"` // and / or
	Conditions []composeCond `json:"conditions"`
	Action     string        `json:"action"` // block / observe / log / challenge / ban
	Status     int           `json:"status"`
	Message    string        `json:"message"`
	BanMinutes int           `json:"ban_minutes"`
	reCache    []*regexp.Regexp
}

// composeCtx 是一次请求在编排维度上的取值来源。
type composeCtx struct {
	s        *Server
	r        *http.Request
	ip, host string
	ua       string
	body     []byte
	fp       *tlsFingerprint
	now      time.Time
}

func (c *composeCtx) dimValue(dim string) string {
	switch dim {
	case "ip":
		return c.ip
	case "method":
		return c.r.Method
	case "path":
		return c.r.URL.Path
	case "query":
		return c.r.URL.RawQuery
	case "host":
		return c.host
	case "ua":
		return c.ua
	case "referer":
		return c.r.Referer()
	case "header":
		var b strings.Builder
		for k, vs := range c.r.Header {
			b.WriteString(strings.ToLower(k))
			b.WriteString(": ")
			b.WriteString(strings.Join(vs, ", "))
			b.WriteString("\n")
		}
		return b.String()
	case "cookie":
		return c.r.Header.Get("Cookie")
	case "body":
		if len(c.body) > 131072 {
			return string(c.body[:131072])
		}
		return string(c.body)
	case "content_type":
		return c.r.Header.Get("Content-Type")
	case "country":
		if c.s.geo != nil {
			return c.s.geo.Lookup(c.ip)
		}
		return ""
	case "province":
		return c.s.province.lookup(c.ip)
	case "idc":
		if ok, _ := c.s.idc.contains(c.ip); ok {
			return "1"
		}
		return "0"
	case "tls_fp":
		return fpText(c.fp)
	case "time":
		return strconv.Itoa(c.now.Hour())
	}
	return ""
}

func condMatch(cond composeCond, val string) bool {
	v := cond.Value
	switch cond.Op {
	case "eq":
		return val == v
	case "ne":
		return val != v
	case "contains":
		return v != "" && strings.Contains(val, v)
	case "prefix":
		return v != "" && strings.HasPrefix(val, v)
	case "suffix":
		return v != "" && strings.HasSuffix(val, v)
	case "regex":
		re, err := regexp.Compile(v)
		if err != nil {
			return false
		}
		return re.MatchString(val)
	case "in":
		for _, item := range splitList(v) {
			if item != "" && val == item {
				return true
			}
		}
		return false
	case "cidr":
		addr, err := netip.ParseAddr(strings.TrimSpace(val))
		if err != nil {
			return false
		}
		for _, item := range splitList(v) {
			if p, err := netip.ParsePrefix(item); err == nil && p.Contains(addr) {
				return true
			}
		}
		return false
	case "between":
		// 支持 "a-b"（含端点）；当 a > b 时视为跨零点（如 22-6 表示 22,23,0..6）
		parts := strings.SplitN(v, "-", 2)
		if len(parts) != 2 {
			return false
		}
		lo, e1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		hi, e2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		n, e3 := strconv.Atoi(strings.TrimSpace(val))
		if e1 != nil || e2 != nil || e3 != nil {
			return false
		}
		if lo <= hi {
			return n >= lo && n <= hi
		}
		return n >= lo || n <= hi
	case "exists":
		return val != ""
	case "gt", "lt":
		a, e1 := strconv.ParseFloat(strings.TrimSpace(val), 64)
		b, e2 := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if e1 != nil || e2 != nil {
			return false
		}
		if cond.Op == "gt" {
			return a > b
		}
		return a < b
	}
	return false
}

func composeRuleMatches(rule *composeRule, ctx *composeCtx) bool {
	if len(rule.Conditions) == 0 {
		return false
	}
	isOr := strings.ToLower(rule.Logic) == "or"
	matched := 0
	for _, cond := range rule.Conditions {
		dim := strings.ToLower(strings.TrimSpace(cond.Dim))
		val := ""
		if strings.HasPrefix(dim, "header.") {
			val = ctx.r.Header.Get(strings.TrimPrefix(dim, "header."))
		} else {
			val = ctx.dimValue(dim)
		}
		if condMatch(cond, val) {
			if isOr {
				return true
			}
			matched++
		} else if !isOr {
			return false
		}
	}
	return !isOr && matched == len(rule.Conditions)
}

// validateComposeRule 校验单条规则（保存 / 测试共用）。
func validateComposeRule(rule composeRule) error {
	if strings.TrimSpace(rule.ID) == "" {
		return fmt.Errorf("规则缺少 id")
	}
	if strings.TrimSpace(rule.Name) == "" {
		return fmt.Errorf("规则缺少 name")
	}
	if len(rule.Conditions) == 0 {
		return fmt.Errorf("规则 %s 至少需要一个条件", rule.ID)
	}
	allowedDim := map[string]bool{}
	for _, d := range composeDims {
		allowedDim[d] = true
	}
	allowedOp := map[string]bool{}
	for _, o := range composeOps {
		allowedOp[o] = true
	}
	for i, c := range rule.Conditions {
		dim := strings.ToLower(strings.TrimSpace(c.Dim))
		if strings.HasPrefix(dim, "header.") {
			dim = "header"
		}
		if !allowedDim[dim] {
			return fmt.Errorf("规则 %s 第 %d 个条件的维度 %q 不在 16 个维度内", rule.ID, i+1, c.Dim)
		}
		if !allowedOp[strings.ToLower(c.Op)] {
			return fmt.Errorf("规则 %s 第 %d 个条件的操作符 %q 不支持", rule.ID, i+1, c.Op)
		}
		if strings.ToLower(c.Op) == "regex" {
			if _, err := regexp.Compile(c.Value); err != nil {
				return fmt.Errorf("规则 %s 第 %d 个条件的正则无效: %v", rule.ID, i+1, err)
			}
		}
	}
	switch strings.ToLower(rule.Action) {
	case "", "block", "observe", "log", "challenge", "ban":
	default:
		return fmt.Errorf("规则 %s 的动作 %q 不支持（block/observe/log/challenge/ban）", rule.ID, rule.Action)
	}
	return nil
}

// composeRulesList 解析 settings.compose_rules（JSON 数组），带缓存。
func (s *Server) composeRulesList() []composeRule {
	raw := s.store.Setting("compose_rules")
	s.composeMu.Lock()
	defer s.composeMu.Unlock()
	if raw == s.composeRaw && s.composeRules != nil {
		return s.composeRules
	}
	s.composeRaw = raw
	s.composeRules = nil
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var rules []composeRule
	if err := json.Unmarshal([]byte(raw), &rules); err != nil {
		return nil
	}
	out := make([]composeRule, 0, len(rules))
	for _, r := range rules {
		if validateComposeRule(r) != nil {
			continue
		}
		if r.Action == "" {
			r.Action = "block"
		}
		out = append(out, r)
	}
	s.composeRules = out
	return out
}

// checkCompose 在请求阶段执行 16 维度编排规则；返回 true 表示请求已处理（拦截 / 挑战）。
func (s *Server) checkCompose(w http.ResponseWriter, r *http.Request, ip, host, ua string, body []byte, fp *tlsFingerprint, mode string) bool {
	rules := s.composeRulesList()
	if len(rules) == 0 {
		return false
	}
	ctx := &composeCtx{s: s, r: r, ip: ip, host: host, ua: ua, body: body, fp: fp, now: time.Now()}
	for i := range rules {
		rule := &rules[i]
		if !rule.Enabled {
			continue
		}
		if !composeRuleMatches(rule, ctx) {
			continue
		}
		action := strings.ToLower(rule.Action)
		if s.hwActive() && action == "observe" {
			action = "block"
		}
		if mode == "observe" {
			s.bump("observe")
			s.record(ip, host, r, "COMPOSE:"+rule.ID, "compose", "observe", 0, ua, "编排规则 "+rule.Name+"（观察模式）")
			continue
		}
		switch action {
		case "observe", "log":
			s.bump("observe")
			s.record(ip, host, r, "COMPOSE:"+rule.ID, "compose", action, 0, ua, "编排规则 "+rule.Name)
		case "challenge":
			s.powChallenge(w, r, ip, host, ua, "compose", "编排规则 "+rule.Name)
			return true
		case "ban":
			minutes := rule.BanMinutes
			if minutes <= 0 {
				minutes = s.store.SettingInt("ban_default_minutes", 60)
			}
			s.ban(ip, minutes, "编排规则 "+rule.Name, "compose")
			s.bump("blocked")
			eid := s.record(ip, host, r, "COMPOSE:"+rule.ID, "compose", "ban", 403, ua, "编排规则 "+rule.Name)
			s.block(w, r, 403, "COMPOSE:"+rule.ID, rule.Message, eid)
			return true
		default: // block
			status := rule.Status
			if status < 400 || status > 599 {
				status = 403
			}
			s.bump("blocked")
			eid := s.record(ip, host, r, "COMPOSE:"+rule.ID, "compose", "block", status, ua, "编排规则 "+rule.Name)
			s.block(w, r, status, "COMPOSE:"+rule.ID, rule.Message, eid)
			return true
		}
	}
	return false
}

// powChallenge 下发 PoW 挑战（429 + 挑战页）；不支持的客户端（非 HTML GET/HEAD）回退为 403 拦截。
func (s *Server) powChallenge(w http.ResponseWriter, r *http.Request, ip, host, ua, category, detail string) {
	if wantsHTML(r) && (r.Method == "GET" || r.Method == "HEAD") {
		ch := s.pow.Issue(s.store.SettingInt("pow_difficulty", 12), 1000, 300)
		s.bump("challenge")
		s.record(ip, host, r, "", category, "challenge", 429, ua, detail+"：下发 PoW 挑战")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Retry-After", "30")
		w.Header().Set("X-ShieldWAF", "1")
		w.WriteHeader(429)
		_, _ = io.WriteString(w, renderChallenge(ch))
		return
	}
	s.bump("blocked")
	eid := s.record(ip, host, r, "", category, "block", 403, ua, detail)
	s.block(w, r, 403, "CHALLENGE", detail, eid)
}
