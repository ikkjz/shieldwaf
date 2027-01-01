package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ---------------------------------------------------------------- 虚拟补丁工厂
//
// 虚拟补丁（virtual patch）是数据驱动的结构化定义：一个补丁包含 CVE / CMS / 产品 / 标题 / 严重级，
// 以及一条或多条匹配模式（target + 正则 + 动作）。工厂流水线：
//
//   1. 试编译  compile：正则能否编译、target 是否合法、rule_id 是否合规且不重复
//   2. ReDoS 压测 redos：用超长对抗输入跑一遍匹配，单次超过阈值（默认 50ms）判不通过
//   3. 回放     replay：对良性请求语料回放，任何一条良性请求被命中即判误报、不通过
//   4. 通过后转成规则写入规则库（category=cve），支持影子（只记录）与启用/停用
//
// 所有补丁保存在 data/virtual_patches.json；规则 id 形如 VP-2024-5932-1。

const (
	patchStatusActive  = "active"
	patchStatusShadow  = "shadow"
	patchStatusFailed  = "failed"
	patchStatusDraft   = "draft"
	patchRedosMaxMS    = 50.0
	patchMaxPatternLen = 4000
)

type patchPattern struct {
	RuleID  string `json:"rule_id,omitempty"`
	Name    string `json:"name,omitempty"`
	Target  string `json:"target"` // url / path / query / body / ua / headers / cookie / method
	Pattern string `json:"pattern"`
	Action  string `json:"action,omitempty"` // block / log
}

type patchBuild struct {
	At          float64  `json:"at"`
	OK          bool     `json:"ok"`
	Compiled    bool     `json:"compiled"`
	ReDoSOK     bool     `json:"redos_ok"`
	MaxMS       float64  `json:"max_ms"`
	ReplayCases int      `json:"replay_cases"`
	ReplayFP    int      `json:"replay_fp"`
	ReplayHits  []string `json:"replay_hits,omitempty"`
	Errors      []string `json:"errors,omitempty"`
}

type virtualPatch struct {
	ID        string         `json:"id"`
	CVE       string         `json:"cve,omitempty"`
	CMS       string         `json:"cms,omitempty"`
	Product   string         `json:"product,omitempty"`
	Title     string         `json:"title"`
	Severity  int            `json:"severity"`
	Enabled   bool           `json:"enabled"`
	Shadow    bool           `json:"shadow"`
	Patterns  []patchPattern `json:"patterns"`
	Note      string         `json:"note,omitempty"`
	UpdatedAt int64          `json:"updated_at,omitempty"`
	Build     *patchBuild    `json:"build,omitempty"`
}

var patchIDRe = regexp.MustCompile(`^[A-Za-z0-9_.\-]{2,48}$`)

// benignReplayCorpus 是虚拟补丁回放门禁用的良性请求语料（典型的正常业务请求，不应被任何补丁命中）。
func benignReplayCorpus() []Req {
	mk := func(method, path, query, body string, hdr map[string]string) Req {
		h := map[string]string{"user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
			"accept": "text/html,application/xhtml+xml", "host": "example.com"}
		for k, v := range hdr {
			h[strings.ToLower(k)] = v
		}
		return Req{Method: method, Path: path, Query: query, Body: []byte(body), Headers: h, IP: "203.0.113.10", Host: "example.com"}
	}
	return []Req{
		mk("GET", "/", "", "", nil),
		mk("GET", "/index.php", "id=1&page=2", "", nil),
		mk("GET", "/search", "q=%E4%BD%A0%E5%A5%BD&page=1", "", nil),
		mk("GET", "/api/users/12345", "", "", nil),
		mk("GET", "/items", "sort=price&order=asc", "", nil),
		mk("GET", "/static/js/app.js", "", "", nil),
		mk("GET", "/images/logo-2024.png", "", "", nil),
		mk("GET", "/wp-content/uploads/2024/05/photo.jpg", "", "", nil),
		mk("GET", "/wp-json/wp/v2/posts", "per_page=10", "", nil),
		mk("POST", "/api/login", "", `{"username":"alice","password":"correct-horse-battery"}`, map[string]string{"content-type": "application/json"}),
		mk("POST", "/comment", "", "name=Tom&text=Nice+article%2C+thanks%21", map[string]string{"content-type": "application/x-www-form-urlencoded"}),
		mk("POST", "/api/orders", "", `{"items":[{"id":1,"qty":2}],"note":"deliver to building 3"}`, map[string]string{"content-type": "application/json"}),
		mk("POST", "/upload", "", "file=data:image/png;base64,iVBORw0KGgo=", map[string]string{"content-type": "text/plain"}),
		mk("GET", "/article/2024/05/hello-world", "", "", map[string]string{"referer": "https://www.google.com/"}),
		mk("GET", "/docs", "anchor=table&lang=zh-CN", "", nil),
		mk("GET", "/category/tech", "filter=new", "", nil),
		mk("PUT", "/api/profile", "", `{"nickname":"小明","bio":"喜欢写代码"}`, map[string]string{"content-type": "application/json"}),
		mk("GET", "/download", "file=report-2024.pdf", "", nil),
		mk("GET", "/cart", "add=10086&count=1", "", nil),
		mk("GET", "/news", "page=3", "", map[string]string{"cookie": "sid=abc123; theme=dark"}),
		mk("POST", "/api/v1/messages", "", `{"title":"Hello","content":"This is a normal message with number 123 and date 2024-05-01."}`, map[string]string{"content-type": "application/json"}),
		mk("GET", "/.well-known/acme-challenge/abc123", "", "", nil),
		mk("GET", "/favicon.ico", "", "", nil),
		mk("GET", "/sitemap.xml", "", "", nil),
		mk("GET", "/user/profile", "tab=security", "", map[string]string{"cookie": "lang=zh; uid=1001"}),
		mk("POST", "/api/feedback", "", `{"email":"user@example.com","message":"请问这个功能怎么用？"}`, map[string]string{"content-type": "application/json"}),
	}
}

// reqFields 与 InspectRequest 中构造 fields 的逻辑保持一致（回放门禁与线上判定用同一套取值）。
func reqFields(r Req) map[string]string {
	pathDec := decodeValue(r.Path)
	queryDec := decodeValue(r.Query)
	body := r.Body
	if int64(len(body)) > 131072 {
		body = body[:131072]
	}
	return map[string]string{
		"url":     pathDec + map[bool]string{true: "?" + queryDec, false: ""}[queryDec != ""],
		"path":    pathDec,
		"query":   queryDec,
		"body":    decodeValue(string(body)),
		"ua":      r.Headers["user-agent"],
		"headers": decodeValue(headerText(r.Headers)),
		"cookie":  decodeValue(r.Headers["cookie"]),
		"method":  strings.ToUpper(r.Method),
		"tls":     r.TLS,
	}
}

// redosStress 用一组对抗性长输入测单条正则的匹配耗时，返回最大耗时（毫秒）与是否通过。
func redosStress(pattern string) (float64, bool) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return 0, false
	}
	inputs := []string{
		strings.Repeat("a", 30000),
		strings.Repeat("a", 12000) + "!",
		strings.Repeat("1,", 12000),
		strings.Repeat("%27", 8000),
		strings.Repeat(" ", 30000),
		strings.Repeat("ab", 12000) + "!",
		strings.Repeat("<a ", 6000),
		strings.Repeat("../", 8000),
	}
	worst := 0.0
	for _, in := range inputs {
		start := time.Now()
		_ = re.MatchString(in)
		ms := float64(time.Since(start).Microseconds()) / 1000.0
		if ms > worst {
			worst = ms
		}
	}
	return worst, worst <= patchRedosMaxMS
}

// compilePatch 校验补丁定义并生成规则；返回错误列表（空表示通过）。
func compilePatch(p *virtualPatch) ([]Rule, []string) {
	var errs []string
	if !patchIDRe.MatchString(p.ID) {
		errs = append(errs, "id 只能包含字母、数字、_ . -（2-48 位）")
	}
	if strings.TrimSpace(p.Title) == "" {
		errs = append(errs, "title 必填")
	}
	if len(p.Patterns) == 0 {
		errs = append(errs, "至少需要一条匹配模式（patterns）")
	}
	if p.Severity <= 0 || p.Severity > 5 {
		p.Severity = 3
	}
	rules := make([]Rule, 0, len(p.Patterns))
	seen := map[string]bool{}
	for i, pat := range p.Patterns {
		ruleID := strings.TrimSpace(pat.RuleID)
		if ruleID == "" {
			ruleID = fmt.Sprintf("%s-%d", p.ID, i+1)
		}
		if !patchIDRe.MatchString(ruleID) || len(ruleID) > 48 {
			errs = append(errs, fmt.Sprintf("第 %d 条模式的 rule_id 不合规: %s", i+1, ruleID))
			continue
		}
		if seen[ruleID] {
			errs = append(errs, "rule_id 重复: "+ruleID)
			continue
		}
		seen[ruleID] = true
		pattern := pat.Pattern
		if strings.TrimSpace(pattern) == "" {
			errs = append(errs, fmt.Sprintf("第 %d 条模式缺少 pattern", i+1))
			continue
		}
		if len(pattern) > patchMaxPatternLen {
			errs = append(errs, fmt.Sprintf("第 %d 条模式的正则过长（> %d）", i+1, patchMaxPatternLen))
			continue
		}
		if _, err := regexp.Compile(pattern); err != nil {
			errs = append(errs, fmt.Sprintf("第 %d 条模式的正则无法编译: %v", i+1, err))
			continue
		}
		target := strings.ToLower(strings.TrimSpace(pat.Target))
		if target == "" {
			target = "url"
		}
		if !validTarget(target) {
			errs = append(errs, fmt.Sprintf("第 %d 条模式的 target 不合法: %s", i+1, target))
			continue
		}
		action := strings.ToLower(strings.TrimSpace(pat.Action))
		if action != "block" && action != "log" {
			action = "block"
		}
		name := strings.TrimSpace(pat.Name)
		if name == "" {
			name = p.Title
		}
		if p.Shadow {
			action = "log"
		}
		rules = append(rules, Rule{RuleID: ruleID, Name: name, Category: "cve", Target: target, Pattern: pattern,
			Severity: p.Severity, Action: action, Enabled: p.Enabled, CVE: p.CVE,
			Note: "virtual-patch:" + p.ID, UpdatedAt: time.Now().Unix()})
	}
	return rules, errs
}

// replayRules 把规则对良性语料回放，返回 (用例数, 误报数, 命中明细)。
func replayRules(rules []Rule) (int, int, []string) {
	corpus := benignReplayCorpus()
	fp := 0
	var hits []string
	for _, rule := range rules {
		re, err := regexp.Compile(rule.Pattern)
		if err != nil {
			continue
		}
		for i, req := range corpus {
			fields := reqFields(req)
			text, ok := fields[rule.Target]
			if !ok {
				text = fields["url"]
			}
			if re.MatchString(text) {
				fp++
				hits = append(hits, fmt.Sprintf("%s 命中良性用例 #%d %s %s", rule.RuleID, i+1, req.Method, req.Path))
			}
		}
	}
	return len(corpus), fp, hits
}

// buildPatch 运行工厂流水线：试编译 → ReDoS 压测 → 回放门禁，并写入 build 报告。
func buildPatch(p *virtualPatch) *patchBuild {
	report := &patchBuild{At: float64(time.Now().Unix())}
	rules, errs := compilePatch(p)
	report.Compiled = len(errs) == 0
	report.Errors = append(report.Errors, errs...)

	// ReDoS 压测（对每条能编译的模式）
	report.ReDoSOK = true
	for _, r := range rules {
		ms, ok := redosStress(r.Pattern)
		if ms > report.MaxMS {
			report.MaxMS = ms
		}
		if !ok {
			report.ReDoSOK = false
			report.Errors = append(report.Errors, fmt.Sprintf("%s ReDoS 压测不通过（%.1fms > %.0fms）", r.RuleID, ms, patchRedosMaxMS))
		}
	}
	// 回放门禁
	cases, fp, hits := replayRules(rules)
	report.ReplayCases = cases
	report.ReplayFP = fp
	report.ReplayHits = hits
	if fp > 0 {
		report.Errors = append(report.Errors, fmt.Sprintf("回放门禁不通过：命中 %d 条良性用例", fp))
	}
	report.OK = report.Compiled && report.ReDoSOK && fp == 0
	p.Build = report
	p.UpdatedAt = time.Now().Unix()
	return report
}

// patchRules 返回补丁对应的规则（供写入规则库）。
func (p *virtualPatch) rules() []Rule {
	rules, _ := compilePatch(p)
	return rules
}

// ---------------------------------------------------------------- 持久化 + 与规则库同步

type patchFile struct {
	Patches []virtualPatch `json:"patches"`
}

func (s *Server) patchFilePath() string { return filepath.Join(s.cfg.DataDir, "virtual_patches.json") }

func (s *Server) loadPatches() {
	data, err := os.ReadFile(s.patchFilePath())
	if err != nil {
		return
	}
	var pf patchFile
	if json.Unmarshal(data, &pf) != nil {
		return
	}
	s.patchMu.Lock()
	s.patches = pf.Patches
	s.patchMu.Unlock()
	s.syncPatchRules()
}

func (s *Server) persistPatchesLocked() {
	pf := patchFile{Patches: s.patches}
	data, _ := json.MarshalIndent(pf, "", " ")
	_ = writeFileAtomic(s.patchFilePath(), data, 0o600)
}

// syncPatchRules 把补丁规则同步进规则库（custom rules）：启用且构建通过的补丁才生效，其余删除。
func (s *Server) syncPatchRules() {
	s.patchMu.RLock()
	patches := append([]virtualPatch(nil), s.patches...)
	s.patchMu.RUnlock()
	want := map[string]Rule{}
	for i := range patches {
		p := &patches[i]
		if !p.Enabled || p.Build == nil || !p.Build.OK {
			continue
		}
		for _, r := range p.rules() {
			want[r.RuleID] = r
		}
	}
	// 删除不再生效的旧补丁规则
	for _, existing := range s.store.Rules() {
		if !existing.Builtin && strings.HasPrefix(existing.Note, "virtual-patch:") {
			if _, ok := want[existing.RuleID]; !ok {
				s.store.DeleteRule(existing.RuleID)
			}
		}
	}
	for _, r := range want {
		_, _ = s.store.SaveRule(r)
	}
}

func (s *Server) patchesList() []virtualPatch {
	s.patchMu.RLock()
	defer s.patchMu.RUnlock()
	out := make([]virtualPatch, len(s.patches))
	copy(out, s.patches)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Server) getPatch(id string) (virtualPatch, bool) {
	s.patchMu.RLock()
	defer s.patchMu.RUnlock()
	for _, p := range s.patches {
		if p.ID == id {
			return p, true
		}
	}
	return virtualPatch{}, false
}

// savePatch 保存补丁：先跑工厂流水线（试编译 / ReDoS / 回放），通过后启用并同步规则。
// 返回 (保存后的补丁, 是否通过门禁, 错误信息)。
func (s *Server) savePatch(p virtualPatch) (virtualPatch, error) {
	if strings.TrimSpace(p.ID) == "" {
		return p, fmt.Errorf("缺少 id")
	}
	buildPatch(&p)
	s.patchMu.Lock()
	replaced := false
	for i := range s.patches {
		if s.patches[i].ID == p.ID {
			s.patches[i] = p
			replaced = true
			break
		}
	}
	if !replaced {
		s.patches = append(s.patches, p)
	}
	s.persistPatchesLocked()
	s.patchMu.Unlock()
	s.syncPatchRules()
	if p.Build != nil && p.Build.OK {
		s.store.RecordAudit("admin", "patch.save", p.ID, "虚拟补丁构建通过并保存")
	} else {
		s.store.RecordAudit("admin", "patch.save.failed", p.ID, "虚拟补丁未通过门禁")
	}
	return p, nil
}

func (s *Server) deletePatch(id string) bool {
	s.patchMu.Lock()
	found := false
	for i := range s.patches {
		if s.patches[i].ID == id {
			s.patches = append(s.patches[:i], s.patches[i+1:]...)
			found = true
			break
		}
	}
	if found {
		s.persistPatchesLocked()
	}
	s.patchMu.Unlock()
	if found {
		s.syncPatchRules()
	}
	return found
}

// rebuildPatch 对已有补丁重新跑一遍流水线（改了规则库/语料后可重新验证）。
func (s *Server) rebuildPatch(id string) (virtualPatch, bool) {
	p, ok := s.getPatch(id)
	if !ok {
		return p, false
	}
	buildPatch(&p)
	s.patchMu.Lock()
	for i := range s.patches {
		if s.patches[i].ID == id {
			s.patches[i] = p
		}
	}
	s.persistPatchesLocked()
	s.patchMu.Unlock()
	s.syncPatchRules()
	return p, true
}
