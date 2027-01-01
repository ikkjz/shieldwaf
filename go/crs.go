package main

// OWASP CRS 集成（Coraza v3 + coraza-coreruleset v4）。
//
// 定位：内置 160 条规则是精选自研规则；CRS 是工业级规则库（上千条），作为第二层规则引擎
// 在原生规则「没有拦截」的请求上再跑一遍，弥补覆盖面的差距。
//
// 设计：
//   - 只有 crs_enabled=1 时才加载 Coraza（首次请求懒加载，之后复用同一个 WAF 实例，线程安全）；
//   - Coraza 以 SecRuleEngine On 运行，它会自己做异常分累计、阈值判定（规则 949110 deny）；
//     我们只读取 tx.Interruption() 决定是否拦截/观察，不依赖 Coraza 直接写响应；
//   - 事件里只记录 CRS 规则 ID（CRS-942100）、规则消息与「类别」，不记录匹配到的数据（Data），
//     避免把请求正文写进日志；
//   - crs_action=observe（默认）：命中只记 observe 事件；block：命中直接拦截（站点 observe 模式下仍是 observe）；
//   - crs_exclude_rule_ids：逗号分隔的 CRS 规则 ID，命中这些规则时不计数、不拦截。

import (
	"fmt"
	"io/fs"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
)

const (
	crsActionObserve = "observe"
	crsActionBlock   = "block"
	crsRulePrefix    = "CRS-"
	crsCategory      = "crs"
)

// crsState 保存 Coraza WAF 实例与其构建参数签名（参数变化时懒重建）。
type crsState struct {
	mu       sync.RWMutex
	waf      coraza.WAF
	sig      string
	err      string
	loadedAt time.Time
	loaded   bool
	excluded map[int]bool
	ruleSets string
	requests int64
	hits     int64
}

type crsResult struct {
	RuleID   string
	Name     string
	RuleIDs  []int
	Excluded bool
}

// crsSettings 读取当前 CRS 相关配置。
func crsSettings(st *Store) (enabled bool, action string, paranoia, threshold int, exclude []int) {
	enabled = st.SettingBool("crs_enabled", false)
	action = strings.ToLower(strings.TrimSpace(st.Setting("crs_action")))
	if action != crsActionBlock {
		action = crsActionObserve
	}
	paranoia = st.SettingInt("crs_paranoia_level", 1)
	if paranoia < 1 || paranoia > 4 {
		paranoia = 1
	}
	threshold = st.SettingInt("crs_inbound_threshold", 5)
	if threshold < 1 || threshold > 100 {
		threshold = 5
	}
	for _, item := range splitList(st.Setting("crs_exclude_rule_ids")) {
		if n, err := strconv.Atoi(item); err == nil && n > 0 {
			exclude = append(exclude, n)
		}
	}
	sort.Ints(exclude)
	return
}

// crsDirectives 生成 Coraza 指令：推荐配置 + CRS 安装文件 + 偏执级别/阈值覆盖 + CRS 规则。
// 注意 SecRuleEngine 必须写在 @coraza.conf-recommended 之后，否则会被其中的 DetectionOnly 覆盖。
func crsDirectives(paranoia, threshold int) string {
	paranoia = clampInt(paranoia, 1, 4)
	threshold = clampInt(threshold, 1, 100)
	return fmt.Sprintf(`Include @coraza.conf-recommended
SecRuleEngine On
Include @crs-setup.conf.example
SecAction "id:1000001,phase:1,nolog,pass,t:none,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d"
SecAction "id:1000002,phase:1,nolog,pass,t:none,setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=%d"
Include @owasp_crs/*.conf`, paranoia, paranoia, threshold, threshold)
}

// corerulesetFS 暴露内嵌 CRS 文件系统（crs_online.go 的门禁引擎复用）。
func corerulesetFS() fs.FS { return coreruleset.FS }

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// crsEngine 取当前 Coraza 实例（未启用返回 nil；配置变化时重建）。
func (s *Server) crsEngine() coraza.WAF {
	enabled, _, paranoia, threshold, exclude := crsSettings(s.store)
	if !enabled {
		return nil
	}
	// 排除列表变化不重建规则引擎，但需要刷新缓存里的排除集合 → 一起进签名。
	sig := fmt.Sprintf("%d|%d|%s|%s", paranoia, threshold, strings.TrimSpace(s.store.Setting("crs_exclude_rule_ids")), s.crsOnlineVersion())
	c := &s.crs
	c.mu.RLock()
	if c.sig == sig && (c.loaded || c.err != "") {
		waf, err := c.waf, c.err
		c.mu.RUnlock()
		if err != "" {
			return nil
		}
		return waf
	}
	c.mu.RUnlock()

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sig == sig && (c.loaded || c.err != "") {
		if c.err != "" {
			return nil
		}
		return c.waf
	}
	limit := int(s.cfg.BodyInspectLimit)
	if limit <= 0 {
		limit = 128 * 1024
	}
	waf, err := buildCRSWAF(paranoia, threshold, s.crsOnlineDirectives(), limit)
	c.sig = sig
	if err != nil {
		c.waf = nil
		c.err = err.Error()
		c.loaded = false
		return nil
	}
	c.waf = waf
	c.err = ""
	c.loaded = true
	c.loadedAt = time.Now()
	ex := map[int]bool{}
	for _, id := range exclude {
		ex[id] = true
	}
	c.excluded = ex
	return waf
}

// crsExcluded 判断规则 ID 是否在排除列表中。
func (s *Server) crsExcluded(id int) bool {
	s.crs.mu.RLock()
	defer s.crs.mu.RUnlock()
	return s.crs.excluded[id]
}

// crsReload 清空缓存，下次请求时按最新配置重建。
func (s *Server) crsReload() {
	s.crs.mu.Lock()
	s.crs.sig = ""
	s.crs.waf = nil
	s.crs.err = ""
	s.crs.loaded = false
	s.crs.mu.Unlock()
}

// crsInspect 用 CRS 规则检查一个请求；返回 nil 表示没命中。
func (s *Server) crsInspect(r *http.Request, body []byte, ip, host string) *crsResult {
	waf := s.crsEngine()
	if waf == nil {
		return nil
	}
	s.crs.mu.Lock()
	s.crs.requests++
	s.crs.mu.Unlock()

	tx := waf.NewTransaction()
	defer func() { _ = tx.Close() }()

	tx.ProcessConnection(ip, 0, "", 0)
	uri := r.URL.RequestURI()
	tx.ProcessURI(uri, r.Method, r.Proto)
	if host != "" {
		tx.SetServerName(host)
	}
	for k, vv := range r.Header {
		for _, v := range vv {
			tx.AddRequestHeader(k, v)
		}
	}
	if host != "" {
		tx.AddRequestHeader("Host", host)
	}
	interrupted := tx.ProcessRequestHeaders()
	if interrupted == nil {
		if len(body) > 0 {
			if it, _, err := tx.WriteRequestBody(body); err == nil && it != nil {
				interrupted = it
			}
		}
		// CRS 的拦截判定（949110 deny）在 phase 2 才做，所以即使没有请求体也必须执行 ProcessRequestBody。
		if interrupted == nil {
			if it, err := tx.ProcessRequestBody(); err == nil && it != nil {
				interrupted = it
			}
		}
	}

	// 只取真正的命中规则（有消息的检测规则）；链式规则的起始规则没有消息，跳过。
	// 异常分拦截规则 949110 与 >=949000 的收尾/日志规则不算检测命中。
	type crsHit struct {
		id  int
		msg string
	}
	var hits []crsHit
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		if id < 910000 || id >= 949000 {
			continue
		}
		msg := strings.TrimSpace(m.Message())
		if msg == "" {
			continue
		}
		hits = append(hits, crsHit{id: id, msg: msg})
	}
	if len(hits) == 0 && interrupted == nil {
		return nil
	}
	if len(hits) == 0 {
		// 只有异常分拦截（没有可用的检测规则信息）
		id := interrupted.RuleID
		hits = append(hits, crsHit{id: id, msg: "CRS 异常分超限"})
	}

	// 排除规则：被排除的命中不计数、不拦截；全部被排除则视为未命中。
	allowed := make([]int, 0, len(hits))
	primary := (*crsResult)(nil)
	for _, h := range hits {
		if s.crsExcluded(h.id) || s.stackTrimmed(host, h.id) {
			continue
		}
		allowed = append(allowed, h.id)
		if primary == nil {
			primary = &crsResult{RuleID: crsRulePrefix + strconv.Itoa(h.id), Name: truncateRunes(h.msg, 200), RuleIDs: []int{h.id}}
		}
	}
	if primary == nil {
		return nil
	}
	primary.RuleIDs = allowed

	s.crs.mu.Lock()
	s.crs.hits++
	s.crs.mu.Unlock()
	return primary
}

// crsStatus 供 /api/crs/status 使用：只报告配置与加载状态，不返回规则正文。
func (s *Server) crsStatus() map[string]any {
	enabled, action, paranoia, threshold, exclude := crsSettings(s.store)
	out := map[string]any{
		"enabled":       enabled,
		"action":        action,
		"paranoia":      paranoia,
		"threshold":     threshold,
		"exclude":       exclude,
		"engine":        "coraza v3 + OWASP CRS v4",
		"loaded":        false,
		"error":         "",
		"loaded_at":     0,
		"requests":      int64(0),
		"hits":          int64(0),
		"loaded_config": crsDirectives(paranoia, threshold),
	}
	if !enabled {
		out["note"] = "crs_enabled=0，CRS 未启用"
		return out
	}
	_ = s.crsEngine()
	s.crs.mu.RLock()
	out["loaded"] = s.crs.loaded
	out["error"] = s.crs.err
	if !s.crs.loadedAt.IsZero() {
		out["loaded_at"] = s.crs.loadedAt.Unix()
	}
	out["requests"] = s.crs.requests
	out["hits"] = s.crs.hits
	s.crs.mu.RUnlock()
	return out
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
