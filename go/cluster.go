package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- 多机主控聚合 + 策略下发
//
// 主控（master）配置 cluster_nodes（对等节点管理地址列表，如 http://10.0.0.2:8789）与 cluster_token（共享密钥）。
// 节点（node）暴露两个接口，用 HMAC-SHA256 鉴权（不走管理员 token）：
//   GET  /api/cluster/stat     返回节点概览（版本、运行时间、请求/拦截、封禁数、P95/P99、规则数、护网/影子状态）
//   POST /api/cluster/policy   接收主控下发的策略（名单、白名单、虚拟补丁、封禁、名单条目）
// 签名：X-Cluster-Timestamp + X-Cluster-Signature = hex(hmac_sha256(token, ts + "\n" + path + "\n" + body))，
// 时间戳偏差超过 300 秒拒绝。

const clusterSkewSeconds = 300

func (s *Server) clusterToken() string {
	return strings.TrimSpace(s.store.Setting("cluster_token"))
}

func (s *Server) clusterName() string {
	if n := strings.TrimSpace(s.store.Setting("cluster_name")); n != "" {
		return n
	}
	if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
		return h
	}
	return "shieldwaf"
}

func clusterSign(token, ts, path string, body []byte) string {
	m := hmac.New(sha256.New, []byte(token))
	m.Write([]byte(ts))
	m.Write([]byte("\n"))
	m.Write([]byte(path))
	m.Write([]byte("\n"))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

// clusterAuthOK 校验对端请求的 HMAC 签名与时间戳。
func (s *Server) clusterAuthOK(r *http.Request, body []byte) bool {
	token := s.clusterToken()
	if token == "" {
		return false
	}
	ts := strings.TrimSpace(r.Header.Get("X-Cluster-Timestamp"))
	sig := strings.TrimSpace(r.Header.Get("X-Cluster-Signature"))
	if ts == "" || sig == "" {
		return false
	}
	n, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return false
	}
	if d := time.Now().Unix() - n; d > clusterSkewSeconds || d < -clusterSkewSeconds {
		return false
	}
	want := clusterSign(token, ts, r.URL.Path, body)
	return hmac.Equal([]byte(want), []byte(sig))
}

// clusterStat 节点自身状态（/api/cluster/stat 返回内容）。
func (s *Server) clusterStat() map[string]any {
	lat := s.latencySnapshot(time.Now())
	rules := s.store.Rules()
	enabled := 0
	for _, r := range rules {
		if r.Enabled {
			enabled++
		}
	}
	stats := s.StatsSnapshot()
	return map[string]any{
		"name": s.clusterName(), "version": Version,
		"uptime": int64(time.Since(s.startT).Seconds()), "time": float64(time.Now().Unix()),
		"requests": stats["requests"], "blocked": stats["blocked"], "observe": stats["observe"],
		"bans_active": len(s.store.Bans(true)), "rules_enabled": enabled, "rules_total": len(rules),
		"p95_ms": lat["p95_ms"], "p99_ms": lat["p99_ms"], "latency_count": lat["count"],
		"hw_active": s.hwActive(), "shadow_mode": s.store.SettingBool("shadow_mode", false),
		"breaker_active": s.breakerTripped(),
	}
}

// clusterPolicySettings 是主控下发的设置白名单（只同步防护相关配置，不含密钥/集群配置）。
var clusterPolicySettings = []string{
	"mode_default", "block_status", "static_ext",
	"ua_blacklist_enabled", "ua_blacklist", "ua_blacklist_action",
	"url_blacklist_enabled", "url_blacklist", "url_blacklist_action",
	"bad_ua_list_enabled", "bad_ua_action",
	"idc_builtin", "idc_builtin_action", "idc_enabled", "idc_action",
	"threat_intel_enabled", "threat_intel_action",
	"sensitive_enabled", "sensitive_words", "sensitive_action", "sensitive_scope",
	"compose_rules",
	"crawler_enabled", "crawler_action", "crawler_ua_list", "crawler_good_bots",
	"non_browser_enabled", "non_browser_action", "non_browser_paths", "non_browser_exempt",
	"tls_fp_enabled", "tls_fp_block",
	"honeypot_enabled", "honeypot_paths", "honeypot_users",
	"hw_enabled", "hw_until",
	"shadow_mode", "canary_sites", "canary_percent",
	"stack_trim_enabled",
	"crs_enabled", "crs_action", "crs_paranoia_level", "crs_inbound_threshold", "crs_exclude_rule_ids",
	"circuit_breaker_enabled", "circuit_breaker_block_ratio", "circuit_breaker_window_seconds",
	"circuit_breaker_min_requests", "circuit_breaker_cooldown",
	"cc_enabled", "cc_rate", "cc_burst", "cc_ban_enabled", "cc_ban_minutes", "cc_violations",
	"login_burst", "login_ban_minutes",
}

type clusterPolicy struct {
	From      string            `json:"from"`
	SentAt    float64           `json:"sent_at"`
	Settings  map[string]string `json:"settings,omitempty"`
	Whitelist []Whitelist       `json:"whitelist,omitempty"`
	Patches   []virtualPatch    `json:"patches,omitempty"`
	Bans      []Ban             `json:"bans,omitempty"`
	Intel     []map[string]any  `json:"intel,omitempty"`
	IDC       []map[string]any  `json:"idc,omitempty"`
}

// buildClusterPolicy 收集本机当前策略（用于下发给节点）。
func (s *Server) buildClusterPolicy() clusterPolicy {
	p := clusterPolicy{From: s.clusterName(), SentAt: float64(time.Now().Unix())}
	p.Settings = map[string]string{}
	for _, k := range clusterPolicySettings {
		if v := s.store.Setting(k); v != "" {
			p.Settings[k] = v
		}
	}
	p.Whitelist = s.store.Whitelist()
	p.Patches = s.patchesList()
	now := float64(time.Now().Unix())
	for _, b := range s.store.Bans(true) {
		if b.Until > now {
			p.Bans = append(p.Bans, b)
		}
	}
	p.Intel = s.intel.list(0)
	p.IDC = s.idc.list(0)
	return p
}

// applyClusterPolicy 在节点上应用主控下发的策略；返回各类计数。
func (s *Server) applyClusterPolicy(p clusterPolicy) map[string]any {
	res := map[string]any{"settings": 0, "whitelist": 0, "patches": 0, "bans": 0, "intel": 0, "idc": 0}
	allowed := DefaultSettings()
	for k, v := range p.Settings {
		if _, ok := allowed[k]; !ok {
			continue
		}
		if isSensitiveSettingKey(k) {
			continue
		}
		if s.store.SetSetting(k, v) == nil {
			res["settings"] = res["settings"].(int) + 1
		}
	}
	existingWL := map[string]bool{}
	for _, w := range s.store.Whitelist() {
		existingWL[w.Kind+"|"+w.Value] = true
	}
	wl := 0
	for _, w := range p.Whitelist {
		if existingWL[w.Kind+"|"+w.Value] {
			continue
		}
		if _, err := s.store.AddWhitelist(w.Kind, w.Value, w.Note); err == nil {
			wl++
		}
	}
	res["whitelist"] = wl
	pc := 0
	for i := range p.Patches {
		if _, err := s.savePatch(p.Patches[i]); err == nil {
			pc++
		}
	}
	res["patches"] = pc
	bc := 0
	now := float64(time.Now().Unix())
	for _, b := range p.Bans {
		if b.Until > now {
			minutes := int((b.Until - now) / 60)
			if minutes < 1 {
				minutes = 1
			}
			s.store.Ban(b.IP, minutes, "cluster:"+b.Reason, "cluster")
			bc++
		}
	}
	res["bans"] = bc
	var sb strings.Builder
	for _, it := range p.Intel {
		if cidr, ok := it["cidr"].(string); ok {
			label, _ := it["label"].(string)
			sb.WriteString(cidr + " " + label + "\n")
		}
	}
	if sb.Len() > 0 {
		res["intel"] = s.intel.addMany(sb.String(), "cluster")
	}
	sb.Reset()
	for _, it := range p.IDC {
		if cidr, ok := it["cidr"].(string); ok {
			label, _ := it["label"].(string)
			sb.WriteString(cidr + " " + label + "\n")
		}
	}
	if sb.Len() > 0 {
		res["idc"] = s.idc.addMany(sb.String(), "cluster")
	}
	s.store.RecordAudit("cluster", "cluster.policy", p.From, fmt.Sprintf("应用主控策略：设置 %v 项，白名单 %v 条，补丁 %v 个", res["settings"], res["whitelist"], res["patches"]))
	return res
}

// ---------------------------------------------------------------- 主控侧：聚合与下发

type clusterNodeResult struct {
	URL    string         `json:"url"`
	Online bool           `json:"online"`
	Error  string         `json:"error,omitempty"`
	Stat   map[string]any `json:"stat,omitempty"`
	Push   map[string]any `json:"push,omitempty"`
}

func (s *Server) clusterNodes() []string {
	var out []string
	for _, n := range splitList(s.store.Setting("cluster_nodes")) {
		n = strings.TrimRight(strings.TrimSpace(n), "/")
		if n != "" {
			out = append(out, n)
		}
	}
	return out
}

func (s *Server) clusterRequest(method, url string, body []byte, timeout time.Duration) (int, []byte, error) {
	token := s.clusterToken()
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	u := strings.TrimSpace(url)
	path := "/"
	if i := strings.Index(u, "://"); i >= 0 {
		rest := u[i+3:]
		if j := strings.Index(rest, "/"); j >= 0 {
			path = rest[j:]
		}
	}
	req, err := http.NewRequest(method, u, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-Cluster-Timestamp", ts)
	req.Header.Set("X-Cluster-Signature", clusterSign(token, ts, path, body))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, data, nil
}

// clusterOverview 并发采集各节点 /api/cluster/stat 并汇总。
func (s *Server) clusterOverview() map[string]any {
	nodes := s.clusterNodes()
	results := make([]clusterNodeResult, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func(i int, n string) {
			defer wg.Done()
			r := clusterNodeResult{URL: n}
			code, data, err := s.clusterRequest("GET", n+"/api/cluster/stat", nil, 5*time.Second)
			if err != nil {
				r.Error = err.Error()
				results[i] = r
				return
			}
			if code != 200 {
				r.Error = fmt.Sprintf("HTTP %d", code)
				results[i] = r
				return
			}
			var stat map[string]any
			if json.Unmarshal(data, &stat) != nil {
				r.Error = "返回不是 JSON"
				results[i] = r
				return
			}
			r.Online = true
			r.Stat = stat
			results[i] = r
		}(i, n)
	}
	wg.Wait()

	totalReq, totalBlocked, online := 0.0, 0.0, 0
	for _, r := range results {
		if r.Online {
			online++
			totalReq += toFloat(r.Stat["requests"])
			totalBlocked += toFloat(r.Stat["blocked"])
		}
	}
	return map[string]any{
		"nodes": results, "node_count": len(nodes), "online": online,
		"total_requests": totalReq, "total_blocked": totalBlocked,
		"local": s.clusterStat(), "checked_at": float64(time.Now().Unix()),
	}
}

func toFloat(v any) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case int:
		return float64(t)
	case int64:
		return float64(t)
	}
	return 0
}

// clusterPushPolicy 把本机策略下发给所有节点。
func (s *Server) clusterPushPolicy() map[string]any {
	nodes := s.clusterNodes()
	policy := s.buildClusterPolicy()
	body, _ := json.Marshal(policy)
	results := make([]clusterNodeResult, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func(i int, n string) {
			defer wg.Done()
			r := clusterNodeResult{URL: n}
			code, data, err := s.clusterRequest("POST", n+"/api/cluster/policy", body, 15*time.Second)
			if err != nil {
				r.Error = err.Error()
				results[i] = r
				return
			}
			if code != 200 {
				r.Error = fmt.Sprintf("HTTP %d", code)
				results[i] = r
				return
			}
			var out map[string]any
			_ = json.Unmarshal(data, &out)
			r.Online = true
			r.Push = out
			results[i] = r
		}(i, n)
	}
	wg.Wait()
	okCount := 0
	for _, r := range results {
		if r.Online && r.Error == "" {
			okCount++
		}
	}
	now := time.Now().Format("2006-01-02 15:04:05")
	msg := fmt.Sprintf("已下发到 %d/%d 个节点", okCount, len(nodes))
	_ = s.store.SetSetting("cluster_last_push", now)
	_ = s.store.SetSetting("cluster_last_result", msg)
	s.store.RecordAudit("admin", "cluster.push_policy", "", msg)
	return map[string]any{"results": results, "pushed": okCount, "total": len(nodes), "message": msg, "at": now}
}

// clusterStatus 集群配置状态（不下发）。
func (s *Server) clusterStatus() map[string]any {
	return map[string]any{
		"enabled": s.store.SettingBool("cluster_enabled", false),
		"name":    s.clusterName(), "nodes": s.clusterNodes(),
		"token_configured": s.clusterToken() != "",
		"last_push":        s.store.Setting("cluster_last_push"),
		"last_result":      s.store.Setting("cluster_last_result"),
	}
}
