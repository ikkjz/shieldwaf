package main

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// handleMetrics 输出 Prometheus 文本格式指标（GET /metrics，挂在管理端口，默认只监听 127.0.0.1）。
// 不要求管理员 token（Prometheus 抓取端通常无法带自定义头）；管理端口不要暴露到公网。
func (s *Server) handleMetrics(w http.ResponseWriter) {
	stats := s.StatsSnapshot()
	keys := make([]string, 0, len(stats))
	for k := range stats {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	line("# HELP shieldwaf_build_info ShieldWAF build info (gauge always 1).")
	line("# TYPE shieldwaf_build_info gauge")
	line(`shieldwaf_build_info{version=%q} 1`, Version)

	line("# HELP shieldwaf_uptime_seconds Seconds since the WAF process started.")
	line("# TYPE shieldwaf_uptime_seconds gauge")
	line("shieldwaf_uptime_seconds %d", int64(time.Since(s.startT).Seconds()))

	line("# HELP shieldwaf_requests_total Requests seen by the WAF data plane.")
	line("# TYPE shieldwaf_requests_total counter")
	for _, k := range keys {
		line("shieldwaf_requests_total{kind=%q} %d", k, stats[k])
	}
	// 常用计数器单独暴露，方便 Grafana 直接引用
	for _, k := range []string{"requests", "blocked", "observe", "cc", "banned", "challenge", "errors", "crs_hits"} {
		line("shieldwaf_counter{name=%q} %d", k, stats[k])
	}

	now := float64(time.Now().Unix())
	line("# HELP shieldwaf_events_total Events recorded, by action.")
	line("# TYPE shieldwaf_events_total counter")
	for _, action := range []string{"block", "observe", "log", "ban", "cc", "challenge"} {
		line(`shieldwaf_events_total{action=%q} %d`, action, s.store.CountEvents(0, action))
	}
	line("# HELP shieldwaf_events_today Events recorded in the last 24h.")
	line("# TYPE shieldwaf_events_today gauge")
	line("shieldwaf_events_today %d", s.store.CountEvents(now-86400, ""))
	line("shieldwaf_blocked_today %d", s.store.CountEvents(now-86400, "block"))

	line("# HELP shieldwaf_bans_active Number of currently active bans.")
	line("# TYPE shieldwaf_bans_active gauge")
	line("shieldwaf_bans_active %d", len(s.store.Bans(true)))

	rules := s.store.Rules()
	enabled := 0
	for _, r := range rules {
		if r.Enabled {
			enabled++
		}
	}
	line("# HELP shieldwaf_rules Number of rules (enabled / total).")
	line("# TYPE shieldwaf_rules gauge")
	line(`shieldwaf_rules{state="enabled"} %d`, enabled)
	line(`shieldwaf_rules{state="total"} %d`, len(rules))

	lat := s.latencySnapshot(time.Now())
	line("# HELP shieldwaf_latency_ms Request latency percentiles over the last 24h (histogram buckets).")
	line("# TYPE shieldwaf_latency_ms gauge")
	line(`shieldwaf_latency_ms{quantile="0.95"} %v`, lat["p95_ms"])
	line(`shieldwaf_latency_ms{quantile="0.99"} %v`, lat["p99_ms"])
	line("# HELP shieldwaf_latency_samples Requests observed in the latency window.")
	line("# TYPE shieldwaf_latency_samples gauge")
	line("shieldwaf_latency_samples %v", lat["count"])

	line("# HELP shieldwaf_threat_intel_entries Entries in the malicious IP intel list.")
	line("# TYPE shieldwaf_threat_intel_entries gauge")
	line("shieldwaf_threat_intel_entries %d", s.intelCount())
	line("shieldwaf_idc_entries %d", s.idcCount())
	line("shieldwaf_province_entries %d", s.provinceCount())
	hw := 0
	if s.hwActive() {
		hw = 1
	}
	line("# HELP shieldwaf_hw_mode 1 when security-exercise (HW) mode is active.")
	line("# TYPE shieldwaf_hw_mode gauge")
	line("shieldwaf_hw_mode %d", hw)
	line("# HELP shieldwaf_waiting_room_inflight Requests currently being proxied.")
	line("# TYPE shieldwaf_waiting_room_inflight gauge")
	line("shieldwaf_waiting_room_inflight %d", s.inflight.Load())

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(b.String()))
}

// handleLatencySeries 返回最近 minutes 分钟（默认 1440 = 24h）每分钟的 count / p95 / p99，用于前端画曲线。
func (s *Server) handleLatencySeries(w http.ResponseWriter, q map[string][]string) {
	minutes := 1440
	if v := q["minutes"]; len(v) > 0 {
		if n, err := strconv.Atoi(v[0]); err == nil && n > 0 {
			minutes = n
		}
	}
	if minutes > latencyWindowMinutes {
		minutes = latencyWindowMinutes
	}
	points := s.latencySeries(time.Now(), minutes)
	okJSON(w, map[string]any{"minutes": minutes, "points": points})
}
