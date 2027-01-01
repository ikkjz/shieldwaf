package main

import (
	"context"
	"fmt"
	"hash/fnv"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------- 影子模式 / 灰度发布 / 自动熔断

type shadowKey struct{}

// shadowOn 判断当前请求是否处于影子模式（由 ServeHTTP 写入请求上下文）。
func shadowOn(r *http.Request) bool {
	if r == nil {
		return false
	}
	v, _ := r.Context().Value(shadowKey{}).(bool)
	return v
}

func withShadow(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), shadowKey{}, true))
}

// shadowFor 判断某个站点是否处于影子模式：
//   - shadow_mode=1：全部站点影子（只记录不拦截）；
//   - canary_sites：名单内站点影子（灰度观察新规则）；
//   - canary_percent>0：按 host 哈希取模 < percent 的站点影子（灰度百分比）。
func (s *Server) shadowFor(host string) bool {
	if s.store.SettingBool("shadow_mode", false) {
		return true
	}
	for _, h := range splitList(s.store.Setting("canary_sites")) {
		if strings.EqualFold(h, host) {
			return true
		}
	}
	if pct := s.store.SettingInt("canary_percent", 0); pct > 0 {
		h := fnv.New32a()
		_, _ = h.Write([]byte(strings.ToLower(host)))
		if int(h.Sum32()%100) < pct {
			return true
		}
	}
	return false
}

// breakerTripped 熔断是否生效（熔断期间所有站点按影子模式处理：只记录、不拦截、不封禁）。
func (s *Server) breakerTripped() bool {
	s.breakerMu.Lock()
	defer s.breakerMu.Unlock()
	return s.breakerUntil > float64(time.Now().Unix())
}

// breakerCheck 由后台 tick 调用：窗口内事件数达到下限且拦截占比超过阈值 → 触发熔断（自动降级为观察）。
func (s *Server) breakerCheck() {
	if !s.store.SettingBool("circuit_breaker_enabled", false) {
		return
	}
	if s.breakerTripped() {
		return
	}
	window := s.store.SettingInt("circuit_breaker_window_seconds", 300)
	if window <= 0 {
		window = 300
	}
	minEvents := s.store.SettingInt("circuit_breaker_min_requests", 200)
	ratio := s.store.SettingFloat("circuit_breaker_block_ratio", 50)
	cooldown := s.store.SettingInt("circuit_breaker_cooldown", 600)
	since := float64(time.Now().Unix() - int64(window))
	total := s.store.CountEvents(since, "")
	blocked := s.store.CountEvents(since, "block")
	if total < minEvents || total == 0 {
		return
	}
	pct := float64(blocked) * 100 / float64(total)
	if pct < ratio {
		return
	}
	until := float64(time.Now().Unix() + int64(cooldown))
	s.breakerMu.Lock()
	s.breakerUntil = until
	s.breakerMu.Unlock()
	_ = s.store.SetSetting("breaker_until", strconv.FormatInt(int64(until), 10))
	_ = s.store.SetSetting("breaker_last_reason", fmt.Sprintf("%d 秒内事件 %d 条，拦截占比 %.1f%% ≥ %.1f%%", window, total, pct, ratio))
	s.store.RecordAudit("system", "breaker.trip", "", fmt.Sprintf("自动熔断：%d 秒内事件 %d 条，拦截占比 %.1f%% ≥ %.1f%%，降级为观察 %d 秒", window, total, pct, ratio, cooldown))
	s.store.AddEvent(Event{Category: "breaker", Action: "trip", RuleID: "CIRCUIT-BREAKER", Status: 0,
		Detail: fmt.Sprintf("熔断触发：%d 秒内 %d 条事件，拦截占比 %.1f%%", window, total, pct)})
}

// breakerStatus 返回熔断状态（供 API 与诊断包使用）。
func (s *Server) breakerStatus() map[string]any {
	s.breakerMu.Lock()
	until := s.breakerUntil
	s.breakerMu.Unlock()
	remaining := int64(0)
	if until > float64(time.Now().Unix()) {
		remaining = int64(until) - time.Now().Unix()
	}
	return map[string]any{
		"enabled":      s.store.SettingBool("circuit_breaker_enabled", false),
		"active":       remaining > 0,
		"until":        until,
		"remaining":    remaining,
		"window":       s.store.SettingInt("circuit_breaker_window_seconds", 300),
		"min_requests": s.store.SettingInt("circuit_breaker_min_requests", 200),
		"block_ratio":  s.store.SettingFloat("circuit_breaker_block_ratio", 50),
		"cooldown":     s.store.SettingInt("circuit_breaker_cooldown", 600),
		"last_reason":  s.store.Setting("breaker_last_reason"),
	}
}

// shadowStatus 影子模式 / 灰度状态。
func (s *Server) shadowStatus() map[string]any {
	return map[string]any{
		"shadow_mode":    s.store.SettingBool("shadow_mode", false),
		"canary_sites":   s.store.Setting("canary_sites"),
		"canary_percent": s.store.SettingInt("canary_percent", 0),
		"breaker":        s.breakerStatus(),
	}
}

// maintenanceLoop 后台维护：熔断检查（每 5 秒）+ CRS 在线规则包自动同步。
func (s *Server) maintenanceLoop(stop <-chan struct{}) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			s.breakerCheck()
			s.crsOnlineAuto()
		}
	}
}

// crsOnlineAuto crs_online_auto=1 时按间隔自动同步在线 CRS 规则包。
func (s *Server) crsOnlineAuto() {
	if !s.store.SettingBool("crs_online_auto", false) {
		return
	}
	if strings.TrimSpace(s.store.Setting("crs_online_url")) == "" {
		return
	}
	interval := time.Duration(s.store.SettingInt("crs_online_interval_minutes", 1440)) * time.Minute
	last := s.store.Setting("crs_online_last_check")
	if last != "" {
		if t, err := time.ParseInLocation("2006-01-02 15:04:05", last, time.Local); err == nil {
			if time.Since(t) < interval {
				return
			}
		}
	}
	s.syncCRSOnline()
}
