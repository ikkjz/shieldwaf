package main

// 长期统计聚合（v2.33）：events.jsonl 只保留一份轮转历史，内存事件环 5000 条，
// 所以 /api/stats 的 hourly 只能看到最近一小段。这里按「小时桶」持久化累计计数
// （stats_hourly.json），重启不丢，默认保留 30 天（可用 SHIELDWAF_STATS_ROLLUP_HOURS 调整）。
//
// 只保存计数（total / blocked / action / category / host / status），不保存 IP、路径、UA 等明细；
// 与 EventSummary（内存事件环）互不影响：summary 仍是当前内存窗口的实时统计。

import (
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const defaultRollupHours = 720 // 30 天

// rollupBucket 是一个小时内的聚合计数。
type rollupBucket struct {
	Total    int            `json:"total"`
	Blocked  int            `json:"blocked"`
	Action   map[string]int `json:"action,omitempty"`
	Category map[string]int `json:"category,omitempty"`
	Host     map[string]int `json:"host,omitempty"`
	Status   map[string]int `json:"status,omitempty"`
}

func rollupRetentionHours() int {
	if v := strings.TrimSpace(os.Getenv("SHIELDWAF_STATS_ROLLUP_HOURS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 24*366 {
			return n
		}
	}
	return defaultRollupHours
}

// rollupAdd 把一个事件累加进对应小时桶（调用方已持有 s.mu 写锁）。
func (s *Store) rollupAdd(e Event) {
	hour := int64(e.Ts) / 3600
	b := s.rollup[hour]
	if b == nil {
		b = &rollupBucket{}
		s.rollup[hour] = b
	}
	b.Total++
	if e.Action == "block" || e.Action == "ban" || e.Action == "cc" {
		b.Blocked++
	}
	b.Action = rollupInc(b.Action, e.Action)
	b.Category = rollupInc(b.Category, e.Category)
	b.Host = rollupInc(b.Host, e.Host)
	b.Status = rollupInc(b.Status, strconv.Itoa(e.Status))
	s.rollupDirty = true
}

func rollupInc(m map[string]int, key string) map[string]int {
	if m == nil {
		m = map[string]int{}
	}
	if key != "" {
		m[key]++
	}
	return m
}

// rollupPruneLocked 丢弃超过保留期的小时桶（调用方已持有 s.mu）。
func (s *Store) rollupPruneLocked(now time.Time) {
	cutoff := now.Unix()/3600 - int64(rollupRetentionHours())
	for hour := range s.rollup {
		if hour < cutoff {
			delete(s.rollup, hour)
		}
	}
}

// flushRollupLocked 把累计计数写盘（原子替换）。
func (s *Store) flushRollupLocked() {
	s.rollupPruneLocked(time.Now())
	out := make(map[string]*rollupBucket, len(s.rollup))
	for hour, b := range s.rollup {
		out[strconv.FormatInt(hour, 10)] = b
	}
	if err := writeFileJSON(s.path("stats_hourly.json"), out); err == nil {
		s.rollupDirty = false
	}
}

// loadRollup 启动时读取 stats_hourly.json。
func (s *Store) loadRollup() {
	var raw map[string]*rollupBucket
	if !readJSON(s.path("stats_hourly.json"), &raw) {
		return
	}
	for k, b := range raw {
		hour, err := strconv.ParseInt(k, 10, 64)
		if err != nil || b == nil || hour <= 0 {
			continue
		}
		s.rollup[hour] = b
	}
	s.rollupPruneLocked(time.Now())
}

// RollupSeries 返回最近 hours 小时的小时桶（含 0 计数的空小时不补）。
func (s *Store) RollupSeries(hours int) []hourBucket {
	s.mu.RLock()
	defer s.mu.RUnlock()
	since := time.Now().Unix()/3600 - int64(hours) + 1
	out := make([]hourBucket, 0, len(s.rollup))
	for hour, b := range s.rollup {
		if hour < since {
			continue
		}
		out = append(out, hourBucket{Hour: hour, Total: b.Total, Blocked: b.Blocked})
	}
	sortHourBuckets(out)
	return out
}

// RollupInfo 对 /api/stats 暴露的元信息。
func (s *Store) RollupInfo() map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var oldest, newest int64
	for hour, b := range s.rollup {
		if b.Total == 0 && hour == 0 {
			continue
		}
		if oldest == 0 || hour < oldest {
			oldest = hour
		}
		if hour > newest {
			newest = hour
		}
	}
	return map[string]any{
		"hours_kept":      len(s.rollup),
		"oldest_hour":     oldest,
		"newest_hour":     newest,
		"retention_hours": rollupRetentionHours(),
	}
}

// rollupLoop 后台定时把尚未落盘的小时累计写盘（每 30 秒）。
func (s *Server) rollupLoop(stop <-chan struct{}) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			s.store.FlushRollup()
			return
		case <-t.C:
			s.store.FlushRollup()
		}
	}
}

// FlushRollup 若脏则写盘。
func (s *Store) FlushRollup() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rollupDirty {
		s.flushRollupLocked()
	}
}

func sortHourBuckets(list []hourBucket) {
	sort.Slice(list, func(i, j int) bool { return list[i].Hour < list[j].Hour })
}
