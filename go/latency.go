package main

import (
	"sort"
	"sync"
	"time"
)

const latencyWindowMinutes = 24 * 60

// 各桶含上界，最后另设溢出桶，以区分恰好达到上限与超出上限。
var latencyBoundsMS = [...]int{
	0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
	12, 15, 18, 20, 25, 30, 35, 40, 45, 50, 60, 70, 80, 90, 100,
	120, 150, 180, 200, 250, 300, 350, 400, 450, 500, 600, 700, 800, 900, 1000,
	1200, 1500, 1800, 2000, 2500, 3000, 3500, 4000, 4500, 5000, 6000, 7000, 8000, 9000, 10000,
	12000, 15000, 18000, 20000, 25000, 30000, 35000, 40000, 45000, 50000, 60000,
}

type latencyCounts [len(latencyBoundsMS) + 1]int64

type latencyMinute struct {
	minute int64
	counts latencyCounts
}

type latencyHistogram struct {
	mu    sync.Mutex
	slots []latencyMinute
}

// 按请求结束时间分桶。首次请求后空间固定，不保留单个请求的数据。
func (h *latencyHistogram) observe(end time.Time, elapsed time.Duration) {
	bucket := sort.Search(len(latencyBoundsMS), func(i int) bool {
		return elapsed <= time.Duration(latencyBoundsMS[i])*time.Millisecond
	})
	minute := end.Truncate(time.Minute).Unix() / 60
	index := minute % latencyWindowMinutes
	if index < 0 {
		index += latencyWindowMinutes
	}

	h.mu.Lock()
	if h.slots == nil {
		h.slots = make([]latencyMinute, latencyWindowMinutes)
	}
	slot := &h.slots[index]
	if slot.minute != minute {
		*slot = latencyMinute{minute: minute}
	}
	slot.counts[bucket]++
	h.mu.Unlock()
}

// 先合并各分钟的样本再按最近秩取桶上界，避免对分钟分位数求平均。
func (counts *latencyCounts) percentile(n, p int64) (ms int, capped bool) {
	if n == 0 {
		return 0, false
	}
	rank := n - n*(100-p)/100
	for i, bound := range latencyBoundsMS {
		rank -= counts[i]
		if rank <= 0 {
			return bound, false
		}
	}
	return latencyBoundsMS[len(latencyBoundsMS)-1], true
}

func (s *Server) latencySnapshot(now time.Time) map[string]any {
	minute := now.Truncate(time.Minute).Unix() / 60
	var counts latencyCounts
	h := &s.latency
	h.mu.Lock()
	for i := range h.slots {
		slot := &h.slots[i]
		if slot.minute <= minute-latencyWindowMinutes || slot.minute > minute {
			continue
		}
		for j := range slot.counts {
			counts[j] += slot.counts[j]
		}
	}
	h.mu.Unlock()

	var n int64
	for _, count := range counts {
		n += count
	}
	p95, _ := counts.percentile(n, 95)
	p99, capped := counts.percentile(n, 99)
	return map[string]any{
		"count": n, "p95_ms": p95, "p99_ms": p99,
		"capped": capped, "minutes": latencyWindowMinutes,
	}
}

// latencySeries 返回最近 minutes 分钟内每分钟的请求数与 P95/P99（用于 24h 曲线）。
// 没有样本的分钟 count=0，p95/p99 为 null。
func (s *Server) latencySeries(now time.Time, minutes int) []map[string]any {
	if minutes <= 0 || minutes > latencyWindowMinutes {
		minutes = latencyWindowMinutes
	}
	minute := now.Truncate(time.Minute).Unix() / 60
	h := &s.latency
	h.mu.Lock()
	slots := make([]latencyMinute, latencyWindowMinutes)
	if h.slots != nil {
		copy(slots, h.slots)
	}
	h.mu.Unlock()

	out := make([]map[string]any, 0, minutes)
	for m := minute - int64(minutes) + 1; m <= minute; m++ {
		idx := m % latencyWindowMinutes
		if idx < 0 {
			idx += latencyWindowMinutes
		}
		slot := slots[idx]
		var n int64
		if slot.minute == m {
			for _, c := range slot.counts {
				n += c
			}
		}
		item := map[string]any{"t": m * 60, "count": n, "p95": nil, "p99": nil}
		if n > 0 {
			p95, _ := slot.counts.percentile(n, 95)
			p99, _ := slot.counts.percentile(n, 99)
			item["p95"] = p95
			item["p99"] = p99
		}
		out = append(out, item)
	}
	return out
}
