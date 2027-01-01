package main

import (
	"testing"
	"time"
)

func TestRollupPersistsAcrossRestart(t *testing.T) {
	st := testStore(t)
	now := float64(time.Now().Unix())
	st.AddEvent(Event{Ts: now, Action: "block", Category: "sqli", Host: "a.test", Status: 403, RuleID: "SQLI-001"})
	st.AddEvent(Event{Ts: now, Action: "observe", Category: "xss", Host: "a.test", Status: 200})
	st.AddEvent(Event{Ts: now - 3*3600, Action: "block", Category: "crs", Host: "b.test", Status: 403})
	st.FlushRollup()

	st2, err := NewStore(st.cfg)
	if err != nil {
		t.Fatal(err)
	}
	info := st2.RollupInfo()
	if info["hours_kept"].(int) < 2 {
		t.Fatalf("重启后应恢复至少 2 个小时桶: %v", info)
	}
	hour := int64(now) / 3600
	b := st2.rollup[hour]
	if b == nil || b.Total != 2 || b.Blocked != 1 {
		t.Fatalf("当前小时桶不对: %+v", b)
	}
	if b.Action["block"] != 1 || b.Action["observe"] != 1 || b.Category["sqli"] != 1 || b.Host["a.test"] != 2 || b.Status["403"] != 1 {
		t.Fatalf("维度计数不对: %+v", b)
	}
}

func TestRollupFeedsHourlyStatsBeyondMemory(t *testing.T) {
	st := testStore(t)
	now := float64(time.Now().Unix())
	st.AddEvent(Event{Ts: now - 5*3600, Action: "block", Category: "sqli", Host: "a.test", Status: 403})
	st.FlushRollup()

	st2, err := NewStore(st.cfg)
	if err != nil {
		t.Fatal(err)
	}
	// 模拟内存事件环里已经没有旧事件（例如进程刚重启且事件已被轮转/不在环内）
	st2.events = nil
	list := st2.HourlyStats(24)
	found := false
	for _, b := range list {
		if b.Hour == int64(now-5*3600)/3600 && b.Total == 1 && b.Blocked == 1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("HourlyStats 应从长期桶补回 5 小时前的小时: %+v", list)
	}
}

func TestRollupRetentionPrune(t *testing.T) {
	t.Setenv("SHIELDWAF_STATS_ROLLUP_HOURS", "2")
	st := testStore(t)
	now := float64(time.Now().Unix())
	st.AddEvent(Event{Ts: now - 10*3600, Action: "block"})
	st.AddEvent(Event{Ts: now, Action: "block"})
	st.FlushRollup()

	if len(st.rollup) != 1 {
		t.Fatalf("超过保留期（2 小时）的小时桶应被清理: %+v", st.rollup)
	}
	if _, ok := st.rollup[int64(now)/3600]; !ok {
		t.Fatal("当前小时桶应保留")
	}
	info := st.RollupInfo()
	if info["retention_hours"].(int) != 2 {
		t.Fatalf("retention_hours 不对: %v", info)
	}
}

func TestRollupIgnoresZeroAndEmptyDimensions(t *testing.T) {
	st := testStore(t)
	st.AddEvent(Event{Action: "block"}) // Ts 为空 → 用当前时间
	if len(st.rollup) == 0 {
		t.Fatal("AddEvent 应更新小时桶")
	}
	st.FlushRollup()
	var raw map[string]*rollupBucket
	if !readJSON(st.path("stats_hourly.json"), &raw) || len(raw) != 1 {
		t.Fatalf("stats_hourly.json 应有一条记录: %v", raw)
	}
}
