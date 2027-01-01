package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestEventSummaryAggregatesWindowDimensions(t *testing.T) {
	st := testStore(t)
	now := float64(time.Now().Unix())
	st.AddEvent(Event{Ts: now, Action: "block", Category: "sqli", Host: "a.test", Status: 403, RuleID: "SQLI-001"})
	st.AddEvent(Event{Ts: now, Action: "observe", Category: "xss", Host: "a.test", Status: 200, RuleID: "XSS-001"})
	st.AddEvent(Event{Ts: now, Action: "block", Category: "upload", Host: "b.test", Status: 403, RuleID: "UPLOAD-DANGEROUS-EXT"})
	st.AddEvent(Event{Ts: now - 48*3600, Action: "block", Category: "old", Host: "old.test", Status: 403})

	sum := st.EventSummary(now - 24*3600)
	if sum.Total != 3 {
		t.Fatalf("窗口内事件数应为 3，实际 %d", sum.Total)
	}
	if got := sum.ByAction["block"]; got != 2 {
		t.Fatalf("block 分布应为 2，实际 %d", got)
	}
	if got := sum.ByAction["observe"]; got != 1 {
		t.Fatalf("observe 分布应为 1，实际 %d", got)
	}
	if got := sum.ByCategory["sqli"]; got != 1 || sum.ByCategory["upload"] != 1 {
		t.Fatalf("类别分布不正确: %+v", sum.ByCategory)
	}
	if got := sum.ByHost["a.test"]; got != 2 || sum.ByHost["b.test"] != 1 {
		t.Fatalf("Host 分布不正确: %+v", sum.ByHost)
	}
	if got := sum.ByStatus["403"]; got != 2 || sum.ByStatus["200"] != 1 {
		t.Fatalf("状态码分布不正确: %+v", sum.ByStatus)
	}
}

func TestEventHistoryWrapAndRestart(t *testing.T) {
	st := testStore(t)
	f, err := os.Create(st.path("events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(f)
	last := int64(2*maxEventsInMemory + 3)
	for i := int64(1); i <= last; i++ {
		if err := enc.Encode(Event{ID: i, Ts: float64(i), Host: "site.test", Action: "block"}); err != nil {
			f.Close()
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = NewStore(st.cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"restart", "append after restart"} {
		if phase != "restart" {
			last++
			e := st.AddEvent(Event{Ts: float64(last), Host: "site.test", Action: "block"})
			if e.ID != last {
				t.Fatalf("next event ID = %d, want %d", e.ID, last)
			}
		}
		list := st.Events(EventFilter{Limit: 4, Host: "site.test"})
		if len(list) != 4 {
			t.Fatalf("%s: returned %d events, want 4", phase, len(list))
		}
		for i, e := range list {
			if e.ID != last-int64(i) {
				t.Fatalf("%s: event %d has ID %d, want %d", phase, i, e.ID, last-int64(i))
			}
		}
		if summary := st.EventSummary(0); summary.Total != maxEventsInMemory {
			t.Fatalf("%s: history has %d events, want %d", phase, summary.Total, maxEventsInMemory)
		}
		first := last - maxEventsInMemory + 1
		if got := st.CountEvents(float64(first+1), "block"); got != maxEventsInMemory-1 {
			t.Fatalf("%s: window returned %d events, want %d", phase, got, maxEventsInMemory-1)
		}
	}
}

func TestEventHistoryContinuesAcrossRotation(t *testing.T) {
	st := testStore(t)
	if err := os.WriteFile(st.path("events.jsonl.1"), []byte("{\"id\":37,\"action\":\"block\"}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(st.cfg)
	if err != nil {
		t.Fatal(err)
	}
	events := st.Events(EventFilter{Limit: 1})
	if len(events) != 1 || events[0].ID != 37 {
		t.Fatalf("history with rotated log only: %+v", events)
	}
	if got := st.AddEvent(Event{Action: "observe"}).ID; got != 38 {
		t.Fatalf("next ID after rotating = %d, want 38", got)
	}
	st, err = NewStore(st.cfg)
	if err != nil {
		t.Fatal(err)
	}
	events = st.Events(EventFilter{Limit: 2})
	if len(events) != 2 || events[0].ID != 38 || events[1].ID != 37 {
		t.Fatalf("history across active and rotated logs: %+v", events)
	}
}

func TestStatsAPIIncludesEventSummary(t *testing.T) {
	st := testStore(t)
	now := float64(time.Now().Unix())
	st.AddEvent(Event{Ts: now, Action: "block", Category: "sqli", Host: "a.test", Status: 403})

	s := NewServer(st.cfg, st)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/stats?hours=24", nil)
	s.adminGet(rec, req, "/api/stats", map[string][]string{"hours": {"24"}})

	if rec.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("响应不是 JSON: %v body=%s", err, rec.Body.String())
	}
	summary, ok := resp["summary"].(map[string]any)
	if !ok {
		t.Fatalf("缺少 summary 对象: %s", rec.Body.String())
	}
	if total, _ := summary["total"].(float64); total != 1 {
		t.Fatalf("summary.total 应为 1，实际 %v", summary["total"])
	}
	byAction, _ := summary["by_action"].(map[string]any)
	if byAction["block"] != float64(1) {
		t.Fatalf("summary.by_action.block 应为 1: %v", byAction)
	}
}
