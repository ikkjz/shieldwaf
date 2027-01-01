package main

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func checkLatency(t *testing.T, s *Server, now time.Time, n int64, p95, p99 int, capped bool) {
	t.Helper()
	got := s.latencySnapshot(now)
	if got["count"] != n || got["p95_ms"] != p95 || got["p99_ms"] != p99 || got["capped"] != capped || got["minutes"] != 1440 {
		t.Fatalf("snapshot = %v, want count=%d p95_ms=%d p99_ms=%d capped=%t minutes=1440", got, n, p95, p99, capped)
	}
}

func TestLatencyZero(t *testing.T) {
	s := &Server{}
	now := time.Unix(0, 0)
	checkLatency(t, s, now, 0, 0, 0, false)
	s.latency.observe(now, 0)
	checkLatency(t, s, now, 1, 0, 0, false)
	s.latency.observe(now, time.Nanosecond)
	checkLatency(t, s, now, 2, 1, 1, false)
}

func TestLatencyPercentiles(t *testing.T) {
	s := &Server{}
	now := time.Unix(0, 0)
	for range 94 {
		s.latency.observe(now.Add(-time.Minute), 2*time.Millisecond)
	}
	s.latency.observe(now, 10*time.Millisecond+time.Nanosecond)
	for range 4 {
		s.latency.observe(now, 100*time.Millisecond)
	}
	s.latency.observe(now, time.Second)
	checkLatency(t, s, now, 100, 12, 100, false)
	s.latency.observe(now, 2*time.Second)
	checkLatency(t, s, now, 101, 100, 1000, false)
}

func TestLatencyRolloverReset(t *testing.T) {
	s := &Server{}
	start := time.Unix(0, 0)
	nextDay := start.Add(24 * time.Hour)
	s.latency.observe(start.Add(59*time.Second), time.Second)
	s.latency.observe(start.Add(time.Minute), 5*time.Millisecond)
	checkLatency(t, s, start, 1, 1000, 1000, false)
	checkLatency(t, s, nextDay.Add(-time.Nanosecond), 2, 1000, 1000, false)
	checkLatency(t, s, nextDay, 1, 5, 5, false)
	s.latency.observe(nextDay, 2*time.Millisecond)
	checkLatency(t, s, nextDay, 2, 5, 5, false)
	checkLatency(t, s, nextDay.Add(time.Minute), 1, 2, 2, false)
	checkLatency(t, s, nextDay.Add(24*time.Hour), 0, 0, 0, false)
}

func TestLatencyConcurrent(t *testing.T) {
	s := &Server{}
	now := time.Unix(86400, 0)
	const workers, samples = 8, 500
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for j := range samples {
				s.latency.observe(now, 3*time.Millisecond)
				if j%100 == 0 {
					got := s.latencySnapshot(now)
					if got["p95_ms"] != 3 || got["p99_ms"] != 3 {
						t.Errorf("inconsistent snapshot: %v", got)
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	checkLatency(t, s, now, workers*samples, 3, 3, false)
}

func TestLatencyCap(t *testing.T) {
	s := &Server{}
	now := time.Unix(0, 0)
	for range 98 {
		s.latency.observe(now, time.Millisecond)
	}
	s.latency.observe(now, time.Minute)
	s.latency.observe(now, time.Minute+time.Nanosecond)
	checkLatency(t, s, now, 100, 1, 60000, false)
	s.latency.observe(now, time.Hour)
	checkLatency(t, s, now, 101, 1, 60000, true)
	checkLatency(t, s, now.Add(24*time.Hour), 0, 0, 0, false)
	s.latency.observe(now.Add(24*time.Hour), time.Minute+time.Nanosecond)
	checkLatency(t, s, now.Add(24*time.Hour), 1, 60000, 60000, true)
}

func TestLatencyServeHTTP(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer up.Close()
	u := mustParseURL(t, up.URL)
	st := testStore(t)
	cfg := st.cfg
	cfg.UpHost, cfg.UpHTTPPort = u.Hostname(), portNum(t, u)
	s := NewServer(cfg, st)
	request := func(path string, status int, count int64) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.RemoteAddr = "192.0.2.1:12345"
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s: status=%d, want %d", path, w.Code, status)
		}
		requests := s.StatsSnapshot()["requests"]
		if got := s.latencySnapshot(time.Now())["count"]; got != count || requests != count {
			t.Fatalf("%s: samples=%v requests=%d, want %d", path, got, requests, count)
		}
	}
	request("/.swaf_challenge", http.StatusBadRequest, 0)
	request("/", http.StatusNoContent, 1)
	st.Ban("192.0.2.1", 5, "latency test", "test")
	request("/", http.StatusForbidden, 2)
}
