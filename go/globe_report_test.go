package main

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGeoDBDualStackLongestPrefix(t *testing.T) {
	file := filepath.Join(t.TempDir(), "geo.txt")
	data := "# mixed legacy formats\n" +
		"10.0.0.0/8 CN\n" +
		"10.20.0.0/16, JP\n" +
		"2001:db8::/32 DE # v6\n" +
		"2001:db8:1::/48\tUS\n" +
		"::ffff:192.0.2.0/120 GB\n" +
		"192.0.2.128/25 zzz\n" +
		"not-a-cidr CN\n"
	if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	g := NewGeoDB()
	count, err := g.LoadFile(file)
	if err != nil || count != 5 || g.Count() != 5 {
		t.Fatalf("count=%d err=%v", count, err)
	}
	for ip, want := range map[string]string{
		"10.99.0.1":            "CN",
		"10.20.5.5":            "JP",
		"::ffff:10.20.5.5":     "JP",
		"192.0.2.200":          "GB",
		"::ffff:192.0.2.200":   "GB",
		"2001:db8:2::1":        "DE",
		"2001:db8:1::1":        "US",
		"203.0.113.1":          "",
		"2001:db8:ffff::1":     "DE",
		"not-an-ip":            "",
		"192.0.2.200:8080":     "",
		"2001:db8:1:2:3:4:5:6": "US",
	} {
		if got := g.Lookup(ip); got != want {
			t.Errorf("Lookup(%q)=%q, want %q", ip, got, want)
		}
	}
	if got := (*GeoDB)(nil).Lookup("10.0.0.1"); got != "" {
		t.Errorf("nil GeoDB lookup=%q", got)
	}
}

func loadTestGeo(t *testing.T, lines string) *GeoDB {
	t.Helper()
	file := filepath.Join(t.TempDir(), "geo.txt")
	if err := os.WriteFile(file, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	g := NewGeoDB()
	if _, err := g.LoadFile(file); err != nil {
		t.Fatal(err)
	}
	return g
}

func getAdminJSON(t *testing.T, s *Server, path string, out any) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	s.adminGet(rec, req, strings.SplitN(path, "?", 2)[0], req.URL.Query())
	if out != nil && rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("%s: %v (%s)", path, err, rec.Body.String())
		}
	}
	return rec.Code
}

func TestEventReportGeoFiltersAndCSV(t *testing.T) {
	s := newAdminAuthTestServer(t)
	s.geo = loadTestGeo(t, "203.0.113.0/24 CN\n198.51.100.0/24 US\n")
	for _, e := range []Event{
		{IP: "203.0.113.1", Host: "a.test", Path: "/api/Orders?x=1", UA: "Mozilla A", Action: "block", Country: "US", RuleID: "SQLI-001", Category: "sqli", Status: 403, Ts: 1700000100},
		{IP: "198.51.100.2", Host: "a.test", Path: "/api/Orders/2", UA: "curl/8", Action: "observe", Ts: 1700000101},
		{IP: "203.0.113.3", Host: "b.test", Path: "/api/Other", UA: "Mozilla B", Action: "ban", Ts: 1700000102},
		{IP: "203.0.113.4", Host: "a.test", Path: "/beta?token=filter-secret", UA: "Mozilla C", Action: "cc", Ts: 1700000103},
	} {
		s.store.AddEvent(e)
	}

	var list struct{ Events []Event }
	if code := getAdminJSON(t, s, "/api/events?country=CN", &list); code != 200 {
		t.Fatalf("country list status=%d", code)
	}
	if len(list.Events) != 3 {
		t.Fatalf("CN events=%d, want 3: %+v", len(list.Events), list.Events)
	}
	for _, e := range list.Events {
		if e.Country != "CN" {
			t.Errorf("country=%q ip=%s", e.Country, e.IP)
		}
	}
	if list.Events[0].IP != "203.0.113.4" || list.Events[2].IP != "203.0.113.1" {
		t.Errorf("本应按新到旧返回 CN 事件: %+v", list.Events)
	}
	if strings.Contains(list.Events[0].Path, "filter-secret") {
		t.Error("地域查询绕过了脱敏")
	}

	for query, wantPaths := range map[string][]string{
		"uri=/api/Orders":                     {"/api/Orders/2", "/api/Orders?x=1"},
		"uri=/api/Orders&exact_uri=1":         {"/api/Orders?x=1"},
		"country=US&uri=/api/Orders/2":        {"/api/Orders/2"},
		"ua=curl":                             {"/api/Orders/2"},
		"country=cn&action=ban":               {"/api/Other"},
		"country=CN&uri=/no-such-path":        {},
		"uri=/api/Orders&exact_uri=1&ua=curl": {},
	} {
		list.Events = nil
		if code := getAdminJSON(t, s, "/api/events?"+query, &list); code != 200 {
			t.Fatalf("%s status=%d", query, code)
		}
		got := make([]string, len(list.Events))
		for i := range list.Events {
			got[i] = list.Events[i].Path
		}
		if strings.Join(got, "|") != strings.Join(wantPaths, "|") {
			t.Errorf("%s got %v, want %v", query, got, wantPaths)
		}
	}

	var report struct {
		Total          int           `json:"total"`
		Blocked        int           `json:"blocked"`
		UnknownCountry int           `json:"unknown_country"`
		IPs            []reportEntry `json:"ips"`
		URIs           []reportEntry `json:"uris"`
		Countries      []reportEntry `json:"countries"`
	}
	if code := getAdminJSON(t, s, "/api/event-report?since=1700000100&until=1700000104", &report); code != 200 {
		t.Fatalf("report status=%d", code)
	}
	if report.Total != 4 || report.Blocked != 3 || report.UnknownCountry != 0 {
		t.Errorf("report totals: %+v", report)
	}
	if len(report.IPs) != 4 || report.IPs[0].Count != 1 || report.IPs[0].Key != "198.51.100.2" {
		t.Errorf("deterministic IP ties: %+v", report.IPs)
	}
	if len(report.Countries) != 2 || report.Countries[0] != (reportEntry{"CN", 3}) || report.Countries[1] != (reportEntry{"US", 1}) {
		t.Errorf("country ranking: %+v", report.Countries)
	}
	if len(report.URIs) != 4 {
		t.Errorf("URI ranking should count the filtered window: %+v", report.URIs)
	}
	for _, row := range append(append([]reportEntry{}, report.IPs...), report.URIs...) {
		if strings.Contains(row.Key, "filter-secret") {
			t.Error("report 包含未脱敏值")
		}
	}

	if code := getAdminJSON(t, s, "/api/event-report?country=CN&action=block", &report); code != 200 || report.Total != 1 || report.Blocked != 1 || len(report.Countries) != 1 || report.Countries[0] != (reportEntry{"CN", 1}) {
		t.Errorf("filtered report status=%d body=%+v", code, report)
	}
	for _, query := range []string{"country=ZZZ", "country=C", "country=CNX", "country=", "exact_uri=1"} {
		if query == "country=" || query == "exact_uri=1" {
			continue // valid absence / contains query
		}
		if code := getAdminJSON(t, s, "/api/events?"+query, nil); code != 400 {
			t.Errorf("%s status=%d, want 400", query, code)
		}
		if code := getAdminJSON(t, s, "/api/export/events?"+query, nil); code != 400 {
			t.Errorf("export %s status=%d, want 400", query, code)
		}
	}

	csvReq := httptest.NewRequest(http.MethodGet, "/api/export/events?country=US", nil)
	csvRec := httptest.NewRecorder()
	s.adminGet(csvRec, csvReq, "/api/export/events", csvReq.URL.Query())
	rows, err := csv.NewReader(csvRec.Body).ReadAll()
	if err != nil || len(rows) != 2 || rows[0][len(rows[0])-1] != "country" || rows[1][len(rows[1])-1] != "US" || rows[1][1] != "198.51.100.2" {
		t.Errorf("CSV country export: rows=%v err=%v", rows, err)
	}

	var screen map[string]any
	if code := getAdminJSON(t, s, "/api/screen", &screen); code != 200 {
		t.Fatalf("screen status=%d", code)
	}
	if screen["geo_ready"] != true {
		t.Errorf("geo_ready=%v", screen["geo_ready"])
	}
	events, _ := screen["events"].([]any)
	seen := map[string]string{}
	for _, raw := range events {
		e, _ := raw.(map[string]any)
		seen[e["ip"].(string)], _ = e["country"].(string)
	}
	if len(events) != 4 || seen["203.0.113.4"] != "CN" || seen["198.51.100.2"] != "US" {
		t.Errorf("screen 事件地域: %v", seen)
	}
	latency, ok := screen["latency"].(map[string]any)
	if !ok || latency["count"] != float64(0) || latency["p95_ms"] != float64(0) {
		t.Errorf("空延迟样本应为 0: %v", screen["latency"])
	}

	s.geo = nil
	if code := getAdminJSON(t, s, "/api/events?country=CN", nil); code != 400 {
		t.Errorf("未加载 GeoIP 仍接受 country 过滤: %d", code)
	}
	screen = nil
	if code := getAdminJSON(t, s, "/api/screen", &screen); code != 200 || screen["geo_ready"] != false {
		t.Errorf("无 GeoIP screen: status=%d geo_ready=%v", code, screen["geo_ready"])
	}
	for _, raw := range screen["events"].([]any) {
		e := raw.(map[string]any)
		if _, exists := e["country"]; exists {
			t.Errorf("无 GeoIP 不应输出推测地域: %v", e)
		}
	}
}

func TestStoreStartupSanitizesRetainedEvents(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	line, err := json.Marshal(Event{ID: 7, Ts: 1700000100, IP: "203.0.113.7", Path: "/login?token=legacy-secret",
		Detail: "Authorization: Bearer old-token", Country: "CN", Action: "block"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(line, []byte("\n{broken json\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(Config{DataDir: dir, VhostDir: filepath.Join(dir, "vhosts")})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	events := st.Events(EventFilter{Limit: 10})
	if len(events) != 1 {
		t.Fatalf("events=%d, want 1: %+v", len(events), events)
	}
	e := events[0]
	if strings.Contains(e.Path+e.Detail, "legacy-secret") || strings.Contains(e.Path+e.Detail, "old-token") {
		t.Fatalf("启动恢复的事件未脱敏: %+v", e)
	}
	if e.Country != "" {
		t.Fatalf("启动恢复不应信任持久化的朝代地域: %+v", e)
	}
	g := loadTestGeo(t, "203.0.113.0/24 CN\n")
	evs := st.Events(EventFilter{Limit: 10, geo: g})
	if len(evs) != 1 || evs[0].Country != "CN" {
		t.Fatalf("GeoIP 查询地域: %+v", evs)
	}
	added := st.AddEvent(Event{Ts: 1700000101, IP: "203.0.113.7", Path: "/x"})
	if added.ID != 8 {
		t.Fatalf("事件 ID 应接续 7，got %d", added.ID)
	}
}
