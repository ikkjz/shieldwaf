package main

import "testing"

func TestWhitelistHitStatsRecordPersistAndReset(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStore(Config{DataDir: dir, VhostDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	w, err := st.AddParamWhitelist("/api/search", "q", "PARAM-EXEMPT-TEST", "", "命中统计")
	if err != nil {
		t.Fatal(err)
	}

	st.RecordWhitelistHit(w.ID, "/api/search", "PARAM-EXEMPT-TEST", "10.0.0.1")
	st.RecordWhitelistHit(w.ID, "/api/search", "PARAM-EXEMPT-TEST", "10.0.0.2")

	items := st.Whitelist()
	if len(items) != 1 || items[0].HitCount != 2 {
		t.Fatalf("白名单应携带累计命中次数，实际 %+v", items)
	}
	if items[0].LastHitPath != "/api/search" || items[0].LastHitRule != "PARAM-EXEMPT-TEST" || items[0].LastHitIP != "10.0.0.2" {
		t.Fatalf("最近命中上下文异常: %+v", items[0])
	}
	if hits := st.WhitelistHits(); len(hits) != 1 || hits[0].Count != 2 {
		t.Fatalf("命中统计列表异常: %+v", hits)
	}

	st.flushWhitelistHits()
	st2, err := NewStore(Config{DataDir: dir, VhostDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if got := st2.Whitelist(); len(got) != 1 || got[0].HitCount != 2 {
		t.Fatalf("命中统计应持久化并重载，实际 %+v", got)
	}

	st.ResetWhitelistHits()
	if got := st.Whitelist(); len(got) != 1 || got[0].HitCount != 0 {
		t.Fatalf("重置后计数应为 0，实际 %+v", got)
	}
}

func TestInspectRequestRecordsExemptionHitOncePerRequest(t *testing.T) {
	st := newParamExemptStore(t)
	w, err := st.AddParamWhitelist("/api/search", "q", "PARAM-EXEMPT-TEST", "", "端到端命中统计")
	if err != nil {
		t.Fatal(err)
	}

	if v := Simulate(st, "GET", "/api/search?q=PARAMEXEMPTMARKER", "", nil, "1.2.3.4"); v.Action != "pass" {
		t.Fatalf("豁免请求应放行，实际 %+v", v)
	}
	items := st.Whitelist()
	if len(items) != 1 || items[0].ID != w.ID || items[0].HitCount != 1 {
		t.Fatalf("豁免命中应记录一次，实际 %+v", items)
	}
	if items[0].LastHitRule != "PARAM-EXEMPT-TEST" || items[0].LastHitIP != "1.2.3.4" {
		t.Fatalf("命中上下文异常: %+v", items[0])
	}
}
