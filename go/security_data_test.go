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

func TestRedactTextCoversCommonSecretsAndPII(t *testing.T) {
	in := "GET /login?token=abc123secret&password=p%40ss&phone=13812345678 " +
		"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9 " +
		"id=110101199003078517 card=4111111111111111"
	out := redactText(in)
	for _, want := range []string{"abc123secret", "p%40ss", "13812345678", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "110101199003078517", "4111111111111111"} {
		if strings.Contains(out, want) {
			t.Fatalf("脱敏结果仍包含敏感值 %q: %s", want, out)
		}
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("应包含脱敏占位符: %s", out)
	}
}

func TestRedactURLPathKeepsNonSecretQuery(t *testing.T) {
	out := redactURLPath("/api/users?page=2&token=secret&sort=name")
	if !strings.Contains(out, "page=2") || !strings.Contains(out, "sort=name") {
		t.Fatalf("普通查询参数不应被删除: %s", out)
	}
	if strings.Contains(out, "secret") {
		t.Fatalf("token 查询参数未脱敏: %s", out)
	}
}

func TestStoreEventsAndAuditAreRedactedOnRead(t *testing.T) {
	st := testStore(t)
	st.AddEvent(Event{
		IP:     "203.0.113.10",
		Host:   "example.com",
		Method: "GET",
		Path:   "/login?token=abc123&phone=13812345678",
		Detail: "Authorization: Bearer secret-token",
	})
	events := st.Events(EventFilter{Limit: 10})
	if len(events) != 1 {
		t.Fatalf("事件数=%d", len(events))
	}
	got := events[0].Path + " " + events[0].Detail
	if strings.Contains(got, "abc123") || strings.Contains(got, "13812345678") || strings.Contains(got, "secret-token") {
		t.Fatalf("读取事件未脱敏: %s", got)
	}

	st.RecordAudit("admin", "settings.update", "/api/settings", "federation_token=plain-secret")
	logs := st.AuditLogs(10)
	if len(logs) != 1 || strings.Contains(logs[0].Detail, "plain-secret") {
		t.Fatalf("审计读取未脱敏: %+v", logs)
	}
}

func TestAdminEventExportsAreRedacted(t *testing.T) {
	s := newAdminAuthTestServer(t)
	s.store.AddEvent(Event{
		IP:     "203.0.113.20",
		Host:   "example.com",
		Method: "GET",
		Path:   "/api/x?token=export-secret&phone=13812345678",
	})

	jsonRec := httptest.NewRecorder()
	s.adminGet(jsonRec, httptest.NewRequest(http.MethodGet, "/api/export/events.json", nil), "/api/export/events.json", nil)
	if jsonRec.Code != http.StatusOK {
		t.Fatalf("json export status=%d body=%s", jsonRec.Code, jsonRec.Body.String())
	}
	if strings.Contains(jsonRec.Body.String(), "export-secret") || strings.Contains(jsonRec.Body.String(), "13812345678") {
		t.Fatalf("JSON 导出未脱敏: %s", jsonRec.Body.String())
	}

	csvRec := httptest.NewRecorder()
	s.adminGet(csvRec, httptest.NewRequest(http.MethodGet, "/api/export/events", nil), "/api/export/events", nil)
	if csvRec.Code != http.StatusOK {
		t.Fatalf("csv export status=%d body=%s", csvRec.Code, csvRec.Body.String())
	}
	if strings.Contains(csvRec.Body.String(), "export-secret") || strings.Contains(csvRec.Body.String(), "13812345678") {
		t.Fatalf("CSV 导出未脱敏: %s", csvRec.Body.String())
	}
}

func TestAdminEventQueryAndExportsShareFilters(t *testing.T) {
	s := newAdminAuthTestServer(t)
	base := Event{Host: "a.test", Category: "sqli", Status: 403, Ts: 1700000100, Path: "/first", UA: " =1+1"}
	s.store.AddEvent(base)
	for _, mutate := range []func(*Event){
		func(e *Event) { e.Host = "b.test" },
		func(e *Event) { e.Category = "xss" },
		func(e *Event) { e.Status = 200 },
		func(e *Event) { e.Ts-- },
		func(e *Event) { e.Ts += 2 },
		func(e *Event) { e.Ts++; e.Path = "/second" },
	} {
		e := base
		mutate(&e)
		s.store.AddEvent(e)
	}
	for _, path := range []string{"/api/events", "/api/export/events", "/api/export/events.json"} {
		req := httptest.NewRequest(http.MethodGet, path+"?host=A.TEST&category=sqli&status=403&since=1700000100&until=1700000102", nil)
		res := httptest.NewRecorder()
		s.adminGet(res, req, path, req.URL.Query())
		if res.Code != 200 {
			t.Fatalf("%s: %d %s", path, res.Code, res.Body.String())
		}
		if path == "/api/export/events" {
			rows, err := csv.NewReader(res.Body).ReadAll()
			if err != nil || len(rows) != 3 || rows[1][4] != "/first" || rows[2][4] != "/second" || rows[1][9] != "' =1+1" {
				t.Fatalf("CSV filter, order or spreadsheet escaping: %v %v", rows, err)
			}
		} else {
			var out struct{ Events []Event }
			if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil || len(out.Events) != 2 || out.Events[0].Path != "/second" || out.Events[1].Path != "/first" {
				t.Fatalf("%s: %+v %v", path, out, err)
			}
		}
		for _, invalid := range []string{"status=99", "status=600", "since=yesterday", "until=-1", "since=1700000101&until=1700000101"} {
			req := httptest.NewRequest(http.MethodGet, path+"?"+invalid, nil)
			res := httptest.NewRecorder()
			s.adminGet(res, req, path, req.URL.Query())
			if res.Code != 400 || res.Header().Get("Content-Disposition") != "" {
				t.Fatalf("%s?%s: %d %s", path, invalid, res.Code, res.Body.String())
			}
		}
	}
}

func TestAdminEventExportUsesFullHistoryCapacity(t *testing.T) {
	s := newAdminAuthTestServer(t)
	for range maxEventsInMemory + 5 {
		s.store.rememberEvent(Event{Ts: 1700000100, Host: "a.test"})
	}
	for path, want := range map[string]int{"/api/events?limit=5000": 1000, "/api/export/events.json": maxEventsInMemory} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		res := httptest.NewRecorder()
		s.adminGet(res, req, req.URL.Path, req.URL.Query())
		var out struct{ Events []Event }
		if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil || res.Code != 200 || len(out.Events) != want {
			t.Fatalf("%s: status=%d events=%d, want %d; %v", path, res.Code, len(out.Events), want, err)
		}
	}
}

func writePlaintextSettingsForMigration(t *testing.T, dir string) {
	t.Helper()
	data := map[string]string{
		"mode_default":     "block",
		"federation_token": "plain-federation-secret",
	}
	b, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSensitiveSettingsMigrateEncryptAndPublicMask(t *testing.T) {
	dir := t.TempDir()
	writePlaintextSettingsForMigration(t, dir)
	st, err := NewStore(Config{DataDir: dir, VhostDir: filepath.Join(dir, "vhosts")})
	if err != nil {
		t.Fatal(err)
	}

	if got := st.AllSettings()["federation_token"]; got != "plain-federation-secret" {
		t.Fatalf("运行时内存应保留明文，got %q", got)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "plain-federation-secret") {
		t.Fatalf("磁盘 settings.json 仍为明文: %s", raw)
	}
	if !strings.Contains(string(raw), secretCipherPrefix) {
		t.Fatalf("磁盘应使用加密前缀: %s", raw)
	}
	keyInfo, err := os.Stat(filepath.Join(dir, secretKeyFileName))
	if err != nil {
		t.Fatal(err)
	}
	if permAssertions && keyInfo.Mode().Perm()&0o077 != 0 {
		t.Fatalf("secret.key 权限过宽: %o", keyInfo.Mode().Perm())
	}
	if got := st.PublicSettings()["federation_token"]; got != secretMask {
		t.Fatalf("面板设置应掩码，got %q", got)
	}

	// 重启后应能解密。
	st2, err := NewStore(Config{DataDir: dir, VhostDir: filepath.Join(dir, "vhosts")})
	if err != nil {
		t.Fatal(err)
	}
	if got := st2.AllSettings()["federation_token"]; got != "plain-federation-secret" {
		t.Fatalf("重启解密失败，got %q", got)
	}

	// 新保存仍为密文。
	if err := st2.SetSetting("federation_token", "rotated-secret"); err != nil {
		t.Fatal(err)
	}
	raw2, _ := os.ReadFile(filepath.Join(dir, "settings.json"))
	if strings.Contains(string(raw2), "rotated-secret") {
		t.Fatalf("保存后仍出现明文: %s", raw2)
	}
}

func TestWrongSecretKeyDoesNotPanicAndKeepsCiphertext(t *testing.T) {
	dir := t.TempDir()
	writePlaintextSettingsForMigration(t, dir)
	st, err := NewStore(Config{DataDir: dir, VhostDir: filepath.Join(dir, "vhosts")})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, secretKeyFileName), make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	st2, err := NewStore(Config{DataDir: dir, VhostDir: filepath.Join(dir, "vhosts")})
	if err != nil {
		t.Fatal(err)
	}
	if got := st2.PublicSettings()["federation_token"]; got != secretMask {
		t.Fatalf("解密失败时仍应显示已配置掩码，got %q", got)
	}
	_ = st
}

func TestAdminSettingsAPIHidesSecretAndIgnoresMask(t *testing.T) {
	s := newAdminAuthTestServer(t)
	if err := s.store.SetSetting("federation_token", "api-secret"); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	s.adminGet(rec, req, "/api/settings", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var getResp struct {
		Settings map[string]string `json:"settings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &getResp); err != nil {
		t.Fatal(err)
	}
	if getResp.Settings["federation_token"] != secretMask {
		t.Fatalf("GET 未掩码: %+v", getResp.Settings)
	}

	post := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.adminPost(w, r, "/api/settings")
		return w
	}

	w := post(`{"federation_token":"********","mode_default":"observe"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("mask post status=%d body=%s", w.Code, w.Body.String())
	}
	if got := s.store.AllSettings()["federation_token"]; got != "api-secret" {
		t.Fatalf("掩码回传覆盖了真实密钥: %q", got)
	}
	if got := s.store.AllSettings()["mode_default"]; got != "observe" {
		t.Fatalf("普通设置未保存: %q", got)
	}

	w = post(`{"federation_token":""}`)
	if w.Code != http.StatusOK {
		t.Fatalf("empty post status=%d", w.Code)
	}
	if got := s.store.AllSettings()["federation_token"]; got != "api-secret" {
		t.Fatalf("空值应保持原密钥，got %q", got)
	}

	w = post(`{"federation_token":"__CLEAR_SECRET__"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("clear post status=%d body=%s", w.Code, w.Body.String())
	}
	if got := s.store.AllSettings()["federation_token"]; got != "" {
		t.Fatalf("显式清除失败: %q", got)
	}

	if err := s.store.SetSetting("federation_peers", "https://user:pass@peer.example"); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	s.adminGet(rec, httptest.NewRequest(http.MethodGet, "/api/settings", nil), "/api/settings", nil)
	var peerResp struct {
		Settings map[string]string `json:"settings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &peerResp); err != nil {
		t.Fatal(err)
	}
	maskedPeers := peerResp.Settings["federation_peers"]
	if strings.Contains(maskedPeers, "pass") || !strings.Contains(maskedPeers, "[REDACTED]") {
		t.Fatalf("联邦节点 userinfo 未脱敏: %q", maskedPeers)
	}
	w = post(`{"federation_peers":"` + maskedPeers + `"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("masked peers post status=%d body=%s", w.Code, w.Body.String())
	}
	if got := s.store.AllSettings()["federation_peers"]; got != "https://user:pass@peer.example" {
		t.Fatalf("脱敏回显覆盖了原始节点 URL: %q", got)
	}
}
