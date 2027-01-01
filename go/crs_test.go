package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// crsTestAttackPath 是「原生 160 条规则放行、CRS 能识别」的样本（XML/XSS 探针，CRS-941100）。
// 必须整体百分号编码：URL 里裸的 # 会被当成 fragment，请求实际只到 # 之前。
const crsTestAttackPath = "/x?q=%3C%3Fxml%20version%3D%221.0%22%3F%3E"

func TestCRSDirectives(t *testing.T) {
	d := crsDirectives(2, 7)
	if !strings.Contains(d, "SecRuleEngine On") {
		t.Fatal("缺少 SecRuleEngine On")
	}
	if strings.Index(d, "SecRuleEngine On") < strings.Index(d, "@coraza.conf-recommended") {
		t.Fatal("SecRuleEngine On 必须在 @coraza.conf-recommended 之后（否则被 DetectionOnly 覆盖）")
	}
	if !strings.Contains(d, "blocking_paranoia_level=2") || !strings.Contains(d, "inbound_anomaly_score_threshold=7") {
		t.Fatalf("偏执级别/阈值未写入指令: %s", d)
	}
	if !strings.Contains(d, "@owasp_crs/*.conf") {
		t.Fatal("缺少 @owasp_crs/*.conf")
	}
	// 越界值被夹回合法范围
	d2 := crsDirectives(9, 0)
	if !strings.Contains(d2, "blocking_paranoia_level=4") || !strings.Contains(d2, "inbound_anomaly_score_threshold=1") {
		t.Fatalf("越界参数未被夹紧: %s", d2)
	}
}

func TestCRSSettingsParsing(t *testing.T) {
	st := testStore(t)
	enabled, action, paranoia, threshold, exclude := crsSettings(st)
	if enabled || action != crsActionObserve || paranoia != 1 || threshold != 5 || len(exclude) != 0 {
		t.Fatalf("默认值不对: %v %v %v %v %v", enabled, action, paranoia, threshold, exclude)
	}
	_ = st.SetSetting("crs_enabled", "1")
	_ = st.SetSetting("crs_action", "block")
	_ = st.SetSetting("crs_paranoia_level", "3")
	_ = st.SetSetting("crs_inbound_threshold", "9")
	_ = st.SetSetting("crs_exclude_rule_ids", "942100, 920350,abc")
	enabled, action, paranoia, threshold, exclude = crsSettings(st)
	if !enabled || action != crsActionBlock || paranoia != 3 || threshold != 9 {
		t.Fatalf("读取设置不对: %v %v %v %v", enabled, action, paranoia, threshold)
	}
	if len(exclude) != 2 || exclude[0] != 920350 || exclude[1] != 942100 {
		t.Fatalf("排除列表解析不对: %v", exclude)
	}
}

// TestCRSInspect 直接调用 CRS 引擎：SQLi 命中返回 CRS- 前缀，良性请求不命中，排除规则后不命中。
func TestCRSInspect(t *testing.T) {
	st := testStore(t)
	_ = st.SetSetting("crs_enabled", "1")
	s := NewServer(Config{BodyInspectLimit: 131072, BodyHardLimit: 16 << 20}, st)

	attack := httptest.NewRequest("GET", "/item?id=1%27%20or%20%271%27=%271", nil)
	attack.Host = "example.com"
	attack.Header.Set("User-Agent", "Mozilla/5.0")
	hit := s.crsInspect(attack, nil, "203.0.113.9", "example.com")
	if hit == nil {
		t.Fatal("SQL 注入应命中 CRS")
	}
	if !strings.HasPrefix(hit.RuleID, crsRulePrefix) || len(hit.RuleIDs) == 0 {
		t.Fatalf("命中结果格式不对: %+v", hit)
	}
	if strings.Contains(hit.Name, "1' or '1'='1") {
		t.Fatalf("事件文字不应包含请求数据: %s", hit.Name)
	}
	t.Logf("命中 %s %s (规则 %v)", hit.RuleID, hit.Name, hit.RuleIDs)

	benign := httptest.NewRequest("GET", "/search?q=hello%20world", nil)
	benign.Host = "example.com"
	benign.Header.Set("User-Agent", "Mozilla/5.0")
	if got := s.crsInspect(benign, nil, "203.0.113.10", "example.com"); got != nil {
		t.Fatalf("良性请求不应命中 CRS: %+v", got)
	}

	// 请求体里的 SQL 注入（form）
	bodyReq := httptest.NewRequest("POST", "/api/comment", strings.NewReader("id=1' or '1'='1"))
	bodyReq.Host = "example.com"
	bodyReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	bodyReq.Header.Set("User-Agent", "Mozilla/5.0")
	if got := s.crsInspect(bodyReq, []byte("id=1' or '1'='1"), "203.0.113.11", "example.com"); got == nil {
		t.Fatal("POST 表单 SQL 注入应命中 CRS")
	}

	// 排除所有命中的规则后不命中
	excl := strings.Trim(strings.Join(strings.Fields(fmt.Sprint(hit.RuleIDs)), ","), "[]")
	_ = st.SetSetting("crs_exclude_rule_ids", excl)
	if got := s.crsInspect(attack, nil, "203.0.113.9", "example.com"); got != nil {
		t.Fatalf("排除命中规则后不应再命中: %+v", got)
	}

	// 状态接口
	status := s.crsStatus()
	if status["enabled"] != true || status["loaded"] != true {
		t.Fatalf("状态不对: %v", status)
	}
	if _, ok := status["loaded_config"].(string); !ok {
		t.Fatalf("状态缺少 loaded_config: %v", status)
	}
}

// TestCRSIntegration 走完整 HTTP 链路：observe / block / 站点 observe / 排除 / 设置校验。
func TestCRSIntegration(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "UPSTREAM %s %s", r.Method, r.URL.RequestURI())
	}))
	defer up.Close()
	upURL := mustParseURL(t, up.URL)

	dir := t.TempDir()
	vh := filepath.Join(dir, "vhosts")
	if err := os.MkdirAll(vh, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(vh, "a.test.conf"),
		"server {\n    listen 80;\n    server_name a.test;\n}\n")

	cfg := Config{
		Home: dir, DataDir: filepath.Join(dir, "data"), TokenFile: filepath.Join(dir, "data", "token"),
		PIDFile: filepath.Join(dir, "data", "pid"), VhostDir: vh,
		HTTPPort: 0, HTTPSPort: 0,
		UpHost: upURL.Hostname(), UpHTTPPort: portNum(t, upURL), UpHTTPSPort: portNum(t, upURL),
		AdminHost: "127.0.0.1", AdminPort: 0,
		BodyInspectLimit: 128 * 1024, BodyHardLimit: 16 * 1024 * 1024, UpstreamTimeout: 10 * time.Second,
		CertRefresh: time.Hour,
	}
	app, err := StartApp(cfg)
	if err != nil {
		t.Fatalf("StartApp: %v", err)
	}
	defer app.Stop()

	httpBase := fmt.Sprintf("http://127.0.0.1:%d", app.httpPortActual)
	adminBase := fmt.Sprintf("http://127.0.0.1:%d", app.adminPortActual)
	tb, _ := os.ReadFile(cfg.TokenFile)
	token := strings.TrimSpace(string(tb))
	client := &http.Client{Timeout: 10 * time.Second}

	admin := func(method, path string, payload map[string]any) (int, map[string]any) {
		var rdr io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			rdr = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, adminBase+path, rdr)
		req.Header.Set("X-Waf-Token", token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("admin %s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		out := map[string]any{}
		_ = json.Unmarshal(data, &out)
		return resp.StatusCode, out
	}
	setSetting := func(k, v string) map[string]any {
		code, r := admin("POST", "/api/settings", map[string]any{k: v})
		if code != 200 {
			t.Fatalf("设置 %s=%s 失败: %d %v", k, v, code, r)
		}
		return r
	}
	get := func(path string) (int, string) {
		req, _ := http.NewRequest("GET", httpBase+path, nil)
		req.Host = "a.test"
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	crsEvents := func() []any {
		code, r := admin("GET", "/api/events?category=crs&limit=50", nil)
		if code != 200 {
			t.Fatalf("events: %d %v", code, r)
		}
		list, _ := r["events"].([]any)
		return list
	}

	// 1) 默认关闭：状态 says enabled=false，攻击样本也照常放行（原生规则未命中的样本）
	code, st := admin("GET", "/api/crs/status", nil)
	if code != 200 || st["enabled"] != false {
		t.Fatalf("默认应关闭 CRS: %d %v", code, st)
	}

	// 2) 开启（observe）
	setSetting("crs_enabled", "1")
	code, st = admin("GET", "/api/crs/status", nil)
	if code != 200 || st["enabled"] != true || st["loaded"] != true {
		t.Fatalf("CRS 应已加载: %d %v", code, st)
	}
	code, body := get(crsTestAttackPath)
	if code != 200 {
		t.Fatalf("observe 模式不应拦截: %d %s", code, body)
	}
	evs := crsEvents()
	if len(evs) == 0 {
		t.Fatal("observe 模式应写入 category=crs 的事件")
	}
	first := evs[0].(map[string]any)
	if a, _ := first["action"].(string); a != "observe" {
		t.Fatalf("observe 事件动作应为 observe: %v", first)
	}
	if rid, _ := first["rule_id"].(string); !strings.HasPrefix(rid, crsRulePrefix) {
		t.Fatalf("事件规则 ID 应以 CRS- 开头: %v", first)
	}

	// 3) 切换为 block → 403
	setSetting("crs_action", "block")
	code, body = get(crsTestAttackPath)
	if code != 403 {
		t.Fatalf("block 模式应 403: %d %s", code, body)
	}
	// 良性请求照常 200
	if code, _ := get("/search?q=hello%20world"); code != 200 {
		t.Fatalf("良性请求应 200: %d", code)
	}

	// 4) 站点 observe 模式：block 动作下仍只记录
	code, r := admin("POST", "/api/sites/mode", map[string]any{"host": "a.test", "mode": "observe"})
	if code != 200 {
		t.Fatalf("设置站点模式失败: %d %v", code, r)
	}
	if code, _ := get(crsTestAttackPath); code != 200 {
		t.Fatalf("站点 observe 模式不应拦截: %d", code)
	}
	admin("POST", "/api/sites/mode", map[string]any{"host": "a.test", "mode": "block"})

	// 5) 排除规则 ID 后放行
	ruleID := strings.TrimPrefix(first["rule_id"].(string), crsRulePrefix)
	setSetting("crs_exclude_rule_ids", ruleID)
	if code, _ := get(crsTestAttackPath); code != 200 {
		t.Fatalf("排除 %s 后应放行: %d", ruleID, code)
	}
	setSetting("crs_exclude_rule_ids", "")

	// 6) 设置校验：非法值 400
	for _, bad := range []map[string]any{
		{"crs_action": "nope"},
		{"crs_enabled": "2"},
		{"crs_paranoia_level": "9"},
		{"crs_inbound_threshold": "0"},
		{"crs_exclude_rule_ids": "abc"},
	} {
		if code, _ := admin("POST", "/api/settings", bad); code != 400 {
			t.Fatalf("非法设置应 400: %v → %d", bad, code)
		}
	}

	// 7) 重新加载接口
	code, st = admin("POST", "/api/crs/reload", map[string]any{})
	if code != 200 || st["loaded"] != true {
		t.Fatalf("reload 失败: %d %v", code, st)
	}

	// 8) 关闭 CRS 后恢复原行为
	setSetting("crs_enabled", "0")
	if code, _ := get(crsTestAttackPath); code != 200 {
		t.Fatalf("关闭 CRS 后应放行: %d", code)
	}
}
