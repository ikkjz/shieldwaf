package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---------------------------------------------------------------- v2.35 测试

func TestV235Lists(t *testing.T) {
	env := setupV234(t)
	s := env.app.srv

	// 内置恶意 UA 列表正好 373 条
	if n := badUACount(); n != 373 {
		t.Fatalf("内置恶意 UA 应为 373 条，实际 %d", n)
	}

	// UA 黑名单（子串 + 正则）
	env.setSetting("ua_blacklist_enabled", "1")
	env.setSetting("ua_blacklist", "badbot\nre:evil\\d+")
	env.setSetting("ua_blacklist_action", "block")
	if st, _ := env.do("GET", "/hello", "a.test", map[string]string{"User-Agent": "badbot/1.0"}, ""); st != 403 {
		t.Fatalf("UA 黑名单子串应拦截: %d", st)
	}
	if st, _ := env.do("GET", "/hello", "a.test", map[string]string{"User-Agent": "evil42"}, ""); st != 403 {
		t.Fatalf("UA 黑名单正则应拦截: %d", st)
	}
	if st, _ := env.do("GET", "/hello", "a.test", map[string]string{"User-Agent": "Mozilla/5.0 (X11)"}, ""); st != 200 {
		t.Fatalf("正常 UA 应放行: %d", st)
	}

	// URL 黑名单（前缀 / = 精确 / re: 正则）
	env.setSetting("url_blacklist_enabled", "1")
	env.setSetting("url_blacklist", "/secret\n=/exact\nre:\\.bak$")
	if st, _ := env.do("GET", "/secret/x", "a.test", nil, ""); st != 403 {
		t.Fatalf("URL 前缀黑名单应拦截: %d", st)
	}
	if st, _ := env.do("GET", "/exact", "a.test", nil, ""); st != 403 {
		t.Fatalf("URL 精确黑名单应拦截: %d", st)
	}
	if st, _ := env.do("GET", "/exact2", "a.test", nil, ""); st != 200 {
		t.Fatalf("精确匹配不应命中前缀: %d", st)
	}
	if st, _ := env.do("GET", "/db/backup.bak", "a.test", nil, ""); st != 403 {
		t.Fatalf("URL 正则黑名单应拦截: %d", st)
	}
	env.setSetting("url_blacklist_enabled", "0")

	// 内置 373 条恶意 UA
	env.setSetting("bad_ua_list_enabled", "1")
	env.setSetting("bad_ua_action", "block")
	if st, _ := env.do("GET", "/hello", "a.test", map[string]string{"User-Agent": "sqlmap/1.7.2#stable (https://sqlmap.org)"}, ""); st != 403 {
		t.Fatalf("内置恶意 UA 应拦截: %d", st)
	}
	env.setSetting("bad_ua_list_enabled", "0")

	// 内置 IDC 库（AWS/GCP/DigitalOcean 网段）
	if n := builtinIDCCount(); n < 500 {
		t.Fatalf("内置 IDC 网段数量偏少: %d", n)
	}
	if hit, _ := builtinIDC().lookup("3.4.12.4"); !hit {
		t.Fatalf("3.4.12.4 应在内置 IDC 库（AWS 3.4.12.4/32）")
	}
	if hit, _ := builtinIDC().lookup("8.8.8.8"); hit {
		t.Fatalf("8.8.8.8 不应在内置 IDC 库")
	}
	env.setSetting("idc_builtin", "1")
	env.setSetting("idc_builtin_action", "block")
	rr := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/x", nil)
	if !s.ipListCheck(rr, req, "3.4.12.4", "a.test", "Mozilla/5.0") || rr.Code != 403 {
		t.Fatalf("内置 IDC 命中应 403，实际 %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	if s.ipListCheck(rr, req, "8.8.8.8", "a.test", "Mozilla/5.0") {
		t.Fatalf("非 IDC 地址不应拦截")
	}
	env.setSetting("idc_builtin", "0")

	// API
	code, res := env.admin("GET", "/api/lists", nil)
	if code != 200 || res["bad_ua"].(map[string]any)["count"].(float64) != 373 {
		t.Fatalf("/api/lists: %d %v", code, res)
	}
}

func TestV235PatchFactory(t *testing.T) {
	env := setupV234(t)
	s := env.app.srv

	// 1) 正常补丁：试编译 / ReDoS / 回放 全通过 → 生效拦截
	p := virtualPatch{
		ID: "VP-FAKE-1", CVE: "CVE-2027-0001", CMS: "wordpress", Title: "Fake plugin RCE", Severity: 5, Enabled: true,
		Patterns: []patchPattern{{Target: "url", Pattern: `(?i)/wp-content/plugins/fake-vuln/.*[?&]cmd=`}},
	}
	code, res := env.admin("POST", "/api/patches/save", map[string]any{"patch": p})
	if code != 200 || res["ok_build"] != true {
		t.Fatalf("补丁应构建通过: %d %v", code, res)
	}
	if st, _ := env.do("GET", "/wp-content/plugins/fake-vuln/x.php?cmd=id", "a.test", nil, ""); st != 403 {
		t.Fatalf("补丁规则应拦截: %d", st)
	}
	if st, _ := env.do("GET", "/wp-content/plugins/other/x.php", "a.test", nil, ""); st != 200 {
		t.Fatalf("不相关路径应放行: %d", st)
	}

	// 2) 会命中良性语料的补丁 → 回放门禁拒绝，不生效
	bad := virtualPatch{
		ID: "VP-BENIGN-1", Title: "太宽的正则", Severity: 3, Enabled: true,
		Patterns: []patchPattern{{Target: "url", Pattern: `(?i)hello`}},
	}
	code, res = env.admin("POST", "/api/patches/save", map[string]any{"patch": bad})
	if code != 200 || res["ok_build"] != false {
		t.Fatalf("宽泛补丁应被回放门禁拒绝: %d %v", code, res)
	}
	build, _ := res["build"].(map[string]any)
	if build == nil || build["replay_fp"].(float64) < 1 {
		t.Fatalf("应报告回放误报: %v", res)
	}
	if st, _ := env.do("GET", "/hello", "a.test", nil, ""); st != 200 {
		t.Fatalf("被拒补丁不应生效: %d", st)
	}

	// 3) 非法正则 → 编译失败
	bad2 := virtualPatch{ID: "VP-BADRE-1", Title: "bad regex", Enabled: true,
		Patterns: []patchPattern{{Target: "url", Pattern: `(`}}}
	code, res = env.admin("POST", "/api/patches/save", map[string]any{"patch": bad2})
	if code != 200 || res["ok_build"] != false {
		t.Fatalf("非法正则应构建失败: %d %v", code, res)
	}

	// 4) 影子补丁：命中只记录（规则动作为 log），请求仍放行
	shadow := virtualPatch{ID: "VP-SHADOW-1", Title: "影子补丁", Severity: 3, Enabled: true, Shadow: true,
		Patterns: []patchPattern{{Target: "url", Pattern: `(?i)/wp-content/plugins/shadow-vuln/`}}}
	code, res = env.admin("POST", "/api/patches/save", map[string]any{"patch": shadow})
	if code != 200 || res["ok_build"] != true {
		t.Fatalf("影子补丁应构建通过: %d %v", code, res)
	}
	if st, _ := env.do("GET", "/wp-content/plugins/shadow-vuln/a", "a.test", nil, ""); st != 200 {
		t.Fatalf("影子补丁不应拦截: %d", st)
	}

	// 5) 列表与回放接口
	code, res = env.admin("GET", "/api/patches", nil)
	if code != 200 || res["count"].(float64) < 3 {
		t.Fatalf("/api/patches: %d %v", code, res)
	}
	code, res = env.admin("POST", "/api/patches/replay", map[string]any{"id": "VP-FAKE-1"})
	if code != 200 || res["fp"].(float64) != 0 {
		t.Fatalf("回放接口: %d %v", code, res)
	}
	// 6) 停用后规则消失
	code, res = env.admin("POST", "/api/patches/toggle", map[string]any{"id": "VP-FAKE-1", "enabled": false})
	if code != 200 {
		t.Fatalf("toggle: %d %v", code, res)
	}
	if st, _ := env.do("GET", "/wp-content/plugins/fake-vuln/x.php?cmd=id", "a.test", nil, ""); st != 200 {
		t.Fatalf("停用后补丁规则不应再生效: %d", st)
	}
	// 7) 删除
	code, res = env.admin("POST", "/api/patches/delete", map[string]any{"id": "VP-FAKE-1"})
	if code != 200 || res["deleted"] != true {
		t.Fatalf("delete: %d %v", code, res)
	}
	_ = s
}

func TestV235ShadowCanaryBreaker(t *testing.T) {
	env := setupV234(t)
	s := env.app.srv

	attack := "/item?id=1%20union%20select%201,2,3"
	// 基准：正常拦截
	if st, _ := env.do("GET", attack, "a.test", nil, ""); st != 403 {
		t.Fatalf("基准应拦截: %d", st)
	}
	// 影子模式：只记录不拦截
	env.setSetting("shadow_mode", "1")
	if st, _ := env.do("GET", attack, "a.test", nil, ""); st != 200 {
		t.Fatalf("影子模式下应放行: %d", st)
	}
	evs := s.store.Events(EventFilter{Limit: 20})
	found := false
	for _, e := range evs {
		if e.Action == "observe" && strings.Contains(e.Detail, "影子模式") {
			found = true
		}
	}
	if !found {
		t.Fatalf("影子模式应记录 observe 事件（detail 含「影子模式」）")
	}
	env.setSetting("shadow_mode", "0")
	if st, _ := env.do("GET", attack, "a.test", nil, ""); st != 403 {
		t.Fatalf("关闭影子后应恢复拦截: %d", st)
	}

	// 灰度：按站点
	env.setSetting("canary_sites", "a.test")
	if !s.shadowFor("a.test") || s.shadowFor("b.test") {
		t.Fatalf("canary_sites 只应对名单内站点生效")
	}
	env.setSetting("canary_sites", "")
	env.setSetting("canary_percent", "100")
	if !s.shadowFor("any.test") {
		t.Fatalf("canary_percent=100 应全部影子")
	}
	env.setSetting("canary_percent", "0")

	// 熔断：窗口内拦截占比超过阈值 → 自动降级为观察
	env.setSetting("circuit_breaker_enabled", "1")
	env.setSetting("circuit_breaker_window_seconds", "300")
	env.setSetting("circuit_breaker_min_requests", "2")
	env.setSetting("circuit_breaker_block_ratio", "50")
	env.setSetting("circuit_breaker_cooldown", "600")
	s.breakerCheck()
	if !s.breakerTripped() {
		t.Fatalf("拦截占比超阈值应触发熔断")
	}
	if st, _ := env.do("GET", attack, "a.test", nil, ""); st != 200 {
		t.Fatalf("熔断期间应放行（只记录）: %d", st)
	}
	// 清除熔断
	code, res := env.admin("POST", "/api/shadow/save", map[string]any{"clear_breaker": true})
	if code != 200 {
		t.Fatalf("clear_breaker: %d %v", code, res)
	}
	if s.breakerTripped() {
		t.Fatalf("清除后熔断应结束")
	}
	env.setSetting("circuit_breaker_enabled", "0")
	if st, _ := env.do("GET", attack, "a.test", nil, ""); st != 403 {
		t.Fatalf("关闭熔断后应恢复拦截: %d", st)
	}
}

func TestV235CRSOnlineUpdate(t *testing.T) {
	env := setupV234(t)
	s := env.app.srv
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.RulepackPub = base64.StdEncoding.EncodeToString(pub)

	good := crsOnlinePack{Name: "crs-online", Version: "2027.01",
		Directives: `SecRule REQUEST_URI "@contains /online-pack-marker" "id:990001,phase:1,deny,status:403,msg:'online pack test'"`}
	signCRSOnlinePack(&good, priv)
	bad := crsOnlinePack{Name: "crs-online", Version: "2027.02",
		Directives: `SecRule REQUEST_URI "@contains /index.php" "id:990002,phase:1,deny,status:403,msg:'false positive pack'"`}
	signCRSOnlinePack(&bad, priv)

	var serve = good
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(serve)
	}))
	defer srv.Close()
	env.setSetting("crs_online_url", srv.URL)

	// 1) 好包：验签 + 回放门禁通过 → 应用
	code, res := env.admin("POST", "/api/crs/online/sync", map[string]any{})
	if code != 200 || res["applied"] != true {
		t.Fatalf("在线规则包应同步成功: %d %v", code, res)
	}
	if s.crsOnlineVersion() != "2027.01" {
		t.Fatalf("版本应为 2027.01，实际 %q", s.crsOnlineVersion())
	}

	// 2) 坏包（会拦良性请求）→ 回放门禁拒绝，保留旧版本
	serve = bad
	code, res = env.admin("POST", "/api/crs/online/sync", map[string]any{})
	if code != 200 || res["applied"] != false {
		t.Fatalf("坏包应被拒绝: %d %v", code, res)
	}
	if msg, _ := res["message"].(string); !strings.Contains(msg, "回放门禁") {
		t.Fatalf("拒绝原因应提到回放门禁: %v", res["message"])
	}
	if s.crsOnlineVersion() != "2027.01" {
		t.Fatalf("拒绝后应保留旧版本: %q", s.crsOnlineVersion())
	}

	// 3) 签名不对 → 拒绝
	forged := crsOnlinePack{Name: "crs-online", Version: "2027.03", Directives: `SecAction "id:990003,phase:1,pass,nolog"`}
	forged.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	serve = forged
	code, res = env.admin("POST", "/api/crs/online/sync", map[string]any{})
	if code != 200 || res["applied"] != false {
		t.Fatalf("签名不对应拒绝: %d %v", code, res)
	}
	// 4) 状态接口
	code, st := env.admin("GET", "/api/crs/online", nil)
	if code != 200 || st["loaded"] != true || st["version"] != "2027.01" {
		t.Fatalf("/api/crs/online: %d %v", code, st)
	}
}

func TestV235StackTrim(t *testing.T) {
	env := setupV234(t)
	s := env.app.srv

	// 站点根目录放 wp-config.php → 识别 wordpress + php
	writeFile(t, filepath.Join(env.dir, "wp-config.php"), "<?php // config")
	stacks := detectStacks(env.dir)
	hasWP := false
	for _, x := range stacks {
		if x == "wordpress" {
			hasWP = true
		}
	}
	if !hasWP {
		t.Fatalf("应识别出 wordpress: %v", stacks)
	}

	env.setSetting("stack_trim_enabled", "1")
	// php 站：Java 规则 (944xxx) 应被裁剪，PHP 规则 (933xxx) 保留
	if !s.stackTrimmed("a.test", 944100) {
		t.Fatalf("php 站应裁剪 944xxx（Java）")
	}
	if s.stackTrimmed("a.test", 933100) {
		t.Fatalf("php 站不应裁剪 933xxx（PHP）")
	}
	if s.stackTrimmed("a.test", 942100) {
		t.Fatalf("通用 SQLi 规则 942xxx 不应被裁剪")
	}
	env.setSetting("stack_trim_enabled", "0")
	if s.stackTrimmed("a.test", 944100) {
		t.Fatalf("关闭裁剪后不应排除任何规则")
	}
	// 状态接口
	code, st := env.admin("GET", "/api/stack", nil)
	if code != 200 || st["enabled"] != false {
		t.Fatalf("/api/stack: %d %v", code, st)
	}
}

func TestV235Cluster(t *testing.T) {
	master := setupV234(t)
	node := setupV234(t)

	master.setSetting("cluster_token", "cluster-secret-123")
	node.setSetting("cluster_token", "cluster-secret-123")
	master.setSetting("cluster_enabled", "1")
	master.setSetting("cluster_name", "master-1")
	master.setSetting("cluster_nodes", node.adminBase)

	// 1) 概览聚合：节点在线
	code, res := master.admin("GET", "/api/cluster/overview", nil)
	if code != 200 {
		t.Fatalf("overview: %d", code)
	}
	if res["online"].(float64) != 1 || res["node_count"].(float64) != 1 {
		t.Fatalf("节点应在线: %v", res)
	}
	nodes, _ := res["nodes"].([]any)
	first, _ := nodes[0].(map[string]any)
	stat, _ := first["stat"].(map[string]any)
	if stat == nil || stat["name"] == "" {
		t.Fatalf("应返回节点 stat: %v", first)
	}

	// 2) 策略下发：把 UA 黑名单与补丁下发到节点
	master.setSetting("ua_blacklist_enabled", "1")
	master.setSetting("ua_blacklist", "cluster-badbot")
	code, res = master.admin("POST", "/api/cluster/push_policy", map[string]any{})
	if code != 200 || res["pushed"].(float64) != 1 {
		t.Fatalf("push_policy: %d %v", code, res)
	}
	if node.app.srv.store.Setting("ua_blacklist") != "cluster-badbot" {
		t.Fatalf("节点应收到 ua_blacklist: %q", node.app.srv.store.Setting("ua_blacklist"))
	}
	if node.app.srv.store.SettingBool("ua_blacklist_enabled", false) != true {
		t.Fatalf("节点应收到 ua_blacklist_enabled=1")
	}
	// 节点上该 UA 应被拦截
	if st, _ := node.do("GET", "/hello", "a.test", map[string]string{"User-Agent": "cluster-badbot/1"}, ""); st != 403 {
		t.Fatalf("节点应用策略后应拦截: %d", st)
	}

	// 3) 鉴权：错误 token 的请求被拒（节点侧 401）
	req, _ := http.NewRequest("GET", node.adminBase+"/api/cluster/stat", nil)
	req.Header.Set("X-Cluster-Timestamp", "1")
	req.Header.Set("X-Cluster-Signature", "deadbeef")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("错误签名应 401: %d", resp.StatusCode)
	}
}

func TestV235Conflicts(t *testing.T) {
	dir := t.TempDir()
	vh := filepath.Join(dir, "vhost")
	_ = os.MkdirAll(vh, 0o755)
	writeFile(t, filepath.Join(vh, "a.conf"), "server {\n listen 80;\n include /www/server/btwaf/nginx/btwaf.conf;\n}\n")
	writeFile(t, filepath.Join(dir, "nginx.conf"), "load_module modules/ngx_http_modsecurity_module.so;\n")
	items := detectConflicts(conflictEnv{NginxConf: filepath.Join(dir, "nginx.conf"), VhostDir: vh, ProbePort: false})
	types := map[string]bool{}
	for _, it := range items {
		types[it.Type] = true
	}
	if !types["btwaf"] || !types["modsecurity"] {
		t.Fatalf("应检测到 btwaf 与 modsecurity 冲突: %v", items)
	}
	// 干净环境 → 无冲突
	clean := filepath.Join(dir, "clean")
	_ = os.MkdirAll(clean, 0o755)
	items = detectConflicts(conflictEnv{NginxConf: filepath.Join(dir, "none.conf"), VhostDir: clean, ProbePort: false})
	if len(items) != 0 {
		t.Fatalf("干净环境不应有冲突: %v", items)
	}
	// API（真实环境探测，结果不作断言）
	env := setupV234(t)
	code, res := env.admin("GET", "/api/conflicts", nil)
	if code != 200 || res["items"] == nil {
		t.Fatalf("/api/conflicts: %d %v", code, res)
	}
}

func TestV235CommunityRepo(t *testing.T) {
	env := setupV234(t)
	s := env.app.srv
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.RulepackPub = base64.StdEncoding.EncodeToString(pub)

	// 构造一个规则包（1 条规则）并签名
	pack := RulePack{Name: "community-test", Version: "2027.01", Rules: []Rule{{
		RuleID: "COMM-001", Name: "社区规则：拦截 /community-blocked", Category: "custom", Target: "path",
		Pattern: `(?i)^/community-blocked`, Severity: 4, Action: "block", Enabled: true, Builtin: false,
	}}}
	SignPack(&pack, priv)
	packBody, _ := json.Marshal(pack)
	sum := sha256.Sum256(packBody)

	var packServed = packBody
	mux := http.NewServeMux()
	mux.HandleFunc("/pack.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(packServed) })
	base := ""
	srv := httptest.NewServer(mux)
	defer srv.Close()
	base = srv.URL

	idx := repoIndex{Name: "shieldwaf-community", Version: "2027.01", Packs: []repoPack{{
		Name: "community-test", Version: "2027.01", Description: "测试规则包", URL: base + "/pack.json", Rules: 1,
		SHA256: hex.EncodeToString(sum[:]),
	}}}
	signRepoIndex(&idx, priv)
	idxBody, _ := json.Marshal(idx)
	mux.HandleFunc("/index.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(idxBody) })

	env.setSetting("rulepack_repo_url", base+"/index.json")
	// 1) 同步索引
	code, res := env.admin("POST", "/api/rulepacks/repo/sync", map[string]any{})
	if code != 200 || res["applied"] != true || res["packs"].(float64) != 1 {
		t.Fatalf("同步索引失败: %d %v", code, res)
	}
	// 2) 安装规则包
	code, res = env.admin("POST", "/api/rulepacks/repo/install", map[string]any{"name": "community-test"})
	if code != 200 || res["installed"] != true || res["rules"].(float64) != 1 {
		t.Fatalf("安装规则包失败: %d %v", code, res)
	}
	if st, _ := env.do("GET", "/community-blocked/x", "a.test", nil, ""); st != 403 {
		t.Fatalf("社区规则应生效: %d", st)
	}
	// 3) 篡改的包（sha256 不匹配）→ 拒绝
	badPack := pack
	badPack.Rules = append([]Rule(nil), pack.Rules...)
	badPack.Rules[0].Pattern = `(?i)^/tampered`
	SignPack(&badPack, priv) // 签名有效，但 sha256 与索引不符
	packServed, _ = json.Marshal(badPack)
	code, res = env.admin("POST", "/api/rulepacks/repo/install", map[string]any{"name": "community-test"})
	if code != 200 || res["installed"] != false {
		t.Fatalf("sha256 不匹配应拒绝: %d %v", code, res)
	}
	if msg, _ := res["message"].(string); !strings.Contains(msg, "sha256") {
		t.Fatalf("拒绝原因应提到 sha256: %v", res["message"])
	}
	// 4) 状态接口
	code, res = env.admin("GET", "/api/rulepacks/repo", nil)
	if code != 200 || res["version"] != "2027.01" {
		t.Fatalf("/api/rulepacks/repo: %d %v", code, res)
	}
}

func TestV235StatusEndpoints(t *testing.T) {
	env := setupV234(t)
	for _, p := range []string{"/api/lists", "/api/patches", "/api/shadow", "/api/breaker", "/api/crs/online",
		"/api/stack", "/api/cluster", "/api/conflicts", "/api/rulepacks/repo"} {
		code, res := env.admin("GET", p, nil)
		if code != 200 || res["ok"] != true {
			t.Fatalf("%s: %d %v", p, code, res)
		}
	}
	_ = fmt.Sprint
}
