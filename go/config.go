package main

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Version 由构建时 -ldflags "-X main.Version=..." 覆盖，默认值见 main.go。

// Config 保存运行参数；全部可用环境变量覆盖（与 v1.0 的 SHIELDWAF_* 保持同名）。
type Config struct {
	Home        string
	DataDir     string
	TokenFile   string
	PIDFile     string
	VhostDir    string
	HTTPPort    int
	HTTPSPort   int
	EnableHTTPS bool
	UpHost      string
	UpHTTPPort  int
	UpHTTPSPort int
	AdminHost   string
	AdminPort   int

	BodyInspectLimit int64
	BodyHardLimit    int64
	UpstreamTimeout  time.Duration

	GeoFile      string // 可选：CIDR → 国家码 的文本文件
	RulepackPub  string // 可选：规则包验签公钥（base64 或 hex）
	TrustProxy   bool   // 是否采信 X-Forwarded-For（默认不采信）
	CertRefresh  time.Duration
	WatchTarget  string
	WatchCommand string

	// IntegrationMode: takeover（默认，WAF 抢占 80/443 并接管宝塔 Nginx）或
	// sidecar（nginx-sidecar 别名，Nginx 继续监听公网，WAF 仅绑定回环）。
	IntegrationMode string
	// ListenHost: WAF 监听地址；takeover 默认 0.0.0.0，sidecar 默认 127.0.0.1。
	ListenHost string
	// UpstreamScheme: auto（按入站协议/X-Forwarded-Proto 选择）/ http / https。
	UpstreamScheme string
	// RealIPHeader: 可信代理场景下优先读取的真实客户端 IP 头，默认 X-Real-IP。
	RealIPHeader string
	// TrustedProxyCIDRs: 允许作为直接 TCP 对端的代理/CDN/LB 网段；sidecar 默认额外信任 loopback。
	TrustedProxyCIDRs []string
	// TrustedProxyNetworks: 解析后的 CIDR 网络，供运行时匹配。
	TrustedProxyNetworks []*net.IPNet
	// TrustedProxyCIDRInvalid: 配置中无法解析的 CIDR 条目，供 config-check 报错。
	TrustedProxyCIDRInvalid []string
}

const (
	IntegrationTakeover = "takeover"
	IntegrationSidecar  = "sidecar"
)

// normalizeIntegrationMode 归一化集成模式；未知值与空值均回退为 takeover。
// 接受别名 nginx-sidecar（兼容下划线写法 nginx_sidecar）。
func normalizeIntegrationMode(v string) string {
	m := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(v), "_", "-"))
	switch m {
	case IntegrationSidecar, "nginx-sidecar":
		return IntegrationSidecar
	default:
		return IntegrationTakeover
	}
}

// IsSidecar 是否为 nginx-sidecar 集成模式。
func (c Config) IsSidecar() bool {
	return normalizeIntegrationMode(c.IntegrationMode) == IntegrationSidecar
}

// EffectiveListenHost 返回实际绑定地址；显式配置（含空串之外的原始值）优先，
// 未配置时按集成模式取默认值。空串表示由 net.Listen 选择（等价所有接口）。
func (c Config) EffectiveListenHost() string {
	if h := strings.TrimSpace(c.ListenHost); h != "" {
		return h
	}
	if c.IsSidecar() {
		return "127.0.0.1"
	}
	return "0.0.0.0"
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envBool(key string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

// envPresent 判断环境变量是否被显式设置（即使值为空串），用于区分“未设置”与“显式置空”。
func envPresent(key string) bool {
	_, ok := os.LookupEnv(key)
	return ok
}

// envStringPresence 读取字符串环境变量；未设置时返回 def 与 false，
// 显式设置（含空串）时返回 trim 后的原始值与 true。
func envStringPresence(key, def string) (string, bool) {
	v, ok := os.LookupEnv(key)
	if !ok {
		return def, false
	}
	return strings.TrimSpace(v), true
}

// parseCIDRList 解析逗号/空白分隔的 IP 或 CIDR。裸 IP 按主机地址处理：
// IPv4 补 /32，IPv6 补 /128。返回规范化 CIDR、解析后的网络和非法条目。
func parseCIDRList(raw string) ([]string, []*net.IPNet, []string) {
	var cidrs []string
	var nets []*net.IPNet
	var invalid []string
	for _, item := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	}) {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		cidr := item
		if !strings.Contains(cidr, "/") {
			if ip := net.ParseIP(strings.Trim(cidr, "[]")); ip != nil {
				if v4 := ip.To4(); v4 != nil {
					cidr += "/32"
				} else {
					cidr += "/128"
				}
			}
		}
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			invalid = append(invalid, item)
			continue
		}
		cidrs = append(cidrs, network.String())
		nets = append(nets, network)
	}
	return cidrs, nets, invalid
}

// LoadConfig 读取环境变量（每次调用都重新读取，方便测试单独设置）。
func LoadConfig() Config {
	home := envOr("SHIELDWAF_HOME", "/www/server/shieldwaf")
	data := envOr("SHIELDWAF_DATA", filepath.Join(home, "data"))

	// 集成模式：未设置/空值/未知值均为 takeover；接受 nginx-sidecar 别名。
	mode := IntegrationTakeover
	if v, ok := envStringPresence("SHIELDWAF_INTEGRATION_MODE", ""); ok {
		mode = normalizeIntegrationMode(v)
	}
	sidecar := mode == IntegrationSidecar

	// sidecar 模式的条件默认值：仅当用户未显式设置时才覆盖。
	// takeover 模式保持 v2.1.0 既有默认值（80/443、TrustProxy=false、HTTPS 开启）。
	httpPortDef := 80
	enableHTTPSDef := true
	trustProxyDef := false
	if sidecar {
		if !envPresent("SHIELDWAF_HTTP_PORT") {
			httpPortDef = 18081
		}
		if !envPresent("SHIELDWAF_ENABLE_HTTPS") {
			enableHTTPSDef = false
		}
		if !envPresent("SHIELDWAF_TRUST_PROXY") {
			trustProxyDef = true
		}
	}

	// ListenHost：takeover 默认全网卡 0.0.0.0，sidecar 默认仅回环。
	// 显式设置（包括空串）时以用户值为准；空串交由 net.Listen 处理（等价所有接口）。
	listenHost := "0.0.0.0"
	if sidecar {
		listenHost = "127.0.0.1"
	}
	if v, ok := envStringPresence("SHIELDWAF_LISTEN_HOST", ""); ok {
		listenHost = v
	}

	// UpstreamScheme：auto/http/https，非法值归一化为 auto。
	upstreamScheme := "auto"
	if v, ok := envStringPresence("SHIELDWAF_UPSTREAM_SCHEME", ""); ok {
		switch strings.ToLower(v) {
		case "http", "https":
			upstreamScheme = strings.ToLower(v)
		}
	}

	// RealIPHeader：默认 X-Real-IP；显式置空表示不使用该头。
	realIPHeader := "X-Real-IP"
	if v, ok := envStringPresence("SHIELDWAF_REAL_IP_HEADER", ""); ok {
		realIPHeader = v
	}

	// 可信代理/CDN/LB 直连网段；兼容单数 SHIELDWAF_TRUSTED_PROXY_CIDR。
	trustedCIDRRaw := envOr("SHIELDWAF_TRUSTED_PROXY_CIDRS", "")
	if trustedCIDRRaw == "" {
		trustedCIDRRaw = envOr("SHIELDWAF_TRUSTED_PROXY_CIDR", "")
	}
	trustedCIDRs, trustedNetworks, trustedInvalid := parseCIDRList(trustedCIDRRaw)

	cfg := Config{
		Home:             home,
		DataDir:          data,
		TokenFile:        envOr("SHIELDWAF_TOKEN_FILE", filepath.Join(data, "token")),
		PIDFile:          envOr("SHIELDWAF_PID_FILE", filepath.Join(data, "shieldwafd.pid")),
		VhostDir:         envOr("SHIELDWAF_VHOST_DIR", "/www/server/panel/vhost/nginx"),
		HTTPPort:         envInt("SHIELDWAF_HTTP_PORT", httpPortDef),
		HTTPSPort:        envInt("SHIELDWAF_HTTPS_PORT", 443),
		EnableHTTPS:      envBool("SHIELDWAF_ENABLE_HTTPS", enableHTTPSDef),
		UpHost:           envOr("SHIELDWAF_UPSTREAM_HOST", "127.0.0.1"),
		UpHTTPPort:       envInt("SHIELDWAF_UPSTREAM_HTTP_PORT", 18080),
		UpHTTPSPort:      envInt("SHIELDWAF_UPSTREAM_HTTPS_PORT", 18443),
		AdminHost:        envOr("SHIELDWAF_ADMIN_HOST", "127.0.0.1"),
		AdminPort:        envInt("SHIELDWAF_ADMIN_PORT", 8789),
		BodyInspectLimit: int64(envInt("SHIELDWAF_BODY_INSPECT_LIMIT", 128*1024)),
		BodyHardLimit:    int64(envInt("SHIELDWAF_BODY_HARD_LIMIT", 16*1024*1024)),
		UpstreamTimeout:  time.Duration(envInt("SHIELDWAF_UPSTREAM_TIMEOUT", 30)) * time.Second,
		GeoFile:          envOr("SHIELDWAF_GEO_FILE", ""),
		RulepackPub:      envOr("SHIELDWAF_RULEPACK_PUBKEY", ""),
		TrustProxy:       envBool("SHIELDWAF_TRUST_PROXY", trustProxyDef),
		CertRefresh:      time.Duration(envInt("SHIELDWAF_CERT_REFRESH", 60)) * time.Second,
		WatchTarget:      envOr("SHIELDWAF_WATCH_TARGET", ""),
		WatchCommand:     envOr("SHIELDWAF_WATCH_CMD", ""),

		IntegrationMode: mode,
		ListenHost:      listenHost,
		UpstreamScheme:  upstreamScheme,
		RealIPHeader:    realIPHeader,

		TrustedProxyCIDRs:       trustedCIDRs,
		TrustedProxyNetworks:    trustedNetworks,
		TrustedProxyCIDRInvalid: trustedInvalid,
	}
	return cfg
}

// DefaultSettings 与 v1.0 保持同名同默认值，另新增 v2 的设置项。
func DefaultSettings() map[string]string {
	return map[string]string{
		"mode_default":                      "block",
		"cc_enabled":                        "1",
		"cc_rate":                           "20",
		"cc_burst":                          "40",
		"cc_ban_enabled":                    "1",
		"cc_ban_minutes":                    "30",
		"cc_violations":                     "5",
		"cc_window_seconds":                 "60",
		"login_paths":                       `(?i)(/login|/admin\.php|/wp-login\.php|/user/login|/signin|/wp-admin/)`,
		"login_burst":                       "8",
		"login_window":                      "300",
		"login_ban_minutes":                 "30",
		"admin_auth_burst":                  "10",
		"admin_auth_window":                 "300",
		"admin_auth_ban_minutes":            "15",
		"api_abuse_enabled":                 "1",
		"api_abuse_ban_enabled":             "1",
		"api_abuse_paths":                   "/api/,/ajax/,/wp-json/",
		"api_abuse_statuses":                "401,403,404",
		"api_abuse_threshold":               "100",
		"api_abuse_window":                  "60",
		"api_abuse_ban_minutes":             "10",
		"api_abuse_path_scope":              "off",
		"api_path_normalize":                "numeric",
		"api_path_custom_rules":             "[]",
		"api_rate_enabled":                  "0",
		"api_rate_count_mode":               "request",
		"api_rate_scope":                    "prefix",
		"api_rate_paths":                    "/api/,/ajax/,/wp-json/",
		"api_rate_methods":                  "",
		"api_rate_statuses":                 "401,403,404,429",
		"api_rate_threshold":                "120",
		"api_rate_window":                   "60",
		"api_rate_ban_minutes":              "10",
		"api_rate_rules_enabled":            "0",
		"api_rate_rules":                    "[]",
		"behavior_seq_enabled":              "0",
		"behavior_seq_action":               "observe",
		"behavior_seq_scope":                "ip",
		"behavior_seq_window":               "60",
		"behavior_seq_threshold":            "8",
		"behavior_seq_paths":                "/admin,/login,/login.php,/wp-admin,/wp-login.php,/phpmyadmin,/backup,/.env,/config",
		"behavior_seq_ban_enabled":          "1",
		"behavior_seq_ban_minutes":          "10",
		"behavior_seq_session_cookie":       "",
		"auth_seq_enabled":                  "0",
		"auth_seq_action":                   "observe",
		"auth_seq_scope":                    "ip",
		"auth_seq_window":                   "300",
		"auth_seq_fail_threshold":           "5",
		"auth_seq_fail_statuses":            defaultAuthSeqStatuses,
		"auth_seq_sensitive_paths":          defaultAuthSeqSensitive,
		"auth_seq_ban_enabled":              "1",
		"auth_seq_ban_minutes":              "10",
		"auth_seq_session_cookie":           "",
		"auth_seq_account_fields":           defaultAuthSeqAccountFields,
		"auth_seq_body_enabled":             "0",
		"auth_seq_body_statuses":            defaultAuthSeqBodyStatuses,
		"auth_seq_body_limit":               "524288",
		"auth_seq_body_rules":               "[]",
		"ban_default_minutes":               "60",
		"body_scan_enabled":                 "1",
		bodyAttackEnabledSetting:            "0",
		bodyAttackActionSetting:             defaultBodyAttackAction,
		bodyAttackTypesSetting:              defaultBodyAttackContentTypes,
		bodyAttackIncludeSetting:            "",
		bodyAttackExcludeSetting:            "",
		uploadSecurityEnabledSetting:        "0",
		uploadSecurityActionSetting:         defaultUploadSecurityAction,
		uploadSecurityExtSetting:            defaultUploadSecurityExts,
		uploadSecurityDoubleExtSetting:      "1",
		uploadSecurityMagicSetting:          "1",
		uploadSecurityContentTypeSetting:    "1",
		uploadArchiveEnabledSetting:         "0",
		uploadArchivePathCheckSetting:       "1",
		uploadArchiveExtCheckSetting:        "1",
		uploadArchiveBombCheckSetting:       "1",
		uploadArchiveMaxBytesSetting:        strconv.FormatInt(defaultUploadArchiveMaxBytes, 10),
		uploadArchiveMaxEntriesSetting:      strconv.FormatInt(defaultUploadArchiveMaxEntries, 10),
		uploadArchiveMaxUncompressedSetting: strconv.FormatInt(defaultUploadArchiveMaxUncompressed, 10),
		uploadArchiveMaxRatioSetting:        strconv.FormatInt(defaultUploadArchiveMaxRatio, 10),
		"static_ext":                        "css,js,png,jpg,jpeg,gif,ico,svg,woff,woff2,ttf,eot,mp4,webp",
		"block_status":                      "403",
		// ---- v2 新增 ----
		"pow_enabled":              "0", // CC 超限时先出 JS 难度挑战（花钱算法：sha256 前导零）
		"pow_difficulty":           "4", // 前导零十六进制位数（4 ≈ 6.5 万次哈希，~100ms）
		"pow_pass_minutes":         "30",
		"geoip_enabled":            "0",
		"geoip_mode":               "block", // block=封禁列表内国家；allow=只放行列表内国家
		"geoip_countries":          "",      // 逗号分隔国家码，例如 CN,HK,TW
		"geoip_whitelist_local":    "1",     // 内网/回环地址不过地域检查
		"resp_scan_enabled":        "0",
		"resp_scan_action":         "log",             // log=只记录；block=直接拦截
		"resp_scan_types":          "idcard,bankcard", // 逗号分隔：idcard / bankcard / mobile
		"resp_scan_limit":          "524288",
		secretScanEnabledSetting:   "0",
		secretScanActionSetting:    "observe", // observe=只记录；redact=脱敏响应；block=拦截
		secretScanTypesSetting:     defaultSecretTypes,
		secretScanLimitSetting:     "524288",
		secretScanHostsSetting:     "", // 空=全部站点；逗号分隔域名，支持子域名匹配
		secretScanSiteRulesSetting: "[]",
		"rulepack_allow_unsigned":  "0",
		// ---- v2.1 新增 ----
		"tls_fp_enabled":            "0",
		"tls_fp_block":              "", // 逗号分隔 JA3 md5 或 JA4 前缀
		"honeypot_enabled":          "0",
		"honeypot_paths":            `(?i)^/(\.git/|\.env|phpmyadmin|pma/|dbadmin|\.svn/|wp-config\.php\.bak|backup\.zip|\.DS_Store)`,
		"honeypot_users":            "admin,root,test,administrator",
		"honeypot_ban_minutes":      "1440",
		"mirror_enabled":            "0",
		"mirror_upstream":           "",
		"mirror_sample":             "100",
		"federation_enabled":        "0",
		"federation_name":           "",
		"federation_token":          "",
		"federation_peers":          "",
		"federation_push":           "1",
		"rulepack_url":              "",
		"rulepack_auto":             "0",
		"rulepack_interval_minutes": "1440",
		"rulepack_last_check":       "",
		"rulepack_last_result":      "",
		// ---- v2.33：OWASP CRS（Coraza）第二层规则引擎 ----
		"crs_enabled":           "0",
		"crs_action":            "observe", // observe=只记录；block=命中即拦截
		"crs_paranoia_level":    "1",       // 1-4
		"crs_inbound_threshold": "5",       // 异常分阈值 1-100
		"crs_exclude_rule_ids":  "",        // 逗号分隔的 CRS 规则 ID，例如 942100,920350
		// ---- v2.34：监控 / 情报 / 地域 / 爬虫 / 编排 / 护网 / 支持 ----
		"threat_intel_enabled":          "0",
		"threat_intel_action":           "block", // block / observe
		"threat_intel_urls":             "",
		"idc_enabled":                   "0",
		"idc_action":                    "block",
		"idc_urls":                      "",
		"province_enabled":              "0",
		"province_mode":                 "block", // block / allow
		"province_list":                 "",      // 逗号分隔省市名，如 北京,上海,广东/深圳
		"province_file":                 "",      // CIDR<TAB>省<TAB>市 文本
		"sensitive_enabled":             "0",
		"sensitive_action":              "observe", // block / observe / log
		"sensitive_words":               "",
		"sensitive_scope":               "url,body,ua",
		"sensitive_ban_minutes":         "0",
		"compose_rules":                 "[]",
		"crawler_enabled":               "0",
		"crawler_action":                "challenge", // block / challenge / observe
		"crawler_ua_list":               "python-requests,curl,wget,scrapy,go-http-client,java/,libwww-perl,okhttp,httpclient,axios,node-fetch,headlesschrome,phantomjs,selenium,puppeteer",
		"crawler_good_bots":             "googlebot,bingbot,baiduspider,sogou,360spider,yandexbot,bytespider,applebot,duckduckbot,petalbot,yisouspider",
		"crawler_ban_minutes":           "0",
		"fake_spider_enabled":           "0",
		"fake_spider_action":            "block", // block / observe / log
		"fake_spider_ban_minutes":       "60",
		"non_browser_enabled":           "0",
		"non_browser_action":            "block", // block / challenge / observe
		"non_browser_paths":             "/",
		"non_browser_exempt":            "micromessenger,alipayclient,douyin,aweme,baiduboxapp,okhttp,axios,postman,apifox",
		"waiting_room_enabled":          "0",
		"waiting_room_force":            "0",
		"waiting_room_inflight":         "80",
		"waiting_room_admit_per_second": "20",
		"waiting_room_pass_minutes":     "15",
		"hw_enabled":                    "0",
		"hw_until":                      "0",
		"hw_started":                    "0",
		"hw_block_status":               "403",
		"ai_enabled":                    "0",
		"ai_api_base":                   "https://api.openai.com/v1",
		"ai_model":                      "gpt-4o-mini",
		"ai_api_key":                    "",
		"ai_max_events":                 "200",
		"webshell_roots":                "",
		"support_contact":               "support@shieldwaf.example",
		"support_plan":                  "community",
		"support_license":               "",
		// ---- v2.35：名单 / 内置库 / 影子 / 熔断 / CRS 在线 / 社区仓库 / 集群 ----
		"ua_blacklist_enabled":           "0",
		"ua_blacklist":                   "",
		"ua_blacklist_action":            "block",
		"url_blacklist_enabled":          "0",
		"url_blacklist":                  "",
		"url_blacklist_action":           "block",
		"bad_ua_list_enabled":            "0",
		"bad_ua_action":                  "block",
		"idc_builtin":                    "0",
		"idc_builtin_action":             "block",
		"shadow_mode":                    "0",
		"canary_sites":                   "",
		"canary_percent":                 "0",
		"circuit_breaker_enabled":        "0",
		"circuit_breaker_block_ratio":    "50",
		"circuit_breaker_window_seconds": "300",
		"circuit_breaker_min_requests":   "200",
		"circuit_breaker_cooldown":       "600",
		"breaker_until":                  "0",
		"breaker_last_reason":            "",
		"stack_trim_enabled":             "0",
		"crs_online_url":                 "",
		"crs_online_auto":                "0",
		"crs_online_interval_minutes":    "1440",
		"crs_online_last_check":          "",
		"crs_online_last_result":         "",
		"rulepack_repo_url":              "",
		"rulepack_repo_last_check":       "",
		"rulepack_repo_last_result":      "",
		"cluster_enabled":                "0",
		"cluster_nodes":                  "",
		"cluster_token":                  "",
		"cluster_name":                   "",
		"cluster_last_push":              "",
		"cluster_last_result":            "",
	}
}
