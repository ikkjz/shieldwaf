package main

import (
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

// LoadConfig 读取环境变量（每次调用都重新读取，方便测试单独设置）。
func LoadConfig() Config {
	home := envOr("SHIELDWAF_HOME", "/www/server/shieldwaf")
	data := envOr("SHIELDWAF_DATA", filepath.Join(home, "data"))
	cfg := Config{
		Home:             home,
		DataDir:          data,
		TokenFile:        envOr("SHIELDWAF_TOKEN_FILE", filepath.Join(data, "token")),
		PIDFile:          envOr("SHIELDWAF_PID_FILE", filepath.Join(data, "shieldwafd.pid")),
		VhostDir:         envOr("SHIELDWAF_VHOST_DIR", "/www/server/panel/vhost/nginx"),
		HTTPPort:         envInt("SHIELDWAF_HTTP_PORT", 80),
		HTTPSPort:        envInt("SHIELDWAF_HTTPS_PORT", 443),
		EnableHTTPS:      envBool("SHIELDWAF_ENABLE_HTTPS", true),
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
		TrustProxy:       envBool("SHIELDWAF_TRUST_PROXY", false),
		CertRefresh:      time.Duration(envInt("SHIELDWAF_CERT_REFRESH", 60)) * time.Second,
		WatchTarget:      envOr("SHIELDWAF_WATCH_TARGET", ""),
		WatchCommand:     envOr("SHIELDWAF_WATCH_CMD", ""),
	}
	return cfg
}

// DefaultSettings 与 v1.0 保持同名同默认值，另新增 v2 的设置项。
func DefaultSettings() map[string]string {
	return map[string]string{
		"mode_default":        "block",
		"cc_enabled":          "1",
		"cc_rate":             "20",
		"cc_burst":            "40",
		"cc_ban_enabled":      "1",
		"cc_ban_minutes":      "30",
		"cc_violations":       "5",
		"cc_window_seconds":   "60",
		"login_paths":         `(?i)(/login|/admin\.php|/wp-login\.php|/user/login|/signin|/wp-admin/)`,
		"login_burst":         "8",
		"login_window":        "300",
		"login_ban_minutes":   "30",
		"ban_default_minutes": "60",
		"body_scan_enabled":   "1",
		"static_ext":          "css,js,png,jpg,jpeg,gif,ico,svg,woff,woff2,ttf,eot,mp4,webp",
		"block_status":        "403",
		// ---- v2 新增 ----
		"pow_enabled":             "0", // CC 超限时先出 JS 难度挑战（花钱算法：sha256 前导零）
		"pow_difficulty":          "4", // 前导零十六进制位数（4 ≈ 6.5 万次哈希，~100ms）
		"pow_pass_minutes":        "30",
		"geoip_enabled":           "0",
		"geoip_mode":              "block", // block=封禁列表内国家；allow=只放行列表内国家
		"geoip_countries":         "",      // 逗号分隔国家码，例如 CN,HK,TW
		"geoip_whitelist_local":   "1",     // 内网/回环地址不过地域检查
		"resp_scan_enabled":       "0",
		"resp_scan_action":        "log",             // log=只记录；block=直接拦截
		"resp_scan_types":         "idcard,bankcard", // 逗号分隔：idcard / bankcard / mobile
		"resp_scan_limit":         "524288",
		"rulepack_allow_unsigned": "0",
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
	}
}
