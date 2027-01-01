package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ValidateConfig 对加载后的有效配置做范围和组合关系检查。
// 返回的 errors 表示不建议启动；warnings 表示可启动但需要人工确认。
func ValidateConfig(cfg Config) (errors []string, warnings []string) {
	portChecks := []struct {
		name  string
		value int
	}{
		{"SHIELDWAF_HTTP_PORT", cfg.HTTPPort},
		{"SHIELDWAF_HTTPS_PORT", cfg.HTTPSPort},
		{"SHIELDWAF_UPSTREAM_HTTP_PORT", cfg.UpHTTPPort},
		{"SHIELDWAF_UPSTREAM_HTTPS_PORT", cfg.UpHTTPSPort},
		{"SHIELDWAF_ADMIN_PORT", cfg.AdminPort},
	}
	for _, p := range portChecks {
		if p.value < 0 || p.value > 65535 {
			errors = append(errors, fmt.Sprintf("%s=%d 超出 0-65535 范围", p.name, p.value))
		}
	}

	if cfg.BodyHardLimit <= 0 {
		errors = append(errors, "SHIELDWAF_BODY_HARD_LIMIT 必须大于 0")
	}
	if cfg.BodyInspectLimit <= 0 {
		errors = append(errors, "SHIELDWAF_BODY_INSPECT_LIMIT 必须大于 0")
	}
	if cfg.BodyHardLimit > 0 && cfg.BodyInspectLimit > cfg.BodyHardLimit {
		warnings = append(warnings, "SHIELDWAF_BODY_INSPECT_LIMIT 大于 SHIELDWAF_BODY_HARD_LIMIT；超过硬上限的请求可能在文本检测前被拒绝")
	}
	if cfg.UpstreamTimeout <= 0 {
		errors = append(errors, "SHIELDWAF_UPSTREAM_TIMEOUT 必须大于 0")
	}

	if len(cfg.TrustedProxyCIDRInvalid) > 0 {
		errors = append(errors, fmt.Sprintf("SHIELDWAF_TRUSTED_PROXY_CIDRS 含无法解析的条目: %s", strings.Join(cfg.TrustedProxyCIDRInvalid, ", ")))
	}

	if cfg.IsSidecar() {
		if cfg.TrustProxy {
			host := strings.TrimSpace(cfg.EffectiveListenHost())
			if host != "127.0.0.1" && host != "::1" && host != "localhost" && len(cfg.TrustedProxyNetworks) == 0 {
				warnings = append(warnings, "sidecar 监听在非 loopback 地址且未配置可信 CIDR；仅 loopback 直连会采信 X-Real-IP/XFF，跨机/容器/CDN 部署需配置 SHIELDWAF_TRUSTED_PROXY_CIDRS")
			}
		} else {
			warnings = append(warnings, "sidecar 模式未开启 TRUST_PROXY；Nginx 注入的 X-Real-IP/XFF 将不被采信，事件中的客户端 IP 可能是 Nginx 回环地址")
		}
		if cfg.UpstreamScheme == "auto" {
			warnings = append(warnings, "UPSTREAM_SCHEME=auto 会在可信代理携带 X-Forwarded-Proto=https 时选择 HTTPS 回源；若内部源站仅提供 HTTP，请显式设置 SHIELDWAF_UPSTREAM_SCHEME=http")
		}
	} else if cfg.TrustProxy && len(cfg.TrustedProxyNetworks) == 0 {
		warnings = append(warnings, "takeover 模式开启 TRUST_PROXY 且未配置 CIDR 时，会信任所有直连代理头；请确认公网入口确实是受信代理，或配置 SHIELDWAF_TRUSTED_PROXY_CIDRS 限制来源")
	}

	if cfg.RealIPHeader == "" {
		warnings = append(warnings, "SHIELDWAF_REAL_IP_HEADER 被显式置空，将回退到 X-Forwarded-For 逻辑；若没有可信代理，真实客户端 IP 可能不准确")
	}
	return errors, warnings
}

// ValidateRawEnv 检查原始环境变量格式。LoadConfig 对非法值会静默回退默认值，
// 这里把常见配置错误显式报告给 config-check，避免部署时误判。
func ValidateRawEnv() (warnings []string) {
	intKeys := []string{
		"SHIELDWAF_HTTP_PORT",
		"SHIELDWAF_HTTPS_PORT",
		"SHIELDWAF_UPSTREAM_HTTP_PORT",
		"SHIELDWAF_UPSTREAM_HTTPS_PORT",
		"SHIELDWAF_ADMIN_PORT",
		"SHIELDWAF_BODY_INSPECT_LIMIT",
		"SHIELDWAF_BODY_HARD_LIMIT",
		"SHIELDWAF_UPSTREAM_TIMEOUT",
		"SHIELDWAF_CERT_REFRESH",
	}
	for _, key := range intKeys {
		v, ok := os.LookupEnv(key)
		if !ok || strings.TrimSpace(v) == "" {
			continue
		}
		if _, err := strconv.Atoi(strings.TrimSpace(v)); err != nil {
			warnings = append(warnings, fmt.Sprintf("%s=%q 不是整数，将使用默认值", key, v))
		}
	}

	boolKeys := []string{"SHIELDWAF_ENABLE_HTTPS", "SHIELDWAF_TRUST_PROXY"}
	for _, key := range boolKeys {
		v, ok := os.LookupEnv(key)
		if !ok || strings.TrimSpace(v) == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "1", "true", "yes", "on", "0", "false", "no", "off":
		default:
			warnings = append(warnings, fmt.Sprintf("%s=%q 不是布尔值，将使用默认值", key, v))
		}
	}

	if v, ok := os.LookupEnv("SHIELDWAF_INTEGRATION_MODE"); ok && strings.TrimSpace(v) != "" {
		switch normalizeIntegrationMode(v) {
		case IntegrationTakeover:
			if strings.ToLower(strings.ReplaceAll(strings.TrimSpace(v), "_", "-")) != IntegrationTakeover {
				warnings = append(warnings, fmt.Sprintf("SHIELDWAF_INTEGRATION_MODE=%q 无法识别，已回退 takeover", v))
			}
		case IntegrationSidecar:
			// 合法值（sidecar / nginx-sidecar / 大小写与下划线变体）
		}
	}
	if v, ok := os.LookupEnv("SHIELDWAF_UPSTREAM_SCHEME"); ok && strings.TrimSpace(v) != "" {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "auto", "http", "https":
		default:
			warnings = append(warnings, fmt.Sprintf("SHIELDWAF_UPSTREAM_SCHEME=%q 无法识别，已回退 auto", v))
		}
	}
	return warnings
}

// checkDataPermissions 检查本地敏感数据文件的组/其他用户权限。
// token 与数据目录过宽按 error 处理；事件、白名单、设置等文件过宽先给 warning，
// 避免在备份恢复、手工拷文件等场景直接阻断启动。
func checkDataPermissions(cfg Config) (errors []string, warnings []string) {
	if info, err := os.Stat(cfg.DataDir); err == nil {
		if info.IsDir() && info.Mode().Perm()&0o077 != 0 {
			errors = append(errors, fmt.Sprintf("数据目录 %s 对组/其他用户开放权限（当前 %o）；建议 chmod 700 %s",
				cfg.DataDir, info.Mode().Perm(), cfg.DataDir))
		}
	}

	sensitiveFiles := []struct {
		path     string
		critical bool
	}{
		{cfg.TokenFile, true},
		{secretKeyPath(cfg), true},
		{filepath.Join(cfg.DataDir, "settings.json"), false},
		{filepath.Join(cfg.DataDir, "whitelist.json"), false},
		{filepath.Join(cfg.DataDir, "whitelist_hits.json"), false},
		{filepath.Join(cfg.DataDir, "audit.jsonl"), false},
		{filepath.Join(cfg.DataDir, "bans.json"), false},
		{filepath.Join(cfg.DataDir, "rate_state.json"), false},
		{filepath.Join(cfg.DataDir, "behavior_seq_state.json"), false},
		{filepath.Join(cfg.DataDir, "events.jsonl"), false},
	}
	for _, item := range sensitiveFiles {
		if item.path == "" {
			continue
		}
		info, err := os.Stat(item.path)
		if err != nil || info.IsDir() {
			continue
		}
		if info.Mode().Perm()&0o077 == 0 {
			continue
		}
		msg := fmt.Sprintf("敏感文件 %s 对组/其他用户可读或可写（当前 %o）；建议 chmod 600 %s",
			item.path, info.Mode().Perm(), item.path)
		if item.critical {
			errors = append(errors, msg)
		} else {
			warnings = append(warnings, msg)
		}
	}
	return errors, warnings
}

func checkSecretStorage(cfg Config) (errors []string, warnings []string) {
	settingsPath := filepath.Join(cfg.DataDir, "settings.json")
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		return nil, nil
	}
	var settings map[string]string
	if err := json.Unmarshal(data, &settings); err != nil {
		return nil, nil
	}
	keyPath := secretKeyPath(cfg)
	for k, v := range settings {
		if !isSensitiveSettingKey(k) || v == "" {
			continue
		}
		if strings.HasPrefix(v, secretCipherPrefix) {
			if _, err := os.Stat(keyPath); err != nil {
				errors = append(errors, fmt.Sprintf("settings.json 中 %s 已加密，但密钥文件 %s 缺失；请从备份恢复 secret.key，否则该密钥无法解密", k, keyPath))
			}
		} else {
			warnings = append(warnings, fmt.Sprintf("settings.json 中 %s 仍为明文；服务首次启动会自动迁移为 AES-GCM 密文，升级前请备份 data 目录", k))
		}
	}
	return errors, warnings
}

func cmdConfigCheck() int {
	cfg := LoadConfig()
	errs, warnings := ValidateConfig(cfg)
	permErrs, permWarnings := checkDataPermissions(cfg)
	secretErrs, secretWarnings := checkSecretStorage(cfg)
	errs = append(errs, permErrs...)
	errs = append(errs, secretErrs...)
	warnings = append(warnings, permWarnings...)
	warnings = append(warnings, secretWarnings...)
	warnings = append(warnings, ValidateRawEnv()...)

	fmt.Printf("shieldwafd %s config-check\n", Version)
	fmt.Printf("mode=%s listen=%s:%d http=%d https_enabled=%t upstream_scheme=%s upstream=%s:%d/%d\n",
		cfg.IntegrationMode, cfg.EffectiveListenHost(), cfg.HTTPPort, cfg.HTTPPort, cfg.EnableHTTPS,
		cfg.UpstreamScheme, cfg.UpHost, cfg.UpHTTPPort, cfg.UpHTTPSPort)
	fmt.Printf("trust_proxy=%t real_ip_header=%q trusted_proxy_cidrs=%s body_inspect_limit=%d body_hard_limit=%d upstream_timeout=%s\n",
		cfg.TrustProxy, cfg.RealIPHeader, strings.Join(cfg.TrustedProxyCIDRs, ","),
		cfg.BodyInspectLimit, cfg.BodyHardLimit, cfg.UpstreamTimeout)
	fmt.Printf("home=%s data_dir=%s vhost_dir=%s admin=%s:%d\n",
		cfg.Home, cfg.DataDir, cfg.VhostDir, cfg.AdminHost, cfg.AdminPort)
	if len(permErrs) == 0 && len(permWarnings) == 0 {
		fmt.Println("data_permissions=ok（数据目录与敏感文件未对组/其他用户开放权限）")
	}

	if len(warnings) > 0 {
		fmt.Println("warnings:")
		for _, w := range warnings {
			fmt.Printf("  - %s\n", w)
		}
	}
	if len(errs) > 0 {
		fmt.Println("errors:")
		for _, e := range errs {
			fmt.Printf("  - %s\n", e)
		}
		return 1
	}
	fmt.Println("config check passed（未启动服务、未读取 token）")
	return 0
}
