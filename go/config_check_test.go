package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateConfigSidecarDefaults(t *testing.T) {
	t.Setenv("SHIELDWAF_INTEGRATION_MODE", "sidecar")
	t.Setenv("SHIELDWAF_LISTEN_HOST", "127.0.0.1")
	t.Setenv("SHIELDWAF_TRUST_PROXY", "true")
	t.Setenv("SHIELDWAF_UPSTREAM_SCHEME", "http")

	cfg := LoadConfig()
	errs, warnings := ValidateConfig(cfg)
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got %v", errs)
	}
	for _, w := range warnings {
		if strings.Contains(w, "TRUST_PROXY") || strings.Contains(w, "非 loopback") {
			t.Fatalf("unexpected trust warning for valid loopback sidecar: %s", w)
		}
	}
}

func TestValidateConfigRangeAndBodyErrors(t *testing.T) {
	cfg := LoadConfig()
	cfg.HTTPPort = 70000
	cfg.BodyHardLimit = 0
	cfg.BodyInspectLimit = -1

	errs, _ := ValidateConfig(cfg)
	joined := strings.Join(errs, "\n")
	for _, want := range []string{"SHIELDWAF_HTTP_PORT", "SHIELDWAF_BODY_HARD_LIMIT", "SHIELDWAF_BODY_INSPECT_LIMIT"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected error containing %q, got %v", want, errs)
		}
	}
}

func TestValidateConfigSidecarTrustBoundaryWarnings(t *testing.T) {
	cfg := LoadConfig()
	cfg.IntegrationMode = IntegrationSidecar
	cfg.ListenHost = "0.0.0.0"
	cfg.TrustProxy = true
	_, warnings := ValidateConfig(cfg)
	if !hasWarning(warnings, "非 loopback") {
		t.Fatalf("expected non-loopback trust warning, got %v", warnings)
	}

	cfg = LoadConfig()
	cfg.IntegrationMode = IntegrationSidecar
	cfg.ListenHost = "0.0.0.0"
	cfg.TrustProxy = true
	_, networks, invalid := parseCIDRList("198.51.100.0/24")
	cfg.TrustedProxyNetworks = networks
	cfg.TrustedProxyCIDRInvalid = invalid
	_, warnings = ValidateConfig(cfg)
	if hasWarning(warnings, "非 loopback") {
		t.Fatalf("CIDR 已配置时不应再提示缺少可信网段，got %v", warnings)
	}

	cfg = LoadConfig()
	cfg.IntegrationMode = IntegrationSidecar
	cfg.ListenHost = "127.0.0.1"
	cfg.TrustProxy = false
	_, warnings = ValidateConfig(cfg)
	if !hasWarning(warnings, "TRUST_PROXY") {
		t.Fatalf("expected disabled trust proxy warning, got %v", warnings)
	}
}

func TestValidateConfigInvalidTrustedCIDR(t *testing.T) {
	cfg := LoadConfig()
	cfg.TrustedProxyCIDRInvalid = []string{"not-a-cidr"}
	errs, _ := ValidateConfig(cfg)
	if !hasError(errs, "SHIELDWAF_TRUSTED_PROXY_CIDRS") {
		t.Fatalf("expected invalid CIDR error, got %v", errs)
	}
}

func TestCheckDataPermissions(t *testing.T) {
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "token")
	settingsPath := filepath.Join(dir, "settings.json")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenPath, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{DataDir: dir, TokenFile: tokenPath}

	errs, warnings := checkDataPermissions(cfg)
	if permAssertions && (len(errs) != 0 || len(warnings) != 0) {
		t.Fatalf("0700/0600 权限不应告警: errs=%v warnings=%v", errs, warnings)
	}

	if err := os.Chmod(tokenPath, 0o644); err != nil {
		t.Fatal(err)
	}
	errs, _ = checkDataPermissions(cfg)
	if !hasError(errs, "token") {
		t.Fatalf("token 组/其他可读应报 error，got %v", errs)
	}

	if err := os.Chmod(settingsPath, 0o644); err != nil {
		t.Fatal(err)
	}
	_, warnings = checkDataPermissions(cfg)
	if !hasWarning(warnings, "settings.json") {
		t.Fatalf("settings.json 权限过宽应报 warning，got %v", warnings)
	}

	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	errs, _ = checkDataPermissions(cfg)
	if !hasError(errs, "数据目录") {
		t.Fatalf("数据目录组/其他可访问应报 error，got %v", errs)
	}
}

func hasError(errors []string, sub string) bool {
	for _, e := range errors {
		if strings.Contains(e, sub) {
			return true
		}
	}
	return false
}

func TestValidateRawEnvReportsInvalidValues(t *testing.T) {
	t.Setenv("SHIELDWAF_HTTP_PORT", "not-a-port")
	t.Setenv("SHIELDWAF_ENABLE_HTTPS", "maybe")
	t.Setenv("SHIELDWAF_INTEGRATION_MODE", "bogus")
	t.Setenv("SHIELDWAF_UPSTREAM_SCHEME", "ftp")

	warnings := ValidateRawEnv()
	joined := strings.Join(warnings, "\n")
	for _, want := range []string{
		"SHIELDWAF_HTTP_PORT",
		"SHIELDWAF_ENABLE_HTTPS",
		"SHIELDWAF_INTEGRATION_MODE",
		"SHIELDWAF_UPSTREAM_SCHEME",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected raw warning for %q, got %v", want, warnings)
		}
	}
}

func hasWarning(warnings []string, sub string) bool {
	for _, w := range warnings {
		if strings.Contains(w, sub) {
			return true
		}
	}
	return false
}
