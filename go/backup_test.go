package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeBackupTestFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestEncryptedBackupCreateRestoreRoundTrip(t *testing.T) {
	dataDir := t.TempDir()
	restoreDir := t.TempDir()
	passphrase := "local-test-passphrase"

	writeBackupTestFile(t, filepath.Join(dataDir, "settings.json"), `{"federation_token":"plain-secret-value","enabled":"1"}`, 0o600)
	writeBackupTestFile(t, filepath.Join(dataDir, "secret.key"), "0123456789abcdef0123456789abcdef", 0o600)
	writeBackupTestFile(t, filepath.Join(dataDir, "token"), "test-admin-token", 0o600)
	writeBackupTestFile(t, filepath.Join(dataDir, "whitelist.json"), `{"entries":[]}`, 0o644)
	writeBackupTestFile(t, filepath.Join(dataDir, "subdir", "state.json"), `{"ok":true}`, 0o644)

	archive := filepath.Join(t.TempDir(), "backup.swb")
	hdr, err := CreateEncryptedBackup(dataDir, archive, passphrase)
	if err != nil {
		t.Fatalf("创建加密备份失败: %v", err)
	}
	if hdr.Magic != backupMagic || hdr.Version != backupVersion || hdr.FileCount != 5 {
		t.Fatalf("备份头异常: %+v", hdr)
	}
	rawArchive, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawArchive), "plain-secret-value") || strings.Contains(string(rawArchive), "test-admin-token") {
		t.Fatal("加密备份文件中出现明文密钥")
	}
	if info, err := os.Stat(archive); err != nil || (permAssertions && info.Mode().Perm() != 0o600) {
		t.Fatalf("备份文件权限异常: %v %v", info, err)
	}

	_, count, err := RestoreEncryptedBackup(archive, restoreDir, passphrase, false)
	if err != nil {
		t.Fatalf("恢复加密备份失败: %v", err)
	}
	if count != 5 {
		t.Fatalf("恢复文件数=%d want 5", count)
	}

	expect := []struct {
		rel     string
		content string
		mode    os.FileMode
	}{
		{"settings.json", `{"federation_token":"plain-secret-value","enabled":"1"}`, 0o600},
		{"secret.key", "0123456789abcdef0123456789abcdef", 0o600},
		{"token", "test-admin-token", 0o600},
		{"whitelist.json", `{"entries":[]}`, 0o644},
		{"subdir/state.json", `{"ok":true}`, 0o644},
	}
	for _, item := range expect {
		path := filepath.Join(restoreDir, filepath.FromSlash(item.rel))
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("读取恢复文件 %s 失败: %v", item.rel, err)
		}
		if string(data) != item.content {
			t.Fatalf("恢复内容不一致: %s got=%q want=%q", item.rel, data, item.content)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if permAssertions && info.Mode().Perm() != item.mode {
			t.Fatalf("恢复权限不一致: %s got=%o want=%o", item.rel, info.Mode().Perm(), item.mode)
		}
	}

	// 非 force 模式不得覆盖已有文件。
	if _, _, err := RestoreEncryptedBackup(archive, restoreDir, passphrase, false); err == nil {
		t.Fatal("目标文件已存在时应拒绝覆盖")
	}
	// force 模式可覆盖同名文件。
	if _, _, err := RestoreEncryptedBackup(archive, restoreDir, passphrase, true); err != nil {
		t.Fatalf("force 恢复失败: %v", err)
	}
}

func TestEncryptedBackupWrongPassphrase(t *testing.T) {
	dataDir := t.TempDir()
	writeBackupTestFile(t, filepath.Join(dataDir, "settings.json"), `{"enabled":"1"}`, 0o600)
	archive := filepath.Join(t.TempDir(), "backup.swb")
	if _, err := CreateEncryptedBackup(dataDir, archive, "correct"); err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	if _, _, err := RestoreEncryptedBackup(archive, target, "wrong", true); err == nil {
		t.Fatal("错误口令必须解密失败")
	}
	if entries, _ := os.ReadDir(target); len(entries) != 0 {
		t.Fatalf("失败恢复不应写出文件，got %d", len(entries))
	}
}

func TestSafeBackupTargetRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"../evil", "/tmp/evil", "a/../../evil"} {
		if _, err := safeBackupTarget(root, name); err == nil {
			t.Fatalf("路径 %q 应被拒绝", name)
		}
	}
	target, err := safeBackupTarget(root, "a/b.json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(target, root) {
		t.Fatalf("目标路径越界: %s", target)
	}
}

func TestMaskedConfigExport(t *testing.T) {
	dataDir := t.TempDir()
	settings := map[string]string{
		"federation_token":    "plain-federation-secret",
		"federation_peers":    "https://user:pass@peer.example.com",
		"site_name":           "example",
		"secret_scan_enabled": "1",
	}
	raw, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	writeBackupTestFile(t, filepath.Join(dataDir, "settings.json"), string(raw), 0o600)
	writeBackupTestFile(t, filepath.Join(dataDir, "secret.key"), "0123456789abcdef0123456789abcdef", 0o600)
	writeBackupTestFile(t, filepath.Join(dataDir, "token"), "admin-token", 0o600)
	writeBackupTestFile(t, filepath.Join(dataDir, "whitelist.json"), `{"entries":[]}`, 0o644)

	out := filepath.Join(t.TempDir(), "masked.json")
	export, err := WriteMaskedConfigExport(dataDir, out)
	if err != nil {
		t.Fatalf("脱敏导出失败: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, forbidden := range []string{"plain-federation-secret", "admin-token", "0123456789abcdef0123456789abcdef", "user:pass"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("脱敏导出仍包含敏感值 %q: %s", forbidden, text)
		}
	}
	if export.Settings["federation_token"] != redactedValue {
		t.Fatalf("federation_token 未整体掩码: %q", export.Settings["federation_token"])
	}
	if export.Settings["secret_scan_enabled"] != "1" {
		t.Fatal("功能开关配置不应被误掩码")
	}
	if len(export.MaskedKeys) != 1 || export.MaskedKeys[0] != "federation_token" {
		t.Fatalf("掩码键列表异常: %+v", export.MaskedKeys)
	}
	names := map[string]bool{}
	for _, f := range export.StateFiles {
		names[f.Name] = true
	}
	if !names["whitelist.json"] {
		t.Fatal("应包含普通状态文件元数据")
	}
	if names["secret.key"] || names["token"] {
		t.Fatal("脱敏导出不得列出 secret.key/token 文件内容或元数据")
	}
}

func TestBackupCLICommands(t *testing.T) {
	dataDir := t.TempDir()
	writeBackupTestFile(t, filepath.Join(dataDir, "settings.json"), `{"enabled":"1"}`, 0o600)
	out := filepath.Join(t.TempDir(), "cli.swb")
	t.Setenv("SHIELDWAF_BACKUP_PASSPHRASE", "cli-pass")
	if code := cmdBackupCreate([]string{"--data-dir", dataDir, "--out", out}); code != 0 {
		t.Fatalf("backup-create 退出码=%d", code)
	}
	masked := filepath.Join(t.TempDir(), "masked.json")
	if code := cmdBackupExportMasked([]string{"--data-dir", dataDir, "--out", masked}); code != 0 {
		t.Fatalf("backup-export-masked 退出码=%d", code)
	}
}
