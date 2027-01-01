package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	backupMagic      = "SWB1"
	backupVersion    = 1
	backupIterations = 120000
	backupSaltSize   = 16
	backupNonceSize  = 12
	maskedExportName = "shieldwaf-masked-config.json"
)

type backupHeader struct {
	Magic      string    `json:"magic"`
	Version    int       `json:"version"`
	Salt       []byte    `json:"salt"`
	Iterations int       `json:"iterations"`
	Nonce      []byte    `json:"nonce"`
	CreatedAt  time.Time `json:"created_at"`
	FileCount  int       `json:"file_count"`
	TotalBytes int64     `json:"total_bytes"`
}

type backupFileMeta struct {
	Name  string `json:"name"`
	Size  int64  `json:"size"`
	Mode  int64  `json:"mode"`
	IsDir bool   `json:"is_dir"`
}

type maskedConfigExport struct {
	Schema     string            `json:"schema"`
	Version    string            `json:"version"`
	CreatedAt  time.Time         `json:"created_at"`
	DataDir    string            `json:"data_dir"`
	Settings   map[string]string `json:"settings"`
	MaskedKeys []string          `json:"masked_keys"`
	StateFiles []backupFileMeta  `json:"state_files"`
	Excluded   []string          `json:"excluded_secret_files"`
	Notice     string            `json:"notice"`
}

func pbkdf2SHA256(password, salt []byte, iterations, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	blockCount := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, blockCount*hashLen)
	for block := 1; block <= blockCount; block++ {
		prf.Reset()
		_, _ = prf.Write(salt)
		_ = binary.Write(prf, binary.BigEndian, uint32(block))
		u := prf.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iterations; i++ {
			prf.Reset()
			_, _ = prf.Write(u)
			u = prf.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func collectBackupFiles(dataDir string) ([]string, int64, error) {
	var files []string
	var total int64
	err := filepath.WalkDir(dataDir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			// 不备份符号链接、设备、socket 等特殊文件，避免恢复时逃逸或写入异常文件。
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dataDir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "..") {
			return fmt.Errorf("备份路径越界: %s", rel)
		}
		files = append(files, rel)
		total += info.Size()
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	sort.Strings(files)
	return files, total, nil
}

func writeBackupTar(dataDir string, files []string) ([]byte, error) {
	var compressed bytes.Buffer
	gw := gzip.NewWriter(&compressed)
	tw := tar.NewWriter(gw)
	for _, rel := range files {
		full := filepath.Join(dataDir, filepath.FromSlash(rel))
		info, err := os.Lstat(full)
		if err != nil {
			return nil, err
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return nil, err
		}
		hdr.Name = rel
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		f, err := os.Open(full)
		if err != nil {
			return nil, err
		}
		if _, err := io.Copy(tw, f); err != nil {
			_ = f.Close()
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return compressed.Bytes(), nil
}

// CreateEncryptedBackup 生成 AES-256-GCM 加密的 gzip/tar 备份。
// 备份包含 dataDir 下所有普通文件（含 secret.key/token），因此必须使用强口令保护；
// 输出文件权限固定为 0600。
func CreateEncryptedBackup(dataDir, outPath, passphrase string) (backupHeader, error) {
	dataDir = filepath.Clean(dataDir)
	outPath = filepath.Clean(outPath)
	if dataDir == "" || outPath == "" {
		return backupHeader{}, errors.New("data-dir 和 out 不能为空")
	}
	if strings.TrimSpace(passphrase) == "" {
		return backupHeader{}, errors.New("备份口令不能为空；请通过 SHIELDWAF_BACKUP_PASSPHRASE 提供")
	}
	if absOut, err := filepath.Abs(outPath); err == nil {
		if absData, err := filepath.Abs(dataDir); err == nil {
			if rel, err := filepath.Rel(absData, absOut); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
				return backupHeader{}, errors.New("备份输出文件不能位于 data-dir 内，避免把备份自身递归打包")
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return backupHeader{}, err
	}

	files, total, err := collectBackupFiles(dataDir)
	if err != nil {
		return backupHeader{}, fmt.Errorf("收集备份文件失败: %w", err)
	}
	plain, err := writeBackupTar(dataDir, files)
	if err != nil {
		return backupHeader{}, fmt.Errorf("生成备份归档失败: %w", err)
	}

	salt := make([]byte, backupSaltSize)
	if _, err := rand.Read(salt); err != nil {
		return backupHeader{}, err
	}
	nonce := make([]byte, backupNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return backupHeader{}, err
	}
	key := pbkdf2SHA256([]byte(passphrase), salt, backupIterations, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return backupHeader{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return backupHeader{}, err
	}
	hdr := backupHeader{
		Magic:      backupMagic,
		Version:    backupVersion,
		Salt:       salt,
		Iterations: backupIterations,
		Nonce:      nonce,
		CreatedAt:  time.Now().UTC(),
		FileCount:  len(files),
		TotalBytes: total,
	}
	headerJSON, err := json.Marshal(&hdr)
	if err != nil {
		return backupHeader{}, err
	}
	ciphertext := gcm.Seal(nil, nonce, plain, headerJSON)

	var out bytes.Buffer
	out.Write(headerJSON)
	out.WriteByte('\n')
	out.Write(ciphertext)
	if err := os.WriteFile(outPath, out.Bytes(), 0o600); err != nil {
		return backupHeader{}, err
	}
	_ = os.Chmod(outPath, 0o600)
	return hdr, nil
}

func readEncryptedBackup(path, passphrase string) (backupHeader, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return backupHeader{}, nil, err
	}
	nl := bytes.IndexByte(raw, '\n')
	if nl < 0 {
		return backupHeader{}, nil, errors.New("备份文件缺少 JSON 头")
	}
	var hdr backupHeader
	if err := json.Unmarshal(raw[:nl], &hdr); err != nil {
		return backupHeader{}, nil, fmt.Errorf("备份头解析失败: %w", err)
	}
	if hdr.Magic != backupMagic || hdr.Version != backupVersion {
		return backupHeader{}, nil, fmt.Errorf("不支持的备份格式: magic=%q version=%d", hdr.Magic, hdr.Version)
	}
	if len(hdr.Salt) < 8 || len(hdr.Nonce) != backupNonceSize {
		return backupHeader{}, nil, errors.New("备份头中的 salt/nonce 非法")
	}
	key := pbkdf2SHA256([]byte(passphrase), hdr.Salt, hdr.Iterations, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return backupHeader{}, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return backupHeader{}, nil, err
	}
	ciphertext := raw[nl+1:]
	plain, err := gcm.Open(nil, hdr.Nonce, ciphertext, raw[:nl])
	if err != nil {
		return hdr, nil, errors.New("备份解密失败：口令错误、文件损坏或备份头被篡改")
	}
	return hdr, plain, nil
}

func safeBackupTarget(root, name string) (string, error) {
	if filepath.IsAbs(name) || strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("拒绝绝对路径: %s", name)
	}
	clean := filepath.Clean(name)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("拒绝路径穿越: %s", name)
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	target := filepath.Join(absRoot, clean)
	rel, err := filepath.Rel(absRoot, target)
	if err != nil {
		return "", err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("恢复路径越界: %s", name)
	}
	return target, nil
}

func restoredFileMode(name string, mode os.FileMode) os.FileMode {
	base := filepath.Base(name)
	if base == "secret.key" || base == "token" || base == "settings.json" {
		return 0o600
	}
	if mode == 0 {
		return 0o600
	}
	return mode.Perm()
}

// RestoreEncryptedBackup 解密并恢复备份到 targetDir。
// force=false 时，遇到已存在的普通文件会中止，避免误覆盖当前数据。
func RestoreEncryptedBackup(archivePath, targetDir, passphrase string, force bool) (backupHeader, int, error) {
	hdr, plain, err := readEncryptedBackup(archivePath, passphrase)
	if err != nil {
		return hdr, 0, err
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return hdr, 0, err
	}
	gz, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return hdr, 0, fmt.Errorf("备份压缩流解析失败: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	count := 0
	for {
		entry, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return hdr, count, fmt.Errorf("备份 tar 解析失败: %w", err)
		}
		target, err := safeBackupTarget(targetDir, entry.Name)
		if err != nil {
			return hdr, count, err
		}
		switch entry.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return hdr, count, err
			}
			_ = os.Chmod(target, 0o700)
		case tar.TypeReg:
			if info, statErr := os.Lstat(target); statErr == nil && !info.IsDir() && !force {
				return hdr, count, fmt.Errorf("目标文件已存在，未覆盖: %s（确认后可加 --force）", target)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return hdr, count, err
			}
			fileMode := restoredFileMode(entry.Name, entry.FileInfo().Mode())
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, fileMode)
			if err != nil {
				return hdr, count, err
			}
			if _, err := io.Copy(f, tr); err != nil {
				_ = f.Close()
				return hdr, count, err
			}
			if err := f.Close(); err != nil {
				return hdr, count, err
			}
			mode := restoredFileMode(entry.Name, entry.FileInfo().Mode())
			if err := os.Chmod(target, mode); err != nil {
				return hdr, count, err
			}
			count++
		default:
			return hdr, count, fmt.Errorf("拒绝恢复特殊文件类型 %d: %s", entry.Typeflag, entry.Name)
		}
	}
	return hdr, count, nil
}

func isMaskedExportSecretKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if isSensitiveSettingKey(lower) {
		return true
	}
	if strings.HasPrefix(lower, "secret_scan_") {
		return false
	}
	for _, part := range []string{"token", "password", "passwd", "secret", "api_key", "apikey", "private_key", "authorization"} {
		if strings.Contains(lower, part) {
			return true
		}
	}
	return false
}

// BuildMaskedConfigExport 生成可分享的脱敏配置清单。
// 不包含 token、secret.key 原文；settings 中的密钥类字段整体掩码，其他字段做 URL userinfo/日志敏感模式脱敏。
func BuildMaskedConfigExport(dataDir string) (maskedConfigExport, error) {
	dataDir = filepath.Clean(dataDir)
	export := maskedConfigExport{
		Schema:    "shieldwaf-masked-config-export/v1",
		Version:   Version,
		CreatedAt: time.Now().UTC(),
		DataDir:   dataDir,
		Settings:  map[string]string{},
		Excluded:  []string{"token", "secret.key"},
		Notice:    "本文件仅用于诊断和配置审查；不包含管理 token、本机 secret.key 或可还原的联邦密钥。完整恢复需使用加密备份及口令。",
	}

	if raw, err := os.ReadFile(filepath.Join(dataDir, "settings.json")); err == nil {
		var settings map[string]string
		if err := json.Unmarshal(raw, &settings); err != nil {
			export.Settings["_parse_error"] = redactText(err.Error())
		} else {
			for k, v := range settings {
				if isMaskedExportSecretKey(k) {
					export.Settings[k] = redactedValue
					export.MaskedKeys = append(export.MaskedKeys, k)
					continue
				}
				export.Settings[k] = redactText(redactURLUserInfo(v))
			}
		}
		sort.Strings(export.MaskedKeys)
	}

	entries, err := os.ReadDir(dataDir)
	if err != nil && !os.IsNotExist(err) {
		return export, err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == "token" || name == "secret.key" {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		export.StateFiles = append(export.StateFiles, backupFileMeta{
			Name: name,
			Size: info.Size(),
			Mode: int64(info.Mode().Perm()),
		})
	}
	sort.Slice(export.StateFiles, func(i, j int) bool { return export.StateFiles[i].Name < export.StateFiles[j].Name })
	return export, nil
}

func WriteMaskedConfigExport(dataDir, outPath string) (maskedConfigExport, error) {
	export, err := BuildMaskedConfigExport(dataDir)
	if err != nil {
		return export, err
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return export, err
	}
	b, err := json.MarshalIndent(export, "", "  ")
	if err != nil {
		return export, err
	}
	if err := os.WriteFile(outPath, append(b, '\n'), 0o600); err != nil {
		return export, err
	}
	_ = os.Chmod(outPath, 0o600)
	return export, nil
}

func cliFlagValue(args []string, name string) string {
	prefix := name + "="
	for i := 0; i < len(args); i++ {
		if args[i] == name && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(args[i], prefix) {
			return strings.TrimPrefix(args[i], prefix)
		}
	}
	return ""
}

func cliFlagBool(args []string, name string) bool {
	for _, arg := range args {
		if arg == name || arg == name+"=true" {
			return true
		}
	}
	return false
}

func cmdBackupCreate(args []string) int {
	cfg := LoadConfig()
	dataDir := cliFlagValue(args, "--data-dir")
	if dataDir == "" {
		dataDir = cfg.DataDir
	}
	outPath := cliFlagValue(args, "--out")
	passEnv := cliFlagValue(args, "--passphrase-env")
	if passEnv == "" {
		passEnv = "SHIELDWAF_BACKUP_PASSPHRASE"
	}
	passphrase := os.Getenv(passEnv)
	hdr, err := CreateEncryptedBackup(dataDir, outPath, passphrase)
	if err != nil {
		fmt.Fprintln(os.Stderr, "备份失败:", err)
		return 1
	}
	fmt.Printf("encrypted backup created: %s files=%d compressed_bytes=%d\n", outPath, hdr.FileCount, hdr.TotalBytes)
	return 0
}

func cmdBackupRestore(args []string) int {
	cfg := LoadConfig()
	dataDir := cliFlagValue(args, "--data-dir")
	if dataDir == "" {
		dataDir = cfg.DataDir
	}
	archivePath := cliFlagValue(args, "--archive")
	passEnv := cliFlagValue(args, "--passphrase-env")
	if passEnv == "" {
		passEnv = "SHIELDWAF_BACKUP_PASSPHRASE"
	}
	passphrase := os.Getenv(passEnv)
	force := cliFlagBool(args, "--force")
	hdr, count, err := RestoreEncryptedBackup(archivePath, dataDir, passphrase, force)
	if err != nil {
		fmt.Fprintln(os.Stderr, "恢复失败:", err)
		return 1
	}
	fmt.Printf("restored backup: archive=%s files=%d backup_created=%s\n", archivePath, count, hdr.CreatedAt.Format(time.RFC3339))
	return 0
}

func cmdBackupExportMasked(args []string) int {
	cfg := LoadConfig()
	dataDir := cliFlagValue(args, "--data-dir")
	if dataDir == "" {
		dataDir = cfg.DataDir
	}
	outPath := cliFlagValue(args, "--out")
	if outPath == "" {
		outPath = filepath.Join(dataDir, maskedExportName)
	}
	export, err := WriteMaskedConfigExport(dataDir, outPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "脱敏导出失败:", err)
		return 1
	}
	fmt.Printf("masked config export created: %s settings=%d state_files=%d\n", outPath, len(export.Settings), len(export.StateFiles))
	return 0
}
