package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	secretKeyFileName  = "secret.key"
	secretCipherPrefix = "enc:v1:"
	secretMask         = "********"
)

var sensitiveSettingKeys = []string{
	"federation_token",
	"ai_api_key",
	"support_license",
	"cluster_token",
}

func isSensitiveSettingKey(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	for _, wanted := range sensitiveSettingKeys {
		if key == wanted {
			return true
		}
	}
	return false
}

func secretKeyPath(cfg Config) string {
	return filepath.Join(cfg.DataDir, secretKeyFileName)
}

// loadOrCreateSecretKey 读取或创建本地 AES-GCM 密钥。密钥文件仅用于本机静态配置加密，
// 权限强制 0600；备份恢复时必须与 settings.json 一起迁移。
func (s *Store) loadOrCreateSecretKey() ([]byte, error) {
	if s.secretKeyLoaded {
		return s.secretKey, nil
	}
	s.secretKeyLoaded = true
	path := secretKeyPath(s.cfg)
	if data, err := os.ReadFile(path); err == nil {
		if len(data) != 32 {
			return nil, fmt.Errorf("secret.key 长度必须为 32 字节，当前 %d", len(data))
		}
		s.secretKey = data
		return data, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	s.secretKey = key
	return key, nil
}

func encryptSecretValue(plain string, key []byte) (string, error) {
	if plain == "" || strings.HasPrefix(plain, secretCipherPrefix) {
		return plain, nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nil, nonce, []byte(plain), nil)
	return secretCipherPrefix + base64.StdEncoding.EncodeToString(nonce) + "." + base64.StdEncoding.EncodeToString(ciphertext), nil
}

func decryptSecretValue(encoded string, key []byte) (string, error) {
	if !strings.HasPrefix(encoded, secretCipherPrefix) {
		return encoded, nil
	}
	body := strings.TrimPrefix(encoded, secretCipherPrefix)
	parts := strings.SplitN(body, ".", 2)
	if len(parts) != 2 {
		return "", errors.New("密文格式错误")
	}
	nonce, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		return "", err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func (s *Store) encryptSettingsForDisk(values map[string]string) map[string]string {
	out := make(map[string]string, len(values))
	key, keyErr := s.loadOrCreateSecretKey()
	for k, v := range values {
		if isSensitiveSettingKey(k) && v != "" && !strings.HasPrefix(v, secretCipherPrefix) && keyErr == nil {
			if enc, err := encryptSecretValue(v, key); err == nil {
				v = enc
			}
		}
		out[k] = v
	}
	return out
}

func (s *Store) decryptSettingsFromDisk(saved map[string]string) map[string]string {
	out := make(map[string]string, len(saved))
	key, keyErr := s.loadOrCreateSecretKey()
	for k, v := range saved {
		if isSensitiveSettingKey(k) && strings.HasPrefix(v, secretCipherPrefix) && keyErr == nil {
			if plain, err := decryptSecretValue(v, key); err == nil {
				v = plain
			}
		}
		out[k] = v
	}
	return out
}

// PublicSettings 返回管理 API/面板使用的设置副本；敏感字段只返回占位符。
func (s *Store) PublicSettings() map[string]string {
	values := s.AllSettings()
	for k, v := range values {
		if isSensitiveSettingKey(k) {
			if v != "" {
				values[k] = secretMask
			} else {
				values[k] = ""
			}
		}
		if k == "federation_peers" {
			values[k] = redactText(redactURLUserInfo(v))
		}
	}
	return values
}
