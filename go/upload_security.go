package main

import (
	"bytes"
	"fmt"
	"mime"
	"strings"
)

const (
	uploadSecurityEnabledSetting     = "upload_security_enabled"
	uploadSecurityActionSetting      = "upload_security_action"
	uploadSecurityExtSetting         = "upload_security_dangerous_ext"
	uploadSecurityDoubleExtSetting   = "upload_security_double_ext"
	uploadSecurityMagicSetting       = "upload_security_magic_check"
	uploadSecurityContentTypeSetting = "upload_security_content_type"

	defaultUploadSecurityAction = "observe"
	defaultUploadSecurityExts   = "exe,bat,cmd,com,ps1,sh,bash,php,phtml,php3,php4,php5,php7,phar,asp,aspx,cer,asa,jsp,jspx"
)

var uploadRiskyContentTypes = map[string]bool{
	"application/x-httpd-php":        true,
	"application/x-httpd-php-source": true,
	"text/x-php":                     true,
	"application/x-msdownload":       true,
	"application/x-executable":       true,
	"application/x-sh":               true,
	"text/x-shell-script":            true,
}

type uploadMagicSignature struct {
	prefix       []byte
	contentTypes []string
}

var uploadMagicSignatures = []uploadMagicSignature{
	{[]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, []string{"image/png"}},
	{[]byte{0xff, 0xd8, 0xff}, []string{"image/jpeg", "image/jpg"}},
	{[]byte("GIF87a"), []string{"image/gif"}},
	{[]byte("GIF89a"), []string{"image/gif"}},
	{[]byte("%PDF-"), []string{"application/pdf"}},
	{[]byte("PK\x03\x04"), []string{"application/zip"}},
	{[]byte("Rar!\x1a\x07"), []string{"application/vnd.rar", "application/x-rar-compressed"}},
	{[]byte("7z\xbc\xaf\x27\x1c"), []string{"application/x-7z-compressed"}},
	{[]byte{0x7f, 'E', 'L', 'F'}, []string{"application/x-executable", "application/x-elf"}},
}

func uploadSecurityEnabled(st *Store) bool {
	return st != nil && st.SettingBool(uploadSecurityEnabledSetting, false)
}

func uploadSecurityAction(st *Store) string {
	if st == nil {
		return defaultUploadSecurityAction
	}
	action := strings.ToLower(strings.TrimSpace(st.Setting(uploadSecurityActionSetting)))
	if action != "block" {
		return defaultUploadSecurityAction
	}
	return "block"
}

func uploadSecurityBool(st *Store, key string, fallback bool) bool {
	if st == nil {
		return fallback
	}
	return st.SettingBool(key, fallback)
}

func normalizeExt(ext string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(ext)), ".")
}

func validUploadExtensionList(raw string) bool {
	for _, ext := range splitList(raw) {
		ext = normalizeExt(ext)
		if ext == "" || len(ext) > 16 || strings.ContainsAny(ext, `/\ *?:"<>|`) {
			return false
		}
	}
	return true
}

func uploadDangerousExtSet(st *Store) map[string]bool {
	raw := ""
	if st != nil {
		raw = st.Setting(uploadSecurityExtSetting)
	}
	if strings.TrimSpace(raw) == "" {
		raw = defaultUploadSecurityExts
	}
	out := map[string]bool{}
	for _, ext := range splitList(raw) {
		if ext = normalizeExt(ext); ext != "" {
			out[ext] = true
		}
	}
	return out
}

func uploadFileNameForCheck(fileName string) string {
	return strings.TrimRight(strings.TrimSpace(fileName), ". ")
}

func uploadExtensionSegments(fileName string) []string {
	clean := uploadFileNameForCheck(fileName)
	parts := strings.Split(clean, ".")
	segments := make([]string, 0, len(parts)-1)
	for _, part := range parts[1:] {
		segments = append(segments, normalizeExt(part))
	}
	return segments
}

func uploadHasDangerousExt(fileName string, dangerous map[string]bool) bool {
	segments := uploadExtensionSegments(fileName)
	if len(segments) == 0 {
		return false
	}
	return dangerous[segments[len(segments)-1]]
}

func uploadHasDoubleExtension(fileName string, dangerous map[string]bool) bool {
	segments := uploadExtensionSegments(fileName)
	if len(segments) < 2 {
		return false
	}
	// 最后一段是实际扩展名；只要中间段包含可执行/脚本扩展名，就视为双扩展名伪装。
	for _, ext := range segments[:len(segments)-1] {
		if dangerous[ext] {
			return true
		}
	}
	return false
}

func uploadHasPathTraversal(fileName string) bool {
	if fileName == "" {
		return false
	}
	lower := strings.ToLower(fileName)
	return strings.Contains(lower, "../") ||
		strings.Contains(lower, "..\\") ||
		strings.HasPrefix(fileName, "/") ||
		strings.HasPrefix(fileName, "\\") ||
		strings.Contains(fileName, "\x00") ||
		(len(fileName) >= 3 && fileName[1] == ':' && (fileName[2] == '/' || fileName[2] == '\\'))
}

func uploadDeclaredMediaType(contentType string) string {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	}
	return strings.ToLower(mediaType)
}

func uploadMagicMismatch(declaredType string, prefix []byte) bool {
	declaredType = strings.ToLower(strings.TrimSpace(declaredType))
	if declaredType == "" || declaredType == "application/octet-stream" || len(prefix) == 0 {
		return false
	}
	for _, sig := range uploadMagicSignatures {
		if !bytes.HasPrefix(prefix, sig.prefix) {
			continue
		}
		for _, allowed := range sig.contentTypes {
			if allowed == declaredType {
				return false
			}
		}
		return true
	}
	return false
}

func addUploadMatch(matches *[]Match, seen map[string]bool, st *Store, path, ip, field, ruleID, ruleName string, action string, exemptValues map[string][]string) {
	key := field + "|" + ruleID
	if seen[key] {
		return
	}
	if ok, _ := ruleExempt(st.Whitelist(), ruleID, path); ok {
		return
	}
	if ok, hitID := fieldExempt(st.Whitelist(), ruleID, path, nil, exemptValues, "multipart"); ok {
		st.RecordWhitelistHit(hitID, path, ruleID, ip)
		return
	}
	seen[key] = true
	*matches = append(*matches, Match{
		RuleID:   ruleID,
		Name:     fmt.Sprintf("%s（上传字段 %s）", ruleName, field),
		Category: "upload_security",
		Severity: 4,
		Action:   action,
		Target:   "body:" + field + ".filename",
	})
}

// detectUploadSecurity 仅检查 multipart 文件元数据、声明类型和文件头魔数。
// 不解析压缩包条目，不记录文件名或文件内容；字段级豁免可按字段名、文件名或 Content-Type 匹配。
func detectUploadSecurity(st *Store, path, ip string, headers map[string]string, entries []BodyFieldEntry, bodyKind string, body []byte) []Match {
	if !uploadSecurityEnabled(st) || bodyKind != "multipart" || len(entries) == 0 {
		return nil
	}
	mediaType := bodyAttackMediaType(headers)
	if mediaType != "multipart/form-data" && !strings.HasPrefix(mediaType, "multipart/") {
		return nil
	}

	action := uploadSecurityAction(st)
	dangerous := uploadDangerousExtSet(st)
	checkDouble := uploadSecurityBool(st, uploadSecurityDoubleExtSetting, true)
	checkMagic := uploadSecurityBool(st, uploadSecurityMagicSetting, true)
	checkContentType := uploadSecurityBool(st, uploadSecurityContentTypeSetting, true)

	var matches []Match
	seen := map[string]bool{}
	for _, entry := range entries {
		if entry.FileName == "" || !entry.File {
			continue
		}
		field := entry.Name
		if strings.HasSuffix(field, ".filename") {
			field = strings.TrimSuffix(field, ".filename")
		}
		exemptValues := map[string][]string{
			field:                   {entry.FileName},
			field + ".filename":     {entry.FileName},
			field + ".content_type": {entry.ContentType},
		}

		if uploadHasDangerousExt(entry.FileName, dangerous) {
			addUploadMatch(&matches, seen, st, path, ip, field, "UPLOAD-DANGEROUS-EXT",
				"上传可执行/脚本扩展名", action, exemptValues)
		}
		if checkDouble && uploadHasDoubleExtension(entry.FileName, dangerous) {
			addUploadMatch(&matches, seen, st, path, ip, field, "UPLOAD-DOUBLE-EXTENSION",
				"上传双扩展名伪装", action, exemptValues)
		}
		if uploadHasPathTraversal(entry.FileName) {
			addUploadMatch(&matches, seen, st, path, ip, field, "UPLOAD-PATH-TRAVERSAL",
				"上传文件名包含路径穿越", action, exemptValues)
		}
		if checkContentType {
			declared := uploadDeclaredMediaType(entry.ContentType)
			if uploadRiskyContentTypes[declared] {
				addUploadMatch(&matches, seen, st, path, ip, field, "UPLOAD-CONTENT-TYPE-RISK",
					"上传高风险 Content-Type", action, exemptValues)
			}
		}
		if checkMagic && uploadMagicMismatch(entry.ContentType, entry.ContentPrefix) {
			addUploadMatch(&matches, seen, st, path, ip, field, "UPLOAD-MAGIC-MISMATCH",
				"上传声明类型与文件魔数不一致", action, exemptValues)
		}
	}
	matches = append(matches, detectUploadArchives(st, path, ip, headers, body, entries)...)
	return matches
}
