package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"strconv"
	"strings"
)

const (
	uploadArchiveEnabledSetting         = "upload_archive_enabled"
	uploadArchivePathCheckSetting       = "upload_archive_path_check"
	uploadArchiveExtCheckSetting        = "upload_archive_ext_check"
	uploadArchiveBombCheckSetting       = "upload_archive_bomb_check"
	uploadArchiveMaxBytesSetting        = "upload_archive_max_bytes"
	uploadArchiveMaxEntriesSetting      = "upload_archive_max_entries"
	uploadArchiveMaxUncompressedSetting = "upload_archive_max_uncompressed_bytes"
	uploadArchiveMaxRatioSetting        = "upload_archive_max_ratio"
	defaultUploadArchiveMaxBytes        = int64(12 << 20)
	defaultUploadArchiveMaxEntries      = int64(2000)
	defaultUploadArchiveMaxUncompressed = int64(100 << 20)
	defaultUploadArchiveMaxRatio        = int64(100)
	maxUploadArchiveParseBytes          = int64(64 << 20)
	maxUploadArchiveUncompressedBytes   = int64(512 << 20)
	maxUploadArchiveEntries             = int64(100000)
	maxUploadArchiveRatio               = int64(10000)
)

type uploadArchivePart struct {
	Name        string
	FileName    string
	ContentType string
	Content     []byte
	Truncated   bool
}

func uploadArchiveEnabled(st *Store) bool {
	return uploadSecurityEnabled(st) && st.SettingBool(uploadArchiveEnabledSetting, false)
}

func uploadArchiveBool(st *Store, key string, fallback bool) bool {
	if st == nil {
		return fallback
	}
	return st.SettingBool(key, fallback)
}

func uploadArchiveInt64(st *Store, key string, fallback, max int64) int64 {
	if st == nil {
		return fallback
	}
	raw := strings.TrimSpace(st.Setting(key))
	if raw == "" {
		return fallback
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 || n > max {
		return fallback
	}
	return n
}

func isUploadArchiveFileName(fileName string) bool {
	name := strings.ToLower(strings.TrimSpace(fileName))
	return strings.HasSuffix(name, ".zip") ||
		strings.HasSuffix(name, ".tar") ||
		strings.HasSuffix(name, ".tgz") ||
		strings.HasSuffix(name, ".tar.gz") ||
		strings.HasSuffix(name, ".gz") ||
		strings.HasSuffix(name, ".rar") ||
		strings.HasSuffix(name, ".7z")
}

func isUploadArchiveContentType(contentType string) bool {
	mediaType := uploadDeclaredMediaType(contentType)
	return strings.Contains(mediaType, "zip") ||
		strings.Contains(mediaType, "tar") ||
		strings.Contains(mediaType, "gzip") ||
		strings.Contains(mediaType, "x-rar") ||
		strings.Contains(mediaType, "7z")
}

func isUploadArchiveMagic(prefix []byte) bool {
	return bytes.HasPrefix(prefix, []byte("PK\x03\x04")) ||
		bytes.HasPrefix(prefix, []byte{0x1f, 0x8b}) ||
		bytes.HasPrefix(prefix, []byte("Rar!\x1a\x07")) ||
		bytes.HasPrefix(prefix, []byte("7z\xbc\xaf\x27\x1c"))
}

func isUploadArchiveCandidate(fileName, contentType string, prefix []byte) bool {
	return isUploadArchiveFileName(fileName) ||
		isUploadArchiveContentType(contentType) ||
		isUploadArchiveMagic(prefix)
}

func uploadArchiveCandidateEntries(entries []BodyFieldEntry) bool {
	for _, entry := range entries {
		if entry.File && isUploadArchiveCandidate(entry.FileName, entry.ContentType, entry.ContentPrefix) {
			return true
		}
	}
	return false
}

func parseUploadArchiveParts(headers map[string]string, body []byte, maxBytes int64) ([]uploadArchivePart, error) {
	contentType := strings.TrimSpace(headers["content-type"])
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.HasPrefix(strings.ToLower(mediaType), "multipart/") || params["boundary"] == "" {
		return nil, nil
	}
	reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	parts := make([]uploadArchivePart, 0)
	for {
		part, err := reader.NextPart()
		if err != nil {
			break
		}
		name := part.FormName()
		fileName := part.FileName()
		partContentType := part.Header.Get("Content-Type")
		data, readErr := io.ReadAll(io.LimitReader(part, maxBytes+1))
		_ = part.Close()
		if readErr != nil {
			return parts, readErr
		}
		truncated := int64(len(data)) > maxBytes
		if truncated {
			data = data[:maxBytes]
		}
		if fileName != "" {
			parts = append(parts, uploadArchivePart{
				Name:        name,
				FileName:    fileName,
				ContentType: partContentType,
				Content:     data,
				Truncated:   truncated,
			})
		}
	}
	return parts, nil
}

func addUploadArchiveMatch(matches *[]Match, seen map[string]bool, st *Store, path, ip, field, ruleID, ruleName, action, target string, exemptValues map[string][]string) {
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
		Target:   target,
	})
}

func checkUploadArchiveEntryName(st *Store, matches *[]Match, seen map[string]bool, path, ip, field, action, fileName string, dangerous map[string]bool, checkPath, checkExt bool, exemptValues map[string][]string) {
	if checkPath && uploadHasPathTraversal(fileName) {
		addUploadArchiveMatch(matches, seen, st, path, ip, field, "UPLOAD-ARCHIVE-PATH-TRAVERSAL",
			"压缩包条目包含路径穿越", action, "body:"+field+".archive", exemptValues)
	}
	if checkExt {
		if uploadHasDangerousExt(fileName, dangerous) {
			addUploadArchiveMatch(matches, seen, st, path, ip, field, "UPLOAD-ARCHIVE-DANGEROUS-EXT",
				"压缩包条目包含可执行/脚本扩展名", action, "body:"+field+".archive", exemptValues)
		}
		if uploadHasDoubleExtension(fileName, dangerous) {
			addUploadArchiveMatch(matches, seen, st, path, ip, field, "UPLOAD-ARCHIVE-DOUBLE-EXTENSION",
				"压缩包条目包含双扩展名伪装", action, "body:"+field+".archive", exemptValues)
		}
	}
}

func detectUploadArchives(st *Store, path, ip string, headers map[string]string, body []byte, entries []BodyFieldEntry) []Match {
	if !uploadArchiveEnabled(st) || len(body) == 0 || !uploadArchiveCandidateEntries(entries) {
		return nil
	}

	action := uploadSecurityAction(st)
	checkPath := uploadArchiveBool(st, uploadArchivePathCheckSetting, true)
	checkExt := uploadArchiveBool(st, uploadArchiveExtCheckSetting, true)
	checkBomb := uploadArchiveBool(st, uploadArchiveBombCheckSetting, true)
	maxBytes := uploadArchiveInt64(st, uploadArchiveMaxBytesSetting, defaultUploadArchiveMaxBytes, maxUploadArchiveParseBytes)
	maxEntries := uploadArchiveInt64(st, uploadArchiveMaxEntriesSetting, defaultUploadArchiveMaxEntries, maxUploadArchiveEntries)
	maxUncompressed := uploadArchiveInt64(st, uploadArchiveMaxUncompressedSetting, defaultUploadArchiveMaxUncompressed, maxUploadArchiveUncompressedBytes)
	maxRatio := uploadArchiveInt64(st, uploadArchiveMaxRatioSetting, defaultUploadArchiveMaxRatio, maxUploadArchiveRatio)
	dangerous := uploadDangerousExtSet(st)

	parts, err := parseUploadArchiveParts(headers, body, maxBytes)
	if err != nil || len(parts) == 0 {
		return nil
	}

	var matches []Match
	seen := map[string]bool{}
	for _, part := range parts {
		if !isUploadArchiveCandidate(part.FileName, part.ContentType, part.Content[:minInt(512, len(part.Content))]) {
			continue
		}
		field := part.Name
		if strings.HasSuffix(field, ".filename") {
			field = strings.TrimSuffix(field, ".filename")
		}
		exemptValues := map[string][]string{
			field:                   {part.FileName},
			field + ".filename":     {part.FileName},
			field + ".content_type": {part.ContentType},
			field + ".archive":      {part.FileName},
		}
		target := "body:" + field + ".archive"

		if part.Truncated {
			addUploadArchiveMatch(&matches, seen, st, path, ip, field, "UPLOAD-ARCHIVE-SIZE-LIMIT",
				"压缩包超过本地解析大小上限", action, target, exemptValues)
			continue
		}

		// ZIP 中央目录解析；损坏或非 ZIP 内容不猜测、不告警。
		if bytes.HasPrefix(part.Content, []byte("PK\x03\x04")) {
			zr, err := zip.NewReader(bytes.NewReader(part.Content), int64(len(part.Content)))
			if err == nil {
				if checkBomb && int64(len(zr.File)) > maxEntries {
					addUploadArchiveMatch(&matches, seen, st, path, ip, field, "UPLOAD-ARCHIVE-ENTRY-LIMIT",
						"压缩包条目数超过上限", action, target, exemptValues)
				}
				var uncompressed int64
				var compressed int64
				for _, entry := range zr.File {
					uncompressed += int64(entry.UncompressedSize64)
					compressed += int64(entry.CompressedSize64)
					checkUploadArchiveEntryName(st, &matches, seen, path, ip, field, action, entry.Name,
						dangerous, checkPath, checkExt, exemptValues)
				}
				if checkBomb {
					if uncompressed > maxUncompressed {
						addUploadArchiveMatch(&matches, seen, st, path, ip, field, "UPLOAD-ARCHIVE-UNCOMPRESSED-LIMIT",
							"压缩包解压后体积超过上限", action, target, exemptValues)
					}
					if compressed > 0 && uncompressed > maxRatio*compressed {
						addUploadArchiveMatch(&matches, seen, st, path, ip, field, "UPLOAD-ARCHIVE-RATIO",
							"压缩包压缩比异常，疑似解压炸弹", action, target, exemptValues)
					}
				}
			}
			continue
		}

		// gzip 单文件或 tar.gz/tgz。
		if bytes.HasPrefix(part.Content, []byte{0x1f, 0x8b}) {
			gz, err := gzip.NewReader(bytes.NewReader(part.Content))
			if err != nil {
				continue
			}
			isTar := isUploadArchiveFileName(part.FileName) &&
				(strings.HasSuffix(strings.ToLower(part.FileName), ".tar.gz") ||
					strings.HasSuffix(strings.ToLower(part.FileName), ".tgz") ||
					strings.Contains(uploadDeclaredMediaType(part.ContentType), "tar"))
			if isTar {
				tr := tar.NewReader(gz)
				var entryCount int64
				var uncompressed int64
				for {
					hdr, err := tr.Next()
					if err != nil {
						break
					}
					entryCount++
					uncompressed += hdr.Size
					checkUploadArchiveEntryName(st, &matches, seen, path, ip, field, action, hdr.Name,
						dangerous, checkPath, checkExt, exemptValues)
				}
				if checkBomb {
					if entryCount > maxEntries {
						addUploadArchiveMatch(&matches, seen, st, path, ip, field, "UPLOAD-ARCHIVE-ENTRY-LIMIT",
							"压缩包条目数超过上限", action, target, exemptValues)
					}
					if uncompressed > maxUncompressed {
						addUploadArchiveMatch(&matches, seen, st, path, ip, field, "UPLOAD-ARCHIVE-UNCOMPRESSED-LIMIT",
							"压缩包解压后体积超过上限", action, target, exemptValues)
					}
					if compressedSize := int64(len(part.Content)); compressedSize > 0 && uncompressed > maxRatio*compressedSize {
						addUploadArchiveMatch(&matches, seen, st, path, ip, field, "UPLOAD-ARCHIVE-RATIO",
							"压缩包压缩比异常，疑似解压炸弹", action, target, exemptValues)
					}
				}
			} else if checkBomb {
				n, _ := io.CopyN(io.Discard, gz, maxUncompressed+1)
				if n > maxUncompressed {
					addUploadArchiveMatch(&matches, seen, st, path, ip, field, "UPLOAD-ARCHIVE-UNCOMPRESSED-LIMIT",
						"gzip 解压后体积超过上限", action, target, exemptValues)
				}
				if compressedSize := int64(len(part.Content)); compressedSize > 0 && n > maxRatio*compressedSize {
					addUploadArchiveMatch(&matches, seen, st, path, ip, field, "UPLOAD-ARCHIVE-RATIO",
						"gzip 压缩比异常，疑似解压炸弹", action, target, exemptValues)
				}
			}
			_ = gz.Close()
			continue
		}

		// RAR（RAR4 / RAR5）目录解析：只读头部，不解压内容。
		if bytes.HasPrefix(part.Content, []byte("Rar!\x1a\x07")) {
			if entries, encrypted, err := scanRarEntries(part.Content); err == nil {
				applyUploadArchiveEntries(st, &matches, seen, path, ip, field, action, target, exemptValues,
					entries, int64(len(part.Content)), encrypted, checkPath, checkExt, checkBomb,
					maxEntries, maxUncompressed, maxRatio, dangerous)
			}
			continue
		}

		// 7z 目录解析（bodgit/sevenzip）；头部加密时只能做 AES 标识启发式判断。
		if bytes.HasPrefix(part.Content, []byte("7z\xbc\xaf\x27\x1c")) {
			if entries, encrypted, err := scan7zEntries(part.Content); err == nil {
				applyUploadArchiveEntries(st, &matches, seen, path, ip, field, action, target, exemptValues,
					entries, int64(len(part.Content)), encrypted, checkPath, checkExt, checkBomb,
					maxEntries, maxUncompressed, maxRatio, dangerous)
			}
			continue
		}

		// 普通 TAR。
		if isUploadArchiveFileName(part.FileName) && strings.HasSuffix(strings.ToLower(part.FileName), ".tar") ||
			strings.Contains(uploadDeclaredMediaType(part.ContentType), "tar") {
			tr := tar.NewReader(bytes.NewReader(part.Content))
			var entryCount int64
			var uncompressed int64
			for {
				hdr, err := tr.Next()
				if err != nil {
					break
				}
				entryCount++
				uncompressed += hdr.Size
				checkUploadArchiveEntryName(st, &matches, seen, path, ip, field, action, hdr.Name,
					dangerous, checkPath, checkExt, exemptValues)
			}
			if checkBomb {
				if entryCount > maxEntries {
					addUploadArchiveMatch(&matches, seen, st, path, ip, field, "UPLOAD-ARCHIVE-ENTRY-LIMIT",
						"压缩包条目数超过上限", action, target, exemptValues)
				}
				if uncompressed > maxUncompressed {
					addUploadArchiveMatch(&matches, seen, st, path, ip, field, "UPLOAD-ARCHIVE-UNCOMPRESSED-LIMIT",
						"压缩包解压后体积超过上限", action, target, exemptValues)
				}
			}
		}
	}
	return matches
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
