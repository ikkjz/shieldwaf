package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func setUploadSecuritySettings(t *testing.T, st *Store, enabled, action string) {
	t.Helper()
	for k, v := range map[string]string{
		uploadSecurityEnabledSetting:     enabled,
		uploadSecurityActionSetting:      action,
		uploadSecurityExtSetting:         defaultUploadSecurityExts,
		uploadSecurityDoubleExtSetting:   "1",
		uploadSecurityMagicSetting:       "1",
		uploadSecurityContentTypeSetting: "1",
	} {
		if err := st.SetSetting(k, v); err != nil {
			t.Fatalf("SetSetting(%s): %v", k, err)
		}
	}
}

func uploadFileEntry(t *testing.T, field, filename, contentType string, content []byte) BodyFieldEntry {
	t.Helper()
	return BodyFieldEntry{
		Name:          field,
		File:          true,
		FileName:      filename,
		ContentType:   contentType,
		ContentPrefix: content,
	}
}

func uploadMultipartBody(t *testing.T, field, filename, contentType string, content []byte) (string, map[string]string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	header := make(map[string][]string)
	header["Content-Disposition"] = []string{fmt.Sprintf(`form-data; name="%s"; filename="%s"`, field, filename)}
	if contentType != "" {
		header["Content-Type"] = []string{contentType}
	}
	part, err := mw.CreatePart(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	formContentType := mw.FormDataContentType()
	return buf.String(), map[string]string{"content-type": formContentType}
}

func TestUploadSecurityFilenameAndContentTypeRules(t *testing.T) {
	st := testStore(t)
	setUploadSecuritySettings(t, st, "1", "observe")

	tests := []struct {
		name     string
		filename string
		ct       string
		content  []byte
		want     string
	}{
		{"dangerous extension", "shell.php", "application/octet-stream", []byte("binary"), "UPLOAD-DANGEROUS-EXT"},
		{"double extension", "shell.php.jpg", "image/jpeg", []byte{0xff, 0xd8, 0xff}, "UPLOAD-DOUBLE-EXTENSION"},
		{"path traversal", "../shell.php", "application/octet-stream", []byte("x"), "UPLOAD-PATH-TRAVERSAL"},
		{"risky content type", "avatar.png", "application/x-httpd-php", []byte("x"), "UPLOAD-CONTENT-TYPE-RISK"},
		{"magic mismatch", "avatar.png", "image/png", []byte("%PDF-1.7"), "UPLOAD-MAGIC-MISMATCH"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			entries := []BodyFieldEntry{uploadFileEntry(t, "file", tc.filename, tc.ct, tc.content)}
			matches := detectUploadSecurity(st, "/api/upload", "10.0.0.1",
				map[string]string{"content-type": "multipart/form-data; boundary=x"}, entries, "multipart", nil)
			if len(matches) == 0 {
				t.Fatalf("应命中 %s", tc.want)
			}
			found := false
			for _, m := range matches {
				if m.RuleID == tc.want {
					found = true
					if strings.Contains(m.Name, tc.filename) {
						t.Fatalf("事件名称不得包含文件名: %+v", m)
					}
					if m.Target != "body:file.filename" {
						t.Fatalf("目标字段应为文件名元信息，实际 %s", m.Target)
					}
				}
			}
			if !found {
				t.Fatalf("未找到规则 %s，实际 %+v", tc.want, matches)
			}
		})
	}
}

func TestUploadSecuritySafeFilesAndOctetStreamMagic(t *testing.T) {
	st := testStore(t)
	setUploadSecuritySettings(t, st, "1", "observe")

	entries := []BodyFieldEntry{
		uploadFileEntry(t, "png", "avatar.png", "image/png", []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}),
		uploadFileEntry(t, "pdf", "doc.pdf", "application/pdf", []byte("%PDF-1.7")),
		uploadFileEntry(t, "binary", "unknown.bin", "application/octet-stream", []byte("%PDF-1.7")),
		uploadFileEntry(t, "archive", "archive.tar.gz", "application/gzip", []byte("not really gzip")),
	}
	if matches := detectUploadSecurity(st, "/api/upload", "10.0.0.1",
		map[string]string{"content-type": "multipart/form-data; boundary=x"}, entries, "multipart", nil); len(matches) != 0 {
		t.Fatalf("合法文件不应命中，实际 %+v", matches)
	}
}

func TestUploadSecurityDisabledAndFieldExemption(t *testing.T) {
	st := testStore(t)
	setUploadSecuritySettings(t, st, "0", "observe")
	entries := []BodyFieldEntry{uploadFileEntry(t, "file", "shell.php", "application/octet-stream", []byte("x"))}
	if matches := detectUploadSecurity(st, "/api/upload", "10.0.0.1",
		map[string]string{"content-type": "multipart/form-data; boundary=x"}, entries, "multipart", nil); len(matches) != 0 {
		t.Fatalf("默认关闭时不应检测，实际 %+v", matches)
	}

	setUploadSecuritySettings(t, st, "1", "observe")
	if _, err := st.AddFieldWhitelist("multipart", "/api/upload", "file.filename", "UPLOAD-DANGEROUS-EXT", `^shell\.php$`, "测试文件名豁免"); err != nil {
		t.Fatal(err)
	}
	matches := detectUploadSecurity(st, "/api/upload", "10.0.0.1",
		map[string]string{"content-type": "multipart/form-data; boundary=x"}, entries, "multipart", nil)
	if len(matches) != 0 {
		t.Fatalf("字段豁免应跳过，实际 %+v", matches)
	}
	whitelist := st.Whitelist()
	if len(whitelist) != 1 || whitelist[0].HitCount != 1 {
		t.Fatalf("应记录一次豁免命中，实际 %+v", whitelist)
	}
}

func TestUploadSecurityParserExposesMagicPrefix(t *testing.T) {
	st := testStore(t)
	setUploadSecuritySettings(t, st, "1", "observe")
	body, headers := uploadMultipartBody(t, "file", "avatar.png", "image/png", []byte("%PDF-1.7"))
	entries, kind := parseBodyFieldEntries(headers, []byte(body))
	if kind != "multipart" {
		t.Fatalf("kind=%s", kind)
	}
	var file *BodyFieldEntry
	for i := range entries {
		if entries[i].Name == "file" && entries[i].FileName == "avatar.png" {
			file = &entries[i]
		}
	}
	if file == nil || len(file.ContentPrefix) == 0 || file.ContentType != "image/png" {
		t.Fatalf("文件元信息/魔数未解析: %+v", entries)
	}
	matches := detectUploadSecurity(st, "/api/upload", "10.0.0.1", headers, entries, kind, []byte(body))
	if len(matches) != 1 || matches[0].RuleID != "UPLOAD-MAGIC-MISMATCH" {
		t.Fatalf("应命中魔数不一致，实际 %+v", matches)
	}
}

func TestUploadSecurityEngineObserveAndBlock(t *testing.T) {
	st := testStore(t)
	st.compiled = nil
	setUploadSecuritySettings(t, st, "1", "observe")
	body, headers := uploadMultipartBody(t, "file", "shell.php", "application/octet-stream", []byte("x"))

	v := Simulate(st, "POST", "/api/upload", body, headers, "10.0.0.1")
	if v.Action != "log" || v.RuleID != "UPLOAD-DANGEROUS-EXT" {
		t.Fatalf("observe 应产生日志裁决，实际 %+v", v)
	}
	if strings.Contains(fmt.Sprint(v.Matches), "shell.php") {
		t.Fatalf("事件不得包含原始文件名: %+v", v)
	}

	setUploadSecuritySettings(t, st, "1", "block")
	v = Simulate(st, "POST", "/api/upload", body, headers, "10.0.0.1")
	if v.Action != "block" || v.RuleID != "UPLOAD-DANGEROUS-EXT" {
		t.Fatalf("block 应拦截，实际 %+v", v)
	}
}

func TestUploadSecurityAdminSettingsValidation(t *testing.T) {
	s := newAdminAuthTestServer(t)
	post := func(payload map[string]any) *httptest.ResponseRecorder {
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewReader(body))
		req.Header.Set("X-Waf-Token", "old-token")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.adminHandler().ServeHTTP(w, req)
		return w
	}

	if w := post(map[string]any{uploadSecurityActionSetting: "redact"}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法 action 应 400，实际 %d", w.Code)
	}
	if w := post(map[string]any{uploadSecurityExtSetting: "php,bad/ext"}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法扩展名应 400，实际 %d", w.Code)
	}
	if w := post(map[string]any{uploadSecurityDoubleExtSetting: "yes"}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法开关应 400，实际 %d", w.Code)
	}
	if w := post(map[string]any{
		uploadSecurityEnabledSetting:     "1",
		uploadSecurityActionSetting:      "block",
		uploadSecurityExtSetting:         "php,exe",
		uploadSecurityDoubleExtSetting:   "1",
		uploadSecurityMagicSetting:       "1",
		uploadSecurityContentTypeSetting: "0",
	}); w.Code != http.StatusOK {
		t.Fatalf("合法配置应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if got := s.store.Setting(uploadSecurityExtSetting); got != "php,exe" {
		t.Fatalf("扩展名配置未持久化: %q", got)
	}
}
