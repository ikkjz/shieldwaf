package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func setUploadArchiveSettings(t *testing.T, st *Store, enabled string, extra map[string]string) {
	t.Helper()
	values := map[string]string{
		uploadArchiveEnabledSetting:         enabled,
		uploadArchivePathCheckSetting:       "1",
		uploadArchiveExtCheckSetting:        "1",
		uploadArchiveBombCheckSetting:       "1",
		uploadArchiveMaxBytesSetting:        "12000000",
		uploadArchiveMaxEntriesSetting:      "2000",
		uploadArchiveMaxUncompressedSetting: "100000000",
		uploadArchiveMaxRatioSetting:        "100",
	}
	for k, v := range extra {
		values[k] = v
	}
	for k, v := range values {
		if err := st.SetSetting(k, v); err != nil {
			t.Fatalf("SetSetting(%s): %v", k, err)
		}
	}
}

func testZipArchive(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func testTarArchive(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func detectUploadArchiveBody(t *testing.T, st *Store, filename, contentType string, content []byte, body []byte, headers map[string]string) []Match {
	t.Helper()
	if body == nil {
		var raw string
		raw, headers = uploadMultipartBody(t, "file", filename, contentType, content)
		body = []byte(raw)
	}
	entries, kind := parseBodyFieldEntries(headers, body)
	if kind != "multipart" {
		t.Fatalf("kind=%s", kind)
	}
	return detectUploadSecurity(st, "/api/upload", "10.0.0.1", headers, entries, kind, body)
}

func findUploadMatch(t *testing.T, matches []Match, ruleID string) *Match {
	t.Helper()
	for i := range matches {
		if matches[i].RuleID == ruleID {
			return &matches[i]
		}
	}
	t.Fatalf("未找到 %s，实际 %+v", ruleID, matches)
	return nil
}

func TestUploadArchiveZipEntryDetection(t *testing.T) {
	st := testStore(t)
	setUploadSecuritySettings(t, st, "1", "observe")
	setUploadArchiveSettings(t, st, "1", nil)

	archive := testZipArchive(t, map[string][]byte{
		"shell.php": []byte("<?php echo 1;"),
	})
	matches := detectUploadArchiveBody(t, st, "evil.zip", "application/zip", archive, nil, nil)
	m := findUploadMatch(t, matches, "UPLOAD-ARCHIVE-DANGEROUS-EXT")
	if m.Target != "body:file.archive" {
		t.Fatalf("archive target 错误: %s", m.Target)
	}
	if strings.Contains(m.Name, "evil.zip") {
		t.Fatalf("事件名称不得包含文件名: %+v", m)
	}
}

func TestUploadArchiveTarPathTraversal(t *testing.T) {
	st := testStore(t)
	setUploadSecuritySettings(t, st, "1", "observe")
	setUploadArchiveSettings(t, st, "1", nil)

	archive := testTarArchive(t, "../shell.php", []byte("x"))
	matches := detectUploadArchiveBody(t, st, "evil.tar", "application/x-tar", archive, nil, nil)
	findUploadMatch(t, matches, "UPLOAD-ARCHIVE-PATH-TRAVERSAL")
	findUploadMatch(t, matches, "UPLOAD-ARCHIVE-DANGEROUS-EXT")
}

func TestUploadArchiveBombAndEntryLimit(t *testing.T) {
	st := testStore(t)
	setUploadSecuritySettings(t, st, "1", "observe")
	setUploadArchiveSettings(t, st, "1", map[string]string{
		uploadArchiveMaxRatioSetting:   "1",
		uploadArchiveMaxEntriesSetting: "1",
	})

	archive := testZipArchive(t, map[string][]byte{
		"a.txt": bytes.Repeat([]byte("0123456789abcdef"), 8192),
		"b.txt": []byte("small"),
	})
	matches := detectUploadArchiveBody(t, st, "bomb.zip", "application/zip", archive, nil, nil)
	findUploadMatch(t, matches, "UPLOAD-ARCHIVE-RATIO")
	findUploadMatch(t, matches, "UPLOAD-ARCHIVE-ENTRY-LIMIT")
}

func TestUploadArchiveDisabledAndExemption(t *testing.T) {
	st := testStore(t)
	setUploadSecuritySettings(t, st, "1", "observe")
	setUploadArchiveSettings(t, st, "0", nil)

	archive := testZipArchive(t, map[string][]byte{"shell.php": []byte("x")})
	if matches := detectUploadArchiveBody(t, st, "evil.zip", "application/zip", archive, nil, nil); len(matches) != 0 {
		t.Fatalf("压缩包检测关闭时不应命中，实际 %+v", matches)
	}

	setUploadArchiveSettings(t, st, "1", nil)
	if _, err := st.AddFieldWhitelist("multipart", "/api/upload", "file.filename", "UPLOAD-ARCHIVE-DANGEROUS-EXT", `^evil\.zip$`, "压缩包文件名豁免"); err != nil {
		t.Fatal(err)
	}
	matches := detectUploadArchiveBody(t, st, "evil.zip", "application/zip", archive, nil, nil)
	for _, m := range matches {
		if m.RuleID == "UPLOAD-ARCHIVE-DANGEROUS-EXT" {
			t.Fatalf("字段豁免应跳过压缩包危险扩展名，实际 %+v", matches)
		}
	}
	if got := st.Whitelist()[0].HitCount; got != 1 {
		t.Fatalf("应记录一次豁免命中，实际 %d", got)
	}
}

func TestUploadArchiveEngineBlockUsesFullBody(t *testing.T) {
	st := testStore(t)
	st.compiled = nil
	setUploadSecuritySettings(t, st, "1", "block")
	setUploadArchiveSettings(t, st, "1", nil)

	archive := testZipArchive(t, map[string][]byte{"shell.php": []byte("x")})
	body, headers := uploadMultipartBody(t, "file", "evil.zip", "application/zip", archive)
	v := Simulate(st, "POST", "/api/upload", body, headers, "10.0.0.1")
	if v.Action != "block" || v.RuleID != "UPLOAD-ARCHIVE-DANGEROUS-EXT" {
		t.Fatalf("压缩包危险条目应在引擎中拦截，实际 %+v", v)
	}
}

func TestUploadArchiveAdminValidation(t *testing.T) {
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

	if w := post(map[string]any{uploadArchiveEnabledSetting: "yes"}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法开关应 400，实际 %d", w.Code)
	}
	if w := post(map[string]any{uploadArchiveMaxBytesSetting: "0"}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法大小上限应 400，实际 %d", w.Code)
	}
	if w := post(map[string]any{uploadArchiveMaxRatioSetting: "999999"}); w.Code != http.StatusBadRequest {
		t.Fatalf("非法压缩比应 400，实际 %d", w.Code)
	}
	if w := post(map[string]any{
		uploadArchiveEnabledSetting:         "1",
		uploadArchivePathCheckSetting:       "1",
		uploadArchiveExtCheckSetting:        "1",
		uploadArchiveBombCheckSetting:       "1",
		uploadArchiveMaxBytesSetting:        "12000000",
		uploadArchiveMaxEntriesSetting:      "2000",
		uploadArchiveMaxUncompressedSetting: "100000000",
		uploadArchiveMaxRatioSetting:        "100",
	}); w.Code != http.StatusOK {
		t.Fatalf("合法压缩包配置应 200，实际 %d: %s", w.Code, w.Body.String())
	}
}
