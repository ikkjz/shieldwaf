package main

// v2.33：RAR / 7z 压缩包上传检测测试。
// RAR 样本在测试里手工构造（RAR4 头部结构，见 buildRar4）；7z 样本来自 testdata/archive（来源见同目录 NOTICE.txt）。

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"
)

func rar4Block(htype byte, flags uint16, data []byte) []byte {
	size := 7 + len(data)
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, uint16(0)) // HEAD_CRC 占位
	b.WriteByte(htype)
	_ = binary.Write(&b, binary.LittleEndian, flags)
	_ = binary.Write(&b, binary.LittleEndian, uint16(size))
	b.Write(data)
	raw := b.Bytes()
	crc := uint16(crc32.ChecksumIEEE(raw[2:]) & 0xffff)
	binary.LittleEndian.PutUint16(raw[0:2], crc)
	return raw
}

type rar4File struct {
	Name    string
	UnpSize uint32
	Enc     bool
}

// buildRar4 生成最小 RAR4 压缩包（只有文件头，没有文件数据）：rardecode 只读目录，不解压。
func buildRar4(files []rar4File) []byte {
	var b bytes.Buffer
	b.Write([]byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x00})
	b.Write(rar4Block(0x73, 0, make([]byte, 6))) // 主头：RESERVED1(2) + RESERVED2(4)
	for _, f := range files {
		nameBytes := []byte(f.Name)
		var d bytes.Buffer
		_ = binary.Write(&d, binary.LittleEndian, uint32(0)) // PACK_SIZE（=dataSize=0，无文件数据）
		_ = binary.Write(&d, binary.LittleEndian, f.UnpSize)
		d.WriteByte(3)                                       // HOST_OS unix
		_ = binary.Write(&d, binary.LittleEndian, uint32(0)) // FILE_CRC
		_ = binary.Write(&d, binary.LittleEndian, uint32(0)) // FTIME
		d.WriteByte(29)
		d.WriteByte(0x30) // METHOD store
		_ = binary.Write(&d, binary.LittleEndian, uint16(len(nameBytes)))
		_ = binary.Write(&d, binary.LittleEndian, uint32(0)) // ATTR
		d.Write(nameBytes)
		var flags uint16 = 0x8000 // blockHasData
		if f.Enc {
			flags |= 0x0004 // fileEncrypted
		}
		b.Write(rar4Block(0x74, flags, d.Bytes()))
	}
	return b.Bytes()
}

func readArchiveFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", "archive", name))
	if err != nil {
		t.Fatalf("读取 7z 样本 %s 失败: %v", name, err)
	}
	return data
}

func TestUploadArchiveRarEntries(t *testing.T) {
	st := testStore(t)
	setUploadSecuritySettings(t, st, "1", "observe")
	setUploadArchiveSettings(t, st, "1", nil)

	archive := buildRar4([]rar4File{
		{Name: "shell.php"},
		{Name: `..\..\etc\passwd`},
		{Name: "photo.php.jpg"},
		{Name: "readme.txt"},
	})
	matches := detectUploadArchiveBody(t, st, "upload.rar", "application/x-rar-compressed", archive, nil, nil)
	findUploadMatch(t, matches, "UPLOAD-ARCHIVE-DANGEROUS-EXT")
	findUploadMatch(t, matches, "UPLOAD-ARCHIVE-PATH-TRAVERSAL")
	findUploadMatch(t, matches, "UPLOAD-ARCHIVE-DOUBLE-EXTENSION")
	for _, m := range matches {
		if m.RuleID == uploadArchiveEncryptedRuleID {
			t.Fatalf("未加密 RAR 不应报加密: %+v", m)
		}
	}
}

func TestUploadArchiveRarEncrypted(t *testing.T) {
	st := testStore(t)
	setUploadSecuritySettings(t, st, "1", "observe")
	setUploadArchiveSettings(t, st, "1", nil)

	archive := buildRar4([]rar4File{{Name: "secret.txt", Enc: true}})
	matches := detectUploadArchiveBody(t, st, "secret.rar", "application/x-rar-compressed", archive, nil, nil)
	m := findUploadMatch(t, matches, uploadArchiveEncryptedRuleID)
	if m.Action != "observe" {
		t.Fatalf("应继承上传检测动作 observe: %+v", m)
	}
}

func TestUploadArchiveRarBombLimits(t *testing.T) {
	st := testStore(t)
	setUploadSecuritySettings(t, st, "1", "observe")
	setUploadArchiveSettings(t, st, "1", map[string]string{
		uploadArchiveMaxEntriesSetting:      "2",
		uploadArchiveMaxUncompressedSetting: "1000000",
		uploadArchiveMaxRatioSetting:        "10",
	})

	// 3 个条目 > 条目上限；解压体积 2×600000 > 上限；压缩后只有 ~200 字节 → 压缩比异常
	archive := buildRar4([]rar4File{
		{Name: "a.txt", UnpSize: 600000},
		{Name: "b.txt", UnpSize: 600000},
		{Name: "c.txt", UnpSize: 1},
	})
	matches := detectUploadArchiveBody(t, st, "bomb.rar", "application/x-rar-compressed", archive, nil, nil)
	findUploadMatch(t, matches, "UPLOAD-ARCHIVE-ENTRY-LIMIT")
	findUploadMatch(t, matches, "UPLOAD-ARCHIVE-UNCOMPRESSED-LIMIT")
	findUploadMatch(t, matches, "UPLOAD-ARCHIVE-RATIO")
}

func TestUploadArchive7zNormal(t *testing.T) {
	st := testStore(t)
	setUploadSecuritySettings(t, st, "1", "observe")
	setUploadArchiveSettings(t, st, "1", nil)

	archive := readArchiveFixture(t, "t4.7z")
	entries, encrypted, err := scan7zEntries(archive)
	if err != nil || encrypted {
		t.Fatalf("解析 7z 失败: %v enc=%v", err, encrypted)
	}
	if len(entries) != 2 {
		t.Fatalf("t4.7z 应有 2 个条目: %+v", entries)
	}
	matches := detectUploadArchiveBody(t, st, "normal.7z", "application/x-7z-compressed", archive, nil, nil)
	if len(matches) != 0 {
		t.Fatalf("普通 7z 不应命中: %+v", matches)
	}
}

func TestUploadArchive7zBomb(t *testing.T) {
	st := testStore(t)
	setUploadSecuritySettings(t, st, "1", "observe")
	setUploadArchiveSettings(t, st, "1", map[string]string{
		uploadArchiveMaxUncompressedSetting: "100000",
		uploadArchiveMaxRatioSetting:        "10",
	})

	archive := readArchiveFixture(t, "brotli_frames.7z")
	matches := detectUploadArchiveBody(t, st, "frames.7z", "application/x-7z-compressed", archive, nil, nil)
	findUploadMatch(t, matches, "UPLOAD-ARCHIVE-UNCOMPRESSED-LIMIT")
	findUploadMatch(t, matches, "UPLOAD-ARCHIVE-RATIO")
}

func TestUploadArchive7zEncrypted(t *testing.T) {
	st := testStore(t)
	setUploadSecuritySettings(t, st, "1", "observe")
	setUploadArchiveSettings(t, st, "1", nil)

	archive := readArchiveFixture(t, "aes7z.7z")
	matches := detectUploadArchiveBody(t, st, "locked.7z", "application/x-7z-compressed", archive, nil, nil)
	findUploadMatch(t, matches, uploadArchiveEncryptedRuleID)
}

func TestUploadArchive7zFilenameOnlyDetection(t *testing.T) {
	st := testStore(t)
	setUploadSecuritySettings(t, st, "1", "observe")
	setUploadArchiveSettings(t, st, "1", nil)

	// 只按文件名候选（非魔术头）：.7z 文件名也应进入压缩包检测路径（内容不是 7z 时不猜测、不报）
	matches := detectUploadArchiveBody(t, st, "fake.7z", "application/octet-stream", []byte("not a 7z file at all"), nil, nil)
	if len(matches) != 0 {
		t.Fatalf("损坏 7z 不应命中: %+v", matches)
	}
}
