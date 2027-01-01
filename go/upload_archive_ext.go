package main

// RAR / 7z 压缩包内部条目检测（v2.33）。
//
// 之前只支持 ZIP / TAR / GZIP；这里用两个第三方库补齐 RAR 与 7z：
//   - github.com/nwaples/rardecode/v2  ：RAR4 / RAR5 头部解析（只读目录，不解压内容）
//   - github.com/bodgit/sevenzip       ：7z 目录解析（只列条目，不读取条目内容）
//
// 检测项与 ZIP 一致：路径穿越条目、危险/双扩展名、条目数上限、解压体积上限、压缩比异常，
// 以及「加密压缩包」：RAR 可读 FileHeader.Encrypted；7z 头部被加密时无法列目录，
// 用文件尾部的 AES 编码器标识（06 F1 07 01）作为启发式判断（见 has7zAESMarker 注释）。
// 解析失败（损坏、加密头、不支持的格式）时不猜测、不告警，与既有 ZIP 逻辑保持一致。

import (
	"bytes"
	"errors"
	"io"

	"github.com/bodgit/sevenzip"
	"github.com/nwaples/rardecode/v2"
)

const (
	uploadArchiveEncryptedRuleID = "UPLOAD-ARCHIVE-ENCRYPTED"
	// 只读目录时的条目数上限，防止异常压缩包消耗 CPU/内存；超过后停止枚举但仍按已读条目判定。
	maxUploadArchiveScanEntries = 50000
	// 7z 头部通常位于压缩包尾部；AES 标识只在最后这段范围内查找。
	sevenZipAESMarkerScanWindow = 256 * 1024
)

// uploadArchiveEntry 是从压缩包目录读出的单个条目的最小元数据（不读取条目内容）。
type uploadArchiveEntry struct {
	Name string
	Size int64
}

// scanRarEntries 读 RAR 目录。返回条目、是否有加密条目、错误。
func scanRarEntries(data []byte) ([]uploadArchiveEntry, bool, error) {
	rd, err := rardecode.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, false, err
	}
	entries := make([]uploadArchiveEntry, 0, 8)
	encrypted := false
	for len(entries) < maxUploadArchiveScanEntries {
		hdr, err := rd.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			// 目录已读到一半（头部损坏等）：保留已读到的条目，按已有条目判定。
			break
		}
		if hdr.Encrypted || hdr.HeaderEncrypted {
			encrypted = true
		}
		if hdr.IsDir {
			continue
		}
		entries = append(entries, uploadArchiveEntry{Name: hdr.Name, Size: hdr.UnPackedSize})
	}
	return entries, encrypted, nil
}

// scan7zEntries 读 7z 目录。第二个返回值表示「疑似加密」（无法解析且检测到 AES 标识）。
func scan7zEntries(data []byte) ([]uploadArchiveEntry, bool, error) {
	zr, err := sevenzip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		// 头部加密的 7z 无法列目录；用 AES 编码器标识做启发式判断，不作为确定性证据。
		if has7zAESMarker(data) {
			return nil, true, nil
		}
		return nil, false, err
	}
	entries := make([]uploadArchiveEntry, 0, len(zr.File))
	for _, f := range zr.File {
		if len(entries) >= maxUploadArchiveScanEntries {
			break
		}
		if f.Mode().IsDir() {
			continue
		}
		entries = append(entries, uploadArchiveEntry{Name: f.Name, Size: int64(f.UncompressedSize)})
	}
	return entries, false, nil
}

// has7zAESMarker 在 7z 文件尾部查找 AES 编码器方法 ID（06 F1 07 01）。
// 7z 头部默认放在文件末尾；只有头部加密时读者无法直接看到条目，因此用这个启发式提示「疑似加密」。
// 未匹配也不能证明未加密（例如数据加密但头部明文的情况由 NewReader + 条目 Open 才能确定，
// 这里不做解压，避免成本）。该方法只用于助记事件，不单独作为封禁依据以外的判定。
func has7zAESMarker(data []byte) bool {
	marker := []byte{0x06, 0xf1, 0x07, 0x01}
	start := 0
	if len(data) > sevenZipAESMarkerScanWindow {
		start = len(data) - sevenZipAESMarkerScanWindow
	}
	return bytes.Contains(data[start:], marker)
}

// applyUploadArchiveEntries 把读到的条目套用与 ZIP/TAR 相同的检测规则。
func applyUploadArchiveEntries(st *Store, matches *[]Match, seen map[string]bool, path, ip, field, action, target string,
	exemptValues map[string][]string, entries []uploadArchiveEntry, compressedSize int64, encrypted bool,
	checkPath, checkExt, checkBomb bool, maxEntries, maxUncompressed, maxRatio int64, dangerous map[string]bool) {
	if encrypted {
		addUploadArchiveMatch(matches, seen, st, path, ip, field, uploadArchiveEncryptedRuleID,
			"压缩包使用加密（无法检查内部条目）", action, target, exemptValues)
	}
	if len(entries) == 0 {
		return
	}
	if checkBomb && int64(len(entries)) > maxEntries {
		addUploadArchiveMatch(matches, seen, st, path, ip, field, "UPLOAD-ARCHIVE-ENTRY-LIMIT",
			"压缩包条目数超过上限", action, target, exemptValues)
	}
	var uncompressed int64
	for _, entry := range entries {
		uncompressed += entry.Size
		checkUploadArchiveEntryName(st, matches, seen, path, ip, field, action, entry.Name,
			dangerous, checkPath, checkExt, exemptValues)
	}
	if checkBomb {
		if uncompressed > maxUncompressed {
			addUploadArchiveMatch(matches, seen, st, path, ip, field, "UPLOAD-ARCHIVE-UNCOMPRESSED-LIMIT",
				"压缩包解压后体积超过上限", action, target, exemptValues)
		}
		if compressedSize > 0 && uncompressed > maxRatio*compressedSize {
			addUploadArchiveMatch(matches, seen, st, path, ip, field, "UPLOAD-ARCHIVE-RATIO",
				"压缩包压缩比异常，疑似解压炸弹", action, target, exemptValues)
		}
	}
}
