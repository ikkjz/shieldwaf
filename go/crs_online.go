package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/corazawaf/coraza/v3"
)

// ---------------------------------------------------------------- CRS 在线更新 + 误报回放门禁
//
// 在线规则包（JSON）：
//   {"name":"crs-online","version":"2027.01","directives":"SecRule ...\nSecRule ...","signature":"base64"}
// 签名（Ed25519，公钥同规则包 SHIELDWAF_RULEPACK_PUBKEY）覆盖 "name\nversion\ndirectives"。
// 更新流程：下载 → 验签 → 用「现有 CRS + 新指令」构建临时引擎 → 对良性语料回放 → 0 误报才写入
// data/crs_online.json 并重建 CRS 引擎；否则拒绝并保留旧版本（误报回放门禁）。

type crsOnlinePack struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	Directives string `json:"directives"`
	Signature  string `json:"signature"`
	UpdatedAt  int64  `json:"updated_at,omitempty"`
}

func (p *crsOnlinePack) payload() []byte {
	return []byte(p.Name + "\n" + p.Version + "\n" + p.Directives)
}

func signCRSOnlinePack(p *crsOnlinePack, priv ed25519.PrivateKey) {
	p.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, p.payload()))
}

func verifyCRSOnlinePack(p *crsOnlinePack, pub ed25519.PublicKey) bool {
	if p.Signature == "" || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(p.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, p.payload(), sig)
}

type crsOnlineState struct {
	mu         sync.RWMutex
	pack       *crsOnlinePack
	lastCheck  string
	lastResult string
}

func (s *Server) crsOnlinePath() string { return filepath.Join(s.cfg.DataDir, "crs_online.json") }

func (s *Server) loadCRSOnline() {
	data, err := os.ReadFile(s.crsOnlinePath())
	if err != nil {
		return
	}
	var p crsOnlinePack
	if json.Unmarshal(data, &p) != nil || strings.TrimSpace(p.Directives) == "" {
		return
	}
	s.crsOnline.mu.Lock()
	s.crsOnline.pack = &p
	s.crsOnline.mu.Unlock()
}

// crsOnlineDirectives 返回当前生效的在线指令（空串表示没有）。
func (s *Server) crsOnlineDirectives() string {
	s.crsOnline.mu.RLock()
	defer s.crsOnline.mu.RUnlock()
	if s.crsOnline.pack == nil {
		return ""
	}
	return s.crsOnline.pack.Directives
}

func (s *Server) crsOnlineVersion() string {
	s.crsOnline.mu.RLock()
	defer s.crsOnline.mu.RUnlock()
	if s.crsOnline.pack == nil {
		return ""
	}
	return s.crsOnline.pack.Version
}

// buildCRSWAF 用给定指令构建 Coraza 引擎（crsEngine 与回放门禁共用）。
func buildCRSWAF(paranoia, threshold int, extra string, limit int) (coraza.WAF, error) {
	if limit <= 0 {
		limit = 128 * 1024
	}
	directives := crsDirectives(paranoia, threshold)
	if strings.TrimSpace(extra) != "" {
		directives += "\n" + extra
	}
	return coraza.NewWAF(coraza.NewWAFConfig().
		WithRootFS(corerulesetFS()).
		WithDirectives(directives).
		WithRequestBodyAccess().
		WithRequestBodyLimit(limit).
		WithRequestBodyInMemoryLimit(limit))
}

// crsReplayHits 用「现有 CRS + extra 指令」跑良性语料，返回命中明细（按用例序号）。
func crsReplayHits(paranoia, threshold int, extra string) (int, map[int]string, error) {
	waf, err := buildCRSWAF(paranoia, threshold, extra, 128*1024)
	if err != nil {
		return 0, nil, err
	}
	hits := map[int]string{}
	corpus := benignReplayCorpus()
	for i, req := range corpus {
		tx := waf.NewTransaction()
		tx.ProcessConnection(req.IP, 0, "", 0)
		uri := req.Path
		if req.Query != "" {
			uri += "?" + req.Query
		}
		tx.ProcessURI(uri, req.Method, "HTTP/1.1")
		if req.Host != "" {
			tx.SetServerName(req.Host)
		}
		for k, v := range req.Headers {
			tx.AddRequestHeader(k, v)
		}
		it := tx.ProcessRequestHeaders()
		if it == nil && len(req.Body) > 0 {
			if it2, _, err := tx.WriteRequestBody(req.Body); err == nil && it2 != nil {
				it = it2
			}
		}
		if it == nil {
			if it2, err := tx.ProcessRequestBody(); err == nil && it2 != nil {
				it = it2
			}
		}
		_ = tx.Close()
		if it != nil {
			hits[i] = fmt.Sprintf("#%d %s %s → rule %d", i+1, req.Method, req.Path, it.RuleID)
		}
	}
	return len(corpus), hits, nil
}

// crsReplayGate 误报回放门禁：只统计「新指令引入的新增误报」（基线 CRS 自己命中的不算）。
// 返回 (用例数, 新增命中明细, 错误)。
func crsReplayGate(paranoia, threshold int, extra string) (int, []string, error) {
	cases, baseHits, err := crsReplayHits(paranoia, threshold, "")
	if err != nil {
		return 0, nil, err
	}
	_, withHits, err := crsReplayHits(paranoia, threshold, extra)
	if err != nil {
		return cases, nil, err
	}
	var hits []string
	for i, msg := range withHits {
		if _, baseline := baseHits[i]; !baseline {
			hits = append(hits, msg)
		}
	}
	return cases, hits, nil
}

// syncCRSOnline 拉取在线 CRS 规则包：验签 → 回放门禁 → 应用；任何一步失败都保留旧版本。
func (s *Server) syncCRSOnline() map[string]any {
	url := strings.TrimSpace(s.store.Setting("crs_online_url"))
	now := time.Now().Format("2006-01-02 15:04:05")
	result := map[string]any{"applied": false, "at": now, "url": url}

	finish := func(ok bool, msg string, extra map[string]any) map[string]any {
		result["applied"] = ok
		result["message"] = msg
		for k, v := range extra {
			result[k] = v
		}
		s.crsOnline.mu.Lock()
		s.crsOnline.lastCheck = now
		s.crsOnline.lastResult = msg
		s.crsOnline.mu.Unlock()
		_ = s.store.SetSetting("crs_online_last_check", now)
		_ = s.store.SetSetting("crs_online_last_result", msg)
		return result
	}
	if url == "" {
		return finish(false, "未配置 crs_online_url", nil)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return finish(false, "下载失败: "+err.Error(), nil)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil || resp.StatusCode != 200 {
		return finish(false, fmt.Sprintf("下载失败: HTTP %d", resp.StatusCode), nil)
	}
	var pack crsOnlinePack
	if err := json.Unmarshal(body, &pack); err != nil {
		return finish(false, "规则包不是合法 JSON: "+err.Error(), nil)
	}
	if strings.TrimSpace(pack.Directives) == "" || strings.TrimSpace(pack.Version) == "" {
		return finish(false, "规则包缺少 version 或 directives", nil)
	}
	// 验签
	if pubStr := strings.TrimSpace(s.cfg.RulepackPub); pubStr != "" {
		pub, err := ParsePublicKey(pubStr)
		if err != nil {
			return finish(false, "公钥无效: "+err.Error(), nil)
		}
		if !verifyCRSOnlinePack(&pack, pub) {
			return finish(false, "签名校验失败，拒绝应用", nil)
		}
	} else if !s.store.SettingBool("rulepack_allow_unsigned", false) {
		return finish(false, "未配置公钥（SHIELDWAF_RULEPACK_PUBKEY），且不允许未签名规则包", nil)
	}
	// 回放门禁
	_, _, paranoia, threshold, _ := crsSettings(s.store)
	base := s.crsOnlineDirectives()
	if base != "" {
		// 替换为新版本：门禁只针对新指令
		_ = base
	}
	cases, hits, err := crsReplayGate(paranoia, threshold, pack.Directives)
	if err != nil {
		return finish(false, "试编译失败（回放门禁拒绝）: "+err.Error(), map[string]any{"replay_cases": cases})
	}
	if len(hits) > 0 {
		return finish(false, fmt.Sprintf("误报回放门禁不通过：命中 %d 条良性用例，已保留旧版本", len(hits)),
			map[string]any{"replay_cases": cases, "replay_hits": hits})
	}
	// 应用
	pack.UpdatedAt = time.Now().Unix()
	data, _ := json.MarshalIndent(pack, "", " ")
	if err := writeFileAtomic(s.crsOnlinePath(), data, 0o600); err != nil {
		return finish(false, "写入失败: "+err.Error(), nil)
	}
	s.crsOnline.mu.Lock()
	s.crsOnline.pack = &pack
	s.crsOnline.mu.Unlock()
	s.crsReload()
	sum := sha256.Sum256([]byte(pack.Directives))
	s.store.RecordAudit("admin", "crs.online.sync", pack.Version, "CRS 在线规则包已更新，回放门禁通过（"+hex.EncodeToString(sum[:4])+"）")
	return finish(true, fmt.Sprintf("已更新到版本 %s，回放门禁通过（%d 条良性用例 0 误报）", pack.Version, cases),
		map[string]any{"version": pack.Version, "replay_cases": cases})
}

// crsOnlineStatus 在线规则包状态。
func (s *Server) crsOnlineStatus() map[string]any {
	s.crsOnline.mu.RLock()
	defer s.crsOnline.mu.RUnlock()
	out := map[string]any{
		"url": s.store.Setting("crs_online_url"), "auto": s.store.SettingBool("crs_online_auto", false),
		"last_check": s.store.Setting("crs_online_last_check"), "last_result": s.store.Setting("crs_online_last_result"),
		"loaded": s.crsOnline.pack != nil,
	}
	if s.crsOnline.pack != nil {
		out["version"] = s.crsOnline.pack.Version
		out["name"] = s.crsOnline.pack.Name
		out["updated_at"] = s.crsOnline.pack.UpdatedAt
		out["directives_len"] = len(s.crsOnline.pack.Directives)
	}
	return out
}
