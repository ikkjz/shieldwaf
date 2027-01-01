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
	"time"
)

// ---------------------------------------------------------------- 社区规则包仓库（Ed25519 签名）
//
// 仓库索引（JSON）：
//   {"name":"shieldwaf-community","version":"2027.01",
//    "packs":[{"name":"wordpress-pack","version":"2027.01","description":"...","url":"https://.../wp.json","rules":12,"sha256":"..."}],
//    "signature":"base64"}
// 签名（Ed25519，公钥同 SHIELDWAF_RULEPACK_PUBKEY）覆盖 "name\nversion\n<packs 的 JSON>"。
// 每个规则包本身仍是 RulePack（{name,version,rules,signature}），安装时先校验 sha256 再校验包签名。

type repoPack struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description,omitempty"`
	URL         string `json:"url"`
	Rules       int    `json:"rules,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
}

type repoIndex struct {
	Name      string     `json:"name"`
	Version   string     `json:"version"`
	Packs     []repoPack `json:"packs"`
	Signature string     `json:"signature"`
	FetchedAt int64      `json:"fetched_at,omitempty"`
}

func (idx *repoIndex) payload() []byte {
	packs, _ := json.Marshal(idx.Packs)
	return []byte(idx.Name + "\n" + idx.Version + "\n" + string(packs))
}

func signRepoIndex(idx *repoIndex, priv ed25519.PrivateKey) {
	idx.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, idx.payload()))
}

func verifyRepoIndex(idx *repoIndex, pub ed25519.PublicKey) bool {
	if idx.Signature == "" || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(idx.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, idx.payload(), sig)
}

func (s *Server) repoIndexPath() string { return filepath.Join(s.cfg.DataDir, "rulepack_repo.json") }

func (s *Server) loadRepoIndex() *repoIndex {
	data, err := os.ReadFile(s.repoIndexPath())
	if err != nil {
		return nil
	}
	var idx repoIndex
	if json.Unmarshal(data, &idx) != nil {
		return nil
	}
	return &idx
}

func (s *Server) repoPubKey() (ed25519.PublicKey, error) {
	pubStr := strings.TrimSpace(s.cfg.RulepackPub)
	if pubStr == "" {
		return nil, fmt.Errorf("未配置公钥（SHIELDWAF_RULEPACK_PUBKEY），无法验证社区规则包")
	}
	return ParsePublicKey(pubStr)
}

// syncRepo 拉取并验证社区规则包索引。
func (s *Server) syncRepo() map[string]any {
	url := strings.TrimSpace(s.store.Setting("rulepack_repo_url"))
	now := time.Now().Format("2006-01-02 15:04:05")
	res := map[string]any{"applied": false, "at": now}
	finish := func(ok bool, msg string) map[string]any {
		res["applied"] = ok
		res["message"] = msg
		_ = s.store.SetSetting("rulepack_repo_last_check", now)
		_ = s.store.SetSetting("rulepack_repo_last_result", msg)
		return res
	}
	if url == "" {
		return finish(false, "未配置 rulepack_repo_url")
	}
	pub, err := s.repoPubKey()
	if err != nil {
		return finish(false, err.Error())
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return finish(false, "下载失败: "+err.Error())
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if resp.StatusCode != 200 {
		return finish(false, fmt.Sprintf("下载失败: HTTP %d", resp.StatusCode))
	}
	var idx repoIndex
	if err := json.Unmarshal(body, &idx); err != nil {
		return finish(false, "索引不是合法 JSON: "+err.Error())
	}
	if !verifyRepoIndex(&idx, pub) {
		return finish(false, "索引签名校验失败")
	}
	idx.FetchedAt = time.Now().Unix()
	data, _ := json.MarshalIndent(idx, "", " ")
	if err := writeFileAtomic(s.repoIndexPath(), data, 0o600); err != nil {
		return finish(false, "写入失败: "+err.Error())
	}
	s.store.RecordAudit("admin", "rulepack.repo.sync", idx.Name, fmt.Sprintf("社区规则包索引已更新，共 %d 个包", len(idx.Packs)))
	res["packs"] = len(idx.Packs)
	return finish(true, fmt.Sprintf("索引已更新（%s，%d 个规则包）", idx.Version, len(idx.Packs)))
}

// installRepoPack 从已同步的索引安装指定规则包（sha256 + Ed25519 验签）。
func (s *Server) installRepoPack(name string) map[string]any {
	res := map[string]any{"installed": false, "name": name}
	fail := func(msg string) map[string]any { res["message"] = msg; return res }
	idx := s.loadRepoIndex()
	if idx == nil {
		return fail("还没有同步索引，请先同步仓库")
	}
	pub, err := s.repoPubKey()
	if err != nil {
		return fail(err.Error())
	}
	var pack *repoPack
	for i := range idx.Packs {
		if idx.Packs[i].Name == name {
			pack = &idx.Packs[i]
			break
		}
	}
	if pack == nil {
		return fail("索引里没有这个规则包: " + name)
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Get(pack.URL)
	if err != nil {
		return fail("下载规则包失败: " + err.Error())
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if resp.StatusCode != 200 {
		return fail(fmt.Sprintf("下载规则包失败: HTTP %d", resp.StatusCode))
	}
	if pack.SHA256 != "" {
		sum := sha256.Sum256(body)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), pack.SHA256) {
			return fail("规则包 sha256 不匹配，拒绝安装")
		}
	}
	var rp RulePack
	if err := json.Unmarshal(body, &rp); err != nil {
		return fail("规则包不是合法 JSON: " + err.Error())
	}
	if !VerifyPack(&rp, pub) {
		return fail("规则包签名校验失败，拒绝安装")
	}
	n, err := s.store.ImportPack(rp, pub, false)
	if err != nil {
		return fail("导入失败: " + err.Error())
	}
	s.store.RecordAudit("admin", "rulepack.repo.install", rp.Name, fmt.Sprintf("安装社区规则包 %s %s（%d 条规则）", rp.Name, rp.Version, n))
	res["installed"] = true
	res["message"] = fmt.Sprintf("已安装 %s %s，共 %d 条规则", rp.Name, rp.Version, n)
	res["rules"] = n
	return res
}

// repoStatus 社区仓库状态（索引 + 已安装的规则包）。
func (s *Server) repoStatus() map[string]any {
	out := map[string]any{
		"url":        s.store.Setting("rulepack_repo_url"),
		"last_check": s.store.Setting("rulepack_repo_last_check"), "last_result": s.store.Setting("rulepack_repo_last_result"),
		"installed": s.store.RulepackList(),
	}
	if idx := s.loadRepoIndex(); idx != nil {
		out["name"] = idx.Name
		out["version"] = idx.Version
		out["packs"] = idx.Packs
		out["fetched_at"] = idx.FetchedAt
	}
	return out
}
