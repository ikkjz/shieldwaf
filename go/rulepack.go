package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
)

// RulePack：可签名分发的规则包（Ed25519）。签名覆盖 {"name","version","rules"} 的 JSON。
type RulePack struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Rules     []Rule `json:"rules"`
	Signature string `json:"signature,omitempty"`
}

func (p *RulePack) payload() []byte {
	body := struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Rules   []Rule `json:"rules"`
	}{p.Name, p.Version, p.Rules}
	b, _ := json.Marshal(body)
	return b
}

// SignPack 用私钥给规则包签名。
func SignPack(p *RulePack, priv ed25519.PrivateKey) {
	p.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, p.payload()))
}

// VerifyPack 校验签名。
func VerifyPack(p *RulePack, pub ed25519.PublicKey) bool {
	if p.Signature == "" || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(p.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, p.payload(), sig)
}

// ParsePublicKey 解析 base64 或 hex 编码的 32 字节 Ed25519 公钥。
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("公钥为空")
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	return nil, errors.New("公钥格式无效（需要 32 字节 base64 或 hex）")
}

type packMeta struct {
	Name       string  `json:"name"`
	Version    string  `json:"version"`
	Signed     bool    `json:"signed"`
	ImportedAt float64 `json:"imported_at"`
	Count      int     `json:"count"`
}

func (s *Store) RulepackList() []packMeta {
	var out []packMeta
	readJSON(s.path("rulepacks.json"), &out)
	return out
}

// ImportPack 校验（有公钥时）并把规则包导入为自定义规则（同 RuleID 覆盖）。
func (s *Store) ImportPack(p RulePack, pub ed25519.PublicKey, allowUnsigned bool) (int, error) {
	if strings.TrimSpace(p.Name) == "" || len(p.Rules) == 0 {
		return 0, errors.New("规则包缺少 name 或 rules")
	}
	signed := false
	if len(pub) == ed25519.PublicKeySize {
		if !VerifyPack(&p, pub) {
			return 0, errors.New("规则包签名校验失败")
		}
		signed = true
	} else if !allowUnsigned {
		return 0, errors.New("未配置验签公钥（SHIELDWAF_RULEPACK_PUBKEY）且未允许无签名规则包")
	}

	reID := regexp.MustCompile(`^[A-Za-z0-9_.\-]{2,40}$`)
	bad := 0
	for _, r := range p.Rules {
		if !reID.MatchString(r.RuleID) || strings.TrimSpace(r.Pattern) == "" {
			bad++
			continue
		}
		if _, err := regexp.Compile(r.Pattern); err != nil {
			bad++
			continue
		}
		r.Builtin = false
		r.Enabled = true
		if r.Action != "block" && r.Action != "log" {
			r.Action = "block"
		}
		if r.Target == "" || !validTarget(r.Target) {
			r.Target = "url"
		}
		if r.Category == "" {
			r.Category = "custom"
		}
		if r.Severity <= 0 {
			r.Severity = 3
		}
		r.Note = "pack:" + p.Name + "@" + p.Version
		r.UpdatedAt = time.Now().Unix()
		if _, err := s.SaveRule(r); err != nil {
			bad++
		}
	}
	metas := s.RulepackList()
	metas = append(metas, packMeta{Name: p.Name, Version: p.Version, Signed: signed,
		ImportedAt: float64(time.Now().Unix()), Count: len(p.Rules) - bad})
	_ = writeFileJSON(s.path("rulepacks.json"), metas)
	return len(p.Rules) - bad, nil
}
