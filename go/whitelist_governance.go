package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// WhitelistConfig 是豁免条目可移植配置；不包含运行时命中统计。
type WhitelistConfig struct {
	Kind         string `json:"kind"`
	Value        string `json:"value,omitempty"`
	Note         string `json:"note,omitempty"`
	PathPrefix   string `json:"path_prefix,omitempty"`
	ParamName    string `json:"param_name,omitempty"`
	FieldName    string `json:"field_name,omitempty"`
	Location     string `json:"location,omitempty"`
	RuleID       string `json:"rule_id,omitempty"`
	ValuePattern string `json:"value_pattern,omitempty"`
}

// WhitelistImportResult 汇总批量导入结果。
type WhitelistImportResult struct {
	Added    int         `json:"added"`
	Skipped  int         `json:"skipped"`
	Failed   int         `json:"failed"`
	Replaced bool        `json:"replaced"`
	Items    []Whitelist `json:"items,omitempty"`
	Errors   []string    `json:"errors,omitempty"`
}

// AuditEntry 是豁免配置变更的只追加审计记录。
type AuditEntry struct {
	ID     int64   `json:"id"`
	Time   float64 `json:"time"`
	Actor  string  `json:"actor"`
	Action string  `json:"action"`
	Target string  `json:"target,omitempty"`
	Detail string  `json:"detail,omitempty"`
}

func whitelistConfigFromItem(w Whitelist) WhitelistConfig {
	c := WhitelistConfig{
		Kind:         w.Kind,
		Value:        w.Value,
		Note:         w.Note,
		PathPrefix:   w.PathPrefix,
		ParamName:    w.ParamName,
		FieldName:    w.FieldName,
		Location:     w.Location,
		RuleID:       w.RuleID,
		ValuePattern: w.ValuePattern,
	}
	if c.Kind == "param" || c.Kind == "field" {
		// 结构化条目的 Value 是内部 canonical 表示；导出使用独立字段，避免导入时重复解释。
		c.Value = ""
	}
	return c
}

func whitelistConfigKey(c WhitelistConfig) string {
	return strings.Join([]string{
		strings.ToLower(strings.TrimSpace(c.Kind)),
		strings.TrimSpace(c.Value),
		strings.TrimSpace(c.PathPrefix),
		strings.TrimSpace(c.ParamName),
		strings.TrimSpace(c.FieldName),
		strings.ToLower(strings.TrimSpace(c.Location)),
		strings.TrimSpace(c.RuleID),
		strings.TrimSpace(c.ValuePattern),
	}, "\x00")
}

// ValidateExemptionRuleID 校验豁免引用的规则 ID。param/field 允许显式 "*"；
// 简单 rule 类型必须引用真实规则，因为其语义是“某条规则 + 路径前缀”。
func (s *Store) ValidateExemptionRuleID(kind, ruleID string) error {
	ruleID = strings.TrimSpace(ruleID)
	if kind == "param" || kind == "field" {
		if ruleID == "*" {
			return nil
		}
	} else if kind == "rule" && ruleID == "*" {
		return errors.New("rule 类型不支持 *；全规则豁免请使用 param/field 并显式传 rule_id=*")
	}
	if ruleID == "" {
		return errors.New("rule_id 必填；如需豁免全部规则，请使用 param/field 并显式传 *")
	}
	if _, ok := s.GetRule(ruleID); !ok {
		return fmt.Errorf("规则 ID %q 不存在或未加载", ruleID)
	}
	return nil
}

// ValidateSimpleRuleReference 校验 rule 类型的 `RULE-ID:/path` 引用。
func (s *Store) ValidateSimpleRuleReference(value string) (string, string, error) {
	value = strings.TrimSpace(value)
	ruleID, prefix, found := strings.Cut(value, ":")
	ruleID = strings.TrimSpace(ruleID)
	prefix = strings.TrimSpace(prefix)
	if !found {
		return "", "", errors.New("rule 豁免格式应为 RULE-ID:/path，例如 SQLI-002:/api/search")
	}
	if err := s.ValidateExemptionRuleID("rule", ruleID); err != nil {
		return "", "", err
	}
	if prefix != "" && !strings.HasPrefix(prefix, "/") {
		return "", "", errors.New("rule 豁免路径必须以 / 开头，或留空表示所有路径")
	}
	return ruleID, prefix, nil
}

func normalizeWhitelistConfig(c WhitelistConfig) (WhitelistConfig, error) {
	c.Kind = strings.ToLower(strings.TrimSpace(c.Kind))
	c.Value = strings.TrimSpace(c.Value)
	c.Note = strings.TrimSpace(c.Note)
	c.PathPrefix = strings.TrimSpace(c.PathPrefix)
	c.ParamName = strings.TrimSpace(c.ParamName)
	c.FieldName = strings.TrimSpace(c.FieldName)
	c.Location = strings.ToLower(strings.TrimSpace(c.Location))
	c.RuleID = strings.TrimSpace(c.RuleID)
	c.ValuePattern = strings.TrimSpace(c.ValuePattern)

	switch c.Kind {
	case "ip", "path", "rule":
		if c.Value == "" {
			return c, errors.New("value 必填")
		}
		if c.Kind == "ip" && !validIPOrCIDR(c.Value) {
			return c, fmt.Errorf("IP/CIDR 格式无效: %s", c.Value)
		}
		if c.Kind == "rule" {
			ruleID, prefix, err := parseSimpleRuleValue(c.Value)
			if err != nil {
				return c, err
			}
			c.RuleID = ruleID
			if prefix != "" {
				c.Value = ruleID + ":" + prefix
			}
		}
	case "param", "field", "body_field":
		if c.Kind == "body_field" {
			c.Kind = "field"
		}
		if c.PathPrefix == "" || !strings.HasPrefix(c.PathPrefix, "/") {
			return c, errors.New("path_prefix 必须是以 / 开头的路径或 /prefix/*")
		}
		name := c.ParamName
		if c.Kind == "field" && name == "" {
			name = c.FieldName
		}
		if name == "" {
			return c, errors.New("参数/字段名必填")
		}
		if c.Kind == "param" {
			c.ParamName = name
			c.Location = "query"
		} else {
			c.FieldName = name
			if c.Location == "" {
				c.Location = "body"
			}
			switch c.Location {
			case "query", "body", "json", "form", "multipart", "urlencoded":
				if c.Location == "urlencoded" {
					c.Location = "form"
				}
			default:
				return c, errors.New("location 只能是 query/body/json/form/multipart")
			}
		}
		if c.RuleID == "" {
			return c, errors.New("rule_id 必填；如需豁免全部规则请显式传 *")
		}
		if c.ValuePattern != "" {
			if _, err := regexp.Compile(c.ValuePattern); err != nil {
				return c, fmt.Errorf("value_pattern 正则无效: %w", err)
			}
		}
	default:
		return c, fmt.Errorf("未知豁免类型: %q", c.Kind)
	}
	return c, nil
}

func parseSimpleRuleValue(value string) (string, string, error) {
	ruleID, prefix, found := strings.Cut(value, ":")
	ruleID = strings.TrimSpace(ruleID)
	prefix = strings.TrimSpace(prefix)
	if !found || ruleID == "" {
		return "", "", errors.New("rule 豁免格式应为 RULE-ID:/path，例如 SQLI-002:/api/search")
	}
	if prefix != "" && !strings.HasPrefix(prefix, "/") {
		return "", "", errors.New("rule 豁免路径必须以 / 开头，或留空表示所有路径")
	}
	return ruleID, prefix, nil
}

// ValidateImportConfigs 做不写盘的完整校验；replace 模式要求全部合法后才能清空旧配置。
func (s *Store) ValidateImportConfigs(configs []WhitelistConfig) ([]WhitelistConfig, []string) {
	normalized := make([]WhitelistConfig, 0, len(configs))
	errs := make([]string, 0)
	for i, c := range configs {
		c, err := normalizeWhitelistConfig(c)
		if err != nil {
			errs = append(errs, fmt.Sprintf("第 %d 条: %v", i+1, err))
			continue
		}
		if c.Kind == "rule" {
			if _, _, err := s.ValidateSimpleRuleReference(c.Value); err != nil {
				errs = append(errs, fmt.Sprintf("第 %d 条: %v", i+1, err))
				continue
			}
		} else if c.Kind == "param" || c.Kind == "field" {
			if err := s.ValidateExemptionRuleID(c.Kind, c.RuleID); err != nil {
				errs = append(errs, fmt.Sprintf("第 %d 条: %v", i+1, err))
				continue
			}
		}
		normalized = append(normalized, c)
	}
	return normalized, errs
}

// ImportWhitelist 批量导入豁免。默认合并并按配置语义去重；replace=true 时先全量校验，
// 全部通过后清空旧豁免和命中计数，再写入新条目。
func (s *Store) ImportWhitelist(configs []WhitelistConfig, replace bool) (WhitelistImportResult, error) {
	normalized, validationErrs := s.ValidateImportConfigs(configs)
	result := WhitelistImportResult{Errors: validationErrs, Failed: len(validationErrs)}
	if replace && len(validationErrs) > 0 {
		return result, errors.New("replace 模式要求所有条目校验通过；请修正后重试，当前未修改旧配置")
	}

	if replace {
		s.mu.Lock()
		s.whitelist = nil
		s.wlHits = map[int]*WhitelistHit{}
		s.nextWLID = 0
		s.mu.Unlock()
		if err := writeFileJSON(s.path("whitelist.json"), []Whitelist{}); err != nil {
			return result, err
		}
		if err := writeFileJSON(s.path("whitelist_hits.json"), []WhitelistHit{}); err != nil {
			return result, err
		}
		result.Replaced = true
	}

	keys := map[string]bool{}
	for _, w := range s.Whitelist() {
		keys[whitelistConfigKey(whitelistConfigFromItem(w))] = true
	}

	for _, c := range normalized {
		key := whitelistConfigKey(c)
		if keys[key] {
			result.Skipped++
			continue
		}
		var (
			w   Whitelist
			err error
		)
		switch c.Kind {
		case "param":
			w, err = s.AddParamWhitelist(c.PathPrefix, c.ParamName, c.RuleID, c.ValuePattern, c.Note)
		case "field":
			w, err = s.AddFieldWhitelist(c.Location, c.PathPrefix, c.FieldName, c.RuleID, c.ValuePattern, c.Note)
		default:
			w, err = s.AddWhitelist(c.Kind, c.Value, c.Note)
		}
		if err != nil {
			result.Failed++
			result.Errors = append(result.Errors, err.Error())
			continue
		}
		keys[key] = true
		result.Added++
		result.Items = append(result.Items, w)
	}
	return result, nil
}

// ExportWhitelistConfigs 导出不含运行时统计的可移植配置。
func ExportWhitelistConfigs(items []Whitelist) []WhitelistConfig {
	out := make([]WhitelistConfig, 0, len(items))
	for _, w := range items {
		out = append(out, whitelistConfigFromItem(w))
	}
	return out
}

// RecordAudit 追加一条本地变更审计；审计文件仅记录操作元数据和豁免定位字段，不记录 token。
var auditIDSeq atomic.Int64

// nextAuditID 返回严格递增的审计 ID（纳秒时间戳，同值或回退时 +1）。
func nextAuditID() int64 {
	now := time.Now().UnixNano()
	for {
		prev := auditIDSeq.Load()
		id := now
		if id <= prev {
			id = prev + 1
		}
		if auditIDSeq.CompareAndSwap(prev, id) {
			return id
		}
	}
}

func (s *Store) RecordAudit(actor, action, target, detail string) {
	if actor == "" {
		actor = "admin"
	}
	target = redactText(target)
	detail = redactText(detail)
	// 审计 ID 必须严格递增：Windows 时钟粒度较粗（两次调用可能拿到同一纳秒），
	// 相同 ID/时间会让倒序排序不确定，所以用原子序列把 ID 拉成单调递增。
	id := nextAuditID()
	entry := AuditEntry{
		ID:     id,
		Time:   float64(id) / 1e9,
		Actor:  actor,
		Action: action,
		Target: target,
		Detail: detail,
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	path := s.path("audit.jsonl")
	s.mu.Lock()
	defer s.mu.Unlock()

	if info, err := os.Stat(path); err == nil && info.Size() > 2*1024*1024 {
		_ = os.Remove(path + ".1")
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_ = os.Chmod(path, 0o600)
	_, _ = f.Write(append(data, '\n'))
}

// AuditLogs 读取最近 limit 条审计，返回时间倒序。
func (s *Store) AuditLogs(limit int) []AuditEntry {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	f, err := os.Open(s.path("audit.jsonl"))
	if err != nil {
		return []AuditEntry{}
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	all := make([]AuditEntry, 0)
	for sc.Scan() {
		var e AuditEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			all = append(all, redactAuditEntry(e))
		}
	}
	// 先按 ID 倒序（ID 严格递增、int64 精确），Time 是 float64 秒，纳秒级差异会被浮点精度吃掉，不能单独做排序键。
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].ID != all[j].ID {
			return all[i].ID > all[j].ID
		}
		return all[i].Time > all[j].Time
	})
	if len(all) > limit {
		all = all[:limit]
	}
	return all
}

func auditWhitelistDetail(w Whitelist) string {
	parts := []string{"kind=" + w.Kind}
	if w.Value != "" {
		parts = append(parts, "value="+w.Value)
	}
	if w.PathPrefix != "" {
		parts = append(parts, "path="+w.PathPrefix)
	}
	if w.ParamName != "" {
		parts = append(parts, "param="+w.ParamName)
	}
	if w.FieldName != "" {
		parts = append(parts, "field="+w.FieldName)
	}
	if w.Location != "" {
		parts = append(parts, "location="+w.Location)
	}
	if w.RuleID != "" {
		parts = append(parts, "rule="+w.RuleID)
	}
	detail := strings.Join(parts, " ")
	if len(detail) > 500 {
		detail = detail[:500]
	}
	return detail
}
