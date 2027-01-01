package main

import (
	"os"
	"path/filepath"
	"testing"
)

func newGovernanceStore(t *testing.T) *Store {
	t.Helper()
	st := testStore(t)
	if _, err := st.SaveRule(Rule{
		RuleID: "GOV-TEST", Name: "治理测试规则", Category: "custom",
		Target: "query", Pattern: `GOVMARKER`, Action: "block", Severity: 4, Enabled: true,
	}); err != nil {
		t.Fatalf("SaveRule: %v", err)
	}
	return st
}

func TestWhitelistRuleIDValidation(t *testing.T) {
	st := newGovernanceStore(t)
	if err := st.ValidateExemptionRuleID("param", "*"); err != nil {
		t.Fatalf("param 显式 * 应允许: %v", err)
	}
	if err := st.ValidateExemptionRuleID("field", "GOV-TEST"); err != nil {
		t.Fatalf("已存在规则应允许: %v", err)
	}
	if err := st.ValidateExemptionRuleID("param", "MISSING-RULE"); err == nil {
		t.Fatal("不存在的规则 ID 应拒绝")
	}
	if err := st.ValidateExemptionRuleID("rule", "*"); err == nil {
		t.Fatal("简单 rule 类型不应使用 *")
	}
	if _, _, err := st.ValidateSimpleRuleReference("GOV-TEST:/api/search"); err != nil {
		t.Fatalf("合法 rule 引用应通过: %v", err)
	}
	if _, _, err := st.ValidateSimpleRuleReference("GOV-TESTapi"); err == nil {
		t.Fatal("缺少冒号的 rule 值应拒绝")
	}
	if _, _, err := st.ValidateSimpleRuleReference("GOV-TEST:relative"); err == nil {
		t.Fatal("非 / 开头路径应拒绝")
	}
}

func TestWhitelistImportExportDedupAndReplace(t *testing.T) {
	st := newGovernanceStore(t)
	configs := []WhitelistConfig{
		{Kind: "param", PathPrefix: "/api/search", ParamName: "q", RuleID: "GOV-TEST", ValuePattern: "^safe-", Note: "a"},
		{Kind: "param", PathPrefix: "/api/search", ParamName: "q", RuleID: "GOV-TEST", ValuePattern: "^safe-", Note: "duplicate"},
		{Kind: "field", Location: "json", PathPrefix: "/api/article", FieldName: "content", RuleID: "GOV-TEST"},
		{Kind: "field", Location: "json", PathPrefix: "/api/article", FieldName: "bad", RuleID: "MISSING"},
	}

	result, err := st.ImportWhitelist(configs, false)
	if err != nil {
		t.Fatalf("merge import: %v", err)
	}
	if result.Added != 2 || result.Skipped != 1 || result.Failed != 1 {
		t.Fatalf("merge 计数错误: %+v", result)
	}
	if len(st.Whitelist()) != 2 {
		t.Fatalf("应只有两条豁免，实际 %d", len(st.Whitelist()))
	}
	exported := ExportWhitelistConfigs(st.Whitelist())
	if len(exported) != 2 || exported[0].Note != "a" {
		t.Fatalf("导出配置异常: %+v", exported)
	}
	for _, c := range exported {
		if c.Kind == "param" || c.Kind == "field" {
			if c.Value != "" {
				t.Fatalf("结构化导出应使用独立字段而非内部 canonical value: %+v", c)
			}
		}
	}

	// replace 模式遇非法条目时不得清空旧配置。
	badReplace := []WhitelistConfig{{Kind: "param", PathPrefix: "/x", ParamName: "q", RuleID: "MISSING"}}
	if _, err := st.ImportWhitelist(badReplace, true); err == nil {
		t.Fatal("replace 含非法规则时应返回错误")
	}
	if len(st.Whitelist()) != 2 {
		t.Fatal("校验失败的 replace 不应修改旧配置")
	}

	validReplace := []WhitelistConfig{
		{Kind: "ip", Value: "10.0.0.0/8", Note: "replace"},
		{Kind: "path", Value: "/health"},
	}
	result, err = st.ImportWhitelist(validReplace, true)
	if err != nil {
		t.Fatalf("valid replace: %v", err)
	}
	if !result.Replaced || result.Added != 2 {
		t.Fatalf("replace 结果异常: %+v", result)
	}
	items := st.Whitelist()
	if len(items) != 2 || items[0].Note != "replace" {
		t.Fatalf("replace 后内容异常: %+v", items)
	}
	if len(st.WhitelistHits()) != 0 {
		t.Fatal("replace 应同步清空旧命中统计")
	}
}

func TestWhitelistAuditAppendAndRead(t *testing.T) {
	st := testStore(t)
	st.RecordAudit("admin", "whitelist.add", "7", "kind=ip value=10.0.0.1")
	st.RecordAudit("admin", "whitelist.delete", "7", "kind=ip value=10.0.0.1")
	logs := st.AuditLogs(10)
	if len(logs) != 2 {
		t.Fatalf("审计条数错误: %d", len(logs))
	}
	if logs[0].Action != "whitelist.delete" || logs[1].Action != "whitelist.add" {
		t.Fatalf("审计应按时间倒序: %+v", logs)
	}
	path := filepath.Join(st.cfg.DataDir, "audit.jsonl")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("audit.jsonl 不存在: %v", err)
	}
	if permAssertions && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("审计文件权限过宽: %o", info.Mode().Perm())
	}
}
