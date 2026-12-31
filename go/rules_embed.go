package main

import (
	_ "embed"
	"encoding/json"
)

//go:embed assets/rules.json
var builtinRulesJSON []byte

type builtinRuleDef struct {
	RuleID   string `json:"rule_id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Target   string `json:"target"`
	Severity int    `json:"severity"`
	Pattern  string `json:"pattern"`
	Action   string `json:"action"`
	CVE      string `json:"cve"`
}

// loadBuiltinRules 解析内嵌的 assets/rules.json（v2.0：97 条规则）。
func loadBuiltinRules() []Rule {
	var defs []builtinRuleDef
	if err := json.Unmarshal(builtinRulesJSON, &defs); err != nil {
		panic("内置规则 JSON 解析失败: " + err.Error())
	}
	rules := make([]Rule, 0, len(defs))
	for _, d := range defs {
		action := d.Action
		if action != "log" {
			action = "block"
		}
		target := d.Target
		if !validTarget(target) {
			target = "url"
		}
		rules = append(rules, Rule{
			RuleID: d.RuleID, Name: d.Name, Category: d.Category, Target: target,
			Pattern: d.Pattern, Severity: d.Severity, Action: action, Enabled: true, Builtin: true, CVE: d.CVE,
		})
	}
	return rules
}
