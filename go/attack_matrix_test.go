package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAttackMatrixAPIAutomationAndSecretBoundary(t *testing.T) {
	s := newAPIAbuseServer(t)
	req := apiAbuseRequest("/api/users")
	for i := 0; i < 2; i++ {
		s.observeUpstreamResponse(req, 401)
		if s.store.IsBanned("203.0.113.77") {
			t.Fatalf("第 %d 次异常响应不应提前封禁", i+1)
		}
	}
	s.observeUpstreamResponse(req, 401)
	if !s.store.IsBanned("203.0.113.77") {
		t.Fatal("达到 API 异常阈值后应封禁")
	}

	// 短 Bearer 占位文本和业务 requestId 属于保守误报样本，不应被凭据扫描器命中。
	body := []byte(`{"requestId":"req_01HABCDEFGHIJKLMNOPQRSTUVWXYZ","authorization":"Bearer abc"}`)
	hits, _ := scanSecretBody(body, parseSecretScanTypes(defaultSecretTypes))
	if len(hits) != 0 {
		t.Fatalf("合法/占位凭据形态不应命中: %v", hits)
	}
}

type attackMatrixCase struct {
	ID                 string            `json:"id"`
	Status             string            `json:"status"`
	Category           string            `json:"category"`
	Description        string            `json:"description"`
	Method             string            `json:"method"`
	URL                string            `json:"url"`
	Body               string            `json:"body"`
	Headers            map[string]string `json:"headers"`
	IP                 string            `json:"ip"`
	ExpectedAction     string            `json:"expected_action"`
	ExpectedRule       string            `json:"expected_rule"`
	ExpectedRulePrefix string            `json:"expected_rule_prefix"`
	ExpectedCategory   string            `json:"expected_category"`
	ExpectedMatchesMin int               `json:"expected_matches_min"`
	SkipReason         string            `json:"skip_reason"`
}

type attackMatrix struct {
	Library string             `json:"library"`
	Version string             `json:"version"`
	Cases   []attackMatrixCase `json:"cases"`
}

func loadAttackMatrix(t *testing.T) attackMatrix {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", "regression", "attack_matrix.json"))
	if err != nil {
		t.Fatalf("读取攻击矩阵失败: %v", err)
	}
	var matrix attackMatrix
	if err := json.Unmarshal(data, &matrix); err != nil {
		t.Fatalf("解析攻击矩阵 JSON 失败: %v", err)
	}
	if len(matrix.Cases) == 0 {
		t.Fatal("攻击矩阵没有用例")
	}
	return matrix
}

func TestAttackSimulationBoundaryMatrix(t *testing.T) {
	matrix := loadAttackMatrix(t)
	for _, tc := range matrix.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			if tc.Status == "pending" {
				t.Skipf("pending: %s", tc.SkipReason)
			}
			if tc.Status != "active" {
				t.Fatalf("未知 status=%q（仅 active/pending）", tc.Status)
			}
			st := testStore(t)
			ip := tc.IP
			if ip == "" {
				ip = "198.51.100.1"
			}
			method := tc.Method
			if method == "" {
				method = "GET"
			}
			v := Simulate(st, method, tc.URL, tc.Body, tc.Headers, ip)

			if tc.ExpectedAction == "pass" {
				if v.Action == "block" {
					t.Fatalf("合法边界样本被拦截: action=%s rule=%s category=%s matches=%+v",
						v.Action, v.RuleID, v.Category, v.Matches)
				}
				return
			}

			if v.Action != "block" {
				t.Fatalf("攻击样本未拦截: action=%s rule=%s category=%s matches=%+v",
					v.Action, v.RuleID, v.Category, v.Matches)
			}
			if v.RuleID == "" {
				t.Fatal("拦截结果缺少规则 ID")
			}
			if tc.ExpectedRule != "" && v.RuleID != tc.ExpectedRule {
				t.Fatalf("规则 ID 不匹配: got=%s want=%s all=%+v", v.RuleID, tc.ExpectedRule, v.Matches)
			}
			if tc.ExpectedRulePrefix != "" && !strings.HasPrefix(v.RuleID, tc.ExpectedRulePrefix) {
				t.Fatalf("规则 ID 前缀不匹配: got=%s wantPrefix=%s all=%+v",
					v.RuleID, tc.ExpectedRulePrefix, v.Matches)
			}
			if tc.ExpectedCategory != "" && v.Category != tc.ExpectedCategory {
				t.Fatalf("规则类别不匹配: got=%s want=%s rule=%s all=%+v",
					v.Category, tc.ExpectedCategory, v.RuleID, v.Matches)
			}
			if tc.ExpectedMatchesMin > 0 && len(v.Matches) < tc.ExpectedMatchesMin {
				t.Fatalf("命中数不足: got=%d wantMin=%d matches=%+v",
					len(v.Matches), tc.ExpectedMatchesMin, v.Matches)
			}
		})
	}
}
