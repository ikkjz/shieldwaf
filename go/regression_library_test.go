package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type regressionParamExemption struct {
	PathPrefix   string `json:"path_prefix"`
	ParamName    string `json:"param_name"`
	FieldName    string `json:"field_name"`
	Location     string `json:"location"`
	RuleID       string `json:"rule_id"`
	ValuePattern string `json:"value_pattern"`
	Note         string `json:"note"`
}

type regressionCase struct {
	ID              string                     `json:"id"`
	Status          string                     `json:"status"`
	Category        string                     `json:"category"`
	Description     string                     `json:"description"`
	Method          string                     `json:"method"`
	URL             string                     `json:"url"`
	Body            string                     `json:"body"`
	Headers         map[string]string          `json:"headers"`
	IP              string                     `json:"ip"`
	ExpectedAction  string                     `json:"expected_action"`
	ExpectedRule    string                     `json:"expected_rule"`
	SkipReason      string                     `json:"skip_reason"`
	ParamExemptions []regressionParamExemption `json:"param_exemptions"`
	FieldExemptions []regressionParamExemption `json:"field_exemptions"`
}

type regressionLibrary struct {
	Library string           `json:"library"`
	Version string           `json:"version"`
	Cases   []regressionCase `json:"cases"`
}

func loadRegressionLibrary(t *testing.T, name string) regressionLibrary {
	t.Helper()
	path := filepath.Join("..", "testdata", "regression", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取回归库 %s 失败: %v", name, err)
	}
	var lib regressionLibrary
	if err := json.Unmarshal(data, &lib); err != nil {
		t.Fatalf("解析回归库 %s JSON 失败: %v", name, err)
	}
	if len(lib.Cases) == 0 {
		t.Fatalf("回归库 %s 没有用例", name)
	}
	return lib
}

func TestFieldExemptionRegressionLibrary(t *testing.T) {
	for _, libraryName := range []string{"url_param_exemptions.json", "body_field_exemptions.json"} {
		lib := loadRegressionLibrary(t, libraryName)
		for _, tc := range lib.Cases {
			t.Run(tc.ID, func(t *testing.T) {
				if tc.Status == "pending" {
					t.Skipf("pending: %s", tc.SkipReason)
				}
				if tc.Status != "active" {
					t.Fatalf("未知 status=%q（仅 active/pending）", tc.Status)
				}
				st := testStore(t)
				for _, ex := range tc.ParamExemptions {
					if _, err := st.AddParamWhitelist(
						ex.PathPrefix, ex.ParamName, ex.RuleID, ex.ValuePattern, ex.Note); err != nil {
						t.Fatalf("添加参数豁免失败: %v", err)
					}
				}
				for _, ex := range tc.FieldExemptions {
					fieldName := ex.FieldName
					if fieldName == "" {
						fieldName = ex.ParamName
					}
					location := ex.Location
					if location == "" {
						location = "body"
					}
					if _, err := st.AddFieldWhitelist(
						location, ex.PathPrefix, fieldName, ex.RuleID, ex.ValuePattern, ex.Note); err != nil {
						t.Fatalf("添加字段豁免失败: %v", err)
					}
				}
				ip := tc.IP
				if ip == "" {
					ip = "1.2.3.4"
				}
				v := Simulate(st, tc.Method, tc.URL, tc.Body, tc.Headers, ip)
				if v.Action != tc.ExpectedAction {
					t.Fatalf("%s: action=%q want=%q rule=%q matches=%+v",
						tc.ID, v.Action, tc.ExpectedAction, v.RuleID, v.Matches)
				}
				if tc.ExpectedRule != "" && v.RuleID != tc.ExpectedRule {
					t.Fatalf("%s: rule=%q want=%q", tc.ID, v.RuleID, tc.ExpectedRule)
				}
			})
		}
	}
}
