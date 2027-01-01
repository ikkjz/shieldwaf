package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

type APIRatePreviewRequest struct {
	Method    string `json:"method"`
	Path      string `json:"path"`
	Status    int    `json:"status"`
	CountMode string `json:"count_mode"`
	RulesJSON string `json:"rules_json"`
}

type APIRatePreviewResult struct {
	Matched            bool         `json:"matched"`
	EnforcementEnabled bool         `json:"enforcement_enabled"`
	FeatureEnabled     bool         `json:"feature_enabled"`
	Reason             string       `json:"reason,omitempty"`
	RulesCount         int          `json:"rules_count"`
	Rule               *APIRateRule `json:"rule,omitempty"`
	Dimension          string       `json:"dimension,omitempty"`
	KeyTemplate        string       `json:"key_template,omitempty"`
	Threshold          int          `json:"threshold,omitempty"`
	Window             float64      `json:"window,omitempty"`
	BanMinutes         *int         `json:"ban_minutes,omitempty"`
	CountMode          string       `json:"count_mode"`
	Method             string       `json:"method"`
	Path               string       `json:"path"`
	Status             int          `json:"status,omitempty"`
}

func (s *Server) PreviewAPIRateRule(req APIRatePreviewRequest) (APIRatePreviewResult, error) {
	req.Method = strings.ToUpper(strings.TrimSpace(req.Method))
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	if !validHTTPMethod(req.Method) {
		return APIRatePreviewResult{}, errors.New("method 不合法")
	}
	req.Path = strings.TrimSpace(req.Path)
	if req.Path == "" {
		return APIRatePreviewResult{}, errors.New("path 不能为空")
	}
	if !strings.HasPrefix(req.Path, "/") {
		req.Path = "/" + req.Path
	}
	req.CountMode = strings.ToLower(strings.TrimSpace(req.CountMode))
	if req.CountMode == "" {
		req.CountMode = "request"
	}
	if req.CountMode != "request" && req.CountMode != "response" {
		return APIRatePreviewResult{}, errors.New("count_mode 只能是 request/response")
	}
	if req.CountMode == "response" && (req.Status < 100 || req.Status > 599) {
		return APIRatePreviewResult{}, errors.New("response 试算需要 100-599 的 status")
	}

	var rules []APIRateRule
	if raw := strings.TrimSpace(req.RulesJSON); raw != "" {
		parsed, err := normalizeAPIRateRules(raw)
		if err != nil {
			return APIRatePreviewResult{}, err
		}
		rules = parsed
	} else {
		rules = s.apiRateRules()
	}

	featureEnabled := s.store.SettingBool(apiRateRulesEnabled, false)
	httpReq, err := http.NewRequest(http.MethodPost, "http://shieldwaf-preview"+req.Path, nil)
	if err != nil {
		return APIRatePreviewResult{}, err
	}
	httpReq.Method = req.Method

	result := APIRatePreviewResult{
		FeatureEnabled: featureEnabled,
		RulesCount:     len(rules),
		CountMode:      req.CountMode,
		Method:         req.Method,
		Path:           req.Path,
		Status:         req.Status,
	}
	if len(rules) == 0 {
		result.Reason = "no_rules"
		return result, nil
	}

	rule, dimension, ok := chooseAPIRateRule(
		rules, httpReq, req.CountMode, req.Status,
		s.store.Setting("api_path_normalize"), s.pathTemplateRules(),
	)
	if !ok {
		result.Reason = "no_enabled_rule_matches_method_path_status_or_count_mode"
		return result, nil
	}

	result.Matched = true
	result.Rule = &rule
	result.Dimension = dimension
	result.KeyTemplate = apiRateRuleKey(rule.ID, dimension, "{ip}", "{host}")
	result.Threshold = rule.Threshold
	result.Window = rule.Window
	result.BanMinutes = rule.BanMinutes
	result.EnforcementEnabled = featureEnabled
	if !featureEnabled {
		result.Reason = "rule_matches_but_structured_api_rate_feature_is_disabled"
	}
	return result, nil
}

func decodeAPIRatePreviewRequest(body map[string]any) (APIRatePreviewRequest, error) {
	var req APIRatePreviewRequest
	raw, err := json.Marshal(body)
	if err != nil {
		return req, err
	}
	err = json.Unmarshal(raw, &req)
	return req, err
}
