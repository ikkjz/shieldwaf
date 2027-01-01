package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
)

const (
	pathNormOff         = "off"
	pathNormNumeric     = "numeric"
	pathNormNumericUUID = "numeric_uuid"
	pathGroupOff        = "off"
	pathGroupTemplate   = "template"
	pathGroupExact      = "path"

	pathCustomRulesSetting = "api_path_custom_rules"
	maxPathTemplateRules   = 12
	maxPathTemplateBytes   = 4096
)

var (
	uuidPathSegment     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	pathTemplateIDRegex = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

	pathRuleCacheMu   sync.Mutex
	pathRuleCacheRaw  string
	pathRuleCacheList []PathTemplateRule
)

// PathTemplateRule 是可选的自定义路径参数聚合规则。
// Pattern 对去除 query 后的完整路径做大小写不敏感正则匹配，Template 支持正则替换变量。
type PathTemplateRule struct {
	ID       string `json:"id"`
	Name     string `json:"name,omitempty"`
	Enabled  *bool  `json:"enabled,omitempty"`
	Pattern  string `json:"pattern"`
	Template string `json:"template"`

	re *regexp.Regexp `json:"-"`
}

// cleanPathForGrouping 去掉 query，仅用于统计/配额维度；不修改原始请求路径。
func cleanPathForGrouping(path string) string {
	path = strings.TrimSpace(path)
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	if path == "" {
		return "/"
	}
	return path
}

func isNumericPathSegment(seg string) bool {
	if seg == "" || len(seg) > 19 {
		return false
	}
	for _, r := range seg {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// normalizePathTemplate 将路径参数段聚合为模板。默认仅聚合纯数字 ID；
// numeric_uuid 模式额外聚合标准 UUID。原始 path 仍保留在事件详情和规则匹配中。
func normalizePathTemplate(path, mode string) string {
	return normalizePathTemplateWithRules(path, mode, nil)
}

// normalizePathTemplateWithRules 先应用显式自定义正则规则，再执行内置数字/UUID 归一化。
// 自定义规则只影响统计/配额分组，不修改代理转发、事件原始 path 或精确规则匹配。
func normalizePathTemplateWithRules(path, mode string, rules []PathTemplateRule) string {
	path = cleanPathForGrouping(path)
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == pathNormOff || mode == "" {
		return strings.ToLower(path)
	}

	for _, rule := range rules {
		if (rule.Enabled != nil && !*rule.Enabled) || rule.re == nil || rule.Template == "" {
			continue
		}
		if replaced := rule.re.ReplaceAllString(path, rule.Template); replaced != path {
			path = replaced
			break
		}
	}

	segments := strings.Split(path, "/")
	for i, seg := range segments {
		if seg == "" {
			continue
		}
		if isNumericPathSegment(seg) {
			segments[i] = "{id}"
			continue
		}
		if mode == pathNormNumericUUID && uuidPathSegment.MatchString(seg) {
			segments[i] = "{uuid}"
		}
	}
	return strings.ToLower(strings.Join(segments, "/"))
}

func normalizePathTemplateRules(raw string) ([]PathTemplateRule, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []PathTemplateRule{}, nil
	}
	if len(raw) > maxPathTemplateBytes {
		return nil, fmt.Errorf("自定义路径模板配置不能超过 %d 字节", maxPathTemplateBytes)
	}
	var rules []PathTemplateRule
	if err := json.Unmarshal([]byte(raw), &rules); err != nil {
		return nil, fmt.Errorf("自定义路径模板 JSON 无法解析: %w", err)
	}
	if len(rules) > maxPathTemplateRules {
		return nil, fmt.Errorf("最多配置 %d 条自定义路径模板", maxPathTemplateRules)
	}

	seen := map[string]struct{}{}
	for i := range rules {
		rule := &rules[i]
		if rule.ID == "" {
			rule.ID = fmt.Sprintf("PATH-TPL-%02d", i+1)
		}
		rule.ID = strings.TrimSpace(rule.ID)
		if !pathTemplateIDRegex.MatchString(rule.ID) {
			return nil, fmt.Errorf("第 %d 条路径模板 ID 只能包含字母、数字、下划线和连字符（1-64 位）", i+1)
		}
		if _, ok := seen[rule.ID]; ok {
			return nil, fmt.Errorf("路径模板 ID 重复: %s", rule.ID)
		}
		seen[rule.ID] = struct{}{}

		if rule.Enabled == nil {
			enabled := true
			rule.Enabled = &enabled
		}
		rule.Pattern = strings.TrimSpace(rule.Pattern)
		rule.Template = strings.TrimSpace(rule.Template)
		if rule.Pattern == "" {
			return nil, fmt.Errorf("路径模板 %s 缺少 pattern 正则", rule.ID)
		}
		if rule.Template == "" {
			return nil, fmt.Errorf("路径模板 %s 缺少 template 替换值", rule.ID)
		}
		if len(rule.Template) > 128 {
			return nil, fmt.Errorf("路径模板 %s 的 template 不能超过 128 字符", rule.ID)
		}
		re, err := regexp.Compile("(?i)" + rule.Pattern)
		if err != nil {
			return nil, fmt.Errorf("路径模板 %s 正则无效: %w", rule.ID, err)
		}
		rule.re = re
	}
	return rules, nil
}

func canonicalPathTemplateRulesJSON(rules []PathTemplateRule) (string, error) {
	if rules == nil {
		rules = []PathTemplateRule{}
	}
	data, err := json.Marshal(rules)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func pathTemplateRulesForRaw(raw string) []PathTemplateRule {
	raw = strings.TrimSpace(raw)
	pathRuleCacheMu.Lock()
	if pathRuleCacheRaw == raw {
		rules := pathRuleCacheList
		pathRuleCacheMu.Unlock()
		return rules
	}
	pathRuleCacheMu.Unlock()

	rules, err := normalizePathTemplateRules(raw)
	if err != nil {
		rules = nil
	}

	pathRuleCacheMu.Lock()
	pathRuleCacheRaw = raw
	pathRuleCacheList = rules
	pathRuleCacheMu.Unlock()
	return rules
}

func (s *Server) pathTemplateRules() []PathTemplateRule {
	if s == nil || s.store == nil {
		return nil
	}
	return pathTemplateRulesForRaw(s.store.Setting(pathCustomRulesSetting))
}

func (s *Server) normalizeRequestPathTemplate(path string) string {
	mode := ""
	if s != nil && s.store != nil {
		mode = s.store.Setting("api_path_normalize")
	}
	return normalizePathTemplateWithRules(path, mode, s.pathTemplateRules())
}

// pathGroupForRequest 返回 API 配额/异常检测使用的路径组。
// exact=true 时使用实际路径；template=true 时按配置归一化；两者都关闭时返回空字符串。
func pathGroupForRequest(requestPath, scope, normalizeMode string, customRules ...[]PathTemplateRule) (group string, usePath bool) {
	var rules []PathTemplateRule
	if len(customRules) > 0 {
		rules = customRules[0]
	}
	scope = strings.ToLower(strings.TrimSpace(scope))
	switch scope {
	case pathGroupExact, "exact":
		return cleanPathForGrouping(requestPath), true
	case pathGroupTemplate, "normalized":
		return normalizePathTemplateWithRules(requestPath, normalizeMode, rules), true
	default:
		return "", false
	}
}
