package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

// ---------------------------------------------------------------- AI 攻击研判与总结

// aiConfig 读取 AI 设置；API Key 允许用环境变量 SHIELDWAF_AI_API_KEY 覆盖（优先于设置项）。
func (s *Server) aiConfig() (enabled bool, base, model, key string) {
	enabled = s.store.SettingBool("ai_enabled", false)
	base = strings.TrimRight(strings.TrimSpace(s.store.Setting("ai_api_base")), "/")
	if base == "" {
		base = "https://api.openai.com/v1"
	}
	model = strings.TrimSpace(s.store.Setting("ai_model"))
	if model == "" {
		model = "gpt-4o-mini"
	}
	key = strings.TrimSpace(os.Getenv("SHIELDWAF_AI_API_KEY"))
	if key == "" {
		key = strings.TrimSpace(s.store.Setting("ai_api_key"))
	}
	return
}

func (s *Server) aiStatus() map[string]any {
	enabled, base, model, key := s.aiConfig()
	s.aiMu.Lock()
	last := s.lastAI
	s.aiMu.Unlock()
	return map[string]any{
		"enabled": enabled, "configured": key != "", "base": base, "model": model,
		"last_summary": last,
		"note":         "未配置 API Key 或 ai_enabled=0 时，使用本地规则研判（不调用外部模型）。",
	}
}

type aiDigest struct {
	Hours       int              `json:"hours"`
	Requests    int64            `json:"requests"`
	Events      int              `json:"events"`
	Blocked     int              `json:"blocked"`
	Observe     int              `json:"observe"`
	ByCategory  map[string]int   `json:"by_category"`
	ByAction    map[string]int   `json:"by_action"`
	TopRules    []map[string]any `json:"top_rules"`
	TopIPs      []map[string]any `json:"top_ips"`
	TopPaths    []map[string]any `json:"top_paths"`
	SampleNotes []string         `json:"sample_notes"`
}

// buildAIDigest 汇总最近 hours 小时的攻击情况（不包含完整 URL 与请求体，避免外发敏感数据）。
func (s *Server) buildAIDigest(hours int) aiDigest {
	if hours <= 0 {
		hours = 24
	}
	now := time.Now()
	since := float64(now.Add(-time.Duration(hours) * time.Hour).Unix())
	d := aiDigest{Hours: hours, ByCategory: map[string]int{}, ByAction: map[string]int{}}
	evs := s.store.Events(EventFilter{Limit: 5000})
	for _, e := range evs {
		if e.Ts < since {
			continue
		}
		d.Events++
		d.ByAction[e.Action]++
		if e.Category != "" {
			d.ByCategory[e.Category]++
		}
		if e.Action == "block" || e.Action == "ban" || e.Action == "cc" {
			d.Blocked++
		} else if e.Action == "observe" || e.Action == "log" {
			d.Observe++
		}
	}
	for _, r := range s.store.TopRules(since, 10) {
		d.TopRules = append(d.TopRules, map[string]any{"rule": r.RuleID, "category": r.Category, "count": r.Count})
	}
	for _, ip := range s.store.TopIPs(since, 10) {
		d.TopIPs = append(d.TopIPs, map[string]any{"ip": ip.IP, "count": ip.Count})
	}
	// 路径模板排行（TopPaths 用 path 原文，截断到 80 字符）
	pathCount := map[string]int{}
	for _, e := range evs {
		if e.Ts < since {
			continue
		}
		p := e.Path
		if i := strings.IndexAny(p, "?#"); i > 0 {
			p = p[:i]
		}
		if len(p) > 80 {
			p = p[:80]
		}
		if p != "" {
			pathCount[p]++
		}
	}
	type pc struct {
		p string
		n int
	}
	var pcs []pc
	for p, n := range pathCount {
		pcs = append(pcs, pc{p, n})
	}
	sort.Slice(pcs, func(i, j int) bool { return pcs[i].n > pcs[j].n })
	for i := 0; i < len(pcs) && i < 8; i++ {
		d.TopPaths = append(d.TopPaths, map[string]any{"path": pcs[i].p, "count": pcs[i].n})
	}
	// 最近若干条事件的「类别 + 动作 + 详情」摘要（最多 20 条，详情已截断）
	n := 0
	for i := len(evs) - 1; i >= 0 && n < 20; i-- {
		e := evs[i]
		if e.Ts < since {
			break
		}
		detail := e.Detail
		if len([]rune(detail)) > 60 {
			detail = string([]rune(detail)[:60])
		}
		d.SampleNotes = append(d.SampleNotes, fmt.Sprintf("%s | %s | %s | %s", e.Category, e.Action, e.RuleID, detail))
		n++
	}
	stats := s.StatsSnapshot()
	d.Requests = stats["requests"]
	return d
}

func categoryLabel(c string) string {
	switch c {
	case "sqli":
		return "SQL 注入"
	case "xss":
		return "XSS 跨站脚本"
	case "rce":
		return "命令执行/代码注入"
	case "traversal":
		return "路径穿越"
	case "sensitive":
		return "敏感文件探测"
	case "scanner":
		return "扫描器"
	case "protocol":
		return "协议异常"
	case "upload":
		return "恶意上传"
	case "cve":
		return "CVE 漏洞利用"
	case "crs":
		return "OWASP CRS"
	case "bot":
		return "爬虫/机器人"
	case "geo":
		return "地域限制"
	case "intel":
		return "威胁情报"
	case "idc":
		return "IDC 数据中心"
	case "compose":
		return "编排规则"
	case "ban":
		return "封禁"
	case "cc":
		return "CC 限流"
	case "bruteforce":
		return "登录爆破"
	case "honeypot":
		return "蜜罐"
	case "tlsfp":
		return "TLS 指纹"
	case "waiting_room":
		return "等待室"
	}
	return c
}

// heuristicSummary 本地规则研判：不调用外部模型，根据统计给出结论与建议。
func heuristicSummary(d aiDigest) string {
	var b strings.Builder
	if d.Events == 0 {
		return fmt.Sprintf("过去 %d 小时没有需要关注的安全事件（WAF 累计处理请求 %d 次）。", d.Hours, d.Requests)
	}
	fmt.Fprintf(&b, "过去 %d 小时共记录 %d 条安全事件（拦截 %d 条、观察 %d 条）。", d.Hours, d.Events, d.Blocked, d.Observe)
	if d.Observe > 0 && d.Observe*2 >= d.Events {
		b.WriteString("观察模式事件占比较高，建议确认误报后再切到拦截。")
	}
	type kv struct {
		k string
		v int
	}
	var cats []kv
	for k, v := range d.ByCategory {
		cats = append(cats, kv{k, v})
	}
	sort.Slice(cats, func(i, j int) bool { return cats[i].v > cats[j].v })
	if len(cats) > 0 {
		b.WriteString("主要攻击类型：")
		for i := 0; i < len(cats) && i < 4; i++ {
			fmt.Fprintf(&b, "%s %d 条", categoryLabel(cats[i].k), cats[i].v)
			if i < 3 && i < len(cats)-1 {
				b.WriteString("、")
			}
		}
		b.WriteString("。")
	}
	if len(d.TopRules) > 0 {
		fmt.Fprintf(&b, "命中最多的规则：%v（%v 次）。", d.TopRules[0]["rule"], d.TopRules[0]["count"])
	}
	if len(d.TopIPs) > 0 {
		fmt.Fprintf(&b, "攻击最频繁的来源 IP：%v（%v 次）。", d.TopIPs[0]["ip"], d.TopIPs[0]["count"])
	}
	// 建议
	var advice []string
	top := ""
	if len(cats) > 0 {
		top = cats[0].k
	}
	switch top {
	case "sqli", "xss", "rce", "traversal", "cve", "crs":
		advice = append(advice, "对高频来源 IP 做临时封禁或加入威胁情报库")
	case "cc", "bruteforce":
		advice = append(advice, "检查 CC 限流阈值与登录爆破策略，必要时开启等待室或 PoW 挑战")
	case "bot", "scanner":
		advice = append(advice, "检查爬虫防护与假蜘蛛校验是否开启")
	case "geo", "intel", "idc":
		advice = append(advice, "确认地域/情报/IDC 名单是否过宽，避免误伤正常用户")
	}
	if d.Blocked > 0 && len(d.TopIPs) > 0 {
		advice = append(advice, "如为护网/攻防演练期间，可开启护网模式（HW）统一升级为拦截")
	}
	if len(advice) > 0 {
		b.WriteString("建议：" + strings.Join(advice, "；") + "。")
	}
	return b.String()
}

// aiSummarize 生成研判总结：配置了模型则调用 OpenAI 兼容的 /chat/completions，否则用本地规则研判。
func (s *Server) aiSummarize(hours int) map[string]any {
	d := s.buildAIDigest(hours)
	enabled, base, model, key := s.aiConfig()
	result := map[string]any{
		"generated_at": float64(time.Now().Unix()), "hours": d.Hours, "digest": d,
		"source": "heuristic", "model": "", "summary": "", "error": "",
	}
	if enabled && key != "" {
		text, err := callLLM(base, model, key, d)
		if err == nil && strings.TrimSpace(text) != "" {
			result["source"] = "llm"
			result["model"] = model
			result["summary"] = strings.TrimSpace(text)
		} else {
			result["error"] = fmt.Sprintf("调用模型失败，已回退本地研判: %v", err)
		}
	}
	if result["summary"] == "" {
		result["summary"] = heuristicSummary(d)
	}
	s.aiMu.Lock()
	s.lastAI = result
	s.aiMu.Unlock()
	return result
}

func callLLM(base, model, key string, d aiDigest) (string, error) {
	sys := "你是一名网站安全运营分析员。根据给定的 WAF 统计数据，用中文写一段 150-300 字的攻击研判与处置建议。" +
		"只依据数据，不要编造；给出风险等级（低/中/高）、主要攻击类型、最需处理的对象和 2-3 条可执行建议。"
	user, _ := json.MarshalIndent(d, "", " ")
	payload := map[string]any{
		"model": model,
		"messages": []map[string]string{
			{"role": "system", "content": sys},
			{"role": "user", "content": "以下是最近 " + fmt.Sprint(d.Hours) + " 小时的统计（JSON）：\n" + string(user)},
		},
		"temperature": 0.2,
		"max_tokens":  600,
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequest("POST", base+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data))[:minInt(len(data), 200)])
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", err
	}
	if len(out.Choices) == 0 {
		return "", fmt.Errorf("模型返回为空")
	}
	return out.Choices[0].Message.Content, nil
}
