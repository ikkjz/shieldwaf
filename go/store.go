package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- 数据结构

type Rule struct {
	RuleID    string `json:"rule_id"`
	Name      string `json:"name"`
	Category  string `json:"category"`
	Target    string `json:"target"`
	Pattern   string `json:"pattern"`
	Severity  int    `json:"severity"`
	Action    string `json:"action"`
	Enabled   bool   `json:"enabled"`
	Builtin   bool   `json:"builtin"`
	CVE       string `json:"cve,omitempty"`
	Note      string `json:"note,omitempty"`
	UpdatedAt int64  `json:"updated_at,omitempty"`
}

type override struct {
	Enabled *bool  `json:"enabled,omitempty"`
	Action  string `json:"action,omitempty"`
}

type Ban struct {
	IP        string  `json:"ip"`
	Until     float64 `json:"until"`
	Reason    string  `json:"reason"`
	CreatedAt float64 `json:"created_at"`
	CreatedBy string  `json:"created_by"`
}

type Event struct {
	ID       int64   `json:"id"`
	Ts       float64 `json:"ts"`
	IP       string  `json:"ip"`
	Host     string  `json:"host"`
	Method   string  `json:"method"`
	Path     string  `json:"path"`
	RuleID   string  `json:"rule_id"`
	Category string  `json:"category"`
	Action   string  `json:"action"`
	Status   int     `json:"status"`
	UA       string  `json:"ua"`
	Detail   string  `json:"detail"`
	Country  string  `json:"country,omitempty"`
}

type Whitelist struct {
	ID           int            `json:"id"`
	Kind         string         `json:"kind"` // ip / path / rule / param / field
	Value        string         `json:"value"`
	Note         string         `json:"note"`
	CreatedAt    float64        `json:"created_at"`
	PathPrefix   string         `json:"path_prefix,omitempty"`
	ParamName    string         `json:"param_name,omitempty"`
	FieldName    string         `json:"field_name,omitempty"`
	Location     string         `json:"location,omitempty"` // query / body / json / form / multipart
	RuleID       string         `json:"rule_id,omitempty"`
	ValuePattern string         `json:"value_pattern,omitempty"`
	ValueRegex   *regexp.Regexp `json:"-"`

	// 命中统计由 whitelist_hits.json 合并到 API 输出，不写入 whitelist.json。
	HitCount    int64   `json:"hit_count,omitempty"`
	LastHitAt   float64 `json:"last_hit_at,omitempty"`
	LastHitPath string  `json:"last_hit_path,omitempty"`
	LastHitRule string  `json:"last_hit_rule,omitempty"`
	LastHitIP   string  `json:"last_hit_ip,omitempty"`
}

type WhitelistHit struct {
	ID         int     `json:"id"`
	Count      int64   `json:"count"`
	LastHitAt  float64 `json:"last_hit_at"`
	LastPath   string  `json:"last_path,omitempty"`
	LastRuleID string  `json:"last_rule_id,omitempty"`
	LastIP     string  `json:"last_ip,omitempty"`
}

type compiledRule struct {
	Rule
	re *regexp.Regexp
}

const maxEventsInMemory = 5000

// Store 是全部持久化状态：设置、规则、封禁、事件、白名单、站点模式。
type Store struct {
	mu sync.RWMutex

	cfg Config

	settings  map[string]string
	builtin   []Rule
	custom    []Rule
	overrides map[string]override
	rules     []Rule // 生效规则（内置 + 自定义，已套用覆盖）
	compiled  []compiledRule

	bans      map[string]*Ban
	events    []Event
	eventHead int // logical oldest event once the buffer wraps
	nextEvent int64

	whitelist []Whitelist
	nextWLID  int
	wlHits    map[int]*WhitelistHit

	sites          map[string]string
	eventWrites    int
	lastWlHitFlush time.Time

	// v2.33：按小时累计的长期统计（stats_hourly.json）
	rollup      map[int64]*rollupBucket
	rollupDirty bool

	secretKey       []byte
	secretKeyLoaded bool
}

// NewStore 读取数据目录（不存在则创建并写入默认值）。
func NewStore(cfg Config) (*Store, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{
		cfg:       cfg,
		settings:  map[string]string{},
		overrides: map[string]override{},
		bans:      map[string]*Ban{},
		sites:     map[string]string{},
		wlHits:    map[int]*WhitelistHit{},
		rollup:    map[int64]*rollupBucket{},
	}
	s.builtin = loadBuiltinRules()

	// 设置：默认值 + 用户覆盖
	def := DefaultSettings()
	for k, v := range def {
		s.settings[k] = v
	}
	var saved map[string]string
	migratedSecret := false
	if readJSON(s.path("settings.json"), &saved) {
		decrypted := s.decryptSettingsFromDisk(saved)
		for k, v := range decrypted {
			if _, ok := def[k]; !ok {
				continue
			}
			if isSensitiveSettingKey(k) && saved[k] != "" && !strings.HasPrefix(saved[k], secretCipherPrefix) {
				migratedSecret = true
			}
			s.settings[k] = v
		}
	}
	if migratedSecret {
		// 首次启动时把旧明文敏感字段原地迁移为 AES-GCM 密文；内存中仍为明文供运行时使用。
		_ = writeFileJSON(s.path("settings.json"), s.encryptSettingsForDisk(s.settings))
	}
	var custom []Rule
	if readJSON(s.path("rules_custom.json"), &custom) {
		s.custom = custom
	}
	if readJSON(s.path("rules_overrides.json"), &s.overrides) && s.overrides == nil {
		s.overrides = map[string]override{}
	}
	var bans []Ban
	if readJSON(s.path("bans.json"), &bans) {
		for i := range bans {
			b := bans[i]
			if b.Until > float64(time.Now().Unix()) {
				s.bans[b.IP] = &b
			}
		}
		if len(s.bans) != len(bans) {
			// 启动时清理已过期封禁，避免 bans.json 无限累积；写入失败不阻断启动。
			_ = writeFileJSON(s.path("bans.json"), s.bansSliceLocked())
		}
	}
	if readJSON(s.path("whitelist.json"), &s.whitelist) {
		for i := range s.whitelist {
			w := &s.whitelist[i]
			if w.ID > s.nextWLID {
				s.nextWLID = w.ID
			}
			if (w.Kind == "param" || w.Kind == "field") && w.ValuePattern != "" {
				if re, err := regexp.Compile(w.ValuePattern); err == nil {
					w.ValueRegex = re
				}
			}
		}
	}
	var wlHits []WhitelistHit
	if readJSON(s.path("whitelist_hits.json"), &wlHits) {
		for i := range wlHits {
			h := wlHits[i]
			if h.ID > 0 {
				s.wlHits[h.ID] = &h
			}
		}
	}
	if readJSON(s.path("sites.json"), &s.sites) && s.sites == nil {
		s.sites = map[string]string{}
	}
	s.loadEvents()
	s.loadRollup()
	s.rebuildLocked()
	return s, nil
}

func (s *Store) path(name string) string { return filepath.Join(s.cfg.DataDir, name) }

func readJSON(path string, v any) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	if err := json.Unmarshal(data, v); err != nil {
		return false
	}
	return true
}

func writeFileJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ---------------------------------------------------------------- events

func (s *Store) loadEvents() {
	s.loadEventFile(s.path("events.jsonl.1"))
	s.loadEventFile(s.path("events.jsonl"))
	// Sanitize only the retained window, including older log formats.
	for i := range s.events {
		s.events[i] = redactEvent(s.events[i])
	}
}

func (s *Store) loadEventFile(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		var e Event
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		e.Country = ""
		s.rememberEvent(e)
		if e.ID > s.nextEvent {
			s.nextEvent = e.ID
		}
	}
}

func (s *Store) rememberEvent(e Event) {
	if len(s.events) < maxEventsInMemory {
		if len(s.events) == cap(s.events) {
			limit := min(max(64, 2*len(s.events)), maxEventsInMemory)
			next := make([]Event, len(s.events), limit)
			copy(next, s.events)
			s.events = next
		}
		s.events = append(s.events, e)
		return
	}
	s.events[s.eventHead] = e
	s.eventHead++
	if s.eventHead == maxEventsInMemory {
		s.eventHead = 0
	}
}

func (s *Store) eventAt(i int) Event {
	i += s.eventHead
	if i >= len(s.events) {
		i -= len(s.events)
	}
	return s.events[i]
}

// AddEvent 写一条事件（内存环形 + 追加 events.jsonl）。
func (s *Store) AddEvent(e Event) Event {
	e.Country = ""
	e = redactEvent(e)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextEvent++
	e.ID = s.nextEvent
	if e.Ts == 0 {
		e.Ts = float64(time.Now().UnixNano()) / 1e9
	}
	s.rememberEvent(e)
	s.rollupAdd(e)
	if s.eventWrites%64 == 0 && s.rollupDirty {
		s.flushRollupLocked()
	}
	if line, err := json.Marshal(e); err == nil {
		path := s.path("events.jsonl")
		if f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			f.Write(append(line, '\n'))
			f.Close()
		}
		// 日志轮转：每 256 条检查一次大小，超过上限就转成 events.jsonl.1（只保留 1 份历史）
		s.eventWrites++
		if s.eventWrites%256 == 0 {
			if st, err := os.Stat(path); err == nil && st.Size() > eventLogMaxBytes() {
				_ = os.Remove(path + ".1")
				_ = os.Rename(path, path+".1")
			}
		}
	}
	return e
}

// eventLogMaxBytes 事件日志单文件上限（默认 50MB，可用 SHIELDWAF_EVENT_LOG_MAX_MB 覆盖）。
func eventLogMaxBytes() int64 {
	if v := strings.TrimSpace(os.Getenv("SHIELDWAF_EVENT_LOG_MAX_MB")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return int64(n) * 1024 * 1024
		}
	}
	return 50 * 1024 * 1024
}

type EventFilter struct {
	Limit    int
	IP       string
	Rule     string
	Action   string
	Host     string
	Category string
	Status   int
	Since    int64
	Until    int64
	Country  string
	URI      string
	ExactURI bool
	UA       string
	geo      *GeoDB
}

func (s *Store) Events(f EventFilter) []Event {
	return s.filteredEvents(f, 1000)
}

func (s *Store) filteredEvents(f EventFilter, maxLimit int) []Event {
	// Only redacted events enter the ring, both on append and at startup.
	s.mu.RLock()
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	limit = min(limit, maxLimit, len(s.events))
	out := make([]Event, 0, limit)
	for i := len(s.events) - 1; i >= 0 && len(out) < limit; i-- {
		e := s.eventAt(i)
		if f.IP != "" && e.IP != f.IP {
			continue
		}
		if f.Rule != "" && e.RuleID != f.Rule {
			continue
		}
		if f.Action != "" && e.Action != f.Action {
			continue
		}
		if f.Host != "" && !strings.EqualFold(e.Host, f.Host) {
			continue
		}
		if f.Category != "" && e.Category != f.Category ||
			f.Status != 0 && e.Status != f.Status ||
			f.Since != 0 && e.Ts < float64(f.Since) ||
			f.Until != 0 && e.Ts >= float64(f.Until) {
			continue
		}
		if f.URI != "" {
			if f.ExactURI && (e.Path == "" || cleanPathForGrouping(e.Path) != f.URI) ||
				!f.ExactURI && !strings.Contains(e.Path, f.URI) {
				continue
			}
		}
		if f.UA != "" && !strings.Contains(e.UA, f.UA) {
			continue
		}
		if f.Country != "" {
			e.Country = f.geo.Lookup(e.IP)
			if e.Country != f.Country {
				continue
			}
		}
		out = append(out, e)
	}
	s.mu.RUnlock()
	if f.Country == "" && f.geo != nil {
		for i := range out {
			out[i].Country = f.geo.Lookup(out[i].IP)
		}
	}
	return out
}

// CountEvents 统计 since 之后的事件数（action 为空表示全部）。
func (s *Store) CountEvents(since float64, action string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, e := range s.events {
		if e.Ts < since {
			continue
		}
		if action != "" && e.Action != action {
			continue
		}
		n++
	}
	return n
}

// EventSummary 聚合时间窗口内的事件维度，供面板概览和可观测性接口使用。
type EventSummary struct {
	Since      float64        `json:"since"`
	Total      int            `json:"total"`
	ByAction   map[string]int `json:"by_action"`
	ByCategory map[string]int `json:"by_category"`
	ByHost     map[string]int `json:"by_host"`
	ByStatus   map[string]int `json:"by_status"`
}

func eventSummaryKey(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "unknown"
	}
	return v
}

func addEventSummaryCount(m map[string]int, key string) {
	m[eventSummaryKey(key)]++
}

// EventSummary 统计 since 之后的事件按动作、类别、Host 和状态码分布。
func (s *Store) EventSummary(since float64) EventSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := EventSummary{
		Since:      since,
		ByAction:   map[string]int{},
		ByCategory: map[string]int{},
		ByHost:     map[string]int{},
		ByStatus:   map[string]int{},
	}
	for _, e := range s.events {
		if e.Ts < since {
			continue
		}
		out.Total++
		addEventSummaryCount(out.ByAction, e.Action)
		addEventSummaryCount(out.ByCategory, e.Category)
		addEventSummaryCount(out.ByHost, e.Host)
		addEventSummaryCount(out.ByStatus, strconv.Itoa(e.Status))
	}
	return out
}

type hourBucket struct {
	Hour    int64 `json:"hour"`
	Total   int   `json:"total"`
	Blocked int   `json:"blocked"`
}

func (s *Store) HourlyStats(hours int) []hourBucket {
	s.mu.RLock()
	defer s.mu.RUnlock()
	since := time.Now().Unix() - int64(hours)*3600
	agg := map[int64]*hourBucket{}
	for _, e := range s.events {
		if int64(e.Ts) < since {
			continue
		}
		h := int64(e.Ts) / 3600
		b := agg[h]
		if b == nil {
			b = &hourBucket{Hour: h}
			agg[h] = b
		}
		b.Total++
		if e.Action == "block" || e.Action == "ban" || e.Action == "cc" {
			b.Blocked++
		}
	}
	// v2.33：叠加按小时持久化的长期统计（stats_hourly.json）。同一小时取两者中较大的计数：
	// rollup 记录了所有 AddEvent（包括已滚出内存环的旧事件），通常 ≥ 内存计数。
	for hour, rb := range s.rollup {
		if hour*3600 < since || rb == nil {
			continue
		}
		b := agg[hour]
		if b == nil {
			b = &hourBucket{Hour: hour}
			agg[hour] = b
		}
		if rb.Total > b.Total {
			b.Total = rb.Total
		}
		if rb.Blocked > b.Blocked {
			b.Blocked = rb.Blocked
		}
	}
	out := make([]hourBucket, 0, len(agg))
	for _, b := range agg {
		out = append(out, *b)
	}
	sortHourBuckets(out)
	return out
}

type ruleCount struct {
	RuleID   string `json:"rule_id"`
	Category string `json:"category"`
	Count    int    `json:"count"`
}

func (s *Store) TopRules(since float64, limit int) []ruleCount {
	s.mu.RLock()
	defer s.mu.RUnlock()
	agg := map[string]*ruleCount{}
	for _, e := range s.events {
		if e.Ts < since || e.RuleID == "" {
			continue
		}
		key := e.RuleID + "|" + e.Category
		rc := agg[key]
		if rc == nil {
			rc = &ruleCount{RuleID: e.RuleID, Category: e.Category}
			agg[key] = rc
		}
		rc.Count++
	}
	out := make([]ruleCount, 0, len(agg))
	for _, rc := range agg {
		out = append(out, *rc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

type ipCount struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
}

func (s *Store) TopIPs(since float64, limit int) []ipCount {
	s.mu.RLock()
	defer s.mu.RUnlock()
	agg := map[string]int{}
	for _, e := range s.events {
		if e.Ts < since || (e.Action != "block" && e.Action != "ban" && e.Action != "cc") {
			continue
		}
		agg[e.IP]++
	}
	out := make([]ipCount, 0, len(agg))
	for ip, n := range agg {
		out = append(out, ipCount{IP: ip, Count: n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

type pathCount struct {
	Path     string `json:"path"`
	Template string `json:"template,omitempty"`
	Count    int    `json:"count"`
	Blocked  int    `json:"blocked"`
}

// TopPaths 按路径统计事件。normalizeMode 为 numeric/numeric_uuid 时，
// 数字或 UUID 路径段会聚合为模板；原始事件中的 path 字段不会被改写。
func (s *Store) TopPaths(since float64, limit int, normalizeMode string) []pathCount {
	customRules := pathTemplateRulesForRaw(s.Setting(pathCustomRulesSetting))
	s.mu.RLock()
	defer s.mu.RUnlock()
	normalizeMode = strings.ToLower(strings.TrimSpace(normalizeMode))
	normalize := normalizeMode != "" && normalizeMode != pathNormOff
	agg := map[string]*pathCount{}
	for i := range s.events {
		e := s.eventAt(i)
		if e.Ts < since || e.Path == "" {
			continue
		}
		exact := cleanPathForGrouping(e.Path)
		key := exact
		template := ""
		if normalize {
			template = normalizePathTemplateWithRules(exact, normalizeMode, customRules)
			key = template
		}
		pc := agg[key]
		if pc == nil {
			pc = &pathCount{Path: exact, Template: template}
			agg[key] = pc
		}
		pc.Count++
		switch e.Action {
		case "block", "ban", "rate", "cc":
			pc.Blocked++
		}
	}
	out := make([]pathCount, 0, len(agg))
	for _, pc := range agg {
		out = append(out, *pc)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Path < out[j].Path
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// ---------------------------------------------------------------- settings

func (s *Store) Setting(key string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.settings[key]
}

func (s *Store) SettingInt(key string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(s.Setting(key))); err == nil {
		return n
	}
	return def
}

func (s *Store) SettingFloat(key string, def float64) float64 {
	if v, err := strconv.ParseFloat(strings.TrimSpace(s.Setting(key)), 64); err == nil {
		return v
	}
	return def
}

func (s *Store) SettingBool(key string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(s.Setting(key))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

func (s *Store) AllSettings() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]string, len(s.settings))
	for k, v := range s.settings {
		out[k] = v
	}
	return out
}

func (s *Store) SetSetting(key, value string) error {
	s.mu.Lock()
	if _, ok := s.settings[key]; !ok {
		s.mu.Unlock()
		return errors.New("未知的设置项: " + key)
	}
	s.settings[key] = value
	cp := make(map[string]string, len(s.settings))
	for k, v := range s.settings {
		cp[k] = v
	}
	s.mu.Unlock()
	return writeFileJSON(s.path("settings.json"), s.encryptSettingsForDisk(cp))
}

// ---------------------------------------------------------------- rules

func (s *Store) rebuildLocked() {
	rules := make([]Rule, 0, len(s.builtin)+len(s.custom))
	for _, b := range s.builtin {
		if ov, ok := s.overrides[b.RuleID]; ok {
			if ov.Enabled != nil {
				b.Enabled = *ov.Enabled
			}
			if ov.Action != "" {
				b.Action = ov.Action
			}
		}
		rules = append(rules, b)
	}
	rules = append(rules, s.custom...)
	s.rules = rules

	compiled := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			continue
		}
		compiled = append(compiled, compiledRule{Rule: r, re: re})
	}
	s.compiled = compiled
}

// Rules 返回合并后的规则列表（内置 + 自定义）。
func (s *Store) Rules() []Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Rule, len(s.rules))
	copy(out, s.rules)
	return out
}

func (s *Store) Compiled() []compiledRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.compiled // 只读切片，调用方不得修改
}

func (s *Store) GetRule(id string) (Rule, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.rules {
		if r.RuleID == id {
			return r, true
		}
	}
	return Rule{}, false
}

// SaveRule 保存规则：内置规则只能改 enabled/action，自定义规则可增改。
func (s *Store) SaveRule(in Rule) (Rule, error) {
	id := strings.TrimSpace(in.RuleID)
	if id == "" {
		return Rule{}, errors.New("rule_id 必填")
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_.\-]{2,40}$`).MatchString(id) {
		return Rule{}, errors.New("rule_id 只能包含字母、数字、_ . -")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, b := range s.builtin {
		if b.RuleID == id {
			ov := s.overrides[id]
			en := in.Enabled
			ov.Enabled = &en
			act := in.Action
			if act != "block" && act != "log" {
				act = b.Action
			}
			ov.Action = act
			s.overrides[id] = ov
			s.rebuildLocked()
			if err := writeFileJSON(s.path("rules_overrides.json"), s.overrides); err != nil {
				return Rule{}, err
			}
			for _, r := range s.rules {
				if r.RuleID == id {
					return r, nil
				}
			}
		}
	}

	if strings.TrimSpace(in.Pattern) == "" {
		return Rule{}, errors.New("pattern 必填")
	}
	if _, err := regexp.Compile(in.Pattern); err != nil {
		return Rule{}, errors.New("正则无法编译: " + err.Error())
	}
	if in.Target == "" {
		in.Target = "url"
	}
	if !validTarget(in.Target) {
		return Rule{}, errors.New("target 只能是 url/path/query/body/ua/headers/cookie/method")
	}
	if in.Action != "block" && in.Action != "log" {
		return Rule{}, errors.New("action 只能是 block 或 log")
	}
	if in.Name == "" {
		in.Name = id
	}
	if in.Category == "" {
		in.Category = "custom"
	}
	if in.Severity <= 0 {
		in.Severity = 3
	}
	in.Builtin = false
	in.UpdatedAt = time.Now().Unix()

	idx := -1
	for i := range s.custom {
		if s.custom[i].RuleID == id {
			idx = i
			break
		}
	}
	if idx >= 0 {
		s.custom[idx] = in
	} else {
		s.custom = append(s.custom, in)
	}
	s.rebuildLocked()
	if err := writeFileJSON(s.path("rules_custom.json"), s.custom); err != nil {
		return Rule{}, err
	}
	return in, nil
}

// DeleteRule 只允许删除自定义规则。
func (s *Store) DeleteRule(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.custom {
		if s.custom[i].RuleID == id {
			s.custom = append(s.custom[:i], s.custom[i+1:]...)
			s.rebuildLocked()
			writeFileJSON(s.path("rules_custom.json"), s.custom)
			return true
		}
	}
	return false
}

func validTarget(t string) bool {
	switch t {
	case "url", "path", "query", "body", "ua", "headers", "cookie", "method", "tls":
		return true
	}
	return false
}

// ---------------------------------------------------------------- bans

func (s *Store) Ban(ip string, minutes int, reason, by string) Ban {
	if minutes <= 0 {
		minutes = 60
	}
	b := Ban{IP: ip, Until: float64(time.Now().Unix()) + float64(minutes)*60, Reason: reason, CreatedAt: float64(time.Now().Unix()), CreatedBy: by}
	s.mu.Lock()
	s.bans[ip] = &b
	cp := s.bansSliceLocked()
	s.mu.Unlock()
	writeFileJSON(s.path("bans.json"), cp)
	return b
}

func (s *Store) Unban(ip string) bool {
	s.mu.Lock()
	_, ok := s.bans[ip]
	delete(s.bans, ip)
	cp := s.bansSliceLocked()
	s.mu.Unlock()
	writeFileJSON(s.path("bans.json"), cp)
	return ok
}

func (s *Store) bansSliceLocked() []Ban {
	out := make([]Ban, 0, len(s.bans))
	for _, b := range s.bans {
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Until > out[j].Until })
	return out
}

func (s *Store) Bans(activeOnly bool) []Ban {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := float64(time.Now().Unix())
	out := make([]Ban, 0, len(s.bans))
	for _, b := range s.bans {
		if activeOnly && b.Until <= now {
			continue
		}
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Until > out[j].Until })
	return out
}

func (s *Store) IsBanned(ip string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b := s.bans[ip]
	if b == nil {
		return false
	}
	return b.Until > float64(time.Now().Unix())
}

// ---------------------------------------------------------------- whitelist

func (s *Store) Whitelist() []Whitelist {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Whitelist, len(s.whitelist))
	copy(out, s.whitelist)
	for i := range out {
		if h := s.wlHits[out[i].ID]; h != nil {
			out[i].HitCount = h.Count
			out[i].LastHitAt = h.LastHitAt
			out[i].LastHitPath = h.LastPath
			out[i].LastHitRule = h.LastRuleID
			out[i].LastHitIP = h.LastIP
		}
	}
	return out
}

// WhitelistHits 返回按命中次数降序排列的豁免命中统计。
func (s *Store) WhitelistHits() []WhitelistHit {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]WhitelistHit, 0, len(s.wlHits))
	for _, h := range s.wlHits {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// RecordWhitelistHit 记录一次豁免命中。计数先在内存更新，最多每 5 秒落盘一次，
// 避免高频请求在请求路径上同步写文件。
func (s *Store) RecordWhitelistHit(id int, path, ruleID, ip string) {
	if id <= 0 {
		return
	}
	now := float64(time.Now().UnixNano()) / 1e9
	s.mu.Lock()
	h, ok := s.wlHits[id]
	if !ok {
		h = &WhitelistHit{ID: id}
		s.wlHits[id] = h
	}
	h.Count++
	h.LastHitAt = now
	if path != "" {
		h.LastPath = path
	}
	if ruleID != "" {
		h.LastRuleID = ruleID
	}
	if ip != "" {
		h.LastIP = ip
	}
	flush := time.Since(s.lastWlHitFlush) >= 5*time.Second
	if flush {
		s.lastWlHitFlush = time.Now()
	}
	s.mu.Unlock()
	if flush {
		s.flushWhitelistHits()
	}
}

func (s *Store) flushWhitelistHits() {
	s.mu.RLock()
	out := make([]WhitelistHit, 0, len(s.wlHits))
	for _, h := range s.wlHits {
		out = append(out, *h)
	}
	s.mu.RUnlock()
	_ = writeFileJSON(s.path("whitelist_hits.json"), out)
}

// ResetWhitelistHits 清空豁免命中计数并持久化。
func (s *Store) ResetWhitelistHits() {
	s.mu.Lock()
	s.wlHits = map[int]*WhitelistHit{}
	s.lastWlHitFlush = time.Now()
	s.mu.Unlock()
	s.flushWhitelistHits()
}

func (s *Store) AddWhitelist(kind, value, note string) (Whitelist, error) {
	if kind != "ip" && kind != "path" && kind != "rule" {
		return Whitelist{}, errors.New("kind 只能是 ip/path/rule；URL/body 字段豁免请使用 AddParamWhitelist 或 AddFieldWhitelist")
	}
	if strings.TrimSpace(value) == "" {
		return Whitelist{}, errors.New("value 必填")
	}
	if kind == "ip" && !validIPOrCIDR(value) {
		return Whitelist{}, errors.New("IP/CIDR 格式无效")
	}
	s.mu.Lock()
	s.nextWLID++
	w := Whitelist{ID: s.nextWLID, Kind: kind, Value: value, Note: note, CreatedAt: float64(time.Now().Unix())}
	s.whitelist = append(s.whitelist, w)
	cp := make([]Whitelist, len(s.whitelist))
	copy(cp, s.whitelist)
	s.mu.Unlock()
	writeFileJSON(s.path("whitelist.json"), cp)
	return w, nil
}

// AddParamWhitelist 新增 URL query 参数级规则豁免。
// pathPrefix 支持精确路径（/api/search）或段前缀（/api/*）；paramName 为参数名；
// ruleID 为要跳过的规则 ID，"*" 表示跳过该参数命中的全部规则（需谨慎）；
// valuePattern 可选，仅当参数值匹配该正则时豁免。
func (s *Store) AddParamWhitelist(pathPrefix, paramName, ruleID, valuePattern, note string) (Whitelist, error) {
	pathPrefix = strings.TrimSpace(pathPrefix)
	paramName = strings.TrimSpace(paramName)
	ruleID = strings.TrimSpace(ruleID)
	valuePattern = strings.TrimSpace(valuePattern)
	if pathPrefix == "" || !strings.HasPrefix(pathPrefix, "/") {
		return Whitelist{}, errors.New("path_prefix 必须是以 / 开头的路径或 /prefix/*")
	}
	if paramName == "" || strings.ContainsAny(paramName, "=&") {
		return Whitelist{}, errors.New("param_name 无效")
	}
	if ruleID == "" {
		return Whitelist{}, errors.New("rule_id 必填；如需豁免全部规则请显式传 *")
	}
	var re *regexp.Regexp
	if valuePattern != "" {
		var err error
		re, err = regexp.Compile(valuePattern)
		if err != nil {
			return Whitelist{}, errors.New("value_pattern 正则无效: " + err.Error())
		}
	}
	canonical := fmt.Sprintf("param:%s:%s:%s", pathPrefix, paramName, ruleID)
	if valuePattern != "" {
		canonical += ":" + valuePattern
	}

	s.mu.Lock()
	s.nextWLID++
	w := Whitelist{
		ID: s.nextWLID, Kind: "param", Value: canonical, Note: note,
		CreatedAt:  float64(time.Now().Unix()),
		PathPrefix: pathPrefix, ParamName: paramName, RuleID: ruleID,
		ValuePattern: valuePattern, ValueRegex: re,
	}
	s.whitelist = append(s.whitelist, w)
	cp := make([]Whitelist, len(s.whitelist))
	copy(cp, s.whitelist)
	s.mu.Unlock()
	writeFileJSON(s.path("whitelist.json"), cp)
	return w, nil
}

// AddFieldWhitelist 新增请求字段级规则豁免。
// location 支持 query、body（按 Content-Type 自动解析）、json、form、multipart；
// fieldName 对 JSON 支持点号嵌套路径，例如 user.content。
func (s *Store) AddFieldWhitelist(location, pathPrefix, fieldName, ruleID, valuePattern, note string) (Whitelist, error) {
	location = strings.ToLower(strings.TrimSpace(location))
	if location == "" {
		location = "body"
	}
	switch location {
	case "query", "body", "json", "form", "multipart", "urlencoded":
		if location == "urlencoded" {
			location = "form"
		}
	default:
		return Whitelist{}, errors.New("location 只能是 query/body/json/form/multipart")
	}
	pathPrefix = strings.TrimSpace(pathPrefix)
	fieldName = strings.TrimSpace(fieldName)
	ruleID = strings.TrimSpace(ruleID)
	valuePattern = strings.TrimSpace(valuePattern)
	if pathPrefix == "" || !strings.HasPrefix(pathPrefix, "/") {
		return Whitelist{}, errors.New("path_prefix 必须是以 / 开头的路径或 /prefix/*")
	}
	if fieldName == "" || strings.ContainsAny(fieldName, "=&") {
		return Whitelist{}, errors.New("field_name 无效")
	}
	if ruleID == "" {
		return Whitelist{}, errors.New("rule_id 必填；如需豁免全部规则请显式传 *")
	}
	var re *regexp.Regexp
	if valuePattern != "" {
		var err error
		re, err = regexp.Compile(valuePattern)
		if err != nil {
			return Whitelist{}, errors.New("value_pattern 正则无效: " + err.Error())
		}
	}
	canonical := fmt.Sprintf("field:%s:%s:%s:%s", location, pathPrefix, fieldName, ruleID)
	if valuePattern != "" {
		canonical += ":" + valuePattern
	}

	s.mu.Lock()
	s.nextWLID++
	w := Whitelist{
		ID: s.nextWLID, Kind: "field", Value: canonical, Note: note,
		CreatedAt:  float64(time.Now().Unix()),
		PathPrefix: pathPrefix, FieldName: fieldName, Location: location, RuleID: ruleID,
		ValuePattern: valuePattern, ValueRegex: re,
	}
	s.whitelist = append(s.whitelist, w)
	cp := make([]Whitelist, len(s.whitelist))
	copy(cp, s.whitelist)
	s.mu.Unlock()
	writeFileJSON(s.path("whitelist.json"), cp)
	return w, nil
}

func (s *Store) DeleteWhitelist(id int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.whitelist {
		if s.whitelist[i].ID == id {
			s.whitelist = append(s.whitelist[:i], s.whitelist[i+1:]...)
			delete(s.wlHits, id)
			cp := make([]Whitelist, len(s.whitelist))
			copy(cp, s.whitelist)
			writeFileJSON(s.path("whitelist.json"), cp)
			hits := make([]WhitelistHit, 0, len(s.wlHits))
			for _, h := range s.wlHits {
				hits = append(hits, *h)
			}
			writeFileJSON(s.path("whitelist_hits.json"), hits)
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- sites

func (s *Store) SiteMode(host, def string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	mode, ok := s.sites[host]
	if !ok {
		return def
	}
	if mode != "off" && mode != "observe" && mode != "block" {
		return def
	}
	return mode
}

func (s *Store) SetSiteMode(host, mode string) error {
	if host == "" {
		return errors.New("host 必填")
	}
	if mode != "off" && mode != "observe" && mode != "block" {
		return errors.New("mode 只能是 off/observe/block")
	}
	s.mu.Lock()
	s.sites[host] = mode
	cp := make(map[string]string, len(s.sites))
	for k, v := range s.sites {
		cp[k] = v
	}
	s.mu.Unlock()
	return writeFileJSON(s.path("sites.json"), cp)
}

func (s *Store) SiteModes() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]string, len(s.sites))
	for k, v := range s.sites {
		out[k] = v
	}
	return out
}
