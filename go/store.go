package main

import (
	"bufio"
	"encoding/json"
	"errors"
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
}

type Whitelist struct {
	ID        int     `json:"id"`
	Kind      string  `json:"kind"` // ip / path / rule
	Value     string  `json:"value"`
	Note      string  `json:"note"`
	CreatedAt float64 `json:"created_at"`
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
	nextEvent int64

	whitelist []Whitelist
	nextWLID  int

	sites       map[string]string
	eventWrites int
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
	}
	s.builtin = loadBuiltinRules()

	// 设置：默认值 + 用户覆盖
	def := DefaultSettings()
	for k, v := range def {
		s.settings[k] = v
	}
	var saved map[string]string
	if readJSON(s.path("settings.json"), &saved) {
		for k, v := range saved {
			if _, ok := def[k]; ok {
				s.settings[k] = v
			}
		}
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
	}
	if readJSON(s.path("whitelist.json"), &s.whitelist) {
		for _, w := range s.whitelist {
			if w.ID > s.nextWLID {
				s.nextWLID = w.ID
			}
		}
	}
	if readJSON(s.path("sites.json"), &s.sites) && s.sites == nil {
		s.sites = map[string]string{}
	}
	s.loadEvents()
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
	f, err := os.Open(s.path("events.jsonl"))
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	var all []Event
	for sc.Scan() {
		line := sc.Bytes()
		var e Event
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		all = append(all, e)
		if e.ID > s.nextEvent {
			s.nextEvent = e.ID
		}
	}
	if len(all) > maxEventsInMemory {
		all = all[len(all)-maxEventsInMemory:]
	}
	s.events = all
}

// AddEvent 写一条事件（内存环形 + 追加 events.jsonl）。
func (s *Store) AddEvent(e Event) Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextEvent++
	e.ID = s.nextEvent
	if e.Ts == 0 {
		e.Ts = float64(time.Now().UnixNano()) / 1e9
	}
	s.events = append(s.events, e)
	if len(s.events) > maxEventsInMemory {
		s.events = s.events[len(s.events)-maxEventsInMemory:]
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
	Limit  int
	IP     string
	Rule   string
	Action string
	Host   string
}

func (s *Store) Events(f EventFilter) []Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
		if f.Limit > 1000 {
			limit = 1000
		}
	}
	out := make([]Event, 0, limit)
	for i := len(s.events) - 1; i >= 0 && len(out) < limit; i-- {
		e := s.events[i]
		if f.IP != "" && e.IP != f.IP {
			continue
		}
		if f.Rule != "" && e.RuleID != f.Rule {
			continue
		}
		if f.Action != "" && e.Action != f.Action {
			continue
		}
		if f.Host != "" && e.Host != f.Host {
			continue
		}
		out = append(out, e)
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
	out := make([]hourBucket, 0, len(agg))
	for _, b := range agg {
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hour < out[j].Hour })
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
	return writeFileJSON(s.path("settings.json"), cp)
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
	return out
}

func (s *Store) AddWhitelist(kind, value, note string) (Whitelist, error) {
	if kind != "ip" && kind != "path" && kind != "rule" {
		return Whitelist{}, errors.New("kind 只能是 ip/path/rule")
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

func (s *Store) DeleteWhitelist(id int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.whitelist {
		if s.whitelist[i].ID == id {
			s.whitelist = append(s.whitelist[:i], s.whitelist[i+1:]...)
			cp := make([]Whitelist, len(s.whitelist))
			copy(cp, s.whitelist)
			writeFileJSON(s.path("whitelist.json"), cp)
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
