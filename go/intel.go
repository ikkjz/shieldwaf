package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- IPv4 区间集合

type ipRange struct {
	start, end uint32
	label      string
}

type ipRangeSet struct {
	v4 []ipRange
}

func ip4ToUint(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func (r *ipRangeSet) addPrefix(p netip.Prefix, label string) bool {
	if !p.IsValid() {
		return false
	}
	if p.Addr().Is4In6() {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	if !p.Addr().Is4() {
		return false // 仅支持 IPv4（文档已说明）
	}
	base := p.Masked()
	start := ip4ToUint(base.Addr())
	bits := p.Bits()
	var size uint32 = 1
	if bits < 32 {
		size = uint32(1) << uint(32-bits)
	}
	end := start + size - 1
	if end < start {
		end = 0xffffffff
	}
	r.v4 = append(r.v4, ipRange{start: start, end: end, label: label})
	return true
}

// build 按 start 排序并合并重叠/相邻区间（例如 /32 落在 /24 里），合并后的区间互不相交，
// 查询时可以先按 start 二分再判 end，避免 sort.Search 在「end 非单调」时给出错误结果。
func (r *ipRangeSet) build() {
	if len(r.v4) == 0 {
		return
	}
	sort.Slice(r.v4, func(i, j int) bool {
		if r.v4[i].start != r.v4[j].start {
			return r.v4[i].start < r.v4[j].start
		}
		return r.v4[i].end < r.v4[j].end
	})
	out := make([]ipRange, 0, len(r.v4))
	for _, it := range r.v4 {
		if n := len(out); n > 0 && it.start <= out[n-1].end+1 {
			if it.end > out[n-1].end {
				out[n-1].end = it.end
			}
			continue
		}
		out = append(out, it)
	}
	r.v4 = out
}

func (r *ipRangeSet) lookup(ip string) (bool, string) {
	if len(r.v4) == 0 {
		return false, ""
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !addr.Is4() {
		return false, ""
	}
	v := ip4ToUint(addr)
	// 最后一个 start <= v 的区间
	i := sort.Search(len(r.v4), func(i int) bool { return r.v4[i].start > v }) - 1
	if i >= 0 && v <= r.v4[i].end {
		return true, r.v4[i].label
	}
	return false, ""
}

func normalizeCIDR(item string) (string, bool) {
	item = strings.TrimSpace(item)
	if item == "" {
		return "", false
	}
	if strings.Contains(item, "/") {
		p, err := netip.ParsePrefix(item)
		if err != nil {
			return "", false
		}
		return p.Masked().String(), true
	}
	a, err := netip.ParseAddr(item)
	if err != nil || !a.Is4() {
		return "", false
	}
	return netip.PrefixFrom(a, 32).String(), true
}

// ---------------------------------------------------------------- 持久化的 IP 名单（威胁情报 / IDC）

type ipList struct {
	mu         sync.RWMutex
	file       string
	entries    map[string]string // cidr -> label
	set        ipRangeSet
	lastSync   float64
	lastResult string
}

type ipListDisk struct {
	Entries    map[string]string `json:"entries"`
	LastSync   float64           `json:"last_sync"`
	LastResult string            `json:"last_result"`
}

func newIPList(file string) *ipList {
	l := &ipList{file: file, entries: map[string]string{}}
	l.load()
	return l
}

func (l *ipList) load() {
	data, err := os.ReadFile(l.file)
	if err != nil {
		return
	}
	var disk ipListDisk
	if json.Unmarshal(data, &disk) != nil {
		return
	}
	if disk.Entries != nil {
		l.entries = disk.Entries
	}
	l.lastSync, l.lastResult = disk.LastSync, disk.LastResult
	l.rebuild()
}

func (l *ipList) rebuild() {
	var set ipRangeSet
	for cidr, label := range l.entries {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		set.addPrefix(p, label)
	}
	set.build()
	l.set = set
}

// save 落盘。调用方需已持有锁（读锁或写锁）；为避免 RWMutex 重入死锁，这里不再加锁。
func (l *ipList) saveLocked() {
	disk := ipListDisk{Entries: l.entries, LastSync: l.lastSync, LastResult: l.lastResult}
	data, _ := json.MarshalIndent(disk, "", " ")
	_ = os.MkdirAll(filepathDir(l.file), 0o700)
	_ = writeFileAtomic(l.file, data, 0o600)
}

// save 对外安全版本：自行加读锁后落盘（不能在已持锁的路径里调用）。
func (l *ipList) save() {
	l.mu.RLock()
	l.saveLocked()
	l.mu.RUnlock()
}

// addMany 解析多行文本：每行 `IP 或 CIDR [标签]`，`#` 后为注释。返回新增条数。
func (l *ipList) addMany(text, defaultLabel string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	added := 0
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		cidr, ok := normalizeCIDR(fields[0])
		if !ok {
			continue
		}
		label := defaultLabel
		if len(fields) > 1 {
			label = strings.Join(fields[1:], " ")
		}
		if _, exists := l.entries[cidr]; exists {
			continue
		}
		l.entries[cidr] = label
		added++
	}
	l.rebuild()
	l.saveLocked()
	return added
}

func (l *ipList) remove(cidr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.entries[cidr]; !ok {
		return false
	}
	delete(l.entries, cidr)
	l.rebuild()
	l.saveLocked()
	return true
}

func (l *ipList) clear() {
	l.mu.Lock()
	l.entries = map[string]string{}
	l.rebuild()
	l.saveLocked()
	l.mu.Unlock()
}

func (l *ipList) count() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.entries)
}

func (l *ipList) contains(ip string) (bool, string) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.set.lookup(ip)
}

func (l *ipList) list(limit int) []map[string]any {
	l.mu.RLock()
	defer l.mu.RUnlock()
	keys := make([]string, 0, len(l.entries))
	for k := range l.entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if limit > 0 && len(keys) > limit {
		keys = keys[:limit]
	}
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, map[string]any{"cidr": k, "label": l.entries[k]})
	}
	return out
}

// parseIPsFromBody 支持三种来源：纯文本（每行一个 IP/CIDR）、AWS ip-ranges.json（prefixes[].ip_prefix）、
// GCP cloud.json（prefixes[].ipv4Prefix）。其它 JSON 数组字符串也接受。
func parseIPsFromBody(body []byte) []string {
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var generic map[string]any
		if json.Unmarshal(body, &generic) == nil {
			var out []string
			if arr, ok := generic["prefixes"].([]any); ok {
				for _, item := range arr {
					m, ok := item.(map[string]any)
					if !ok {
						continue
					}
					for _, key := range []string{"ip_prefix", "ipv4Prefix"} {
						if v, ok := m[key].(string); ok && v != "" {
							out = append(out, v)
						}
					}
				}
				if len(out) > 0 {
					return out
				}
			}
		}
		var arr []string
		if json.Unmarshal(body, &arr) == nil {
			return arr
		}
	}
	out := make([]string, 0, 64)
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if fields := strings.Fields(line); len(fields) > 0 {
			out = append(out, fields[0])
		}
	}
	return out
}

// syncFromURLs 从若干 URL 拉取 IP 列表并加入名单。返回 (新增条数, 错误列表)。
func (l *ipList) syncFromURLs(urls []string, label string, timeout time.Duration) (int, []string) {
	client := &http.Client{Timeout: timeout}
	total := 0
	var errs []string
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		resp, err := client.Get(u)
		if err != nil {
			errs = append(errs, u+": "+err.Error())
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
		resp.Body.Close()
		if rerr != nil {
			errs = append(errs, u+": "+rerr.Error())
			continue
		}
		if resp.StatusCode != 200 {
			errs = append(errs, u+": HTTP "+http.StatusText(resp.StatusCode))
			continue
		}
		var sb strings.Builder
		for _, ip := range parseIPsFromBody(body) {
			sb.WriteString(ip)
			sb.WriteString(" ")
			sb.WriteString(label)
			sb.WriteString("\n")
		}
		total += l.addMany(sb.String(), label)
	}
	l.mu.Lock()
	l.lastSync = float64(time.Now().Unix())
	if len(errs) > 0 {
		l.lastResult = "部分失败: " + strings.Join(errs, "; ")
	} else {
		l.lastResult = "成功"
	}
	l.mu.Unlock()
	l.save()
	return total, errs
}

func (l *ipList) status() map[string]any {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return map[string]any{"count": len(l.entries), "last_sync": l.lastSync, "last_result": l.lastResult}
}

// ---------------------------------------------------------------- 省市库

type provinceDB struct {
	mu       sync.RWMutex
	set      ipRangeSet
	entries  map[string]string // cidr -> "省/市"
	filePath string
	fileMod  time.Time
	loadedAt time.Time
	fromFile bool
}

func newProvinceDB(persistFile string) *provinceDB {
	p := &provinceDB{entries: map[string]string{}, filePath: persistFile}
	p.loadPersisted()
	return p
}

func (p *provinceDB) loadPersisted() {
	data, err := os.ReadFile(p.filePath)
	if err != nil {
		return
	}
	var disk struct {
		Entries map[string]string `json:"entries"`
	}
	if json.Unmarshal(data, &disk) == nil && disk.Entries != nil {
		p.entries = disk.Entries
		p.rebuild()
	}
}

func (p *provinceDB) rebuild() {
	var set ipRangeSet
	for cidr, label := range p.entries {
		pref, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		set.addPrefix(pref, label)
	}
	set.build()
	p.set = set
}

// parseProvinceLine: `CIDR<TAB>省<TAB>市` / `CIDR 省 市` / `CIDR,省,市` / `CIDR 省/市`。
func parseProvinceLine(line string) (cidr, label string, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", false
	}
	line = strings.NewReplacer("\t", " ", ",", " ").Replace(line)
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", "", false
	}
	c, ok := normalizeCIDR(fields[0])
	if !ok {
		return "", "", false
	}
	rest := fields[1:]
	// "广东 深圳" → "广东/深圳"；"广东/深圳" 原样保留
	label = strings.Join(rest, "/")
	label = strings.Trim(label, "/")
	if label == "" {
		return "", "", false
	}
	return c, label, true
}

// loadFile 用文本文件替换省市库（格式见 parseProvinceLine）。
func (p *provinceDB) loadFile(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	entries := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if cidr, label, ok := parseProvinceLine(line); ok {
			entries[cidr] = label
		}
	}
	if len(entries) == 0 {
		return 0, errors.New("省市数据文件里没有可解析的 CIDR 行")
	}
	st, _ := os.Stat(path)
	p.mu.Lock()
	p.entries = entries
	if st != nil {
		p.fileMod = st.ModTime()
	}
	p.fromFile = true
	p.loadedAt = time.Now()
	p.rebuild()
	p.mu.Unlock()
	p.persist()
	return len(entries), nil
}

func (p *provinceDB) persist() {
	p.mu.RLock()
	data, _ := json.MarshalIndent(map[string]any{"entries": p.entries}, "", " ")
	p.mu.RUnlock()
	_ = writeFileAtomic(p.filePath, data, 0o600)
}

func (p *provinceDB) count() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.entries)
}

func (p *provinceDB) lookup(ip string) string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	ok, label := p.set.lookup(ip)
	if !ok {
		return ""
	}
	return label
}

// refresh 当设置里的 province_file 变化（路径或 mtime）时重新加载。
func (s *Server) refreshProvince() {
	path := strings.TrimSpace(s.store.Setting("province_file"))
	if path == "" {
		return
	}
	st, err := os.Stat(path)
	if err != nil {
		return
	}
	s.province.mu.RLock()
	need := s.province.filePath == "" || !st.ModTime().Equal(s.province.fileMod)
	s.province.mu.RUnlock()
	if need {
		_, _ = s.province.loadFile(path)
	}
}

// provinceBlocked 省市限制：block 模式下命中列表内省市则拦截；allow 模式只放行列表内省市（无数据的 IP 放行）。
func (s *Server) provinceBlocked(ip string) (bool, string) {
	if !s.store.SettingBool("province_enabled", false) {
		return false, ""
	}
	raw := strings.TrimSpace(s.store.Setting("province_list"))
	if raw == "" {
		return false, ""
	}
	if isInternalIP(ip) {
		return false, ""
	}
	label := s.province.lookup(ip)
	if label == "" {
		return false, ""
	}
	listed := false
	for _, item := range splitList(raw) {
		if item != "" && strings.Contains(label, item) {
			listed = true
			break
		}
	}
	if strings.ToLower(s.store.Setting("province_mode")) == "allow" {
		return !listed, label
	}
	return listed, label
}

// ---------------------------------------------------------------- 服务端辅助

func (s *Server) intelCount() int    { return s.intel.count() }
func (s *Server) idcCount() int      { return s.idc.count() }
func (s *Server) provinceCount() int { return s.province.count() }

// ipListCheck 统一的名单命中检查：命中后按 action 拦截或观察；返回 true 表示请求已处理（拦截）。
func (s *Server) ipListCheck(w http.ResponseWriter, r *http.Request, ip, host, ua string) bool {
	checks := []struct {
		enabledKey, actionKey, code, category, what string
		list                                        *ipList
	}{
		{"threat_intel_enabled", "threat_intel_action", "INTEL", "intel", "威胁情报", s.intel},
		{"idc_enabled", "idc_action", "IDC", "idc", "IDC/数据中心", s.idc},
	}
	for _, c := range checks {
		if !s.store.SettingBool(c.enabledKey, false) {
			continue
		}
		hit, label := c.list.contains(ip)
		if !hit {
			continue
		}
		action := strings.ToLower(strings.TrimSpace(s.store.Setting(c.actionKey)))
		if s.hwActive() {
			action = "block"
		}
		if action == "block" {
			s.bump("blocked")
			eid := s.record(ip, host, r, c.code, c.category, "block", 403, ua, c.what+"命中: "+label)
			s.block(w, r, 403, c.code, c.what+"拦截（"+label+"）", eid)
			return true
		}
		s.bump("observe")
		s.record(ip, host, r, c.code, c.category, "observe", 0, ua, c.what+"命中（观察模式）: "+label)
	}
	// 内置 IDC 库（AWS / GCP / DigitalOcean 公开网段）
	if s.store.SettingBool("idc_builtin", false) {
		if hit, label := builtinIDC().lookup(ip); hit {
			action := strings.ToLower(strings.TrimSpace(s.store.Setting("idc_builtin_action")))
			if s.hwActive() {
				action = "block"
			}
			if action == "block" {
				s.bump("blocked")
				eid := s.record(ip, host, r, "IDC", "idc", "block", 403, ua, "内置 IDC 库命中: "+label)
				s.block(w, r, 403, "IDC", "数据中心 IP 访问受限（"+label+"）", eid)
				return true
			}
			s.bump("observe")
			s.record(ip, host, r, "IDC", "idc", "observe", 0, ua, "内置 IDC 库命中（观察模式）: "+label)
		}
	}
	// 省市地域
	if s.store.SettingBool("province_enabled", false) {
		s.refreshProvince()
	}
	if blocked, label := s.provinceBlocked(ip); blocked {
		s.bump("blocked")
		eid := s.record(ip, host, r, "PROVINCE", "geo", "block", 403, ua, "省市地域限制: "+label)
		s.block(w, r, 403, "PROVINCE", "该地区访问受限（"+label+"）", eid)
		return true
	}
	return false
}

func filepathDir(p string) string {
	i := strings.LastIndexAny(p, "/\\")
	if i <= 0 {
		return "."
	}
	return p[:i]
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// 确保 net 包被使用（isInternalIP 等在同包其他文件）；同时保留一个小的辅助。
var _ = net.JoinHostPort
