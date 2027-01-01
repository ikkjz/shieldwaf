package main

import (
	"bufio"
	"net/netip"
	"os"
	"sort"
	"strings"
)

// GeoDB stores only the prefix lengths present in each address family.
type GeoDB struct {
	byPrefix map[netip.Prefix]string
	v4, v6   []int
}

func NewGeoDB() *GeoDB { return &GeoDB{} }

func validCountryCode(cc string) bool {
	return len(cc) == 2 && cc[0] >= 'A' && cc[0] <= 'Z' && cc[1] >= 'A' && cc[1] <= 'Z'
}

func (g *GeoDB) LoadFile(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	next := GeoDB{byPrefix: make(map[netip.Prefix]string)}
	sep := strings.NewReplacer(",", " ", ";", " ")
	var lengths [2][129]bool
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		if line == "" {
			continue
		}
		line = sep.Replace(line)
		fields := strings.Fields(line)
		cidr, cc := "", ""
		for _, f := range fields {
			if strings.Contains(f, "/") {
				cidr = f
			} else if len(f) == 2 && cc == "" {
				cc = strings.ToUpper(f)
			}
		}
		if cidr == "" || !validCountryCode(cc) {
			continue
		}
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		next.byPrefix[p.Masked()] = cc
		family, list := 0, &next.v4
		if p.Addr().Is6() {
			family, list = 1, &next.v6
		}
		if !lengths[family][p.Bits()] {
			lengths[family][p.Bits()] = true
			*list = append(*list, p.Bits())
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	sort.Sort(sort.Reverse(sort.IntSlice(next.v4)))
	sort.Sort(sort.Reverse(sort.IntSlice(next.v6)))
	*g = next
	return g.Count(), nil
}

func (g *GeoDB) Count() int { return len(g.byPrefix) }

// Lookup uses longest-prefix match; unknown addresses never get a guessed location.
func (g *GeoDB) Lookup(ip string) string {
	if g == nil {
		return ""
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	lengths := g.v4
	if addr.Is6() {
		lengths = g.v6
	}
	for _, bits := range lengths {
		if cc := g.byPrefix[netip.PrefixFrom(addr, bits).Masked()]; cc != "" {
			return cc
		}
	}
	return ""
}

// geoBlocked 根据设置判断该 IP 是否被地域规则拦住，并返回国家码。
func geoBlocked(st *Store, g *GeoDB, ip string) (bool, string) {
	if g == nil || !st.SettingBool("geoip_enabled", false) {
		return false, ""
	}
	if st.SettingBool("geoip_whitelist_local", true) && isInternalIP(ip) {
		return false, ""
	}
	cc := g.Lookup(ip)
	if cc == "" {
		return false, ""
	}
	raw := strings.ToUpper(st.Setting("geoip_countries"))
	if strings.TrimSpace(raw) == "" {
		return false, cc
	}
	listed := false
	for _, item := range strings.Split(raw, ",") {
		if strings.TrimSpace(item) == cc {
			listed = true
			break
		}
	}
	mode := st.Setting("geoip_mode")
	if mode == "allow" {
		return !listed, cc
	}
	return listed, cc
}
