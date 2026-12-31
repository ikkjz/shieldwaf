package main

import (
	"bufio"
	"encoding/binary"
	"net/netip"
	"os"
	"strings"
)

// GeoDB 是极简离线地域库：只支持 IPv4 的 CIDR → 国家码 映射。
// 数据文件每行：`1.0.0.0/24 CN`（也接受逗号/制表符分隔、或 `CN 1.0.0.0/24` 顺序）。
type GeoDB struct {
	byPrefix map[prefixKey]string
	count    int
}

type prefixKey struct {
	net  uint32
	bits int
}

func NewGeoDB() *GeoDB { return &GeoDB{byPrefix: map[prefixKey]string{}} }

func (g *GeoDB) LoadFile(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	n := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.NewReplacer(",", " ", "\t", " ", ";", " ").Replace(line)
		fields := strings.Fields(line)
		cidr, cc := "", ""
		for _, f := range fields {
			if strings.Contains(f, "/") {
				cidr = f
			} else if len(f) == 2 && cc == "" {
				cc = strings.ToUpper(f)
			}
		}
		if cidr == "" || cc == "" {
			continue
		}
		p, err := netip.ParsePrefix(cidr)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		bits := p.Bits()
		net4 := binary.BigEndian.Uint32(p.Masked().Addr().AsSlice())
		g.byPrefix[prefixKey{net4, bits}] = cc
		n++
	}
	g.count = n
	return n, nil
}

func (g *GeoDB) Count() int { return g.count }

// Lookup 返回 IPv4 地址所属国家码（无数据返回 ""）。
func (g *GeoDB) Lookup(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() {
		return ""
	}
	b := addr.As4()
	v := binary.BigEndian.Uint32(b[:])
	for bits := 32; bits >= 0; bits-- {
		mask := uint32(0)
		if bits > 0 {
			mask = ^uint32(0) << (32 - bits)
		}
		if cc, ok := g.byPrefix[prefixKey{v & mask, bits}]; ok {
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
