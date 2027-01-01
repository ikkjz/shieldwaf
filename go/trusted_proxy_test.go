package main

import "testing"

func TestParseCIDRList(t *testing.T) {
	cidrs, nets, invalid := parseCIDRList("10.0.0.0/8, 192.168.1.1, 2001:db8::1, bad-ip")
	if len(cidrs) != 3 || len(nets) != 3 {
		t.Fatalf("expected 3 valid CIDRs/networks, got cidrs=%v nets=%d", cidrs, len(nets))
	}
	if len(invalid) != 1 || invalid[0] != "bad-ip" {
		t.Fatalf("expected bad-ip invalid, got %v", invalid)
	}
	if cidrs[1] != "192.168.1.1/32" {
		t.Fatalf("bare IPv4 should normalize to /32, got %q", cidrs[1])
	}
	if cidrs[2] != "2001:db8::1/128" {
		t.Fatalf("bare IPv6 should normalize to /128, got %q", cidrs[2])
	}
}

func TestTrustedProxyCIDRDirectPeer(t *testing.T) {
	_, networks, _ := parseCIDRList("198.51.100.0/24")
	s := newSidecarTestServer(t, func(c *Config) {
		c.TrustedProxyNetworks = networks
		c.TrustedProxyCIDRs = []string{"198.51.100.0/24"}
		c.RealIPHeader = "CF-Connecting-IP"
	})

	// 命中可信 CDN/LB 网段：自定义真实 IP 头生效。
	r := requestWithRemote("198.51.100.20:44300", map[string]string{
		"CF-Connecting-IP": "203.0.113.77",
		"X-Forwarded-For":  "203.0.113.77, 198.51.100.20",
	})
	if got := s.clientIP(r); got != "203.0.113.77" {
		t.Fatalf("可信 CIDR 直连应读取 CF-Connecting-IP，实际 %q", got)
	}

	// 非可信直连即使带相同头也必须忽略。
	r = requestWithRemote("203.0.113.99:50000", map[string]string{
		"CF-Connecting-IP": "203.0.113.77",
		"X-Forwarded-For":  "203.0.113.77",
	})
	if got := s.clientIP(r); got != "203.0.113.99" {
		t.Fatalf("不可信直连应使用 TCP 对端，实际 %q", got)
	}
}

func TestXFFChainValidationRightToLeft(t *testing.T) {
	_, networks, _ := parseCIDRList("10.0.0.0/8,172.16.0.0/12")
	s := newSidecarTestServer(t, func(c *Config) {
		c.TrustedProxyNetworks = networks
		c.RealIPHeader = ""
	})

	cases := []struct {
		name string
		xff  string
		want string
	}{
		{
			name: "skip trusted proxies from right",
			xff:  "203.0.113.9,10.0.0.1,127.0.0.1",
			want: "203.0.113.9",
		},
		{
			name: "rightmost untrusted appended client wins over spoofed left",
			xff:  "198.51.100.1,203.0.113.9",
			want: "203.0.113.9",
		},
		{
			name: "all trusted returns leftmost",
			xff:  "10.0.0.1,172.16.0.2,127.0.0.1",
			want: "10.0.0.1",
		},
		{
			name: "IPv6 brackets are normalized",
			xff:  "[2001:db8::10],[::1]",
			want: "2001:db8::10",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := requestWithRemote("127.0.0.1:54321", map[string]string{"X-Forwarded-For": tc.xff})
			if got := s.clientIP(r); got != tc.want {
				t.Fatalf("clientIP = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTakeoverTrustedProxyCIDRRestriction(t *testing.T) {
	_, networks, _ := parseCIDRList("10.0.0.0/8")
	s := newSidecarTestServer(t, func(c *Config) {
		c.IntegrationMode = IntegrationTakeover
		c.TrustProxy = true
		c.TrustedProxyNetworks = networks
		c.RealIPHeader = ""
	})

	r := requestWithRemote("10.0.0.5:40000", map[string]string{"X-Forwarded-For": "203.0.113.10"})
	if got := s.clientIP(r); got != "203.0.113.10" {
		t.Fatalf("CIDR 内直连应信任 XFF，实际 %q", got)
	}

	r = requestWithRemote("192.0.2.50:40000", map[string]string{"X-Forwarded-For": "203.0.113.10"})
	if got := s.clientIP(r); got != "192.0.2.50" {
		t.Fatalf("CIDR 外直连应忽略 XFF，实际 %q", got)
	}
}

func TestLoadConfigTrustedProxyCIDREnv(t *testing.T) {
	t.Setenv("SHIELDWAF_TRUSTED_PROXY_CIDRS", "10.0.0.0/8, 198.51.100.0/24")
	cfg := LoadConfig()
	if len(cfg.TrustedProxyNetworks) != 2 {
		t.Fatalf("expected 2 parsed networks, got %d", len(cfg.TrustedProxyNetworks))
	}
	if !cfg.ipInTrustedCIDRs("10.1.2.3") {
		t.Fatal("10.1.2.3 should be trusted")
	}
	if cfg.ipInTrustedCIDRs("203.0.113.1") {
		t.Fatal("203.0.113.1 should not be trusted")
	}

	t.Setenv("SHIELDWAF_TRUSTED_PROXY_CIDRS", "bad-cidr")
	cfg = LoadConfig()
	if len(cfg.TrustedProxyCIDRInvalid) != 1 || cfg.TrustedProxyCIDRInvalid[0] != "bad-cidr" {
		t.Fatalf("expected invalid CIDR recorded, got %v", cfg.TrustedProxyCIDRInvalid)
	}
}
