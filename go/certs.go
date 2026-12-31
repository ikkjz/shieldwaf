package main

import (
	"crypto/tls"
	"os"
	"strings"
	"sync"
	"time"
)

// certStore 按 SNI 主机名提供站点证书，并周期性重扫 vhost（宝塔续签证书后自动生效）。
type certStore struct {
	mu     sync.RWMutex
	cfg    Config
	files  map[string][2]string               // host(小写) -> [cert, key]
	loaded map[string]*loadedCert              // "cert|key" -> 已加载证书
}

type loadedCert struct {
	cert    *tls.Certificate
	certMod time.Time
	keyMod  time.Time
}

func newCertStore(cfg Config) *certStore {
	c := &certStore{cfg: cfg, files: map[string][2]string{}, loaded: map[string]*loadedCert{}}
	c.refresh()
	return c
}

// refresh 重扫 vhost 目录，更新主机名 → 证书路径映射。
func (c *certStore) refresh() {
	files := SSLCerts(c.cfg.VhostDir)
	c.mu.Lock()
	c.files = files
	c.mu.Unlock()
}

// RefreshLoop 每 cfg.CertRefresh 重新扫描证书配置（检测续签/新增站点）。
func (c *certStore) RefreshLoop(stop <-chan struct{}) {
	interval := c.cfg.CertRefresh
	if interval <= 0 {
		interval = 60 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			c.refresh()
		}
	}
}

func (c *certStore) lookup(name string) ([2]string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if pair, ok := c.files[name]; ok {
		return pair, true
	}
	// 通配符：先精确、再 *.父域
	parts := strings.Split(name, ".")
	for i := 1; i < len(parts); i++ {
		if pair, ok := c.files["*."+strings.Join(parts[i:], ".")]; ok {
			return pair, true
		}
	}
	return [2]string{}, false
}

// GetCertificate 是 tls.Config.GetCertificate 的实现。
func (c *certStore) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))
	if name != "" {
		if pair, ok := c.lookup(name); ok {
			if cert := c.load(pair[0], pair[1]); cert != nil {
				return cert, nil
			}
		}
	}
	// 回退：取任意一个可用的证书（默认站点）
	c.mu.RLock()
	pairs := make([][2]string, 0, len(c.files))
	for _, pair := range c.files {
		pairs = append(pairs, pair)
	}
	c.mu.RUnlock()
	for _, pair := range pairs {
		if cert := c.load(pair[0], pair[1]); cert != nil {
			return cert, nil
		}
	}
	return nil, nil
}

// load 按需加载/热更新证书（文件 mtime 变化时重新读取）。
func (c *certStore) load(certFile, keyFile string) *tls.Certificate {
	cs, err1 := os.Stat(certFile)
	ks, err2 := os.Stat(keyFile)
	if err1 != nil || err2 != nil {
		return nil
	}
	key := certFile + "|" + keyFile
	c.mu.RLock()
	lc := c.loaded[key]
	c.mu.RUnlock()
	if lc != nil && lc.certMod.Equal(cs.ModTime()) && lc.keyMod.Equal(ks.ModTime()) {
		return lc.cert
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil
	}
	c.mu.Lock()
	c.loaded[key] = &loadedCert{cert: &cert, certMod: cs.ModTime(), keyMod: ks.ModTime()}
	c.mu.Unlock()
	return &cert
}
