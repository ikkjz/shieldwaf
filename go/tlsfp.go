package main

import (
	"bufio"
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// tlsFingerprint 是一条 TLS 连接的 ClientHello 指纹（JA3 / JA4）。
type tlsFingerprint struct {
	JA3     string `json:"ja3"`      // md5(ja3 文本)
	JA3Text string `json:"ja3_text"` // version,ciphers,extensions,curves,point_formats
	JA4     string `json:"ja4"`
	SNI     string `json:"sni,omitempty"`
	ALPN    string `json:"alpn,omitempty"`
}

// fpMap：remoteAddr → 指纹（Accept 时写入，连接 Close 时删除）。
type fpMap struct {
	mu sync.RWMutex
	m  map[string]*tlsFingerprint
}

func newFpMap() *fpMap { return &fpMap{m: map[string]*tlsFingerprint{}} }

func (f *fpMap) set(key string, fp *tlsFingerprint) {
	if fp == nil {
		return
	}
	f.mu.Lock()
	f.m[key] = fp
	f.mu.Unlock()
}

func (f *fpMap) get(key string) *tlsFingerprint {
	f.mu.RLock()
	fp := f.m[key]
	f.mu.RUnlock()
	return fp
}

func (f *fpMap) del(key string) {
	f.mu.Lock()
	delete(f.m, key)
	f.mu.Unlock()
}

func (f *fpMap) size() int {
	f.mu.RLock()
	n := len(f.m)
	f.mu.RUnlock()
	return n
}

// fpListener 包装 net.Listener：Accept 时先读 ClientHello 算指纹，再把字节原样交回给 tls 握手。
type fpListener struct {
	net.Listener
	fp *fpMap
}

func (l *fpListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return sniffConn(c, l.fp), nil
}

type fpConn struct {
	net.Conn
	r   io.Reader // 已嗅探的字节 + 底层 bufio（保证 ClientHello 原样交回给 tls 握手）
	fp  *fpMap
	key string
}

func (c *fpConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func (c *fpConn) Close() error {
	c.fp.del(c.key)
	return c.Conn.Close()
}

// sniffConn 读取 ClientHello（最多 16KB），算好指纹写入 map，返回一个把已读字节放回 Read 的包装。
func sniffConn(c net.Conn, m *fpMap) net.Conn {
	key := c.RemoteAddr().String()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReaderSize(c, 4096)
	payload, raw, err := readClientHelloRecord(br)
	_ = c.SetReadDeadline(time.Time{})
	// 关键：嗅探时已经从连接里读走的字节必须“放回去”，否则 tls 握手读不到 ClientHello
	var r io.Reader = br
	if len(raw) > 0 {
		r = io.MultiReader(bytes.NewReader(raw), br)
	}
	out := &fpConn{Conn: c, r: r, fp: m, key: key}
	if err == nil && len(payload) > 0 {
		if fp := parseClientHello(payload); fp != nil {
			m.set(key, fp)
		}
	}
	return out
}

// readClientHelloRecord 读一条 TLS 记录（type=22 握手），返回握手消息体；跨记录时继续拼接。
// readClientHelloRecord 读一条 TLS 记录（type=22 握手），返回 (握手消息体, 从 br 读走的全部原始字节, err)。
// raw 用于把已读字节放回连接（fpConn 的 Read 会先吐 raw 再读 br）。
func readClientHelloRecord(br *bufio.Reader) (payload []byte, raw []byte, err error) {
	hdr := make([]byte, 5)
	if _, e := io.ReadFull(br, hdr); e != nil {
		return nil, raw, e
	}
	raw = append(raw, hdr...)
	if hdr[0] != 22 { // 不是握手记录（可能是明文 HTTP）
		return nil, raw, fmt.Errorf("not a handshake record")
	}
	recLen := int(hdr[3])<<8 | int(hdr[4])
	if recLen <= 0 || recLen > 16384 {
		return nil, raw, fmt.Errorf("bad record length")
	}
	body := make([]byte, recLen)
	if _, e := io.ReadFull(br, body); e != nil {
		return nil, raw, e
	}
	raw = append(raw, body...)
	readMore := func() error {
		if _, e := io.ReadFull(br, hdr); e != nil {
			return e
		}
		raw = append(raw, hdr...)
		n := int(hdr[3])<<8 | int(hdr[4])
		if n <= 0 || n > 16384 {
			return fmt.Errorf("bad record length")
		}
		more := make([]byte, n)
		if _, e := io.ReadFull(br, more); e != nil {
			return e
		}
		raw = append(raw, more...)
		body = append(body, more...)
		return nil
	}
	for len(body) < 4 {
		if e := readMore(); e != nil {
			return nil, raw, e
		}
	}
	if body[0] != 1 { // ClientHello
		return nil, raw, fmt.Errorf("not client hello")
	}
	need := 4 + (int(body[1]) << 16) + (int(body[2]) << 8) + int(body[3])
	for len(body) < need {
		if e := readMore(); e != nil {
			return nil, raw, e
		}
	}
	return body[:need], raw, nil
}

type clientHello struct {
	version uint16
	sni     string
	alpn    []string
	ciphers []uint16
	exts    []uint16
	curves  []uint16
	points  []byte
	sigAlgs []uint16
	supVers []uint16
}

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a }

func parseClientHello(b []byte) *tlsFingerprint {
	if len(b) < 4+38 || b[0] != 1 {
		return nil
	}
	ch := &clientHello{}
	p := 4
	ch.version = uint16(b[p])<<8 | uint16(b[p+1])
	p += 2 + 32 // version + random
	if p >= len(b) {
		return nil
	}
	sidLen := int(b[p])
	p += 1 + sidLen
	if p+2 > len(b) {
		return nil
	}
	csLen := int(b[p])<<8 | int(b[p+1])
	p += 2
	if csLen%2 != 0 || p+csLen > len(b) {
		return nil
	}
	for i := 0; i < csLen; i += 2 {
		v := uint16(b[p+i])<<8 | uint16(b[p+i+1])
		if !isGREASE(v) {
			ch.ciphers = append(ch.ciphers, v)
		}
	}
	p += csLen
	if p >= len(b) {
		return chToFingerprint(ch)
	}
	compLen := int(b[p])
	p += 1 + compLen
	if p+2 > len(b) {
		return chToFingerprint(ch)
	}
	extLen := int(b[p])<<8 | int(b[p+1])
	p += 2
	end := p + extLen
	if end > len(b) {
		end = len(b)
	}
	for p+4 <= end {
		et := uint16(b[p])<<8 | uint16(b[p+1])
		el := int(b[p+2])<<8 | int(b[p+3])
		p += 4
		if p+el > end {
			break
		}
		data := b[p : p+el]
		p += el
		if !isGREASE(et) {
			ch.exts = append(ch.exts, et)
		}
		switch et {
		case 0: // SNI
			if len(data) >= 5 {
				listLen := int(data[0])<<8 | int(data[1])
				q := 2
				for q+3 <= 2+listLen && q+3 <= len(data) {
					nt := data[q]
					nl := int(data[q+1])<<8 | int(data[q+2])
					q += 3
					if q+nl > len(data) {
						break
					}
					if nt == 0 {
						ch.sni = string(data[q : q+nl])
					}
					q += nl
				}
			}
		case 10: // supported_groups
			if len(data) >= 2 {
				n := int(data[0])<<8 | int(data[1])
				for i := 2; i+1 < len(data) && i < 2+n; i += 2 {
					v := uint16(data[i])<<8 | uint16(data[i+1])
					if !isGREASE(v) {
						ch.curves = append(ch.curves, v)
					}
				}
			}
		case 11: // ec_point_formats
			if len(data) >= 1 {
				n := int(data[0])
				if n > len(data)-1 {
					n = len(data) - 1
				}
				ch.points = append(ch.points, data[1:1+n]...)
			}
		case 13: // signature_algorithms
			if len(data) >= 2 {
				n := int(data[0])<<8 | int(data[1])
				for i := 2; i+1 < len(data) && i < 2+n; i += 2 {
					ch.sigAlgs = append(ch.sigAlgs, uint16(data[i])<<8|uint16(data[i+1]))
				}
			}
		case 16: // ALPN
			if len(data) >= 2 {
				n := int(data[0])<<8 | int(data[1])
				q := 2
				for q < len(data) && q < 2+n {
					l := int(data[q])
					q++
					if q+l > len(data) {
						break
					}
					ch.alpn = append(ch.alpn, string(data[q:q+l]))
					q += l
				}
			}
		case 43: // supported_versions
			if len(data) >= 1 {
				n := int(data[0])
				for i := 1; i+1 < len(data) && i < 1+n; i += 2 {
					ch.supVers = append(ch.supVers, uint16(data[i])<<8|uint16(data[i+1]))
				}
			}
		}
	}
	return chToFingerprint(ch)
}

func hexList(vals []uint16) string {
	parts := make([]string, 0, len(vals))
	for _, v := range vals {
		parts = append(parts, fmt.Sprintf("%d", v))
	}
	return strings.Join(parts, "-")
}

func chToFingerprint(ch *clientHello) *tlsFingerprint {
	// ---- JA3 ----
	ja3 := fmt.Sprintf("%d,%s,%s,%s,%s", ch.version, intList(ch.ciphers), intList(ch.exts),
		intList(ch.curves), bytesList(ch.points))
	sum := md5.Sum([]byte(ja3))
	fp := &tlsFingerprint{JA3: hex.EncodeToString(sum[:]), JA3Text: ja3, SNI: ch.sni}
	if len(ch.alpn) > 0 {
		fp.ALPN = ch.alpn[0]
	}

	// ---- JA4 ----
	// 版本：优先 supported_versions 里最高版本，否则 legacy version
	ver := ch.version
	hi := uint16(0)
	for _, v := range ch.supVers {
		if !isGREASE(v) && v > hi {
			hi = v
		}
	}
	if hi != 0 {
		ver = hi
	}
	verCode := "00"
	switch ver {
	case 0x0304:
		verCode = "13"
	case 0x0303:
		verCode = "12"
	case 0x0302:
		verCode = "11"
	case 0x0301:
		verCode = "10"
	case 0x0300:
		verCode = "s3"
	}
	sniFlag := "i"
	if ch.sni != "" && !IsIP(ch.sni) {
		sniFlag = "d"
	}
	alpnCode := "00"
	if len(ch.alpn) > 0 && len(ch.alpn[0]) >= 2 {
		a := ch.alpn[0]
		alpnCode = string([]byte{a[0], a[len(a)-1]})
	}
	ja4a := fmt.Sprintf("t%s%s%02d%02d%s", verCode, sniFlag, len(ch.ciphers), len(ch.exts), alpnCode)

	// b: 排序后的 cipher 十六进制（去掉 GREASE）
	cs := make([]string, 0, len(ch.ciphers))
	for _, c := range ch.ciphers {
		cs = append(cs, fmt.Sprintf("%04x", c))
	}
	sort.Strings(cs)
	sb := sha256.Sum256([]byte(strings.Join(cs, ",")))
	ja4b := hex.EncodeToString(sb[:])[:12]

	// c: 排序后的扩展（不含 SNI=0 与 ALPN=16）+ "_" + 排序后的签名算法
	es := make([]string, 0, len(ch.exts))
	for _, e := range ch.exts {
		if e == 0 || e == 16 {
			continue
		}
		es = append(es, fmt.Sprintf("%04x", e))
	}
	sort.Strings(es)
	sa := make([]string, 0, len(ch.sigAlgs))
	for _, s := range ch.sigAlgs {
		sa = append(sa, fmt.Sprintf("%04x", s))
	}
	sort.Strings(sa)
	sc := sha256.Sum256([]byte(strings.Join(es, ",") + "_" + strings.Join(sa, ",")))
	ja4c := hex.EncodeToString(sc[:])[:12]
	fp.JA4 = ja4a + "_" + ja4b + "_" + ja4c
	return fp
}

func intList(vals []uint16) string {
	parts := make([]string, 0, len(vals))
	for _, v := range vals {
		parts = append(parts, fmt.Sprintf("%d", v))
	}
	return strings.Join(parts, "-")
}

func bytesList(vals []byte) string {
	parts := make([]string, 0, len(vals))
	for _, v := range vals {
		parts = append(parts, fmt.Sprintf("%d", v))
	}
	return strings.Join(parts, "-")
}
