package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PoW 挑战：CC 超限时先让浏览器做一点计算（不是验证码），通过后发通行 Cookie。
// 算法（Go 与 JS 完全一致）：mix32 位混合迭代，要求结果低 bits 位全 0。
// 纯计算、不依赖 crypto.subtle（http 站点也能跑）。

func mix32(x uint32) uint32 {
	x ^= x >> 16
	x *= 0x7feb352d
	x ^= x >> 15
	x *= 0x846ca68b
	x ^= x >> 16
	return x
}

func powSeed(id string) uint32 {
	b, err := hex.DecodeString(id)
	if err != nil || len(b) < 4 {
		return 0
	}
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// powVerify 校验 nonce 是否满足难度要求。
func powVerify(id string, nonce uint32, bits, iter int) bool {
	s := mix32(powSeed(id) ^ (nonce * 0x9e3779b9))
	for i := 0; i < iter; i++ {
		s = mix32(s ^ uint32(i))
	}
	if bits <= 0 {
		return true
	}
	if bits >= 32 {
		return s == 0
	}
	mask := uint32(1)<<uint(bits) - 1
	return s&mask == 0
}

type powChallenge struct {
	ID      string
	Bits    int
	Iter    int
	Expires int64
}

type PowManager struct {
	mu         sync.Mutex
	challenges map[string]powChallenge
	passes     map[string]int64
}

func NewPowManager() *PowManager {
	return &PowManager{challenges: map[string]powChallenge{}, passes: map[string]int64{}}
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// Issue 生成一个新的挑战。
func (m *PowManager) Issue(bits, iter, ttlSeconds int) powChallenge {
	id := randHex(8)
	if bits < 1 {
		bits = 12
	}
	if iter < 1 {
		iter = 1000
	}
	c := powChallenge{ID: id, Bits: bits, Iter: iter, Expires: time.Now().Unix() + int64(ttlSeconds)}
	m.mu.Lock()
	m.challenges[id] = c
	// 清理过期条目
	now := time.Now().Unix()
	if len(m.challenges) > 5000 {
		for k, v := range m.challenges {
			if v.Expires < now {
				delete(m.challenges, k)
			}
		}
	}
	m.mu.Unlock()
	return c
}

// Check 校验挑战答案；通过后登记通行证，返回是否通过。
func (m *PowManager) Check(id string, nonce uint32, passSeconds int) bool {
	m.mu.Lock()
	c, ok := m.challenges[id]
	m.mu.Unlock()
	if !ok || c.Expires < time.Now().Unix() {
		return false
	}
	if !powVerify(id, nonce, c.Bits, c.Iter) {
		return false
	}
	m.mu.Lock()
	m.passes[id] = time.Now().Unix() + int64(passSeconds)
	delete(m.challenges, id)
	m.mu.Unlock()
	return true
}

// PassOK 检查 Cookie 里的通行证是否有效。
func (m *PowManager) PassOK(id string) bool {
	if id == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	exp, ok := m.passes[id]
	if !ok {
		return false
	}
	if exp < time.Now().Unix() {
		delete(m.passes, id)
		return false
	}
	return true
}

// challengeHTML 生成挑战页：JS 暴力找 nonce → 提交 → 刷新页面。
const challengeHTML = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>安全验证</title>
<style>body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh}
.box{max-width:460px;padding:30px 34px;background:#1e293b;border-radius:14px;border:1px solid #334155}
h1{margin:0 0 8px;font-size:22px}p{margin:6px 0;line-height:1.7;color:#94a3b8;font-size:14px}
code{color:#fbbf24}</style></head><body><div class="box"><h1>正在验证…</h1>
<p>访问频率较高，需要完成一次轻量计算验证（通常 1 秒内）。</p>
<p id="msg">计算中，请稍候…</p></div>
<script>
(function(){
  var id="__ID__", bits=__BITS__, iter=__ITER__;
  function mix32(x){x=x>>>0;x^=x>>>16;x=Math.imul(x,0x7feb352d)>>>0;x^=x>>>15;x=Math.imul(x,0x846ca68b)>>>0;x^=x>>>16;return x>>>0;}
  function hexToU32(h){return (parseInt(h.slice(0,2),16)<<24 | parseInt(h.slice(2,4),16)<<16 | parseInt(h.slice(4,6),16)<<8 | parseInt(h.slice(6,8),16))>>>0;}
  var seed=hexToU32(id), mask=(bits>=32)?-1:((1<<bits)-1);
  var nonce=0;
  function attempt(){
    var end=Date.now()+400;
    while(Date.now()<end){
      var s=mix32((seed ^ Math.imul(nonce,0x9e3779b9))>>>0);
      for(var i=0;i<iter;i++){ s=mix32((s ^ i)>>>0); }
      if(((s & mask)>>>0)===0){ submit(nonce); return; }
      nonce++;
    }
    setTimeout(attempt,0);
  }
  function submit(n){
    fetch('/.swaf_challenge?id='+encodeURIComponent(id)+'&n='+n,{credentials:'same-origin'})
      .then(function(){ location.reload(); })
      .catch(function(){ document.getElementById('msg').textContent='网络错误，请刷新重试'; });
  }
  attempt();
})();
</script></body></html>`

func renderChallenge(c powChallenge) string {
	return strings.NewReplacer(
		"__ID__", c.ID,
		"__BITS__", strconv.Itoa(c.Bits),
		"__ITER__", strconv.Itoa(c.Iter),
	).Replace(challengeHTML)
}
