package main

import (
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   float64 // unix nanos
}

// RateLimiter：令牌桶（CC）+ 滑动窗口计数（登录爆破、超限次数）。
type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	hits    map[string][]int64
	maxKeys int
}

func NewRateLimiter() *RateLimiter {
	return &RateLimiter{buckets: map[string]*bucket{}, hits: map[string][]int64{}, maxKeys: 100000}
}

func nowNanos() int64 { return time.Now().UnixNano() }

// Allow 消费一个令牌；返回 false 表示超限。
func (l *RateLimiter) Allow(key string, rate, burst float64) bool {
	now := float64(nowNanos()) / 1e9
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		b = &bucket{tokens: burst, last: now}
		l.buckets[key] = b
		if len(l.buckets) > l.maxKeys {
			l.pruneLocked(now)
		}
	}
	tokens := b.tokens + (now-b.last)*rate
	if tokens > burst {
		tokens = burst
	}
	if tokens < 1.0 {
		b.tokens = tokens
		b.last = now
		return false
	}
	b.tokens = tokens - 1.0
	b.last = now
	return true
}

// Hit 记录一次事件，返回窗口内累计次数。
func (l *RateLimiter) Hit(key string, windowSeconds float64) int {
	now := nowNanos()
	cutoff := now - int64(windowSeconds*1e9)
	l.mu.Lock()
	defer l.mu.Unlock()
	items := l.hits[key]
	kept := items[:0]
	for _, t := range items {
		if t >= cutoff {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	l.hits[key] = kept
	if len(l.hits) > l.maxKeys {
		l.pruneLocked(float64(now) / 1e9)
	}
	return len(kept)
}

func (l *RateLimiter) Count(key string, windowSeconds float64) int {
	now := nowNanos()
	cutoff := now - int64(windowSeconds*1e9)
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, t := range l.hits[key] {
		if t >= cutoff {
			n++
		}
	}
	return n
}

func (l *RateLimiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.buckets, key)
	delete(l.hits, key)
}

func (l *RateLimiter) pruneLocked(now float64) {
	for k, b := range l.buckets {
		if now-b.last > 600 {
			delete(l.buckets, k)
		}
	}
	cutoff := int64(now-3600) * 1e9
	for k, v := range l.hits {
		if len(v) == 0 || v[len(v)-1] < cutoff {
			delete(l.hits, k)
		}
	}
}

func (l *RateLimiter) Stats() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return map[string]int{"buckets": len(l.buckets), "hit_keys": len(l.hits)}
}
