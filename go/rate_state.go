package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

const rateStateVersion = 1

type rateStateBucket struct {
	Tokens float64 `json:"tokens"`
	Last   float64 `json:"last"`
}

type rateStateFile struct {
	Version int                        `json:"version"`
	SavedAt float64                    `json:"saved_at"`
	Buckets map[string]rateStateBucket `json:"buckets,omitempty"`
	Hits    map[string][]int64         `json:"hits,omitempty"`
}

// SetPersistPath 开启限流状态文件持久化。路径为空时仅保留进程内状态。
func (l *RateLimiter) SetPersistPath(path string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.path = path
}

// Save 将当前令牌桶和滑动窗口计数原子写入本地文件。
// 写入失败时保留 dirty 标记，便于下一轮重试；不会阻断请求处理。
func (l *RateLimiter) Save() error {
	l.mu.Lock()
	path := l.path
	now := float64(time.Now().Unix())
	l.pruneLocked(now)
	state := rateStateFile{
		Version: rateStateVersion,
		SavedAt: now,
		Buckets: make(map[string]rateStateBucket, len(l.buckets)),
		Hits:    make(map[string][]int64, len(l.hits)),
	}
	for key, b := range l.buckets {
		state.Buckets[key] = rateStateBucket{Tokens: b.tokens, Last: b.last}
	}
	for key, hits := range l.hits {
		cp := make([]int64, len(hits))
		copy(cp, hits)
		state.Hits[key] = cp
	}
	l.mu.Unlock()

	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", " ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}

	l.mu.Lock()
	l.dirty = false
	l.mu.Unlock()
	return nil
}

// SaveIfDirty 仅在限流状态发生变化后落盘。
func (l *RateLimiter) SaveIfDirty() error {
	l.mu.Lock()
	dirty := l.dirty
	l.mu.Unlock()
	if !dirty {
		return nil
	}
	return l.Save()
}

// Load 从本地文件恢复限流窗口；损坏或过期数据会被忽略/清理。
func (l *RateLimiter) Load(path string) error {
	l.mu.Lock()
	l.path = path
	l.mu.Unlock()

	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var state rateStateFile
	if err := json.Unmarshal(data, &state); err != nil {
		return err
	}
	if state.Version != rateStateVersion {
		return nil
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = map[string]*bucket{}
	}
	if l.hits == nil {
		l.hits = map[string][]int64{}
	}
	for key, b := range state.Buckets {
		if b.Last <= 0 || b.Tokens < 0 {
			continue
		}
		l.buckets[key] = &bucket{tokens: b.Tokens, last: b.Last}
	}
	for key, hits := range state.Hits {
		if len(hits) == 0 {
			continue
		}
		cp := make([]int64, len(hits))
		copy(cp, hits)
		l.hits[key] = cp
	}
	l.pruneLocked(float64(time.Now().Unix()))
	l.dirty = false
	return nil
}

// PersistLoop 周期性保存脏状态；stop 关闭时做最后一次尽力保存。
func (l *RateLimiter) PersistLoop(stop <-chan struct{}) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			_ = l.SaveIfDirty()
		case <-stop:
			_ = l.Save()
			return
		}
	}
}
