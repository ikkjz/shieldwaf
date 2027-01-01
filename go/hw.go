package main

import (
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------- 护网模式（HW）

// hwActive 护网模式是否生效：hw_enabled=1 且未过期（hw_until=0 表示不限时）。
func (s *Server) hwActive() bool {
	if !s.store.SettingBool("hw_enabled", false) {
		return false
	}
	until := int64(s.store.SettingFloat("hw_until", 0))
	return until == 0 || time.Now().Unix() < until
}

func (s *Server) hwStatus() map[string]any {
	until := int64(s.store.SettingFloat("hw_until", 0))
	now := time.Now().Unix()
	remaining := int64(0)
	if until > 0 && until > now {
		remaining = until - now
	}
	return map[string]any{
		"enabled":      s.store.SettingBool("hw_enabled", false),
		"active":       s.hwActive(),
		"until":        until,
		"remaining":    remaining,
		"started_at":   s.store.SettingFloat("hw_started", 0),
		"block_status": s.store.SettingInt("hw_block_status", 403),
		"note":         "护网模式：站点强制 block、CRS 强制 block、威胁情报/IDC/省市/假蜘蛛/爬虫/非浏览器/编排 observe 全部升级为 block。",
	}
}

func (s *Server) enableHW(minutes int) map[string]any {
	now := time.Now().Unix()
	until := int64(0)
	if minutes > 0 {
		until = now + int64(minutes)*60
	}
	_ = s.store.SetSetting("hw_enabled", "1")
	_ = s.store.SetSetting("hw_until", strconv.FormatInt(until, 10))
	_ = s.store.SetSetting("hw_started", strconv.FormatInt(now, 10))
	s.store.RecordAudit("admin", "hw.enable", "", "护网模式已开启，分钟="+strconv.Itoa(minutes))
	return s.hwStatus()
}

func (s *Server) disableHW() map[string]any {
	_ = s.store.SetSetting("hw_enabled", "0")
	_ = s.store.SetSetting("hw_until", "0")
	s.store.RecordAudit("admin", "hw.disable", "", "护网模式已关闭")
	return s.hwStatus()
}

// hwEffectiveMode 护网模式下把站点模式提升为 block（observe → block）。
func (s *Server) hwEffectiveMode(mode string) string {
	if s.hwActive() && strings.ToLower(mode) == "observe" {
		return "block"
	}
	return mode
}
