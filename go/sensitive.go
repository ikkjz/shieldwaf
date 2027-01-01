package main

import (
	"net/http"
	"strings"
)

// ---------------------------------------------------------------- 敏感词 / 违禁词

type sensitiveWord struct {
	Word     string
	Category string
}

// parseSensitiveWords：按换行或逗号拆分，支持 `词=类别` / `词|类别`（类别可选，默认「敏感词」）。
func parseSensitiveWords(raw string) []sensitiveWord {
	raw = strings.NewReplacer("\r\n", "\n", "\r", "\n", "，", ",").Replace(raw)
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == ',' })
	out := make([]sensitiveWord, 0, len(fields))
	seen := map[string]bool{}
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		word, cat := f, "敏感词"
		if i := strings.IndexAny(f, "=|"); i > 0 {
			word = strings.TrimSpace(f[:i])
			if c := strings.TrimSpace(f[i+1:]); c != "" {
				cat = c
			}
		}
		if word == "" {
			continue
		}
		key := strings.ToLower(word)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, sensitiveWord{Word: word, Category: cat})
	}
	return out
}

func (s *Server) sensitiveList() []sensitiveWord {
	raw := s.store.Setting("sensitive_words")
	s.sensitiveMu.Lock()
	defer s.sensitiveMu.Unlock()
	if raw == s.sensitiveRaw && s.sensitiveWords != nil {
		return s.sensitiveWords
	}
	s.sensitiveRaw = raw
	s.sensitiveWords = parseSensitiveWords(raw)
	return s.sensitiveWords
}

// checkSensitive 敏感词 / 违禁词检测：scope 里列出的字段拼成文本后做不区分大小写的子串匹配。
func (s *Server) checkSensitive(w http.ResponseWriter, r *http.Request, ip, host, ua string, body []byte, mode string) bool {
	if !s.store.SettingBool("sensitive_enabled", false) {
		return false
	}
	words := s.sensitiveList()
	if len(words) == 0 {
		return false
	}
	scope := strings.ToLower(s.store.Setting("sensitive_scope"))
	if strings.TrimSpace(scope) == "" {
		scope = "url,body,ua"
	}
	var b strings.Builder
	for _, sc := range splitList(scope) {
		switch sc {
		case "url":
			b.WriteString(r.URL.Path)
			b.WriteString("?")
			b.WriteString(r.URL.RawQuery)
		case "body":
			if len(body) > 131072 {
				b.Write(body[:131072])
			} else {
				b.Write(body)
			}
		case "ua":
			b.WriteString(ua)
		case "cookie":
			b.WriteString(r.Header.Get("Cookie"))
		case "header":
			for k, vs := range r.Header {
				b.WriteString(k)
				b.WriteString(": ")
				b.WriteString(strings.Join(vs, ", "))
				b.WriteString("\n")
			}
		}
		b.WriteString("\n")
	}
	text := strings.ToLower(b.String())
	var hit *sensitiveWord
	for i := range words {
		if strings.Contains(text, strings.ToLower(words[i].Word)) {
			hit = &words[i]
			break
		}
	}
	if hit == nil {
		return false
	}
	action := strings.ToLower(strings.TrimSpace(s.store.Setting("sensitive_action")))
	if s.hwActive() {
		action = "block"
	}
	if mode == "observe" {
		action = "observe"
	}
	detail := "敏感词命中: " + hit.Word + "（" + hit.Category + "）"
	switch action {
	case "observe", "log":
		s.bump("observe")
		s.record(ip, host, r, "SENSITIVE", "sensitive", action, 0, ua, detail)
		return false
	}
	if m := s.store.SettingInt("sensitive_ban_minutes", 0); m > 0 {
		s.ban(ip, m, "敏感词 "+hit.Word, "sensitive")
	}
	s.bump("blocked")
	eid := s.record(ip, host, r, "SENSITIVE", "sensitive", "block", 403, ua, detail)
	s.block(w, r, 403, "SENSITIVE", "包含敏感内容（"+hit.Category+"）", eid)
	return true
}
