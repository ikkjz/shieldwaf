package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
)

// Req 是检测引擎看到的规范化请求。
type Req struct {
	Method  string
	Path    string
	Query   string
	Headers map[string]string // key 全小写
	Body    []byte
	IP      string
	Host    string
	TLS     string // "ja3=<md5> ja4=<...>"（HTTPS 连接才有）
}

type Match struct {
	RuleID   string `json:"rule_id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Severity int    `json:"severity"`
	Action   string `json:"action"`
	Target   string `json:"target"`
}

type Verdict struct {
	Action   string  `json:"action"` // block / log / pass
	RuleID   string  `json:"rule_id"`
	Name     string  `json:"name"`
	Category string  `json:"category"`
	Severity int     `json:"severity"`
	Matches  []Match `json:"matches"`
	Note     string  `json:"note"`
}

// decodeValue 最多两层 URL 解码，并去掉空字节（防 %2527 这类编码绕过）。
func decodeValue(raw string) string {
	s := raw
	for i := 0; i < 2; i++ {
		next, err := url.QueryUnescape(s)
		if err != nil || next == s {
			break
		}
		s = next
	}
	return strings.ReplaceAll(s, "\x00", "")
}

func headerText(h map[string]string) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(h[k])
		b.WriteString("\n")
	}
	return b.String()
}

func ipIn(ip, value string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	if strings.Contains(value, "/") {
		p, err := netip.ParsePrefix(value)
		if err != nil {
			return false
		}
		return p.Contains(addr)
	}
	v, err := netip.ParseAddr(value)
	if err != nil {
		return false
	}
	return v == addr
}

func validIPOrCIDR(value string) bool {
	if strings.Contains(value, "/") {
		_, err := netip.ParsePrefix(value)
		return err == nil
	}
	_, err := netip.ParseAddr(value)
	return err == nil
}

func isInternalIP(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast()
}

func whitelisted(list []Whitelist, ip, path string) (bool, string, int) {
	for _, w := range list {
		switch w.Kind {
		case "ip":
			if ipIn(ip, w.Value) {
				return true, "ip:" + w.Value, w.ID
			}
		case "path":
			if strings.HasPrefix(path, w.Value) {
				return true, "path:" + w.Value, w.ID
			}
		}
	}
	return false, "", 0
}

func ruleExempt(list []Whitelist, ruleID, path string) (bool, int) {
	for _, w := range list {
		if w.Kind != "rule" {
			continue
		}
		rid, prefix, _ := strings.Cut(w.Value, ":")
		if rid == ruleID && strings.HasPrefix(path, prefix) {
			return true, w.ID
		}
	}
	return false, 0
}

// pathPrefixMatches 支持精确路径和段边界前缀：/api/* 只匹配 /api 与 /api/...，
// 不会误匹配 /api-evil。
func pathPrefixMatches(requestPath, prefix string) bool {
	prefix = strings.TrimSpace(prefix)
	if prefix == "*" {
		return true
	}
	if strings.HasSuffix(prefix, "/*") {
		base := strings.TrimSuffix(prefix, "/*")
		return requestPath == base || strings.HasPrefix(requestPath, base+"/")
	}
	return requestPath == prefix
}

func appendFieldValue(out map[string][]string, name, value string) {
	if name == "" || value == "" {
		return
	}
	out[name] = append(out[name], value)
}

type BodyFieldEntry struct {
	Name          string
	Value         string
	Kind          string
	File          bool
	FileName      string
	ContentPrefix []byte
	ContentType   string
}

func flattenJSONFields(prefix string, value any, out *[]BodyFieldEntry) {
	switch typed := value.(type) {
	case map[string]any:
		for k, v := range typed {
			name := k
			if prefix != "" {
				name = prefix + "." + k
			}
			flattenJSONFields(name, v, out)
		}
	case []any:
		for i, v := range typed {
			if _, ok := v.(map[string]any); ok {
				flattenJSONFields(fmt.Sprintf("%s[%d]", prefix, i), v, out)
				continue
			}
			flattenJSONFields(prefix, v, out)
		}
	case string:
		if prefix != "" {
			*out = append(*out, BodyFieldEntry{Name: prefix, Value: typed, Kind: "json"})
		}
	case bool:
		if prefix != "" {
			*out = append(*out, BodyFieldEntry{Name: prefix, Value: fmt.Sprintf("%t", typed), Kind: "json"})
		}
	case float64:
		if prefix != "" {
			*out = append(*out, BodyFieldEntry{Name: prefix, Value: fmt.Sprintf("%v", typed), Kind: "json"})
		}
	case nil:
		// 空值不参与字段值正则匹配。
	}
}

// parseBodyFieldEntries 解析结构化请求体字段及 multipart 文件元信息。
// 无法解析或超大截断后的请求不会猜测字段，仍按原始 body 文本跑规则。
func parseBodyFieldEntries(headers map[string]string, body []byte) ([]BodyFieldEntry, string) {
	if len(body) == 0 {
		return nil, ""
	}
	contentType := strings.TrimSpace(headers["content-type"])
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType = strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	} else {
		mediaType = strings.ToLower(mediaType)
	}

	switch mediaType {
	case "application/json":
		var decoded any
		if err := json.Unmarshal(body, &decoded); err != nil {
			return nil, ""
		}
		var entries []BodyFieldEntry
		flattenJSONFields("", decoded, &entries)
		return entries, "json"
	case "application/x-www-form-urlencoded":
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, ""
		}
		entries := make([]BodyFieldEntry, 0, len(values))
		for name, vals := range values {
			for _, value := range vals {
				entries = append(entries, BodyFieldEntry{Name: name, Value: value, Kind: "form"})
			}
		}
		return entries, "form"
	case "multipart/form-data":
		boundary := params["boundary"]
		if boundary == "" {
			return nil, ""
		}
		reader := multipart.NewReader(bytes.NewReader(body), boundary)
		var entries []BodyFieldEntry
		for {
			part, err := reader.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				break
			}
			name := part.FormName()
			fileName := part.FileName()
			partContentType := part.Header.Get("Content-Type")
			data, _ := io.ReadAll(io.LimitReader(part, 131072))
			if fileName != "" {
				// 文件名只作为元信息参与字段级检测；文件二进制内容不按文本攻击规则误判。
				entries = append(entries, BodyFieldEntry{
					Name:     name + ".filename",
					Value:    fileName,
					Kind:     "multipart",
					File:     true,
					FileName: fileName,
				})
				prefix := data
				if len(prefix) > 512 {
					prefix = prefix[:512]
				}
				value := ""
				if !strings.HasPrefix(strings.ToLower(partContentType), "application/octet-stream") {
					value = string(data)
				}
				entries = append(entries, BodyFieldEntry{
					Name:          name,
					Value:         value,
					Kind:          "multipart",
					File:          true,
					FileName:      fileName,
					ContentPrefix: prefix,
					ContentType:   partContentType,
				})
			} else {
				entries = append(entries, BodyFieldEntry{
					Name:        name,
					Value:       string(data),
					Kind:        "multipart",
					ContentType: partContentType,
				})
			}
			_ = part.Close()
		}
		return entries, "multipart"
	default:
		return nil, ""
	}
}

// parseBodyFields 解析可用于字段级豁免的请求体字段。
func parseBodyFields(headers map[string]string, body []byte) (map[string][]string, string) {
	entries, kind := parseBodyFieldEntries(headers, body)
	if entries == nil {
		return nil, kind
	}
	out := map[string][]string{}
	for _, entry := range entries {
		if entry.Name == "" || entry.Value == "" {
			continue
		}
		appendFieldValue(out, entry.Name, entry.Value)
	}
	return out, kind
}

// fieldExempt 判断 query 或 body 字段是否命中精确的字段级豁免。
// 豁免只对指定规则生效；rule_id="*" 是显式的全规则豁免，应谨慎使用。
func fieldExempt(list []Whitelist, ruleID, path string, query url.Values, body map[string][]string, bodyKind string) (bool, int) {
	for _, w := range list {
		var values []string
		var ok bool
		switch w.Kind {
		case "param":
			if w.Location != "" && w.Location != "query" {
				continue
			}
			values, ok = query[w.ParamName]
		case "field":
			location := w.Location
			if location == "" {
				location = "body"
			}
			if location == "query" {
				values, ok = query[w.FieldName]
				break
			}
			if location != "body" && location != bodyKind {
				continue
			}
			values, ok = body[w.FieldName]
		default:
			continue
		}
		if !pathPrefixMatches(path, w.PathPrefix) {
			continue
		}
		if w.RuleID != "*" && w.RuleID != ruleID {
			continue
		}
		if !ok || len(values) == 0 {
			continue
		}
		if w.ValuePattern != "" {
			if w.ValueRegex == nil {
				continue
			}
			matched := false
			for _, value := range values {
				if w.ValueRegex.MatchString(decodeValue(value)) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		return true, w.ID
	}
	return false, 0
}

// InspectRequest 跑一遍规则引擎：白名单 → 规则匹配 → 处置建议。
func InspectRequest(st *Store, r Req) Verdict {
	pathDec := decodeValue(r.Path)
	queryDec := decodeValue(r.Query)
	body := r.Body
	if int64(len(body)) > 131072 {
		body = body[:131072]
	}
	headerPre := decodeValue(headerText(r.Headers))
	ua := r.Headers["user-agent"]
	cookie := r.Headers["cookie"]

	fields := map[string]string{
		"url":     pathDec + map[bool]string{true: "?" + queryDec, false: ""}[queryDec != ""],
		"path":    pathDec,
		"query":   queryDec,
		"body":    decodeValue(string(body)),
		"ua":      ua,
		"headers": headerPre,
		"cookie":  decodeValue(cookie),
		"method":  strings.ToUpper(r.Method),
		"tls":     r.TLS,
	}

	wl := st.Whitelist()
	if ok, note, hitID := whitelisted(wl, r.IP, pathDec); ok {
		st.RecordWhitelistHit(hitID, pathDec, "*", r.IP)
		return Verdict{Action: "pass", Note: "白名单放行（" + note + "）"}
	}
	queryValues, _ := url.ParseQuery(r.Query)
	bodyEntries, bodyKind := parseBodyFieldEntries(r.Headers, body)
	bodyFields := map[string][]string{}
	for _, entry := range bodyEntries {
		if entry.Name != "" && entry.Value != "" {
			appendFieldValue(bodyFields, entry.Name, entry.Value)
		}
	}

	rules := st.Compiled()
	matches := make([]Match, 0, 2)
	recordedHits := map[int]bool{}
	recordHit := func(id int, ruleID string) {
		if id <= 0 || recordedHits[id] {
			return
		}
		recordedHits[id] = true
		st.RecordWhitelistHit(id, pathDec, ruleID, r.IP)
	}
	var blockIdx = -1
	for i := range rules {
		cr := &rules[i]
		text, ok := fields[cr.Target]
		if !ok {
			text = fields["url"]
		}
		if !cr.re.MatchString(text) {
			continue
		}
		if ok, hitID := ruleExempt(wl, cr.RuleID, pathDec); ok {
			recordHit(hitID, cr.RuleID)
			continue
		}
		if ok, hitID := fieldExempt(wl, cr.RuleID, pathDec, queryValues, bodyFields, bodyKind); ok {
			recordHit(hitID, cr.RuleID)
			continue
		}
		matches = append(matches, Match{RuleID: cr.RuleID, Name: cr.Name, Category: cr.Category,
			Severity: cr.Severity, Action: cr.Action, Target: cr.Target})
		if cr.Action == "block" && blockIdx < 0 {
			blockIdx = i
		}
	}
	if blockIdx < 0 {
		layerMatches := detectBodyAttacks(st, pathDec, r.IP, r.Headers, bodyEntries, bodyKind)
		layerMatches = append(layerMatches, detectUploadSecurity(st, pathDec, r.IP, r.Headers, bodyEntries, bodyKind, r.Body)...)
		if len(layerMatches) > 0 {
			matches = append(matches, layerMatches...)
			top := layerMatches[0]
			blockLayer := false
			for _, m := range layerMatches {
				if m.Severity > top.Severity {
					top = m
				}
				if m.Action == "block" {
					blockLayer = true
				}
			}
			if blockLayer {
				return Verdict{Action: "block", RuleID: top.RuleID, Name: top.Name, Category: top.Category,
					Severity: top.Severity, Matches: matches}
			}
		}
	}
	if blockIdx >= 0 {
		cr := &rules[blockIdx]
		return Verdict{Action: "block", RuleID: cr.RuleID, Name: cr.Name, Category: cr.Category,
			Severity: cr.Severity, Matches: matches}
	}
	if len(matches) > 0 {
		top := matches[0]
		for _, m := range matches {
			if m.Severity > top.Severity {
				top = m
			}
		}
		return Verdict{Action: "log", RuleID: top.RuleID, Name: top.Name, Category: top.Category,
			Severity: top.Severity, Matches: matches, Note: "仅记录（规则动作为 log）"}
	}
	return Verdict{Action: "pass", Matches: []Match{}}
}

// Simulate 攻击演练：对一条手工构造的请求跑规则引擎。
func Simulate(st *Store, method, rawURL, body string, headers map[string]string, ip string) Verdict {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.HasPrefix(rawURL, "/") {
		u, _ = url.Parse("/" + rawURL)
	}
	hdrs := map[string]string{}
	for k, v := range headers {
		hdrs[strings.ToLower(k)] = v
	}
	if ip == "" {
		ip = "127.0.0.1"
	}
	req := Req{Method: method, Path: u.Path, Query: u.RawQuery, Headers: hdrs, Body: []byte(body), IP: ip, Host: u.Hostname()}
	if req.Method == "" {
		req.Method = "GET"
	}
	req.Path = strings.ReplaceAll(req.Path, " ", "%20")
	return InspectRequest(st, req)
}

// IsIP 判断字符串是否是 IP。
func IsIP(s string) bool {
	return net.ParseIP(strings.TrimSpace(s)) != nil
}
