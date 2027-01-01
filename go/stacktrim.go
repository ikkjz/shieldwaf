package main

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ---------------------------------------------------------------- 按技术栈裁剪 CRS 规则
//
// CRS 里有一批规则只对特定语言/平台有意义（例如 933xxx 是 PHP、934xxx 是 JavaScript/Node.js、944xxx 是 Java）。
// 打开 stack_trim_enabled 后，按站点根目录识别技术栈，把这些「不可能命中」的语言专属规则排除掉，
// 减少误报面与规则开销；识别不出技术栈时不做任何裁剪。

type stackInfo struct {
	Stacks []string
	Root   string
	At     time.Time
}

// stackMarkers：标记文件/目录 → 技术栈。
var stackMarkers = []struct {
	stack string
	names []string
}{
	{"wordpress", []string{"wp-config.php", "wp-includes", "wp-login.php", "wp-content"}},
	{"drupal", []string{"sites/default/settings.php", "core/CHANGELOG.txt", "includes/bootstrap.inc"}},
	{"joomla", []string{"configuration.php", "administrator/components"}},
	{"thinkphp", []string{"think", "thinkphp", "public/index.php"}},
	{"laravel", []string{"artisan", "bootstrap/app.php"}},
	{"php", []string{"index.php", "composer.json"}},
	{"node", []string{"package.json", "node_modules", "server.js", "app.js"}},
	{"java", []string{"WEB-INF/web.xml", "WEB-INF"}},
	{"aspnet", []string{"web.config", "Global.asax", "bin/Web.config"}},
	{"python", []string{"manage.py", "requirements.txt", "wsgi.py"}},
	{"ruby", []string{"Gemfile", "config.ru", "Rakefile"}},
}

func detectStacks(root string) []string {
	if root == "" {
		return nil
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return nil
	}
	var found []string
	for _, m := range stackMarkers {
		for _, name := range m.names {
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(name))); err == nil {
				found = append(found, m.stack)
				break
			}
		}
	}
	// PHP 家族包含关系：识别出 wordpress/laravel 等也视为 php 站
	has := func(s string) bool {
		for _, f := range found {
			if f == s {
				return true
			}
		}
		return false
	}
	if has("wordpress") || has("drupal") || has("joomla") || has("thinkphp") || has("laravel") {
		if !has("php") {
			found = append(found, "php")
		}
	}
	sort.Strings(found)
	return found
}

// languageClasses 把技术栈映射成「CRS 语言类」：php / node / java。
func languageClasses(stacks []string) map[string]bool {
	out := map[string]bool{}
	for _, st := range stacks {
		switch st {
		case "php", "wordpress", "drupal", "joomla", "thinkphp", "laravel":
			out["php"] = true
		case "node":
			out["node"] = true
		case "java":
			out["java"] = true
		}
	}
	return out
}

// crsLanguageRanges：CRS 语言专属规则的 ID 区间（按文件前缀：933 PHP、934 Node.js、944 Java）。
var crsLanguageRanges = map[string][2]int{
	"php":  {933000, 933999},
	"node": {934000, 934999},
	"java": {944000, 944999},
}

// stackForHost 取站点的技术栈（按 host 缓存 10 分钟）。
func (s *Server) stackForHost(host string) []string {
	s.stackMu.Lock()
	if s.stackCache == nil {
		s.stackCache = map[string]stackInfo{}
	}
	if info, ok := s.stackCache[host]; ok && time.Since(info.At) < 10*time.Minute {
		s.stackMu.Unlock()
		return info.Stacks
	}
	s.stackMu.Unlock()

	root := ""
	for _, site := range ListSites(s.cfg.VhostDir) {
		if strings.EqualFold(site.Host, host) && site.Root != "" {
			root = site.Root
			break
		}
	}
	stacks := detectStacks(root)

	s.stackMu.Lock()
	s.stackCache[host] = stackInfo{Stacks: stacks, Root: root, At: time.Now()}
	s.stackMu.Unlock()
	return stacks
}

// stackTrimmed 判断某条 CRS 规则是否因技术栈裁剪而被排除。
func (s *Server) stackTrimmed(host string, ruleID int) bool {
	if !s.store.SettingBool("stack_trim_enabled", false) || host == "" {
		return false
	}
	stacks := s.stackForHost(host)
	if len(stacks) == 0 {
		return false
	}
	langs := languageClasses(stacks)
	// 识别到语言类时：只保留站点用到的语言类规则；没识别到任何语言类（如纯静态站）→ 不裁剪。
	if len(langs) == 0 {
		return false
	}
	for lang, rng := range crsLanguageRanges {
		if langs[lang] {
			continue
		}
		if ruleID >= rng[0] && ruleID <= rng[1] {
			return true
		}
	}
	return false
}

// stackStatus 返回技术栈识别与裁剪状态。
func (s *Server) stackStatus() map[string]any {
	out := map[string]any{"enabled": s.store.SettingBool("stack_trim_enabled", false), "sites": []map[string]any{}}
	sites := make([]map[string]any, 0)
	for _, site := range ListSites(s.cfg.VhostDir) {
		if site.Root == "" {
			continue
		}
		stacks := s.stackForHost(site.Host)
		sites = append(sites, map[string]any{"host": site.Host, "root": site.Root, "stacks": stacks})
		if len(sites) >= 50 {
			break
		}
	}
	out["sites"] = sites
	out["ranges"] = map[string][2]int{"php": crsLanguageRanges["php"], "node": crsLanguageRanges["node"], "java": crsLanguageRanges["java"]}
	return out
}
