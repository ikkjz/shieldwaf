"""内置规则库：每条规则 = 一条正则 + 作用目标 + 动作。

约定：
- `target`：url（路径+查询串，已解码） / path / query / body / ua / headers / cookie
- 正则用 `re.IGNORECASE` 匹配；URL / 正文已做最多两层 URL 解码与空字节清理后再匹配
- 规则宁可漏报可疑长尾，也不要误伤普通业务请求：所有模式都要求出现攻击特征的“语法结构”，
  而不是单个关键词（例如 `select` 单独出现不会命中）
"""

BUILTIN_RULES = [
    # ---------------- SQL 注入 ----------------
    dict(rule_id="SQLI-001", name="UNION SELECT 联合查询注入", category="sqli", target="url", severity=5,
         pattern=r"(?i)\bunion\s+(?:all\s+)?select\b"),
    dict(rule_id="SQLI-002", name="布尔盲注（and/or 恒等式）", category="sqli", target="url", severity=5,
         pattern=r"(?i)[\w'\"\)\s](?:or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+"),
    dict(rule_id="SQLI-003", name="时间盲注（sleep/benchmark/pg_sleep）", category="sqli", target="url", severity=5,
         pattern=r"(?i)\b(?:sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(\s*\d+"),
    dict(rule_id="SQLI-004", name="information_schema 探测", category="sqli", target="url", severity=4,
         pattern=r"(?i)\binformation_schema\b"),
    dict(rule_id="SQLI-005", name="堆叠查询（分号后接写操作）", category="sqli", target="url", severity=5,
         pattern=r"(?i);\s*(?:drop|delete|insert|update|truncate|alter|create)\s+"),
    dict(rule_id="SQLI-006", name="load_file / into outfile 读写文件", category="sqli", target="url", severity=5,
         pattern=r"(?i)\b(?:load_file|into\s+(?:out|dump)file)\b"),
    dict(rule_id="SQLI-007", name="MySQL 版本/用户枚举函数", category="sqli", target="url", severity=4,
         pattern=r"(?i)(?:@@version|@@datadir|@@hostname|\b(?:version|user|database|current_user)\s*\(\s*\))"),
    dict(rule_id="SQLI-008", name="引号闭合 + 注释符", category="sqli", target="url", severity=4,
         pattern=r"(?:'|\"|%27|%22)\s*(?:--|#|/\*)"),
    dict(rule_id="SQLI-009", name="exists 子查询注入", category="sqli", target="url", severity=4,
         pattern=r"(?i)\b(?:and|or)\s+(?:not\s+)?exists\s*\(\s*select\b"),
    dict(rule_id="SQLI-010", name="order by / group by 注入探测", category="sqli", target="url", severity=3,
         pattern=r"(?i)\b(?:order|group)\s+by\s+(?:\d{1,3}\s*,?\s*)+--"),

    # ---------------- XSS ----------------
    dict(rule_id="XSS-001", name="<script> 标签", category="xss", target="url", severity=5,
         pattern=r"(?i)<\s*script\b"),
    dict(rule_id="XSS-002", name="事件处理器注入（onerror/onload…）", category="xss", target="url", severity=5,
         pattern=r"(?i)<[^>]*\bon(?:error|load|click|mouseover|focus|blur|submit|change|input|toggle)\s*="),
    dict(rule_id="XSS-003", name="javascript:/vbscript: 伪协议", category="xss", target="url", severity=4,
         pattern=r"(?i)(?:java|vb)script\s*:"),
    dict(rule_id="XSS-004", name="危险标签（iframe/object/embed/svg）", category="xss", target="url", severity=4,
         pattern=r"(?i)<\s*(?:iframe|object|embed|svg|math|form)\b"),
    dict(rule_id="XSS-005", name="DOM 敏感调用（document.cookie/eval/alert）", category="xss", target="url", severity=3,
         pattern=r"(?i)(?:document\.(?:cookie|domain|location)|window\.location|eval\s*\(|alert\s*\(|prompt\s*\()"),
    dict(rule_id="XSS-006", name="data:text/html 载荷", category="xss", target="url", severity=4,
         pattern=r"(?i)data\s*:\s*text/html"),
    dict(rule_id="XSS-007", name="CSS expression 注入", category="xss", target="url", severity=3,
         pattern=r"(?i)expression\s*\(\s*[^)]*\)"),
    dict(rule_id="XSS-008", name="SVG/IMG 数据外带（onerror=…src=）", category="xss", target="url", severity=4,
         pattern=r"(?i)\bonerror\s*=\s*['\"]?[^'\"\s>]+"),

    # ---------------- 命令执行 / 代码注入 ----------------
    dict(rule_id="RCE-001", name="PHP 危险函数直接调用", category="rce", target="url", severity=5,
         pattern=r"(?i)\b(?:system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec)\s*\(\s*[\$'\"]"),
    dict(rule_id="RCE-002", name="Shell 元字符 + 系统命令", category="rce", target="url", severity=5,
         pattern=r"(?i)(?:;|\||&&|\|\||\$\(|`)\s*(?:cat|ls|id|whoami|uname|curl|wget|nc|ncat|bash|sh|python[23]?|perl|rm|chmod|echo)\b"),
    dict(rule_id="RCE-003", name="Log4j JNDI 注入（CVE-2021-44228）", category="rce", target="headers", severity=5,
         pattern=r"(?i)\$\{\s*jndi\s*:", cve="CVE-2021-44228"),
    dict(rule_id="RCE-004", name="bash -c / sh -c 包装执行", category="rce", target="url", severity=4,
         pattern=r"(?i)\b(?:ba|z|k)?sh\s+-[a-z]*c\b"),
    dict(rule_id="RCE-005", name="${IFS} 绕过空格", category="rce", target="url", severity=4,
         pattern=r"(?i)\$\{?IFS\}?"),
    dict(rule_id="RCE-006", name="WebShell 载荷（eval/assert/base64_decode 组合）", category="rce", target="body", severity=5,
         pattern=r"(?i)<\?php\b.*\b(?:eval|assert|system|shell_exec|passthru|base64_decode|str_rot13)\s*\("),
    dict(rule_id="RCE-007", name="OGNL/SpEL 表达式注入", category="rce", target="url", severity=4,
         pattern=r"(?i)(?:%\{|\$\{|#\{)[^}]*?(?:Runtime|getRuntime|ProcessBuilder|exec|new\s+java)"),
    dict(rule_id="RCE-008", name="PHP 过滤链 payload（php://filter base64）", category="rce", target="url", severity=5,
         pattern=r"(?i)php://filter/(?:.*)resource="),

    # ---------------- 路径穿越 / 文件包含 ----------------
    dict(rule_id="TRAV-001", name="目录穿越（../）", category="traversal", target="url", severity=5,
         pattern=r"(?:^|[/\\=])\.\.[/\\]"),
    dict(rule_id="TRAV-002", name="读取 /etc/passwd 等系统文件", category="traversal", target="url", severity=5,
         pattern=r"(?i)/etc/(?:passwd|shadow|group|hosts)\b"),
    dict(rule_id="TRAV-003", name="PHP 包装器 / 文件协议", category="traversal", target="url", severity=4,
         pattern=r"(?i)\b(?:php://(?:input|filter|data)|expect://|zip://|phar://|file:///)"),
    dict(rule_id="TRAV-004", name="Windows 系统文件访问", category="traversal", target="url", severity=4,
         pattern=r"(?i)(?:win\.ini|boot\.ini|system32[/\\])"),

    # ---------------- 敏感文件 / 探测 ----------------
    dict(rule_id="SENS-001", name=".env / .git / .svn 敏感文件探测", category="sensitive", target="path", severity=4,
         pattern=r"(?i)/(?:\.env(?:\.[\w.-]+)?|\.git/(?:config|HEAD)|\.svn/|\.hg/)"),
    dict(rule_id="SENS-002", name="配置文件 / 备份文件下载探测", category="sensitive", target="path", severity=4,
         pattern=r"(?i)/(?:wp-config|config|database|db|web)\.(?:php|inc|conf)\.(?:bak|old|swp|orig|txt|zip|tar|gz)$"),
    dict(rule_id="SENS-003", name="常见备份/压缩包探测", category="sensitive", target="path", severity=3,
         pattern=r"(?i)/(?:backup|bak|www|web|site|db|data|dump)\.(?:zip|tar\.gz|tgz|rar|sql|7z)$"),
    dict(rule_id="SENS-004", name="phpinfo / .DS_Store / web.xml 探测", category="sensitive", target="path", severity=3,
         pattern=r"(?i)/(?:phpinfo\.php|\.DS_Store|WEB-INF/web\.xml|META-INF/|\.htaccess|\.htpasswd)"),
    dict(rule_id="SENS-005", name="数据库管理入口探测（phpmyadmin/adminer）", category="sensitive", target="path", severity=3,
         pattern=r"(?i)/(?:phpmyadmin|pma|adminer(?:\.php)?|myadmin)(?:/|$)"),

    # ---------------- 扫描器 / 恶意 UA ----------------
    dict(rule_id="SCAN-001", name="常见漏扫工具 UA", category="scanner", target="ua", severity=4,
         pattern=r"(?i)\b(?:sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wfuzz|ffuf|acunetix|nessus|openvas|w3af|nuclei|zmeu|zgrab)\b"),
    dict(rule_id="SCAN-002", name="命令行 HTTP 客户端 UA（curl/wget/python-requests）", category="scanner", target="ua", severity=2,
         action="log",
         pattern=r"(?i)^(?:curl|wget|python-requests|python-urllib|go-http-client|libwww-perl|java/\d|httpclient|okhttp)\b"),

    # ---------------- 协议 / 上传 ----------------
    dict(rule_id="PROTO-001", name="TRACE / TRACK 方法", category="protocol", target="method", severity=3,
         pattern=r"(?i)\b(?:TRACE|TRACK|PROPFIND|DEBUG)\b"),
    dict(rule_id="PROTO-002", name="空字节注入（%00）", category="protocol", target="url", severity=5,
         pattern=r"(?:%00|\\x00|%2500)"),
    dict(rule_id="PROTO-003", name="超大 Content-Length 头（缓冲区攻击）", category="protocol", target="headers", severity=3,
         pattern=r"(?i)content-length\s*:\s*\d{10,}"),
    dict(rule_id="UP-001", name="上传 PHP 可执行文件（multipart 内 filename=.php）", category="upload", target="body", severity=4,
         pattern=r"(?i)filename\s*=\s*[\"']?[^\"';]*\.(?:php\d?|phtml|phar|pht|jsp|asp|aspx|ashx|cer|cmd)[\"']?"),
    dict(rule_id="UP-002", name="上传路径穿越（filename=../../）", category="upload", target="body", severity=5,
         pattern=r"(?i)filename\s*=\s*[\"'][^\"']*(?:\.\./|\.\.\\\\)"),

    # ---------------- 虚拟补丁（CVE） ----------------
    dict(rule_id="CVE-2024-4577", name="PHP-CGI Windows 参数注入（CVE-2024-4577）", category="sqli", target="url", severity=5,
         pattern=r"(?i)%ADd\+allow_url_include\s*=\s*1|%ADauto_prepend_file\s*=", cve="CVE-2024-4577"),
    dict(rule_id="CVE-2022-22965", name="Spring4Shell 类注入（CVE-2022-22965）", category="rce", target="url", severity=5,
         pattern=r"(?i)class\.module\.classLoader\.resources\.context\.parent\.pipeline\.first\b", cve="CVE-2022-22965"),
    dict(rule_id="CVE-2021-41773", name="Apache 路径穿越（CVE-2021-41773）", category="traversal", target="path", severity=5,
         pattern=r"(?i)/cgi-bin/\.%2e/", cve="CVE-2021-41773"),
    dict(rule_id="CVE-2018-15473", name="ShellShock Bash 环境变量注入（CVE-2014-6271）", category="rce", target="headers", severity=5,
         pattern=r"\(\)\s*\{\s*:;\s*\}\s*;", cve="CVE-2014-6271"),
]
