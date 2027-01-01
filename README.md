---
AIGC:
  Label: "1"
  ContentProducer: 001191340100MA8QP9WJ5400000
  ProduceID: afa2ef9f-bffe-4d75-9cba-7f4a4a5bdeae:3c2c8155-2fa9-4cf8-aa3e-1b928accd907
  ReservedCode1: ""
  ContentPropagator: 001191340100MA8QP9WJ5400000
  PropagateID: afa2ef9f-bffe-4d75-9cba-7f4a4a5bdeae:3c2c8155-2fa9-4cf8-aa3e-1b928accd907
  ReservedCode2: ""
---
# ShieldWAF v2.37.1

**宝塔面板插件形态的网站防火墙** —— Go 核心（`shieldwafd` 单二进制）+ 宝塔 Python 插件壳（`shieldwaf_main.py`）。
宝塔插件 + Go 单二进制数据面。支持原有 80/443 takeover 模式，也支持保留宝塔 Nginx 公网入口的本机 sidecar 模式；sidecar 接入和回滚流程见 [docs/NGINX_SIDECAR.md](docs/NGINX_SIDECAR.md)。

> 从头到尾只做 WAF，不是服务器面板。运行期零 Python 第三方包；Go 侧自 v2.33 起引入少量第三方模块（Coraza + OWASP CRS 做可选第二层规则引擎，rardecode / sevenzip 解析 RAR、7z 压缩包），静态编译进单个二进制。

## 能做什么

| 能力 | 说明 |
| --- | --- |
| **Prometheus /metrics（v2.34）** | 管理端口 `GET /metrics`（免 token，默认 127.0.0.1）：build_info、uptime、requests/blocked/cc/observe/challenge/errors/crs_hits、events_total{action}、bans_active、rules{state}、latency_ms{quantile}、threat_intel/idc/province 条目数、hw_mode、waiting_room_inflight |
| **24h P95/P99 曲线（v2.34）** | `GET /api/latency/series?minutes=1440` 返回每分钟 count/p95/p99；「增强」页 Canvas 折线 |
| **威胁情报 / 恶意 IP 共享库（v2.34）** | `threat_intel_enabled/action/urls`；手动导入或从 URL 同步（纯文本、AWS ip-ranges.json、GCP cloud.json）；`data/threat_intel.json`；命中 `INTEL` |
| **禁 IDC（v2.34）** | `idc_enabled/action/urls`，同样的导入/同步/清空；`data/idc.json`；命中 `IDC` |
| **省市级别地域限制（v2.34）** | `province_enabled/mode/block·allow/province_list/province_file`（`CIDR<TAB>省<TAB>市`）；按省市名子串匹配；无数据 IP 放行；命中 `PROVINCE` |
| **假蜘蛛校验（v2.34）** | `fake_spider_enabled/action/ban_minutes`：UA 自称 Googlebot/Bingbot/Baiduspider… → PTR 反查 + 正向确认（FCrDNS），非官方域或解析不一致即假；缓存 10 分钟；命中 `FAKESPIDER` |
| **爬虫防护（v2.34）** | `crawler_enabled/action(block·challenge·observe)/crawler_ua_list/crawler_good_bots/crawler_ban_minutes`；好蜘蛛放行，恶意爬虫 UA 按动作处理（challenge 走 PoW）；命中 `CRAWLER` |
| **非浏览器拦截（v2.34）** | `non_browser_enabled/action/paths/exempt`：UA 为空或非浏览器 UA（Mozilla/Opera/Gecko/AppleWebKit…）按动作处理；微信/支付宝/抖音等 App UA 豁免；命中 `NONBROWSER` |
| **等待室（v2.34）** | `waiting_room_enabled/force/inflight/admit_per_second/pass_minutes`：在途请求超阈值或强制开启时按速率放行并下发 HMAC 通行证 `swaf_wr`，其余 503 + Retry-After 排队页；事件 `WAITINGROOM` |
| **16 维度自定义规则编排（v2.34）** | `compose_rules`：维度 ip/method/path/query/host/ua/referer/header/cookie/body/content_type/country/province/idc/tls_fp/time（`header.<名字>` 可指定单头）；操作符 eq/ne/contains/prefix/suffix/regex/in/cidr/between/exists/gt/lt；AND/OR；动作 block/observe/log/challenge/ban；保存前校验 |
| **26+ CMS 专属 CVE（v2.34）** | 30 条 `CMS-001`…`CMS-030`：WordPress（load-scripts、XML-RPC、Duplicator、Contact Form 7、Social Warfare、WP Statistics、REST 枚举）、Drupal（CVE-2018-7600、CVE-2019-6340）、Joomla（CVE-2015-8562）、ThinkPHP 5.x ×5、Spring4Shell、Shiro、Fastjson、Confluence ×2、phpMyAdmin、WebLogic、泛微、用友、致远、DedeCMS、帝国CMS、PHPCMS、WooCommerce |
| **敏感词 / 违禁词（v2.34）** | `sensitive_enabled/action/words/scope/ban_minutes`：`词=类别` 支持；scope 可含 url,body,ua,cookie,header；命中 `SENSITIVE` |
| **木马查杀（v2.34）** | 10 条 WebShell 特征（PHP/JSP/ASP）；扫描 `webshell_roots` 或站点根目录或显式 path（单文件 2MB / 20000 文件上限）；`POST /api/webshell/quarantine` 移入 `data/quarantine/` |
| **护网模式 HW（v2.34）** | `hw_enabled/hw_until`；开启后站点 observe→block，CRS/情报/IDC/省市/假蜘蛛/爬虫/非浏览器/编排的 observe 全升级为 block |
| **配置导出 / 导入（v2.34）** | `POST /api/config/export`（schema `shieldwaf-config/1`，敏感字段掩码）与 `POST /api/config/import {data, mode: merge|replace}` |
| **AI 攻击研判（v2.34）** | `ai_enabled/ai_api_base/ai_model/ai_api_key/ai_max_events`；`POST /api/ai/summarize {hours}`：聚合统计 → OpenAI 兼容 `/chat/completions`；未配置则本地规则研判；只发聚合数据 |
| **商业支持 / 诊断包（v2.34）** | `GET /api/support`（计划/渠道/SLA）、`POST /api/support/bundle` 生成 `data/support/*.json`（config-check、统计、延迟、名单计数、最近 50 事件 IP 掩码、设置快照掩码） |
| **虚拟补丁工厂（v2.35）** | 结构化补丁（`data/virtual_patches.json`：id/cve/cms/title/severity/enabled/shadow/patterns[]）；保存时自动跑 **试编译 → ReDoS 压测（>50ms 失败）→ 回放门禁（26 条良性语料，命中即拒）**，通过才写入规则库（`VP-*`，category=cve）；`shadow=true` 只记录；API `/api/patches*`，CLI `vp-build / vp-list / vp-delete` |
| **独立 UA / URL 黑名单（v2.35）** | `ua_blacklist`（每行子串或 `re:` 正则）、`url_blacklist`（前缀、`=` 精确、`re:` 正则），各自 enabled + action（block/observe/challenge）；命中 `UALIST` / `URLLIST` |
| **内置 373 条恶意 UA（v2.35）** | `go/assets/bad_ua.txt` 373 条；`bad_ua_list_enabled` + `bad_ua_action`，命中 `BADUA` |
| **自带 IDC 库（v2.35）** | `go/assets/idc_cidrs.txt`：AWS + GCP + DigitalOcean 公开网段（10,404 条原始、合并 1,226 区间）；`idc_builtin` + `idc_builtin_action`，命中 `IDC` |
| **多机主控聚合 + 策略下发（v2.35）** | `cluster_nodes` / `cluster_token`（敏感）/ `cluster_name`；节点侧 `/api/cluster/stat`、`/api/cluster/policy`（HMAC-SHA256 + ±300s）；主控 `GET /api/cluster/overview`、`POST /api/cluster/push_policy`；CLI `cluster overview|push` |
| **CRS 在线更新 + 误报回放门禁（v2.35）** | `crs_online_url` 的签名规则包（Ed25519）→ 验签 → 用「现有 CRS + 新指令」跑良性语料，只算新增误报 → 0 误报才应用，否则保留旧版；`/api/crs/online`、`/api/crs/online/sync`、CLI `crs-sync` |
| **影子模式 + 灰度 + 自动熔断（v2.35）** | `shadow_mode`、`canary_sites` / `canary_percent`（host 哈希）；`circuit_breaker_*`：窗口内事件数达标且拦截占比超阈值 → 自动降级为观察并停止封禁，冷却后恢复；`/api/shadow` |
| **按技术栈裁剪 CRS（v2.35）** | `stack_trim_enabled`：识别 wordpress/drupal/joomla/thinkphp/laravel/php/node/java/… → 排除其它语言专属区间（933 PHP / 934 Node / 944 Java）；`/api/stack` |
| **社区规则包仓库（v2.35）** | `rulepack_repo_url` 签名索引（Ed25519）→ `/api/rulepacks/repo/sync`、`/api/rulepacks/repo/install`（sha256 + 包签名双校验） |
| **btwaf / ModSecurity 冲突检测（v2.35）** | 扫描 nginx 配置、`/www/server/btwaf`、模块目录、80/443 端口占用；只提示不自动隔离；`/api/conflicts`、CLI `conflicts` |
| **Three.js 3D 地球（v2.35）** | 插件内置 `three.min.js`（r160）；「大屏」页「Three.js 地球」按钮：WebGL 线框球 + **真实数据**——按最近事件的 `country` 聚合画热点球（大小随次数），选了「节点所在地区」后画 热点→节点 的贝塞尔弧线 + 流动光点，每 5 秒随 `/api/screen` 刷新同步；「演示弧线」可切换演示数据；可切回 Canvas 2D |
| **OWASP CRS 第二层引擎（v2.33）** | 可选接入 Coraza v3.9.0 + OWASP CRS v4.25.0（规则内嵌，无需联网）：原生规则放行的请求再跑一遍 CRS；`crs_enabled` / `crs_action`（observe·block）/ `crs_paranoia_level`（1-4）/ `crs_inbound_threshold` / `crs_exclude_rule_ids`；命中记 `CRS-<id>` 事件；`GET /api/crs/status`、`POST /api/crs/reload`；详见 [docs/CRS.md](docs/CRS.md) |
| **压缩包上传检测（v2.30/v2.33）** | ZIP / TAR / TAR.GZ / GZIP（v2.30）与 **RAR / 7z（v2.33，rardecode + bodgit/sevenzip）**：条目路径穿越、危险/双扩展名、条目数、解压体积、压缩比，以及**加密压缩包** `UPLOAD-ARCHIVE-ENCRYPTED`；只读目录不解压；详见 [docs/ARCHIVE_SECURITY.md](docs/ARCHIVE_SECURITY.md) |
| 规则拦截 | **190 条内置规则**（v2.34 起含 30 条 CMS 专属 CVE 规则 CMS-001…CMS-030）：SQL 注入(19) / XSS(14) / 命令执行(28) / 路径穿越(9) / 敏感文件(21) / 扫描器 UA(6) / 协议(7) / 上传(6) / NoSQL(3) / XXE(3) / SSRF(4) / LDAP(2) / CRLF(1) / SSTI(6) / 反序列化(5) / 命令注入(3) / **23 条 CVE 虚拟补丁** |
| **TLS 指纹 JA3/JA4** | 在 TLS 握手前嗅探 ClientHello（`fpListener` + `bufio` 放回字节），算 JA3(md5) 与 JA4（版本/SNI/ALPN/密码套件/扩展/签名算法哈希）；`tls_fp_enabled` + `tls_fp_block`（JA3 md5 或 JA4 前缀，逗号分隔）命中即 403；规则目标新增 `tls`（`ja3=... ja4=...`）可写自定义指纹规则 |
| **蜜罐 / 蜜饵** | `honeypot_paths`（正则，如 `/.git/`、`phpmyadmin`）命中即封禁；`honeypot_users` 诱饵用户名出现在登录表单（`username=`/`user=`/`login=` 等）同样封禁；封禁时长 `honeypot_ban_minutes` |
| **旁路镜像（Shadow）** | `mirror_upstream` + `mirror_sample`% 采样：把请求副本异步发到镜像上游（带 `X-ShieldWAF-Mirror: 1`，可指向另一台观察模式实例），记录镜像返回的 `X-ShieldWAF-Verdict`；不影响真实响应 |
| **多机联防（Federation）** | 封禁时推送给 `federation_peers`（`/api/federation/ban`，`X-Federation-Token` 校验）；收到对等节点的封禁也落到本地（不再回推，避免环路）；`/api/federation/ping` 测连通 |
| **规则包在线订阅** | `rulepack_url` + `rulepack_auto`（每 `rulepack_interval_minutes` 分钟）：下载 → Ed25519 验签 → 导入；记录 `rulepack_last_check/result`；也可手动 `POST /api/rulepacks/sync` |
| **3D 攻击大屏** | 插件页「大屏」标签：Canvas 旋转经纬球 + 攻击弧线动画、实时计数、TOP 规则/IP、最近事件（5 秒刷新） |
| **事件日志轮转** | `events.jsonl` 超过 50MB（`SHIELDWAF_EVENT_LOG_MAX_MB`）自动转成 `events.jsonl.1`，只保留一份历史 |
| **Docker / Compose** | `Dockerfile` 多阶段构建（alpine 只含静态二进制）+ `docker-compose.yml`（80/443、宿主机 Nginx 回源、只读挂载 vhost 目录） |
| 规范化 | URL 最多两层解码、去空字节（防 `%2527`），匹配大小写不敏感 |
| CC 限流 | 每 `IP + 域名` 令牌桶；超限 429；窗口内超限次数达到阈值自动封禁 |
| **PoW 挑战** | CC 超限时对 HTML 请求下发 JS 计算挑战（`mix32` 迭代，不依赖 `crypto.subtle`），通过后发 30 分钟通行 Cookie；不通过保持 429 |
| 登录爆破 | 同 IP 对 `/login`、`/wp-login.php` … 的 POST 频率超阈值 → 自动封禁 |
| **GeoIP 地域拦截** | 离线 CIDR→国家码 文本库（每行 `1.0.0.0/24 CN`），`block`（封列表内）或 `allow`（只放行列表内）；内网地址默认跳过 |
| **响应侧敏感信息** | 扫描上游文本响应里的身份证 / 银行卡 / 手机号（`log` 或 `block` → 451） |
| 封禁管理 | 手动/自动封禁（分钟级到期，持久化），一键解封 |
| 站点模式 | 按域名三档：`block` / `observe`（只记录）/ `off` |
| 规则管理 | 内置规则可改启用与动作；自定义规则（正则 + 目标 + 动作 + 严重级）；保存前校验正则；`/api/rules/test` 试跑 |
| 白名单 | `ip`（IP/CIDR）、`path`（段边界路径前缀）、`rule`（`SQLI-002:/api/search` 只豁免某条规则）、`param`（URL query 参数）、`field`（JSON/form/multipart 字段，支持嵌套 JSON path 与可选值正则）；误拦回归库见 `docs/REGRESSION_TEST_LIBRARY.md` |
| **规则包（Ed25519 签名）** | 规则包 JSON + 签名；导入时验签（`SHIELDWAF_RULEPACK_PUBKEY`），篡改即拒绝；`shieldwafd rulepack-keygen / sign / import` |
| 事件统计 | 每条拦截/观察/CC/挑战/封禁写 `events.jsonl`；内存保留最近 5000 条，重启时从当前日志和上一份轮转日志恢复；按小时聚合、TOP 规则/IP；CSV 导出 |
| 接管 80/443 | 解析宝塔 vhost：`server_name / listen / ssl_certificate`；把 `listen 80/443` 改到 127.0.0.1:18080/18443 并备份；一键还原 |
| Nginx sidecar | 宝塔 Nginx 继续监听公网 80/443，通过 `proxy_pass` 转发到本机 WAF（默认 `127.0.0.1:18081`），WAF 再回源内部 Nginx/业务上游；提供模板、本地渲染、备份恢复与 `nginx -t` 受控 reload，不自动完整改写宝塔 vhost。详见 [docs/NGINX_SIDECAR.md](docs/NGINX_SIDECAR.md) |
| HTTPS / SNI | Go `tls.Config.GetCertificate` 按 SNI 选站点证书（精确 → `*.` 通配符）；**每 60 秒重扫 vhost + 证书 mtime 变化自动重载**（宝塔续签后免手动） |
| 攻击演练 | 给定请求跑一遍规则引擎，返回结论与命中规则 |
| 看门狗 | systemd `Restart=always` + `shieldwafd watchdog`（轮询 `/api/health`，连续 3 次失败执行重启命令） |

## 性能（本机 Windows，go1.27 / i5-4590，loopback）

```text
BenchmarkInspectRequest-4           ~130 µs/op   # 只跑规则引擎（160 条规则）
BenchmarkInspectRequestAttack-4     ~130 µs/op   # 命中攻击规则
BenchmarkDirectUpstream-4            ~94 µs/op   # 直连上游（不经 WAF）
BenchmarkProxyEndToEnd-4            ~270 µs/op   # 客户端 → WAF → loopback 上游
BenchmarkDirectUpstreamParallel-4    ~30 µs/op   # 直连（并行 8）
BenchmarkProxyEndToEndParallel-4 130~225 µs/op   # 经 WAF（并行 8，Windows 上波动较大）
```

> 单请求（串行）WAF 额外开销约 **180µs**，并行时约 **4~7×**。这是 loopback + httptest 上游的数字，真实场景里上游网络与 TLS 开销更大、占比会更小；仅作相对参考，不是生产极限。

## 环境变量（v2.1 新增）

| 变量 | 说明 |
| --- | --- |
| `SHIELDWAF_EVENT_LOG_MAX_MB` | `events.jsonl` 单文件上限（默认 50） |
| `SHIELDWAF_GEO_FILE` | GeoIP 文本库（`CIDR 国家码` 每行一条） |
| `SHIELDWAF_RULEPACK_PUBKEY` | 规则包验签公钥（base64/hex） |
| `SHIELDWAF_INTEGRATION_MODE` | `takeover`（默认）或 `sidecar`/`nginx-sidecar`；sidecar 下默认仅绑定 `127.0.0.1:18081`、关闭 WAF HTTPS、信任 loopback 代理头 |
| `SHIELDWAF_LISTEN_HOST` / `SHIELDWAF_HTTP_PORT` | 数据面绑定地址与 HTTP 端口；sidecar 默认 `127.0.0.1` / `18081`，显式设置优先 |
| `SHIELDWAF_REAL_IP_HEADER` | 可信代理场景的真实 IP 头，默认 `X-Real-IP`；置空后回退 `X-Forwarded-For` |
| `SHIELDWAF_UPSTREAM_SCHEME` | `auto`（默认）/`http`/`https`；HTTP-only 内部源站建议显式 `http`，避免可信 `X-Forwarded-Proto: https` 选到 18443 |
| `SHIELDWAF_STATS_ROLLUP_HOURS` | 小时级长期统计保留小时数（`stats_hourly.json`，默认 720 = 30 天；v2.33） |

v2.33 新增设置项：`crs_enabled`、`crs_action`、`crs_paranoia_level`、`crs_inbound_threshold`、`crs_exclude_rule_ids`。

新增设置项（面板「设置」页可改）：`tls_fp_enabled`、`tls_fp_block`、`honeypot_enabled`、`honeypot_paths`、`honeypot_users`、`honeypot_ban_minutes`、`mirror_enabled`、`mirror_upstream`、`mirror_sample`、`federation_enabled`、`federation_name`、`federation_token`、`federation_peers`、`federation_push`、`rulepack_url`、`rulepack_auto`、`rulepack_interval_minutes`。

## 架构

```
客户端 ──▶ shieldwafd :80 / :443  (net/http，SNI 选证书)
             │  封禁 → 站点模式 → 地域 → CC/PoW → 登录爆破 → 规则引擎 → 转发（httputil.ReverseProxy）
             ▼
      Nginx 127.0.0.1:18080 / 18443（宝塔站点原配置，仅 listen 被改写）
             ▲
   宝塔插件 shieldwaf_main.py ──(127.0.0.1:8789 + X-Waf-Token)──▶ 管理 API（同进程）
```

```
go/                     Go 模块（module github.com/ikkjz/shieldwaf；v2.33 起依赖 coraza v3 + coraza-coreruleset v4、rardecode/v2、bodgit/sevenzip）
  main.go               CLI：run / status / stop / ban / simulate / takeover / restore / watchdog / rulepack-*
  config.go             环境变量（SHIELDWAF_*）与默认设置
  store.go              持久化：settings.json / rules_custom.json / rules_overrides.json / bans.json /
                        whitelist.json / sites.json / events.jsonl / rulepacks.json
  rules_embed.go        //go:embed assets/rules.json
  assets/rules.json     内置规则定义（规则数量以当前文件为准）
  engine.go             decode → 白名单 → 规则匹配 → Verdict
  ratelimit.go          令牌桶 + 滑动窗口
  nginx.go              vhost 解析 / 接管 / 还原
  certs.go              SNI 证书缓存 + 周期重扫
  proxy.go              Server：请求流程、拦截页、响应扫描、反代
  pow.go                PoW 挑战（Go 与 JS 同一算法）
  geo.go                GeoIP（CIDR→国家码）
  resp.go               响应敏感信息正则
  rulepack.go           Ed25519 规则包
  tlsfp.go              ClientHello 嗅探 + JA3 / JA4（fpListener 把已读字节放回连接）
  extras.go             蜜罐/蜜饵、旁路镜像、多机联防、规则包在线同步、大屏数据
  admin.go              管理 API（与 v1.0 相同的 JSON 形状，插件/UI 不用改）
  crs.go                OWASP CRS（Coraza）第二层规则引擎：懒加载 / 按配置签名重建 / crsInspect / crsStatus
  stats_rollup.go       小时级长期统计（stats_hourly.json，保留 30 天）
  upload_archive_ext.go RAR / 7z 目录解析与加密识别（v2.33）
  *_test.go             单元 + 端到端（含 TLS SNI、PoW、GeoIP、响应扫描、规则包、TLS 指纹、蜜罐、镜像、联防、规则包同步、轮转）
  v21_test.go           v2.1 特性测试（指纹/蜜罐/镜像/联防/规则包同步/大屏/轮转/全规则编译）
  bench_test.go         基准（引擎 / 端到端 / 直连上游对照）
plugin/shieldwaf/       宝塔插件：info.json / install.sh / uninstall.sh / shieldwaf_main.py /
                        shieldwaf_ui.html / shieldwaf.sh / icon.svg
install.sh              一键安装 / 升级脚本（下载 Release 预编译包 + SHA256 校验 + 源码编译回退）
scripts/build_plugin.py 打插件 zip（内嵌 linux-amd64 的 shieldwafd）
docs/INSTALL_BT.md      部署方式（一键脚本 / 导入 zip / 源码 / Docker）与接管步骤
.github/workflows/      ci.yml（test ubuntu+windows + 可复现交叉编译 + 插件打包）、release.yml（tag → Release）
```

## 一键部署 / 安装

```bash
# 方式一：一行命令在线安装（Ubuntu / Debian + 宝塔面板，root 执行）
curl -sSO https://raw.githubusercontent.com/ikkjz/shieldwaf/main/install.sh && bash install.sh

# 国内服务器加速 GitHub 下载（可选）
GH_PROXY=https://ghfast.top bash install.sh
# 装完直接接管 80 / 443（默认不接管，现有网站不受影响）
bash install.sh --takeover
# 只保护指定域名（其余站点模式设为 off）：--takeover a.com --takeover b.com
```

脚本会按架构（amd64 / arm64）下载 Release 预编译插件包并 **SHA256 校验**，失败自动回退源码编译；
装 `/www/server/shieldwaf`、`/usr/bin/shieldwaf`、`shieldwafd.service` 和宝塔插件目录，
**默认不抢占 80/443**；再次执行同一行命令即安全升级（备份旧核心/旧插件，保留 `data/`）。
参数：`--version <tag>`、`--build`、`--no-panel`、`--takeover [域名…]`、`--prefix <目录>`。

| 方式 | 入口 |
| --- | --- |
| 一、一行命令在线安装（推荐） | 上面的 `curl … && bash install.sh` |
| 二、宝塔「导入插件」zip | 软件商店 → 导入插件 → `shieldwaf-bt-plugin-<ver>-linux-<arch>.zip` |
| 三、命令行手动安装 / 源码构建 | `bash install.sh --check` / `bash install.sh --build` |
| 四、Docker / Docker Compose | `docker compose up -d --build` |

完整步骤、CDN 真实 IP（`trusted_proxies`）、sidecar、卸载与目录说明见 [docs/INSTALL_BT.md](docs/INSTALL_BT.md)。

装完（或导入 zip 后）的启用步骤：

1. 从宝塔**左侧菜单「ShieldWAF」**进入（安装时会自动注入，和官方「Nginx 防火墙」同一排；
   面板重启一次后出现）。软件商店里的 ShieldWAF 卡片点进去会报「该插件已不存在或者已被删除」——
   那是宝塔按插件名去云端商店查不到（本地第三方插件都这样），**请用左侧菜单**；
   菜单没出来时可直接访问 `https://<面板地址>:<端口>/<安全入口>/shieldwaf/index.html`（安全入口用 `bt 14` 查，漏了会 nginx 404），或 `shieldwaf menu apply` 重新注入；
2. 概览 → **接管 80 / 443**；或按 [Nginx sidecar 文档](docs/NGINX_SIDECAR.md) 保留宝塔 Nginx 公网入口；
3. 站点页设置各域名模式（`block` / `observe` / `off`）。

命令行：`shieldwaf takeover`、`shieldwaf emergency`、`shieldwaf status`、`shieldwaf config-check`；
或直接 `shieldwafd takeover|restore|status|config-check|ban|simulate|events|sites`。

## 本地开发

```bash
cd go
go test ./...                       # 单元 + 端到端
go test -run '^$' -bench . ./...    # 基准
go run . run                        # 监听 :80/:443 + 127.0.0.1:8789（需要权限；可设 SHIELDWAF_HTTP_PORT 等改端口）
go build -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -o ../dist/shieldwafd .
```

环境变量（与 v1.0 同名）：`SHIELDWAF_HOME`、`SHIELDWAF_DATA`、`SHIELDWAF_DB`（v1 遗留，未用）、`SHIELDWAF_HTTP_PORT`、
`SHIELDWAF_HTTPS_PORT`、`SHIELDWAF_ENABLE_HTTPS`、`SHIELDWAF_UPSTREAM_HTTP_PORT`、`SHIELDWAF_UPSTREAM_HTTPS_PORT`、
`SHIELDWAF_ADMIN_HOST/PORT`、`SHIELDWAF_VHOST_DIR`；新增 `SHIELDWAF_GEO_FILE`、`SHIELDWAF_RULEPACK_PUBKEY`、
`SHIELDWAF_CERT_REFRESH`（秒，默认 60）、`SHIELDWAF_TRUST_PROXY`、`SHIELDWAF_WATCH_CMD`。

## 管理 API（127.0.0.1:8789，需要 `X-Waf-Token`）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/health` | 存活（免 token） |
| GET | `/api/overview`、`/api/stats` | 概览 / 小时聚合 + TOP |
| GET/POST | `/api/sites`、`/api/sites/mode` | 站点列表 / 设置模式 |
| GET | `/api/events`、`/api/export/events` | 事件查询 / CSV |
| GET/POST | `/api/bans`、`/api/bans/add`、`/api/bans/remove` | 封禁 |
| GET/POST | `/api/rules`、`/api/rules/save`、`/api/rules/delete`、`/api/rules/test` | 规则 |
| GET/POST | `/api/settings` | 设置（含 `pow_*`、`geoip_*`、`resp_scan_*`） |
| GET/POST | `/api/whitelist`、`/api/whitelist/add`、`/api/whitelist/delete` | 白名单 |
| POST | `/api/simulate`、`/api/reload`、`/api/emergency`、`/api/shutdown` | 演练 / 重载 / 应急还原 / 停服 |
| GET/POST | `/api/geo`、`/api/rulepacks`、`/api/rulepacks/import`、`/api/rulepacks/sync` | 地域库状态 / 规则包导入 / 在线同步 |
| GET | `/api/screen` | 大屏数据（概览、小时趋势、TOP、最近事件、镜像/联防状态） |
| GET/POST | `/api/mirror`、`/api/mirror/test` | 镜像统计 / 发一条测试请求 |
| GET/POST | `/api/federation`、`/api/federation/ping`、`/api/federation/ban` | 联防状态 / 心跳 / 接收对等节点封禁（`X-Federation-Token`） |
| GET | `/api/tlsfp` | TLS 指纹开关、黑名单、当前跟踪连接数 |
| GET/POST | `/api/crs/status`、`/api/crs/reload` | CRS 引擎状态 / 强制重建（v2.33） |
| GET | `/metrics` | Prometheus 指标（免 token，管理端口） |
| GET | `/api/latency/series?minutes=1440` | 每分钟 P95/P99 曲线 |
| GET/POST | `/api/threat-intel`、`/api/threat-intel/import\|sync\|clear\|remove` | 威胁情报名单 |
| GET/POST | `/api/idc`、`/api/idc/import\|sync\|clear` | 禁 IDC 名单 |
| GET/POST | `/api/province`、`/api/province/reload` | 省市地域限制 |
| GET/POST | `/api/sensitive`、`/api/sensitive/test` | 敏感词 |
| GET/POST | `/api/compose-rules`、`/api/compose-rules/save\|test` | 16 维度编排 |
| GET/POST | `/api/bots`、`/api/waiting-room`、`/api/waiting-room/reset` | 爬虫/假蜘蛛/非浏览器状态、等待室 |
| GET/POST | `/api/hw`、`/api/hw/enable`、`/api/hw/disable` | 护网模式 |
| GET/POST | `/api/ai/status`、`/api/ai/summarize` | AI 研判 |
| GET/POST | `/api/webshell/last`、`/api/webshell/scan`、`/api/webshell/quarantine` | 木马查杀 |
| POST | `/api/config/export`、`/api/config/import` | 配置导出 / 导入 |
| GET/POST | `/api/support`、`/api/support/bundles`、`/api/support/bundle`、`/api/support/bundle/download` | 商业支持 / 诊断包 |
| GET | `/api/enhance` | v2.34 聚合状态 |
| GET/POST | `/api/lists`、`/api/lists/save` | UA/URL 黑名单、内置 373 恶意 UA、内置 IDC 库（v2.35） |
| GET/POST | `/api/patches`、`/api/patches/save\|build\|toggle\|delete\|replay` | 虚拟补丁工厂（v2.35） |
| GET/POST | `/api/shadow`、`/api/shadow/save`、`/api/breaker` | 影子模式 / 灰度 / 熔断（v2.35） |
| GET/POST | `/api/crs/online`、`/api/crs/online/sync` | CRS 在线更新（v2.35） |
| GET | `/api/stack` | 技术栈识别与 CRS 裁剪（v2.35） |
| GET/POST | `/api/cluster`、`/api/cluster/save`、`/api/cluster/overview`、`/api/cluster/push_policy` | 集群主控（v2.35） |
| GET/POST | `/api/cluster/stat`、`/api/cluster/policy` | 节点侧集群接口（HMAC，v2.35） |
| GET/POST | `/api/rulepacks/repo`、`/api/rulepacks/repo/sync\|install` | 社区规则包仓库（v2.35） |
| GET | `/api/conflicts` | btwaf / ModSecurity 冲突检测（v2.35） |

## 界面

`docs/screenshots/` 里有插件页截图（概览 / 站点 / 事件 / 封禁 / 规则 / 白名单 / 设置 / 演练 / 手机 / 大屏 `10-screen.png` / 扩展 `11-ext.png`）。

v2.34 起新增「增强」标签页：监控曲线（24h P95/P99）、威胁情报 / IDC / 省市、敏感词、16 维度编排、等待室、护网模式、爬虫/假蜘蛛/非浏览器、AI 研判、木马查杀、配置导出/导入、商业支持/诊断包。

## 与 v1.0 / KWAF 相比

- v1.0 → v2.0：数据面从 Python 线程版重写为 Go（`net/http` + `httputil.ReverseProxy`），并逐步增加 PoW、GeoIP、响应侧检测、Ed25519 规则包、证书热刷新和 watchdog。
- v2.0 → v2.1：扩展规则与检测面，增加 **TLS 指纹 JA3/JA4**、**蜜罐/蜜饵**、**旁路镜像**、**多机联防**、**规则包在线订阅**、**3D 大屏**、事件日志轮转和 Docker Compose。
- 后续版本：继续完善 Nginx sidecar、误拦治理、API/行为检测、上传与压缩包检测、敏感响应扫描、备份恢复及事件汇总；当前版本以 `VERSION` 和 `plugin/shieldwaf/info.json` 为准。
- 与 KWAF v26.4.1 的能力对比应以对应版本源码和同一套请求/误报基准为准；本 README 不把功能描述或规则条数当作实测优劣结论。

## 边界（没做 / 已知限制）

- 规则采用自研精选集（`go/assets/rules.json`）；**v2.33 起可选接入 OWASP CRS（Coraza）** 作为第二层，默认关闭（`crs_enabled=0`），开启后建议先 `crs_action=observe` 灰度；
- CRS 只做请求侧（URI/头/请求体），未做响应阶段检查与按参数级别的 `SecRuleUpdateTargetById` 调优（排除只能按规则 ID 整体豁免）；
- RAR/7z 只读目录：不展开分卷（.partN / .7z.001）、不递归嵌套包；7z「加密」是文件尾部 AES 编码器标识的启发式判断，ZIP 加密位未判定；
- 长期统计（stats_hourly.json）只保存按小时计数（total/blocked/action/category/host/status），不保存明细；默认保留 30 天。
- **JA4 是近似实现**（未按官方 JA4 规范逐字节对齐；JA3 是标准算法）；TLS 指纹只在 HTTPS 监听生效；
- **蜜罐**只有「路径 + 诱饵用户名」两种触发；**旁路镜像**是异步副本 + 记录镜像判定，不做结果回放统计；
- **多机联防**是点对点推送封禁（需要各节点配置相同 `federation_token`），没有中心主控与心跳健康看板；
- GeoIP 只支持 IPv4 的 CIDR→国家码 文本库，**不带数据文件**（需自己提供：APNIC 分配表 / ipdeny 的聚合 zone 文件 / ip2location CSV 转换）；
- 响应扫描只对**非压缩文本**且 `Content-Length ≤ resp_scan_limit` 的响应做，流式响应跳过；
- PoW 是计算挑战不是验证码；通行 Cookie 存在内存（重启后失效）；
- 事件内存保留 5000 条；`events.jsonl` 轮转只保留 1 份历史（无压缩/归档命令）；小时级长期统计单独存 `stats_hourly.json`（v2.33，30 天）；
- 3D 大屏是 Canvas 2D 的旋转球 + 弧线动画（不是 Three.js 地球贴图），攻击弧线的来源地是随机的（无 GeoIP 坐标库）；
- 未在真实宝塔面板实测（本地验证：Go 单测 + 端到端 + 自签证书 TLS SNI + PoW + GeoIP + 规则包 + 指纹/蜜罐/镜像/联防）。

- v2.34 新增限制：威胁情报 / IDC / 省市名单只支持 IPv4；省市数据需自备（`CIDR<TAB>省<TAB>市`），仓库不内置省市 IP 库；
  假蜘蛛校验依赖 PTR + 正向 DNS（3 秒超时，内网 IP 不校验）；等待室是进程内令牌不是分布式队列；AI 研判只发送聚合统计（不含完整 URL/请求体/完整 IP）；
  木马查杀是特征扫描（不脱壳、单文件 2MB 上限）；「商业支持」是可选服务合约说明与诊断包，仓库不含付费服务。

- v2.35：内置 IDC 库只含 AWS/GCP/DigitalOcean 公开网段（不含国内云与 CDN），IPv4；补丁工厂回放语料为内置 26 条；影子/熔断下 `ban()` 跳过是全局判断；
  CRS 在线包只能追加指令、不能替换内嵌 CRS；技术栈裁剪按根目录标记文件识别；集群是主控推、节点收（单向）；Three.js 地球与 2D 地球共用同一份 /api/screen 事件数据（需要 GeoIP 数据文件才有国家码；没选「节点所在地区」时只画热点不画弧线）。

## 许可

Apache-2.0
