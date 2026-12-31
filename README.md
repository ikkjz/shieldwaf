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
# ShieldWAF v2.1.0

**宝塔面板插件形态的网站防火墙** —— Go 核心（`shieldwafd` 单二进制）+ 宝塔 Python 插件壳（`shieldwaf_main.py`）。
导入插件 zip 即可用；数据面接管 80/443，按 SNI 选证书、按域名回源本机 Nginx（127.0.0.1:18080 / 18443）。

> 从头到尾只做 WAF，不是服务器面板。不依赖任何第三方 Go 模块 / Python 包（Go 标准库 + Python 标准库）。

## 能做什么

| 能力 | 说明 |
| --- | --- |
| 规则拦截 | **160 条内置规则**：SQL 注入(19) / XSS(14) / 命令执行(28) / 路径穿越(9) / 敏感文件(21) / 扫描器 UA(6) / 协议(7) / 上传(6) / NoSQL(3) / XXE(3) / SSRF(4) / LDAP(2) / CRLF(1) / SSTI(6) / 反序列化(5) / 命令注入(3) / **23 条 CVE 虚拟补丁** |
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
| 白名单 | `ip`（IP/CIDR）、`path`（路径前缀）、`rule`（`SQLI-002:/api/search` 只豁免某条规则） |
| **规则包（Ed25519 签名）** | 规则包 JSON + 签名；导入时验签（`SHIELDWAF_RULEPACK_PUBKEY`），篡改即拒绝；`shieldwafd rulepack-keygen / sign / import` |
| 事件统计 | 每条拦截/观察/CC/挑战/封禁写 `events.jsonl`，内存保留最近 5000 条；按小时聚合、TOP 规则/IP；CSV 导出 |
| 接管 80/443 | 解析宝塔 vhost：`server_name / listen / ssl_certificate`；把 `listen 80/443` 改到 127.0.0.1:18080/18443 并备份；一键还原 |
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
go/                     Go 模块（module github.com/ikkjz/shieldwaf，仅标准库）
  main.go               CLI：run / status / stop / ban / simulate / takeover / restore / watchdog / rulepack-*
  config.go             环境变量（SHIELDWAF_*）与默认设置
  store.go              持久化：settings.json / rules_custom.json / rules_overrides.json / bans.json /
                        whitelist.json / sites.json / events.jsonl / rulepacks.json
  rules_embed.go        //go:embed assets/rules.json
  assets/rules.json     97 条内置规则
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
  *_test.go             单元 + 端到端（含 TLS SNI、PoW、GeoIP、响应扫描、规则包、TLS 指纹、蜜罐、镜像、联防、规则包同步、轮转）
  v21_test.go           v2.1 特性测试（指纹/蜜罐/镜像/联防/规则包同步/大屏/轮转/全规则编译）
  bench_test.go         基准（引擎 / 端到端 / 直连上游对照）
plugin/shieldwaf/       宝塔插件：info.json / install.sh / uninstall.sh / shieldwaf_main.py /
                        shieldwaf_ui.html / shieldwaf.sh / icon.svg
scripts/build_plugin.py 打插件 zip（内嵌 linux-amd64 的 shieldwafd）
docs/INSTALL_BT.md      宝塔安装与接管步骤
.github/workflows/      ci.yml（test ubuntu+windows + 可复现交叉编译 + 插件打包）、release.yml（tag → Release）
```

## 安装（宝塔面板）

见 [docs/INSTALL_BT.md](docs/INSTALL_BT.md)：

1. 宝塔 → 软件商店 → **导入插件** → 选 `shieldwaf-bt-plugin-2.1.0-linux-amd64.zip`；
2. 打开 ShieldWAF → 概览 → **接管 80 / 443**；
3. 站点页设置各域名模式（`block` / `observe` / `off`）。

命令行：`shieldwaf takeover`、`shieldwaf emergency`、`shieldwaf status`；
或直接 `shieldwafd takeover|restore|status|ban|simulate|events|sites`。

## 本地开发

```bash
cd go
go test ./...                       # 单元 + 端到端
go test -run '^$' -bench . ./...    # 基准
go run . run                        # 监听 :80/:443 + 127.0.0.1:8789（需要权限；可设 SHIELDWAF_HTTP_PORT 等改端口）
go build -trimpath -buildvcs=false -ldflags "-s -w -buildid= -X main.Version=2.1.0" -o ../dist/shieldwafd .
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

## 界面

`docs/screenshots/` 里有插件页截图（概览 / 站点 / 事件 / 封禁 / 规则 / 白名单 / 设置 / 演练 / 手机 / 大屏 `10-screen.png` / 扩展 `11-ext.png`）。

## 与 v1.0 / KWAF 相比

- v1.0 → v2.0：数据面从 Python 线程版重写为 Go（`net/http` + `httputil.ReverseProxy`），规则 46 → 97，新增 PoW、GeoIP、响应侧检测、Ed25519 规则包、证书热刷新、watchdog；管理 API 与 UI 保持兼容。
- v2.0 → v2.1：规则 97 → **160**（新增 NoSQL/XXE/SSRF/LDAP/CRLF/SSTI/反序列化/命令注入 + 11 条 CVE）；新增 **TLS 指纹 JA3/JA4**、**蜜罐/蜜饵**、**旁路镜像**、**多机联防**、**规则包在线订阅**、**3D 大屏**、事件日志轮转、Docker Compose、直连对照基准。
- 与朋友的 KWAF v26.4.1 比：KWAF 用 Coraza + OWASP CRS（上千条规则）、Go 17.6k 行、更多检测面（响应侧参数画像、TLS 指纹的 uTLS 深度、多机主控下发）；本项目的规则规模仍比 CRS 小一个数量级。

## 边界（没做 / 已知限制）

- **规则库 160 条 vs OWASP CRS 上千条**：覆盖面是自研精选，不是 CRS 全量；
- **JA4 是近似实现**（未按官方 JA4 规范逐字节对齐；JA3 是标准算法）；TLS 指纹只在 HTTPS 监听生效；
- **蜜罐**只有「路径 + 诱饵用户名」两种触发；**旁路镜像**是异步副本 + 记录镜像判定，不做结果回放统计；
- **多机联防**是点对点推送封禁（需要各节点配置相同 `federation_token`），没有中心主控与心跳健康看板；
- GeoIP 只支持 IPv4 的 CIDR→国家码 文本库，**不带数据文件**（需自己提供：APNIC 分配表 / ipdeny 的聚合 zone 文件 / ip2location CSV 转换）；
- 响应扫描只对**非压缩文本**且 `Content-Length ≤ resp_scan_limit` 的响应做，流式响应跳过；
- PoW 是计算挑战不是验证码；通行 Cookie 存在内存（重启后失效）；
- 事件内存保留 5000 条；`events.jsonl` 轮转只保留 1 份历史（无压缩/归档命令）；
- 3D 大屏是 Canvas 2D 的旋转球 + 弧线动画（不是 Three.js 地球贴图），攻击弧线的来源地是随机的（无 GeoIP 坐标库）；
- 未在真实宝塔面板实测（本地验证：Go 单测 + 端到端 + 自签证书 TLS SNI + PoW + GeoIP + 规则包 + 指纹/蜜罐/镜像/联防）。

## 许可

Apache-2.0
