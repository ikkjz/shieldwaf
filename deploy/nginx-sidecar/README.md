# Nginx Sidecar 集成方案（宝塔 Nginx 公网入口 + 本机 ShieldWAF）

> 适用版本：ShieldWAF v2.2.0 的 **sidecar 集成模式**（本地可测试小版本）。
> 本目录所有内容均为**本地审阅材料与渲染模板**：不会自动连接服务器、不会自动改远程 Nginx、不会自动 reload。首次启用必须人工 `nginx -t` 并确认。
> Go 运行时已实现 `nginx-sidecar` 模式；环境变量语义按当前工作树代码核对（2027-01-01），真实宝塔 Nginx 配置仍需人工验收。

---

## 0. 一句话结论

宝塔管理的 Nginx 继续独占公网 `80/443`（TLS 终止、SNI、证书续期、面板管理不变），Nginx 把请求 `proxy_pass` 给本机 ShieldWAF sidecar（默认 `127.0.0.1:18081`），WAF 检测后再回源到本机 Nginx 内部源站（HTTP `127.0.0.1:18080`，可选 HTTPS `127.0.0.1:18443`）或原业务上游。

**这仍然是「Nginx → WAF → 源站」的内部代理链路，不是真正的“Nginx 内无代理检测”。** 每请求多一次本机代理跳数与缓冲延迟。真正的 Nginx 内 inline 检测通常需要 OpenResty/Lua 或 Nginx C 模块（如 ngx_http_waf_module、naxsi 一类），规则表达力、性能模型、与 Go 规则引擎的复用方式都不同，改造成本和兼容性风险更高，不在本方案范围内。

与 v2.1.0 原 `takeover` 模式的区别：

| 维度 | takeover（原模式） | sidecar（本方案） |
| --- | --- | --- |
| 谁监听公网 80/443 | shieldwafd 直接监听 | **宝塔 Nginx**（不变） |
| 宝塔 vhost listen | 被改写为 `127.0.0.1:18080/18443` | 公网 server 保持 `80/443`；**额外**复制一份只监听回环的内部源站 server |
| WAF 监听 | `0.0.0.0:80/443`（takeover 默认全网卡） | sidecar 默认 `127.0.0.1:18081`（`SHIELDWAF_LISTEN_HOST` 可覆盖）；仍建议防火墙限制作为纵深防御 |
| TLS | WAF 终止 TLS、按 SNI 选证书 | **Nginx 终止 TLS**，证书仍由宝塔管理；Nginx→WAF 建议明文 loopback |
| 回源 | WAF → `127.0.0.1:18080/18443` | 相同：WAF → 内部源站 `18080/18443` 或业务上游 |
| 面板/证书/续期 | 需 WAF 参与证书 | 完全保留宝塔 Nginx 原有流程 |
| 故障影响 | WAF 挂 = 公网入口挂 | WAF 挂默认 Nginx 返回 502（fail-close）；可显式配置 fail-open 备份上游（见 §9） |
| 回滚 | `shieldwaf restore` / `emergency` | `shieldwaf sidecar-disable`（或手工恢复备份）；**不得破坏原 takeover/restore** |

> 不要在同一站点上同时启用 takeover 和 sidecar：两者都使用 `18080/18443` 作为内部源站端口，且 takeover 会改写原始 vhost 的 listen。若此前已 `takeover`，先 `shieldwaf restore` 还原原始 vhost，再评估 sidecar。

---

## 1. 请求链路（架构图）

```
                         公网客户端 / CDN
                                │  HTTPS 443（SNI、证书、TLS 终止）
                                ▼
        宝塔 Nginx（公网 server，80/443，证书/面板/续期不变）
        │  仅把需要检测的 location 反代出去（默认整站 location /）
        │  proxy_pass http://127.0.0.1:18081
        │  注入 X-Real-IP / X-Forwarded-For / X-Forwarded-Proto / Host
        ▼
  ShieldWAF sidecar（shieldwafd，建议仅回环 18081，HTTP 明文）
        │  规则检测：block / observe / off；CC、限流、封禁、响应扫描…
        │  检测通过后反向代理回源
        ▼
  本机 Nginx 内部源站 server（127.0.0.1:18080，可选 18443）
        │  复制原站点 root / index / PHP / 反向代理 / 静态资源等全部 location
        ▼
  业务（PHP-FPM、Node/Java 等上游）  或  原业务上游（http(s)://内网地址）
```

要点：

1. **公网端口不被 WAF 抢占**：WAF 只监听内部端口（建议 18081），`80/443` 始终属于宝塔 Nginx。
2. **内部源站是“复制出来的第二份 server”**：它只绑定 `127.0.0.1:18080/18443`，不对外；原公网 server 保留证书与 `server_name`，但把业务处理交给 WAF。
3. **存在内部一跳**：Nginx→WAF→Nginx 源站。请求体缓冲、响应文本扫描、额外连接与超时配置都会影响延迟和内存，详见 §7、§8。
4. **WAF 看到的源 IP 必须由 Nginx 注入**，且 WAF 只应信任本机 Nginx；见 §6。

---

## 2. 适用场景与不适用场景

### 适合

- 希望保留宝塔 Nginx 的证书管理、SNI、站点配置、PHP/静态资源/反向代理能力，不想让 WAF 直接监听公网。
- 单台服务器、WAF 与 Nginx 同机部署，能接受一次 loopback 代理开销。
- 希望 WAF 故障时由 Nginx 决定 fail-close（默认）或显式 fail-open。
- 站点以 HTTP/HTTPS 文本流量为主，可接受请求体/响应体缓冲带来的延迟。

### 不适合 / 需另行评估

- 追求**最低延迟、无额外代理跳数**的高性能网关：应评估 OpenResty/Lua 或 C 模块 inline 方案。
- 大文件上传、超长流式上传、SSE/WebSocket 长连接占比极高的业务：WAF 缓冲与超时配置需要专门压测（§7、§8）。
- 要求 WAF→源站强制 HTTPS 且源站不接受 HTTP：可用 `SHIELDWAF_UPSTREAM_SCHEME=https` 强制；反之 HTTP-only 源站应显式设 `http`，避免 auto 模式按 XFP 选到 18443（§3、§10）。
- 多机/分布式 WAF、WAF 独立部署：本模板是同机 loopback 方案，跨机时请把 `127.0.0.1` 换成内网地址并自行处理 TLS、防火墙与真实 IP 信任链。

---

## 3. 推荐环境变量（systemd drop-in / EnvironmentFile）

模板文件：[`sidecar.env.example`](../../plugin/shieldwaf/sidecar.env.example)（随插件打包）。
渲染器：`python3 nginx_sidecar.py render-env`（见 §12）。

```bash
# ---- sidecar 集成模式 ----
# 取值 sidecar（别名 nginx-sidecar）；未设置/空值/未知值均回退 takeover。
# sidecar 模式下，下面几项若未显式设置，会自动取推荐默认值：
#   HTTP_PORT=18081、ENABLE_HTTPS=false、TRUST_PROXY=true。
SHIELDWAF_INTEGRATION_MODE=sidecar

# 数据面绑定地址：sidecar 默认 127.0.0.1（takeover 默认 0.0.0.0）；
# 显式设置可覆盖，置空串等价于监听所有接口（不建议）。
SHIELDWAF_LISTEN_HOST=127.0.0.1

# ---- 数据面端口与 TLS ----
SHIELDWAF_HTTP_PORT=18081          # Nginx→WAF 明文 loopback（sidecar 默认即此值）
SHIELDWAF_ENABLE_HTTPS=false      # TLS 由宝塔 Nginx 终止时设 false（sidecar 默认即 false）
# SHIELDWAF_HTTPS_PORT=18444       # 仅当 WAF 自己也终止 TLS 时才需要

# ---- 真实 IP / 代理头 ----
# sidecar 下除开关外，还要求 TCP 直连对端是 loopback（127.0.0.1/::1）或命中
# SHIELDWAF_TRUSTED_PROXY_CIDRS 才采信代理头；其他外部主机即使直连 18081，
# 也无法伪造 X-Real-IP/X-Forwarded-For（会回退为 TCP 对端 IP）。
SHIELDWAF_TRUST_PROXY=true
# 真实 IP 头：默认 X-Real-IP，优先于 XFF 链校验；置空串表示不使用该头、仅看 XFF。
SHIELDWAF_REAL_IP_HEADER=X-Real-IP
# 可选：WAF 直接面向 CDN/云 LB/跨机代理时填写官方可信网段；同机 Nginx 无需填写。
# 支持逗号或空白分隔的 IP/CIDR，裸 IPv4/IPv6 自动按 /32、/128 处理。
# SHIELDWAF_TRUSTED_PROXY_CIDRS=198.51.100.0/24,203.0.113.0/24,2001:db8::/32

# ---- 回源 ----
# auto（默认）：WAF 自身 TLS，或可信 loopback 代理通过 X-Forwarded-Proto=https
# 告知原始请求为 HTTPS 时，走 HTTPS 回源端口；否则走 HTTP 端口。
# 若内部源站只有 HTTP（18080），建议显式强制 http，避免 Nginx 传 XFP=https
# 时 WAF 改去连 18443。也可设 https 强制走 HTTPS 源站。
SHIELDWAF_UPSTREAM_SCHEME=http
SHIELDWAF_UPSTREAM_HOST=127.0.0.1
SHIELDWAF_UPSTREAM_HTTP_PORT=18080   # 内部 Nginx 源站（HTTP）
SHIELDWAF_UPSTREAM_HTTPS_PORT=18443   # 内部 Nginx 源站（HTTPS，auto 且 XFP=https 时使用）
SHIELDWAF_UPSTREAM_TIMEOUT=30        # 单位秒，SSE/长连接需调大

# ---- 请求体限制（注意单位是“字节”，不是 nginx 的 m/k 写法）----
# 16 MiB = 16777216；Nginx client_max_body_size 要与此对齐或略小。
SHIELDWAF_BODY_INSPECT_LIMIT=131072  # 文本检测缓冲阈值（默认 128KiB）
SHIELDWAF_BODY_HARD_LIMIT=16777216   # 硬上限（默认 16MiB），超过按超限处理
```

> 说明（按当前工作树 Go 实现核对，2027-01-01；正式行为以合并发布版本为准）：
> - `INTEGRATION_MODE`、`LISTEN_HOST`、`REAL_IP_HEADER`、`UPSTREAM_SCHEME` 已由 Go 侧实现；未知模式回退 `takeover`。
> - 显式设置的环境变量优先于 sidecar 条件默认值；例如显式 `SHIELDWAF_HTTP_PORT` 不会被覆盖。
> - 不要把真实密码、token、私钥写进 `sidecar.env` 或仓库。`data/token` 保持 `0600`。

systemd drop-in 示例（**人工确认后**执行；本助手默认不写 `/etc/systemd`、不 restart）：

```ini
# /etc/systemd/system/shieldwafd.service.d/sidecar.conf
[Service]
EnvironmentFile=/www/server/shieldwaf/sidecar/sidecar.env
```

```bash
systemctl daemon-reload
systemctl restart shieldwafd      # 需人工确认；sidecar-enable 不会自动重启
```

---

## 4. Nginx 配置注入设计（保守方案）

模板：[`shieldwaf-sidecar.conf.example`](./shieldwaf-sidecar.conf.example)。
**该文件是注释详尽的模板，不能直接覆盖宝塔 vhost。** 宝塔站点配置通常在：

- `/www/server/panel/vhost/nginx/<域名>.conf`（主 server 块）
- `/www/server/panel/vhost/nginx/extension/<域名>/*.conf`（宝塔扩展配置）
- `/www/server/nginx/conf/nginx.conf`（`http {}` 全局配置）

### 4.1 推荐：复制原 server 块生成“内部源站”，公网 server 只做反代

每个站点（或每台服务器统一一份内部源站）的目标结构：

1. **内部源站 server**（生成到独立目录，例如 `/www/server/shieldwaf/sidecar/origin/<域名>.conf`）：
   - 只监听 `127.0.0.1:18080;`（需要 HTTPS 回源时再加 `127.0.0.1:18443 ssl;`）；
   - **完整复制原站点的 `root`、`index`、`PHP`（`location ~ \.php$` + fastcgi）、静态资源、已有 `proxy_pass`、限流、自定义 location、`client_max_body_size` 等**；
   - 移除/调整公网 HTTP→HTTPS 强制跳转（TLS 已在边缘终止，内部再跳会形成循环或错误协议判断）；
   - 保留 `server_name` 以便基于 Host 的路由。
2. **公网 server**（宝塔原 vhost 内修改，改前备份）：
   - 保持 `listen 80;` / `listen 443 ssl;`、`ssl_certificate`、`server_name`、宝塔标记注释；
   - 把业务 location（至少 `location /`）改为反代到 WAF：
     ```nginx
     location / {
         proxy_pass http://127.0.0.1:18081;
         proxy_http_version 1.1;
         proxy_set_header Host              $host;
         proxy_set_header X-Real-IP         $remote_addr;
         proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
         proxy_set_header X-Forwarded-Proto $scheme;
         proxy_set_header X-Forwarded-Host  $host;
         proxy_set_header Upgrade           $http_upgrade;
         proxy_set_header Connection        $connection_upgrade;
         # 超时、上传大小、缓冲等见模板
     }
     ```
   - 仅保留必须在 Nginx 边缘处理的例外 location（如证书续期 `/.well-known/acme-challenge/`），并确保它们不会被 `location /` 的代理抢走。
3. **全局 WebSocket map** 放入 `http {}`（宝塔可放 `/www/server/nginx/conf/` 下被 `include` 的文件）：
   ```nginx
   map $http_upgrade $connection_upgrade {
       default upgrade;
       ''      close;
   }
   ```

### 4.2 为什么不能简单地“在现有 location 里加一行 proxy_pass”

直接在宝塔生成的 vhost 上插入 `proxy_pass` 容易产生以下冲突，**自动改写器因此刻意不做完整 vhost 解析/改写**：

- **重复 `location /`**：原文件已有 `location / { root ...; try_files ...; }`，再新增一个 `location /` 会导致 `nginx -t` 失败（duplicate location）或行为不确定。
- **静态 `root`/`try_files` 与反代语义冲突**：请求可能在 Nginx 本地被文件系统命中，根本不到 WAF，导致防护被绕过或规则不生效。
- **PHP location 优先级**：`location ~ \.php$` 是正则 location，优先级高于前缀 `location /`；若公网 server 保留它，PHP 请求会在 Nginx 本地 fastcgi 处理，**不经过 WAF**。必须把这些业务 location 迁移/复制到内部源站，公网侧统一交给 WAF。
- **已有 `proxy_pass`（反代到 Node/Java 等）**：重复代理、URI 改写、上游选择和 header 传递会互相覆盖；WAF 应作为最外层代理，原 `proxy_pass` 保留在内部源站。
- **WebSocket / SSE**：缺少 `Upgrade`/`Connection` 头或 `proxy_read_timeout` 过短时握手失败或连接被断；SSE 还需关闭响应缓冲。
- **上传大小**：`client_max_body_size`、WAF `SHIELDWAF_BODY_HARD_LIMIT`、PHP `upload_max_filesize`/`post_max_size` 必须一起对齐，否则出现 Nginx 413、WAF 拒绝或 PHP 截断。
- **超时与缓冲**：默认 `proxy_read_timeout 60s`、请求/响应缓冲开启，会影响长任务、大文件、流式响应和 SSE；需要按业务调整。
- **HTTPS 跳转与协议头**：边缘终止 TLS 后，后端若只看 `$scheme` 会误判为 HTTP，需要 `X-Forwarded-Proto` 与应用层信任配置；可信 loopback 代理场景下，WAF 会保留 Nginx 传入的 `X-Forwarded-Proto`，仅在缺失时按实际回源协议补齐（见 §10）。
- **宝塔面板管理**：宝塔会重写/重建 vhost（改站点设置、续期证书、增减域名），手工注入的内容可能被覆盖；应使用宝塔认可的扩展配置目录与 include 机制，并在文档中记录“宝塔操作后需复查”。

### 4.3 更保守的渐进方式（可选）

若暂时无法整站迁移，可只对**明确路径**（如 `/api/`、`/login`、`/wp-admin/`）在公网 server 增加反代 location 到 WAF，其余路径保持 Nginx 本地处理。缺点：

- WAF 只覆盖被显式代理的路径，不是整站防护；
- 仍需处理与原有同名/正则 location 的优先级和冲突；
- 站点模式（block/observe）的按域名生效范围需要与 WAF 实际收到的 Host 一致。

---

## 5. 回滚设计

### 5.1 备份位置

- sidecar 自动修改前，把原 vhost 复制到独立备份目录（与 takeover 的 `.shieldwaf-backup/` 分开，避免互相覆盖）：
  - 默认：`/www/server/panel/vhost/nginx/.shieldwaf-sidecar-backup/`
  - 不可写时回退：`$SHIELDWAF_HOME/data/nginx-sidecar-backup/`（默认 `/www/server/shieldwaf/data/nginx-sidecar-backup/`）
- 备份文件名：`<原文件名>.bak.<YYYYMMDDHHMMSS>.<唯一后缀>`。同目录的 `backup-manifest.jsonl` 记录原始绝对路径、备份路径、时间和 SHA-256。恢复只使用当前 vhost 的已登记备份，校验通过后才原子替换配置；有登记记录的旧版备份仍可恢复。
- 备份助手：`python3 nginx_sidecar.py backup --file <vhost> [--backup-dir <dir>]`。

### 5.2 生成文件位置（托管文件）

- 渲染产物统一放在：`$SHIELDWAF_HOME/sidecar/`（默认 `/www/server/shieldwaf/sidecar/`）：
  - `shieldwaf-public-location.conf`：公网 server 内可粘贴的 location 片段；
  - `shieldwaf-origin-http.conf`：HTTP 内部源站骨架（含复制提示）；
  - `shieldwaf-origin-https.conf`：可选 HTTPS 内部源站骨架；
  - `sidecar.env`：systemd 环境变量（由 `sidecar.env.example` 渲染，不含密钥）；
  - `MANIFEST.json`：本助手生成的文件清单，disable 时只删除清单内文件。
- 若通过 `include` 方式接入（推荐用于可维护性），托管 include 可放独立目录，例如 `/www/server/panel/vhost/nginx/extension/shieldwaf-sidecar/`；**助手不会自动往宝塔 vhost 插入 include 行**，需要人工确认插入位置。

### 5.3 disable 流程（人工确认后）

1. 若启用时改过原始 vhost，先预览并校验备份（可用 `--backup <备份文件路径>` 选择该站点的历史备份）：
   ```bash
   python3 nginx_sidecar.py restore --file /www/server/panel/vhost/nginx/<域名>.conf
   ```
2. 恢复原始 vhost 后再清理托管生成文件；恢复失败时不清理：
   ```bash
   shieldwaf sidecar-disable --apply --restore-vhost /www/server/panel/vhost/nginx/<域名>.conf
   ```
   未改过原始 vhost 时可只运行 `shieldwaf sidecar-disable --apply` 清理生成文件。
3. 校验并 reload（**先 `nginx -t`，通过后才 reload；校验失败则中止并排查**）：
   ```bash
   nginx -t && nginx -s reload
   # 或在第 2 步的 sidecar-disable 命令中追加 --reload。
   ```
4. 确认公网直连恢复：`curl -I http://127.0.0.1/`（带正确 Host）与外部访问正常。

### 5.4 与原 takeover/restore 的关系

- `shieldwaf takeover` / `shieldwaf restore` / `shieldwaf emergency` 的原逻辑保持不变（仍调用 Go 核心 `shieldwafd takeover|restore` 并 reload Nginx）。
- sidecar 的备份目录、生成文件与 takeover 的 `.shieldwaf-backup/` 分离；`restore` 不会删除用户原始 vhost，也不会删除 sidecar 生成目录。
- `shieldwaf restore` 后若检测到 sidecar 托管文件/备份，仅打印提示与手工回滚命令；只有显式设置 `SHIELDWAF_SIDECAR_AUTO_ROLLBACK=1` 时才调用 Python 助手执行清理（默认关闭、不删任何东西）。
- 若站点此前跑过 takeover，原始 vhost 的 listen 可能已是 `127.0.0.1:18080/18443`；启用 sidecar 前应先 `shieldwaf restore` 或从 `.shieldwaf-backup/` 恢复到 `80/443`，再按 §4 复制内部源站。

---

## 6. 真实 IP、可信代理 CIDR 与 CDN

### 6.1 先判断 WAF 的直接 TCP 对端是谁

WAF 只信任**直接建立 TCP 连接的对端**发来的代理头。`X-Forwarded-For`、`X-Real-IP`、`CF-Connecting-IP` 等头本身不能证明来源可信。

- 同机宝塔 Nginx → WAF：直接对端通常是 `127.0.0.1`/`::1`，sidecar 默认信任 loopback，不需要配置 CIDR。
- WAF 直接面向 CDN、云负载均衡、跨机 Nginx 或容器网关：直接对端是 CDN/LB 的出口/回源 IP，需要把官方可信网段加入 `SHIELDWAF_TRUSTED_PROXY_CIDRS`。
- 其他外部 IP 即使能连到 WAF，也会被视为不可信直连：WAF 使用 TCP `RemoteAddr`，忽略其伪造的代理头。

### 6.2 同机 Nginx 入口：覆盖或用 real_ip 校正

无 CDN 时，Nginx 转发给 WAF 的 `$remote_addr` 就是真实客户端。建议覆盖 XFF，避免客户端预置值污染：

```nginx
proxy_set_header X-Real-IP         $remote_addr;
proxy_set_header X-Forwarded-For   $remote_addr;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-Host  $host;
```

如果站点在 CDN 后，但请求链路仍是 `CDN → 本机宝塔 Nginx → WAF`，应优先在宝塔 Nginx 上用 CDN 官方 `real_ip` 配置还原 IP，再由 Nginx 把还原后的 IP 传给 WAF：

```nginx
# 示例：Cloudflare 官方网段（以 Cloudflare 官方最新列表为准）
set_real_ip_from 103.21.244.0/22;
set_real_ip_from 103.22.200.0/22;
real_ip_header CF-Connecting-IP;
# real_ip_recursive on;  # 多层代理时按 CDN 官方文档开启
```

此时 WAF 的直接对端仍是 loopback，`X-Real-IP` 会由 Nginx 写成还原后的客户端 IP；不需要把 CDN 网段填进 WAF CIDR。

### 6.3 WAF 直接面对 CDN / LB：配置可信 CIDR

如果拓扑是 `CDN/LB → ShieldWAF`（WAF 直接接收 CDN 回源连接，而不是经过本机 Nginx），则必须把 CDN/LB 官方回源网段配置为可信代理：

```env
SHIELDWAF_TRUST_PROXY=true
SHIELDWAF_REAL_IP_HEADER=CF-Connecting-IP
# 支持逗号/空白分隔；裸 IP 自动补 /32，裸 IPv6 自动补 /128。
SHIELDWAF_TRUSTED_PROXY_CIDRS=198.51.100.0/24,203.0.113.0/24,2001:db8::/32
# 兼容旧变量名（单数）：
# SHIELDWAF_TRUSTED_PROXY_CIDR=198.51.100.0/24
```

也可以在渲染 sidecar 环境文件时传入：

```bash
python3 nginx_sidecar.py render-env \
  --trusted-cidrs '198.51.100.0/24,203.0.113.0/24' \
  --real-ip-header CF-Connecting-IP
```

配置后可用 `shieldwafd config-check` 检查：非法 CIDR 会作为 error 输出，合法网段会打印在 `trusted_proxy_cidrs=` 行。

### 6.4 XFF 链校验规则

当直接对端可信时，WAF 按 `X-Forwarded-For` **从右向左**遍历：

1. 右侧条目如果属于 loopback 或 `SHIELDWAF_TRUSTED_PROXY_CIDRS`，视为中间代理并跳过；
2. 遇到第一个不可信地址，将其作为客户端 IP；
3. 若整条链都属于可信代理，则回退为 XFF 最左侧合法地址；
4. 非法条目不会被当成可信客户端；`X-Real-IP` 存在时优先取其中第一个合法 IP，非法时回退 XFF。

示例：

```text
X-Forwarded-For: 198.51.100.1, 203.0.113.9, 10.0.0.1, 127.0.0.1
```

若 `10.0.0.1`、`127.0.0.1` 是可信代理，WAF 会从右向左跳过它们，并取第一个不可信地址 `203.0.113.9`。攻击者在最左侧注入的 `198.51.100.1` 不能覆盖 CDN/Nginx 在右侧追加的真实客户端。

### 6.5 安全边界

- 只把 CDN/LB 官方公布的回源网段加入 CIDR；不要把 `0.0.0.0/0` 或未知大段作为“可信代理”。
- CDN 官方网段可能变化，上线前和定期维护时应重新核对；CIDR 配错会导致真实 IP 被忽略或代理头被错误信任。
- WAF 端口仍建议用防火墙/安全组限制为仅 Nginx、CDN 回源网段或内网 LB 可访问；CIDR 是应用层信任边界，不替代网络层访问控制。
- 若 WAF 直接面对公网且未配置 CIDR，即使 `TRUST_PROXY=true`，非可信 TCP 对端的代理头也会被忽略。
- takeover 模式未配置 CIDR 时保留旧行为：显式 `TRUST_PROXY=true` 会信任所有直连代理头；配置 CIDR 后只信任命中网段的直接 TCP 对端。

---

## 7. HTTPS、WebSocket/SSE、上传与响应扫描

### 7.1 HTTPS 与证书

- 公网证书、SNI、自动续期、HTTP→HTTPS 跳转继续由宝塔 Nginx 管理，WAF 不持有公网证书（sidecar 模式下 `SHIELDWAF_ENABLE_HTTPS=false`）。
- Nginx→WAF 建议走 loopback 明文 HTTP：本机回环不经过外网，性能与排障更简单。
- 若强制 Nginx→WAF 也走 TLS（例如 WAF 与 Nginx 不在同一安全域）：
  - 用内网 CA/自签证书时，需配置 WAF 信任该 CA；**当前 Go 回源 Transport 的 `InsecureSkipVerify=true` 只作用于 WAF→上游**，并不代表 Nginx→WAF 的 TLS 校验可关闭，Nginx 侧 `proxy_ssl_verify`/`proxy_ssl_trusted_certificate` 要单独配置。
  - 不要把公网证书私钥复制到 WAF 目录，除非明确需要 WAF 终止 TLS（那是 takeover 模式）。
- WAF→内部 Nginx 源站：
  - 默认 `SHIELDWAF_UPSTREAM_SCHEME=auto`：WAF 自身 TLS 终止，或可信 loopback 代理携带 `X-Forwarded-Proto: https` 时走 HTTPS 回源端口 `18443`；否则走 HTTP `18080`。
  - 边缘已终止 TLS、且内部源站只有 HTTP `18080` 时，**建议显式设置 `SHIELDWAF_UPSTREAM_SCHEME=http`**，否则 Nginx 传入的 `X-Forwarded-Proto: https` 会让 auto 模式选择 `18443`，若该端口未监听会产生 502。
  - 若源站要求 HTTPS（`18443`），可保持 auto（确保 Nginx 传 `X-Forwarded-Proto: https`）或显式 `SHIELDWAF_UPSTREAM_SCHEME=https`。
  - 可信代理场景下 WAF 会保留 Nginx 传入的 `X-Forwarded-Proto`/`X-Forwarded-Host`；缺失时才按实际回源 scheme 补齐。

### 7.2 WebSocket 与 SSE

全局 `map` 必须位于 `http {}` 上下文（模板已给）：

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}
```

公网反代 location 中：

```nginx
proxy_http_version 1.1;
proxy_set_header Upgrade    $http_upgrade;
proxy_set_header Connection  $connection_upgrade;
proxy_read_timeout 3600s;     # 长连接/心跳按业务调大，避免 60s 被断
proxy_send_timeout 3600s;
```

SSE（Server-Sent Events）额外建议：

```nginx
proxy_buffering off;          # 关闭响应缓冲，保证事件实时下发
proxy_cache off;
proxy_set_header X-Accel-Buffering no;
chunked_transfer_encoding on;
```

> WAF 对文本响应的缓冲/扫描可能影响 SSE 实时性与长连接超时；上线前必须用真实长连接业务压测。若 WAF 对特定路径不适合扫描，可在 WAF 站点配置中把该路径设为 `off`/白名单，或在 Nginx 侧对该路径选择不经过 WAF 的独立 location（需明确绕过范围）。

### 7.3 上传大小与请求体缓冲

- Nginx：`client_max_body_size` 必须与 WAF `SHIELDWAF_BODY_HARD_LIMIT`（**字节整数**，默认 `16777216` = 16 MiB）对齐，建议 Nginx 略小或相等，避免一边 413、一边 WAF 拒绝产生不一致报错。
- WAF 会缓冲请求体用于检测（`SHIELDWAF_BODY_INSPECT_LIMIT` 控制检测缓冲阈值，`SHIELDWAF_BODY_HARD_LIMIT` 是硬上限）；超大上传、流式上传会占用更多内存并增加延迟，极端情况下可能触发 WAF 自身资源限制。
- 同时检查 PHP/应用层限制：`upload_max_filesize`、`post_max_size`、`max_execution_time`、`max_input_time`。
- 大文件上传若不需要内容检测，可评估在 Nginx 侧对该路径直连内部源站（明确绕过 WAF 的风险接受），或在 WAF 侧调整限制与检测策略。

### 7.4 响应扫描与压缩

- WAF 会对文本类响应（HTML/JSON 等，按实现）做缓冲与敏感信息扫描；WAF 回源 Transport 会设置 `DisableCompression=true`，即**向源站请求未压缩响应**以便扫描。
- 因此不要对“被 WAF 扫描的文本响应”依赖 gzip 压缩行为：压缩可能被 WAF 解除、响应长度可能变化、`Content-Length` 可能改为 chunked；Nginx 侧 `gzip` 与 `proxy_buffering` 的组合需要实测。
- 二进制文件、图片、视频等通常不做文本扫描，但仍经过代理；不要假设所有响应都被缓冲。
- 若业务依赖特定响应头/编码（如 `Content-Encoding: gzip`、自定义 `Content-Length`、断点续传），需在测试用例中覆盖。

---

## 8. 健康检查、WAF 故障与 fail-open/fail-close

### 8.1 默认 fail-close（推荐用于安全优先）

WAF 停止、崩溃或 `18081` 不可达时，Nginx `proxy_pass` 失败，默认向客户端返回 **502 Bad Gateway**。这是安全默认：不会在 WAF 失效时悄悄绕过检测。

- 检查 WAF 进程与端口：`systemctl status shieldwafd`、`ss -lntp | grep 18081`（sidecar 默认应显示 `127.0.0.1:18081`；若为 `0.0.0.0` 说明未生效 sidecar 模式或显式覆盖了 `SHIELDWAF_LISTEN_HOST`）。
- 本机快速探活：`curl -i -H 'Host: <域名>' http://127.0.0.1:18081/`。
- WAF 管理 API 仅监听 `127.0.0.1:8789`（默认），token 在 `data/token`。

### 8.2 可选 fail-open（可用性优先，需显式接受绕过风险）

可在 Nginx 定义 upstream，WAF 为主、内部源站为 backup，仅在**连接错误/超时**时尝试直连源站：

```nginx
upstream shieldwaf_sidecar {
    server 127.0.0.1:18081 max_fails=2 fail_timeout=10s;
    server 127.0.0.1:18080 backup;   # WAF 不可用时直连内部源站（绕过 WAF）
}
```

```nginx
location / {
    proxy_pass http://shieldwaf_sidecar;
    proxy_next_upstream error timeout http_502 http_503 http_504;
    proxy_next_upstream_tries 2;
    # ...其余头与超时
}
```

注意：

- `proxy_next_upstream` 只在**上游连接/超时/指定 HTTP 状态**时切换；WAF 正常返回的 403/406 拦截页不属于上游错误，不会触发 fail-open，拦截仍然生效。
- 一旦 backup 直连 `18080`，该部分流量**完全绕过 WAF**，必须是明确的可用性决策；建议只对健康检查、静态资源或可接受绕过的路径启用。
- 不要把 `18080` 暴露到公网；它只应绑定 `127.0.0.1`。

---

## 9. 测试用例（启用后逐项验证）

在服务器本机或经 CDN 执行；以下为验证清单，**本仓库不会远程执行**。

1. **HTTP 正常请求**：经域名访问首页/API，期望 200，响应来自内部源站；WAF 事件日志出现该请求。
2. **拦截与观察**：
   - block 模式：`curl -i "http://<域名>/?id=1'%20or%201=1--"` 期望 WAF 拦截响应（具体状态码/页面以当前版本为准）；
   - observe 模式：请求放行但事件中记录命中规则。
3. **HTTPS/SNI/证书**：`curl -vk https://<域名>/` 确认证书仍是宝塔 Nginx 管理的证书、SNI 正确；浏览器无证书告警。
4. **WebSocket 握手**：用 wscat/浏览器建立 `wss://<域名>/...`，确认返回 `101 Switching Protocols`，长连接不被 60s 超时断开。
5. **SSE/流式响应**：确认事件实时到达、无被整体缓冲导致的延迟。
6. **大文件上传**：构造接近 `SHIELDWAF_BODY_HARD_LIMIT` 与略超阈值的文件，分别验证成功、Nginx 413、WAF 拒绝的行为与提示；核对 PHP 限制。
7. **真实 IP/XFF/CDN**：
   - 直连伪造 `X-Forwarded-For`/`X-Real-IP`，确认 Nginx 覆盖后 WAF 事件中的 IP 是 `$remote_addr`；
   - CDN 经过本机 Nginx 时确认 `real_ip_header` 生效，WAF 记录 Nginx 还原后的真实客户端 IP；
   - WAF 直连 CDN/LB 时，确认 `SHIELDWAF_TRUSTED_PROXY_CIDRS` 只信任官方网段；非可信 TCP 对端伪造头被忽略；
   - 构造多层 XFF（如 `伪造左值,真实客户端,可信代理,loopback`），确认 WAF 从右向左跳过可信代理并取到真实客户端；
   - 验证 `X-Real-IP` 为空、非法或含逗号链时，能正确回退到 XFF 校验或 TCP 对端。
8. **健康检查/502**：临时停止 WAF，确认默认 502（fail-close）；若配置了 fail-open，确认仅在连接失败时切换且绕过范围符合预期；恢复后自动回主。
9. **回滚**：执行 disable/恢复备份/`nginx -t`/reload，确认公网直连恢复、原站点配置与宝塔面板状态正常；确认 takeover/restore 命令仍可用。
10. **宝塔操作回归**：在宝塔面板修改站点设置/续期证书后，确认 vhost 被重建时 sidecar 配置的保留策略（扩展 include 或手工重新注入）。

---

## 10. 已知限制与当前实现注意点

以下按当前工作树 `go/` 代码核对（2027-01-01 本地实现与测试）：

1. **模式默认值与切换**：`SHIELDWAF_INTEGRATION_MODE` 仅接受 `sidecar`（别名 `nginx-sidecar`）与 `takeover`；未设置/未知值回退 `takeover`。sidecar 下 `HTTP_PORT=18081`、`ENABLE_HTTPS=false`、`TRUST_PROXY=true` 为条件默认，显式设置优先。
2. **takeover 命令在 sidecar 下被拒绝**：`shieldwafd takeover`（即 `shieldwaf takeover`）在 sidecar 模式会直接报错退出并提示先切回 takeover；`restore`/应急恢复仍可用。sidecar 模式不应再改写宝塔公网 listen。
3. **绑定地址**：sidecar 默认 `127.0.0.1`，takeover 默认 `0.0.0.0`；`SHIELDWAF_LISTEN_HOST` 可覆盖，置空为所有接口（不建议）。
4. **真实 IP 信任边界**：sidecar 下当 `TRUST_PROXY=true`，且 TCP 对端为 loopback 或命中 `SHIELDWAF_TRUSTED_PROXY_CIDRS` 时才采信 `X-Real-IP`/XFF；其他外部直连 WAF 只能得到真实 TCP 对端 IP。XFF 从右向左跳过可信代理，`REAL_IP_HEADER` 默认 `X-Real-IP`，置空关闭。
5. **回源 scheme 与 XFP**：`UPSTREAM_SCHEME=auto` 会结合入站 TLS 与可信代理的 `X-Forwarded-Proto` 决定 HTTP/HTTPS 回源；HTTP-only 内部源站应显式 `http`。可信代理场景下 WAF 保留 Nginx 传入的 `X-Forwarded-Proto`/`X-Forwarded-Host`，缺失时才补默认值。
6. **上游 TLS 校验**：WAF 回源 Transport 当前 `InsecureSkipVerify=true`（仅 WAF→上游，不校验内部源站证书）；这不替代 Nginx→WAF 之间若启用 TLS 时的证书校验配置。
7. **请求体限制单位**：`SHIELDWAF_BODY_HARD_LIMIT`/`BODY_INSPECT_LIMIT` 解析为**字节整数**，写 `16m` 会解析失败并回退默认值。
8. **takeover 与 sidecar 的 vhost 互斥**：takeover 会改写宝塔 vhost 的 `listen 80/443` 到 `18080/18443`；sidecar 要求公网 listen 保持 80/443。启用 sidecar 前若处于 takeover，应先 `shieldwaf restore` 或从 `.shieldwaf-backup/` 恢复。

---

## 11. 明确不做的事

- **不自动在生产执行**：本仓库不连接服务器、不 SSH、不远程安装、不远程 reload。
- **不自动完整改写宝塔 vhost**：助手只做渲染、单文件备份/恢复、`nginx -t` 校验与受管文件清理；完整 server 块复制、location 迁移、include 插入需要人工确认（见 §4.2）。
- **不记录/输出密码、token、私钥**：`sidecar.env` 只放非密钥配置；真实密钥由部署者在服务器上填写，不进 git。
- **不自动重启远程服务**：`sidecar-enable` 默认只在本机渲染文件和打印指引；systemd 重启、nginx reload 都需显式操作或交互确认。
- **不破坏原 takeover/restore/emergency**：原命令语义保留；sidecar 是增量能力。

---

## 12. 本地助手用法（纯 Python，无第三方依赖）

文件：[`plugin/shieldwaf/nginx_sidecar.py`](../../plugin/shieldwaf/nginx_sidecar.py)。

```bash
# 渲染公网反代 location 片段
python3 nginx_sidecar.py render-location --waf-port 18081 --body-limit 100m

# 渲染内部源站骨架（HTTP；可选 HTTPS）
python3 nginx_sidecar.py render-origin --http-port 18080
python3 nginx_sidecar.py render-origin --with-https --https-port 18443 \
    --cert /www/server/panel/vhost/cert/example.com/fullchain.pem \
    --cert-key /www/server/panel/vhost/cert/example.com/privkey.pem

# 渲染 systemd 环境变量
python3 nginx_sidecar.py render-env --waf-port 18081 --body-bytes 16777216

# 一键渲染到 staging 目录（生成文件，不改任何 vhost）
python3 nginx_sidecar.py render-all --outdir /www/server/shieldwaf/sidecar

# 校验渲染片段：使用临时 prefix 包装公网 location 和源站骨架并执行 nginx -t
# 不修改系统配置、不启动服务、不占用业务端口；无 nginx 时跳过。
python3 nginx_sidecar.py syntax-check

# 校验当前系统 nginx 配置（本机有 nginx 时执行 nginx -t；没有则跳过并说明）
python3 nginx_sidecar.py check
python3 nginx_sidecar.py check --nginx-conf /www/server/nginx/conf/nginx.conf

# 单文件备份 / 查看备份 / 恢复（恢复默认 dry-run，--apply 才写）
python3 nginx_sidecar.py backup --file /www/server/panel/vhost/nginx/example.com.conf
python3 nginx_sidecar.py list-backups --file /www/server/panel/vhost/nginx/example.com.conf
python3 nginx_sidecar.py restore --file /www/server/panel/vhost/nginx/example.com.conf --apply

# 受管生成文件清理（默认 dry-run；--apply 只删 MANIFEST 登记的文件）
python3 nginx_sidecar.py clean-generated --outdir /www/server/shieldwaf/sidecar --apply

# 带保护的 reload：先 nginx -t；失败且指定了 --restore-vhost 时自动恢复备份
python3 nginx_sidecar.py reload --apply [--restore-vhost /path/to/vhost.conf]
```

插件命令行封装：

```bash
shieldwaf sidecar-enable [--waf-port 18081] [--body-limit 100m] [--apply]
shieldwaf sidecar-disable [--apply] [--restore-vhost <vhost.conf>] [--reload]
shieldwaf sidecar-guide
```

> `sidecar-enable` 默认只渲染到 `$SHIELDWAF_HOME/sidecar/` 并打印人工步骤；`--apply` 也仅表示把渲染产物落到该目录（不碰宝塔 vhost、不 reload）。`sidecar-disable` 默认 dry-run；只有显式 `--apply` 才清理受管文件/恢复备份，`--reload` 才执行 reload（且先 `nginx -t`）。

---

## 13. 最小启用步骤（人工，按顺序）

1. 确认当前**没有**处于 takeover：`shieldwaf status`；若曾接管，先 `shieldwaf restore` 并确认 vhost 已恢复 `80/443`。
2. 备份站点 vhost：
   ```bash
   python3 /www/server/shieldwaf/nginx_sidecar.py backup \
     --file /www/server/panel/vhost/nginx/<域名>.conf
   ```
3. 渲染配置与环境变量：
   ```bash
   shieldwaf sidecar-enable
   # 产物在 /www/server/shieldwaf/sidecar/
   ```
4. 按 §3 配置 `sidecar.env`（systemd EnvironmentFile/drop-in），启动/重启 WAF（**人工确认**）；sidecar 默认仅绑定 `127.0.0.1:18081`，仍建议防火墙限制作为纵深防御。
5. 按 §4 编辑宝塔 vhost：复制生成内部源站 server（`127.0.0.1:18080`），公网 server 保留 80/443/证书并把业务 location 代理到 `18081`，全局加 WebSocket map。
6. 执行 `nginx -t`；通过后再 `nginx -s reload`。
7. 按 §9 跑测试用例；在插件页把站点设为 `observe` 观察后再切 `block`。
8. 如需回滚：`shieldwaf sidecar-disable --apply --restore-vhost <备份的vhost> --reload`，或手工恢复备份后 `nginx -t && nginx -s reload`。

---

## 14. 模板文件

| 文件 | 作用 |
| --- | --- |
| `shieldwaf-sidecar.conf.example` | 全局 WebSocket map、公网反代 location、HTTP/HTTPS 内部源站骨架、可选 fail-open upstream；注释说明不能直接覆盖宝塔 vhost |
| [`../../plugin/shieldwaf/nginx_sidecar.py`](../../plugin/shieldwaf/nginx_sidecar.py) | 纯本地渲染/校验/备份/恢复/清理助手，无第三方依赖 |
| [`../../plugin/shieldwaf/sidecar.env.example`](../../plugin/shieldwaf/sidecar.env.example) | systemd EnvironmentFile 示例（无密钥） |
| [`../../docs/NGINX_SIDECAR.md`](../../docs/NGINX_SIDECAR.md) | 文档入口摘要 |

打包说明：插件 zip 会把 `nginx_sidecar.py`、`sidecar.env.example` 以及本目录的 README/模板一并放入 `shieldwaf/nginx-sidecar/`；安装脚本复制到 `/www/server/shieldwaf/sidecar/`。
