---
AIGC:
  Label: "1"
  ContentProducer: 001191340100MA8QP9WJ5400000
  ProduceID: fc7dda81-0d80-42b0-866b-567f102204f4:9fbc7935-35b5-447a-bb0c-8b1854bc4383
  ReservedCode1: ""
  ContentPropagator: 001191340100MA8QP9WJ5400000
  PropagateID: fc7dda81-0d80-42b0-866b-567f102204f4:9fbc7935-35b5-447a-bb0c-8b1854bc4383
  ReservedCode2: ""
---
# ShieldWAF

**宝塔面板插件形态的轻量网站防火墙** —— 纯 Python 标准库实现，无需编译、无需第三方依赖；导入插件 zip 即用。

> 不是完整服务器面板：只做 WAF（Web 应用防火墙）这一件事。数据面是一个监听 80/443 的反向代理，
> 把流量按域名回源到本机 Nginx 的回环端口；管理面是宝塔插件（`shieldwaf_main.py`）和一个仅监听 127.0.0.1 的管理 API。

## 能做什么

| 能力 | 说明 |
| --- | --- |
| 攻击拦截 | 内置 46 条规则：SQL 注入、XSS、命令执行/代码注入、路径穿越、敏感文件探测、扫描器 UA、协议异常、恶意上传、4 条 CVE 虚拟补丁 |
| 规范化 | URL 最多两层解码、去空字节，防 `%2527` 这类编码绕过；匹配大小写不敏感 |
| CC 限流 | 每 `IP + 域名` 令牌桶（速率 / 突发可调），超限 429；窗口内超限次数达到阈值自动封禁 |
| 登录爆破 | 同一 IP 对登录路径（`/login`、`/wp-login.php`、`/admin.php` …）的 POST 频率超阈值 → 自动封禁 |
| 封禁管理 | 手动 / 自动封禁（分钟级到期，SQLite 持久化），一键解封；封禁中 IP 直接 403 |
| 站点模式 | 按域名三档：`block` 拦截 / `observe` 只记录不拦截 / `off` 不检测 |
| 规则管理 | 内置规则可改启用与动作（block/log）；自定义规则（正则 + 目标 + 动作 + 严重级）；保存前校验正则 |
| 白名单 | `ip`（IP/CIDR）、`path`（路径前缀放行）、`rule`（`规则ID:路径前缀` 只豁免某条规则） |
| 攻击演练 | 给定请求（方法/URL/请求体/请求头）跑一遍规则引擎，返回结论与命中规则，不产生真实流量 |
| 事件与统计 | 每条拦截/观察/CC/封禁都写 SQLite：时间、IP、域名、方法、路径、规则、动作、UA；按小时聚合、TOP 规则/IP；CSV 导出 |
| 接管 80/443 | 解析宝塔站点配置 `server_name / listen / ssl_certificate`，把 `listen 80/443` 改到回环端口 18080/18443 并备份；一键还原（应急） |
| HTTPS 终止 | 按 SNI 从站点配置读证书（精确 → 通配符 `*.` 匹配），每个域名用各自证书；回源到 Nginx 18443 |
| 管理安全 | 管理 API 只监听 127.0.0.1，需要 `X-Waf-Token`（`data/token`，0600）；宝塔插件方法带 CSRF 校验 |

## 架构

```
浏览器 ──▶ ShieldWAF :80 / :443（SNI 选证书，终止 TLS）
             │  ① 封禁检查 → ② 站点模式 → ③ CC 限流 → ④ 登录爆破 → ⑤ 规则引擎 → ⑥ 转发
             ▼
      Nginx 127.0.0.1:18080 / 18443（宝塔站点原配置，仅 listen 被改写）
             ▲
   宝塔插件 shieldwaf_main.py ──(127.0.0.1 + token)──▶ 管理 API（守护进程同进程）
```

代码结构：

```
app/
  config.py        路径 / 端口 / 环境变量
  store.py         SQLite：settings / rules / bans / events / sites / whitelist
  rules_builtin.py 46 条内置规则（sql / xss / rce / traversal / sensitive / scanner / protocol / upload / cve）
  engine.py        请求规范化 → 白名单 → 规则匹配 → 处置建议；simulate()
  ratelimit.py     令牌桶 + 滑动窗口计数
  nginx_scan.py    宝塔 vhost 解析 / 接管改写 / 还原
  proxy.py         HTTP + HTTPS 反向代理与检测主流程；WebSocket 隧道；拦截页
  tlsutil.py       SNI 证书上下文
  state.py         WafState：引擎 + 限流器 + 封禁内存表 + 计数
  daemon.py        管理 API（GET/POST JSON）+ Daemon（管理/HTTP/HTTPS 三个监听）
  cli.py           python -m app.cli run|status|stop|ban|unban|simulate|sites|takeover|restore|events
plugin/shieldwaf/  宝塔插件文件：info.json、install.sh、uninstall.sh、shieldwaf_main.py、shieldwaf_ui.html、shieldwaf.sh、icon.svg
scripts/build_plugin.py  打「可导入宝塔插件」zip
tests/             单元 + 集成测试（本地端口、本地假上游、自签证书）
docs/INSTALL_BT.md 宝塔安装与接管步骤
```

## 界面

`docs/screenshots/` 里有插件页面的实际截图（概览 / 站点 / 事件 / 封禁 / 规则 / 白名单 / 设置 / 演练 / 手机宽度）：

![概览](docs/screenshots/01-overview.png)

## 安装（宝塔面板）

见 [docs/INSTALL_BT.md](docs/INSTALL_BT.md)。三步：

1. 宝塔 → 软件商店 → **导入插件** → 选 `dist/shieldwaf-bt-plugin-1.0.0.zip`；
2. 打开 ShieldWAF → **接管 80 / 443**；
3. 站点页设置各域名模式（`block` / `observe` / `off`）。

命令行等价：`shieldwaf takeover`、`shieldwaf emergency`（应急还原直连）、`shieldwaf status`。

## 本地开发

```bash
python3 -m app.cli run 8080        # 前台启动：HTTP:8080（HTTPS/管理端口见 config.py 的环境变量）
python3 tests/test_units.py        # 规则引擎 / 白名单 / 限流器 / vhost 接管还原
python3 tests/test_proxy.py        # 代理链路 / 管理 API / HTTPS SNI / 宝塔插件入口类
python3 scripts/build_plugin.py    # 打插件 zip → dist/
```

环境变量（测试与自定义部署用）：`SHIELDWAF_HOME`、`SHIELDWAF_DATA`、`SHIELDWAF_DB`、`SHIELDWAF_HTTP_PORT`、
`SHIELDWAF_HTTPS_PORT`、`SHIELDWAF_ENABLE_HTTPS`、`SHIELDWAF_UPSTREAM_HTTP_PORT`、`SHIELDWAF_UPSTREAM_HTTPS_PORT`、
`SHIELDWAF_ADMIN_HOST`、`SHIELDWAF_ADMIN_PORT`、`SHIELDWAF_VHOST_DIR`、`SHIELDWAF_BODY_INSPECT_LIMIT`。

## 管理 API（127.0.0.1，需 `X-Waf-Token`）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/health` | 存活探测（免 token） |
| GET | `/api/overview` | 概览：计数、规则、站点、监听、统计 |
| GET/POST | `/api/sites`、`/api/sites/mode` | 站点列表 / 设置模式 `{host, mode}` |
| GET | `/api/events`、`/api/export/events` | 事件列表（过滤）/ CSV 导出 |
| GET/POST | `/api/bans`、`/api/bans/add`、`/api/bans/remove` | 封禁管理 |
| GET/POST | `/api/rules`、`/api/rules/save`、`/api/rules/delete`、`/api/rules/test` | 规则管理 |
| GET/POST | `/api/settings` | 设置读写 |
| GET/POST | `/api/whitelist`、`/api/whitelist/add`、`/api/whitelist/delete` | 白名单 |
| POST | `/api/simulate` | 攻击演练 `{method,url,body,headers,ip}` |
| POST | `/api/reload`、`/api/emergency`、`/api/shutdown` | 重载 / 应急还原 Nginx / 停止 |

## 边界（没做 / 已知限制）

- **只做 HTTP 层检测**：不解 TLS 以外的加密流量；不做请求体流式检测（响应整体缓冲后转发，大文件下载会占内存）；
- **WebSocket**：仅对 URL 做规则检查后走裸 TCP 隧道透传，不检测帧内容；
- **没有 GeoIP / 地域拦截**、没有验证码 / JS 挑战、没有 IP 信誉库、没有规则包在线更新（规则是仓库内明文，自行升级版本）；
- **没有连接数限制**，CC 是每 `IP+域名` 令牌桶 + 窗口计数，不是分布式限流；
- **接管是直接改写宝塔站点配置**（有备份 + 一键还原），但**不会改宝塔自己生成的 HTTPS 强制跳转**；`nginx -s reload` 由脚本执行，脚本需要 nginx 在 PATH 里；
- 宝塔面板版本差异大：插件类名/路由按常见约定（`/plugin?action=a&name=shieldwaf&s=<方法>`）实现，**尚未在真实宝塔面板里实测**（本项目只在本地 Windows 开发机上用自建测试验证：代理链路、HTTPS SNI、插件入口类）；
- 仅支持 Linux 部署（Windows 下可跑测试，但服务/nginx 接管相关脚本仅 Linux）。

## 许可

Apache-2.0
