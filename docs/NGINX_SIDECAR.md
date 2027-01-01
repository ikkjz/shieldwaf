---
AIGC:
  Label: "1"
  ContentProducer: 001191340100MA8QP9WJ5400000
  ProduceID: nginx-sidecar-doc-20270101
  ReservedCode1: ""
  ContentPropagator: 001191340100MA8QP9WJ5400000
  PropagateID: nginx-sidecar-doc-20270101
  ReservedCode2: ""
---
# Nginx Sidecar 集成（宝塔 Nginx 公网入口 + 本机 WAF）

> 完整方案、模板与测试清单见仓库 [`deploy/nginx-sidecar/README.md`](../deploy/nginx-sidecar/README.md)；
> 插件安装后位于 `/www/server/shieldwaf/sidecar/README.md`。

## 核心结论

宝塔管理的 Nginx **继续监听公网 80/443**（TLS 终止、SNI、证书续期、面板管理不变），
通过 `proxy_pass` 把请求转给本机 ShieldWAF sidecar（默认 `127.0.0.1:18081`），
WAF 检测后再回源到内部 Nginx（HTTP `127.0.0.1:18080`，可选 HTTPS `18443`）或业务上游。

**这仍有一次 Nginx→WAF→源站的内部代理跳数，不是“Nginx 内无代理检测”。**
真正的 inline 检测通常需要 OpenResty/Lua 或 Nginx C 模块，改造成本更高。

与原 `takeover` 模式的差异：

| | takeover | sidecar |
| --- | --- | --- |
| 公网 80/443 | shieldwafd 直接监听 | 宝塔 Nginx（不变） |
| 宝塔 vhost listen | 改为 127.0.0.1:18080/18443 | 公网 server 不变；另复制内部源站 server |
| TLS | WAF 终止 | Nginx 终止，Nginx→WAF 建议明文 loopback |
| 回滚 | `shieldwaf restore` | `shieldwaf sidecar-disable` 或恢复备份 |

## 推荐环境变量（摘要）

按当前工作树 Go 实现：`sidecar` 模式默认 `HTTP_PORT=18081`、`ENABLE_HTTPS=false`、`TRUST_PROXY=true`、`LISTEN_HOST=127.0.0.1`。

```bash
SHIELDWAF_INTEGRATION_MODE=sidecar          # sidecar（别名 nginx-sidecar）；缺省/未知=takeover
SHIELDWAF_LISTEN_HOST=127.0.0.1            # sidecar 默认回环；显式可覆盖，置空=所有接口
SHIELDWAF_HTTP_PORT=18081                  # 数据面端口
SHIELDWAF_ENABLE_HTTPS=false               # Nginx 终止 TLS 时关闭 WAF TLS
SHIELDWAF_TRUST_PROXY=true                 # sidecar 下仅 loopback 或可信 CIDR 直连才采信代理头
SHIELDWAF_REAL_IP_HEADER=X-Real-IP         # 默认 X-Real-IP，优先于 XFF 链校验；置空关闭
# SHIELDWAF_TRUSTED_PROXY_CIDRS=198.51.100.0/24,203.0.113.0/24  # CDN/LB/跨机代理直连时填写
SHIELDWAF_UPSTREAM_SCHEME=http             # auto(默认)/http/https；HTTP-only 源站建议显式 http
SHIELDWAF_UPSTREAM_HOST=127.0.0.1
SHIELDWAF_UPSTREAM_HTTP_PORT=18080
SHIELDWAF_UPSTREAM_HTTPS_PORT=18443
SHIELDWAF_BODY_HARD_LIMIT=16777216         # 字节整数（16 MiB），非 16m
```

> auto 回源 scheme 会在可信代理携带 `X-Forwarded-Proto: https` 时选择 HTTPS 端口 `18443`；若内部源站仅 HTTP `18080`，请显式设 `SHIELDWAF_UPSTREAM_SCHEME=http`。

## 本地渲染语法检查

`nginx_sidecar.py syntax-check` 会把公网反代片段与内部源站骨架放入临时 Nginx prefix，执行 `nginx -t`；它不启动服务、不占用业务端口、不修改系统配置、不 reload。本机没有 `nginx` 时会跳过，目标服务器仍需在真实 vhost 注入后执行完整 `nginx -t`。

渲染器会在启用 WebSocket 时把 `proxy_read_timeout` / `proxy_send_timeout` 统一设为 `3600s`，避免同一 `location` 内重复定义超时指令；关闭 WebSocket 时使用普通 HTTP 超时。

## 真实客户端 IP 与 CDN

- 同机宝塔 Nginx → WAF：直接对端为 loopback，默认信任；Nginx 应设置 `X-Real-IP $remote_addr` 并覆盖或正确追加 XFF。
- WAF 直接面向 CDN/云 LB/跨机代理：把官方回源网段加入 `SHIELDWAF_TRUSTED_PROXY_CIDRS`，支持 IP/CIDR、逗号或空白分隔；裸 IP 自动补 `/32` 或 `/128`，非法条目会在 `config-check` 中报错。
- XFF 从右向左校验：跳过 loopback 与配置 CIDR 中的中间代理，返回第一个不可信地址；整条链均可信时回退最左合法 IP。不可信 TCP 直连对端的代理头一律忽略。
- CDN 位于宝塔 Nginx 之前时，优先在 Nginx 用 `real_ip` 模块和 CDN 官方网段还原真实 IP；只有 CDN/LB 直接连接 WAF 时才需要在 WAF 配置 CIDR。
- 完整示例、Cloudflare 示例和测试清单见 `deploy/nginx-sidecar/README.md` §6。

## 命令行

```bash
shieldwaf sidecar-enable        # 仅渲染片段/env 到 /www/server/shieldwaf/sidecar，不改 vhost、不 reload
shieldwaf sidecar-disable       # 默认 dry-run；--apply 清理受管文件；--restore-vhost 恢复备份；--reload 先 nginx -t
shieldwaf sidecar-guide         # 打印指引
python3 /www/server/shieldwaf/nginx_sidecar.py render-all --outdir /www/server/shieldwaf/sidecar
python3 /www/server/shieldwaf/nginx_sidecar.py syntax-check
python3 /www/server/shieldwaf/nginx_sidecar.py backup --file <vhost.conf>
python3 /www/server/shieldwaf/nginx_sidecar.py restore --file <vhost.conf>           # 只校验并预览
python3 /www/server/shieldwaf/nginx_sidecar.py restore --file <vhost.conf> --apply   # 校验后原子替换
python3 /www/server/shieldwaf/nginx_sidecar.py check
```

## 边界（重要）

- 助手**不自动完整改写宝塔 vhost**：`root`、PHP location、已有 `proxy_pass`、SSL、跳转等必须人工复制到内部源站。
- 首次启用必须人工 `nginx -t`，通过后才 `nginx -s reload`。
- 默认 WAF 故障时 Nginx 返回 502（fail-close）；fail-open 直连备份上游需显式配置并接受绕过风险。
- 不连接服务器、不 SSH、不远程安装；不记录密码/token/私钥。
- sidecar 模式下 `shieldwafd takeover` 会被拒绝（`restore`/应急恢复仍可用）；`UPSTREAM_SCHEME=auto` 会响应 `X-Forwarded-Proto`，HTTP-only 内部源站需显式 `http`，详见完整文档 §10。
