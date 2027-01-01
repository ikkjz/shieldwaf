---
AIGC:
  Label: "1"
  ContentProducer: 001191340100MA8QP9WJ5400000
  ProduceID: fc7dda81-0d80-42b0-866b-567f102204f4:20b95fcc-87a3-44e2-9849-88bdaedb09d4
  ReservedCode1: ""
  ContentPropagator: 001191340100MA8QP9WJ5400000
  PropagateID: fc7dda81-0d80-42b0-866b-567f102204f4:20b95fcc-87a3-44e2-9849-88bdaedb09d4
  ReservedCode2: ""
---
# 在宝塔面板安装 ShieldWAF 插件

## 方式一：导入插件 zip（推荐）

1. 宝塔面板 → **软件商店** → 右上角 **导入插件**（或「上传插件」）；
2. 选择版本和目标架构都匹配的 `shieldwaf-bt-plugin-<version>-linux-<arch>.zip`，确认导入；
3. 面板执行 `install.sh`：校验包文件、目标架构和核心版本，再安装程序与命令；保留已有 systemd 单元和服务运行状态，不自动接管站点或重载 Nginx；
4. 安装完成后在左侧菜单/软件商店里打开 **ShieldWAF**。

> Linux `x86_64` 选择 `linux-amd64.zip`，`aarch64` 选择 `linux-arm64.zip`。包内已带对应核心；安装脚本使用 Python 3。验证候选包请先用隔离测试站，不要直接接管承载业务的 80/443。

## 方式二：命令行安装

```bash
# 将 VERSION 和 ARCH 设为实际发布版本及目标架构（amd64 或 arm64）
staging=$(mktemp -d)
unzip "shieldwaf-bt-plugin-${VERSION}-linux-${ARCH}.zip" -d "$staging"
bash "$staging/shieldwaf/install.sh" --check   # 只读静态预检，不执行核心
sudo bash "$staging/shieldwaf/install.sh"     # 核对核心版本后安装，不启动或重启服务
```

## 启用防护（接管 80/443）

ShieldWAF 是「反向代理型 WAF」：它监听 80/443，把流量按域名回源到本机 Nginx 的回环端口（18080 / 18443）。

1. 打开插件页面 → **概览** → 点 **接管 80 / 443**（等价于 `shieldwaf takeover`）：
   - 把 `/www/server/panel/vhost/nginx/*.conf` 里的 `listen 80` / `listen 443` 改为 `127.0.0.1:18080` / `127.0.0.1:18443`（改前备份到 `.shieldwaf-backup/`）；
   - `nginx -s reload`；
   - 启动 `shieldwafd`。
2. 在 **站点** 页给每个域名选择模式：`block`（拦截）/ `observe`（只记录）/ `off`（不检测）。

## 应急还原

- 插件页 → **应急还原 Nginx 直连**（等价 `shieldwaf restore`）：停止 `shieldwafd`、把站点配置改回 80/443、`nginx -s reload`。
- 或命令行：`sudo shieldwaf emergency`

## Nginx sidecar 集成（不抢占公网 80/443）

如果希望**宝塔 Nginx 继续监听公网 80/443**（证书、SNI、面板管理不变），可使用 sidecar 模式：Nginx 把请求反代到本机 WAF（默认 `127.0.0.1:18081`），WAF 检测后回源到内部 Nginx（`127.0.0.1:18080/18443`）。

- 完整方案、架构图、环境变量、Nginx 注入与回滚、CDN 真实 IP、WebSocket/上传/响应扫描、测试清单：[`NGINX_SIDECAR.md`](./NGINX_SIDECAR.md)（仓库源文件 [`deploy/nginx-sidecar/README.md`](../deploy/nginx-sidecar/README.md)，安装后在 `/www/server/shieldwaf/sidecar/README.md`）。
- 命令行只做**本地渲染/备份/校验**，不会自动改写宝塔 vhost、不会远程操作；首次启用必须人工 `nginx -t` 后再 reload：

```bash
shieldwaf sidecar-enable        # 渲染 location/源站骨架/env 到 /www/server/shieldwaf/sidecar
shieldwaf sidecar-guide         # 打印人工步骤
shieldwaf sidecar-disable       # 默认 dry-run；--apply 清理受管文件，--restore-vhost 恢复备份，--reload 先 nginx -t
```

> 注意：sidecar 仍有一次 Nginx→WAF→源站内部代理跳数，不是“Nginx 内无代理检测”；真正 inline 需 OpenResty/Lua 或 C 模块。sidecar 模式默认绑定 `127.0.0.1:18081`、`TRUST_PROXY=true`；HTTP-only 内部源站建议显式设置 `SHIELDWAF_UPSTREAM_SCHEME=http`，详见完整文档。

## 命令行

```bash
shieldwaf                 # 菜单
shieldwaf status|start|stop|restart
shieldwaf config-check   # 本地检查环境变量/端口/sidecar 信任边界，不启动服务
shieldwaf takeover        # 接管 80/443
shieldwaf emergency       # 还原直连
shieldwaf sidecar-enable  # 渲染 Nginx sidecar 配置（不改 vhost）
shieldwaf sidecar-disable # sidecar 回滚（默认 dry-run）
```

## 卸载

宝塔面板 → 软件商店 → ShieldWAF → 卸载（会调用 `uninstall.sh`：停服务、还原 Nginx、删除程序，保留数据）。
彻底清除数据：`sudo bash /www/server/shieldwaf/scripts/uninstall.sh --purge` 或 `sudo bash uninstall.sh --purge`。

## 目录

| 路径 | 说明 |
|---|---|
| `/www/server/shieldwaf/shieldwafd` | Go 核心（单二进制，静态链接） |
| `/www/server/shieldwaf/data/` | JSON/JSONL：settings、rules_custom、rules_overrides、bans、whitelist、sites、events.jsonl、rulepacks |
| `/www/server/shieldwaf/data/token` | 管理 API token（0600） |
| `/www/server/shieldwaf/sidecar/` | Nginx sidecar 渲染产物、`sidecar.env` 示例、模板与文档（不自动改 vhost） |
| `/www/server/shieldwaf/nginx_sidecar.py` | 本地渲染/备份/恢复/`nginx -t` 助手 |
| `/www/server/shieldwaf/logs/` | 守护进程日志 |
| `/etc/systemd/system/shieldwafd.service` | systemd 服务 |

## v2.1 新功能在哪用

| 功能 | 入口 |
| --- | --- |
| TLS 指纹 JA3/JA4 | 设置页：`tls_fp_enabled=1`，`tls_fp_block` 填 JA3 md5 或 JA4 前缀（逗号分隔）；规则里也能用 `tls` 目标写自定义指纹规则 |
| 蜜罐 / 蜜饵 | 设置页：`honeypot_enabled=1`，`honeypot_paths`（正则）、`honeypot_users`（诱饵用户名） |
| 旁路镜像 | 设置页：`mirror_enabled=1`、`mirror_upstream`（如 `http://127.0.0.1:19000`）、`mirror_sample`；「扩展」页看统计与测试 |
| 多机联防 | 设置页：`federation_enabled=1`、`federation_token`、`federation_peers`（逗号分隔的节点地址）；「扩展」页点「测试连通」 |
| 规则包在线订阅 | 设置页：`rulepack_url`（签名 JSON 规则包地址）、`rulepack_auto`；「扩展」页点「立即同步」 |
| 大屏 | 标签页「大屏」：旋转地球 + 攻击弧线 + 实时计数 |
| GeoIP 数据 | 宿主机执行 `python3 scripts/fetch_geoip.py --countries cn,hk,tw --out /www/server/shieldwaf/data/geoip.txt`，并在 env 里设 `SHIELDWAF_GEO_FILE=/www/server/shieldwaf/data/geoip.txt` |
| Docker | 仓库根目录 `docker-compose.yml`：`docker compose up -d --build`（映射 80/443，回源宿主机 Nginx 18080/18443） |
