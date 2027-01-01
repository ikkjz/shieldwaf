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
# 在宝塔面板部署 ShieldWAF

ShieldWAF = Go 核心 `shieldwafd`（单个静态二进制，监听 80/443，按域名回源到本机 Nginx 回环端口）+ 宝塔 Python 插件壳。
发布页：<https://github.com/ikkjz/shieldwaf/releases>

| 方式 | 适合 | 入口 |
| --- | --- | --- |
| 一、一行命令在线安装（推荐） | Ubuntu / Debian + 宝塔面板 | 见下 |
| 二、宝塔「导入插件」zip | 在面板里点几下 / 离线分发 | 软件商店 → 导入插件 |
| 三、命令行手动安装 / 手动源码构建 | 已经下载了 zip，或想自己编译 | `bash install.sh` |
| 四、Docker / Docker Compose | 不想动宿主机的 Nginx | `docker compose up -d --build` |

> 四种方式都**默认不接管 80 / 443**：装完现有网站照常运行；要开始防护得你明确点「接管 80 / 443」或跑 `shieldwaf takeover`。
> 接管后 `shieldwafd` 会监听 80/443，Nginx 站点的 `listen` 被改到 `127.0.0.1:18080 / 18443`，原文件备份在 vhost 目录的 `.shieldwaf-backup/`。

## 方式一：一行命令在线安装（推荐）

```bash
# 以 root 在服务器上执行
curl -sSO https://raw.githubusercontent.com/ikkjz/shieldwaf/main/install.sh && bash install.sh

# 或免落盘执行
curl -fsSL https://raw.githubusercontent.com/ikkjz/shieldwaf/main/install.sh | bash

# 国内服务器加速 GitHub 下载（可选）
GH_PROXY=https://ghfast.top bash install.sh
```

脚本会自动完成：

1. 检测系统架构（amd64 / arm64）与基础工具（缺 `python3` / `curl` 时会尝试 `apt / dnf / yum` 安装）；
2. 读取最新 GitHub Release 版本，下载 `shieldwaf-bt-plugin-<ver>-linux-<arch>.zip` 与 `SHA256SUMS`，**SHA256 校验通过**才继续
   （校验插件包本身，或包内 `shieldwafd` 与发布页的 `shieldwafd-linux-<arch>` 哈希一致）；
   下载或校验失败会**自动回退到源码编译**：下载源码包 → 临时下载 Go 工具链 → `CGO_ENABLED=0 go build -trimpath -buildvcs=false`；
3. 安装到 `/www/server/shieldwaf`：`shieldwafd`、插件文件、终端命令 `/usr/bin/shieldwaf`、
   systemd 单元 `shieldwafd.service`（只注册 + `enable`，**不启动**）；
4. 检测到宝塔面板时：先把旧插件目录备份到 `/www/server/shieldwaf/backups/plugin_<时间>`，
   再把插件文件放进 `/www/server/panel/plugin/shieldwaf`，由插件自带的 `install.sh` 校验 ELF 架构与版本后安装；
5. **不接管 80 / 443、不 reload Nginx**。装完到宝塔面板「软件商店 → 插件 → ShieldWAF」打开，在「概览」点「接管 80 / 443」。

可选参数：

| 参数 | 说明 |
| --- | --- |
| `--version <tag>` | 指定版本（如 `v2.36.0`），默认读最新 Release |
| `--build` | 强制从源码编译 |
| `--no-panel` | 只装核心 + `shieldwaf` 命令，不写宝塔插件目录 |
| `--takeover` | 安装完立即接管 80 / 443（整机接管，全部站点按默认模式拦截） |
| `--takeover <域名>` | 接管后**只保护这些站点**：列出的域名设为 `block`，其余站点设为 `off`（不检测直通）；可多次指定 |
| `--prefix <目录>` | 沙箱测试前缀（不改系统服务与面板，仅供测试） |

> 为什么不能「只把某一个站点改到 WAF」？`shieldwafd` 是整机监听 80/443 的反向代理，必须把所有站点 `listen` 都挪到回环端口，
> 否则 Nginx 还占着 80，WAF 起不来。所以「只保护某些域名」= 全部接管 + 其它域名模式设为 `off`（面板「站点」页也能改）。

**升级**：再执行同一行命令即可 —— 旧核心会备份成 `shieldwafd.bak.*`、旧插件目录备份到 `backups/plugin_*`，
`data/`（settings / rules_custom / bans / whitelist / sites / events.jsonl …）与站点配置原样保留。

## 方式二：导入插件 zip（宝塔面板）

1. 宝塔面板 → **软件商店** → 右上角 **导入插件**（或「上传插件」）；
2. 选择版本和目标架构都匹配的 `shieldwaf-bt-plugin-<version>-linux-<arch>.zip`，确认导入；
3. 面板执行 `install.sh`：校验包文件、目标架构和核心版本，再安装程序与命令；保留已有 systemd 单元和服务运行状态，不自动接管站点或重载 Nginx；
4. 安装完成后在左侧菜单/软件商店里打开 **ShieldWAF**。

> Linux `x86_64` 选择 `linux-amd64.zip`，`aarch64` 选择 `linux-arm64.zip`。包内已带对应核心；安装脚本使用 Python 3。
> 下载后的 zip 可用发布页 `SHA256SUMS` 里的同名哈希校验。验证候选包请先用隔离测试站，不要直接接管承载业务的 80/443。

## 方式三：命令行手动安装 / 手动源码构建

```bash
# 将 VERSION 和 ARCH 设为实际发布版本及目标架构（amd64 或 arm64）
staging=$(mktemp -d)
unzip "shieldwaf-bt-plugin-${VERSION}-linux-${ARCH}.zip" -d "$staging"
bash "$staging/shieldwaf/install.sh" --check   # 只读静态预检，不执行核心
sudo bash "$staging/shieldwaf/install.sh"     # 核对核心版本后安装，不启动或重启服务
```

想从源码编译（需要 Go ≥ 1.26）：

```bash
git clone --depth 1 --branch v2.36.0 https://github.com/ikkjz/shieldwaf.git
cd shieldwaf/go
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false \
  -ldflags "-s -w -buildid= -X main.Version=$(cat ../VERSION)" -o ../plugin/shieldwaf/shieldwafd .
sudo bash ../plugin/shieldwaf/install.sh
```

> 源码编译要下载 Go 模块（`coraza` / `coraza-coreruleset` 等），国内可加 `GOPROXY=https://goproxy.cn,direct`。
> 也可以直接 `bash install.sh --build`，一键脚本会自动处理 Go 工具链。

## 方式四：Docker / Docker Compose

```bash
git clone --depth 1 https://github.com/ikkjz/shieldwaf.git && cd shieldwaf
docker compose up -d --build
```

- 容器内 `shieldwafd` 直接监听 80/443（映射到宿主机 80/443），回源到宿主机 Nginx 的 `host.docker.internal:18080 / 18443`；
- 管理端口 `127.0.0.1:8789`、数据目录 `./data`、配置见仓库根目录 `Dockerfile` 与 `docker-compose.yml`；
- 首次启动默认 `block`（拦截）；建议先到面板「设置」把默认模式改成 `observe` 观察几天误报，再切回 `block`。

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

## CDN 后面部署（还原访客真实 IP）

站点前面挂了 CDN / 负载均衡时，TCP 对端是 CDN 的回源 IP，需要把 CDN 网段加入 `trusted_proxies`（环境变量，逗号分隔 CIDR），
命中后 WAF 才会从 `X-Real-IP`（可用 `SHIELDWAF_REAL_IP_HEADER` 改，默认 `X-Real-IP`；置空回退 `X-Forwarded-For`）取真实访客 IP：

```bash
# systemd drop-in 方式（推荐，升级不动它）
mkdir -p /etc/systemd/system/shieldwafd.service.d
cat > /etc/systemd/system/shieldwafd.service.d/10-cdn.conf <<'EOF'
[Service]
Environment=SHIELDWAF_TRUSTED_PROXY_CIDRS=173.245.48.0/20,103.21.244.0/22,104.16.0.0/13
Environment=SHIELDWAF_REAL_IP_HEADER=X-Real-IP
EOF
systemctl daemon-reload && systemctl restart shieldwafd
shieldwaf config-check     # 会校验 CIDR 是否写对
```

> 没配 `trusted_proxies` 时 WAF **不会**信任任何转发头（防伪造）；CDN 场景下 GeoIP 归属地、封禁 IP 都会变成 CDN 的 IP，所以这步别省。
> 宝塔 Nginx 侧如需透传，记得在站点配置加 `proxy_set_header X-Real-IP $remote_addr;`（WAF 接管后会自己补这个头）。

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
| `/www/server/shieldwaf/backups/` | 升级时备份的旧插件目录（`plugin_<时间>`） |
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
