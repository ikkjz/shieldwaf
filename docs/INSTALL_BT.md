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
2. 选择 `shieldwaf-bt-plugin-2.1.0-linux-amd64.zip`，确认导入；
3. 面板会自动执行 `install.sh`：把程序装到 `/www/server/shieldwaf`，注册 systemd 服务 `shieldwafd`，并创建命令 `shieldwaf`；
4. 安装完成后在左侧菜单/软件商店里打开 **ShieldWAF**。

> 要求：Linux x86_64（Ubuntu/Debian/CentOS 均可）；zip 内自带 `shieldwafd`（linux-amd64 静态二进制，无依赖）；arm64 请换用 `shieldwafd-linux-arm64`；Nginx 由宝塔管理，插件壳用宝塔自带 Python。

## 方式二：命令行安装

```bash
unzip shieldwaf-bt-plugin-2.1.0-linux-amd64.zip -d /tmp
sudo bash /tmp/shieldwaf/install.sh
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

## 命令行

```bash
shieldwaf                 # 菜单
shieldwaf status|start|stop|restart
shieldwaf takeover        # 接管 80/443
shieldwaf emergency       # 还原直连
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
