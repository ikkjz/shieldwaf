---
AIGC:
  Label: "1"
  ContentProducer: 001191340100MA8QP9WJ5400000
  ProduceID: b9322991-6dc5-45b0-b971-85ae2fe3cb6d:c04d63cc-8c9f-4799-a4e0-559cedd6026b
  ReservedCode1: ""
  ContentPropagator: 001191340100MA8QP9WJ5400000
  PropagateID: b9322991-6dc5-45b0-b971-85ae2fe3cb6d:c04d63cc-8c9f-4799-a4e0-559cedd6026b
  ReservedCode2: ""
---
# Changelog

本项目采用语义化版本。

## 2.37.3 - 2027-01-01

### Fixed

- **左侧菜单出来了，点进去打不开**：宝塔的 `/<插件>/index.html`（`panel_other` 的 `stype == 'html'` 分支）只认
  `flask.Response` 返回值或插件自带的 `templates/index.html`；`shieldwaf_main.index()` 之前返回纯 `str`，
  面板于是回 `{"status": false, "msg": "PLUGIN_NOT_TEMPLATE"}`（指定模板不存在!）——iframe 里自然是一片空白。
  现在 `index()` 在面板环境下包成 `Response(html, mimetype="text/html")` 返回（没装 flask 时仍退回字符串，方便本地测试）。
- 新增 `plugin/shieldwaf/test_index_response.py`：注入假 flask 验证返回类型 + 无 flask 时的退化，已加入 `scripts/local_check.sh`。

## 2.37.2 - 2027-01-01

### Fixed

- **2.37.1 装完 `/www/server/shieldwaf/shieldwaf_menu.py` 不存在**：zip 里打进了 `shieldwaf_menu.py`，
  但 `plugin/shieldwaf/install.sh` 的**拷贝清单和预检清单漏了它**（`[ -f ... ] && cp` 静默跳过），
  于是 `install.sh` 的菜单注入分支 `[ -f "$SW_HOME/shieldwaf_menu.py" ]` 直接跳过，菜单自然没有。
  已把 `shieldwaf_menu.py` 加进两份清单并 `chmod 755`。
- 新增 `plugin/shieldwaf/test_plugin_manifest.py`：用 AST 读 `scripts/build_plugin.py::PLUGIN_FILES`，
  断言每个打进 zip 的插件文件都被 `install.sh` 拷贝到 `$SW_HOME`（`install.sh`/`uninstall.sh`/`three.min.js`
  只留在插件目录，单独豁免），核心文件必须在预检清单里；已加入 `scripts/local_check.sh`。

## 2.37.1 - 2027-01-01

### Fixed

- **宝塔 10.x（实测 10.0.2-LTS）装完看不到左侧菜单**：10.x 的前端是编译后的 Vue bundle
  （`BTPanel/static/js/utils-lib.js` 等），侧边栏路由是写死的 `routes=[...rolesRoutes]`，
  `config/menu.json` 只决定「显不显示」，不再新增入口；2.37.0 那套 `router.js` 注入在 10.x 上根本没有 `router.js` 可用，
  `apply` 中途报错退出（菜单项写了、但面板没重启，`/shieldwaf` 也没有路由）。
  现在按 10.0.2 的真实前端改：
  - `menu.json` 支持两种格式（`{"version":..,"menu":[...]}` 的对象、以及纯数组）；
  - 在 `utils-lib.js` 的 `routes=[...rolesRoutes]` 后追加一条 `/shieldwaf` 路由（复用官方 WAF 的
    iframe 组件 `index86.js`，`/*SHIELDWAF_SPA_ROUTE_BEGIN*/…/*SHIELDWAF_SPA_ROUTE_END*/` 标记块）；
  - 在 `index86.js` 的 `D=[["/waf","/btwaf/index"]]` 后加 `["/shieldwaf","/shieldwaf/index.html"]`
    （`/*SHIELDWAF_SPA_IFRAME_BEGIN*/…/*SHIELDWAF_SPA_IFRAME_END*/` 标记块）；
  - Flask 路由 `/shieldwaf` 改为 **302 到 `/shieldwaf/index.html`**（浏览器直接访问 / 硬刷新也能进，
    不再依赖旧模板 `index.html`）；
  - 旧前端（9.x，有 `router.js`）的注入逻辑保留；两种前端里注入锚点找不到就**跳过该文件**而不是整体失败。
- 其余：`apply` 返回详细报告（menu / flask / spa / legacy / errors），`status` 增加
  `spa_route` / `spa_iframe` / `legacy_router` / `legacy_svg`；读写文件统一 `newline=""`（不再把 LF 写成 CRLF）；
  单元测试重写为 11 条（10.x / 9.x 两套模拟面板 + 幂等 + 还原 + 锚点缺失 + 坏 bundle 不被改坏）。

## 2.37.0 - 2027-01-01

### Fixed

- **宝塔面板点开 ShieldWAF 报 `{"status": false, "msg": "该插件已不存在或者已被删除"}`**：
  宝塔「软件商店」的卡片只认云端商店插件，ShieldWAF 是本地第三方插件（云端查不到这个名字），
  点卡片必然报这个错——插件其实已经装好了。现在给面板加了**和官方「Nginx 防火墙」并排的左侧菜单「ShieldWAF」**，
  点菜单进去就是正常的 ShieldWAF 页面。
- `plugin/shieldwaf/info.json` 补上宝塔插件文档要求的 `checks` 字段（`/www/server/panel/plugin/shieldwaf`，
  用于检测插件是否安装）；软件商店卡片图标同步为 `ico-shieldwaf.svg`（之前是裂图）。

### Added

- **`plugin/shieldwaf/shieldwaf_menu.py`**（`apply` / `restore` / `status` / `ensure`）：
  - `config/menu.json`（+ `local_menu.json`）插入 `id=memuAshieldwaf` 菜单项（插在 `memuAbtwaf` 之后；
    找不到锚点就插到第 4 位），只增删自己这一项，不动用户其它菜单；
  - `BTPanel/static/js/router.js` 插入 `/shieldwaf` 路由（`/*SHIELDWAF_ROUTE_BEGIN*/` … 标记块），
    iframe 指向 `/shieldwaf/index.html`（宝塔标准 `/<插件名>/index.html` → `shieldwaf_main.index()`）；
  - `BTPanel/static/js/main.js` 插入左侧菜单 SVG sprite（盾牌 + 对勾）；
  - `BTPanel/__init__.py` 插入 `@app.route('/shieldwaf')`（返回面板 `index.html` 壳），改完立刻
    `py_compile` 校验，不过就回滚；
  - 改前整份备份到 `/www/server/shieldwaf/menu_backup/`（已存在不覆盖）；`apply` 幂等（重复执行只有一份注入块）；
    `restore` 只删标记块；面板前端 js 版本号自动 bump 让浏览器拿新资源；
  - 注入锚点找不到就**拒绝写入**（宁可不注入也不破坏面板），此时可用直连地址
    `http://<面板地址>:<端口>/shieldwaf/index.html`；
  - 环境变量 `SHIELDWAF_PANEL_DIR` / `SHIELDWAF_HOME` 可覆盖路径（测试用）。
- **接进安装流程**：`plugin/shieldwaf/install.sh` 末尾自动 `apply --no-restart` 并让面板 3 秒后重启一次
  （避免「导入插件」时同步重启打断面板的安装响应）；`uninstall.sh` 自动 `restore` 后重启面板；
  一键 `install.sh` 的 `--no-panel` 时不注入菜单（`SHIELDWAF_NO_MENU=1`）。
- **`shieldwaf menu [status|apply|restore]`** 命令行入口（`shieldwaf.sh` 新增 `menu` 子命令与菜单项 9）。
- 新增 `plugin/shieldwaf/test_shieldwaf_menu.py`：在临时目录模拟面板结构，验证 apply 幂等、restore 还原、
  锚点缺失时拒绝写入。
- 文档：`docs/INSTALL_BT.md` 新增「面板入口在哪 / 「该插件已不存在或者已被删除」怎么办」一节（含排查命令与直连地址），
  更新安装步骤、卸载与目录表；一键脚本结尾的入口提示改为左侧菜单。

## 2.36.0 - 2027-01-01

### Added

- **一行命令在线安装 / 升级脚本 `install.sh`（仓库根目录）**：
  `curl -sSO https://raw.githubusercontent.com/ikkjz/shieldwaf/main/install.sh && bash install.sh`
  - 自动识别架构（amd64 / arm64）与基础工具（缺 python3/curl 时尝试 apt/dnf/yum 安装）；
  - 读最新 GitHub Release，下载 `shieldwaf-bt-plugin-<ver>-linux-<arch>.zip` 与 `SHA256SUMS` 并**校验哈希**
    （校验插件包，或包内 `shieldwafd` 与 `shieldwafd-linux-<arch>` 一致）才安装；
  - 下载/校验失败**自动回退源码编译**：源码包 → 临时 Go 工具链（go1.27.5）→ `CGO_ENABLED=0 go build -trimpath -buildvcs=false`；
  - 安装到 `/www/server/shieldwaf`、`/usr/bin/shieldwaf`、`shieldwafd.service`（只注册 + enable，不启动），
    检测到宝塔面板时把插件文件放进 `/www/server/panel/plugin/shieldwaf` 并备份旧插件目录到 `backups/plugin_<时间>`；
  - **默认不接管 80/443、不 reload Nginx**；`--takeover` 安装完立即接管（整机），`--takeover <域名>` 接管后
    只保护列出的域名（设 `block`）、其余站点设 `off`（通过本地管理 API 设置站点模式）；
  - 支持 `GH_PROXY` 加速前缀、`--version`、`--build`、`--no-panel`、`--prefix <目录>`（沙箱测试）；
  - 重复执行同一行命令即升级：`data/`（settings / rules_custom / bans / whitelist / sites / events.jsonl）原样保留。
- **「只保护部分域名」怎么实现**：`shieldwafd takeover` 仍是整机接管（`shieldwafd` 整机监听 80/443，
  必须把所有站点的 `listen` 都挪到回环端口，否则 Nginx 还占着 80，WAF 起不来）；`--takeover <域名>` 会在接管 +
  启动后调用本地管理 API（`POST /api/sites/mode`）把列出的域名设为 `block`、其余站点设为 `off`。
- **`shieldwaf.sh` 增强**：`nginx` 不在 PATH 时按 `/www/server/nginx/sbin/nginx`、
  `/usr/local/nginx/sbin/nginx`、`/usr/local/openresty/nginx/sbin/nginx` 兜底；`shieldwaf takeover [域名…]` 透传参数。
- **Release 资产更全**：`SHA256SUMS` 现在同时覆盖 `shieldwafd-linux-*`、两份宝塔插件 zip 与 `install.sh`；
  Release 附带 `install.sh`（`--version` 可锁定版本）；CI 增加 `bash -n install.sh`。
- **文档**：`docs/INSTALL_BT.md` 重写为四种部署方式（一行命令 / 导入 zip / 命令行与源码 / Docker），
  新增「CDN 后面部署（trusted_proxies 还原访客真实 IP）」一节；README 顶部加「一键部署 / 安装」。

### Changed

- 版本号统一为 `2.36.0`：`VERSION`、`go/main.go`、`plugin/shieldwaf/info.json`、README、`docker-compose.yml` 镜像标签。
- 宝塔插件 `install.sh` 无改动：仍只做静态预检 + 安装核心/文件 + 注册 systemd 单元，不接管站点。

## 2.35.0 - 2027-01-01

### Added

- **虚拟补丁工厂（`patchfactory.go`）**：虚拟补丁改为结构化数据（`data/virtual_patches.json`），
  每条补丁含 id / cve / cms / product / title / severity / enabled / shadow / patterns[]（target + 正则 + 动作）。
  保存时自动跑三道门禁：**试编译**（正则/ target / rule_id 校验）→ **ReDoS 压测**（8 组超长对抗输入，单次 > 50ms 判失败）→
  **回放门禁**（26 条良性请求语料，命中任一即判误报、不生效）。通过后转成规则（`VP-<id>-<n>`，category=cve）写入规则库；
  `shadow=true` 时规则动作是 log（只记录）。API：`GET /api/patches`、`POST /api/patches/save|build|toggle|delete|replay`；
  CLI：`shieldwafd vp-build <patch.json>`、`vp-list`、`vp-delete <id>`。
- **独立 UA / URL 黑名单**：`ua_blacklist_enabled` / `ua_blacklist`（每行子串或 `re:` 正则）/ `ua_blacklist_action`；
  `url_blacklist_enabled` / `url_blacklist`（路径前缀、`=` 精确、`re:` 正则）/ `url_blacklist_action`（block / observe / challenge）；
  命中记 `UALIST` / `URLLIST`。API：`GET /api/lists`、`POST /api/lists/save`。
- **内置 373 条恶意 UA 列表**：`go/assets/bad_ua.txt`（373 条，去重小写），`bad_ua_list_enabled` / `bad_ua_action`，命中记 `BADUA`。
- **自带 IDC 库**：`go/assets/idc_cidrs.txt`（AWS + GCP + DigitalOcean 公开网段，10,404 条原始 / 合并后 1,226 个区间），
  `idc_builtin` / `idc_builtin_action`，命中记 `IDC`（内置库与手动 IDC 名单可同时用）。
- **多机主控聚合 + 一键策略下发**：`cluster_enabled` / `cluster_nodes` / `cluster_token`（敏感，加密存储）/ `cluster_name`。
  节点侧 `GET /api/cluster/stat`、`POST /api/cluster/policy`（HMAC-SHA256：`X-Cluster-Timestamp` + `X-Cluster-Signature`，±300s）；
  主控侧 `GET /api/cluster/overview`（并发采集各节点 stat 并汇总请求/拦截/在线数）、`POST /api/cluster/push_policy`
  （把设置白名单、白名单、虚拟补丁、生效封禁、威胁情报、IDC 名单下发给所有节点）。CLI：`shieldwafd cluster overview|push`。
- **CRS 在线更新 + 误报回放门禁**：`crs_online_url` / `crs_online_auto` / `crs_online_interval_minutes`；在线规则包
  `{"name","version","directives","signature"}`，Ed25519 验签（同 `SHIELDWAF_RULEPACK_PUBKEY`）→ 用「现有 CRS + 新指令」跑良性语料，
  **只统计新指令引入的新增误报**（基线 CRS 自身命中的不算）→ 0 新增误报才写入 `data/crs_online.json` 并重建引擎，否则保留旧版本。
  API：`GET /api/crs/online`、`POST /api/crs/online/sync`；CLI：`shieldwafd crs-sync`。
- **影子模式 + 灰度发布 + 自动熔断**：`shadow_mode`（全部站点只记录不拦截）、`canary_sites` / `canary_percent`
  （按站点名单或 host 哈希百分比进入影子）；`circuit_breaker_enabled` / `circuit_breaker_block_ratio` /
  `circuit_breaker_window_seconds` / `circuit_breaker_min_requests` / `circuit_breaker_cooldown`：后台每 5 秒检查，
  窗口内事件数达到下限且拦截占比超阈值 → 自动熔断（降级为观察 + 停止封禁），冷却后自动恢复，记录 `breaker.trip` 事件与审计。
  实现：请求上下文标记 `shadowKey`，`record()` 把 block/ban/cc/challenge 降级为 observe 并标注「影子模式」，
  `block()` 改为转发，`ban()` 在影子/熔断期间跳过。API：`GET /api/shadow`、`POST /api/shadow/save`（`clear_breaker` 可手动解除）。
- **按技术栈裁剪 CRS 规则**：`stack_trim_enabled`。按站点根目录标记文件识别 wordpress / drupal / joomla / thinkphp / laravel / php /
  node / java / aspnet / python / ruby；识别到语言类（php / node / java）时排除其它语言专属 CRS 区间
  （933xxx PHP、934xxx Node.js、944xxx Java），通用规则（94x 之外的 SQLi/XSS 等）不动。API：`GET /api/stack`。
- **社区规则包仓库（Ed25519 签名）**：`rulepack_repo_url`；索引 `{"name","version","packs":[{name,version,description,url,rules,sha256}],"signature"}`，
  签名覆盖 `name
version
<packs JSON>`；`POST /api/rulepacks/repo/sync`（验签后保存索引）、`POST /api/rulepacks/repo/install`
  （下载 → sha256 校验 → RulePack 验签 → 导入）。API：`GET /api/rulepacks/repo`。
- **btwaf / ModSecurity 冲突检测**：扫描 nginx 主配置与站点配置里的 btwaf / modsecurity 引用、`/www/server/btwaf` 目录、
  模块目录中的 modsecurity/btwaf 文件、80/443 端口占用；只提示不自动隔离。API：`GET /api/conflicts`；CLI：`shieldwafd conflicts`。
- **Three.js 3D 地球**：插件内置 `three.min.js`（r160，669KB，经 `index()` 注入占位符 `__SW_THREE_JS__`）；
  「大屏」页新增「Three.js 地球」按钮：WebGL 线框球 + 自转；**弧线与热点来自真实数据**——按 `globeHotspots`（最近 40 条事件的 `country` 聚合）画热点球（半径随次数）、
  选了「节点所在地区」后画 热点→节点 的贝塞尔弧线 + 沿曲线流动的光点；每次 `/api/screen` 刷新（5 秒）、切换节点地区、地图加载完成、切换「演示弧线」都会重新同步；可切回 Canvas 2D 地球。
- **插件 UI 新增「高级」标签页**：名单与内置库、虚拟补丁工厂、影子/灰度/熔断、CRS 在线 + 技术栈裁剪、集群聚合与下发、
  社区仓库、冲突检测；插件类新增 20 个对应方法。
- 测试：`v235_test.go`（373 条 UA、UA/URL 黑名单、内置 IDC、补丁工厂三道门禁、影子/灰度/熔断、CRS 在线验签与回放门禁、
  技术栈裁剪、集群双实例聚合与下发 + HMAC 鉴权、冲突检测、社区仓库签名与 sha256 校验、各状态接口）。

### Changed

- 版本号统一为 `2.35.0`：`VERSION`、`go/main.go`、`plugin/shieldwaf/info.json`、README。
- 请求流水线新增检查：2.6) UA 黑名单 → 内置 373 恶意 UA → URL 黑名单；0.05) 影子模式 / 灰度 / 熔断（block 改为转发）。
- 内置规则仍是 190 条（v2.34 的 30 条 CMS 规则不变）；虚拟补丁作为独立规则来源写入规则库（`VP-*`）。

### Known limitations

- 内置 IDC 库是公开云网段（AWS / GCP / DigitalOcean），不含国内云厂商与 CDN；合并不相邻区间后 1,226 个区间，只支持 IPv4。
- 补丁工厂的 ReDoS 压测在 Go RE2（线性时间）下主要防超长/超大模式，不代表其它引擎；回放语料为内置 26 条，不含用户真实流量。
- 影子模式/熔断对 `ban()` 的跳过是全局判断（`shadow_mode` 或熔断），灰度站点内的少数 ban 路径仍可能生效。
- CRS 在线规则包只支持「追加指令」，不能替换内嵌 CRS 文件；基线 CRS 自身对语料的命中不计入门禁（只算新增误报）。
- 技术栈裁剪只按根目录标记文件识别，识别失败不裁剪；区间为 933/934/944 三个语言类。
- 集群是主控推、节点收（单向），没有节点心跳看板；策略下发覆盖同名设置，不做差异合并。
- Three.js 地球与 2D 地球共用 `/api/screen` 的最近事件数据：需要 GeoIP 数据文件才有国家码；未选「节点所在地区」时只画热点不画弧线；坐标是「国家中心点」示意，不是精确经纬度。
- 冲突检测只读配置与端口探测，不修改第三方 WAF 配置。
## 2.34.0 - 2027-01-01

### Added

- **Prometheus 指标**：管理端口新增 `GET /metrics`（默认只监听 127.0.0.1，无需管理员 token），输出
  `shieldwaf_build_info`、`shieldwaf_uptime_seconds`、`shieldwaf_requests_total{kind}`、`shieldwaf_counter{name}`、
  `shieldwaf_events_total{action}`、`shieldwaf_events_today`、`shieldwaf_blocked_today`、`shieldwaf_bans_active`、
  `shieldwaf_rules{state}`、`shieldwaf_latency_ms{quantile="0.95|0.99"}`、`shieldwaf_latency_samples`、
  `shieldwaf_threat_intel_entries`、`shieldwaf_idc_entries`、`shieldwaf_province_entries`、`shieldwaf_hw_mode`、`shieldwaf_waiting_room_inflight`。
- **24h P95/P99 曲线**：`GET /api/latency/series?minutes=1440` 返回最近 24 小时每分钟的 `count / p95 / p99`（无样本为 null）；
  「增强」页画 P95（绿）/ P99（红）折线。
- **威胁情报 / 恶意 IP 共享库**：`threat_intel_enabled` / `threat_intel_action`（block·observe）/ `threat_intel_urls`；
  手动导入（每行 IP 或 CIDR + 标签）、从 URL 同步（纯文本、AWS `ip-ranges.json`、GCP `cloud.json`）；命中记 `INTEL` 事件并拦截；
  名单持久化在 `data/threat_intel.json`。API：`GET /api/threat-intel`、`POST /api/threat-intel/import|sync|clear|remove`。
- **禁 IDC（数据中心 IP）**：`idc_enabled` / `idc_action` / `idc_urls`，同上的导入/同步/清空接口（`/api/idc*`），持久化 `data/idc.json`，命中记 `IDC`。
- **国内省市级别地域限制**：`province_enabled` / `province_mode`（block·allow）/ `province_list` / `province_file`；
  数据文件每行 `CIDR<TAB>省<TAB>市`（也接受空格/逗号分隔），`province_list` 按省市名子串匹配；无数据的 IP 放行。
  API：`GET /api/province`、`POST /api/province/reload`；命中记 `PROVINCE`。
- **假蜘蛛校验**：`fake_spider_enabled` / `fake_spider_action`（block·observe·log）/ `fake_spider_ban_minutes`；
  UA 自称 Googlebot/Bingbot/Baiduspider/… 时做 PTR 反查 + 正向确认（FCrDNS），域名必须属于该蜘蛛官方域且解析回同一 IP，
  否则按动作处理（结果缓存 10 分钟），命中记 `FAKESPIDER`。
- **爬虫防护**：`crawler_enabled` / `crawler_action`（block·challenge·observe）/ `crawler_ua_list`（恶意爬虫 UA 关键词）/
  `crawler_good_bots`（好蜘蛛放行名单）/ `crawler_ban_minutes`；命中记 `CRAWLER`，challenge 走 PoW 挑战。
- **非浏览器拦截**：`non_browser_enabled` / `non_browser_action`（block·challenge·observe）/ `non_browser_paths` /
  `non_browser_exempt`（微信/支付宝/抖音等 App UA 豁免）；UA 为空或不是浏览器 UA 时按动作处理，命中记 `NONBROWSER`。
- **等待室**：`waiting_room_enabled` / `waiting_room_force` / `waiting_room_inflight` / `waiting_room_admit_per_second` /
  `waiting_room_pass_minutes`；在途请求超过阈值（或强制开启）时按速率放行并下发 HMAC 签名通行证 `swaf_wr`，其余返回
  503 + `Retry-After` 排队页（JSON 客户端返回 JSON），事件 `WAITINGROOM`。API：`GET /api/waiting-room`、`POST /api/waiting-room/reset`。
- **16 维度自定义规则编排**：`compose_rules`（JSON 数组）。16 个维度：ip / method / path / query / host / ua / referer / header /
  cookie / body / content_type / country / province / idc / tls_fp / time；12 种操作符：eq / ne / contains / prefix / suffix /
  regex / in / cidr / between / exists / gt / lt（`header.<名字>` 可指定单个头）；AND / OR 组合；动作 block（自定义状态码与消息）/
  observe / log / challenge / ban（ban_minutes）。保存前校验维度、操作符与正则。API：`GET /api/compose-rules`、
  `POST /api/compose-rules/save|test`。
- **26+ CMS 专属 CVE 规则**：新增 30 条 `CMS-001`…`CMS-030`（category=cve）：WordPress（load-scripts DoS、XML-RPC、Duplicator、
  Contact Form 7、Social Warfare、WP Statistics、REST 用户枚举…）、Drupal（CVE-2018-7600、CVE-2019-6340）、Joomla（CVE-2015-8562）、
  ThinkPHP 5.x（invokefunction / Request-input / config-get / 模板写入 / container）、Spring4Shell（CVE-2022-22965）、
  Shiro（CVE-2016-4437）、Fastjson、Confluence（CVE-2022-26134、CVE-2023-22527）、phpMyAdmin（CVE-2018-12613）、
  WebLogic（CVE-2020-14882）、泛微 e-cology、用友 NC、致远 OA、DedeCMS、帝国CMS、PHPCMS、WooCommerce 接口探测。内置规则总数 190。
- **敏感词 / 违禁词**：`sensitive_enabled` / `sensitive_action`（block·observe·log）/ `sensitive_words`（换行或逗号分隔，`词=类别`）/
  `sensitive_scope`（url,body,ua,cookie,header）/ `sensitive_ban_minutes`；命中记 `SENSITIVE`。API：`GET /api/sensitive`、`POST /api/sensitive/test`。
- **木马查杀（WebShell 静态扫描）**：10 条特征（PHP eval/assert/system/call_user_func/一句话木马/混淆解码链/文件写入后门、
  JSP Runtime.exec/反射、ASP eval(request)/WScript.Shell）；扫描目录（`webshell_roots` 或站点根目录，或显式 path），
  限制单文件 2MB / 20000 文件，跳过 .git / node_modules / vendor；结果落 `data/webshell_report.json`；
  `POST /api/webshell/quarantine` 把文件移入 `data/quarantine/` 并写清单。API：`POST /api/webshell/scan|quarantine`、`GET /api/webshell/last`。
- **护网模式（HW）**：`hw_enabled` / `hw_until` / `hw_started` / `hw_block_status`；开启后站点 observe 强制 block，
  CRS、威胁情报、IDC、省市、假蜘蛛、爬虫、非浏览器、编排规则的 observe 全部升级为 block。API：`GET /api/hw`、
  `POST /api/hw/enable {minutes}`（0 = 不限时）、`POST /api/hw/disable`。
- **配置导出 / 导入**：`POST /api/config/export` 导出 `shieldwaf-config/1`（设置、自定义规则、内置规则覆盖、白名单、站点模式、
  威胁情报、IDC；敏感字段掩码、跳过运行期状态）；`POST /api/config/import {data, mode: merge|replace}` 校验 schema 后导入，
  返回各分类导入条数与跳过列表。
- **AI 攻击研判与总结**：`ai_enabled` / `ai_api_base`（OpenAI 兼容）/ `ai_model` / `ai_api_key`（敏感字段，支持 `SHIELDWAF_AI_API_KEY`）/
  `ai_max_events`。`POST /api/ai/summarize {hours}` 汇总最近 N 小时的类别 / 动作 / Top 规则 / Top IP / Top 路径（不含完整 URL 与请求体），
  配置了模型则调用 `/chat/completions`，否则用本地规则研判（风险等级、主要攻击、处置建议）；`GET /api/ai/status`。
- **商业支持 / 诊断包**：`GET /api/support` 返回支持计划、渠道与 SLA；`POST /api/support/bundle` 生成诊断包
  `data/support/<时间>.json`（config-check、统计、延迟、名单计数、护网/等待室/CRS 状态、最近 50 条事件（IP 掩码）、设置快照（密钥掩码））；
  `GET /api/support/bundles`、`GET /api/support/bundle/download?name=`。设置项 `support_contact` / `support_plan` / `support_license`（敏感）。
- 插件 UI 新增「增强」标签页（监控曲线 / 情报 / IDC / 省市 / 敏感词 / 编排 / 等待室 / 护网 / 爬虫 / AI 研判 / 木马查杀 / 配置导入导出 / 支持诊断包），
  插件类新增对应方法；新增 `GET /api/enhance` 聚合状态。
- 测试：`v234_test.go`（指标与延迟曲线、情报/IDC/省市、敏感词、16 维度编排、假蜘蛛/爬虫/非浏览器、等待室、护网、木马查杀、
  配置导出导入、AI 研判（本地 + 假 LLM 服务）、诊断包、30 条 CMS 规则命中与不误伤）。

### Changed

- 版本号统一为 `2.34.0`：`VERSION`、`go/main.go`、`plugin/shieldwaf/info.json`、README。
- 请求流水线新增检查顺序：封禁 → 站点模式（护网升级）→ 等待室 → TLS 指纹 → 假蜘蛛 → 蜜罐 → 地域 → 威胁情报/IDC/省市 → CC →
  API 配额 → 行为序列 → 认证序列 → 登录爆破 → 爬虫/非浏览器 → 请求体 → 蜜饵凭据 → 16 维度编排 → 敏感词 → 正则规则 → CRS。

### Known limitations

- 威胁情报 / IDC / 省市名单只支持 IPv4；省市数据需自备（格式见 README），仓库不内置省市 IP 库。
- 假蜘蛛校验依赖 PTR + 正向 DNS，内网 IP 不校验；DNS 查询有 3 秒超时，失败按「假」处理。
- 等待室是进程内令牌（每秒放行 N 个 + 15 分钟通行证），不是分布式队列；多实例需各自计算。
- AI 研判只发送聚合统计（不含完整 URL / 请求体 / 完整 IP）；模型输出不落审计正文，仅保存在内存 `lastAI` 与诊断包。
- 「商业支持」是可选服务合约说明（设置项描述计划与联系渠道），仓库本身不含付费服务；诊断包是技术支持用的自检材料。
- 木马查杀是特征扫描，不做脱壳/混淆还原；单文件 2MB 上限。

## 2.33.0 - 2027-01-01

### Added

- **OWASP CRS 第二层规则引擎（Coraza）**：新增 `crs_enabled` / `crs_action`（`observe`·`block`）/ `crs_paranoia_level`（1–4）/
  `crs_inbound_threshold`（1–100）/ `crs_exclude_rule_ids`；原生规则放行的请求再跑一遍 Coraza + OWASP CRS v4.25.0
  （规则随 `coraza-coreruleset` 模块内嵌，不联网），命中按 `crs_action` 记 `CRS-<规则ID>` 事件或直接 403。
  Coraza 以 `SecRuleEngine On` 运行、由 CRS 的 949110 判分拦截；ShieldWAF 只读 `tx.Interruption()`，事件不含匹配数据。
  新增 `GET /api/crs/status`、`POST /api/crs/reload`，插件 `get_crs` / `reload_crs` + 设置页 CRS 状态面板；文档 `docs/CRS.md`。
- **压缩包检测支持 RAR 与 7z**：`github.com/nwaples/rardecode/v2` 读 RAR4/RAR5 目录、`github.com/bodgit/sevenzip` 读 7z 目录，
  复用既有 ZIP/TAR 检测规则（路径穿越、危险/双扩展名、条目数、解压体积、压缩比）；新增规则 `UPLOAD-ARCHIVE-ENCRYPTED`
  （RAR 头部 `Encrypted` 位；7z 头部加密时按文件尾部 AES 编码器标识启发式提示）。`upload_archive_*` 设置不变。
- **小时级长期统计**：新增 `stats_hourly.json`（按小时累计 total/blocked/action/category/host/status，不存明细），
  重启恢复、默认保留 30 天（`SHIELDWAF_STATS_ROLLUP_HOURS`）；`/api/stats` 的 `hourly` 叠加长期桶，响应新增 `rollup` 元信息。
- 依赖：`go.mod` 引入 coraza v3.9.0、coraza-coreruleset v4.25.0、rardecode/v2 v2.4.7、bodgit/sevenzip v1.6.10（及其传递依赖），
  仍为静态编译的单个二进制；Python 插件壳仍零第三方包。
- 测试：`crs_test.go`、`upload_archive_ext_test.go`（RAR 样本测试内构造 + `testdata/archive/*.7z`）、`stats_rollup_test.go`。

### Changed

- 上传压缩包候选判定：文件名识别新增 `.rar` / `.7z`；RAR/7z 解析失败（损坏、未知算法、加密头）时不猜测、不告警。
- 版本号统一为 `2.33.0`：`VERSION`、`go/main.go`、`plugin/shieldwaf/info.json`、README。

### Known limitations

- CRS 只跑请求侧（URI / 头 / 请求体），未做响应阶段；排除只能按规则 ID 整体豁免；偏执级别与阈值全局生效，未做按站点覆盖。
- 7z 加密为启发式判断；分卷 RAR/7z、嵌套压缩包不展开；ZIP 加密位未判定。
- 长期统计只有小时粒度、只存计数；`/api/stats?hours` 上限仍为 720 小时（30 天，与默认保留期一致）。

## Unreleased

- 大屏使用 KWAF v26.4.1 的本地地图素材，支持拖动、自转、国界和全屏；真实热点来自本地 GeoIP，演示弧线明确标注且不写事件。

## 2.32.0

- 宝塔插件安装前校验必需文件、主机架构与核心版本，提供不写入系统的 `install.sh --check`；升级保留已有 systemd 服务配置，安装本身不接管端口或重载 Nginx。
- 防护事件支持按站点、类别、HTTP 状态和时间范围筛选；CSV/JSON 导出复用相同筛选条件，最多导出内存中的最近 5000 条匹配事件。
- 事件历史在重启时恢复上一份轮转日志与当前日志，最近 5000 条仍可在面板查看，事件 ID 接续而非从头计数。
- Sidecar 配置备份同秒创建时不再互相覆盖；恢复只接受当前 vhost 的已登记备份，并在内容校验成功后原子替换配置。禁用 sidecar 时先恢复再清理，恢复失败会中止。

## 2.31.0 - 2027-01-01

### Added

- `GET /api/stats` 新增 `summary` 字段，支持按动作、规则类别、HTTP 状态码和 Host 聚合当前内存事件环中的时间窗口数据。
- 宝塔插件概览页新增“近 24 小时事件分布”，按数量降序展示动作、类别、状态码和站点前 8 项。
- 新增 `docs/EVENT_SUMMARY.md` 并纳入插件包；新增事件汇总纯函数、管理 API 响应和面板 JS 语法测试。

### Changed

- 事件汇总复用现有 `/api/stats?hours=` 时间窗口、管理 token 鉴权和插件 `get_stats` 转发链路，不新增公网端口或未鉴权接口。
- 版本号统一为 `2.31.0`：`go/main.go`、`plugin/shieldwaf/info.json`、`VERSION`、README 构建示例。

### Tests

- `go test -count=3 ./... -run 'TestEventSummary|TestStatsAPIIncludesEventSummary'` 通过。
- 全量 `go test -count=3 ./...`、`scripts/local_check.sh`、Linux amd64 构建、Python/Shell/JS 检查和插件打包结果以 `STATE.md` / `SHA256SUMS-FINAL-2.31.0.txt` 为准。

### Known limitations

- 汇总仅覆盖当前进程内存中的最近 5000 条事件，不做长期历史持久化聚合、跨节点汇总或自定义维度下钻。
- 面板只展示每个维度前 8 项；完整筛选、明细和导出仍使用事件页与 CSV/JSON 导出。
- 未进行生产 nginx reload、插件升级、真实流量灰度或远程备份恢复验证；相关事项保留在最终验收报告和 STATE 醒后清单。

## 2.30.0 - 2027-01-01

### Added

- 新增压缩包上传安全检测最小闭环，规则包括 `UPLOAD-ARCHIVE-PATH-TRAVERSAL`、`UPLOAD-ARCHIVE-DANGEROUS-EXT`、`UPLOAD-ARCHIVE-DOUBLE-EXTENSION`、`UPLOAD-ARCHIVE-ENTRY-LIMIT`、`UPLOAD-ARCHIVE-UNCOMPRESSED-LIMIT`、`UPLOAD-ARCHIVE-RATIO` 和 `UPLOAD-ARCHIVE-SIZE-LIMIT`。
- 支持 ZIP 中央目录元数据、TAR 条目头、GZIP/TAR.GZ/TGZ 流式解压统计；压缩包解析仅在功能启用且识别为候选格式时执行，并设置解析大小、条目数、解压体积和压缩比上限。
- 新增 `upload_archive_enabled`、`upload_archive_path_check`、`upload_archive_ext_check`、`upload_archive_bomb_check`、`upload_archive_max_bytes`、`upload_archive_max_entries`、`upload_archive_max_uncompressed_bytes`、`upload_archive_max_ratio` 设置；面板设置页提供对应入口，管理 API 校验开关和数值范围。
- 压缩包规则复用 multipart 字段级白名单，支持 `file`、`file.filename`、`file.content_type` 和 `file.archive` 字段路径；事件不记录外层文件名、压缩包条目名或文件内容。
- 新增 `docs/ARCHIVE_SECURITY.md` 并纳入插件包；新增 ZIP/TAR/解压炸弹/条目上限/禁用豁免/引擎拦截/管理 API 校验测试。

### Changed

- 上传检测引擎在 multipart 候选压缩包场景使用完整请求体进行本地结构解析；既有文本字段解析、请求体截断、普通上传元数据规则和转发链路保持不变。
- 修复 `TestV21Features` 在响应体关闭后才读取 TLS 指纹的竞态：测试在指纹断言完成前保持响应体打开。
- 版本号统一为 `2.30.0`：`go/main.go`、`plugin/shieldwaf/info.json`、`VERSION`、README 构建示例。

### Tests

- `go test ./... -count=3` 通过；`scripts/local_check.sh` 通过，包含 gofmt、go vet、Go 测试、Python/Shell 检查、Nginx 片段语法、Linux amd64 构建、备份恢复演练和 36-entry 插件打包。
- 插件包为 `shieldwaf-bt-plugin-2.30.0-linux-amd64.zip`；二进制、源码归档和 SHA256 以 `STATE.md` / `SHA256SUMS.txt` 为准。

### Known limitations

- RAR、7z、加密压缩包、分卷压缩包、嵌套压缩包和多段压缩流暂不解析；无法解析的格式不会被自动判定为恶意。
- ZIP 解压体积和压缩比来自中央目录元数据；实际解压内容、压缩包内文件落盘、图片马/文档漏洞和完整沙箱检测仍未覆盖。
- 默认关闭且启用后默认 observe；合法源码包、依赖包、设计资源和高压缩比备份需用真实样本灰度并配置字段豁免。
- 未进行生产 nginx reload、插件升级、真实上传流量灰度、远程备份恢复或服务器授权操作；相关事项保留在 STATE 醒后清单。

## 2.29.0 - 2027-01-01

### Added

- 新增上传文件安全检测最小闭环，规则包括 `UPLOAD-DANGEROUS-EXT`、`UPLOAD-DOUBLE-EXTENSION`、`UPLOAD-PATH-TRAVERSAL`、`UPLOAD-CONTENT-TYPE-RISK`、`UPLOAD-MAGIC-MISMATCH`。
- 新增 `upload_security_enabled`、`upload_security_action`、`upload_security_dangerous_ext`、`upload_security_double_ext`、`upload_security_magic_check`、`upload_security_content_type` 设置；面板设置页提供对应入口。
- multipart 解析结果新增文件 part Content-Type 与前 512 字节魔数前缀；文件名仅作为元信息参与检测，事件不回显文件名或文件内容。
- 支持按 `file`、`file.filename`、`file.content_type` 字段路径配置 multipart 字段豁免，并记录豁免命中。
- 新增 `docs/UPLOAD_SECURITY.md` 并纳入插件包；新增 Go 单元测试、引擎 observe/block 接入测试和管理 API 配置校验测试。

### Changed

- 上传检测与嵌套请求体检测共用现有请求体解析、规则裁决、日志和事件统计链路；默认不改变现有上传请求行为。
- 管理 API 校验上传动作、开关值和扩展名列表格式，非法配置返回 400。
- 版本号统一为 `2.29.0`：`go/main.go`、`plugin/shieldwaf/info.json`、`VERSION`、README 构建示例。

### Tests

- `go test -count=3 ./...`、`scripts/local_check.sh`、Linux amd64 构建、插件打包和 SHA256 归档结果以 `STATE.md` / `SHA256SUMS.txt` 为准。

### Known limitations

- 当前不解析 ZIP/TAR/RAR/7z 等压缩包内部条目，也不检测压缩包解压炸弹；完整压缩包安全解析需单独评估资源限制和流式解析。
- 魔数表仅覆盖常见图片、PDF、ZIP、RAR、7z 和 ELF；空 Content-Type 或 `application/octet-stream` 不做类型不一致判定。
- 未进行生产 nginx reload、插件升级、真实上传流量灰度或远程备份恢复验证；相关事项保留在 STATE 醒后清单。

## 2.28.0 - 2027-01-01

### Added

- 新增独立字段级请求体攻击检测层，覆盖 JSON 嵌套对象/数组、form 与 multipart 普通文本字段的 SQL/XSS/命令注入/目录穿越高置信特征。
- 新增 `body_attack_scan_enabled`、`body_attack_action`、`body_attack_content_types`、`body_attack_include_fields`、`body_attack_exclude_fields` 设置；面板设置页提供开关、动作、类型和字段路径配置。
- 字段命中事件只记录字段路径、规则 ID、规则名与动作，不记录原始请求值；字段级白名单、规则白名单和 `whitelist_hits.json` 统计继续复用。
- 新增 `docs/BODY_ATTACK_SCAN.md` 并纳入插件包；`scripts/build_plugin.py` 同步打包。
- 新增 Go 单元与管理 API 测试，覆盖嵌套数组路径、引号型布尔注入、自然语言误报边界、字段前缀边界、Content-Type 过滤、字段豁免计数、multipart 文本/文件内容区分、observe/block 引擎接入和设置校验。

### Changed

- `parseBodyFieldEntries` 从字段 map 解析中抽出，保留 multipart 文件名元信息；既有 `parseBodyFields`、字段豁免和认证响应体解析行为保持兼容。
- 版本号统一为 `2.28.0`：`go/main.go`、`plugin/shieldwaf/info.json`、`VERSION`、README 构建示例。
- 管理 API 对 `body_attack_action`、Content-Type 和字段路径格式进行校验；非法配置返回 400。

### Tests

- `go test -count=3 ./...` 通过。
- `scripts/local_check.sh` 全量校验、Linux amd64 构建、插件打包和 SHA256 归档结果以 `STATE.md` / `SHA256SUMS.txt` 为准。

### Known limitations

- 本版本是高置信启发式检测，不是完整注入语法解析器；默认关闭且启用后先 observe，需用真实业务字段和事件样本调优 include/exclude 与字段豁免。
- multipart 文件二进制内容不按文本扫描；文件名仍由元信息和既有原始请求体/上传文件名规则覆盖。
- 尚未进行生产 nginx reload、插件升级、真实流量灰度或远程备份恢复验证；相关事项保留在 STATE 醒后清单。

## 2.27.0 - 2027-01-01

### Added

- 新增 `POST /api/api-rate/preview` 管理接口和 `Server.PreviewAPIRateRule`，支持方法、路径、响应状态码、`request/response` 统计模式、可选临时 `rules_json` 试算。
- 试算结果返回命中规则、最终路径模板维度、计数键模板、阈值/窗口/封禁时长、结构化总开关和实际执行状态；全局开关关闭时仍可预览命中关系，但明确提示不会执行。
- 插件“演练”页新增 API 配额试算入口，复用当前方法和 URL，支持 response 模式状态码输入；新增 Python 转发测试。
- 新增 `docs/API_RATE_LIMIT.md` 的只读试算说明、请求示例和本地验证命令；`scripts/local_check.sh` 接入 Python 试算测试与内联 JS `node --check`。
- 新增 Go 单元/管理 API 测试，覆盖最长前缀、数字路径模板、query 忽略、response 状态过滤、全局开关、非法参数、非法规则和未命中原因。

### Changed

- 版本号统一为 `2.27.0`：`go/main.go`、`plugin/shieldwaf/info.json`、`VERSION`、README 构建示例。
- 抽取 `chooseAPIRateRule` 纯函数供运行时选路和试算复用；正常请求计数、规则优先级、封禁和持久化语义未改变。
- `okJSON` 支持结构体响应序列化，同时兼容既有 `map[string]any` 调用。

### Tests

- `scripts/local_check.sh` 通过：gofmt、go vet、`go test -count=1 ./...`、Python 编译/测试、内联 JS 检查、Shell 语法、Linux amd64 构建、备份恢复演练和插件打包。
- `go test -count=3 ./...` 通过。
- 插件包为 33 entries，SHA256 与产物路径以 `STATE.md` / `SHA256SUMS.txt` 为准。

### Known limitations

- 试算只做单次规则选择与维度预览，不模拟累计请求数、滑动窗口、封禁剩余时间或多规则计数竞争。
- 面板仍以 JSON 文本编辑结构化规则，尚未提供逐条表格增删、拖拽排序和阈值累计回放。
- 试算使用当前已保存的路径模板配置；临时 `rules_json` 不会保存，也不会校验真实流量峰值或业务接口兼容性。

## 2.26.0 - 2027-01-01

### Added

- 新增 `backup-create` / `backup-restore` CLI：使用 PBKDF2-SHA256 派生 AES-256-GCM 密钥，将 `data-dir` 普通文件打包为加密 gzip/tar；备份与恢复文件权限按敏感文件加固。
- 恢复器拒绝绝对路径、`..` 穿越、符号链接和特殊 tar 条目；默认不覆盖已有文件，`--force` 才覆盖同名文件。
- 新增 `backup-export-masked`：导出可分享的脱敏配置清单，不包含 `token`、`secret.key` 文件内容，密钥类设置整体掩码，其他值执行 URL userinfo 与日志敏感模式脱敏。
- 新增 `scripts/backup_restore_drill.sh` 和 `docs/BACKUP_RECOVERY.md`，使用临时合成数据验证加密、恢复、权限和脱敏导出。
- 新增 Go 测试覆盖加密备份往返、错误口令、路径穿越、脱敏导出和 CLI 子命令。

### Changed

- 版本号统一为 `2.26.0`：`go/main.go`、`plugin/shieldwaf/info.json`、`VERSION`、README 构建示例。
- 插件打包清单加入 `BACKUP_RECOVERY.md`；`scripts/local_check.sh` 在 Linux 构建后自动执行本地恢复演练。
- `SECRET_DATA_PROTECTION.md` 增加加密备份与脱敏导出入口说明。

### Tests

- `go test -count=1 ./... -run 'TestEncryptedBackup|TestSafeBackupTarget|TestMaskedConfigExport|TestBackupCLICommands'` 通过。
- 完整 `scripts/local_check.sh`、gofmt、go vet、Python/Shell 检查、Linux amd64 构建、备份演练和插件打包结果以 STATE/SHA256SUMS 为准。

### Known limitations

- 加密备份口令丢失后无法恢复；口令不写入代码、日志或 STATE。
- 脱敏导出仅用于诊断，不能恢复联邦令牌、管理 token、运行状态或完整审计日志。
- 尚未验证真实宝塔数据目录属主、systemd 停止窗口、远程传输、对象存储加密和生产备份恢复；这些需醒后授权。

## 2.25.0 - 2027-01-01

### Added

- 新增 `testdata/regression/attack_matrix.json` 与 `go/attack_matrix_test.go`，以数据驱动方式执行 18 个本地攻击/误拦边界用例。
- 攻击矩阵覆盖编码 SQL 注入、UNION SELECT、XSS 事件属性、命令拼接、编码目录穿越、恶意上传文件名、`.env` 探测、sqlmap UA 和 Log4j/JNDI 请求头。
- 合法边界矩阵覆盖数字 API ID、技术文本中的 `select` 单词、富文本标签、普通分类字段、PDF 上传和日期分目录静态资源。
- 新增 API 异常响应阈值边界测试：第 2 次异常不提前封禁，达到阈值后封禁；补充短 Bearer 占位文本和业务 requestId 不触发凭据扫描的误报断言。
- 新增 `docs/ATTACK_MATRIX.md`，说明矩阵字段、执行命令、维护规则和当前限制；插件包随附矩阵 JSON 与文档。

### Changed

- 版本号统一为 `2.25.0`：`go/main.go`、`plugin/shieldwaf/info.json`、`VERSION`、README 构建示例。
- 插件打包清单加入攻击矩阵 JSON 和 `ATTACK_MATRIX.md`。

### Tests

- `go test -count=3 ./... -run 'TestAttackSimulationBoundaryMatrix|TestAttackMatrixAPIAutomationAndSecretBoundary'` 通过。
- 完整 `scripts/local_check.sh`、gofmt、go vet、Python/Shell/JS 检查、Linux amd64 构建和插件打包结果以 STATE/SHA256SUMS 为准。

### Known limitations

- 矩阵是最小特征请求集合，不替代真实业务样本、完整渗透测试或生产灰度。
- 当前 JSON/form body 中的 SQL/XSS 检测覆盖有限；上传文件二进制、魔数、图片马、压缩包和真实解析安全仍需后续版本。
- 未进行远程连接、部署、生产重启、证书/密钥操作或 reload。

## 2.24.0 - 2027-01-01

### Added

- 新增 `secret_scan_site_rules` 结构化配置，支持按 Host 首条匹配覆盖凭据扫描策略；规则字段包括 `id/name/enabled/hosts/host/action/types/limit`。
- 未填写的 `action/types/limit` 继承全局配置；`enabled=false` 可对匹配 Host 关闭扫描；站点规则可覆盖全局 Host 范围，未命中站点规则时回退全局范围。
- 插件设置页新增“凭据扫描 Host 策略 JSON”文本框与示例占位内容；Python 插件转发测试覆盖该字段。
- `docs/SECRET_DATA_PROTECTION.md` 增加每 Host 策略 JSON 示例、匹配顺序、继承关系、校验规则和灰度说明。

### Changed

- 版本号统一为 `2.24.0`：`go/main.go`、`plugin/shieldwaf/info.json`、`VERSION`、README 构建示例。
- 管理 API 保存前规范化并校验站点规则：最多 12 条、8192 字节、ID 唯一且格式合法、Host/action/type/limit 合法；显式空 `types` 返回 400，非法配置不覆盖旧值。
- 响应钩子按请求 Host 解析最终策略和扫描上限；事件 `detail` 与审计增加安全的 `policy=<规则ID|global|...>` 来源字段，仍不记录凭据原文。
- 规则解析结果按原始 JSON 缓存，避免每个响应重复解析；旧 `secret_scan_hosts`、全局动作、类型和上限保持兼容。

### Tests

- 新增规则数组/逗号字符串/单 Host 别名、缺省 ID、重复 ID、非法 action/type/limit/Host、空 Host、显式空 types 测试。
- 新增首条匹配、禁用关闭、字段继承、全局 Host 范围回退、全局总开关不可被站点规则绕过、站点 redact/observe/skip/limit 和管理 API 400 不覆盖测试。
- 完整 `scripts/local_check.sh`、`go test -count=3 ./...`、`gofmt`、`go vet`、Python/Shell/JS 检查、Linux amd64 构建和插件打包结果以 STATE/SHA256SUMS 为准。

### Known limitations

- 站点规则仍是 JSON 文本编辑，尚未提供可视化规则表格、拖拽排序或逐条试算；规则顺序即优先级，当前需人工保持首条匹配语义。
- 全局总开关关闭时站点规则不会单独启用；这是有意的安全边界，避免配置意外绕过全局停用。
- 正则和凭据模式仍可能误报公开示例、前端公钥、演示 JWT、第三方 SDK 标识或合法长会话字段；上线前必须用真实响应灰度核对。
- 未进行远程连接、部署、生产重启、证书/密钥操作或 reload；真实 nginx/插件升级/备份恢复需醒后另行确认。

## 2.23.0 - 2027-01-01

### Added

- 新增响应凭据/私钥泄露扫描：`secret_scan_enabled`、`secret_scan_action`、`secret_scan_types`、`secret_scan_limit`、`secret_scan_hosts`。
- 支持 AWS Access Key、AWS Secret Key 赋值、GitHub Token、JWT、Bearer Token、PEM 私钥块；可选通用长密钥赋值规则默认不启用。
- 动作支持 `observe`、`redact`、`block`；`redact` 仅替换命中凭据值并同步更新响应 `Content-Length`，保留 JSON/HTML 结构与非敏感文本。
- 支持全局开关和逗号分隔 Host 范围，精确域名与 `*.example.com` 子域名后缀匹配；压缩、非文本、未知长度和超上限响应跳过。
- 命中写入 `RESP-SECRET-LEAK` 事件和 `response.secret_scan` 审计；事件详情只含类型与动作，不保存凭据原文。
- 插件设置页新增凭据扫描开关、动作、类型、上限和 Host 范围字段；新增 Python 设置转发测试。
- `docs/SECRET_DATA_PROTECTION.md` 增加响应凭据扫描的配置、脱敏、跳过条件、误报灰度和醒后确认说明。

### Changed

- 版本号统一为 `2.23.0`：`go/main.go`、`plugin/shieldwaf/info.json`、`VERSION`、README 构建示例。
- 管理 API 校验动作枚举、类型别名/白名单、扫描上限和 Host 格式；非法值返回 400 且不覆盖旧配置。
- 凭据扫描与既有身份证/银行卡/手机号响应扫描共用一次响应体缓冲，避免重复读取上游响应。

### Tests

- 新增 AWS/GitHub/JWT/Bearer/PEM 命中、JSON 脱敏后可解析、占位符/短 token/普通文本误报、可选通用赋值、Host 范围、observe/redact/block、压缩/非文本/超长跳过、管理 API 非法配置和 Python 插件转发测试。
- 完整 `scripts/local_check.sh`、`go test -count=3 ./...`、`gofmt`、`go vet`、Python/Shell/JS 检查、Linux amd64 构建和插件打包结果以 STATE/SHA256SUMS 为准。

### Known limitations

- 当前站点范围是全局配置加 Host 包含/子域列表，尚未提供每个 Host 独立 action/types 的结构化覆盖和面板规则表格。
- 正则只覆盖高置信凭据形态；前端公钥、文档示例 token、第三方 SDK 标识、合法长会话字段和业务字段仍可能误报，上线前必须用真实响应灰度核对。
- `redact` 是响应体文本替换，不保证修复已签发凭据的有效性；若真实凭据已泄露，仍需在业务侧轮换。
- 未进行远程连接、部署、生产重启、证书/密钥操作或 reload；真实 nginx/插件升级/备份恢复需醒后另行确认。

## 2.22.0 - 2027-01-01

### Added

- 新增 `api_path_custom_rules` 配置，支持 `id/name/enabled/pattern/template` 规则；正则对去除 query 后的完整路径大小写不敏感匹配，`template` 支持 `$1` 等正则捕获组替换。
- 自定义规则按数组顺序首次命中，未命中时继续执行原有数字段、UUID 内置归一化；`api_path_normalize=off` 时不执行任何聚合。
- 自定义模板接入 API 配额（旧前缀配额与结构化多规则）、API 异常枚举、行为序列、登录失败关联和 TopPaths 统计聚合；原始 path/query、事件详情、精确规则、前缀选路、白名单、豁免、代理转发和回源 URL 均不变。
- 插件设置页新增“自定义路径参数模板 JSON”编辑框；`GET /api/settings` 可读取该配置，保存时由管理 API 统一校验并规范化。
- 新增 `docs/PATH_TEMPLATE.md` 自定义规则示例、匹配顺序、边界、隐私和灰度说明；本地检查新增插件设置转发测试。

### Changed

- 版本号统一为 `2.22.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。
- 管理 API 校验 JSON 数组、最多 12 条、4 KiB 上限、规则 ID 格式/唯一性、正则可编译性、template 非空和长度；非法配置返回 400 且不覆盖旧配置。
- 路径模板规则使用进程内按原始 JSON 缓存的解析结果，避免每次请求重复编译；配置保存后下一次读取自动刷新。

### Tests

- 新增 slug、带前缀 ID、捕获组替换、规则顺序/禁用、query 剥离、off 关闭、缺省 ID/启用状态、非法 JSON/正则/重复 ID/空 template 测试。
- 新增不同 slug 共享 API 配额的端到端计数测试、管理 API 非法配置不覆盖旧值测试，以及插件 Python 设置转发测试。
- `gofmt`、`go vet`、`go test -count=3 ./...`、Python 测试、Shell 语法检查和内联 JS `node --check` 均通过。

### Known limitations

- 正则锚定去除 query 后的完整路径；真实路由中的版本段、前缀、token、base64 资源 ID 和多资源层级需先用样本验证，避免把语义不同的接口合并到同一配额/序列桶。
- 自定义模板只影响聚合维度，不改变实际转发路径，也不提供路径参数语义识别、参数类型推断或正则命名捕获的额外校验。
- 未进行远程连接、部署、生产重启、证书/密钥操作或 reload；生产规则需灰度观察并核对真实路由样本。

## 2.21.0 - 2027-01-01

### Added

- 新增登录响应体业务失败识别：`auth_seq_body_enabled`、`auth_seq_body_statuses`、`auth_seq_body_limit`、`auth_seq_body_rules`；默认关闭，规则数组为空，建议先 observe 灰度。
- 响应体规则支持路径段边界、HTTP 状态码范围、JSON 点号字段与标量值、原始响应体关键字、大小写不敏感正则，以及 `any/all` 组合匹配；规则可按 `id/name/enabled` 配置。
- 响应体仅在登录端点、文本/JSON 类型、无压缩编码、`Content-Length` 已知且不超过配置上限时缓冲；读取后恢复原始 body 和 Content-Length，不修改转发响应。
- 命中响应体规则后复用 `AUTH_FAIL_SEQ` 失败计数、登录后敏感操作关联、观察/拦截/封禁、防抖落盘、重启恢复、过期清理和重置流程；事件与状态仅记录 `body:<规则ID>:<命中类型>` 信号，不保存响应体原文。
- `GET /api/behavior-seq/state` 增加 `auth_body_enabled`、`auth_body_rule_count`；插件设置页增加响应体开关、状态码、缓冲上限和规则 JSON 编辑框。
- `docs/AUTH_SEQUENCE.md` 增加响应体规则 JSON 示例、字段路径、匹配语义、缓冲限制、隐私和灰度说明。

### Changed

- 版本号统一为 `2.21.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。
- 管理 API 校验规则 JSON 数组、规则 ID 格式与唯一性、路径/状态码/大小限制、正则可编译性、至少一个匹配条件和 `any/all`；非法配置返回 400 且不覆盖旧配置。
- `behavior_seq_state.json` 的登录失败桶增加可选 `last_auth_match` 字段；旧状态文件缺少该字段时按空值兼容加载。
- 响应体识别与既有 HTTP 状态码失败识别取“或”关系；状态码命中仍按原逻辑计数，响应体规则只在响应体缓冲成功时参与。

### Tests

- 新增规则规范化、JSON 数字/字符串业务码、关键字、正则、`all` 组合、路径段边界、状态范围、响应钩子缓冲恢复、响应体失败计数、事件详情、重置、持久化和管理 API 校验测试。
- 原有 `AUTH_FAIL_SEQ`、行为序列、API 配额、脱敏和插件打包测试继续保留。

### Known limitations

- 不解析压缩响应、超大流式响应、非 JSON 结构化错误、加密响应或需要额外请求才能确定的业务错误；真实字段路径、错误文案和状态码必须按业务响应核对。
- 响应体规则默认关闭，且登录关联主功能仍默认 observe；启用 block 前需用真实失败样本和正常输错密码样本灰度。
- 未进行远程连接、部署、生产重启、证书/密钥操作或 reload。

## 2.20.0 - 2027-01-01

### Added

- 新增 `AUTH_FAIL_SEQ` / `auth_sequence` 关联检测：源站对登录端点返回可配置失败状态码后，在窗口内访问账号、密码、令牌、设置或管理后台等敏感操作路径时，可观察、拦截或自动封禁。
- 新增 `auth_seq_enabled`、`auth_seq_action`、`auth_seq_scope`、`auth_seq_window`、`auth_seq_fail_threshold`、`auth_seq_fail_statuses`、`auth_seq_sensitive_paths`、`auth_seq_ban_enabled`、`auth_seq_ban_minutes`、`auth_seq_session_cookie`、`auth_seq_account_fields` 配置。
- 登录请求中的常见 JSON/form/multipart 账号字段仅提取为截断 SHA-256 摘要，用于事件归因和状态保存；明文账号、密码、token 与 Authorization 不写入状态文件。
- 关联状态复用 `behavior_seq_state.json` 的原子写、2 秒防抖、停止前落盘、重启恢复、过期清理和重置机制；登录失败窗口与行为路径窗口独立过期，互不清除。
- `GET /api/behavior-seq/state` 增加登录失败主体、命中主体、失败次数、阈值、窗口、动作和开关统计；`POST /api/behavior-seq/reset` 同时清空两类序列状态并记录审计。
- 插件设置页增加登录失败关联检测字段，原“清空序列检测状态”按钮更新为“清空序列/登录关联状态”。
- 新增 `docs/AUTH_SEQUENCE.md`，说明匹配方式、状态码局限、账号摘要隐私、灰度观察、备份恢复和醒后真实业务核验项。

### Changed

- 版本号统一为 `2.20.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。
- 登录失败识别位于源站响应钩子，只统计真实上游状态码；请求阶段的登录爆破、行为序列、API 配额和规则引擎仍保持独立计数与执行顺序。
- 敏感操作路径按路径段边界匹配，并复用路径参数模板归一化；原始 path/query、事件详情、代理转发和既有精确路径规则不变。
- 管理 API 校验动作、主体范围、会话 Cookie 名、非负数值和 100–599 状态码列表；非法配置不覆盖旧设置。

### Tests

- 新增未达阈值放行、阈值后拦截、观察模式放行、非敏感路径忽略、过期窗口重置、重启恢复、明文账号不落盘、账号字段摘要和重置持久化测试。
- 扩展管理 API 测试，覆盖登录关联配置保存、非法动作、非法状态码和会话 Cookie 校验。
- `gofmt`、`go vet`、`go test -count=1 ./...` 由 `scripts/local_check.sh` 统一执行。

### Known limitations

- 当前只识别 HTTP 状态码形式的登录失败；HTTP 200 但响应体包含“密码错误/验证码错误”等业务失败码的站点，需要后续增加响应体特征解析。
- 账号摘要仅用于归因，不证明请求者是账号所有者；共享 NAT、同一会话、统一登录跳转和运维跳板仍需灰度核对。
- 关联主体支持 IP 或可选会话，不提供跨设备、跨会话的真实账号级聚合；多实例共享状态和集群聚合未实现。
- 默认关闭且默认观察；生产启用前需核对真实登录失败状态码、敏感 API 路由、会话 Cookie、正常输错密码后的账户页访问和移动端令牌刷新。
- 未进行远程连接、部署、生产重启、证书/密钥操作或 reload。

## 2.19.0 - 2027-01-01

### Added

- 新增 `data/behavior_seq_state.json` 持久化敏感路径序列检测窗口，保存内部主体键、路径模板、窗口起点、命中状态和最近事件 ID。
- 序列状态采用 2 秒防抖落盘、临时文件原子替换和进程停止前最后保存；启动时恢复仍在当前窗口内的桶，过期或损坏状态不会阻断启动。
- 管理 API 或插件按钮执行序列重置时，除清空内存外还会写入空状态，避免重启后恢复已重置计数。
- `config-check` 增加 `behavior_seq_state.json` 文件权限检查；`docs/BEHAVIOR_SEQ.md` 增加备份、恢复、隐私和过期清理说明。

### Changed

- 版本号统一为 `2.19.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。
- 状态文件不保存原始会话 Cookie，只保存既有 SHA-256 摘要生成的内部主体键；事件详情仍按原有脱敏规则处理。
- 序列检测的请求位置、路径匹配、模板归一化、观察/拦截/封禁语义和 API 响应保持不变。

### Tests

- 新增序列状态保存、重启恢复、重启后继续拦截、过期窗口不恢复、重置后重启仍为空的测试。
- 原有 2.18.0 序列检测、管理 API、会话隔离和归一化测试继续通过。
- `gofmt`、`go vet`、`go test -count=1 ./...` 由 `scripts/local_check.sh` 统一执行。

### Known limitations

- 持久化的是当前固定窗口状态；窗口过期后不会保留历史计数，也不提供长期行为基线或账号级登录失败序列。
- 状态文件只覆盖序列窗口，不替代 `bans.json`、`rate_state.json`、事件、审计和密钥文件备份。
- 未进行远程连接、部署、生产重启、证书/密钥操作或 reload。

## 2.18.0 - 2027-01-01

### Added

- 新增请求阶段的敏感路径访问序列检测：同一 IP 或可选会话在窗口内访问不同敏感路径模板达到阈值时，可仅观察、拦截或自动封禁。
- 新增 `behavior_seq_enabled`、`behavior_seq_action`、`behavior_seq_scope`、`behavior_seq_window`、`behavior_seq_threshold`、`behavior_seq_paths`、`behavior_seq_ban_enabled`、`behavior_seq_ban_minutes`、`behavior_seq_session_cookie` 配置。
- 敏感路径按路径段边界匹配，默认覆盖 `/admin`、`/login`、`/login.php`、`/wp-admin`、`/wp-login.php`、`/phpmyadmin`、`/backup`、`/.env`、`/config` 等入口；路径参数可复用 `api_path_normalize` 聚合为模板。
- 支持 `ip` 与 `ip_session` 两种主体维度；会话 Cookie 值只生成 SHA-256 摘要用于内部计数键，不写入事件详情或状态接口。
- 新增 `BEHAVIOR_SEQ` / `behavior_seq` 事件，记录窗口、不同路径模板数和前 3 个样本；拦截模式复用统一封禁与 403 输出。
- 新增 `GET /api/behavior-seq/state` 与 `POST /api/behavior-seq/reset`；插件设置页增加序列检测字段和“清空序列检测状态”按钮，Python 插件层增加 `reset_behavior_seq` action。
- 新增 `docs/BEHAVIOR_SEQ.md`，说明匹配边界、会话隐私、灰度观察、API 和已知限制。

### Changed

- 版本号统一为 `2.18.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。
- 序列检测位于 API 独立配额之后、登录爆破和规则引擎之前；被前置层拦截的请求不会进入序列计数。
- 序列检测只统计请求路径发散，不与 API 异常响应状态码、API 配额或登录爆破计数混用；原始 path/query、规则匹配、豁免和代理转发保持不变。
- 管理 API 保存时校验动作、主体范围、会话 Cookie 名和非负数值；非法配置返回 400 且不覆盖旧配置。

### Tests

- 新增不同敏感路径触发、重复同路径不触发、非敏感路径忽略、数字路径段归一化、观察模式不拦截但写事件、会话隔离、重置/状态统计测试。
- 新增管理 API 重置、合法设置保存、非法动作/会话名/数值拒绝测试。
- `gofmt`、`go vet`、`go test -count=1 ./...` 由 `scripts/local_check.sh` 统一执行。

### Known limitations

- 当前序列窗口为进程内首条记录起算的固定窗口，重启后未持久化的序列计数会清空；封禁状态仍沿用既有持久化机制。
- `/login` 不会自动匹配 `/login.php`，`.env` 前缀也不会自动覆盖 `/.env.production`；需要按实际站点补全路径列表。
- 暂不支持账号密码错误序列、登录后敏感操作序列、请求体字段序列或正则/后缀匹配；这些可作为后续账号级行为检测增量。
- 未进行远程连接、部署、生产重启、证书/密钥操作或 reload。

## 2.17.0 - 2027-01-01

### Added

- 新增结构化多规则 API 配额：`api_rate_rules_enabled` 与 `api_rate_rules` JSON 数组，最多 32 条规则。
- 每条规则支持独立 ID/名称/启用状态、路径前缀、HTTP 方法、`prefix/path/template` 维度、请求或响应统计模式、状态码、阈值、窗口和封禁时长。
- 多规则重叠时按最长匹配前缀选择唯一规则，使用 `api-rate-rule|<rule-id>|<dimension>|<ip>|<host>` 独立计数，避免同一请求被多条规则重复累计。
- 结构化规则未命中时回退到 2.14 的旧单条 `api_rate_*` 配置；命中结构化规则的请求不再进入旧规则计数。
- 管理 API 保存规则时执行 JSON 解析、ID 唯一性/格式、路径段、HTTP 方法、状态码、阈值、窗口和封禁时长校验，并自动补 ID、默认值、规范化路径和默认封禁时长；校验失败保留旧配置。
- 插件设置页新增“多规则 API 配额列表”开关和 JSON 文本编辑框；保存失败时显示后端校验错误。
- 更新 `docs/API_RATE_LIMIT.md`，补充 JSON Schema、示例、优先级、回退语义、事件详情和当前面板限制。

### Changed

- 版本号统一为 `2.17.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。
- API 配额事件继续使用 `API_RATE` / `api_rate`，事件详情新增规则 ID 与名称；原始请求路径、query、规则匹配和代理转发保持不变。
- 规则配置缓存按 settings 原文失效，管理 API 保存后下一次请求自动加载，无需重启。

### Tests

- 新增规则默认值、路径尾部斜杠/方法大写/非法 JSON/重复 ID/非法路径/方法/状态码/负数阈值测试。
- 新增长度前缀优先、模板路径聚合、规则间独立配额、HTTP 方法过滤、响应状态过滤和未命中回退旧单规则测试。
- 新增管理 API 合法数组/JSON 字符串保存、规范化持久化、非法规则返回 400 且不覆盖旧配置测试。
- `gofmt`、`go vet`、`go test -count=1 ./...` 由 `scripts/local_check.sh` 统一执行。

### Known limitations

- 面板当前提供 JSON 文本编辑和后端校验，尚未提供逐条增删、拖拽排序、规则启停开关和“试算命中”表格编辑器。
- 结构化规则启用后，命中列表的请求不会再进入旧单规则；若要让所有请求只走新列表，需要收敛旧 `api_rate_paths` 或等待后续显式“关闭旧规则”开关。
- 多实例部署时各节点仍使用本地限流窗口；共享 Redis/集中式配额未在本版本实现。
- 未进行远程连接、部署、生产重启、证书/密钥操作或 reload。

## 2.16.0 - 2027-01-01

### Added

- 新增 settings 敏感字段本地 AES-256-GCM 加密：`federation_token` 首次启动自动迁移为 `enc:v1:` 密文，密钥写入 `data/secret.key`（`0600`），运行时内存仍保留明文供联邦功能使用。
- 新增管理 API 敏感字段保护：`GET /api/settings` 对联邦令牌返回 `********`，联邦节点 URL 中的 userinfo/查询凭据自动脱敏；面板密码框、自动完成关闭、留空保持原值和显式清除标记。
- 新增事件与审计脱敏：覆盖 URL query、Bearer/Authorization、常见 token/password/secret/api key 键值、手机号、身份证号、Luhn 银行卡号和 URL userinfo；CSV 下载、新增 JSON 事件导出、事件 API、审计 API、面板和 CLI 读取结果均经过脱敏。
- 新增 `docs/SECRET_DATA_PROTECTION.md`，说明密钥文件权限、一次性迁移、备份恢复、历史日志限制、config-check 和醒后确认项。
- `config-check` 增加 `secret.key` 权限、密文缺少密钥、明文联邦令牌迁移提示。
- 设置保存审计只记录变更键名，不记录令牌或密钥值。

### Changed

- 版本号统一为 `2.16.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。
- 脱敏发生在事件写入与读取/导出层；规则引擎、限流、API 配额、异常检测、代理转发和原始请求判断仍使用未改写请求。
- 面板回显的掩码或留空值不会覆盖真实联邦令牌；只有输入新值或显式提交 `__CLEAR_SECRET__` 才会更新/清空。
- 联邦节点 URL 的脱敏回显在未修改时不会写回，避免把 `[REDACTED]` 占位符保存为节点地址。

### Tests

- 新增 AES-GCM 加解密、旧明文一次性迁移、重启解密、密文幂等、密钥权限、错误密钥不崩溃测试。
- 新增管理设置 API 掩码、掩码/空值不覆盖、显式清除、联邦 URL userinfo 脱敏与回显保护测试。
- 新增事件 query/UA/detail、CSV/JSON 导出和审计读取脱敏测试。
- 修复 App 停止时后台循环未等待退出的测试临时目录清理竞态，`Stop()` 现在等待证书、规则包和限流持久化循环结束。
- `gofmt`、`go vet`、`go test -count=1 ./...` 由 `scripts/local_check.sh` 统一执行。

### Known limitations

- 已落盘的历史 `events.jsonl`、`audit.jsonl` 和旧导出文件不会被自动重写；读取和新写入会脱敏，磁盘历史清理/轮转需在真实环境授权后处理。
- 当前统一静态加密键集合为 `federation_token`；未来新增 Webhook、数据库、对象存储等密钥时需扩展敏感键清单。
- 备份必须同时包含 `settings.json` 与 `secret.key`；密钥丢失后联邦令牌无法解密，需重新填写。
- 未进行远程连接、部署、生产重启、证书/密钥操作或 reload。

## 2.15.0 - 2027-01-01

### Added

- 新增路径模板归一化：默认将纯数字路径段聚合为 `{id}`，可选 `numeric_uuid` 同时聚合标准 UUID；query 不参与模板计算。
- API 独立配额新增 `template` 维度，可将 `/api/users/123` 与 `/api/users/456` 聚合到 `/api/users/{id}` 计数；`prefix` 与精确 `path` 行为保持不变。
- API 异常枚举检测新增 `api_abuse_path_scope=off/template/path`，默认仍按 IP+Host 聚合；启用后可按模板或实际路径统计。
- 新增 `/api/path-stats` 统计接口，支持 `normalize=numeric/numeric_uuid/off`，返回路径组、事件数和拦截动作数。
- 插件设置页新增路径归一化、API 异常路径维度，并为 API 配额维度增加 `template`。
- 新增 `docs/PATH_TEMPLATE.md`，更新 `API_RATE_LIMIT.md`、`API_ABUSE.md` 和验收文档。

### Changed

- 版本号统一为 `2.15.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。
- 原始事件继续保存完整 `path`（含 query），规则匹配、白名单、豁免、代理转发和事件详情均不使用归一化后的路径改写请求。
- 统计聚合只作用于管理 API 返回结果，不回写或删除 `events.jsonl`。

### Tests

- 新增数字/UUID/query/关闭归一化测试。
- 新增模板配额共享、精确路径不聚合、异常检测模板分组测试。
- 新增路径统计聚合与原始事件保留测试。
- `gofmt`、`go vet`、`go test -count=1 ./...` 由 `scripts/local_check.sh` 统一执行。

### Known limitations

- 当前仅识别纯数字段和标准 UUID；`usr_123`、长十六进制 token、base64 资源 ID 等不会自动聚合。
- 多个数字段均显示为 `{id}`，暂不支持自定义正则、命名参数或路由模板声明。
- 路径统计接口最多返回前 50 个聚合组；历史明细仍可通过事件接口和 CSV 导出查询。
- 未进行远程连接、部署、生产重启或 reload。

## 2.14.0 - 2027-01-01

### Added

- 新增 API 路径级独立配额：支持路径段边界匹配、最长前缀维度、实际路径维度、HTTP 方法过滤、请求阶段和响应状态码阶段。
- 请求模式可按阈值返回 `429`，并可配置封禁时长；封禁时长为 `0` 时只限流不写封禁。
- 响应模式可统计 `401/403/404/429` 等源站状态码，达到阈值后封禁后续请求。
- 新增 `api_rate_*` 配置项和插件设置页入口；窗口复用 `rate_state.json` 持久化。
- 新增 `docs/API_RATE_LIMIT.md`，说明前缀/路径维度、与全局 CC 的独立计数关系、调参建议和限制。

### Changed

- 版本号统一为 `2.14.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。
- 解封时的限流键清理扩展为按 IP 段匹配，可清除 `api-rate|<dimension>|<ip>|<host>` 等多段键。
- API 配额事件使用 `API_RATE` 规则 ID 和 `api_rate` 类别，便于事件页区分全局 CC 与路径配额。

### Tests

- 新增前缀共享配额、路径独立配额、方法过滤、路径段边界、响应状态码模式、零封禁时长只限流等测试。
- `gofmt`、`go vet`、`go test -count=1 ./...` 由 `scripts/local_check.sh` 统一执行。

### Known limitations

- 当前为单条全局 API 配额规则，尚不支持多个前缀分别配置不同阈值/方法/状态码/封禁时长。
- `path` 模式不模板化路径参数；`/users/1` 与 `/users/2` 会按不同路径计数。
- 响应阶段无法撤销已返回响应，只能限制后续请求。
- 多实例部署配额不共享；默认关闭，需先观察业务调用模式再开启。
- 未进行远程连接、部署、生产重启或 reload。

## 2.13.0 - 2027-01-01

### Added

- 新增 API 异常响应检测：仅统计通过 WAF 并到达源站的请求，按 `IP+Host` 统计 API 前缀下的 `401/403/404`。
- 默认 60 秒内达到 100 次异常响应后自动封禁 10 分钟；支持 `api_abuse_enabled`、`api_abuse_ban_enabled`、阈值、窗口、封禁时长、路径前缀和状态码配置。
- 关闭自动封禁时进入观察模式，写入 `APIABUSE/observe` 事件，便于先采样调参。
- 面板设置页新增 API 异常检测开关、阈值、窗口、封禁时长、路径和状态码字段。
- 新增 `docs/API_ABUSE.md`，说明检测口径、路径段边界、调参建议和当前限制。

### Changed

- 版本号统一为 `2.13.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。
- 响应处理钩子在敏感信息扫描前执行 API 异常统计；WAF 自身拦截请求不会计入源站异常响应。

### Tests

- 新增阈值触发封禁、非 API/正常状态不误封、观察模式不封禁、路径前缀段边界匹配测试。
- `gofmt`、`go vet`、`go test -count=1 ./...` 由 `scripts/local_check.sh` 统一执行。

### Known limitations

- 当前不区分具体 API 路径、方法、用户或令牌，也不识别低速分布式枚举和请求序列异常。
- 检测发生在源站响应之后，只能拦截阈值触发后的后续请求。
- 多实例部署时计数不共享；生产默认阈值和状态码集合仍需按真实业务采样校准。
- 未进行远程连接、部署、生产重启或 reload。

## 2.12.0 - 2027-01-01

### Added

- 新增 `rate_state.json` 持久化 CC 令牌桶、CC 超限滑动窗口和登录爆破窗口；状态变化后约 2 秒防抖落盘，正常停止时强制保存。
- 服务启动时恢复未过期封禁与限流窗口；过期封禁会在启动时从 `bans.json` 清理。
- 新增 `RateLimiter.ResetIP`，解封时清除该 IP 在所有 host/规则维度下的令牌桶和滑动窗口，并立即持久化。
- 新增 `docs/RATE_STATE.md`，说明状态文件、恢复语义、解封联动、验证命令和当前边界。
- `config-check` 将 `rate_state.json` 纳入敏感文件权限检查。

### Changed

- 版本号统一为 `2.12.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。
- 管理 API 解封响应增加 `reset_rate_keys`，表示本次清除的限流键数量。
- `SECURITY_HARDENING.md` 补充 `rate_state.json` 权限和服务器侧收敛命令。

### Tests

- 新增令牌桶/窗口保存恢复、文件权限、服务重启后 CC 窗口与封禁恢复、按 IP 清除多维度键且不误伤相似 IP 的测试。
- `gofmt`、`go vet`、`go test -count=1 ./...` 由 `scripts/local_check.sh` 统一执行。

### Known limitations

- 限流状态为单实例本地状态，不支持多节点共享或集群聚合。
- 异常断电或 `kill -9` 可能丢失最后约 2 秒尚未防抖落盘的计数；已生效封禁仍由 `bans.json` 持久化。
- 尚未实现按 API 路径/接口指纹的异常请求序列检测、独立 API 配额或集中式限流存储。
- 未进行远程连接、部署、生产重启或 reload。

## 2.11.0 - 2027-01-01

### Added

- 管理 token 轮换：`POST /api/admin/token/rotate` 生成新的 32 字节随机 token，原子替换 `data/token`（`0600`），进程内立即生效，旧 token 立即失效。
- 面板“设置”页新增“轮换管理 Token”操作，新 token 仅在响应结果框中展示一次；插件后续自动读取本地 token 文件。
- 新增 `shieldwafd reset-admin-token` 本地 CLI 恢复命令，供忘记 token 时在服务器本地执行；本次迭代未远程运行。
- 管理 API 按直连客户端 IP 做失败计数和临时锁定，默认 5 分钟内 10 次失败后锁定 15 分钟；锁定返回 `429` 与 `Retry-After`。
- 新增 `GET /api/admin/token` 查询 token 文件配置状态（不返回明文）；token 轮换和锁定事件写入 `audit.jsonl`。
- 新增 `docs/ADMIN_AUTH.md`，说明轮换、恢复、限流和安全边界；插件包纳入该文档。
- 设置项新增 `admin_auth_burst`、`admin_auth_window`、`admin_auth_ban_minutes`，面板可配置。

### Changed

- 版本号统一为 `2.11.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。
- 管理 token 校验改为读写锁保护，避免轮换时的并发读取竞争；限流键使用 `RemoteAddr`，不采信可伪造的 `X-Forwarded-For`。
- 更新 `SECURITY_HARDENING.md`，标记单 token 轮换和失败限流已实现，同时保留多管理员、过期/泄露检测等待办。

### Tests

- 新增失败锁定、不同 IP 隔离、成功后清除计数、token 轮换落盘/权限/旧 token 失效和审计测试。
- `gofmt`、`go vet`、`go test -count=1 ./...`、Python/Shell 检查、Linux amd64 构建和插件打包由 `scripts/local_check.sh` 统一执行。

### Known limitations

- 仍为单一管理员 token，没有多用户、角色、会话过期、密码登录或 MFA。
- 限流状态仅在进程内存中，重启清空；多实例或反向代理共享入口时需在边缘进一步限流。
- 轮换不保留旧 token 宽限期，依赖旧 token 的脚本需同步更新。
- 未进行远程连接、部署、生产 token 重置或 reload。

## 2.10.0 - 2027-01-01

### Added

- 规则 ID 校验：新增 `GET /api/rules/validate`，保存豁免时服务端二次校验；`param/field` 允许显式 `*`，简单 `rule` 类型必须引用真实规则。
- 批量导出：新增 `GET /api/whitelist/export`，只导出可移植豁免配置，不包含运行时命中统计；面板支持下载 JSON。
- 批量导入：新增 `POST /api/whitelist/import`，支持 `items`/`whitelist` 数组、合并去重、逐条错误汇总和 `replace` 全量替换；替换模式先完整校验，存在错误时不修改旧配置。
- 变更审计：新增本地只追加 `audit.jsonl`、`GET /api/audit` 和面板审计视图；记录豁免新增、删除、导入、导入失败和命中重置。
- 白名单面板新增导出、导入、替换模式、清空命中和刷新审计操作；规则输入框失焦时实时校验。
- 新增 `docs/WHITELIST_GOVERNANCE.md`，插件包纳入该文档。

### Changed

- 版本号统一为 `2.10.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。
- `config-check` 将 `audit.jsonl` 纳入敏感文件权限告警；审计文件写入权限为 `0600`，超过 2 MiB 滚动一份历史文件。
- 结构化豁免导出使用独立字段，不再把内部 canonical `value` 作为可移植配置重复导出。

### Tests

- 新增规则校验、导入合并去重、非法替换不覆盖、合法替换清空命中、导出字段和审计写入/读取/权限测试。
- `gofmt`、`go vet`、`go test -count=1 ./...`、Python/Shell 检查、Linux amd64 构建和插件打包由 `scripts/local_check.sh` 统一执行。

### Known limitations

- 审计 actor 暂统一为 `admin`，尚未接入多管理员身份、登录来源、会话/token 轮换和泄露失效。
- 导入暂不提供字段级 diff 预览；replace 前仍建议导出备份。
- 审计仅保留一份滚动历史，长期归档和集中收集待后续实现。
- 未进行远程连接、部署、生产导入、权限修复或 reload。

## 2.9.0 - 2027-01-01

### Added

- `nginx_sidecar.py syntax-check`：在临时 Nginx prefix 中包装并校验公网反代 location 与内部源站骨架；不启动服务、不占用业务端口、不修改系统配置。
- 新增备份/恢复往返测试，验证单文件备份、备份清单、恢复覆盖和内容一致性。
- 豁免命中统计：`ip`、`path`、`rule`、`param`、`field` 五类条目在规则引擎实际命中时计数；同一请求内同一条豁免只计一次。
- 命中上下文保留最近时间、路径、规则 ID 和来源 IP；统计持久化到 `whitelist_hits.json`，删除豁免条目时同步删除统计。
- 新增 `GET /api/whitelist/hits` 与 `POST /api/whitelist/hits/reset`；`GET /api/whitelist` 返回 `hit_count`、`last_hit_at`、`last_hit_path`、`last_hit_rule`、`last_hit_ip`。
- 宝塔插件白名单表格新增“命中”列，主行显示累计次数，副行显示最近命中时间，悬停查看路径、规则和来源 IP。
- 新增 `docs/WHITELIST_HITS.md`，说明统计口径、API、面板展示、使用建议和限制；插件包纳入该文档。

### Fixed

- 修复启用 WebSocket 时渲染结果可能在同一 `location` 中重复声明 `proxy_read_timeout` / `proxy_send_timeout` 的问题；WebSocket 场景统一使用 3600 秒超时，普通 HTTP 场景保持较短超时。
- 命中统计先在内存更新并按最多 5 秒间隔落盘；优雅退出时可尝试立即刷新，避免高频请求同步写文件。

### Changed

- 版本号统一为 `2.9.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。
- 更新 `docs/NGINX_SIDECAR.md` 与 `deploy/nginx-sidecar/README.md`，补充 `syntax-check`、临时 prefix 验证范围和 WebSocket 超时说明。
- 统计文件不记录完整 URL、请求体、User-Agent 或响应内容；`whitelist_hits.json` 仍需按本地敏感数据文件权限策略保护。

### Tests

- 新增命中统计持久化/重置、端到端请求只计数一次、备份恢复往返和真实渲染片段 `nginx -t` 测试。
- `gofmt`、`go vet`、`go test -count=1 ./...`、Python/Shell 检查、Linux amd64 构建和插件打包由 `scripts/local_check.sh` 统一执行。

### Known limitations

- 本地语法检查只覆盖渲染出的通用片段；真实宝塔 vhost 的 PHP、证书、扩展 include、静态资源、已有 proxy_pass 和宝塔重写仍必须在目标服务器人工迁移并执行完整 `nginx -t`。
- 豁免变更操作审计、规则 ID 实时校验、批量导入/导出、管理登录限流和 token 轮换/泄露失效尚未完成。
- 命中统计为单实例本地统计，不做集群聚合；异常断电最多可能丢失最近 5 秒计数。
- 未连接服务器，未执行生产 `nginx -t`、reload、systemd 重启或证书操作。

## 2.7.0 - 2027-01-01

### Added

- `shieldwafd config-check` 新增本地数据权限审计：数据目录或管理员 token 对组/其他用户开放权限时输出 error 并以退出码 1 结束；设置、白名单、封禁、事件日志等文件权限过宽时输出 warning。
- 新增 `docs/SECURITY_HARDENING.md`，记录当前 `0700/0600` 写入策略、管理 token 校验、敏感响应扫描、服务器侧人工收敛命令和未完成项。
- 插件包纳入 `SECURITY_HARDENING.md`。
- 新增权限审计单元测试，覆盖合规权限、token 过宽、普通敏感文件过宽和数据目录过宽。

### Changed

- 版本号统一为 `2.7.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。
- 权限审计只检查本地文件模式，不读取 token 内容，不自动修改属主或权限；远程 `chmod/chown` 仍需用户明确授权。

### Tests

- `gofmt`、`go vet`、`go test -count=1 ./...`、Python/Shell 检查、Linux amd64 构建和插件打包由 `scripts/local_check.sh` 统一执行。

### Known limitations

- 备份归档、CSV/JSON 导出、证书私钥、规则包公钥和历史备份的权限需在真实服务器核验。
- token 轮换/泄露失效、管理登录限流、豁免变更审计和完整敏感数据分类尚未实现。
- 未进行远程连接、部署、证书操作或生产权限修复。

## 2.6.0 - 2027-01-01

### Added

- 宝塔插件白名单页新增“URL query 参数 / POST body 字段”结构化表单，可选择 query、body 自动识别、JSON、form-urlencoded、multipart 普通字段。
- 表单支持路径前缀、字段名、规则 ID、可选值正则和备注；query 类型自动锁定 `location=query`。
- 白名单列表对 `param/field` 条目展示位置、路径、字段、规则和值正则，不再只显示内部 canonical value。
- 插件后端 `add_whitelist` 合并前端 `data` JSON 中的 `path_prefix`、`field_name`、`location`、`rule_id`、`value_pattern` 等字段，同时保留旧版简单 ip/path/rule 调用方式。

### Changed

- 版本号统一为 `2.6.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。
- 字段豁免文档更新为“面板表单已接入”，并把命中统计、规则校验、批量导入导出列为后续项。

### Tests

- 本轮 Go/Python/Shell 检查、Linux amd64 构建和插件打包由 `scripts/local_check.sh` 统一执行。
- 面板表单为本地静态交互；未连接宝塔服务器、未远程安装或 reload。

### Known limitations

- 表单尚未提供豁免命中统计、规则 ID 实时校验、批量导入/导出和变更审计。
- multipart 文件 part、JSON 数组、同名多值严格语义和字段名归一化仍待后续实现或真实环境验证。

## 2.5.0 - 2027-01-01

### Added

- 新增 POST body 字段级豁免：`kind=field` 与兼容别名 `kind=body_field`，支持 `location=query/body/json/form/multipart`。
- JSON 请求体支持顶层字段和点号嵌套字段路径，例如 `user.content`；`form` 支持 `application/x-www-form-urlencoded`，`multipart` 支持普通 form-data 字段。
- 字段豁免继续要求路径段边界、字段名、规则 ID、可选值正则同时匹配；`rule_id="*"` 仍为显式高风险全规则豁免。
- 管理 API `/api/whitelist/add` 支持 `location`、`field_name`、`param_name` 兼容别名；字段豁免持久化到 `whitelist.json`，重载时重新编译正则。
- 新增 `testdata/regression/body_field_exemptions.json`，覆盖 JSON 顶层/嵌套字段、form、multipart、Content-Type 隔离、值正则正反例；文件 part 与 JSON 数组语义保留为 pending。
- 回归库执行器扩展为同时运行 URL query 与 body 字段两套 JSON 用例，并支持请求头和 `field_exemptions`。
- 文档更新：`docs/REGRESSION_TEST_LIBRARY.md` 改为字段级豁免说明，补充 body API、JSON path、multipart 边界和当前限制。
- 插件打包纳入 body 回归 JSON。

### Changed

- `2.4.0` 的 query 参数豁免统一进入字段匹配框架；原有 `kind=param`、`param_name`、路径/规则/值正则语义保持兼容。
- multipart 解析保留原始 boundary 大小写，避免把 `Content-Type` 中的 boundary 值错误小写后导致字段解析为空。
- 版本号统一为 `2.5.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。

### Tests

- 新增 Go 测试覆盖 JSON 顶层/嵌套字段、form、multipart、Content-Type 隔离、值正则正反例、query location、非法输入校验和持久化重载。
- 回归库 active 用例真实执行，pending 用例显式 skip 并保留原因。
- `gofmt`、`go vet`、`go test -count=1 ./...` 通过；Python/Shell 检查、Linux amd64 构建和插件打包由 `scripts/local_check.sh` 统一执行。

### Known limitations

- multipart 文件 part 的文件名、二进制内容、大小和魔数策略尚未作为独立字段豁免；当前文件内容仍进入原始 body 规则。
- JSON 数组元素/对象数组索引、同名多值“全部值匹配”、字段名大小写归一化仍待产品确认。
- 宝塔插件 HTML 尚未增加字段豁免结构化表单；当前可通过管理 API、JSON 持久化和自动化测试使用。
- 未进行远程安装、部署、生产事件采样或真实站点误拦治理。

## 2.4.0 - 2027-01-01

### Added

- 新增 URL query 参数级豁免：白名单 `kind=param`，支持精确路径或段边界前缀（`/api/*`）、参数名、指定规则 ID、可选值正则和备注。
- 豁免匹配同时要求路径、参数、规则范围和值模式成立；`rule_id="*"` 表示显式跳过该参数命中的全部规则，文档明确要求优先使用精确规则 ID。
- 管理 API `/api/whitelist/add` 支持 `path_prefix`、`param_name`、`rule_id`、`value_pattern`，并兼容 `path`、`rule` 别名；持久化到 `whitelist.json`，重载时重新编译值正则。
- 新增机器可读误拦回归库 `testdata/regression/url_param_exemptions.json`：包含 SQLi/XSS 误拦、参数隔离、值正则、路径段范围等 active 用例，以及 body 字段、多值语义、参数名归一化、编码路径等 pending 用例。
- 新增 `docs/REGRESSION_TEST_LIBRARY.md`，说明匹配语义、API、安全边界、用例状态和后续 body 字段豁免方向。
- 插件包纳入回归库文档与 JSON 用例。

### Changed

- 参数豁免只作用于 URL query；POST 表单、JSON body、multipart 字段级豁免仍标记为 pending，不伪装成已支持。
- 版本号统一为 `2.4.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。

### Tests

- 新增 Go 测试覆盖精确路径/参数/规则、其他参数与路径隔离、`/api/*` 段边界、值正则正反例、非法输入校验、持久化重载。
- 新增 JSON 回归库执行器：active 用例真实跑规则引擎，pending 用例显式 skip 并保留原因。
- `gofmt`、`go vet`、`go test -count=1 ./...` 通过；Python/Shell 检查通过；Linux amd64 构建和插件打包由 `scripts/local_check.sh` 统一执行。

### Known limitations

- 宝塔插件 HTML 尚未增加参数豁免结构化表单；当前可通过管理 API、持久化文件或后续面板迭代使用。
- 同名多值参数当前为任一值匹配；参数名大小写、body 字段、编码路径与框架路由归一化仍需产品确认和真实环境验证。
- 未进行远程安装、部署、生产事件采样或真实站点误拦治理。

## 2.3.0 - 2027-01-01

### Added

- 新增 `SHIELDWAF_TRUSTED_PROXY_CIDRS`，兼容单数 `SHIELDWAF_TRUSTED_PROXY_CIDR`：支持逗号或空白分隔的 IPv4/IPv6 地址与 CIDR；裸 IP 自动按 `/32`、`/128` 规范化。
- 可信代理判断从“仅 loopback”扩展为“loopback 或命中配置 CIDR 的直接 TCP 对端”。sidecar 默认仍信任本机 Nginx；WAF 直接面向 CDN、云 LB、跨机 Nginx 或容器网关时，可显式配置官方回源网段。
- XFF 解析改为从右向左链校验：跳过 loopback 与可信 CIDR 中的中间代理，返回第一个不可信地址；整条链均为可信代理时回退最左侧合法 IP。攻击者在 XFF 最左侧注入的伪造地址不能覆盖 CDN/Nginx 追加的真实客户端。
- `X-Real-IP` 支持逗号链中的第一个合法 IP；非法值会回退到 XFF 链校验。不可信直接 TCP 对端的所有代理头均被忽略，始终使用 `RemoteAddr`。
- `shieldwafd config-check` 会输出规范化后的 `trusted_proxy_cidrs`；非法 CIDR 作为 error 并以退出码 1 结束。sidecar 非 loopback 监听且未配置 CIDR 时保留部署风险告警；配置 CIDR 后不再误报“仅 loopback”。
- `/api/overview` 增加 `trusted_proxy_cidrs`、`real_ip_header`、`trust_proxy` 字段，便于本地排障和面板展示。
- `nginx_sidecar.py render-env/render-all` 新增 `--trusted-cidrs` 参数；`sidecar.env.example` 增加 CDN/LB CIDR 示例和 XFF 校验说明。
- 新增 `plugin/shieldwaf/test_nginx_sidecar.py`，覆盖 CIDR 环境变量渲染、空配置注释和默认 XFF 覆盖模式。
- 文档新增/更新：
  - `deploy/nginx-sidecar/README.md` §6 重写为“直接 TCP 对端、同机 Nginx real_ip、WAF 直连 CDN/LB CIDR、XFF 右向左校验、安全边界”；
  - `docs/NGINX_SIDECAR.md` 增加真实 IP/CDN 配置摘要；
  - `sidecar.env.example` 与渲染器注释同步为当前行为。

### Changed

- takeover 模式未配置 CIDR 时保持 v2.1.0 旧行为：显式 `TRUST_PROXY=true` 信任所有直连代理头；一旦配置 CIDR，仅命中网段的直接对端可采信代理头。
- 版本号统一为 `2.3.0`：`go/main.go`、`plugin/shieldwaf/info.json`、README 构建示例。

### Tests

- `gofmt -l .` 无输出；`go vet ./...` 通过；`go test -count=1 ./...` 通过。
- 新增 Go 测试覆盖 CIDR/裸 IP/非法条目解析、可信 CIDR 直连、非可信直连伪造头忽略、XFF 右向左跳过代理、最左伪造 IP 不覆盖右侧真实客户端、全链可信回退最左、IPv6 方括号、takeover CIDR 限制和环境变量加载。
- Python 渲染器单元测试通过；Shell 语法检查通过。
- Linux amd64 构建成功，`shieldwafd version` 输出 `shieldwafd 2.3.0`；插件 zip 打包成功（16 entries，约 3.00 MiB）。
- 临时二进制冒烟：合法 CIDR 输出到 config-check；非法 `bad` 条目输出 error 且退出码为 1。

### Known limitations

- CIDR 只解决“WAF 直接 TCP 对端是否可信”和 XFF 链解析；CDN 官方网段需由部署者按最新公告维护，不能把 `0.0.0.0/0` 作为可信代理。
- 若 CDN 位于本机 Nginx 之前，应优先在 Nginx 使用 `real_ip` 模块和 CDN 官方网段还原 IP；只有 CDN/LB 直接连接 WAF 时才需要在 WAF 配置 CIDR。
- 未进行远程安装、部署、防火墙/安全组变更、CDN 网段核对、生产请求验证或 reload。

## 2.2.1 - 2027-01-01

### Added

- 新增 `shieldwafd config-check`（别名 `check-config`）和 `shieldwaf config-check`：不启动服务、不读取 token，输出归一化后的集成模式、监听地址、端口、回源协议、真实 IP 头、请求体限制和路径配置。
- 配置自检会报告非法整数/布尔/枚举环境变量、端口或请求体限制越界、sidecar 非 loopback 监听下的代理头信任边界、未开启 `TRUST_PROXY`、HTTP-only 源站使用 `auto` 回源等风险。
- 新增 `go/config_check_test.go`，覆盖 sidecar 默认配置、范围错误、信任边界告警和原始非法环境变量告警。

### Changed

- 插件 `info.json` 与 Go `Version` 统一为 `2.2.1`。

## 2.2.0 - 2027-01-01

### Added

- 新增 `nginx-sidecar` / `sidecar` 集成模式：宝塔 Nginx 继续监听公网 `80/443`，通过 `proxy_pass` 将请求转发到本机 WAF sidecar（默认 `127.0.0.1:18081`），WAF 检测后再回源到内部 Nginx 端口（默认 `127.0.0.1:18080`，可选 HTTPS `18443`）或业务上游。
- 新增 sidecar 运行时配置：
  - `SHIELDWAF_INTEGRATION_MODE`
  - `SHIELDWAF_LISTEN_HOST`
  - `SHIELDWAF_REAL_IP_HEADER`
  - `SHIELDWAF_UPSTREAM_SCHEME`
  - sidecar 条件默认值：`HTTP_PORT=18081`、`ENABLE_HTTPS=false`、`TRUST_PROXY=true`、`LISTEN_HOST=127.0.0.1`。
- 可信代理边界：sidecar 模式下仅当 `TRUST_PROXY=true` 且 TCP 直连对端为 `127.0.0.1`/`::1` 时，才采信 `X-Real-IP`、`X-Forwarded-For` 等代理头；外部直连 WAF 无法伪造真实 IP。
- 回源协议选择：`auto` 模式结合入站 TLS 与可信代理的 `X-Forwarded-Proto: https` 选择 HTTPS 上游；也可显式设置 `http`/`https`。可信代理场景保留原始 `X-Forwarded-Proto`、`X-Forwarded-Host`，仅在缺失时补齐。
- WebSocket/Upgrade 请求在读取请求体前识别并跳过全量 body 缓冲，仍执行握手前规则检查并正常透传；升级后的 WS 消息内容和升级响应扫描不在本版本范围内。
- `/api/overview` 增加 `integration_mode`、`listen_host`、`upstream_scheme`、`waf_listen{host,http,https}`；原有字段保留。
- sidecar 模式下执行 `shieldwafd takeover` 会明确拒绝，避免误改写宝塔公网 vhost；`restore`、`emergency` 与原 takeover/restore 能力保留。
- 新增 Nginx 集成文档与模板：
  - `deploy/nginx-sidecar/README.md`
  - `deploy/nginx-sidecar/shieldwaf-sidecar.conf.example`
  - `docs/NGINX_SIDECAR.md`
  - `docs/ACCEPTANCE_SIDECAR.md`
- 新增纯标准库本地助手 `plugin/shieldwaf/nginx_sidecar.py`：渲染公网反代 location、内部源站骨架、systemd 环境文件、WebSocket map；支持单文件备份/恢复、受管生成文件清理、`nginx -t` 与受控 reload，reload 失败且指定 vhost 备份时可自动恢复。
- `shieldwaf.sh` 新增 `sidecar-enable`、`sidecar-disable`、`sidecar-guide`；默认 dry-run，写操作和 reload 均需显式参数。
- 宝塔 Python 插件新增 `get_sidecar_guide`、`enable_sidecar`、`disable_sidecar` 方法；本版本未在宝塔 HTML 中暴露一键自动改写入口，避免把需要人工确认的复杂 vhost 合并伪装成自动完成。
- 安装脚本将 sidecar 助手、环境示例、模板和文档分发到 `/www/server/shieldwaf/sidecar/`。
- 插件打包脚本纳入 sidecar 模板、文档、`CHANGELOG.md` 和验收说明。
- 新增 `scripts/local_check.sh`，一键执行本地格式化、vet、测试、Python/Shell 语法检查、Linux amd64 交叉构建和插件打包。

### Changed

- `install.sh` 的 `VERSION` 不再硬编码为 `2.0.0`，改为从 `plugin/shieldwaf/info.json` 读取；`info.json`、Go `Version` 与文档版本统一为 `2.2.0`。
- `docs/INSTALL_BT.md`、`README.md` 增加 sidecar 入口、命令、环境变量和限制说明。
- 文档中关于 `X-Forwarded-Proto` 的描述与当前 Go 实现对齐：可信 loopback 代理场景保留原始协议头，缺失时才补齐。

### Tests

- Go：`gofmt -l .` 无输出；`go vet ./...` 通过；`go test -count=1 ./...` 通过。
- 新增 11 个 sidecar 测试函数，覆盖默认值、显式覆盖、空真实 IP 头、loopback 信任边界、非 loopback 伪造忽略、强制 HTTP 回源、auto HTTPS 选择、Upgrade 识别、overview 字段和 sidecar 下 takeover 拒绝/restore 可用。
- Python：`py_compile` 通过。
- Shell：`bash -n` 对 `shieldwaf.sh`、`install.sh`、`uninstall.sh`、`local_check.sh` 通过。
- 本地临时目录冒烟：`render-all`、单文件备份、`--apply` 恢复、受管文件清理、`sidecar-enable` 渲染均通过；`sidecar-disable` 的 dry-run/显式 apply/指定备份恢复路径已单独复现。

### Known limitations

- sidecar 仍有 `Nginx → WAF → 内部源站` 的本机内部一跳，不是真正的 Nginx 内 inline 检测。
- 助手不自动完整改写宝塔 vhost，不自动创建内部源站 server，不自动修改 SSL、PHP、已有 `proxy_pass`、WebSocket/SSE、超时和上传限制；首次启用必须人工对照文档确认并执行 `nginx -t`。
- 请求体默认硬上限为 16 MiB，且规则检测前会缓冲；超大上传、multipart 和流式请求需结合 `client_max_body_size`、PHP 限制和压测调整。
- 响应扫描仅覆盖未压缩、文本类且 `Content-Length` 不超过默认 512 KiB 的响应；压缩、二进制、无长度响应、SSE/长轮询/流式响应可能不扫描或被缓冲。
- WebSocket 仅在握手阶段做规则检查，不解析升级后的消息内容，也不扫描升级响应。
- 跨容器/跨主机部署时，TCP 对端不再是 loopback；当前不会采信代理头，需要另行设计可信代理网段、TLS 和真实 IP 边界。
- 未在真实宝塔服务器执行 `nginx -t`、reload、systemd 重启、证书/CDN/防火墙验证或生产灰度；这些事项列入验收报告的醒后待确认清单。
