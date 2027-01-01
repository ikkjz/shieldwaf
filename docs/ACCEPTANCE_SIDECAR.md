# Nginx Sidecar 本地验收说明（2.31.0）

- 验收时间：2027-01-01（Asia/Shanghai）
- 验收范围：仅云电脑本地代码、单元测试、静态检查、交叉构建、插件打包和临时目录 CLI 冒烟。
- 未执行：连接远程服务器、SSH、远程安装/构建/部署、`nginx -t`、reload、systemd 重启、证书操作、CDN 验证或生产灰度。
- 未记录任何密码、token、私钥或会话凭证。

## 0ZB. 2.31.0 事件分布汇总

### 0ZB.1 本地执行

```bash
cd go
gofmt -w store.go admin.go event_summary_test.go
go test -count=3 ./... -run 'TestEventSummary|TestStatsAPIIncludesEventSummary'
cd ..
python3 scripts/check_ui_js.py
./scripts/local_check.sh
```

### 0ZB.2 已验证行为

- `/api/stats?hours=24` 返回 `summary.total`、`by_action`、`by_category`、`by_host`、`by_status` 和窗口起始时间。
- 窗口外事件不进入汇总；空动作、类别、Host 或状态码归并为 `unknown`。
- 面板概览页调用既有 `get_stats` 插件动作，按数量降序展示各维度前 8 项；汇总只包含计数，不包含 IP、路径、参数或请求体。
- 事件汇总仅遍历当前内存事件环，不新增持久化文件、公网路由或鉴权绕过。

### 0ZB.3 醒后待确认

- 生产事件量超过 5000 条或发生日志轮转后，面板汇总只代表当前内存窗口；长期报表需另行实现持久化聚合。
- 若需要按自定义规则、站点、状态码和时间范围下钻，应继续扩展事件查询/聚合 API 与面板交互。

## 0ZA. 2.30.0 压缩包上传安全检测最小闭环

### 0ZA.1 本地执行

```bash
cd /home/user/Doubao/chats/38457006399513602/shieldwaf
cd go && go test ./... -count=3 && cd ..
./scripts/local_check.sh
```

预期版本为 `2.30.0`，插件包为 `shieldwaf-bt-plugin-2.30.0-linux-amd64.zip`；实际哈希以 STATE/SHA256SUMS 为准。

### 0ZA.2 已验证行为

- ZIP 内危险扩展名可命中 `UPLOAD-ARCHIVE-DANGEROUS-EXT`，事件目标为 `body:<field>.archive`，事件名不回显外层文件名。
- TAR 内 `../shell.php` 同时覆盖路径穿越和危险扩展名规则。
- 高压缩比和条目数超限可分别命中 `UPLOAD-ARCHIVE-RATIO`、`UPLOAD-ARCHIVE-ENTRY-LIMIT`。
- 压缩包检测关闭时不改变既有上传行为；字段级豁免可按 `file.filename` 跳过指定规则并记录命中。
- 引擎 observe/block 裁决和管理 API 开关、数值范围校验已由单元测试覆盖。
- 完整 multipart 请求体仅在压缩包候选且功能启用时用于结构解析；既有文本字段解析和请求体限制保持不变。

### 0ZA.3 醒后待确认

- 真实 ZIP/TAR/GZIP、源码包、依赖包、设计资源、备份文件和业务上传字段需先 observe 灰度。
- 生产 `SHIELDWAF_BODY_HARD_LIMIT`、宝塔/Nginx `client_max_body_size`、后端上传大小和超时需统一核对。
- RAR/7z、加密包、分卷包、嵌套压缩包、压缩包内图片马/文档漏洞和实际解压沙箱未覆盖。
- 生产插件升级、nginx reload、systemd 重启和真实上传拦截需授权后执行。

## 0Z. 2.29.0 上传文件安全检测最小闭环

### 0Z.1 本地执行

```bash
cd go
gofmt -w upload_security.go upload_security_test.go engine.go config.go admin.go
go test -count=3 ./... -run 'TestUploadSecurity'
go test -count=3 ./...
cd ..
./scripts/local_check.sh
```

预期版本为 `2.29.0`，插件包为 `shieldwaf-bt-plugin-2.29.0-linux-amd64.zip`；实际哈希以 STATE/SHA256SUMS 为准。

### 0Z.2 已验证行为

- 危险扩展名、双扩展名、文件名路径穿越、高风险 Content-Type 和常见魔数不一致均可生成对应规则命中。
- `avatar.png`、`doc.pdf`、`archive.tar.gz` 等常见安全样本，以及 `application/octet-stream` 下的二进制内容不会因魔数表缺失而误报。
- 事件 `Target` 仅为 `body:<field>.filename`，事件名称不回显完整文件名或文件内容。
- 字段级豁免可按 `file.filename` 精确跳过并记录 `HitCount`；关闭开关时不检测。
- `observe` 模式返回日志裁决，`block` 模式返回拦截裁决。
- 管理 API 拒绝非法 action、开关值和扩展名格式；合法配置可持久化。
- multipart 解析器可保留文件 part Content-Type 与前 512 字节魔数前缀。

### 0Z.3 醒后待确认

- 真实业务上传字段、文件名编码、附件/头像/压缩包样本和合法脚本上传场景需灰度观察。
- 若业务允许特定扩展名或 Content-Type，应使用字段级白名单或危险扩展名列表调整，不应直接关闭全局检测。
- `2.30.0` 已实现 ZIP/TAR/TAR.GZ/GZIP 的最小结构与资源消耗检测；RAR/7z、加密/分卷/嵌套包、实际解压内容和完整文件内容扫描仍未覆盖。
- 生产插件升级、nginx reload、systemd 重启和真实流量验证均未执行。

## 0Y. 2.28.0 嵌套请求体字段攻击检测

### 0Y.1 本地执行

```bash
cd go
gofmt -w body_attack.go body_attack_test.go engine.go config.go admin.go
go test -count=3 ./... -run 'TestBodyAttack'
go test -count=3 ./...
cd ..
./scripts/local_check.sh
```

预期版本为 `2.28.0`，插件包为 `shieldwaf-bt-plugin-2.28.0-linux-amd64.zip`；实际哈希以 STATE/SHA256SUMS 为准。

### 0Y.2 已验证行为

- JSON 嵌套对象和数组字段可聚合为 `user.content`、`items[0].title` 等字段路径，事件名称只包含字段路径和规则名，不包含攻击值。
- 字段 include/exclude 按路径段边界匹配；`user` 不会误匹配 `username`，exclude 优先于 include。
- 自然语言中的 `select`、普通富文本标签、数字 ID、业务状态码和普通表单文本不会触发当前高置信规则。
- 字段级白名单可跳过指定字段和规则，并写入豁免命中计数；规则级白名单优先。
- multipart 普通文本字段可检测；上传文件二进制内容不按文本字段扫描，文件名元信息仍保留。
- 开启后默认 `observe` 产生日志裁决；切换 `block` 后引擎返回拦截裁决。
- 管理 API 拒绝非法 action、Content-Type 和超长/含空白字段路径；合法配置可持久化。
- 面板设置页已增加开关、动作、Content-Type、include/exclude 字段路径配置。

### 0Y.3 醒后待确认

1. 生产业务 JSON 中是否存在技术文章、代码片段、搜索词、富文本、附件文件名等易误报字段；首次灰度应保持 observe 并按字段路径配置 exclude 或字段豁免。
2. 真实 multipart 上传表单的字段名、文件 part 类型和大小限制需在授权后核对。
3. 若需要覆盖更多混淆编码、嵌套数组对象、GraphQL 变量或业务专用查询语法，需要基于真实样本扩展规则和回归矩阵。
4. 插件升级、nginx sidecar 转发、真实站点 block/observe 切换和事件落盘需远程授权后验证。

## 0X. 2.27.0 API 配额规则只读试算

### 0X.1 本地执行

```bash
go test -count=3 ./... -run 'TestAPIRatePreview'
python3 plugin/shieldwaf/test_api_rate_preview.py
python3 scripts/check_ui_js.py
./scripts/local_check.sh
```

预期版本为 `2.27.0`，插件包为 `shieldwaf-bt-plugin-2.27.0-linux-amd64.zip`；实际哈希以 STATE/SHA256SUMS 为准。

### 0X.2 已验证行为

- `/api/users/123?include=orders` 可按数字路径模板聚合为 `/api/users/{id}`，并选择最长前缀规则。
- 试算返回规则 ID/名称、计数维度、键模板、阈值、窗口、封禁时长和结构化开关状态。
- `request` 模式不按响应状态码过滤；`response` 模式仅匹配配置状态码，缺少状态码或状态码越界返回 `400`。
- 临时 `rules_json` 仅用于本次计算；非法 JSON、非法方法和非法规则不会覆盖已保存配置。
- 结构化总开关关闭时仍可预览规则命中关系，但 `enforcement_enabled=false` 且原因字段明确提示不会实际执行。
- 插件 Python 转发动作和内联 JS 语法检查通过；面板入口位于“演练 → API 配额规则试算”。

### 0X.3 醒后待确认

1. 真实接口路径、方法、状态码、业务轮询和令牌刷新流量需在生产灰度前核对。
2. 试算不模拟窗口累计、封禁剩余时间和多规则并发计数；阈值回放和表格编辑器仍未实现。
3. 若生产使用自定义路径正则，需先用真实 slug、资源 ID、版本段和 base64 标识验证模板分组，避免把不同业务接口合并。

## 0W. 2.26.0 本地加密备份与脱敏恢复演练

### 0W.1 本地执行

```bash
go test -count=3 ./... -run 'TestEncryptedBackup|TestSafeBackupTarget|TestMaskedConfigExport|TestBackupCLICommands'
./scripts/backup_restore_drill.sh ./dist/shieldwafd-linux-amd64
./scripts/local_check.sh
```

预期版本为 `2.26.0`，插件包为 `shieldwaf-bt-plugin-2.26.0-linux-amd64.zip`；实际哈希以 STATE 为准。

### 0W.2 已验证行为

- 合成 `settings.json`、`secret.key`、`token` 和状态文件可加密打包，恢复后内容一致，敏感文件权限为 `0600`。
- 错误口令不能解密；失败恢复不会写出目标文件。
- 恶意 tar 路径穿越和特殊文件类型会被拒绝。
- 脱敏导出不包含 `secret.key`、管理 token、联邦令牌原文或 URL userinfo；普通功能开关和状态文件元数据仍保留。
- `scripts/local_check.sh` 会在 Linux 构建后自动运行备份恢复演练。

### 0W.3 醒后待确认

1. 生产备份前应停止或确认没有进程写入状态文件，并先备份当前数据目录。
2. 加密备份口令、`secret.key` 和管理 token 的离线保管、轮换与异地传输需用户授权和真实环境验证。
3. 本版本未做远程备份上传、对象存储加密、备份自动轮转、数据库一致性快照或生产 restore 演练。
4. 脱敏导出只用于诊断分享；它不能替代完整加密备份，也不能恢复联邦令牌或历史日志。

## 0V. 2.25.0 攻击模拟与误拦回归矩阵

### 0V.1 本地执行

```bash
go test -count=1 ./... -run TestAttackSimulationBoundaryMatrix
go test -count=3 ./... -run 'TestAttackSimulationBoundaryMatrix|TestAttackMatrixAPIAutomationAndSecretBoundary'
./scripts/local_check.sh
```

预期版本为 `2.25.0`，插件包为 `shieldwaf-bt-plugin-2.25.0-linux-amd64.zip`；实际哈希以 STATE 为准。

### 0V.2 已覆盖行为

- 18 个数据驱动用例覆盖 SQL/XSS/命令执行/路径穿越/上传/敏感文件/扫描器/请求头注入，以及数字 ID、技术文本、富文本、普通表单、PDF 上传和静态日期目录等合法边界。
- 攻击用例断言 action、规则 ID/前缀、类别和最小命中数；合法边界用例断言不被 block。
- API 异常检测验证阈值前两次不封禁、达到阈值后封禁；凭据扫描验证短 Bearer 占位值和业务 requestId 不被当作高置信凭据。
- 矩阵 JSON 与 `ATTACK_MATRIX.md` 已加入插件打包清单。

### 0V.3 醒后待确认

1. 矩阵只覆盖最小攻击特征，不能替代真实业务请求回放、鉴权态测试、上传文件解析测试和完整渗透测试。
2. JSON/form body 内 SQL/XSS、文件二进制魔数、图片马、压缩包和文档解析漏洞仍需后续专项检测；生产启用前应使用真实请求样本观察误拦。
3. 若业务存在合法富文本、技术搜索词、日期目录或 PDF 上传，应先在 observe/日志模式核对事件，再决定是否增加字段级豁免或规则调优。

## 0U. 2.24.0 每 Host 凭据扫描策略覆盖

### 0U.1 本地执行

```bash
./scripts/local_check.sh
go test -count=1 ./... -run 'TestSecretSite|TestScanSecret|TestSecretHost|TestSecretScan'
go test -count=3 ./...
```

预期版本为 `2.24.0`，插件包为 `shieldwaf-bt-plugin-2.24.0-linux-amd64.zip`；实际哈希以 STATE 为准。

### 0U.2 已覆盖行为

- `secret_scan_site_rules` 支持数组、逗号分隔 Host、单字段 `host` 别名、缺省规则 ID、`enabled=false` 和省略字段继承全局。
- 规则按数组顺序首条匹配；站点规则可覆盖全局 `secret_scan_hosts`，未命中站点规则时仍执行全局 Host 范围。
- 全局 `secret_scan_enabled=0` 时，站点规则不能单独启用；避免绕过全局停用开关。
- 站点级 `action/types/limit` 分别作用于响应扫描；`redact` 保持 JSON/HTML 结构并更新 `Content-Length`，`block` 返回拦截页，`observe` 保留原文。
- 超过站点 limit 的响应不缓冲、不改写；压缩、非文本、未知长度响应仍按 2.23.0 跳过。
- 事件和审计增加 `policy=<规则ID|global|global-host-scope|...>` 来源，不记录凭据原文。
- 管理 API 对非法 JSON、未知 action/type、非法 limit/Host、重复 ID、空 Host、显式空 types 和超量规则返回 400，且不覆盖旧配置；插件 Python 层原样转发该字段。

### 0U.3 醒后待确认

1. 生产灰度前按真实 Host 梳理差异化策略：哪些 API 站点允许 redact，哪些旧站应 `enabled=false`，避免把公开文档示例或前端公钥误脱敏。
2. 站点规则当前按文本 JSON 顺序匹配，尚无可视化排序/试算；升级后需核对规则顺序和 `policy` 事件来源是否符合预期。
3. 若站点规则需要支持正则 Host、路径范围、按状态码/Content-Type 排除或规则级统计，应另开小版本；当前仅覆盖 Host 维度。
4. 生产升级前确认 `settings.json`、`secret.key`、`token`、事件和审计文件已备份；升级后验证面板保存、API 回显、规则校验和真实响应灰度。

## 0T. 2.23.0 响应凭据/私钥泄露检测与脱敏

### 0T.1 本地执行

```bash
./scripts/local_check.sh
go test -count=1 ./... -run 'TestScanSecret|TestSecretHost|TestSecretScan'
go test -count=3 ./...
```

预期版本为 `2.23.0`，插件包为 `shieldwaf-bt-plugin-2.23.0-linux-amd64.zip`；实际哈希以 STATE 为准。

### 0T.2 已覆盖行为

- 默认 `secret_scan_enabled=0`；开启后默认 `secret_scan_action=observe`，不会直接改写响应。
- 支持 AWS Access Key、AWS Secret Key 赋值、GitHub Token、JWT、Bearer Token、PEM 私钥块；可选通用密钥赋值规则默认关闭。
- `redact` 仅替换凭据值并更新 `Content-Length`，脱敏后 JSON 仍可解析；`block` 返回 451 拦截页。
- 压缩编码、非文本类型、未知长度和超过 `secret_scan_limit` 的响应跳过，不读取或改写原 body。
- `secret_scan_hosts` 为空时扫描全部 Host；配置后支持精确域名和子域名后缀。
- 命中事件规则 ID 为 `RESP-SECRET-LEAK`，审计动作为 `response.secret_scan`；事件和审计不包含凭据原文。
- 管理 API 拒绝非法 action、未知类型、超范围 limit 和非法 Host；插件 Python 层原样转发全部设置字段。

### 0T.3 醒后待确认

1. 先在真实业务响应中以 observe 灰度，核对公开文档示例、前端公钥、JWT 演示值、第三方 SDK 标识、长会话字段和测试账号是否误报。
2. 确认站点响应没有压缩、流式、未知长度或超大 body 导致扫描跳过；若业务依赖这些响应，需要另行评估解压或分段扫描。
3. `redact` 只修改返回给客户端的响应体，不代表服务端凭据已失效；若真实凭据泄露，仍需业务侧轮换。
4. 2.23.0 当时不支持按 Host 分别配置 action/types；该能力已在 2.24.0 通过 `secret_scan_site_rules` 补齐，但仍需真实业务灰度。
5. 生产升级前确认 `settings.json`、`secret.key`、`token`、事件和审计文件已备份；升级后验证面板保存、API 回显和真实响应灰度。

## 0S. 2.22.0 自定义路径参数正则/命名模板

### 0S.1 本地执行

```bash
./scripts/local_check.sh
go test -count=1 ./... -run 'TestCustomPathTemplate|TestAPIRateCustomPathTemplate|TestTopPaths'
go test -count=3 ./...
```

预期版本为 `2.22.0`，插件包为 `shieldwaf-bt-plugin-2.22.0-linux-amd64.zip`；实际哈希以 STATE 为准。

### 0S.2 已覆盖行为

- 新增 `api_path_custom_rules` JSON 数组，支持 `id/name/enabled/pattern/template`；默认 `[]`，空配置保持 2.21.0 行为。
- 自定义规则按顺序首次命中，支持大小写不敏感正则和 `$1` 等捕获组替换；未命中时继续执行内置数字/UUID 归一化。
- `api_path_normalize=off` 时不执行内置或自定义聚合；自定义规则只影响 API 配额、API 异常、行为序列、登录关联和 TopPaths 分组。
- 原始 `path`、query、事件详情、精确规则、前缀选路、白名单、豁免、代理转发和回源 URL 不被改写。
- 管理 API 校验 JSON 类型、最多 12 条、4 KiB 大小、ID 格式/唯一性、正则可编译性、template 非空和长度；非法配置返回 400 且不覆盖旧值。
- 插件设置页提供 JSON textarea；Python 插件层将该字段原样转发到 `/api/settings`。

### 0S.3 醒后待确认

1. 生产真实路由中的 slug、前缀 ID、token、base64 资源 ID、版本段和多资源层级需用样本核对；正则过宽可能把不同业务对象合并到同一配额或序列桶。
2. 启用前建议先保持 API 配额/异常检测为观察或低阈值灰度，确认模板分组、命中事件和原始 path 详情符合预期，再启用拦截。
3. 自定义模板不改变源站收到的 URL；若源站依赖原始路径中的大小写、编码或 query，应在真实代理链路复验。
4. 生产升级需确认 `settings.json` 已备份，面板保存规则后管理 API 返回 200，且运行中进程能读取新规则。

## 0R. 2.21.0 HTTP 200 业务失败响应体识别

### 0R.1 本地执行

```bash
./scripts/local_check.sh
go test -count=1 ./... -run 'TestAuthBody|TestAuthSequence'
go test -count=3 ./...
```

预期版本为 `2.21.0`，插件包为 `shieldwaf-bt-plugin-2.21.0-linux-amd64.zip`；实际哈希以 STATE 为准。

### 0R.2 已覆盖行为

- 支持 `auth_seq_body_enabled`、`auth_seq_body_statuses`、`auth_seq_body_limit`、`auth_seq_body_rules`，默认关闭且规则为空。
- 规则支持 JSON 字段值（数字/字符串标量）、关键字、正则、路径段边界、HTTP 状态范围、`any/all` 组合；非法 JSON、重复 ID、非法正则、非法状态码、非法 `match` 和空条件会被管理 API 拒绝且不覆盖旧配置。
- 响应体仅在登录端点、文本/JSON 类型、无压缩编码、`Content-Length` 已知且不超过限制时缓冲；读取后恢复 body，不影响代理转发和后续响应扫描。
- 命中后复用 `AUTH_FAIL_SEQ` 的失败计数、阈值、窗口、敏感操作关联、观察/拦截/封禁、事件、重置和持久化；事件详情记录 `body:<规则ID>:<命中类型>`，不保存响应体原文。
- `GET /api/behavior-seq/state` 返回 `auth_body_enabled` 和 `auth_body_rule_count`；插件设置页提供规则 JSON、状态码、缓冲上限和开关。
- 状态桶新增可选 `last_auth_match`，旧 `behavior_seq_state.json` 缺字段时可正常加载。

### 0R.3 醒后待确认

1. 真实登录响应的业务码字段、成功/失败取值、错误文案、正则和路径范围需从生产样本核对；默认不内置可能误拦的业务码。
2. 响应体规则应先与 `auth_seq_enabled=1`、`auth_seq_action=observe` 一起灰度，确认 `body:` 信号和正常用户输错密码后的敏感操作访问，再切换 block。
3. 压缩响应、超大响应、流式响应、非 JSON 错误体和加密响应不会被解析；若站点使用这些形式，需要另行评估解压、响应大小或上游状态码方案。
4. 响应体缓冲会增加登录请求的内存占用；生产需确认 `auth_seq_body_limit`、并发登录量和容器内存限制。
5. 生产升级仍需确认 `data/behavior_seq_state.json` 可写、已备份，并在升级后核对面板规则 JSON 与状态 API。

## 0Q. 2.20.0 登录失败后敏感操作关联检测

### 0Q.1 本地执行

```bash
./scripts/local_check.sh
go test -count=1 ./... -run 'TestAuthSequence|TestBehaviorSequenceAdmin'
go test -count=3 ./...
```

预期版本为 `2.20.0`，插件包为 `shieldwaf-bt-plugin-2.20.0-linux-amd64.zip`；实际哈希以 STATE 为准。

### 0Q.2 已覆盖行为

- 源站对登录端点返回配置的 401/403/404 状态码后，会按 IP 或可选会话累计失败窗口；未达到阈值时访问敏感路径放行。
- 达到阈值后访问 `/api/account`、`/api/users` 等敏感操作路径时，观察模式只记录 `AUTH_FAIL_SEQ` 事件，拦截模式返回 403；启用封禁时复用统一封禁。
- 非敏感路径、登录端点自身和窗口过期后的请求不会触发关联拦截。
- 登录请求 JSON/form/multipart 字段中的账号只提取为截断 SHA-256 摘要；持久化状态测试确认不包含明文账号。
- 登录失败窗口复用 `behavior_seq_state.json` 的原子保存、重启恢复、过期清理和重置落盘；行为路径窗口与登录失败窗口独立过期。
- `/api/behavior-seq/state` 返回登录关联统计，`/api/behavior-seq/reset` 同时清空两类状态；非法动作、范围、Cookie 名、状态码和数值由管理 API 拒绝。
- 插件设置页提供完整配置字段，原序列重置按钮更新为同时清空行为序列与登录关联状态。

### 0Q.3 醒后待确认

1. 2.21.0 已在本地补齐 HTTP 200 + 业务错误码/关键字/正则识别；生产仍需用真实业务样本核对字段路径、取值、文案、压缩方式和响应大小，并先 observe 灰度。
2. 默认敏感路径是候选集，需核对实际账户、密码、令牌、后台和移动端 API 路由，避免把正常登录后的资料查询误拦。
3. 共享 NAT、统一认证跳转、运维跳板、移动端 token 刷新和验证码错误后的正常重试应先以 `observe` 灰度，并核对 `AUTH_FAIL_SEQ` 事件。
4. 账号摘要只用于归因，不能替代真实身份认证；IP/会话维度在共享出口或会话丢失场景下可能产生误关联。
5. 生产升级前确认 `data/behavior_seq_state.json` 可写且已纳入备份；多实例共享状态、集群聚合和跨设备账号关联仍未实现。

## 0N. 2.17.0 多规则 API 配额列表

### 0N.1 本地执行

```bash
./scripts/local_check.sh
go test -count=1 ./... -run 'TestAPIRate|TestStructuredAPIRate|TestNormalizeAPIRateRules'
```

预期版本为 `2.17.0`，插件包为 `shieldwaf-bt-plugin-2.17.0-linux-amd64.zip`；实际哈希以 STATE 为准。

### 0N.2 已覆盖行为

- `api_rate_rules` JSON 数组可配置多条规则；省略 `enabled` 时默认启用，省略 `ban_minutes` 时默认 10 分钟，显式 `0` 表示只限流。
- 规则 ID 自动生成/校验、重复 ID、非法路径、非法方法、非法状态码和负数阈值会在保存时被拒绝。
- 多条重叠规则按最长路径前缀选择；同一请求只进入一条结构化配额，规则键包含规则 ID 和归一化维度。
- `template` 维度可把 `/api/users/123` 与 `/api/users/456` 聚合；`path` 维度仍按实际路径计数，`prefix` 保持前缀聚合。
- 方法过滤、请求/响应统计模式、响应状态码过滤和封禁时长为 0 的行为均有测试。
- 结构化规则未匹配时回退旧单条 API 配额；管理 API 保存非法 JSON 时返回 400 且不覆盖原配置。
- 插件设置页提供总开关和 JSON 文本框，保存请求复用现有 `/api/settings` 与 Python 转发层。

### 0N.3 醒后待确认

1. 生产开启前需按真实接口路径、峰值 QPS、方法、状态码和业务轮询/令牌刷新流量设定阈值，建议先观察模式或小范围路径灰度。
2. 结构化规则启用后，命中列表的请求不再进入旧单规则；若希望旧全局规则仅作为兜底，应核对并收敛旧 `api_rate_paths`。
3. 当前面板是 JSON 文本编辑，尚未提供表格化增删、拖拽排序、规则试算和逐条启停；生产误配后的回滚需使用备份设置或清空 `api_rate_rules`。

## 0O. 2.18.0 敏感路径访问序列检测

### 0O.1 本地执行

```bash
./scripts/local_check.sh
go test -count=1 ./... -run 'TestBehaviorSequence'
```

预期版本为 `2.18.0`，插件包为 `shieldwaf-bt-plugin-2.18.0-linux-amd64.zip`；实际哈希以 STATE 为准。

### 0O.2 已覆盖行为

- 同一主体在窗口内访问达到阈值的不同敏感路径模板时，观察模式只写事件，拦截模式返回 403；启用封禁时复用统一封禁状态。
- 重复访问同一路径模板不会因请求次数增加而误触发；非敏感路径不进入序列统计。
- 默认路径归一化会把 `/admin/users/101` 与 `/admin/users/202` 聚合为同一模板，避免数字 ID 枚举被当成多个路径。
- `ip_session` 模式按 IP/Host/会话摘要隔离；会话 Cookie 缺失时回退 IP 维度，原始 Cookie 值不进入状态接口或事件详情。
- 管理 API 支持状态查询、内存计数重置；非法动作、范围、Cookie 名和负数数值会返回 400，且不覆盖旧配置。
- 插件设置页提供序列检测字段和清空状态按钮，Python 插件层提供 `reset_behavior_seq` 转发动作。

### 0O.3 醒后待确认

1. 生产开启前应先使用 `behavior_seq_action=observe` 观察真实运维、监控、统一登录跳转和扫描器流量，再切换拦截。
2. 默认路径列表不能覆盖带后缀的所有入口，例如 `/login.php` 已显式配置，但 `/.env.production`、`/backup.zip` 等需按站点实际暴露面补充。
3. 若站点使用共享 NAT、运维跳板或统一认证跳转，应先确认阈值、窗口和会话维度，避免影响正常用户；需要时用白名单或低阈值短封禁灰度。
4. 序列计数当前为进程内窗口，重启会清空；封禁状态仍持久化。若要求重启后保留未触发的滑动窗口，需要后续增加独立状态文件和停止落盘。

## 0P. 2.19.0 序列窗口持久化

### 0P.1 本地执行

```bash
./scripts/local_check.sh
go test -count=1 ./... -run 'TestBehaviorSequence'
go test -count=3 ./...
```

预期版本为 `2.19.0`，插件包为 `shieldwaf-bt-plugin-2.19.0-linux-amd64.zip`；实际哈希以 STATE 为准。

### 0P.2 已覆盖行为

- 命中后的序列桶可原子写入 `data/behavior_seq_state.json`。
- 使用同一数据目录重新构造 Server 后，仍在窗口内的 `fired` 状态和路径集合可恢复；重启后重复访问仍按拦截模式处理。
- 超过窗口起点的旧桶在加载时跳过，不会在重启后重新计数。
- 管理 API/面板重置会同步持久化空状态，重启后不会恢复旧窗口。
- 状态文件仅包含内部主体摘要、路径模板和计数元数据，不包含原始会话 Cookie。
- `config-check` 会检查 `behavior_seq_state.json` 权限；文件损坏不阻断启动，后续保存会覆盖损坏文件。

### 0P.3 醒后待确认

1. 生产备份需把 `behavior_seq_state.json` 与 `settings.json`、`secret.key`、`token`、`rate_state.json`、`bans.json`、事件和审计文件一起纳入。
2. 若生产使用多实例或共享数据目录，需确认各节点是否共享同一状态文件；当前实现是单节点本地文件，不提供集群聚合。
3. 升级后首次启动会生成状态文件；若数据目录不可写，序列检测仍可运行但重启恢复和防抖落盘会降级为仅内存状态。
4. 多实例部署不共享限流窗口；若生产为多节点/CDN 多边缘，需要后续集中式配额或网关层配额。
5. 生产插件升级、配置保存、systemd 重启、真实流量、封禁解封和 `rate_state.json` 持久化仍需授权后验证。

## 0M. 2.16.0 敏感数据加密、日志脱敏与备份恢复

### 0M.1 本地执行

```bash
./scripts/local_check.sh
go test -count=1 ./... -run 'TestRedact|TestStoreEventsAndAudit|TestSensitiveSettings|TestWrongSecretKey|TestAdminSettingsAPI'
```

预期版本为 `2.16.0`，插件包为 `shieldwaf-bt-plugin-2.16.0-linux-amd64.zip`；实际哈希以 STATE 为准。

### 0M.2 已覆盖行为

- 旧明文 `federation_token` 首次启动迁移为 AES-GCM 密文，`data/secret.key` 为 `0600`；重启可解密，重复启动保持密文。
- 错误密钥不会导致进程 panic；管理 API 仍显示“已配置”掩码，但联邦令牌无法解密，需要在备份恢复或重新填写后恢复联邦能力。
- `GET /api/settings` 不返回联邦令牌明文；面板掩码、留空保存和未修改的联邦节点 URL 脱敏值不会覆盖真实配置。
- 显式提交 `__CLEAR_SECRET__` 可清空联邦令牌；设置保存审计只记录键名。
- 事件 query、UA/detail、审计 target/detail、CSV 下载、JSON 事件导出和事件 API 读取路径会脱敏 token、Bearer、手机号、身份证、Luhn 银行卡和 URL userinfo。
- 规则检测、限流、API 配额、异常检测和代理转发仍使用原始请求；脱敏不改变拦截判定。

### 0M.3 醒后待确认

1. 生产备份必须同时包含 `data/settings.json` 与 `data/secret.key`，并确认 `token`、`rate_state.json`、`bans.json`、白名单和审计/事件文件的备份策略。
2. 历史 `events.jsonl`、`audit.jsonl` 和已导出 CSV/JSON 中的明文不会被自动改写；是否轮转、清理或离线脱敏需授权后处理。
3. 联邦令牌轮换、旧节点令牌失效、多节点密钥分发、备份加密和真实面板保存/清除流程需在生产环境验证。
4. 若后续新增 Webhook、数据库或对象存储密钥，需要扩展统一敏感键集合、掩码、审计和备份文档。
5. 生产插件安装、systemd 重启、配置迁移、`nginx -t`、reload 和真实流量验证仍需授权后执行。

## 0L. 2.15.0 路径参数模板归一化

### 0L.1 本地执行

```bash
./scripts/local_check.sh
go test -count=1 ./... -run 'TestNormalizePathTemplate|TestAPIRateTemplate|TestAPIRateExactPath|TestAPIAbuseTemplate|TestTopPaths|TestPathGroup'
```

预期版本为 `2.15.0`，插件包为 `shieldwaf-bt-plugin-2.15.0-linux-amd64.zip`；实际哈希以 STATE 为准。

### 0L.2 已覆盖行为

- `/users/123` 与 `/users/456` 在 `template` 配额维度下聚合为 `/users/{id}`。
- `path` 维度仍按实际路径分别计数，`prefix` 维度仍按最长配置前缀聚合。
- `api_abuse_path_scope=template` 时，不同数字资源 ID 可聚合触发异常检测；默认 `off` 保持旧键。
- `/api/path-stats?normalize=numeric` 可返回模板统计；`normalize=off` 返回精确路径统计。
- 原始事件仍保留 query 和实际 path，规则匹配、豁免、代理转发不受归一化影响。
- UUID 仅在 `numeric_uuid` 模式下聚合；默认 `numeric` 不聚合 UUID。

### 0L.3 醒后待确认

1. 生产开启前确认业务资源 ID 形态；若存在 `usr_123`、hash、base64 token 等参数，需要后续增加自定义归一化规则。
2. 模板聚合会降低同一接口下不同资源 ID 的配额隔离度；若业务要求按资源 ID/用户/Token 独立限流，需要后续实现更细的主体维度。
3. 路径统计当前仅返回前 50 组，完整明细仍以事件日志、事件 API 和 CSV 导出为准。
4. 生产插件安装、配置保存、`nginx -t`、reload、systemd 重启和真实流量验证仍需授权后执行。

## 0K. 2.14.0 API 路径/前缀独立限流配额

### 0K.1 本地执行

```bash
./scripts/local_check.sh
go test -count=1 ./... -run 'TestAPIRate'
```

预期版本为 `2.14.0`，插件包为 `shieldwaf-bt-plugin-2.14.0-linux-amd64.zip`；实际哈希以 STATE 为准。

### 0K.2 已覆盖行为

- `prefix` 模式下 `/api/users` 与 `/api/orders` 共享 `/api/` 配额。
- `path` 模式下不同实际路径分别计数。
- 方法过滤生效；空方法列表表示全部方法。
- `/api-evil` 不会被 `/api/` 前缀误匹配。
- 请求模式超阈值返回 `429`，封禁时长大于 0 时写入封禁；为 0 时只限流。
- 响应模式仅统计配置状态码，达到阈值后封禁后续请求。
- 解封时可清除 `api-rate` 多段限流键。

### 0K.3 醒后待确认

1. 生产开启前先观察 API 路径、方法、状态码和峰值 QPS，避免影响轮询、令牌刷新和公开接口。
2. 若 API 路径含大量路径参数，优先使用 `prefix` 模式，或后续补充路由模板归一化。
3. 多前缀不同配额、按用户/Token 配额、分布式配额和限流配置导入导出仍待实现。
4. 生产 `nginx -t`、reload、systemd 重启和插件安装仍需授权后执行。

## 0J. 2.13.0 API 异常响应与枚举爆发检测

### 0J.1 本地执行

```bash
./scripts/local_check.sh
go test -count=1 ./... -run 'TestAPIAbuse|TestPathMatchesPrefixList'
```

预期版本为 `2.13.0`，插件包为 `shieldwaf-bt-plugin-2.13.0-linux-amd64.zip`；实际哈希以 STATE 为准。

### 0J.2 已覆盖行为

- `/api/`、`/ajax/`、`/wp-json/` 等前缀下的 `401/403/404` 按 IP+Host 聚合。
- 达到阈值后写入封禁与 `APIABUSE` 事件；观察模式只记录不封禁。
- 普通页面 404、API 正常 200 不触发。
- 路径按段边界匹配，`/public/api-doc` 不会被 `/api/` 误匹配。

### 0J.3 醒后待确认

1. 生产先以观察模式运行，确认登录、令牌刷新、公开 API 和 SPA 路由的状态码分布。
2. 若存在大量正常 401/404，应提高阈值、收窄状态码或配置路径豁免。
3. 多节点部署需评估集中式限流；当前窗口和封禁均为单实例本地状态。
4. 接口签名、账号维度撞库、低速枚举和异常请求序列检测仍待实现。

## 0I. 2.12.0 限流/封禁状态持久化与重启恢复

### 0I.1 本地执行

```bash
./scripts/local_check.sh
go test -count=1 ./... -run 'TestRateLimiter|TestServerRestart|TestRateLimiterResetIP'
```

预期版本为 `2.12.0`，插件包为 `shieldwaf-bt-plugin-2.12.0-linux-amd64.zip`；实际哈希以 STATE 为准。

### 0I.2 已覆盖行为

- CC 令牌桶和滑动窗口写入 `rate_state.json`，文件权限为 `0600`。
- 新建 Server 后可恢复未过期窗口计数。
- 有效封禁在重启后继续生效；过期封禁在启动清理时移除。
- 解封会清除同一 IP 的 CC、登录等多个维度键，并保存状态。
- IP 匹配按段边界处理，`10.0.0.1` 不会误清 `10.0.0.10`。

### 0I.3 醒后待确认

1. 生产正常 `systemctl stop/start` 后检查 `bans.json`、`rate_state.json` 属主和权限。
2. 若使用多实例/多节点，当前本地限流不共享；需要另行设计 Redis/集中存储或边缘限流。
3. 异常断电场景最多可能丢失约 2 秒未防抖计数，需按实际 RPO 决定是否改为同步落盘。
4. API 异常请求序列、按路径配额和接口滥用指纹仍未实现。

## 0H. 2.11.0 管理 Token 轮换与失败限流

### 0H.1 本地执行

```bash
./scripts/local_check.sh
go test -count=1 ./... -run 'TestAdminAuth|TestRotateAdminToken'
```

预期版本为 `2.11.0`，插件包为 `shieldwaf-bt-plugin-2.11.0-linux-amd64.zip`；实际哈希以 STATE 为准。

### 0H.2 已覆盖行为

- 连续错误 token 达到默认阈值后返回 `429` 和 `Retry-After`，锁定到期后自动恢复。
- 不同直连 IP 的失败计数隔离；成功认证清除计数。
- 轮换后新 token 可通过、旧 token 立即失败，token 文件为 `0600`。
- 轮换写入审计但不记录 token 明文。
- 本地 CLI 提供 `reset-admin-token` 命令入口；本轮未在服务器执行。

### 0H.3 醒后待确认

1. 生产环境 token 文件属主、备份加密和宝塔插件读取权限需核验。
2. 若管理 API 经 Nginx/CDN 暴露，需确认边缘限流、允许来源和 HTTPS 终止配置。
3. 轮换后需同步更新所有使用旧 token 的脚本、监控或第三方集成。
4. 多管理员、MFA、token 过期、泄露检测和持久化限流仍待实现。

## 0G. 2.10.0 豁免规则校验、批量导入导出与审计

### 0G.1 本地执行

```bash
./scripts/local_check.sh
go test -count=1 ./...
python3 plugin/shieldwaf/test_nginx_sidecar.py
```

预期版本输出为 `shieldwafd 2.10.0`，插件包为 `shieldwaf-bt-plugin-2.10.0-linux-amd64.zip`（22 entries）；实际字节数和 SHA256 以本轮构建记录与 STATE 为准。

### 0G.2 已覆盖行为

- `param/field` 的 `rule_id="*"` 可保存；其他规则 ID 必须存在。
- 简单 `rule` 条目必须是 `RULE-ID:/path` 形式且引用真实规则。
- 导出 JSON 只包含可移植配置，不包含命中统计。
- 合并导入按配置语义去重，返回 `added/skipped/failed/errors`。
- replace 模式先校验全部条目；存在错误时旧配置和命中统计保持不变。
- 审计写入 `audit.jsonl`，权限为 `0600`，可通过 `/api/audit` 和面板查看。
- 面板支持导出、导入、替换开关、清空命中和刷新审计。

### 0G.3 醒后待确认

1. 真实宝塔环境中插件 Python 代理、文件上传/下载和面板 CSRF 调用需安装后验证。
2. 审计文件滚动、备份、日志采集和多管理员身份需后续实现或在生产核验。
3. 批量导入的字段级 diff 预览、导入前自动备份和导入失败回滚尚未实现。
4. 管理登录限流、token 轮换/泄露失效仍未完成。
5. 未连接服务器，未执行远程导入、部署、权限修复或 reload。

## 0F. 2.9.0 豁免命中统计与 Nginx 本地语法验证

### 0F.1 本地执行

```bash
./scripts/local_check.sh
python3 plugin/shieldwaf/test_nginx_sidecar.py
go test -count=1 ./...
```

预期版本输出为 `shieldwafd 2.9.0`，插件包为 `shieldwaf-bt-plugin-2.9.0-linux-amd64.zip`；实际字节数和 SHA256 以本轮构建记录与 STATE 为准。

### 0F.2 已覆盖行为

- 五类豁免条目命中后累计计数；同一请求内同一条豁免只记录一次。
- 最近命中时间、路径、规则 ID、来源 IP 写入内存统计并可持久化到 `whitelist_hits.json`。
- 删除白名单条目时同步删除其统计；`POST /api/whitelist/hits/reset` 可清空计数。
- 宝塔白名单表格显示命中次数、最近时间和悬停上下文。
- `nginx_sidecar.py syntax-check` 使用临时 prefix 校验公网反代片段和源站骨架，不修改系统配置、不 reload。
- WebSocket 模式超时指令重复问题已修复。

### 0F.3 待真实环境或后续版本确认

1. `whitelist_hits.json` 的属主、权限、备份和轮转策略需在生产核验；当前写入使用 `0600`。
2. 豁免新增/删除/导入导出的操作审计、规则 ID 实时校验、批量导入导出尚未完成。
3. 管理登录限流、token 轮换/泄露吊销仍待实现。
4. 真实宝塔 vhost 注入、完整 `nginx -t`、reload、CDN 网段和 WebSocket/上传压测仍需授权后在服务器执行。

## 0E. 2.8.0 Nginx 渲染片段本地语法验证

### 0E.1 本地执行

```bash
python3 plugin/shieldwaf/test_nginx_sidecar.py
python3 plugin/shieldwaf/nginx_sidecar.py syntax-check
./scripts/local_check.sh
```

本机存在 `/usr/sbin/nginx` 时，测试会用临时 prefix 分别校验：

- 公网 server 中的 ShieldWAF 反代 `location /`、真实 IP/XFF、WebSocket 与上传/超时配置；
- 内部 HTTP 源站 server 骨架。

该检查不会监听业务端口、不会修改 `/www/server/nginx` 或宝塔 vhost，也不会 reload。

### 0E.2 已修复问题

- WebSocket 模式原先可能同时输出通用 `proxy_read_timeout 300s` 与 WS 块中的 `proxy_read_timeout 3600s`，Nginx 会报 duplicate directive；现在按是否启用 WebSocket 选择一组超时值。
- 备份/恢复测试覆盖“备份 → 改写 → 从最新备份恢复 → 文件内容一致”的往返路径。

### 0E.3 醒后待真实服务器确认

1. 把渲染片段注入真实宝塔公网 server，并把原 vhost 的 PHP、静态、已有反代、证书和扩展 include 迁移到内部源站。
2. 在生产执行完整 `nginx -t`；通过后才允许 `nginx -s reload`。
3. 验证 CDN 官方网段、`X-Real-IP`/XFF 链、WebSocket 握手、大文件上传、SSE 长连接和 WAF 故障 fail-close/fail-open 行为。
4. 验证备份目录、`backup-manifest.jsonl`、恢复权限和宝塔面板重建 vhost 后的保留策略。

## 0D. 2.7.0 本地配置权限审计

### 0D.1 本地执行

```bash
./scripts/local_check.sh
```

预期版本输出为 `shieldwafd 2.7.0`，插件包为 `shieldwaf-bt-plugin-2.7.0-linux-amd64.zip`；具体字节数与 SHA256 以本轮构建记录和 STATE 为准。

### 0D.2 已覆盖行为

- 数据目录 `0700`、token 与敏感 JSON/事件文件 `0600` 时输出 `data_permissions=ok`。
- 数据目录或 token 对组/其他用户开放权限时输出 error，`config-check` 退出码为 1。
- settings、whitelist、bans、events 等普通敏感文件权限过宽时输出 warning，不阻断启动。
- 审计只读取文件元数据，不读取 token 内容，不自动执行 chmod/chown。
- 新增 `docs/SECURITY_HARDENING.md`，给出真实服务器授权后的人工收敛命令与未完成项。

### 0D.3 待真实环境验收

1. 在生产服务器核对 `data/`、历史备份、导出文件、证书私钥和规则包公钥的属主/权限。
2. 验证服务以低权限用户运行时仍能读写数据目录、日志和 PID 文件。
3. token 轮换、泄露吊销、管理登录限流和操作审计需另行排期；本轮未实现这些能力。

## 0C. 2.6.0 宝塔字段豁免表单

### 0C.1 本地检查

```bash
./scripts/local_check.sh
```

预期版本输出为 `shieldwafd 2.6.0`，插件包为 `shieldwaf-bt-plugin-2.6.0-linux-amd64.zip`；具体字节数与 SHA256 以本轮构建记录和 STATE 为准。

### 0C.2 已覆盖行为

- 白名单页可在简单 ip/path/rule 表单与结构化参数/字段表单之间切换。
- query 表单强制使用 `location=query`；body 表单支持 `body/json/form/multipart`。
- 提交字段包含 `path_prefix`、`field_name`、`rule_id`、`value_pattern`、`note`；后端兼容 `param_name`、`path`、`rule` 别名。
- 列表对结构化条目展示可读范围，删除仍按白名单 ID 调用原有接口。
- 旧版简单白名单添加流程保持不变。

### 0C.3 待真实宝塔环境验收

1. 在测试站打开插件页面，确认 CSRF token、插件 API 代理和 `data` JSON 提交在真实宝塔版本中正常。
2. 分别添加 query、JSON、form、multipart 豁免，并通过 `/api/simulate` 或测试请求验证。
3. 验证面板错误提示（非法正则、缺字段、规则不存在）能原样显示。
4. 豁免命中统计、规则 ID 校验、批量导入导出和审计仍未实现，不能视为已完成。

## 0B. 2.5.0 POST body/JSON/multipart 字段级豁免

### 0B.1 本地执行

```bash
./scripts/local_check.sh
```

实际结果以本轮构建输出和产物 SHA256 为准；预期 `gofmt`、`go vet`、`go test -count=1 ./...`、Python/Shell 检查、Linux amd64 构建和插件打包全部通过，`shieldwafd version` 输出 `shieldwafd 2.5.0`。

### 0B.2 已覆盖行为

- JSON 顶层字段与点号嵌套字段（如 `user.content`）可按 `location=json` 豁免。
- `application/x-www-form-urlencoded` 字段可按 `location=form` 豁免。
- `multipart/form-data` 普通 form-data 字段可按 `location=multipart` 豁免；boundary 大小写保持敏感。
- `location=json` 的豁免不会作用于 form 请求；值正则不匹配时仍拦截。
- `kind=field`/`kind=body_field` 管理 API、`field_name`/`param_name` 兼容别名、持久化重载和非法输入校验均有测试。
- 新增 `testdata/regression/body_field_exemptions.json`，active 用例真实执行；文件 part 与 JSON 数组语义作为 pending 保留。

### 0B.3 待真实环境验收

1. 用真实框架的 JSON 解析、表单编码和 multipart 边界验证字段路径与编码一致性。
2. 对富文本/代码片段字段确认上游服务端消毒、输出编码、文件上传限制和业务授权；未确认前不要使用 `rule_id="*"`。
3. 验证 body 字段豁免不会绕过同一请求中的 query、Header、Cookie、路径、文件 part、封禁/CC 逻辑。
4. multipart 文件内容、JSON 数组、同名多值严格语义、字段名大小写归一化仍需后续实现或产品确认。
5. 宝塔 HTML 字段表单尚未接入；当前使用管理 API/JSON 持久化，不能视为面板一键配置已完成。

## 0A. 2.4.0 URL 参数级豁免与误拦回归库

### 0A.1 本地执行

```bash
./scripts/local_check.sh
```

实际结果：

- `gofmt`、`go vet`、`go test -count=1 ./...` 均通过，`ok github.com/ikkjz/shieldwaf`。
- Python 渲染器测试与 Shell 语法检查通过。
- Linux amd64 构建成功，`shieldwafd version` 输出 `shieldwafd 2.4.0`。
- 插件包：`dist/shieldwaf-bt-plugin-2.4.0-linux-amd64.zip`，18 entries，3,015,315 bytes（约 2.88 MiB）。
- 二进制 SHA256：`6668698f61f1d73b4ed9e964c92b00d97d0aeb73aa9892fe1dc9472b24b1329e`。
- 插件 SHA256：`591b1655c775d1a21a1a0f240c58e715088061ec9d2817387a14cf07088e3bb6`。

### 0A.2 已覆盖行为

- 精确路径、`/api/*` 段边界前缀、参数名、规则 ID、值正则组合匹配。
- 豁免只作用于指定参数和规则；其他参数、路径和规则仍会拦截。
- `rule_id="*"` 可显式豁免该参数命中的全部规则，文档要求优先精确规则。
- 参数豁免持久化到 `whitelist.json`，重载后正则恢复。
- JSON 回归库 `testdata/regression/url_param_exemptions.json` 中 6 个 active 用例真实执行，4 个 pending 用例显式 skip 并记录未实现语义。
- 管理 API 支持 `kind=param` 与 `path_prefix/param_name/rule_id/value_pattern`，兼容 `path/rule` 别名。

### 0A.3 待真实环境验收

1. 从生产事件中选取确认合法的参数误拦样本，先在 `simulate`/测试站复现，再添加最小范围豁免。
2. 验证参数豁免不会绕过同一请求中的其他参数、body、UA、Header、路径和封禁/CC 逻辑。
3. 对富文本/HTML 参数确认上游服务端消毒、输出编码和 CSP；未确认前不要使用 `rule_id="*"`。
4. body 字段、JSON path、multipart 字段、参数名大小写和同名多值严格语义仍待后续实现/确认。
5. 宝塔 HTML 尚未提供参数豁免表单；当前使用 API/JSON 持久化，不能视为面板一键配置已完成。

## 0B. 2.3.0 可信代理 CIDR / 真实 IP 透传增量

### 0.1 本地执行

在仓库根目录执行：

```bash
./scripts/local_check.sh
```

实际结果：

- `gofmt -l .`：通过，无输出。
- `go vet ./...`：通过。
- `go test -count=1 ./...`：`ok github.com/ikkjz/shieldwaf`。
- Python 编译与渲染器单元测试：通过（4 项）。
- `bash -n`：通过。
- Linux amd64 构建成功，`shieldwafd version` 输出 `shieldwafd 2.3.0`。
- 插件包：`dist/shieldwaf-bt-plugin-2.3.0-linux-amd64.zip`，16 entries，3,003,368 bytes（约 2.86 MiB）。
- 二进制 SHA256：`5679dc39fb2a6692f63b534e850ad9137633748ce7f0c90be630e49cbfe4dee6`。
- 插件 SHA256：`0f79d9fadac09ddb6f2f61a833c86b00bf414f32438aafeac39c83cd5d5e58b2`。

额外 CLI 冒烟：

```bash
SHIELDWAF_INTEGRATION_MODE=sidecar \
SHIELDWAF_TRUSTED_PROXY_CIDRS='10.0.0.0/8,203.0.113.0/24' \
./dist/shieldwafd-linux-amd64 config-check
```

输出包含：

```text
trust_proxy=true real_ip_header="X-Real-IP" trusted_proxy_cidrs=10.0.0.0/8,203.0.113.0/24
config check passed（未启动服务、未读取 token）
```

非法 CIDR：

```bash
SHIELDWAF_INTEGRATION_MODE=sidecar \
SHIELDWAF_TRUSTED_PROXY_CIDRS='10.0.0.0/8,bad' \
./dist/shieldwafd-linux-amd64 config-check
```

退出码为 1，并输出：

```text
errors:
  - SHIELDWAF_TRUSTED_PROXY_CIDRS 含无法解析的条目: bad
```

### 0.2 单元测试覆盖

- `parseCIDRList`：IPv4/IPv6 CIDR、裸 IPv4 `/32`、裸 IPv6 `/128`、非法条目收集。
- 可信 CIDR 直连：命中网段时采信自定义 `CF-Connecting-IP`；非可信 TCP 对端即使携带相同头也回退 `RemoteAddr`。
- XFF 右向左校验：跳过右侧 loopback/可信 CIDR；最左伪造 IP 不覆盖右侧真实客户端；整条链均可信时回退最左合法 IP；IPv6 方括号可解析。
- takeover 模式：未配置 CIDR 时保留旧行为；配置 CIDR 后仅命中网段的直接对端可使用代理头。
- 环境变量：`SHIELDWAF_TRUSTED_PROXY_CIDRS` 与单数 `SHIELDWAF_TRUSTED_PROXY_CIDR` 解析、非法值记录。
- 配置自检：非法 CIDR 报错；sidecar 非 loopback 监听但已配置 CIDR 时不再误报缺少可信网段。
- Python 渲染器：`--trusted-cidrs` 写入 env；空 CIDR 仅输出注释示例；默认 location 覆盖 XFF，`--xff-append` 保留追加模式。

### 0.3 真实服务器待验收（未执行）

1. 核对 CDN/云 LB 官方回源网段，仅把实际直连 WAF 的网段加入 `SHIELDWAF_TRUSTED_PROXY_CIDRS`；若 CDN 后仍经过本机 Nginx，应在 Nginx 用 `real_ip` 模块，而不是把 CDN 网段填入 WAF。
2. 部署后执行 `shieldwafd config-check`，确认 CIDR 规范化输出且无非法条目 error。
3. 从非可信 IP 直连 WAF 端口并伪造 `X-Real-IP`/`X-Forwarded-For`，事件 IP 应仍是 TCP 对端。
4. 从 CDN/LB 或模拟可信 CIDR 直连，确认真实客户端 IP、XFF 链和封禁/限流事件均按预期记录。
5. 验证 CDN 官方网段变更、IPv6 网段、多层代理和 `X-Real-IP` 为空/非法时的回退。
6. 防火墙/安全组仍应限制 WAF 端口；CIDR 是应用层信任边界，不替代网络层访问控制。

## 1. 推荐部署形态

```text
客户端 / CDN
  │ HTTPS 443（宝塔 Nginx 终止 TLS、SNI、证书续期不变）
  ▼
宝塔 Nginx 公网 server（80/443）
  │ proxy_pass http://127.0.0.1:18081
  │ 注入 X-Real-IP / X-Forwarded-For / X-Forwarded-Proto / X-Forwarded-Host
  ▼
ShieldWAF sidecar（shieldwafd，默认仅 127.0.0.1:18081）
  │ 规则检测、CC/限流/封禁/响应扫描等
  ▼
内部 Nginx 源站（127.0.0.1:18080，可选 HTTPS 18443）或原业务上游
```

该形态不抢占公网 80/443，但仍有一次本机内部代理跳数。真正的 Nginx 内检测需要 OpenResty/Lua 或 C 模块，不属于本小版本。

## 2. 本地已执行命令

在仓库根目录执行：

```bash
./scripts/local_check.sh
```

该脚本依次执行：

1. `gofmt -l .`，存在未格式化文件即失败；
2. `go vet ./...`；
3. `go test -count=1 ./...`；
4. Python 编译检查；
5. Shell 语法检查；
6. `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.Version=2.2.1"`；
7. 执行 `scripts/build_plugin.py` 生成宝塔插件 zip。

本次实际结果：

- `gofmt`：通过，无输出。
- `go vet ./...`：通过。
- `go test -count=1 ./...`：`ok github.com/ikkjz/shieldwaf`。
- Python `py_compile`：通过。
- `bash -n`：通过。
- Linux amd64 二进制构建成功，`shieldwafd version` 输出 `shieldwafd 2.2.1`。
- 插件 zip 由打包脚本生成：`dist/shieldwaf-bt-plugin-2.2.1-linux-amd64.zip`，16 个条目，约 2.99 MiB。
- 额外手工冒烟：合法 sidecar 配置执行 `config-check` 返回 0；非法端口/模式/请求体限制会输出原始值告警和 error，并以退出码 1 结束；`shieldwaf config-check` shell 封装可正常调用。

## 3. 已覆盖的行为

### 3.1 Go 运行时

新增 `go/sidecar_test.go`，覆盖：

- sidecar 模式默认监听 `127.0.0.1:18081`、默认关闭 WAF HTTPS、默认信任代理；
- 显式环境变量覆盖条件默认值；
- `SHIELDWAF_REAL_IP_HEADER=""` 可禁用真实 IP 头并回退 XFF；
- sidecar 下仅 loopback TCP 对端可采信代理头，非 loopback 伪造 `X-Real-IP`/XFF 被忽略；
- takeover 模式保留旧的 `TrustProxy=false` 行为；
- `UPSTREAM_SCHEME=http` 时即使可信 `X-Forwarded-Proto: https` 也强制 HTTP 回源；
- `auto` 模式在可信 loopback 代理携带 `X-Forwarded-Proto: https` 时选择 HTTPS 上游；
- 可信代理场景保留原始 `X-Forwarded-Proto`/`X-Forwarded-Host`；
- Upgrade 请求可被识别并跳过 body 全量缓冲；
- `/api/overview` 暴露 `integration_mode`、`listen_host`、`upstream_scheme`、`waf_listen`；
- sidecar 下 `shieldwafd takeover` 被拒绝且不修改配置/不创建 takeover 备份；
- sidecar 下 `restore` 仍可执行。

### 3.2 配置自检

新增 `shieldwafd config-check`（别名 `check-config`）与 `shieldwaf config-check`：

- 不启动服务、不读取 token，只输出有效配置和风险告警；
- 检查端口范围、请求体限制、超时、非法整数/布尔/枚举环境变量；
- sidecar 下提示非 loopback 监听、未开启 `TRUST_PROXY`、HTTP-only 源站使用 `auto` 回源等部署风险；
- `go/config_check_test.go` 覆盖合法默认值、范围错误、信任边界告警和原始非法变量。

### 3.3 插件助手与 Shell

本地临时目录已验证：

- `nginx_sidecar.py render-all` 生成公网 location、HTTP/HTTPS 源站骨架、env、WebSocket map 和 `MANIFEST.json`；
- `backup` 生成带时间戳的备份文件；
- `restore --apply` 可将测试修改恢复为备份内容；
- `clean-generated --apply` 只删除 `MANIFEST.json` 登记且位于生成目录内的文件；
- `shieldwaf.sh sidecar-enable` 可在隔离的 `SHIELDWAF_HOME` 下渲染产物，不触碰宝塔 vhost、不 reload；
- `sidecar-disable --apply --restore-vhost <file>` 可调用助手恢复指定备份；
- `sidecar-disable` 默认 dry-run，不会写文件或 reload。

## 4. 建议的真实服务器验收用例（醒后授权后执行）

> 以下均未在本地产物中执行；需要用户明确授权后再连接服务器。

1. **端口与进程**
   - `ss -lntp | grep -E ':(80|443|18081|18080|18443)\b'`；
   - 确认 80/443 属于宝塔 Nginx，18081 属于 `shieldwafd`，18080/18443 为内部源站。
2. **配置语法与灰度**
   - 先在测试站点或单域名执行 `nginx -t`；
   - 备份原 vhost 后再人工注入 location/内部源站；
   - `nginx -t` 通过后才 `nginx -s reload`。
3. **HTTPS/SNI/证书**
   - 验证主域、子域、通配符证书、续期后宝塔重载；
   - 确认 Nginx 到 WAF 使用明文 loopback 时无需复制公网私钥；若启用 Nginx→WAF TLS，单独校验证书链和 `proxy_ssl_verify`。
4. **真实 IP/CDN**
   - 直连和 CDN 两种链路分别检查事件中的客户端 IP；
   - CDN 场景需按 CDN 官方可信网段配置 `X-Forwarded-For`/`CF-Connecting-IP` 等信任边界，不能只依赖当前 loopback 规则。
5. **拦截与观察**
   - 用 SQL/XSS 等受控测试请求验证 block/observe/off 三档；
   - 验证白名单、规则停用、站点模式和事件日志。
6. **WebSocket/SSE**
   - 验证握手、心跳、断线重连和长连接超时；
   - SSE 需关闭响应缓冲并调大 `proxy_read_timeout`/WAF 上游超时。
7. **上传与大请求**
   - 对齐 Nginx `client_max_body_size`、WAF `SHIELDWAF_BODY_HARD_LIMIT`、PHP `upload_max_filesize`/`post_max_size`；
   - 测试超限返回码、上传耗时、内存占用和断点/重试行为。
8. **响应扫描**
   - 验证文本响应可扫描；确认 gzip/二进制/超大响应/流式响应的实际行为；
   - 如业务依赖压缩，检查 Nginx 与 WAF 响应缓冲后的压缩行为。
9. **故障与回滚**
   - 停止 WAF 验证默认 fail-close（Nginx 502）或显式 fail-open 备份上游；
   - 执行 `shieldwaf sidecar-disable --apply --restore-vhost <原vhost> --reload`；
   - 若此前处于 takeover，先 `shieldwaf restore`，确认公网 vhost 与监听恢复。
10. **宝塔面板重建配置**
    - 在宝塔中修改站点设置/续期证书后复查手工注入是否被覆盖；
    - 长期方案应把自定义配置放入宝塔认可的 include/extension 目录。

## 5. 回滚路径

- 仅清理 sidecar 生成文件：

  ```bash
  shieldwaf sidecar-disable --apply
  ```

- 恢复指定宝塔 vhost 备份并受控 reload：

  ```bash
  shieldwaf sidecar-disable \
    --apply \
    --restore-vhost /www/server/panel/vhost/nginx/<域名>.conf \
    --reload
  ```

- 若仍处于原 takeover 模式或需要应急恢复：

  ```bash
  shieldwaf restore
  # 或 emergency
  shieldwaf emergency
  ```

- 备份默认位置：
  - sidecar vhost 备份：`/www/server/panel/vhost/nginx/.shieldwaf-sidecar-backup/`；
  - 助手生成目录：`/www/server/shieldwaf/sidecar/`；
  - 原 takeover 备份：各 vhost 旁的 `.shieldwaf-backup/`。

## 6. 已知限制与未完成项

- 首版不自动完整改写宝塔 vhost，不自动创建内部源站 server；复杂 PHP、静态文件、已有反代、正则 location、HTTPS 跳转和宝塔重建配置仍需人工处理。
- 跨容器/跨主机部署时，loopback 可信代理边界不成立；需要另行设计内网可信代理、TLS、真实 IP 头和防火墙策略。
- WebSocket 仅握手阶段检测；升级后消息内容不解析。
- 请求体/响应体缓冲可能影响大文件、SSE、长轮询和流式响应，需要真实业务压测。
- 未进行生产远程验证；所有服务器操作、密钥、证书、CDN 网段、防火墙和生产端口确认均留待用户醒后授权。
- 插件页面暂未增加 sidecar 一键按钮；当前入口为 CLI 和 Python 方法，避免把未完整自动注入的功能暴露为“一键启用”。

## 7. 交付物

- Go 运行时：`go/config.go`、`go/main.go`、`go/proxy.go`、`go/admin.go`、`go/sidecar_test.go`。
- 插件与脚本：`plugin/shieldwaf/nginx_sidecar.py`、`shieldwaf.sh`、`shieldwaf_main.py`、`install.sh`、`sidecar.env.example`。
- Nginx 模板与文档：`deploy/nginx-sidecar/`、`docs/NGINX_SIDECAR.md`、`docs/INSTALL_BT.md`、`README.md`。
- 验收与变更：`docs/ACCEPTANCE_SIDECAR.md`、`CHANGELOG.md`、`scripts/local_check.sh`。
- 本地产物：`dist/shieldwafd-linux-amd64` 与 `dist/shieldwaf-bt-plugin-2.2.1-linux-amd64.zip`。
