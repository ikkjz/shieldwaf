# ShieldWAF 八小时本地迭代验收报告（2.31.0）

- 验收窗口：2027-01-01 01:40–09:40（Asia/Shanghai）
- 报告生成：2027-01-01 07:25（Asia/Shanghai）
- 验收性质：仅云电脑本地开发、测试、构建、打包与临时目录冒烟；**未连接或修改任何远程服务器**。
- 安全边界：未记录 SSH、面板、数据库、WAF token、密码、私钥或会话凭证；夜间未进行远程部署、证书、密钥或生产 reload 操作。

## 1. 最终结论

`2.31.0` 已完成本地全量校验、Linux amd64 交叉构建、宝塔插件打包和干净源码归档，可作为**待用户醒后授权部署/灰度的本地候选包**，但不能视为已在真实宝塔、Nginx、站点流量或生产证书环境验证通过。

本版本保留原 takeover 模式，同时提供“宝塔 Nginx 继续监听公网 80/443、ShieldWAF 仅监听本机 sidecar 端口并回源”的保守集成方案。该方案仍存在 `Nginx → ShieldWAF → 源站` 的内部代理跳数，不是零代理 Nginx 内检测；真正无独立 WAF 进程的 inline 检测仍需 OpenResty/Lua 或 Nginx C 模块，当前未作为最小可回滚版本落地。

## 2. 本轮最终新增

### 2.31.0 事件分布汇总

- `GET /api/stats?hours=24` 新增 `summary`，包含：
  - `total`
  - `by_action`
  - `by_category`
  - `by_host`
  - `by_status`
  - `since`
- 宝塔插件概览页新增“近 24 小时事件分布”，各维度按数量降序展示前 8 项。
- 汇总只返回维度键和计数，不返回 IP、路径、查询参数、User-Agent、请求体或事件明细。
- 新增 `docs/EVENT_SUMMARY.md`、Go 聚合测试和管理 API 测试；插件包条目数为 37。

### 2.30.0 压缩包上传检测

- 支持 ZIP 中央目录、TAR 条目头、GZIP/TAR.GZ/TGZ 流式结构统计。
- 覆盖压缩包路径穿越、危险/双扩展名、条目数、解压体积、异常压缩比和解析大小上限。
- 默认关闭；启用后继承 `observe/block` 动作，支持 `file.archive` 字段豁免；事件不记录外层文件名或压缩包条目名。

## 3. 八小时迭代覆盖范围

详细逐版本记录见根目录 `CHANGELOG.md` 与 `docs/ACCEPTANCE_SIDECAR.md`。本次累计落地的主要能力包括：

1. **Nginx 入口与回滚**
   - 宝塔 Nginx 保留公网 80/443 的 sidecar 模板、渲染器、备份/恢复、`nginx -t` 本地语法验证和人工确认流程。
   - 原 takeover/restore、应急还原和 vhost 备份能力保留。
   - 可信代理/CDN CIDR、真实客户端 IP、X-Real-IP 回退、WebSocket 升级透传和 loopback 信任边界。

2. **规则、误拦治理与回归矩阵**
   - query/body/json/form/multipart 字段级豁免、参数名/规则 ID/值正则。
   - 豁免命中统计、规则 ID 校验、JSON 导入导出/合并/replace、审计日志和面板入口。
   - 18 个数据驱动攻击/合法边界用例，以及 API 阈值、短 Bearer、requestId 等误报边界测试。

3. **CC、API、Bot/行为防护**
   - 限流与封禁状态持久化、重启恢复、过期清理和解封联动。
   - API 异常响应/枚举爆发检测、按路径/前缀/模板的独立配额、多规则 API 配额、只读试算。
   - 敏感路径/认证端点序列检测、登录失败→敏感操作关联、HTTP 200 响应体业务失败码识别。
   - 自定义路径正则/命名模板、行为序列状态持久化和面板配置。

4. **上传与响应安全**
   - multipart 文件名、扩展名、Content-Type、魔数不一致检测。
   - ZIP/TAR/GZIP 压缩包结构与资源消耗检测。
   - 响应敏感凭据/私钥泄露检测、observe/redact/block、每 Host 站点策略覆盖；脱敏不替代真实凭据轮换。

5. **数据保护、备份与运维**
   - federation token 静态加密、secret.key/token 权限收敛、管理 API/事件/导出/审计脱敏。
   - 加密完整备份、安全恢复、脱敏配置导出和本地恢复演练。
   - 管理 token 轮换、旧 token 立即失效、管理接口失败锁定。
   - 配置权限检查、Nginx 片段本地语法检查、Shell/Python/JS 检查、Linux 构建和插件打包。

## 4. 已执行的本地验证

### 4.1 Go 全量测试

```bash
cd go
go test -count=3 ./...
```

结果：`ok github.com/ikkjz/shieldwaf 5.359s`（2.31.0 最终代码）。

### 4.2 本地完整检查与打包

```bash
./scripts/local_check.sh
```

结果：通过。覆盖：

- `gofmt -l .`
- `go vet ./...`
- `go test -count=1 ./...`
- Python 编译与插件转发/侧车/设置测试
- 内联 JS `node --check`
- Shell 语法检查
- Linux amd64 静态构建：`shieldwafd 2.31.0`
- 加密备份/恢复/脱敏导出演练
- Nginx sidecar 渲染片段临时目录 `nginx -t`
- 宝塔插件打包：37 entries

说明：Nginx 测试中的 `could not open error log file: /var/log/nginx/error.log` 是云电脑普通用户无法写系统日志目录的告警；测试配置已指定临时 error log，且最终均输出 `syntax is ok` / `test is successful`，不影响本地片段语法结论。

## 5. 交付物与校验值

最终文件位于：

```text
/home/user/Doubao/chats/38457006399513602/shieldwaf-iteration/artifacts/
```

- `shieldwaf-2.31.0-source.zip`：干净源码 zip，排除 `.git`、`dist`、`__pycache__`、`.pyc`、Windows 测试二进制和压缩包产物。
- `shieldwaf-bt-plugin-2.31.0-linux-amd64.zip`：宝塔插件包，37 entries。
- `shieldwafd-2.31.0-linux-amd64`：Linux amd64 二进制。
- `SHA256SUMS-FINAL-2.31.0.txt`：上述文件 SHA256。

具体哈希以 `SHA256SUMS-FINAL-2.31.0.txt` 为准；源码 zip 在本报告写入后重新归档，因此其最终哈希记录在该清单和 `STATE.md` 中。

## 6. 未完成与醒后待确认

以下事项均未在夜间执行，也不构成已授权远程操作：

1. 真实宝塔服务器安装/升级插件、`nginx -t`、reload、systemd 重启、证书申请/替换和生产灰度。
2. 生产备份必须同时包含 `data/settings.json`、`data/secret.key`、`data/token`、`rate_state.json`、`behavior_seq_state.json`、白名单、审计和事件文件；加密备份口令需离线保管，丢失不可恢复。
3. sidecar 端口、内部 origin、WebSocket/SSE 超时、上传体积、响应扫描限制、WAF 故障时 fail-open/fail-close 策略需按真实站点确认。
4. 2.17–2.31 的新增检测默认多为关闭或 observe；上线前需用真实业务路径、登录表单、移动端 token 刷新、API 轮询、上传字段、压缩包、响应体和公开文档示例做灰度误报核对。
5. API 配额、路径模板、行为序列、登录关联、响应凭据扫描、嵌套 body、上传元数据和压缩包检测均需按真实路由与字段样本调优；字段豁免、路径模板和站点规则顺序需在生产配置前复核。
6. 联邦令牌轮换、多节点密钥分发、远程备份/对象存储加密、自动轮转、审计长期归档、多管理员/MFA、token 过期与泄露异常检测、集群聚合仍需后续版本或真实环境验证。
7. 压缩包检测不支持 RAR/7z、加密包、分卷包、嵌套压缩包、实际解压落盘、图片马或文档漏洞检测；上传图片马、文档宏和完整解压沙箱仍未覆盖。
8. 加密备份恢复、远程传输、自动轮转和生产 restore 只完成本地合成数据演练；真实数据一致性、停写窗口、文件属主和恢复流程需授权后验证。

## 7. 建议的醒后验收顺序

1. 先在测试站或低风险域名执行 `shieldwaf config-check`，确认数据目录权限、sidecar 端口、回源协议、真实 IP 头和可信代理边界。
2. 备份原宝塔 vhost 与 `data/`，人工确认 sidecar 注入位置；执行 `nginx -t`，通过后才 reload。
3. 先保持新增检测为 observe，验证 HTTPS/SNI、CDN 真实 IP、WebSocket/SSE、上传大小、响应扫描、事件落盘和面板转发。
4. 灰度 block 前配置字段/路径/Host 豁免，并验证拦截页、人机验证、解封、封禁持久化和回滚。
5. 若配置或 reload 失败，使用原 takeover/restore、sidecar disable/restore 或应急还原流程恢复宝塔 Nginx 直连。

## 8. 已知限制总览

- 本版本是本地开发与测试交付，不代表完整渗透测试、零误拦或所有商用 WAF 能力已对齐。
- 攻击矩阵和单元测试覆盖最小特征样本；真实业务请求、鉴权态、上传文件、压缩包、流式/压缩响应和复杂编码仍需生产回放。
- 面板仍有部分高级配置以 JSON 文本为主；可视化规则排序、表格编辑、阈值累计回放和自定义 Host 正则/路径排除尚未完成。
- 事件汇总仅覆盖当前内存事件环，不是长期历史报表；日志轮转后的历史聚合需另做持久化方案。
- 所有远程部署、服务器连接、密钥/证书操作均需用户醒后明确授权；夜间未连接服务器、未部署、未读取或修改生产密钥。
