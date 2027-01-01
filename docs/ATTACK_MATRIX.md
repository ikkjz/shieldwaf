# 攻击模拟与误拦回归矩阵

适用版本：`2.25.0` 起。矩阵只在本地测试中构造 HTTP 请求并运行规则引擎，不连接远程服务器、不发起真实攻击流量。

## 1. 数据文件与执行入口

- 机器可读矩阵：`testdata/regression/attack_matrix.json`
- Go 执行器：`go/attack_matrix_test.go`
- 执行命令：

```bash
go test -count=1 ./... -run TestAttackSimulationBoundaryMatrix
go test -count=3 ./... -run 'TestAttackSimulationBoundaryMatrix|TestAttackMatrixAPIAutomationAndSecretBoundary'
```

每个用例包含：

- `id`：稳定用例编号。
- `status`：`active` 或 `pending`；`pending` 必须填写 `skip_reason`，测试显式跳过。
- `category`：攻击或误拦类别。
- `method` / `url` / `body` / `headers` / `ip`：本地模拟请求。
- `expected_action`：`block` 或 `pass`。
- `expected_rule` / `expected_rule_prefix`：可选的精确规则 ID 或前缀断言。
- `expected_category`：可选的规则类别断言。
- `expected_matches_min`：可选的最小命中规则数断言。

## 2. 当前覆盖范围

### 2.1 攻击样本

- SQL 注入：URL 编码 OR 条件、`UNION SELECT`。
- XSS：`<script>` 与 SVG 事件属性变体。
- 命令执行：查询参数中的分号命令拼接。
- 路径穿越：编码 `../` 与直接访问 `/etc/passwd`。
- 文件上传：可执行扩展名、文件名目录穿越；multipart 普通字段和文件内容按现有规则引擎扫描。
- 敏感文件：`.env` 探测。
- 扫描器：明确的 sqlmap User-Agent。
- 头部注入：Log4j/JNDI 特征。

### 2.2 合法边界样本

- 正常数字 API 资源 ID 与分页参数。
- 技术文章中单独出现 `select` 单词，但不存在 `UNION SELECT` 等注入结构。
- 合法富文本中的 `<p>`、`<em>` 标签。
- 普通分类字段 `category=electronics`，不含命令分隔符。
- 合法 PDF 上传文件名和二进制占位内容。
- 按日期分目录的静态资源路径。

### 2.3 行为层边界

`TestAttackMatrixAPIAutomationAndSecretBoundary` 额外验证：

- API 异常响应在第 2 次时不应提前封禁，达到阈值后才封禁。
- 短 Bearer 占位文本和业务 `requestId` 不应被响应凭据扫描器误判为高置信凭据。

## 3. 维护规则

1. 新增攻击样本时优先断言稳定的 `expected_rule` 或 `expected_rule_prefix`；如果多条规则可能同时命中，使用类别和最小命中数，避免把规则排序变成脆弱测试。
2. 新增误拦样本时必须同时保留对应攻击样本，防止为了让合法请求通过而关闭整类规则。
3. 对需要真实后端、真实文件解析、压缩响应、流式响应或第三方 SDK 才能确认的样本，标记为 `pending` 并写明原因，不能伪造通过。
4. 矩阵中的请求均为本地构造的最小特征样本，不代表完整渗透测试；生产仍需用真实业务请求、鉴权状态和响应编码做灰度核对。

## 4. 已知限制

- 当前请求体规则主要覆盖 WebShell、上传文件名等少数高置信模式；JSON/form 中的 SQLi/XSS 仍主要依赖 URL/query 规则，不能把本矩阵理解为完整 API 安全测试。
- multipart 文件二进制内容、魔数校验、图片马、压缩包内容和真实上传解析尚未形成独立文件安全检测。
- API 滥用、API 配额、行为序列、登录失败关联和响应凭据扫描的完整行为测试仍分别位于对应 `*_test.go` 文件；本矩阵只沉淀关键边界，不替代专项测试。
