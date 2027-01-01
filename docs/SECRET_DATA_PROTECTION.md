# 敏感数据保护、静态加密与日志脱敏

适用版本：`2.16.0` 起。本文只描述本地实现与备份恢复要求；不包含远程操作、真实密钥或密码。

## 1. 实现范围

### 1.1 设置中的联邦密钥

- `federation_token` 属于敏感设置。
- 服务首次启动时，如果 `data/settings.json` 中仍是明文，会自动迁移为 AES-256-GCM 密文：
  - 密文格式：`enc:v1:<base64(nonce)>.<base64(ciphertext)>`。
  - 密钥文件：`data/secret.key`，权限强制为 `0600`。
  - 数据目录建议保持 `0700`。
- 运行时内存中的设置仍为明文，保证联邦推送、规则引擎和现有业务逻辑无需改造；落盘的 `settings.json` 只保存密文。
- `GET /api/settings` 与插件面板不返回联邦令牌明文，统一显示 `********`。
- 面板保存时：
  - 未修改的掩码或空值不会覆盖原密钥；
  - 输入新值会替换密钥；
  - 点击“清除”会填入显式清除标记 `__CLEAR_SECRET__`，由后端清空；
  - 保存审计只记录变更的设置键名，不记录密钥值。
- `federation_peers` 中的 URL userinfo（例如 `https://user:pass@host`）和查询参数中的 token 会在管理 API 回显时脱敏；未修改的脱敏回显不会写回。

### 1.2 事件、导出、审计和面板

以下读取/导出路径统一执行脱敏：

- 管理 API `/api/events`；
- CSV 导出 `/api/export/events`；
- 插件面板事件表格；
- CLI `events` 命令（经管理 API 读取）；
- `audit.jsonl` 的 API 读取结果；
- 审计写入前的 `target`、`detail` 文本。

覆盖的常见敏感形态包括：

- URL query 中的 `token`、`access_token`、`api_key`、`password`、`secret`、`authorization` 等键；
- `Authorization: Bearer ...` 和常见 `token=`、`password=`、`secret=`、`api_key=` 文本；
- 手机号；
- 带出生日期格式的居民身份证号；
- 通过 Luhn 校验的 16–19 位银行卡号；
- 联邦节点 URL 中的 `user:pass@host`。

脱敏发生在事件写入和读取层。规则检测、限流键、API 配额键、封禁原因、代理转发和原始请求处理仍使用内存中的原始请求，不会因为日志脱敏而改变拦截结果。

### 1.3 响应凭据/私钥泄露扫描

`2.23.0` 起支持在响应体缓冲后识别高置信凭据形态。该能力默认关闭；即使开启，默认动作也是 `observe`，只记录事件和审计，不改写响应，避免在未完成真实业务灰度时影响页面或 API。

配置项：

- `secret_scan_enabled`：`0/1`，默认 `0`。
- `secret_scan_action`：`observe`（默认）、`redact`、`block`。
- `secret_scan_types`：逗号分隔类型；默认 `aws,github,jwt,bearer,private_key`。
  - `aws` / `aws_access_key`：AWS Access Key ID。
  - `github` / `github_token`：GitHub 经典或 Fine-grained PAT 前缀。
  - `jwt`：三段式 JWT 结构。
  - `bearer` / `bearer_token`：较长的 `Authorization: Bearer ...`。
  - `private_key`：PEM 私钥块。
  - `aws_secret_key`：可选的 AWS Secret Access Key 赋值。
  - `generic` / `generic_secret_assignment`：可选通用密钥赋值；默认不启用，避免把长 UUID、业务编号或示例占位符误判为密钥。
- `secret_scan_limit`：响应体扫描上限，默认 `524288`，最大 `4194304` 字节。
- `secret_scan_hosts`：可选 Host 范围；空表示全部站点，支持精确域名和 `*.example.com` 子域名后缀。

行为说明：

- `observe`：保留原始响应，事件规则 ID 为 `RESP-SECRET-LEAK`，动作记录为 `observe`。
- `redact`：仅把命中的凭据值替换为 `[REDACTED:<TYPE>]`；JSON 字段名、HTML 结构和非敏感业务文本保持不变，并同步更新 `Content-Length`。
- `block`：返回 `451` 拦截页。
- 压缩响应（如 `gzip`）、非文本响应、未知长度响应和超过扫描上限的响应会跳过，避免解压或大响应拖慢代理。
- 事件 `detail` 和审计只记录命中类型、动作、Host 和生效策略来源，不写凭据原文。
- 响应扫描发生在代理响应返回阶段；规则引擎、请求体检测、登录失败识别和原始请求转发不受影响。
### 1.4 每 Host 凭据扫描策略覆盖（2.24.0）

`2.24.0` 起可通过 `secret_scan_site_rules` 为不同 Host 配置独立动作、类型、上限和开关。规则为 JSON 数组，按数组顺序首条匹配；未填写的字段继承全局配置。

```json
[
  {
    "id": "api-redact",
    "name": "API 站点脱敏",
    "enabled": true,
    "hosts": ["api.example.com", "*.api.example.com"],
    "action": "redact",
    "types": ["jwt", "bearer"],
    "limit": 1048576
  },
  {
    "id": "legacy-off",
    "name": "旧站关闭响应凭据扫描",
    "enabled": false,
    "hosts": ["legacy.example.com"]
  }
]
```

- `hosts` 支持数组或逗号分隔字符串；`host` 单字段也可作为兼容别名。
- `enabled=false` 可对匹配 Host 关闭扫描；显式空 `types` 会被管理 API 拒绝，应改用 `enabled=false`。
- 站点规则可覆盖全局 `secret_scan_hosts` 范围：命中站点规则的 Host 即使不在全局 Host 列表中也会使用该规则；未命中任何站点规则时仍回退全局 Host 范围。
- 全局总开关 `secret_scan_enabled=0` 时，站点规则不能单独启用扫描，避免绕过全局开关。
- 规则 ID 缺省时自动生成 `SECRET-SITE-01` 等；最多 12 条、8192 字节，ID 唯一且只允许字母、数字、`_`、`-`。
- 非法 JSON、未知 action/type、非法 limit/Host、重复 ID、空 Host 或显式空 types 会返回 `400`，且不会覆盖已保存配置。
- 面板“凭据扫描 Host 策略 JSON”文本框可直接编辑；保存后由管理 API 规范化为紧凑 JSON。

上线前必须用真实业务响应灰度核对：公开文档示例、前端公钥、JWT 演示 token、第三方 SDK 标识、测试账号返回值和合法的长 Bearer 会话字段都可能触发规则。若出现误报，优先关闭对应 `secret_scan_types` 或收窄 `secret_scan_hosts`，不要直接使用 `block`。

## 2. 备份与恢复

`2.26.0` 起提供本地加密完整备份和脱敏配置导出 CLI，详见 [BACKUP_RECOVERY.md](BACKUP_RECOVERY.md)。加密备份使用口令派生 AES-256-GCM 密钥，完整包含 `secret.key`、`token`、设置和状态文件；脱敏导出不包含 `secret.key`/`token` 原文，也不能替代完整恢复包。

完整备份必须同时包含：

1. `data/settings.json`：联邦令牌等设置的 AES-GCM 密文；
2. `data/secret.key`：解密所需的本机密钥；
3. `data/token`：管理 API token；
4. `data/rate_state.json`、`data/bans.json`、`data/whitelist*.json` 等运行状态；
5. 如需审计和事件追溯，还应包含 `data/audit.jsonl`、`data/events.jsonl` 及其轮转文件。

恢复时：

```bash
# 仅为本地恢复示例；真实服务器操作需另行授权。
chmod 700 /www/server/shieldwaf/data
chmod 600 /www/server/shieldwaf/data/secret.key
chmod 600 /www/server/shieldwaf/data/token
chmod 600 /www/server/shieldwaf/data/settings.json
```

注意：

- 只恢复 `settings.json` 而缺少 `secret.key` 时，联邦令牌无法解密；WAF 主防护仍可启动，但联邦功能会处于不可用/未配置状态，`config-check` 会报告密钥缺失。
- `secret.key` 丢失后不能从密文反推原令牌，需要在面板或本地配置流程中重新生成/填写联邦令牌。
- 迁移前建议先完整备份 `data/`。旧明文 `settings.json` 会在首次启动时被原子替换；备份目录中的旧文件仍可能包含明文，应按敏感备份管理。
- `secret.key` 不建议放入公开代码仓库、插件包或日志。插件卸载默认保留 `data/`；执行 `--purge` 才会删除数据目录。

## 3. 历史日志限制

- 本次改动不会自动改写已经落盘的历史 `events.jsonl`、`audit.jsonl` 或导出文件。
- 新产生的事件和审计在写入前脱敏；读取历史记录时也会做展示层脱敏，但磁盘原始文件仍可能包含迁移前写入的敏感 query、UA 或详情。
- 若服务器曾记录密码、token、证件号或银行卡，应在授权后评估日志轮转、清理、离线脱敏或按保留策略删除；该操作需要真实环境确认，夜间迭代不执行。
- 响应体中的身份证、银行卡、手机号扫描与 `2.23.0` 新增的凭据/私钥扫描相互独立；后者默认关闭且默认 observe。本版本不替代数据库字段级加密、备份加密或对象存储加密。

## 4. 配置检查

`shieldwafd config-check` 会检查：

- `data/secret.key` 权限过宽：error；
- `settings.json` 权限过宽：warning；
- `settings.json` 中仍存在明文联邦令牌：warning，提示首次启动自动迁移；
- `settings.json` 中存在密文但 `secret.key` 缺失：error。

`config-check` 不启动 WAF、不读取管理 token 明文，也不执行远程连接。

## 5. 仍需醒后确认

- 生产备份是否同时包含 `secret.key`、`settings.json`、`token` 和运行状态文件；
- 历史事件/审计是否需要轮转、清理或离线重写；
- 联邦令牌轮换、旧节点 token 失效、多节点密钥分发与备份加密策略；
- 若未来新增 Webhook 签名密钥、数据库密码或对象存储密钥，应加入统一敏感键集合、面板掩码和备份清单；
- 插件升级后需在真实宝塔环境验证设置保存、掩码不覆盖、清除标记和联邦推送。
