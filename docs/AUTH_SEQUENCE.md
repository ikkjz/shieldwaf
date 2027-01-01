# 登录失败后敏感操作关联检测（2.21.0）

## 用途

`AUTH_FAIL_SEQ` 用于识别“登录请求连续返回认证失败状态后，同一 IP/会话立即访问账号、密码、令牌、设置或管理后台等敏感操作路径”的关联行为。

它不是登录爆破计数的替代：

- `BRUTE` / `bruteforce`：统计登录请求次数，不判断源站是否真的登录失败。
- `APIABUSE`：统计 API 路径下的 401/403/404 响应爆发。
- `AUTH_FAIL_SEQ`：把**真实上游认证失败响应**与后续敏感操作请求关联起来。
- `BEHAVIOR_SEQ`：统计敏感路径访问模板发散；本功能只在登录失败窗口内对敏感操作做关联判定。

## 工作方式

1. 请求阶段，ShieldWAF 对匹配 `login_paths` 的 `POST` 请求提取常见账号字段（JSON、form、multipart 普通字段）。
2. 账号只保存 SHA-256 截断摘要（前 16 位），不把明文账号写入状态文件、事件详情或管理接口。
3. 源站返回 `auth_seq_fail_statuses` 中配置的状态码，或在 `auth_seq_body_enabled=1` 且响应体规则命中 JSON 业务码、关键字、正则时，在当前 IP/会话主体下累计失败次数和窗口时间。响应体只在登录端点、文本/JSON 类型、无压缩编码且不超过 `auth_seq_body_limit` 时缓冲；读取后原样恢复响应体，不修改上游内容。
4. 后续请求命中 `auth_seq_sensitive_paths` 时：
   - 未达到阈值：放行。
   - 达到阈值且动作为 `observe`：记录观察事件并继续转发。
   - 达到阈值且动作为 `block`：返回 403；如启用自动封禁，则复用统一封禁状态。
5. 已触发的主体在窗口内继续访问敏感路径时，按观察/拦截动作重复处理，不重复制造大量事件；事件详情保留最近一次账号摘要和归一化路径。

状态复用 `data/behavior_seq_state.json`，与行为序列共享防抖保存、原子替换、停止前落盘、过期清理和重置能力。登录失败窗口和行为路径窗口独立过期，不会互相清空。

## 配置项

| 配置键 | 默认值 | 说明 |
|---|---:|---|
| `auth_seq_enabled` | `0` | 是否启用关联检测。默认关闭，建议先观察。 |
| `auth_seq_action` | `observe` | `observe` 或 `block`。 |
| `auth_seq_scope` | `ip` | `ip` 或 `ip_session`；会话模式需要稳定 Cookie 名。 |
| `auth_seq_window` | `300` | 登录失败计数窗口，单位秒。 |
| `auth_seq_fail_threshold` | `5` | 窗口内失败次数达到该值后，后续敏感操作可触发。 |
| `auth_seq_fail_statuses` | `401,403,404` | 视为认证失败的上游 HTTP 状态码；必须是 100–599。 |
| `auth_seq_sensitive_paths` | `/api/account,/api/user,/api/users,/api/settings,/api/password,/api/token,/api/session,/admin,/wp-admin` | 敏感操作路径前缀，按路径段边界匹配；数字路径段会按 `api_path_normalize` 归一化。 |
| `auth_seq_ban_enabled` | `1` | 拦截命中后是否自动封禁。 |
| `auth_seq_ban_minutes` | `10` | 自动封禁分钟数；`0` 表示仅拦截。 |
| `auth_seq_session_cookie` | 空 | 可选会话 Cookie 名；留空时复用 `behavior_seq_session_cookie`。 |
| `auth_seq_account_fields` | `username,user,uname,login,account,email` | 登录请求中参与账号摘要提取的字段名。 |
| `auth_seq_body_enabled` | `0` | 是否解析 HTTP 200 响应体中的业务登录失败。默认关闭；开启后也建议先配合 `auth_seq_action=observe` 灰度。 |
| `auth_seq_body_statuses` | `200` | 响应体检测的 HTTP 状态码范围；规则自身的 `statuses` 非空时优先使用规则范围。 |
| `auth_seq_body_limit` | `524288` | 单个登录响应体最大缓冲字节数，最大 `4194304`；超出、压缩编码或非文本/JSON 响应不解析。 |
| `auth_seq_body_rules` | `[]` | 响应体匹配规则 JSON 数组；支持路径段边界、状态码、JSON 字段值、关键字、正则和 `any/all`。 |

### 响应体规则格式

```json
[
  {
    "id": "BIZ-INVALID-CREDENTIALS",
    "name": "JSON 业务码：账号或密码错误",
    "enabled": true,
    "paths": ["/login", "/api/login"],
    "statuses": [200],
    "json_fields": ["code", "error.code", "data.code"],
    "values": ["401", "INVALID_CREDENTIALS", "PASSWORD_WRONG"],
    "match": "any"
  },
  {
    "id": "LOGIN-ERROR-KEYWORD",
    "name": "登录失败文案",
    "paths": ["/login.php"],
    "keywords": ["用户名或密码错误", "账号或密码不正确", "登录失败"],
    "match": "any"
  },
  {
    "id": "LOGIN-ERROR-REGEX",
    "name": "登录失败正则",
    "regex": "invalid\\s+(username|password|credential)",
    "match": "any"
  }
]
```

- `paths`：按路径段边界匹配，`/api/login` 不会匹配 `/api/loginx`；为空时沿用登录端点正则。
- `statuses`：HTTP 状态码范围；为空时使用 `auth_seq_body_statuses`。
- `json_fields`：支持 `code`、`error.code`、`data.code` 等点号路径；数组对象会按既有 JSON 展平规则生成 `items[0].code` 一类键。
- `values`：大小写不敏感的标量精确匹配；JSON 数字 `401` 与字符串 `"401"` 均可匹配。
- `keywords`：对原始响应体做大小写不敏感子串匹配。
- `regex`：按大小写不敏感正则编译；非法正则会被管理 API 拒绝，且不会覆盖旧配置。
- `match`：`any` 表示任一条件命中；`all` 表示已配置的 JSON 字段、关键字、正则条件全部满足。

命中后只把 `body:<规则ID>:<json|keyword|regex>` 写入运行时失败信号和事件详情；不保存响应体原文，也不把密码、token、Authorization 等字段写入状态文件。

插件设置页“检测与限流设置”中可修改上述字段；“清空序列/登录关联状态”按钮会同时清空行为序列和登录失败关联计数并持久化空状态。

## 管理 API

```http
GET /api/behavior-seq/state
```

返回既有行为序列统计，并增加：

- `auth_active_subjects`
- `auth_fired_subjects`
- `auth_failure_count`
- `auth_threshold`
- `auth_window_seconds`
- `auth_action`
- `auth_enabled`
- `auth_body_enabled`
- `auth_body_rule_count`

```http
POST /api/behavior-seq/reset
```

清空行为序列与登录失败关联状态，立即写入空状态文件并记录管理审计。

## 灰度与误拦建议

1. 先保持 `auth_seq_enabled=1`、`auth_seq_action=observe` 运行至少一个真实业务高峰。
2. 核对 `AUTH_FAIL_SEQ` 事件中的路径、状态码、窗口和账号摘要；确认正常用户输错密码后访问账户页是否会被记录。
3. 对使用 403 表示“无权限但未登录失败”、或使用 200 + 业务错误码表示密码错误的站点，先调整 `auth_seq_fail_statuses`，并在 `auth_seq_body_rules` 中按真实 JSON 字段、错误文案或正则配置响应体规则；规则上线初期保持 `observe`，核对事件中的 `body:<规则ID>` 信号后再切换 `block`。
4. 对统一登录跳转、共享 NAT、运维跳板、移动端令牌刷新和后台轮询，先补充白名单或调整敏感路径列表，再切换 `block`。
5. 敏感路径默认值是保守候选集，不代表所有站点的真实账户 API；上线前必须按实际路由核对。

## 备份、恢复与隐私

- 状态文件：`data/behavior_seq_state.json`，权限按现有敏感状态文件检查；备份时应与 `settings.json`、`secret.key`、`bans.json`、`rate_state.json` 一起保存。
- 状态文件不保存明文账号、密码、token、Authorization 或原始会话 Cookie；账号仅保存截断 SHA-256 摘要，会话仅保存摘要生成的内部主体键。
- 事件日志仍经过既有脱敏管线；如站点登录响应体包含密码或令牌，不应开启响应体扫描外的额外响应体落盘。

## 已知限制

- 响应体解析只覆盖登录端点、未压缩文本/JSON 响应和配置大小内的正文；压缩响应、流式超大响应、非 JSON 结构化错误（如部分 XML/protobuf）和需要解密的响应仍不能识别。规则字段路径与错误文案必须按真实业务响应核对，默认关闭且不内置可能误伤的业务码。
- 账号摘要用于归因和去重，不能证明请求者就是该账号的合法所有者；关联主体仍可能是共享出口 IP 或同一会话。
- 未解析登录后的真实身份、角色、MFA 状态和令牌有效期；已登录用户的正常敏感操作在密码错误窗口内仍可能被观察/拦截，因此默认观察。
- 不支持正则路径、路径后缀、请求体字段序列、跨实例共享状态或集群级账号聚合；这些可作为后续增量。
- 未进行远程连接、部署、生产重启、证书或密钥操作。
