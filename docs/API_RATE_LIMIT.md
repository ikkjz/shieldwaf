# 按接口路径/前缀的 API 独立限流配额

> 适用版本：`2.14.0` 起；`2.17.0` 增加多规则 JSON 列表。该能力是全局 CC 限流之外的细粒度 API 配额，不替换或合并全局 CC 计数器。

## 1. 工作模式

### 请求阶段（默认）

`api_rate_count_mode=request` 时，请求通过封禁、地域、蜜罐和全局 CC 检查后，在进入规则引擎与回源前进行路径配额统计。

- 命中路径前缀且方法匹配时计数。
- 超过阈值后返回 `429`；若封禁时长大于 0，则同时写入封禁。
- 封禁时长为 `0` 时只限流，不写 `bans.json`。
- 被全局 CC、封禁、地域或蜜罐提前拦截的请求不会进入 API 配额计数，避免同一请求在多个层重复累加。

### 响应阶段

`api_rate_count_mode=response` 时，请求先正常回源，在源站响应返回后按状态码统计。

- 仅统计配置的状态码，例如 `401,403,404,429`。
- 达到阈值后写入封禁；当前响应已经产生，限流作用于后续请求。
- 该模式适合识别认证失败、资源枚举和异常上游状态；请求阶段配额更适合阻止高频调用。

## 2. 路径维度

`api_rate_scope` 支持：

- `prefix`（默认）：使用最长匹配的配置前缀作为配额维度。例如 `/api/users` 与 `/api/orders` 都命中 `/api/`，共享同一前缀配额。
- `path`：使用不含 query 的实际请求路径作为维度。例如 `/api/users` 与 `/api/orders` 分别计数；路径参数可能形成大量独立维度，需配合网关规范化或前缀模式使用。
- `template`（2.15.0 新增）：按归一化路径模板聚合，例如 `/api/users/123` 与 `/api/users/456` 共享 `/api/users/{id}` 配额。归一化规则见 [`PATH_TEMPLATE.md`](PATH_TEMPLATE.md)。

前缀按路径段边界匹配：

- `/api/users` 命中 `/api/`；
- `/api` 也按根前缀命中；
- `/api-evil/users` 不命中 `/api/`。

## 3. 配置项

| 设置 | 默认值 | 说明 |
|---|---:|---|
| `api_rate_enabled` | `0` | 是否启用 API 独立配额；默认关闭，先观察再开启 |
| `api_rate_count_mode` | `request` | `request`=请求前计数；`response`=按源站状态码计数 |
| `api_rate_scope` | `prefix` | `prefix`=最长前缀共享；`path`=实际路径独立；`template`=路径参数模板聚合 |
| `api_path_normalize` | `numeric` | 模板模式的参数归一化：`numeric`、`numeric_uuid`、`off` |
| `api_rate_paths` | `/api/,/ajax/,/wp-json/` | 逗号分隔的 API 路径前缀 |
| `api_rate_methods` | 空 | 逗号分隔 HTTP 方法；空表示全部方法 |
| `api_rate_statuses` | `401,403,404,429` | 响应模式下统计的状态码 |
| `api_rate_threshold` | `120` | 窗口内允许的请求/响应次数；超过后触发 |
| `api_rate_window` | `60` | 滑动窗口秒数 |
| `api_rate_ban_minutes` | `10` | 触发后的封禁分钟；`0` 表示仅返回 429 |
| `api_rate_rules_enabled` | `0` | `2.17.0` 起启用结构化多规则列表；启用后命中列表的请求优先使用列表规则 |
| `api_rate_rules` | `[]` | `2.17.0` 起的规则 JSON 数组，详见第 3.1 节 |

插件“设置”页已提供上述字段。保存后由守护进程实时读取，不需要重启；限流窗口复用 `rate_state.json` 持久化。

### 3.1 多规则 JSON 列表（2.17.0）

`api_rate_rules` 是 JSON 数组，最多 32 条。每条规则支持：

| 字段 | 类型 | 默认值 | 说明 |
|---|---|---:|---|
| `id` | string | 自动生成 | 1-32 位字母、数字、`_`、`-`，同一列表内唯一；也用于限流键和事件详情 |
| `name` | string | `规则-N` | 面板/事件中展示的可读名称，最长 64 字符 |
| `enabled` | bool | `true` | 省略时默认启用；显式传 `false` 可停用 |
| `paths` | string 数组 | 必填 | 路径前缀，按路径段边界匹配；例如 `/api/users` 匹配 `/api/users/123`，不匹配 `/api-evil` |
| `methods` | string 数组 | `[]` | 大写 HTTP 方法；空数组表示全部方法 |
| `scope` | string | `prefix` | `prefix`=最长前缀；`path`=实际路径；`template`=按 `api_path_normalize` 归一化模板聚合 |
| `count_mode` | string | `request` | `request`=请求前计数；`response`=按源站状态码计数 |
| `statuses` | int 数组 | `[401,403,404,429]` | 仅 `response` 模式使用，状态码范围 100-599 |
| `threshold` | int | `120` | 窗口内允许次数；超过后触发 |
| `window` | number | `60` | 滑动窗口秒数 |
| `ban_minutes` | int/null | `10` | 封禁分钟；显式传 `0` 表示只限流不封禁；省略或 `null` 使用默认 10 分钟 |

示例：

```json
[
  {
    "id": "users-read",
    "name": "用户查询接口",
    "enabled": true,
    "paths": ["/api/users"],
    "methods": ["GET"],
    "scope": "template",
    "count_mode": "request",
    "threshold": 60,
    "window": 60,
    "ban_minutes": 10
  },
  {
    "id": "auth-errors",
    "name": "登录/鉴权异常响应",
    "enabled": true,
    "paths": ["/api/auth", "/login.php"],
    "scope": "prefix",
    "count_mode": "response",
    "statuses": [401, 403, 429],
    "threshold": 20,
    "window": 60,
    "ban_minutes": 30
  }
]
```

匹配与共存语义：

1. 仅当总开关 `api_rate_enabled=1`、`api_rate_rules_enabled=1` 且当前请求的统计模式匹配时，才选择结构化规则。
2. 多条规则同时命中时，选择路径前缀最长的一条；同一请求不会同时进入多条结构化配额，避免重复计数。
3. 结构化规则未匹配的请求，继续使用 2.14 的旧单条 `api_rate_*` 配置作为兜底。
4. 结构化规则使用独立键：

```text
api-rate-rule|<rule-id>|<dimension>|<ip>|<host>
```

5. 规则 JSON 在管理 API 保存时校验并规范化：自动补 ID/默认值、去除路径尾部 `/`、大写方法、拒绝重复 ID、非法路径、非法状态码和负数阈值。校验失败时保留旧配置，不写入半条规则。
6. 事件仍使用 `API_RATE` / `api_rate`，详情中包含规则 ID 和名称；响应模式只影响后续请求，不能撤回已返回响应。

面板“设置 → API配额规则JSON”文本框可直接粘贴上述数组；保存失败时接口会返回具体字段错误。当前版本提供 JSON 文本编辑、后端校验和只读试算，尚未提供逐条增删的表格编辑器。

### 3.2 只读规则试算（2.27.0）

“演练”页新增“API 配额规则试算”：复用当前演练 URL/方法，并可选择 `request` 或 `response` 模式、填写响应状态码。试算只执行规则选择、路径归一化和维度计算，**不计数、不写窗口、不封禁、不保存规则**。

管理 API：

```http
POST /api/api-rate/preview
X-Waf-Token: <管理 Token>
Content-Type: application/json

{
  "method": "GET",
  "path": "/api/users/123?include=orders",
  "status": 401,
  "count_mode": "response",
  "rules_json": "[{...可选；不传则使用已保存规则}]"
}
```

返回字段包括：

- `matched`：是否有规则通过方法、路径、统计模式和响应状态过滤；
- `rule`：最长前缀选中的规则（ID、名称、阈值、窗口、封禁时长等）；
- `dimension`：最终计数维度，例如 `/api/users/{id}`；
- `key_template`：实际限流键模板，例如 `api-rate-rule|users|/api/users/{id}|{ip}|{host}`；
- `feature_enabled`：结构化规则总开关是否开启；
- `enforcement_enabled`：命中且总开关开启时才为 `true`。关闭总开关时仍可试算命中关系，但结果明确提示“不会实际执行”。

试算请求中的 `rules_json` 仅用于本次内存计算，不会覆盖已保存的 `api_rate_rules`；非法 JSON、非法方法、非法状态码或 response 模式缺少状态码时返回 `400`。

## 4. 与全局 CC 的关系

- 全局 CC 使用 `ip|host` 令牌桶和 `cc|ip|host` 违规窗口。
- API 配额使用独立键：

```text
api-rate|<dimension>|<ip>|<host>
```

- 两者不会互相覆盖或合并；全局 CC 是所有路径的粗粒度保护，API 配额是特定接口前缀/路径的细粒度保护。
- 一个请求可能先后经过两层判断，但只有最先触发的层返回拦截；API 配额事件使用规则 ID `API_RATE`，类别 `api_rate`。
- 解封某个 IP 时，`ResetIP` 会清除该 IP 的全局 CC、登录和 API 配额键。

## 5. 本地验证

```bash
cd go
go test -count=1 ./... -run 'TestAPIRate|TestStructuredAPIRate|TestNormalizeAPIRateRules'
python3 plugin/shieldwaf/test_api_rate_preview.py
python3 scripts/check_ui_js.py
```

覆盖：

- 前缀模式下多个端点共享配额；
- `path` 模式下不同路径独立配额；
- 方法过滤；
- `/api-evil` 路径段边界不误匹配；
- 响应模式只统计配置状态码；
- 封禁时长为 0 时只限流不写封禁；
- 2.17 多规则默认值/非法 JSON/重复 ID 校验；
- 最长前缀优先、规则间独立计数、方法过滤、响应状态过滤和未命中回退旧配置；
- 管理 API 保存时规范化、非法规则不覆盖旧配置。

## 6. 当前边界

1. 多规则列表当前通过 JSON 文本框配置，最多 32 条；2.27.0 已提供只读试算，但尚未提供面板内逐条增删、拖拽排序和可模拟累计阈值的计数回放。
2. 结构化规则启用后，命中结构化规则的请求不再进入旧单规则；未命中的请求仍由旧单规则兜底。若需要“所有请求只走新列表”，应把旧 `api_rate_paths` 收敛到不匹配的范围，或在后续版本提供旧规则显式关闭开关。
3. `path` 模式不做路径参数模板化，`/users/1`、`/users/2` 会被视为不同路径；高频路径参数枚举建议使用 `template` 或 `prefix`。
3. 响应模式不能撤销已经返回给客户端的响应，只能影响后续请求。
4. 多实例部署时窗口不共享；需要集中式存储或边缘网关配额。
5. 默认关闭，避免未采样前对正常 API 轮询、令牌刷新或公开接口造成误拦。
