# API 路径参数模板归一化

> 适用版本：`2.15.0` 起。该能力只改变 API 配额、异常检测分组和路径统计聚合，不修改原始请求路径、事件详情或规则匹配。

## 1. 归一化规则

默认 `api_path_normalize=numeric`：

- 纯数字路径段聚合为 `{id}`。
- query string 不参与模板计算。
- 非数字段保持原样，避免把用户名、slug、版本号等误聚合。
- 多个数字段会分别替换，例如：

```text
/users/123/posts/456
→ /users/{id}/posts/{id}
```

可选 `numeric_uuid`：

- 在数字 ID 基础上，额外把标准 UUID 段聚合为 `{uuid}`。

```text
/items/550e8400-e29b-41d4-a716-446655440000
→ /items/{uuid}
```

设置为 `off` 时，模板模式回退为实际路径，不做参数聚合。

### 1.1 自定义正则模板

2.22.0 起可通过 `api_path_custom_rules` 配置显式正则规则。规则按数组顺序匹配，第一条命中的规则生效；未命中自定义规则时，再执行上述内置数字/UUID 归一化。

```json
[
  {
    "id": "slug",
    "name": "字母数字资源 ID",
    "enabled": true,
    "pattern": "^/api/users/[^/]+",
    "template": "/api/users/{slug}"
  },
  {
    "id": "prefix-id",
    "name": "带前缀资源 ID",
    "enabled": true,
    "pattern": "^/api/items/(usr_[0-9]+)",
    "template": "/api/items/{id:$1}"
  }
]
```

- `pattern`：对去除 query 后的完整路径执行大小写不敏感正则匹配，必须能编译。
- `template`：替换结果，支持 Go 正则替换变量，例如 `$1`；建议使用 `{slug}`、`{id}`、`{token}` 等可读名称。
- `id`：1–64 位字母、数字、下划线或连字符，且不能重复；缺省时自动生成 `PATH-TPL-01`。
- `enabled`：缺省为 `true`；设为 `false` 可临时停用单条规则。
- 最多 12 条、JSON 不超过 4 KiB；非法配置会被管理 API 拒绝，且不会覆盖旧配置。
- `api_path_normalize=off` 时不执行任何路径聚合，包括自定义规则。

自定义模板与内置模板一样，只改变 API 配额、API 异常枚举、行为序列/登录关联的路径分组，以及路径统计聚合；不会改写原始 `path`、query、事件详情、精确路径规则、前缀选路、白名单、豁免、代理转发或回源 URL。

## 2. API 配额

`api_rate_scope` 新增 `template` 维度：

| 维度 | 含义 |
|---|---|
| `prefix` | 最长匹配的配置前缀共享配额，例如 `/api/` 下所有路径共享 |
| `path` | 实际路径独立配额，`/users/123` 与 `/users/456` 分开计数 |
| `template` | 归一化模板共享配额，`/users/123` 与 `/users/456` 聚合为 `/users/{id}` |

前缀边界匹配仍使用原始 `r.URL.Path`，因此 `/api-evil/users` 不会因为模板归一化而误命中 `/api/`。规则引擎、白名单、路径豁免和回源代理也继续使用原始路径。

配额键示例：

```text
api-rate|/api/users/{id}|<ip>|<host>
```

## 3. API 异常枚举检测

新增 `api_abuse_path_scope`：

| 值 | 含义 |
|---|---|
| `off`（默认） | 保持 2.13/2.14 行为，按 IP + Host 聚合 |
| `template` | 按归一化路径模板 + IP + Host 聚合 |
| `path` | 按实际路径 + IP + Host 聚合 |

启用 `template` 后，同一接口的不同资源 ID 爆发不会被拆散到不同计数器；例如连续访问 `/api/users/1` 到 `/api/users/100`，会聚合到 `/api/users/{id}`。

异常检测键示例：

```text
api-abuse|/api/users/{id}|<ip>|<host>
```

## 4. 事件统计

原始事件仍保存完整 `path`（含 query），用于事件详情、CSV 导出和精确审计。统计接口支持按需聚合：

```http
GET /api/path-stats?hours=24&normalize=numeric
GET /api/path-stats?hours=24&normalize=numeric_uuid
GET /api/path-stats?hours=24&normalize=off
```

返回字段：

- `path`：该组的代表性原始路径（不含 query）。
- `template`：归一化模板；`normalize=off` 时为空。
- `count`：事件总数。
- `blocked`：其中 `block/ban/rate/cc` 动作数量。

该接口只做统计聚合，不回写或删除 `events.jsonl` 中的原始事件。

## 5. 插件配置

插件“设置”页新增：

- `API异常路径维度`：`off/template/path`。
- `路径参数归一化`：`numeric/numeric_uuid/off`。
- `自定义路径参数模板 JSON`：配置正则到命名模板的规则数组。
- `API配额维度` 增加 `template` 选项。

## 6. 测试

```bash
cd go
go test -count=1 ./... -run 'TestNormalizePathTemplate|TestCustomPathTemplate|TestAPIRateCustomPathTemplate|TestAPIRateTemplate|TestAPIRateExactPath|TestAPIAbuseTemplate|TestTopPaths|TestPathGroup'
```

覆盖数字 ID、UUID、query 剥离、关闭归一化、自定义 slug/前缀 ID/捕获组替换、禁用与非法配置、模板配额共享、精确路径不聚合、异常检测模板分组，以及事件原始路径保留。

## 7. 已知限制

1. 内置规则只识别纯数字段和标准 UUID；长十六进制 token、base64 资源 ID、带前缀的 ID（如 `usr_123`）需要通过 `api_path_custom_rules` 显式配置。
2. 模板不识别路径参数的语义类型，多个数字段都会显示为 `{id}`；自定义规则按配置顺序首次命中，且正则锚定去除 query 后的完整路径，配置前应先用真实路由和资源 ID 样本验证，避免把不同业务对象合并。
3. `template` 是配额/异常检测/行为序列的聚合维度，不改变实际转发路径；源站收到的仍是原始 URL。
4. 统计接口当前最多返回前 50 个路径组；历史事件仍保留在本地事件日志中。
5. 多实例部署时计数器不共享。
