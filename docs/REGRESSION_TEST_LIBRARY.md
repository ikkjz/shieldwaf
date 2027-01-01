# 字段级豁免与误拦回归测试库

本版本提供 URL query 与 POST body 字段级豁免能力，并把常见“合法业务输入被规则误拦”的场景沉淀为机器可读回归库。

- URL query 回归库：`testdata/regression/url_param_exemptions.json`
- POST body 回归库：`testdata/regression/body_field_exemptions.json`
- 执行入口：`go test -count=1 ./... -run TestFieldExemptionRegressionLibrary`
- 实现代码：`go/store.go`（持久化与校验）、`go/engine.go`（query/body 解析、路径/字段/值模式/规则范围匹配）、`go/admin.go`（管理 API）
- 本库只在本地测试中构造请求，不连接服务器、不修改生产配置。

## 1. 何时使用字段级豁免

优先使用最小范围豁免：

1. 先确认请求确实是合法业务输入，且上游已有认证、参数校验、输出编码或服务端消毒。
2. 优先豁免**具体规则 ID + 精确路径 + 精确字段名**，不要直接对整站或所有字段关闭规则。
3. 只有在业务确有需要、且无法通过改写规则/调整字段名解决时，才使用值正则或 `rule_id="*"`。
4. 豁免后必须保留攻击样本回归测试，确认攻击者不能通过同一字段绕过其他规则。

字段豁免不会让整个路径、IP 或请求体放行；它只在“路径匹配、字段存在、值模式匹配、规则 ID 匹配”同时成立时跳过对应规则。

## 2. 匹配语义

### 2.1 路径

- `/api/search`：精确匹配该路径。
- `/api/*`：匹配 `/api` 与 `/api/...` 段边界路径，不会匹配 `/api-evil`。
- 路径按 WAF 解码后的 `r.URL.Path` 匹配；编码路径与框架路由归一化差异仍需在真实环境验证。

### 2.2 位置与字段名

`location` 支持：

- `query`：URL query 参数。
- `json`：`application/json` 请求体；字段名支持顶层字段和点号嵌套路径，例如 `user.content`。
- `form`：`application/x-www-form-urlencoded` 请求体。
- `multipart`：`multipart/form-data` 普通表单字段；不包含文件 part 的二进制内容。
- `body`：按请求 `Content-Type` 自动选择 `json`、`form` 或 `multipart` 解析器。

字段名区分大小写；当前不做自动小写归一化。字段必须存在；空值也视为存在，但值正则需要匹配空串。

同名参数/字段多值时，当前实现为“任一值满足值模式即豁免”。若安全策略要求“所有值均合法”，需要另行实现严格模式。

### 2.3 规则范围

- `rule_id=RCE-020`：只跳过 RCE-020。
- `rule_id=*`：跳过该字段命中的全部规则。该选项风险高，仅建议在服务端消毒、业务白名单和回归测试都确认后使用。
- 若字段同时命中多条规则，精确规则豁免不会跳过其他规则。

### 2.4 值正则

`value_pattern` 是可选的 Go 正则，用于限制可豁免的字段值。例如只允许安全前缀：

```regex
^safe-
```

正则在保存时编译；非法正则会被管理 API 和 `AddFieldWhitelist` 拒绝。

## 3. 管理 API

```http
POST /api/whitelist/add
Content-Type: application/json
```

URL query 示例：

```json
{
  "kind": "param",
  "path_prefix": "/api/search",
  "param_name": "q",
  "rule_id": "SQLI-001",
  "value_pattern": "",
  "note": "搜索词合法包含 union select 词形，仅豁免 SQLI-001"
}
```

POST JSON 字段示例：

```json
{
  "kind": "field",
  "location": "json",
  "path_prefix": "/api/article",
  "field_name": "user.content",
  "rule_id": "RCE-020",
  "value_pattern": "^safe-",
  "note": "已确认服务端消毒的文章字段"
}
```

兼容字段：

- `kind=body_field` 等价于 `kind=field`，未指定 `location` 时默认 `body`。
- `path` 可作为 `path_prefix` 的别名。
- `rule` 可作为 `rule_id` 的别名。
- `param_name` 可作为字段 API 中 `field_name` 的别名。
- 删除仍使用 `/api/whitelist/delete`，传入白名单条目 `id`。

返回条目包含：

```json
{
  "id": 12,
  "kind": "field",
  "value": "field:json:/api/article:user.content:RCE-020",
  "location": "json",
  "path_prefix": "/api/article",
  "field_name": "user.content",
  "rule_id": "RCE-020",
  "value_pattern": "^safe-",
  "note": "..."
}
```

宝塔插件 HTML 已提供“URL query 参数 / POST body 字段”结构化表单；后端 `shieldwaf_main.py` 会把 `data` JSON 中的字段合并到 `/api/whitelist/add` 请求。旧版简单 ip/path/rule 表单继续保留。

## 4. 回归库用例状态

JSON 中每个用例包含：

- `id`：稳定用例编号。
- `status`：`active` 或 `pending`。
- `category`：误拦类型。
- `description`：业务背景。
- `method` / `url` / `body` / `headers`：测试请求。
- `expected_action`：`pass` 或 `block`。
- `expected_rule`：拦截时期望的规则 ID。
- `param_exemptions` / `field_exemptions`：该用例需要的豁免配置。
- `skip_reason`：`pending` 用例未实现或语义待确认的原因。

`active` 用例会在 `go test` 中真实执行；`pending` 用例会被 `t.Skip` 标记为未完成，而不是伪造通过。

## 5. 当前限制与下一步候选

- multipart 文件 part 的文件名、内容类型、二进制内容和大小策略尚未独立选择；当前只解析普通 form field，文件内容仍进入原始 body 规则。
- JSON 数组元素、对象数组索引路径，以及同名多值的“全部值匹配”语义尚未固定。
- 字段名大小写、参数名归一化、编码路径与框架路由归一化仍需真实环境验证。
- 建议后续增加：
  1. 豁免命中统计、表单内规则 ID 校验和批量导入/导出；
  2. 文件上传字段选择器、魔数/大小/文件名策略；
  3. 豁免变更审计与从生产事件导出“高频误拦候选”；
  4. 经人工确认后把生产样本沉淀为新的回归用例。
