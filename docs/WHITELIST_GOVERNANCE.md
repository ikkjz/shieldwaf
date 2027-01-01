# 豁免治理：规则校验、导入导出与变更审计

> 适用版本：`2.10.0` 起。所有接口均需管理员 token；本文不包含远程部署步骤。

## 1. 规则 ID 校验

### 1.1 校验口径

- `param` / `field` 豁免：
  - `rule_id="*"` 是显式的“该字段命中的全部规则”豁免，允许保存，但面板会提示这是高风险配置。
  - 其他规则 ID 必须存在于当前内置规则或已加载自定义规则中。
- 简单 `rule` 豁免：
  - 值格式为 `RULE-ID:/path-prefix`，例如 `SQLI-002:/api/search`。
  - 不支持 `*` 作为规则 ID；全规则字段豁免请使用 `param/field` 的 `rule_id="*"`。
  - 路径前缀可留空，表示匹配所有路径；若填写则必须以 `/` 开头。
- `ip` / `path` 条目不引用规则 ID。

### 1.2 API

```http
GET /api/rules/validate?kind=field&rule_id=SQLI-002
GET /api/rules/validate?kind=rule&value=SQLI-002:/api/search
```

成功响应：

```json
{
  "ok": true,
  "valid": true,
  "rule_id": "SQLI-002",
  "value": "SQLI-002:/api/search",
  "rule": { "rule_id": "SQLI-002", "name": "..." }
}
```

失败返回 HTTP `400` 和 `error` 字段。宝塔面板在规则输入框失焦时调用该接口；最终保存时服务端会再次校验，避免只依赖前端提示。

## 2. 批量导出

```http
GET /api/whitelist/export
```

返回可移植配置：

```json
{
  "ok": true,
  "version": 1,
  "exported_at": 1798741472,
  "items": [
    {
      "kind": "param",
      "path_prefix": "/api/search",
      "param_name": "q",
      "rule_id": "SQLI-002",
      "value_pattern": "^safe-",
      "note": "搜索参数误拦治理"
    }
  ]
}
```

导出只包含配置字段，不包含 `hit_count`、最近命中 IP、最近路径等运行时统计。结构化条目的内部 canonical `value` 不导出，避免导入时重复解释。

宝塔面板“白名单”页提供“导出 JSON”按钮，会下载 `shieldwaf-whitelist-YYYY-MM-DD.json`。

## 3. 批量导入

```http
POST /api/whitelist/import
Content-Type: application/json
X-Waf-Token: <管理员 token>
```

请求体支持两种数组字段：

```json
{
  "replace": false,
  "items": [
    {
      "kind": "ip",
      "value": "10.0.0.0/8",
      "note": "内网管理段"
    },
    {
      "kind": "field",
      "location": "json",
      "path_prefix": "/api/article",
      "field_name": "content",
      "rule_id": "SQLI-002",
      "value_pattern": "^safe-",
      "note": "富文本白名单"
    }
  ]
}
```

也兼容 `whitelist` 字段。

### 3.1 合并模式（默认）

- 按 `kind + value/path/param/field/location/rule_id/value_pattern` 生成配置语义键。
- 与现有条目和本次导入内部重复的条目计入 `skipped`。
- 单条校验失败或写入失败计入 `failed`，不影响其他合法条目。
- 返回 `added`、`skipped`、`failed`、`errors` 和新增条目。

### 3.2 替换模式

- 请求设置 `"replace": true`，或面板勾选“替换模式”。
- 服务端先完整校验所有条目；只要存在错误，就不修改旧配置，也不删除命中统计。
- 全部合法后清空 `whitelist.json` 与 `whitelist_hits.json`，再写入导入条目。
- 替换模式是破坏性操作；面板会明确提示。导入前建议先导出当前 JSON 并备份数据目录。

## 4. 变更审计

审计文件：

```text
<data-dir>/audit.jsonl
```

每条记录一行 JSON：

```json
{
  "id": 1798741472000000000,
  "time": 1798741472.123,
  "actor": "admin",
  "action": "whitelist.add",
  "target": "12",
  "detail": "kind=field path=/api/article field=content rule=SQLI-002"
}
```

当前记录的动作：

- `whitelist.add`：新增豁免。
- `whitelist.delete`：删除豁免。
- `whitelist.import`：批量导入完成摘要。
- `whitelist.import.failed`：导入请求或 replace 前置校验失败。
- `whitelist.hits.reset`：清空命中统计。

查询最近审计：

```http
GET /api/audit?limit=100
```

返回时间倒序的 `items`。面板“白名单”页提供“刷新变更审计”按钮，展示最近 100 条。

审计只记录豁免定位字段和操作摘要，不记录管理员 token、完整请求体、用户密码或响应内容。文件权限为 `0600`；超过 2 MiB 时滚动为 `audit.jsonl.1`，仅保留一份历史文件。

## 5. 当前限制与后续

1. 审计 actor 当前统一为 `admin`；尚未接入多管理员账号、登录来源 IP、会话 ID 或 token 轮换。
2. 审计滚动仅保留一份 `.1`，长期归档和异地收集需后续实现。
3. 批量导入不做字段级 diff 预览；replace 模式虽先校验，但仍会在写入前清空旧条目，建议先导出备份。
4. 规则校验依赖当前进程已加载的内置/自定义规则；规则包导入后需确保规则已重新加载。
5. 尚未实现管理登录限流、token 轮换/泄露失效和登录失败审计。
6. 所有功能均为本地实现与单元测试；未在生产服务器执行导入、替换、权限修复或 reload。
