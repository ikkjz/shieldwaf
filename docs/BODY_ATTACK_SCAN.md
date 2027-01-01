# 嵌套请求体字段攻击检测

## 用途

`2.28.0` 新增独立的 JSON / form / multipart 字段级攻击特征层，用于补齐原始 body 文本规则无法稳定表达的嵌套路径场景，例如：

- JSON 顶层或嵌套对象：`{"user":{"content":"..."}}`
- JSON 数组：`{"items":[{"title":"..."}]}`
- `application/x-www-form-urlencoded`
- `multipart/form-data` 的普通文本字段

命中事件只记录字段路径、规则 ID、规则名和动作，不记录字段原始值。字段级白名单、规则白名单和命中统计继续复用既有机制。

> 默认关闭。开启后默认动作为 `observe`（只产生观察/日志事件，不阻断请求）；确认业务字段无误报后，再将动作切换为 `block`。

## 配置项

| 设置键 | 默认值 | 说明 |
|---|---:|---|
| `body_attack_scan_enabled` | `0` | 是否启用嵌套字段检测。`0` 关闭，`1` 启用。 |
| `body_attack_action` | `observe` | `observe` 仅记录；`block` 命中后按站点模式拦截。 |
| `body_attack_content_types` | `application/json,application/x-www-form-urlencoded,multipart/form-data` | 允许检测的 Content-Type，支持 `type/*` 通配。 |
| `body_attack_include_fields` | 空 | 仅检测这些字段路径；空表示不限制。支持点号和数组下标，例如 `user.content`、`items[0].title`。 |
| `body_attack_exclude_fields` | 空 | 排除字段路径；优先于 include。前缀按路径段匹配，`user` 会匹配 `user.content`，但不会匹配 `username`。 |

字段路径匹配示例：

- `user.content`：精确匹配。
- `user`：匹配 `user`、`user.content`、`user.items[0].title`。
- `items[0].title`：匹配第一个数组元素的标题字段。
- 逗号分隔多个路径；include 非空时，只有命中 include 的字段会进入检测。

## 检测范围与边界

当前内置高置信特征覆盖：

- SQL 注入：`UNION SELECT`、`SELECT ... FROM`、引号/数字布尔条件、`SLEEP/BENCHMARK/WAITFOR`。
- XSS：完整 `<script>` 标签、危险事件属性、`javascript:` 可执行表达式。
- 命令注入：常见 shell 命令、`$()` 与反引号命令替换。
- 目录穿越：常见 `../` 与系统文件路径特征。

为降低对正常业务 JSON 的误拦，SQL 结构化特征要求关键字之间主要是 SQL 标识符、数字、空白、引号和常见标点；类似“讨论 select 字段但没有 from”的自然语言不会按 `SELECT ... FROM` 命中。

multipart 上传文件的二进制内容不会按普通文本字段扫描，避免图片、压缩包、PDF 等二进制内容产生大量误报；文件名元信息仍会进入字段检测和既有原始请求体/文件名规则。

## 与既有规则的关系

- 原始 body 文本规则仍然保留；本功能是字段路径可观测、可包含/排除、可字段豁免的补充层，不替代原规则。
- 字段豁免使用“字段级白名单”，location 支持 `json`、`form`、`multipart`、`body`；豁免命中会写入 `whitelist_hits.json`。
- 规则级白名单也会优先于字段检测。
- 若字段值包含 URL 编码，检测前会执行与现有请求字段一致的解码。
- 单个字段值超过 128 KiB 时只扫描前 128 KiB；请求体总大小仍受引擎既有上限约束。

## 面板操作

在“设置”页找到：

- **嵌套请求体字段攻击检测**
- **嵌套字段命中动作**
- **启用的请求体 Content-Type**
- **仅检测字段路径**
- **排除字段路径**

保存后由管理 API 持久化；面板不展示请求体中的敏感值。

## 本地验证

```bash
cd go
go test -count=3 ./... -run 'TestBodyAttack'
cd ..
scripts/local_check.sh
```

## 已知限制

- 当前规则是高置信启发式集合，不是完整 SQL/XSS/命令注入语法解析器；复杂混淆、编码变体和业务专用语法仍需结合原始 body 规则与真实样本调优。
- 默认关闭且开启后默认 observe；首次生产灰度应先观察事件、字段路径和豁免命中，再切换 block。
- include/exclude 是字段路径控制，不是字段值正则；需要按值放行时使用既有字段级白名单的值正则。
- 尚未在真实生产流量、宝塔插件升级和 nginx sidecar 转发链路中验证；这些属于醒后远程确认项。
