# API 异常响应与枚举爆破检测

> 适用版本：`2.13.0` 起。该能力基于源站真实响应状态，不依赖攻击者自行伪造的状态码；仅统计已通过 WAF 规则并到达源站的请求。

## 1. 检测口径

当请求路径命中 API 前缀，且源站响应状态属于配置的异常状态码时，默认按 `IP + Host` 写入滑动窗口；`api_abuse_path_scope=template` 或 `path` 时可增加路径维度：

```text
api-abuse|<ip>|<host>
api-abuse|<path-or-template>|<ip>|<host>
```

默认配置：

```text
api_abuse_enabled=1
api_abuse_ban_enabled=1
api_abuse_path_scope=off
api_path_normalize=numeric
api_abuse_paths=/api/,/ajax/,/wp-json/
api_abuse_statuses=401,403,404
api_abuse_threshold=100
api_abuse_window=60
api_abuse_ban_minutes=10
```

达到阈值后：

- 自动封禁该 IP，原因记录为 `API 异常响应爆发 N 次（最近状态 xxx）`；
- 写入事件类别 `APIABUSE`、动作 `ban`；
- 封禁状态与计数沿用 `bans.json`、`rate_state.json` 持久化。

若关闭 `api_abuse_ban_enabled`，只记录 `observe` 事件，不封禁，可用于先采样调参。

## 2. 路径匹配与模板聚合

前缀按路径段边界匹配，避免 `/api-evil` 被 `/api/` 误匹配：

- `/api/users` 命中 `/api/`；
- `/api` 也按前缀根路径命中；
- `/public/api-doc` 不命中 `/api/`；
- `/wp-json/wp/v2/posts` 命中 `/wp-json/`。

`api_abuse_path_scope=template` 时，数字 ID 或 UUID 路径段会按 [`PATH_TEMPLATE.md`](PATH_TEMPLATE.md) 聚合，例如 `/api/users/1` 与 `/api/users/2` 共用 `/api/users/{id}` 计数；原始路径仍写入事件详情。`path` 模式使用实际路径，`off` 保持历史的 IP+Host 聚合。

## 3. 调参建议

1. 先将 `api_abuse_ban_enabled=0` 运行一段时间，在事件页观察 `APIABUSE` 数量、IP、Host、状态码和路径。
2. 对存在大量正常 401 的登录、令牌刷新或公开 API 站点，提高阈值、缩小状态码集合，或通过白名单/字段豁免排除特定路径。
3. 若站点使用独立 API 域名，可把 `api_abuse_paths` 保持为实际前缀；也可按 Host 维度拆分统计。
4. 404 枚举扫描可保留；若业务存在大量可公开访问的无效资源，可从 `api_abuse_statuses` 移除 `404`，仅保留 `401,403`。
5. 该检测器是基于响应结果的启发式防护，不能替代认证鉴权、限流、CAPTCHA、接口签名和服务端权限校验。

## 4. 本地验证

```bash
cd go
go test -count=1 ./... -run 'TestAPIAbuse|TestPathMatchesPrefixList|TestAPIAbuseTemplateScope'
```

覆盖：

- 连续异常响应达到阈值后封禁；
- 普通页面 404 与 API 正常 200 不误封；
- 观察模式不封禁；
- API 路径前缀按段边界匹配，避免子串误匹配。

## 5. 当前边界

1. 默认统计窗口是单实例、按 IP+Host 的滑动计数；启用 `api_abuse_path_scope=template/path` 后可按路径组区分，但仍不区分方法、用户或令牌。
2. 响应钩子只能在源站返回后计数，无法阻止当前请求；达到阈值后的后续请求才会被封禁。
3. 不识别低速分布式枚举、请求参数相似度、接口调用序列、异常 User-Agent/行为指纹或账号维度撞库。
4. 多节点部署时窗口不共享；需要集中式限流/封禁存储或边缘网关协同。
