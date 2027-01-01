# OWASP CRS 第二层规则引擎（Coraza）

v2.33 起，ShieldWAF 在内置 160 条自研规则之外，可选接入 **Coraza v3.9.0 + OWASP CRS v4.25.0**
（Go 库 `github.com/corazawaf/coraza/v3` 与 `github.com/corazawaf/coraza-coreruleset/v4`，规则随模块内嵌，不需要联网下载）。

## 它解决什么问题

内置规则是「精选、低误报」的自研正则；CRS 是工业级规则库（上千条，含 libinjection、异常分机制）。
两者是**串联**关系：原生规则没有拦的请求，会再跑一遍 CRS，命中就按 `crs_action` 处置。

## 开关与设置（面板「设置」页可改）

| 设置 | 默认 | 说明 |
| --- | --- | --- |
| `crs_enabled` | `0` | 1 = 启用 CRS 第二层检测（首次请求时懒加载 Coraza + CRS，之后复用同一实例） |
| `crs_action` | `observe` | `observe` 只记录事件（`category=crs`, `action=observe`）；`block` 时命中直接 403 |
| `crs_paranoia_level` | `1` | 偏执级别 1–4；同时设置 `tx.blocking_paranoia_level` 与 `tx.detection_paranoia_level` |
| `crs_inbound_threshold` | `5` | 入站异常分阈值 1–100（CRS 的 949110 deny 规则按此判定） |
| `crs_exclude_rule_ids` | 空 | 逗号分隔的 6 位 CRS 规则 ID，例如 `942100,920350`；被排除的规则命中不计数、不拦截 |

> 站点级 `observe` 模式优先：即使 `crs_action=block`，站点处于 `observe` 时 CRS 命中仍只记录。

## 行为细节

- Coraza 以 `SecRuleEngine On` 运行：由 CRS 自己累计异常分、用规则 949110（`deny`）做阈值判定；
  ShieldWAF 只读 `tx.Interruption()` 决定是否拦截，不依赖 Coraza 直接写响应。
- 事件里只记录 CRS 规则 ID（`CRS-942100`）、规则消息（截断 200 字符）和类别 `crs`；
  **不写** 匹配到的数据（`MatchedData`）、请求体、查询串，避免日志泄露。
- 只有命中「有消息的检测规则」（规则 ID 910000–948999 且 `Message()` 非空）才算命中；
  链式规则的起始头（没有消息）与 949xxx 的判定/日志规则不计。
- 请求体：`crs_enabled` 时用 `SHIELDWAF_BODY_INSPECT_LIMIT`（默认 128 KiB）内的请求体写入 Coraza；
  超过部分不检查（既有 `SHIELDWAF_BODY_HARD_LIMIT` 行为不变）。
- 规则引擎参数（偏执级别 / 阈值 / 排除列表）变化时懒重建；也可 `POST /api/crs/reload` 强制重建。
- 原生规则拦截的请求不会再进入 CRS，避免同一请求产生两条事件。

## 管理接口（需 `X-Waf-Token`）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/crs/status` | `enabled` / `loaded` / `error` / `loaded_at` / `requests` / `hits` / `paranoia` / `threshold` / `exclude` / `loaded_config`（生成的 Coraza 指令） |
| POST | `/api/crs/reload` | 清空缓存并按当前设置重新创建 WAF 实例，返回最新状态 |

面板入口：设置页 →「OWASP CRS（Coraza）第二层规则引擎」→「查看 CRS 状态」/「重新加载 CRS」。
插件方法：`get_crs`、`reload_crs`。

## 指令模板（`crsDirectives`）

```
Include @coraza.conf-recommended
SecRuleEngine On
Include @crs-setup.conf.example
SecAction "id:1000001,phase:1,nolog,pass,t:none,setvar:tx.blocking_paranoia_level=N,setvar:tx.detection_paranoia_level=N"
SecAction "id:1000002,phase:1,nolog,pass,t:none,setvar:tx.inbound_anomaly_score_threshold=T,setvar:tx.outbound_anomaly_score_threshold=T"
Include @owasp_crs/*.conf
```

注意：`SecRuleEngine On` 必须写在 `Include @coraza.conf-recommended` **之后**（推荐配置里有
`SecRuleEngine DetectionOnly`，写在前面会被覆盖，CRS 就不会真正 deny）。

## 性能与灰度建议

- CRS 比自研正则贵（更多规则、更多正则求值）。默认关闭；开启后先 `crs_action=observe` 跑一段时间，
  看 `category=crs` 的事件量、误报情况，再切 `block`。
- 偏执级别 1 误报最少，4 最严（误报最多）。阈值 5 是 CRS 默认。
- 常见误报可先用 `crs_exclude_rule_ids` 排除具体规则，或在白名单里配 `field`/`param` 豁免原生规则。

## 测试

- `go/crs_test.go`：指令模板（`SecRuleEngine On` 位置、偏执级别/阈值、越界夹紧）、设置解析、
  直接调用 CRS 命中 / 良性不命中 / 请求体 SQLi / 规则排除 / 状态接口；
  以及完整 HTTP 链路：observe → block → 站点 observe → 排除 → 设置校验 → reload → 关闭恢复。
- 依赖模块：`github.com/corazawaf/coraza/v3 v3.9.0`、`github.com/corazawaf/coraza-coreruleset/v4 v4.25.0`
  （Apache-2.0 / BSD 等，见各模块 LICENSE）。

## 已知限制

- 未做 CRS 的 `SecRuleUpdateTargetById` 级别的精细调优界面（排除只能按规则 ID 整体豁免）。
- 不做 CRS 响应阶段检查（仅请求侧：URI、头、请求体）。
- CRS 规则随 Go 模块版本走（升级 CRS 需要升级依赖并重新构建二进制）。
