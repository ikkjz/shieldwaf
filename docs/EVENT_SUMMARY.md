# 事件分布汇总（2.31.0）

## 用途

`GET /api/stats?hours=24` 在原有小时趋势、Top 规则和 Top IP 基础上新增 `summary` 字段，用于在面板概览中快速查看时间窗口内的事件动作、类别、状态码和站点分布。

## 返回字段

```json
{
  "summary": {
    "since": 1798672800.0,
    "total": 128,
    "by_action": {"block": 42, "observe": 86},
    "by_category": {"sqli": 18, "xss": 11},
    "by_status": {"200": 86, "403": 42},
    "by_host": {"a.example.com": 70, "b.example.com": 58}
  }
}
```

- `since`：当前统计窗口的起始 Unix 时间戳。
- `total`：窗口内内存事件总数。
- `by_action`：按 `block`、`observe`、`log`、`ban`、`cc` 等动作聚合。
- `by_category`：按规则类别聚合。
- `by_status`：按响应状态码聚合；空状态码归为 `unknown`。
- `by_host`：按请求 Host 聚合；空 Host 归为 `unknown`。

面板概览默认展示近 24 小时数据，每个维度按数量降序展示前 8 项。汇总只统计最近 5000 条内存事件；重启时先读取保留的上一份 `events.jsonl.1`，再读取当前 `events.jsonl`，在同一窗口内恢复。更旧的归档记录不纳入统计。

## 隐私与性能

- 汇总结果只包含维度键和计数，不返回 IP、路径、查询参数、User-Agent、请求体或事件详情。
- 聚合在管理 API 请求时遍历内存事件环，复杂度为 \(O(N)\)，其中 \(N \le 5000\)。
- 该接口仍需管理 token；插件通过既有 `get_stats` 动作转发，不开放公网未鉴权访问。

## 事件查询与导出

在「事件」页设置站点、类别、HTTP 状态和起止时间，可与 IP、规则、动作组合。CSV 导出使用当前筛选条件，不受列表展示条数限制。时间按浏览器本地时区输入；起始时刻计入，结束时刻不计入。

管理 API 的 `/api/events`、`/api/export/events`（CSV）和 `/api/export/events.json` 共用筛选参数：`host`、`category`、`status`（100–599）、`since` 和 `until`（Unix 秒），以及 `ip`、`rule`、`action`。列表最多 1,000 条，导出最多 5,000 条，均受内存历史窗口限制。CSV 会将可能被表格软件解释为公式的字段按文本导出；JSON 不做这项转换。

## 本地验证

```bash
cd go
go test -count=3 ./... -run 'TestEventSummary|TestStatsAPIIncludesEventSummary'
cd ..
python3 scripts/check_ui_js.py
./scripts/local_check.sh
```

## 已知限制

- 不做长期历史聚合、按天/周持久化报表或跨节点汇总。
- 当前面板只展示前 8 个维度项；完整明细仍需在“事件”页按条件筛选和导出。
- `/api/stats` 只反映最近 5000 条内存事件，不等同于完整历史审计报表。
