# 敏感路径访问序列检测（2.18.0）

## 目标

用于识别同一 IP 或同一会话在短时间内连续访问多个敏感路径、认证入口、备份/配置文件等路径的扫描或枚举行为。

该功能是**请求阶段的序列启发式检测**：

- 统计窗口内访问过的**不同敏感路径模板数量**，不是同一 URL 的请求次数。
- 路径参数会按 `api_path_normalize` 归一化，例如 `/admin/users/101` 与 `/admin/users/202` 在默认 `numeric` 模式下都聚合为 `/admin/users/{id}`。
- 原始请求路径、query、User-Agent 仍保留在事件详情和转发链路中；归一化结果只用于计数。
- 与 API 独立配额、API 异常响应检测分开计数：
  - API 配额统计请求量或源站状态码爆发；
  - 本功能统计敏感路径模板的发散访问；
  - 命中后的封禁仍复用统一封禁状态。

## 配置项

可在宝塔插件「检测与限流设置」中配置，也可通过 `POST /api/settings` 保存。

| 配置键 | 默认值 | 说明 |
|---|---:|---|
| `behavior_seq_enabled` | `0` | 是否启用序列检测。`1` 启用，`0` 关闭。 |
| `behavior_seq_action` | `observe` | `observe` 仅记录观察事件；`block` 命中后拦截或封禁。 |
| `behavior_seq_scope` | `ip` | `ip` 按客户端 IP + Host 统计；`ip_session` 可附加会话 Cookie 维度。 |
| `behavior_seq_window` | `60` | 滑动窗口，单位秒。当前实现以窗口内首个敏感路径访问为起点，窗口过期后重置。 |
| `behavior_seq_threshold` | `8` | 窗口内不同敏感路径模板达到该数量后触发。 |
| `behavior_seq_paths` | `/admin,/login,/login.php,/wp-admin,/wp-login.php,/phpmyadmin,/backup,/.env,/config` | 敏感路径前缀列表，逗号分隔；按路径段边界匹配。 |
| `behavior_seq_ban_enabled` | `1` | 拦截模式下是否自动封禁。 |
| `behavior_seq_ban_minutes` | `10` | 封禁时长，单位分钟；`0` 表示仅当前请求拦截、不写封禁记录。 |
| `behavior_seq_session_cookie` | 空 | 可选会话 Cookie 名，例如 `PHPSESSID`。仅在 `behavior_seq_scope=ip_session` 时使用；缺失或为空时回退到 IP + Host。 |

### 路径匹配规则

- 前缀 `/admin` 可匹配 `/admin`、`/admin/`、`/admin/users`，但不会匹配 `/administrator`。
- `/login.php` 这类带文件后缀的入口需要单独配置；`/login` 不会自动匹配 `/login.php`。
- 前缀匹配不包含 query；query 仍可用于规则引擎和事件记录。
- `.env` 只匹配精确路径 `/.env`；若要覆盖 `/.env.production`，应显式增加 `/.env` 前缀之外的条目，或后续版本增加后缀/正则匹配。

## 会话维度与隐私

`ip_session` 模式下，服务端不会把原始会话 Cookie 值写入事件详情或状态接口。内部计数键使用 SHA-256 摘要的前 16 位，并与 IP、Host 组合；面板只返回活跃主体数和已触发主体数，不返回会话标识。

如果站点没有稳定会话 Cookie，或 Cookie 可被攻击者随意更换，应保持 `ip` 维度。会话维度只能降低同一 NAT 下不同登录用户互相影响的概率，不能替代账号级风控。

## 持久化与重启恢复

`2.19.0` 起，序列窗口会原子写入 `data/behavior_seq_state.json`：

- 状态文件仅保存内部主体键、路径模板列表、窗口起点、是否已触发和最近事件 ID；不保存原始会话 Cookie。
- 运行时每 2 秒防抖落盘，进程停止时会尽力执行最后一次保存。
- 启动时自动恢复仍在当前窗口内的桶；超过窗口的旧状态会被忽略，并在下一次保存时清理。
- 管理 API 或插件按钮执行重置时，会同步清空内存并把空状态原子写入文件，避免重启后恢复旧计数。
- 若状态文件损坏、版本不兼容或目录不可写，WAF 主流程不阻断启动；损坏文件会在后续成功保存时被原子覆盖。
- 备份完整站点时，除 `settings.json`、`secret.key`、`token`、`rate_state.json`、`bans.json` 外，也应包含 `behavior_seq_state.json`。

## 事件与 API

命中时写入事件：

- `rule_id`: `BEHAVIOR_SEQ`
- `category`: `behavior_seq`
- `action`: `observe` / `ban`
- `status`: `403`
- `detail`: 窗口、不同路径模板数和前 3 个路径模板样本

管理接口：

```bash
# 当前内存状态（不返回 IP/session 原文）
curl -H "X-Waf-Token: <TOKEN>" \
  http://127.0.0.1:8789/api/behavior-seq/state

# 清空序列计数并同步持久化空状态；不影响封禁列表和历史事件
curl -X POST -H "X-Waf-Token: <TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{}' \
  http://127.0.0.1:8789/api/behavior-seq/reset
```

插件面板提供「清空序列检测状态」按钮，对应 `reset_behavior_seq` 动作。

## 上线建议

1. 先保持 `behavior_seq_action=observe`、`behavior_seq_enabled=1` 观察至少一个业务高峰。
2. 根据事件中的 `detail` 样本确认是否存在正常运维、扫描器或统一登录跳转。
3. 确认阈值和路径列表无误后再切到 `block`；需要避免误伤公司出口 NAT、运维跳板和监控探测。
4. 若启用自动封禁，先使用较短 `behavior_seq_ban_minutes`，并保留白名单、封禁列表和事件导出用于回滚。
5. 序列窗口已持久化；重启后仍在窗口内的计数和命中状态会恢复。若需完全清空，使用面板或 reset API，并确认备份策略包含 `behavior_seq_state.json`。

## 已知边界

- 不统计非敏感路径的高频扫描；该类场景仍由全局 CC、API 配额和异常响应检测覆盖。
- 不做账号密码错误序列、登录成功后敏感操作序列；这些需要应用层账号/会话事件或后续专用检测。
- 不解析请求体中的 JSON 字段作为路径；当前只基于 URL 路径模板。
- 窗口采用首条记录起算的固定滑动窗口，不是每条请求都续期的空闲超时。
