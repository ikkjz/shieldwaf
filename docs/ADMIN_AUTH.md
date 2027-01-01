# 管理接口 Token 轮换与失败限流

> 适用版本：`2.11.0` 起。所有操作均为本地实现；未在生产服务器执行轮换、重启或远程操作。

## 1. Token 轮换

### 1.1 面板操作

宝塔插件“设置”页提供“轮换管理 Token”按钮。确认后：

1. 守护进程生成新的 32 字节随机 token（64 位十六进制）。
2. 通过临时文件 + `rename` 原子替换 `<data-dir>/token`，权限保持 `0600`。
3. 进程内立即切换到新 token，旧 token 马上失效，不需要重启。
4. 新 token 仅在本次接口响应和面板结果框中显示；审计只记录 `admin.token.rotate`，不记录 token 明文或哈希。
5. 宝塔插件后续请求每次从本地 token 文件读取，因此不需要修改插件配置。

### 1.2 API

```http
POST /api/admin/token/rotate
X-Waf-Token: <当前有效 token>
```

响应：

```json
{
  "ok": true,
  "rotated": true,
  "token": "<新 token>",
  "note": "旧 token 已立即失效；请安全保存新 token"
}
```

查询当前 token 文件状态（不返回 token 内容）：

```http
GET /api/admin/token
```

### 1.3 忘记 token 时的本地恢复

在服务器本地执行（需要服务器 shell 授权；本次迭代未执行）：

```bash
shieldwafd reset-admin-token
```

该命令会生成并写入新的 `token` 文件，输出一次新 token。它不访问网络、不连接远程服务，但属于本地密钥重置操作，必须由用户明确授权后在生产执行。

## 2. 管理接口失败限流

管理 API 在 token 校验前按直连客户端 IP 计数：

- 默认 `admin_auth_burst=10`：5 分钟窗口内允许 10 次失败。
- 达到阈值后锁定 `admin_auth_ban_minutes=15` 分钟。
- 锁定期间返回 HTTP `429` 和 `Retry-After`。
- 成功认证后清除该 IP 的失败计数。
- 限流状态保存在进程内存中，重启会清空；它不是持久封禁，也不写入 WAF 封禁列表。
- 管理接口仅建议监听 `127.0.0.1`；若通过反向代理暴露，应仅信任受控代理并在边缘做额外访问控制。当前管理 API 不采信可伪造的 `X-Forwarded-For` 作为限流键。

相关设置可通过 `/api/settings` 调整：

```json
{
  "admin_auth_burst": "10",
  "admin_auth_window": "300",
  "admin_auth_ban_minutes": "15"
}
```

达到锁定阈值时写入 `audit.jsonl`：

```text
admin.auth.locked <ip> 管理 token 连续失败达到阈值，已临时锁定
```

## 3. 安全边界与未完成项

1. 当前只有单一管理员 token，没有多用户、角色、会话过期、密码登录或 MFA。
2. token 轮换不会保留旧 token 宽限期；轮换后正在使用旧 token 的脚本/监控必须同步更新。
3. 失败限流是进程内、单实例、按直连 IP 的保护；多实例或经同一反向代理访问时，需要在边缘防火墙/网关做更严格限制。
4. 尚未实现 token 泄露检测（例如检测到 token 从异常地域使用）、token 过期时间、独立读写权限或轮换历史。
5. 审计文件不记录 token 值；若 token 被泄露，应立即轮换并检查 `audit.jsonl` 中的异常操作。
6. 生产环境的 token 文件属主、备份加密、日志脱敏和宝塔面板 CSRF 会话仍需在真实服务器核验。
