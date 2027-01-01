# 本地安全加固说明

本文件记录 ShieldWAF 当前已实现的本地敏感数据保护措施，以及仍需在真实服务器授权后执行的加固项。本文不包含任何密码、token、私钥或远程操作步骤。

## 1. 当前本地实现

- 数据目录默认创建为 `0700`，仅服务运行用户可进入。
- 管理员 token 写入 `data/token` 时使用 `0600`；服务启动时若 token 不存在会自动生成。
- `settings.json`、`whitelist.json`、`whitelist_hits.json`、`audit.jsonl`、`bans.json`、`rate_state.json`、`sites.json`、规则文件等通过临时文件 + `rename` 原子写入，临时文件权限为 `0600`；`audit.jsonl` 追加写入时也会收敛为 `0600`。
- 事件日志 `events.jsonl` 与轮转文件使用 `0600` 创建。
- `shieldwafd config-check` 会检查数据目录、token、设置、白名单、封禁和事件文件的组/其他用户权限：
  - 数据目录或 token 对组/其他用户开放权限：error，退出码 1；
  - 其他敏感数据文件权限过宽：warning，提示人工收敛。
- 管理 API 使用 `X-Waf-Token` 做常量时间比较；错误 token 返回 401。
- `2.11.0` 起支持面板/API 轮换管理 token，新 token 原子写入 `0600` 文件并立即让旧 token 失效；连续失败达到阈值后按直连 IP 临时锁定。详见 `ADMIN_AUTH.md`。
- 豁免变更、token 轮换和管理锁定事件写入 `audit.jsonl`；审计不记录 token 明文。
- `2.16.0` 起，联邦联动 token 使用 AES-GCM 静态加密存放在 `settings.json`，密钥位于 `data/secret.key`（`0600`），首次启动自动迁移旧明文；管理 API/面板只返回掩码。详见 [`SECRET_DATA_PROTECTION.md`](SECRET_DATA_PROTECTION.md)。
- 事件、CSV/JSON 导出、审计读取和面板展示会对 query、Bearer/token、手机号、证件号、银行卡等做脱敏；规则引擎仍使用原始请求。详见 [`SECRET_DATA_PROTECTION.md`](SECRET_DATA_PROTECTION.md)。
- 响应侧敏感信息扫描可检测身份证、银行卡、手机号等模式，按配置记录或拦截。

## 2. 建议的服务器侧收敛命令

以下命令仅在用户明确授权并登录目标服务器后执行；当前夜间迭代不进行远程连接。

```bash
chmod 700 /www/server/shieldwaf/data
chmod 600 /www/server/shieldwaf/data/token
chmod 600 /www/server/shieldwaf/data/*.json
chmod 600 /www/server/shieldwaf/data/events.jsonl*
chmod 600 /www/server/shieldwaf/data/rate_state.json
```

如果服务以独立低权限用户运行，应把目录属主改为该用户，而不是开放组/其他权限。

## 3. 尚未完成或需真实环境确认

- 配置文件、备份归档、导出 CSV/JSON 的权限与属主需要在真实宝塔环境核验；备份文件可能在 `/root` 或自定义备份目录，不能假定继承 `data/` 权限。
- 单 token 轮换与失败限流已实现；多管理员、token 过期/泄露自动检测、独立读写权限和长期审计归档仍未实现。
- 敏感响应扫描目前是模式匹配，不能替代数据分类、脱敏存储和访问审计。
- 证书/私钥文件权限、证书热加载失败告警和密钥轮换流程需在真实部署中验证。
- 规则包签名校验已存在；规则包公钥分发、轮换和离线签名流程仍需按部署方案确认。
