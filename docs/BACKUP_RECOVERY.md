# 本地加密备份、脱敏导出与恢复演练

适用版本：`2.26.0` 起。本文只描述本地 CLI 和合成数据演练；不包含远程服务器操作、真实密钥、证书或生产备份读取。

## 1. 设计边界

- `backup-create` 会把 `data-dir` 下所有普通文件打包为 gzip/tar，再使用 AES-256-GCM 加密。
- 加密口令通过环境变量 `SHIELDWAF_BACKUP_PASSPHRASE` 传入，不接受命令行明文参数，避免出现在进程参数中。
- 备份输出文件权限固定为 `0600`；备份内部的 `secret.key`、`token`、`settings.json` 恢复时也固定为 `0600`。
- 加密备份包含 `secret.key` 和管理 token，因此它是完整恢复包，必须按敏感文件管理；口令丢失时无法从备份反推。
- `backup-export-masked` 只生成诊断用 JSON：不导出 `token`、`secret.key` 文件内容，`settings.json` 中的密钥类字段整体替换为 `[REDACTED]`，其他文本经过 URL userinfo、token、手机号、证件号和银行卡等脱敏规则处理。
- 脱敏导出不是完整备份，不能用于恢复联邦令牌、管理 token 或运行状态。

## 2. 命令

```bash
# 创建加密完整备份
SHIELDWAF_BACKUP_PASSPHRASE='strong-local-passphrase' \
  shieldwafd backup-create \
  --data-dir /path/to/data \
  --out /path/to/shieldwaf-backup.swb

# 恢复到空目录；目标存在同名文件时默认拒绝覆盖
SHIELDWAF_BACKUP_PASSPHRASE='strong-local-passphrase' \
  shieldwafd backup-restore \
  --archive /path/to/shieldwaf-backup.swb \
  --data-dir /path/to/restored-data

# 明确覆盖同名文件（不会删除目标目录中的额外文件）
SHIELDWAF_BACKUP_PASSPHRASE='strong-local-passphrase' \
  shieldwafd backup-restore \
  --archive /path/to/shieldwaf-backup.swb \
  --data-dir /path/to/restored-data \
  --force

# 生成可分享的脱敏配置清单
shieldwafd backup-export-masked \
  --data-dir /path/to/data \
  --out /path/to/masked-config.json
```

未传 `--data-dir` 时使用当前配置加载结果中的数据目录；CLI 不会启动 WAF 服务。

## 3. 备份格式

加密文件由一行 JSON 头和二进制密文组成：

- `magic=SWB1`
- `version=1`
- PBKDF2-SHA256 派生 AES-256 密钥，当前迭代次数 `120000`
- 随机 salt/nonce
- JSON 头同时作为 AES-GCM associated data，头部被篡改时解密失败
- 密文内部为 gzip 压缩的 tar 归档

恢复器拒绝绝对路径、`..` 路径穿越、符号链接、设备文件和其他特殊 tar 条目，避免恶意归档写到数据目录之外。

## 4. 本地恢复演练

```bash
./scripts/backup_restore_drill.sh ./dist/shieldwafd-linux-amd64
```

脚本使用临时目录写入合成的 `settings.json`、`secret.key`、`token`，执行：

1. 加密备份；
2. 解密恢复到新目录；
3. 逐文件比较内容和敏感文件权限；
4. 确认加密包与脱敏导出中均不出现合成明文密钥。

Go 测试覆盖：

- 加密备份创建与完整恢复往返；
- 错误口令失败且不写出恢复文件；
- 路径穿越归档被拒绝；
- 脱敏导出不包含 token、secret.key 或联邦密钥原文；
- CLI 子命令可执行。

## 5. 生产恢复注意事项（需醒后授权）

1. 恢复前先停止 WAF 或确认没有进程正在写入 `rate_state.json`、`behavior_seq_state.json`、`whitelist_hits.json` 等状态文件。
2. 先备份当前数据目录，再恢复；`--force` 只覆盖归档中的同名文件，不会清理目标目录里的额外文件。
3. 恢复后执行 `shieldwafd config-check`，确认 `secret.key`、`settings.json`、`token` 权限和密文状态。
4. 若只恢复 `settings.json` 而缺少匹配的 `secret.key`，联邦令牌无法解密；需要重新填写或从加密备份恢复密钥文件。
5. 加密备份口令、`secret.key`、管理 token 不应写入代码、日志、STATE、插件包或远程部署脚本。
6. 若备份包含历史事件/审计，应按敏感数据保留策略管理；本次新增能力不会自动清理或重写历史日志。
7. 未在真实宝塔环境验证插件升级、systemd 重启、数据目录属主、远程备份传输和对象存储加密；这些仍属于醒后待确认项。
