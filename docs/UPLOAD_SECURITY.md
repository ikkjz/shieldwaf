# 上传文件安全检测（2.29.0）

## 目标

在不解析完整上传文件、不引入第三方依赖的前提下，对 `multipart/form-data` 文件 part 的**文件名、声明 Content-Type 和文件头魔数**做最小闭环检测。默认关闭；开启后默认 `observe`，确认业务样本无误报后再切 `block`。

## 检测规则

| 规则 ID | 检测内容 | 默认动作 |
|---|---|---|
| `UPLOAD-DANGEROUS-EXT` | 最终扩展名属于危险/可执行脚本扩展名列表 | observe |
| `UPLOAD-DOUBLE-EXTENSION` | 中间扩展名包含 PHP/脚本等危险后缀，例如 `shell.php.jpg` | observe |
| `UPLOAD-PATH-TRAVERSAL` | 文件名包含 `../`、`..\`、绝对路径、Windows 盘符路径或 NUL | observe |
| `UPLOAD-CONTENT-TYPE-RISK` | 声明类型为 PHP、Windows 可执行、Shell 脚本等高风险类型 | observe |
| `UPLOAD-MAGIC-MISMATCH` | 声明为常见图片/PDF/压缩包类型，但前 512 字节魔数不匹配 | observe |

默认危险扩展名：

```text
exe,bat,cmd,com,ps1,sh,bash,php,phtml,php3,php4,php5,php7,phar,
asp,aspx,cer,asa,jsp,jspx
```

`archive.tar.gz` 不会因为中间的 `tar` 被判定为双扩展名；只有中间段命中危险脚本扩展名时才告警。

## 配置项

| 设置键 | 默认值 | 说明 |
|---|---:|---|
| `upload_security_enabled` | `0` | 是否启用上传元数据检测。 |
| `upload_security_action` | `observe` | `observe` 仅记录；`block` 拦截。 |
| `upload_security_dangerous_ext` | 内置列表 | 逗号分隔扩展名，不带点。 |
| `upload_security_double_ext` | `1` | 是否检测双扩展名伪装。 |
| `upload_security_magic_check` | `1` | 是否校验常见文件魔数。 |
| `upload_security_content_type` | `1` | 是否检测高风险 Content-Type。 |

面板位置：**设置 → 防护规则 → 上传文件安全检测**。管理 API 仍使用现有 `POST /api/settings`，服务端会校验动作、开关和扩展名格式。

## 字段豁免与事件

上传检测复用字段级白名单。豁免位置为 `multipart`，可按以下字段路径匹配：

- `file`：文件 part 字段名；
- `file.filename`：原始文件名元信息；
- `file.content_type`：声明 Content-Type。

事件只记录字段路径、规则名和动作，不记录完整文件名、文件内容或上传二进制。规则命中后仍进入现有访问日志、攻击事件和统计流程。

## 已知范围限制

1. 当前只读取每个 part 前 128 KiB 用于文本字段解析，并保留前 512 字节做魔数判断；不会完整扫描大文件内容。
2. `2.30.0` 起可选启用 ZIP/TAR/TAR.GZ/GZIP 内部条目与资源消耗检测，详见 [ARCHIVE_SECURITY.md](./ARCHIVE_SECURITY.md)；RAR/7z、加密包、分卷包和嵌套压缩包仍不解析。
3. 魔数表只覆盖常见 PNG/JPEG/GIF/PDF/ZIP/RAR/7z/ELF；未命中魔数表的类型不会被判定为不一致。
4. 空 Content-Type 或 `application/octet-stream` 不做类型不一致判定，避免误伤通用二进制上传。
5. 文件名经过浏览器或框架编码后的形态、真实存储文件名和后端重命名逻辑，仍需在上线后结合业务日志确认。

压缩包解析仅在功能启用且识别为压缩包候选时读取完整 multipart part，并设置解析大小、条目数、解压体积和压缩比上限；完整流式解压、嵌套包与 RAR/7z 支持仍需后续评估。

## 上线建议

1. 先保持 `upload_security_enabled=0` 或启用后使用 `observe`。
2. 用真实头像、附件、图片、PDF、压缩包和业务上传字段观察 1–2 个业务周期。
3. 对合法的脚本上传、附件字段或特殊扩展名，使用字段级白名单按 `file.filename` 精确豁免。
4. 确认无业务误报后，再将 `upload_security_action` 改为 `block`。

本功能不连接远程服务器，不执行部署、nginx reload、证书或密钥操作；生产开关和灰度需在醒后确认。
