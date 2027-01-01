# 压缩包上传安全检测（2.30.0）

## 目标

在上传文件元数据检测之外，增加对 **ZIP、TAR、TAR.GZ/TGZ、单文件 GZIP**（v2.30）以及 **RAR、7z**（v2.33）的本地结构解析，用于识别压缩包内路径穿越、危险/双扩展名、条目过多、解压体积过大、异常压缩比，以及加密压缩包。

该功能默认关闭；开启后仍继承上传检测的 `observe` / `block` 动作。建议先观察真实附件、头像、导入包和备份上传流量，确认无业务误报后再切换拦截。

## 检测规则

| 规则 ID | 检测内容 |
|---|---|
| `UPLOAD-ARCHIVE-PATH-TRAVERSAL` | 压缩包条目名包含 `../`、`..\`、绝对路径、Windows 盘符或 NUL。 |
| `UPLOAD-ARCHIVE-DANGEROUS-EXT` | 压缩包内最终扩展名命中危险脚本/可执行扩展名列表。 |
| `UPLOAD-ARCHIVE-DOUBLE-EXTENSION` | 压缩包内条目名存在 `shell.php.jpg` 一类中间危险扩展名。 |
| `UPLOAD-ARCHIVE-ENTRY-LIMIT` | 压缩包条目数超过配置上限。 |
| `UPLOAD-ARCHIVE-UNCOMPRESSED-LIMIT` | ZIP/TAR 元数据声明的解压体积，或 GZIP 实际流式解压体积超过上限。 |
| `UPLOAD-ARCHIVE-RATIO` | 解压体积与压缩包体积之比超过阈值，作为疑似解压炸弹信号。 |
| `UPLOAD-ARCHIVE-SIZE-LIMIT` | 单个上传压缩包超过本地解析缓冲上限；不会继续解析被截断的包。 |
| `UPLOAD-ARCHIVE-ENCRYPTED`（v2.33） | 压缩包含加密条目（RAR `FileHeader.Encrypted`）或疑似加密（7z 读到 AES 编码器标识 `06 F1 07 01` 但列不出目录）。加密包无法检查内部条目，因此单独告警。 |

危险扩展名复用 `upload_security_dangerous_ext`，默认包括：

```text
exe,bat,cmd,com,ps1,sh,bash,php,phtml,php3,php4,php5,php7,phar,
asp,aspx,cer,asa,jsp,jspx
```

## 配置项

| 设置键 | 默认值 | 说明 |
|---|---:|---|
| `upload_archive_enabled` | `0` | 是否启用压缩包内部结构检测；依赖 `upload_security_enabled=1`。 |
| `upload_archive_path_check` | `1` | 是否检测压缩包内路径穿越。 |
| `upload_archive_ext_check` | `1` | 是否检测压缩包内危险/双扩展名。 |
| `upload_archive_bomb_check` | `1` | 是否检测条目数、解压体积和压缩比。 |
| `upload_archive_max_bytes` | `12000000` | 单个压缩包进入本地解析的最大字节数，管理 API 允许 1–67108864。 |
| `upload_archive_max_entries` | `2000` | 压缩包条目数上限，管理 API 允许 1–100000。 |
| `upload_archive_max_uncompressed_bytes` | `100000000` | 解压体积上限，管理 API 允许 1–536870912。 |
| `upload_archive_max_ratio` | `100` | 异常压缩比阈值，管理 API 允许 1–10000。 |

面板位置：**设置 → 防护规则 → 上传文件安全检测 → 压缩包内部条目安全检测**。管理 API 仍使用 `POST /api/settings`，服务端校验开关、整数范围和扩展名列表。

## 字段豁免与事件

压缩包规则复用 multipart 字段级白名单，可按以下字段路径配置：

- `file`：上传 part 字段名；
- `file.filename`：外层上传文件名；
- `file.content_type`：外层声明 Content-Type；
- `file.archive`：压缩包检测目标（值按外层文件名参与匹配）。

命中事件只记录字段路径、规则名、动作和计数，不记录外层文件名、压缩包条目名或文件内容。

## 实现边界

1. 当前支持 ZIP 中央目录元数据、TAR 条目头，以及 GZIP/TAR.GZ/TGZ 的流式解压统计；不执行压缩包内文件落盘或代码执行。
2. ZIP 的解压体积和压缩比来自中央目录元数据；若压缩包元数据被伪造，仍需结合实际解压或沙箱行为进一步确认。
3. RAR（RAR4/RAR5 头部）、7z（含固实包条目列表）自 v2.33 起支持目录解析：只读头部/目录，不解压条目内容；解析失败（损坏、未知方法）不会因为“无法解析”而自动拦截。分卷压缩包（.partN/.7z.001 多卷）、嵌套压缩包（包内再有压缩包）仍不展开；7z 加密判断是启发式（文件尾部 256 KiB 内查 AES 编码器标识），RAR 加密来自文件头 `Encrypted` 位，ZIP 加密位在 v2.30 未判定（加密 ZIP 可能读不出条目名，不告警）。
4. 超过 `upload_archive_max_bytes` 的压缩包只记录大小上限信号，不继续解析截断内容；生产请求体硬上限、WAF 缓冲和后端上传限制仍需统一核对。
4.1 RAR/7z 的条目枚举上限为 50000 条（`maxUploadArchiveScanEntries`），超过后停止枚举但按已读到的条目继续判定；7z 的压缩比按「所有条目解压后体积之和 ÷ 整个 7z 文件大小」估算。
5. 压缩包内合法附件、源码包、依赖包、设计资源和客户上传文件可能包含脚本扩展名或较高压缩比；上线前应使用真实业务样本观察并配置字段豁免。
6. 本功能是本地结构与资源消耗检测，不是完整杀毒、漏洞利用检测或解压沙箱。

## 上线建议

1. 先保持 `upload_security_enabled=1`、`upload_archive_enabled=1`、`upload_security_action=observe`。
2. 用真实 ZIP/TAR/GZIP、导入包、头像/附件、备份文件和带脚本扩展名的合法压缩包观察 1–2 个业务周期。
3. 对确认合法的上传字段或文件名，使用 `file.filename` 或 `file.archive` 字段级白名单精确豁免。
4. 核对生产 `SHIELDWAF_BODY_HARD_LIMIT`、Nginx `client_max_body_size`、后端上传限制和超时；避免 WAF 缓冲与源站限制不一致。
5. 确认无业务误报、资源占用可接受后，再把上传动作切换为 `block`。

本功能未进行远程安装、部署、nginx reload、证书或密钥操作；生产灰度和阈值调整需醒后另行授权与验证。
