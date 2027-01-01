#!/usr/bin/env python3
"""构建可导入宝塔面板的插件 zip（顶层目录 shieldwaf/）。

包含：info.json、install.sh、uninstall.sh、shieldwaf_main.py、shieldwaf_ui.html、shieldwaf.sh、
nginx_sidecar.py、sidecar.env.example、icon.svg、shieldwafd（Go 预编译二进制，默认 linux/amd64）、
README-BT.md、CHANGELOG.md、验收说明，以及 nginx-sidecar 模板/文档（deploy/nginx-sidecar/*）、docs/NGINX_SIDECAR.md、
误拦回归库文档与 JSON 用例。
确定性打包（按路径排序、固定时间戳与权限）。
"""
from __future__ import annotations

import json
import os
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN_SRC = ROOT / "plugin" / "shieldwaf"
DIST = ROOT / "dist"
OUT = ROOT / "dist"
FIXED_DATE = (2026, 1, 1, 0, 0, 0)
ELF_MACHINES = {"amd64": 62, "arm64": 183}

PLUGIN_FILES = ["info.json", "install.sh", "uninstall.sh", "shieldwaf_main.py", "shieldwaf_ui.html",
                "shieldwaf.sh", "shieldwaf_menu.py", "nginx_sidecar.py", "sidecar.env.example", "icon.svg",
                "globe_map.json", "KWAF-MAP-NOTICE.txt", "three.min.js"]

# 随插件分发的仓库文档/模板（源路径 -> zip 内相对 shieldwaf/ 的路径）
EXTRA_FILES = {
    "deploy/nginx-sidecar/README.md": "nginx-sidecar/README.md",
    "deploy/nginx-sidecar/shieldwaf-sidecar.conf.example": "nginx-sidecar/shieldwaf-sidecar.conf.example",
    "docs/NGINX_SIDECAR.md": "NGINX_SIDECAR.md",
    "docs/ACCEPTANCE_SIDECAR.md": "ACCEPTANCE_SIDECAR.md",
    "docs/REGRESSION_TEST_LIBRARY.md": "REGRESSION_TEST_LIBRARY.md",
    "docs/ATTACK_MATRIX.md": "ATTACK_MATRIX.md",
    "docs/EVENT_SUMMARY.md": "EVENT_SUMMARY.md",
    "docs/SECURITY_HARDENING.md": "SECURITY_HARDENING.md",
    "docs/SECRET_DATA_PROTECTION.md": "SECRET_DATA_PROTECTION.md",
    "docs/BACKUP_RECOVERY.md": "BACKUP_RECOVERY.md",
    "docs/WHITELIST_HITS.md": "WHITELIST_HITS.md",
    "docs/WHITELIST_GOVERNANCE.md": "WHITELIST_GOVERNANCE.md",
    "docs/ADMIN_AUTH.md": "ADMIN_AUTH.md",
    "docs/RATE_STATE.md": "RATE_STATE.md",
    "docs/API_ABUSE.md": "API_ABUSE.md",
    "docs/API_RATE_LIMIT.md": "API_RATE_LIMIT.md",
    "docs/BODY_ATTACK_SCAN.md": "BODY_ATTACK_SCAN.md",
    "docs/UPLOAD_SECURITY.md": "UPLOAD_SECURITY.md",
    "docs/ARCHIVE_SECURITY.md": "ARCHIVE_SECURITY.md",
    "docs/CRS.md": "CRS.md",
    "docs/BEHAVIOR_SEQ.md": "BEHAVIOR_SEQ.md",
    "docs/AUTH_SEQUENCE.md": "AUTH_SEQUENCE.md",
    "docs/PATH_TEMPLATE.md": "PATH_TEMPLATE.md",
    "testdata/regression/url_param_exemptions.json": "regression/url_param_exemptions.json",
    "testdata/regression/body_field_exemptions.json": "regression/body_field_exemptions.json",
    "testdata/regression/attack_matrix.json": "regression/attack_matrix.json",
    "CHANGELOG.md": "CHANGELOG.md",
    "LICENSE": "LICENSE",
}


def main() -> int:
    info = json.loads((PLUGIN_SRC / "info.json").read_text(encoding="utf-8"))
    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    if info["versions"] != version:
        raise SystemExit("VERSION 与插件元数据版本不一致")
    arch = os.environ.get("SHIELDWAF_ARCH", "amd64")
    if arch not in ELF_MACHINES:
        raise SystemExit(f"不支持的打包架构：{arch}")
    binary = DIST / f"shieldwafd-linux-{arch}"
    if not binary.is_file():
        raise SystemExit(f"缺少二进制 {binary}（先执行：cd go && GOOS=linux GOARCH={arch} go build -o ../dist/shieldwafd-linux-{arch} .）")
    payload = binary.read_bytes()
    if (len(payload) < 64 or payload[:7] != b"\x7fELF\x02\x01\x01"
            or int.from_bytes(payload[16:18], "little") not in (2, 3)
            or int.from_bytes(payload[18:20], "little") != ELF_MACHINES[arch]):
        raise SystemExit(f"{binary} 不是匹配的 Linux {arch} ELF 可执行文件")

    OUT.mkdir(exist_ok=True)
    out_zip = OUT / f"shieldwaf-bt-plugin-{version}-linux-{arch}.zip"

    entries: list[tuple[str, bytes, int]] = []
    for name in PLUGIN_FILES:
        src = PLUGIN_SRC / name
        if not src.is_file():
            raise SystemExit(f"缺少插件文件: {src}")
        mode = 0o755 if name.endswith(".sh") else 0o644
        entries.append((f"shieldwaf/{name}", src.read_bytes(), mode))
    entries.append(("shieldwaf/shieldwafd", payload, 0o755))

    readme = ROOT / "docs" / "INSTALL_BT.md"
    if readme.is_file():
        entries.append(("shieldwaf/README-BT.md", readme.read_bytes(), 0o644))

    for rel_src, arc_rel in EXTRA_FILES.items():
        src = ROOT / rel_src
        if not src.is_file():
            raise SystemExit(f"缺少附加打包文件: {src}")
        entries.append((f"shieldwaf/{arc_rel}", src.read_bytes(), 0o644))

    entries.sort(key=lambda x: x[0])
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, data, mode in entries:
            zi = zipfile.ZipInfo(name, date_time=FIXED_DATE)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 3
            zi.external_attr = (0o100000 | mode) << 16
            z.writestr(zi, data)

    names = set(zipfile.ZipFile(out_zip).namelist())
    expected = {f"shieldwaf/{n}" for n in PLUGIN_FILES}
    expected.update(f"shieldwaf/{arc}" for arc in EXTRA_FILES.values())
    missing = expected - names
    if missing:
        raise SystemExit(f"zip 缺少文件: {sorted(missing)}")
    print(f"PACKAGED {out_zip.name} entries={len(entries)} size={out_zip.stat().st_size}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
