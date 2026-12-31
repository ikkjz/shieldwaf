#!/usr/bin/env python3
"""构建可导入宝塔面板的插件 zip（顶层目录 shieldwaf/）。

包含：info.json、install.sh、uninstall.sh、shieldwaf_main.py、shieldwaf_ui.html、shieldwaf.sh、
icon.svg、shieldwafd（Go 预编译二进制，默认 linux/amd64）、README-BT.md。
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

PLUGIN_FILES = ["info.json", "install.sh", "uninstall.sh", "shieldwaf_main.py", "shieldwaf_ui.html",
                "shieldwaf.sh", "icon.svg"]


def main() -> int:
    info = json.loads((PLUGIN_SRC / "info.json").read_text(encoding="utf-8"))
    version = str(info["versions"])
    arch = os.environ.get("SHIELDWAF_ARCH", "amd64")
    binary = DIST / f"shieldwafd-linux-{arch}"
    if not binary.is_file():
        raise SystemExit(f"缺少二进制 {binary}（先执行：cd go && GOOS=linux GOARCH={arch} go build -o ../dist/shieldwafd-linux-{arch} .）")
    if binary.read_bytes()[:4] != b"\x7fELF":
        raise SystemExit(f"{binary} 不是 Linux ELF 可执行文件")

    OUT.mkdir(exist_ok=True)
    out_zip = OUT / f"shieldwaf-bt-plugin-{version}-linux-{arch}.zip"

    entries: list[tuple[str, bytes, int]] = []
    for name in PLUGIN_FILES:
        src = PLUGIN_SRC / name
        if not src.is_file():
            raise SystemExit(f"缺少插件文件: {src}")
        mode = 0o755 if name.endswith(".sh") else 0o644
        entries.append((f"shieldwaf/{name}", src.read_bytes(), mode))
    entries.append(("shieldwaf/shieldwafd", binary.read_bytes(), 0o755))

    readme = ROOT / "docs" / "INSTALL_BT.md"
    if readme.is_file():
        entries.append(("shieldwaf/README-BT.md", readme.read_bytes(), 0o644))

    entries.sort(key=lambda x: x[0])
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, data, mode in entries:
            zi = zipfile.ZipInfo(name, date_time=FIXED_DATE)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 3
            zi.external_attr = (0o100000 | mode) << 16
            z.writestr(zi, data)

    names = set(zipfile.ZipFile(out_zip).namelist())
    missing = {f"shieldwaf/{n}" for n in PLUGIN_FILES} - names
    if missing:
        raise SystemExit(f"zip 缺少文件: {sorted(missing)}")
    print(f"PACKAGED {out_zip.name} entries={len(entries)} size={out_zip.stat().st_size}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
