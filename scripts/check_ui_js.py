#!/usr/bin/env python3
"""提取 shieldwaf_ui.html 内联脚本并执行 node --check。"""
from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HTML = ROOT / "plugin" / "shieldwaf" / "shieldwaf_ui.html"
PATTERN = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)


def main() -> int:
    blocks = PATTERN.findall(HTML.read_text(encoding="utf-8"))
    if not blocks:
        print("[ui-js] no inline script blocks")
        return 0
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as fh:
        fh.write("\n".join(blocks))
        path = fh.name
    try:
        subprocess.check_call(["node", "--check", path])
    except subprocess.CalledProcessError:
        print(f"[ui-js] FAIL: node --check {path}", file=sys.stderr)
        return 1
    finally:
        Path(path).unlink(missing_ok=True)
    print(f"[ui-js] node --check OK ({len(blocks)} blocks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
