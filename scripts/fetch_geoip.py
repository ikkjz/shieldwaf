#!/usr/bin/env python3
"""生成 GeoIP 文本库（CIDR → 国家码）给 ShieldWAF 的 SHIELDWAF_GEO_FILE 用。

数据来源：ipdeny.com 的聚合 zone 文件（https://www.ipdeny.com/ipblocks/data/aggregated/<cc>-aggregated.zone），
每个文件一行一个 CIDR。用法：

    python scripts/fetch_geoip.py --countries cn,us,hk,tw,jp,sg --out geoip.txt
    # 或者用本地已有的文件转换：每行一个 CIDR，文件名即国家码（cn.zone → CN）
    python scripts/fetch_geoip.py --local ./zones --out geoip.txt

输出格式（ShieldWAF 读取的格式）：
    1.0.0.0/24 CN
    1.0.4.0/22 CN
    ...

注意：这是「哪国分配了这些 IP 段」的数据，不是精确到城市的地理定位；只支持 IPv4。
"""
from __future__ import annotations

import argparse
import sys
import urllib.request
from pathlib import Path

BASE = "https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone"


def fetch(cc: str, timeout: int = 30) -> list[str]:
    url = BASE.format(cc=cc.lower())
    req = urllib.request.Request(url, headers={"User-Agent": "shieldwaf-geoip-fetch/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        text = resp.read().decode("utf-8", "replace")
    return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="生成 ShieldWAF GeoIP 文本库")
    ap.add_argument("--countries", default="cn", help="逗号分隔的国家码，如 cn,us,hk")
    ap.add_argument("--local", help="本地目录：里面是 <cc>.zone 文件（每行一个 CIDR），不联网")
    ap.add_argument("--out", default="geoip.txt")
    args = ap.parse_args(argv)

    out_lines: list[str] = []
    if args.local:
        for f in sorted(Path(args.local).glob("*.zone")):
            cc = f.stem.split("-")[0].upper()
            for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    out_lines.append(f"{line} {cc}")
    else:
        for cc in [c.strip().lower() for c in args.countries.split(",") if c.strip()]:
            try:
                rows = fetch(cc)
            except Exception as exc:  # noqa: BLE001
                print(f"[warn] {cc}: 下载失败 {exc}", file=sys.stderr)
                continue
            out_lines.extend(f"{cidr} {cc.upper()}" for cidr in rows)
            print(f"{cc}: {len(rows)} 条")

    if not out_lines:
        print("没有生成任何数据", file=sys.stderr)
        return 1
    Path(args.out).write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    print(f"已写入 {args.out}（{len(out_lines)} 条）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
