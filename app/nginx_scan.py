"""解析宝塔 Nginx 站点配置；接管（把 listen 改到回环端口）与还原。

接管逻辑：
  站点配置 `listen 80;`  →  `listen 127.0.0.1:18080;`
  站点配置 `listen 443 ssl ...;` → `listen 127.0.0.1:18443 ssl ...;`
然后 WAF 监听 80/443 对外，按 Host/SNI 回源到 127.0.0.1:18080 / 18443 的原 Nginx。
改写前会把原文件备份到备份目录（`<name>.conf.swaf.bak`），还原即用备份覆盖回去。
"""
from __future__ import annotations

import re
import shutil
import time
from pathlib import Path
from typing import Any

from . import config

LISTEN_RE = re.compile(r"^(\s*)listen\s+([^;]+);\s*$")
SERVER_NAME_RE = re.compile(r"^\s*server_name\s+([^;]+);")
SSL_CERT_RE = re.compile(r"^\s*ssl_certificate\s+([^;]+);")
SSL_KEY_RE = re.compile(r"^\s*ssl_certificate_key\s+([^;]+);")
ROOT_RE = re.compile(r"^\s*root\s+([^;]+);")
PROXY_RE = re.compile(r"^\s*proxy_pass\s+([^;]+);")
MARKER = "# shieldwaf-managed"
MARKER_NOTE = "# shieldwaf-managed：由 ShieldWAF 接管 80/443，回源到本机回环端口（不要手动删除本行）"


def _vhost_dir(vhost_dir: str | Path | None = None) -> Path:
    return Path(vhost_dir) if vhost_dir else config.VHOST_DIR


def _backup_dir(vhost_dir: Path | None = None) -> Path:
    base = _vhost_dir(vhost_dir)
    d = base / ".shieldwaf-backup"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _split_host_port(token: str) -> tuple[str, str]:
    """把 `127.0.0.1:18080` / `[::]:80` / `8080` 拆成 (addr, port)。"""
    if token.startswith("["):
        addr, _, rest = token.partition("]")
        port = rest.lstrip(":")
        return addr + "]", port
    if ":" in token:
        addr, _, port = token.rpartition(":")
        return addr, port
    return "", token


def parse_vhost(text: str) -> dict[str, Any]:
    names: list[str] = []
    listens: list[dict[str, Any]] = []
    ssl_cert = ssl_key = root = ""
    proxies: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = SERVER_NAME_RE.match(raw)
        if m:
            names.extend([n for n in m.group(1).split() if n != "_"])
            continue
        m = LISTEN_RE.match(raw)
        if m:
            tokens = m.group(2).split()
            addr, port = _split_host_port(tokens[0])
            listens.append({"addr": addr, "port": port, "ssl": "ssl" in tokens[1:], "tokens": tokens})
            continue
        m = SSL_CERT_RE.match(raw)
        if m:
            ssl_cert = m.group(1).strip().strip("'\"")
            continue
        m = SSL_KEY_RE.match(raw)
        if m:
            ssl_key = m.group(1).strip().strip("'\"")
            continue
        m = ROOT_RE.match(raw)
        if m and not root:
            root = m.group(1).strip().strip("'\"")
            continue
        m = PROXY_RE.match(raw)
        if m:
            proxies.append(m.group(1).strip())
    return {"names": names, "listens": listens, "ssl_cert": ssl_cert, "ssl_key": ssl_key,
            "root": root, "proxies": proxies}


def _site_files(vhost_dir: Path | None = None) -> list[Path]:
    base = _vhost_dir(vhost_dir)
    if not base.is_dir():
        return []
    files = [p for p in sorted(base.iterdir()) if p.is_file() and p.suffix.lower() in (".conf", ".txt")]
    return files


def list_sites(vhost_dir: str | Path | None = None) -> list[dict[str, Any]]:
    base = _vhost_dir(vhost_dir)
    sites: list[dict[str, Any]] = []
    for path in _site_files(vhost_dir):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        info = parse_vhost(text)
        if not info["names"] and not info["listens"]:
            continue
        sites.append({
            "file": path.name,
            "path": str(path),
            "names": info["names"],
            "hosts": ", ".join(info["names"]),
            "listens": [f"{l['addr'] + ':' if l['addr'] else ''}{l['port']}{' ssl' if l['ssl'] else ''}" for l in info["listens"]],
            "ssl": bool(info["ssl_cert"]),
            "ssl_cert": info["ssl_cert"],
            "ssl_key": info["ssl_key"],
            "root": info["root"],
            "proxies": info["proxies"],
            "taken_over": MARKER in text,
        })
    return sites


def ssl_certs(vhost_dir: str | Path | None = None) -> dict[str, tuple[str, str]]:
    """host → (cert_path, key_path)：WAF 终止 TLS 时按 SNI 选证书用。"""
    out: dict[str, tuple[str, str]] = {}
    for site in list_sites(vhost_dir):
        if not site["ssl"] or not site["ssl_key"]:
            continue
        for name in site["names"]:
            out.setdefault(name.lower(), (site["ssl_cert"], site["ssl_key"]))
    return out


def _rewrite_listen_line(raw: str, http_port: int, https_port: int) -> str | None:
    m = LISTEN_RE.match(raw)
    if not m:
        return None
    indent, body = m.group(1), m.group(2)
    tokens = body.split()
    addr, port = _split_host_port(tokens[0])
    rest = tokens[1:]
    if port == "443":
        tail = " ".join(rest)
        return f"{indent}listen 127.0.0.1:{https_port}{' ' + tail if tail else ''};"
    if port == "80":
        tail = " ".join(rest)
        return f"{indent}listen 127.0.0.1:{http_port}{' ' + tail if tail else ''};"
    return None


def takeover(vhost_dir: str | Path | None = None, http_port: int | None = None,
             https_port: int | None = None) -> dict[str, Any]:
    """把站点 listen 80/443 改到回环端口；返回改动的文件列表。幂等。"""
    base = _vhost_dir(vhost_dir)
    http_port = http_port or config.UPSTREAM_HTTP[1]
    https_port = https_port or config.UPSTREAM_HTTPS[1]
    backup = _backup_dir(vhost_dir)
    changed: list[str] = []
    skipped: list[str] = []
    for path in _site_files(vhost_dir):
        text = path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        new_lines: list[str] = []
        touched = False
        for raw in lines:
            new = _rewrite_listen_line(raw, http_port, https_port)
            if new is not None and new != raw:
                touched = True
                new_lines.append(new)
            else:
                new_lines.append(raw)
        if not touched:
            skipped.append(path.name)
            continue
        bak = backup / (path.name + ".swaf.bak")
        if not bak.exists():
            shutil.copy2(path, bak)
        body = "\n".join(new_lines) + ("\n" if text.endswith("\n") else "")
        if MARKER not in body:
            body = f"{MARKER_NOTE}\n" + body
        tmp = path.with_suffix(path.suffix + ".swaf.tmp")
        tmp.write_text(body, encoding="utf-8")
        tmp.replace(path)
        changed.append(path.name)
    return {"changed": changed, "skipped": skipped, "http_port": http_port, "https_port": https_port,
            "vhost_dir": str(base)}


def restore(vhost_dir: str | Path | None = None) -> dict[str, Any]:
    """把接管时备份的原始配置覆盖回去（应急恢复 / 卸载）。"""
    backup = _backup_dir(vhost_dir)
    restored: list[str] = []
    for bak in sorted(backup.glob("*.swaf.bak")):
        target = _vhost_dir(vhost_dir) / bak.name[:-len(".swaf.bak")]
        if target.exists() or True:
            shutil.copy2(bak, target)
            bak.unlink()
            restored.append(target.name)
    return {"restored": restored}


def taken_over_count(vhost_dir: str | Path | None = None) -> int:
    return sum(1 for s in list_sites(vhost_dir) if s["taken_over"])


def stamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S")
