#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ShieldWAF Nginx sidecar 集成助手（纯本地、无第三方依赖）。

只做以下安全动作：
  1. 渲染 Nginx 公网反代 location / 内部源站 server 骨架 / systemd 环境变量；
  2. 对本机 Nginx 执行 `nginx -t` 校验（没有 nginx 则跳过并说明）；
  3. 单文件备份、列出备份、按备份恢复（恢复默认 dry-run，--apply 才写）；
  4. 清理本助手在 staging 目录生成的受管文件（只删 MANIFEST 登记的文件）；
  5. 带保护的 reload：先 nginx -t；失败且指定了 --restore-vhost 时自动恢复备份。

刻意不做（完整 vhost 自动改写风险过高，见 deploy/nginx-sidecar/README.md §4.2）：
  - 不解析/改写宝塔 vhost 的完整 server 块（root、PHP、已有 proxy_pass、SSL、跳转等）；
  - 不自动把 include 插入宝塔 vhost；
  - 不连接服务器、不 SSH、不读取或输出任何密码/token/私钥。

用法：
  python3 nginx_sidecar.py render-location [--waf-port 18081] ...
  python3 nginx_sidecar.py render-origin [--http-port 18080] [--with-https] ...
  python3 nginx_sidecar.py render-env ...
  python3 nginx_sidecar.py render-all --outdir DIR
  python3 nginx_sidecar.py check [--nginx-conf PATH]
  python3 nginx_sidecar.py backup --file PATH [--backup-dir DIR]
  python3 nginx_sidecar.py list-backups --file PATH [--backup-dir DIR]
  python3 nginx_sidecar.py restore --file PATH [--backup-dir DIR] [--backup PATH] [--apply]
  python3 nginx_sidecar.py clean-generated --outdir DIR [--apply]
  python3 nginx_sidecar.py reload [--apply] [--restore-vhost PATH]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional

DEFAULT_SW_HOME = "/www/server/shieldwaf"
DEFAULT_BACKUP_DIR = "/www/server/panel/vhost/nginx/.shieldwaf-sidecar-backup"
STAGING_DIRNAME = "sidecar"
MANIFEST_NAME = "MANIFEST.json"
BACKUP_MANIFEST = "backup-manifest.jsonl"

# 渲染产物文件名（clean-generated 只允许清理这些文件）
GENERATED_FILES = (
    "shieldwaf-public-location.conf",
    "shieldwaf-origin.conf",
    "shieldwaf-origin-https.conf",
    "websocket-map.conf",
    "sidecar.env",
)


# --------------------------------------------------------------------------- #
# 渲染函数
# --------------------------------------------------------------------------- #

def render_location(waf_port: int = 18081,
                    body_limit: str = "100m",
                    websocket: bool = True,
                    buffering: str = "on",
                    xff_overwrite: bool = True) -> str:
    """渲染公网 server 内的反代 location 片段。

    注意：这是“替换原 location /”的片段，不能与已有 `location /` 并存。
    """
    xff_line = (
        "    # 直连场景建议覆盖 XFF，避免客户端预置伪造值被 WAF 取到；\n"
        "    # WAF 仅信任直连对端，并按 XFF 从右向左跳过可信代理网段。\n"
        "    proxy_set_header X-Forwarded-For   $remote_addr;\n"
        if xff_overwrite else
        "    # 追加模式：仅在前置代理/CDN 可信、且已在 Nginx 侧校正真实 IP 时使用\n"
        "    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;\n"
    )
    read_timeout = "3600s" if websocket else "300s"
    send_timeout = "3600s" if websocket else "60s"
    ws_block = ""
    if websocket:
        ws_block = (
            "\n    # WebSocket 升级（全局 map $http_upgrade $connection_upgrade 必须在 http {} 定义）\n"
            "    proxy_set_header Upgrade    $http_upgrade;\n"
            "    proxy_set_header Connection $connection_upgrade;\n"
        )
    buffer_block = ""
    if buffering == "off":
        buffer_block = (
            "\n    # SSE / 流式响应：关闭缓冲，保证事件实时下发\n"
            "    proxy_buffering off;\n"
            "    proxy_cache off;\n"
            "    proxy_set_header X-Accel-Buffering no;\n"
        )
    return f"""# === ShieldWAF sidecar：公网反代 location（由 nginx_sidecar.py 渲染）===
# 用法：把本片段放入宝塔公网 server（80/443），替换原有业务 `location /`；
# 不要在同一 server 内保留两个 location /，并确认 PHP/静态/已有 proxy_pass
# 等 location 已迁移到内部源站 server（见 shieldwaf-origin.conf）。
location / {{
    proxy_pass http://127.0.0.1:{waf_port};
    proxy_http_version 1.1;

    proxy_set_header Host              $host;
    proxy_set_header X-Forwarded-Host  $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Real-IP         $remote_addr;
{xff_line}
    client_max_body_size {body_limit};
    client_body_buffer_size 1m;

    proxy_connect_timeout 5s;
    proxy_send_timeout    {send_timeout};
    proxy_read_timeout    {read_timeout};

    proxy_request_buffering on;
{ws_block}{buffer_block}
}}
# === 片段结束 ===
"""


def render_origin(http_port: int = 18080,
                  https_port: int = 18443,
                  with_https: bool = False,
                  server_name: str = "example.com",
                  cert_file: str = "",
                  cert_key: str = "") -> str:
    """渲染内部源站 server 骨架。

    骨架只给出 listen/server_name 与复制提示；root/PHP/业务 location 必须
    人工从原宝塔 vhost 复制，自动生成空 server 不能直接上线。
    """
    https_block = ""
    if with_https:
        cert_lines = ""
        if cert_file and cert_key:
            cert_lines = (
                f"    ssl_certificate     {cert_file};\n"
                f"    ssl_certificate_key {cert_key};\n"
                "    ssl_protocols TLSv1.2 TLSv1.3;\n"
            )
        else:
            cert_lines = (
                "    # ssl_certificate     <从原 vhost 复制证书路径>;\n"
                "    # ssl_certificate_key <从原 vhost 复制私钥路径>;\n"
            )
        https_block = f"""
# 可选：HTTPS 内部源站。仅当 WAF -> 源站必须走 HTTPS 时启用。
# auto 模式下，可信代理携带 X-Forwarded-Proto=https 时 WAF 会选择 HTTPS 回源端口；
# 也可用 SHIELDWAF_UPSTREAM_SCHEME=https 强制。HTTP-only 源站请显式设 http。
server {{
    listen 127.0.0.1:{https_port} ssl;
    server_name {server_name};
{cert_lines}
    # TODO(人工复制): root / index / PHP fastcgi / 其他 location
}}
"""
    return f"""# === ShieldWAF sidecar：内部 HTTP 源站骨架（由 nginx_sidecar.py 渲染）===
# 警告：本文件是骨架，不是可直接服务的完整站点配置。
# 必须把原宝塔 vhost 中除“公网 listen / SSL 终止 / HTTP->HTTPS 跳转”外的
# 业务配置完整复制到本 server：root、index、error_page、PHP(fastcgi)、
# 静态资源、已有 proxy_pass、限速、自定义 header、宝塔扩展 include 等。
# 建议路径：/www/server/shieldwaf/sidecar/origin/<域名>.conf
server {{
    listen 127.0.0.1:{http_port};
    server_name {server_name};

    # TODO(人工复制): root / index / error_page
    # root /www/wwwroot/{server_name};
    # index index.php index.html index.htm;

    # TODO(人工复制): PHP location，例如：
    # location ~ \\.php$ {{
    #     fastcgi_pass unix:/tmp/php-cgi-82.sock;  # 以原配置为准
    #     fastcgi_index index.php;
    #     include fastcgi.conf;
    # }}

    # TODO(人工复制): 原有 location /、静态缓存、反向代理等。
    # 边缘已终止 TLS，通常删除/调整 80->443 的 return 跳转，避免循环。
}}{https_block}
# === 骨架结束 ===
"""


def render_env(waf_port: int = 18081,
               http_port: int = 18080,
               https_port: int = 18443,
               body_bytes: int = 16777216,
               inspect_bytes: int = 131072,
               trust_proxy: bool = True,
               listen_host: str = "127.0.0.1",
               real_ip_header: str = "X-Real-IP",
               trusted_cidrs: str = "",
               upstream_scheme: str = "http",
               enable_https: bool = False,
               upstream_timeout: int = 30) -> str:
    """渲染 systemd EnvironmentFile 内容（无密钥）。"""
    trust = "true" if trust_proxy else "false"
    https = "true" if enable_https else "false"
    cidr_line = (
        f"SHIELDWAF_TRUSTED_PROXY_CIDRS={trusted_cidrs}\n"
        if trusted_cidrs.strip()
        else "# 同机宝塔 Nginx 已由 loopback 隐式信任；CDN/LB/跨机代理直连 WAF 时再填写，例如：\n"
             "# SHIELDWAF_TRUSTED_PROXY_CIDRS=198.51.100.0/24,203.0.113.0/24\n"
    )
    return f"""# ShieldWAF sidecar 环境变量（由 nginx_sidecar.py 渲染）
# 放置到 /www/server/shieldwaf/sidecar/sidecar.env，
# 并在 systemd drop-in 中使用 EnvironmentFile= 引用；修改后需人工
# `systemctl daemon-reload && systemctl restart shieldwafd`。
# 本文件不含密码/token/私钥，请勿把真实密钥提交到 git。
# 语义按当前工作树 Go 实现核对；sidecar 下未显式设置时 HTTP_PORT/ENABLE_HTTPS/
# TRUST_PROXY/LISTEN_HOST 已有默认值，下列显式设置用于固定配置。

# --- 集成模式与绑定 ---
# sidecar（别名 nginx-sidecar）；缺省/未知值回退 takeover。
SHIELDWAF_INTEGRATION_MODE=sidecar
# sidecar 默认 127.0.0.1；置空等价所有接口（不建议）。
SHIELDWAF_LISTEN_HOST={listen_host}

# --- 数据面端口与 TLS ---
SHIELDWAF_HTTP_PORT={waf_port}
SHIELDWAF_ENABLE_HTTPS={https}
SHIELDWAF_UPSTREAM_HOST=127.0.0.1
SHIELDWAF_UPSTREAM_HTTP_PORT={http_port}
SHIELDWAF_UPSTREAM_HTTPS_PORT={https_port}
SHIELDWAF_UPSTREAM_TIMEOUT={upstream_timeout}

# --- 真实 IP：sidecar 下还要求 TCP 对端为 loopback 或命中可信 CIDR 才采信代理头 ---
SHIELDWAF_TRUST_PROXY={trust}
# 默认 X-Real-IP（优先于 XFF 链校验结果）；置空关闭该头。
SHIELDWAF_REAL_IP_HEADER={real_ip_header}
# 可信 CDN/LB/代理网段；逗号或空白分隔，支持裸 IP（自动按 /32 或 /128 处理）。
{cidr_line}

# --- 回源 scheme：auto(默认)/http/https ---
# auto 时可信代理带 X-Forwarded-Proto=https 会走 HTTPS 端口；HTTP-only 源站建议 http。
SHIELDWAF_UPSTREAM_SCHEME={upstream_scheme}

# 请求体限制单位为“字节整数”（不是 nginx 的 100m 写法）。
# 默认 16777216 = 16 MiB；Nginx client_max_body_size 需与此对齐或略小。
SHIELDWAF_BODY_INSPECT_LIMIT={inspect_bytes}
SHIELDWAF_BODY_HARD_LIMIT={body_bytes}
"""


def render_websocket_map() -> str:
    return """# === ShieldWAF sidecar：WebSocket/SSE 全局 map（放入 http {} 上下文）===
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}
# === map 结束 ===
"""


# --------------------------------------------------------------------------- #
# 备份 / 恢复 / 清理
# --------------------------------------------------------------------------- #

def _backup_dir(args: argparse.Namespace) -> Path:
    return Path(args.backup_dir or os.environ.get("SHIELDWAF_NGINX_BACKUP_DIR")
                or DEFAULT_BACKUP_DIR)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def backup_file(file_path: str, backup_dir: str) -> Path:
    src = Path(file_path).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError("待备份文件不存在: %s" % src)
    bdir = Path(backup_dir).expanduser().resolve()
    bdir.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d%H%M%S")
    with tempfile.NamedTemporaryFile(dir=bdir, prefix=f"{src.name}.bak.{ts}.", delete=False) as fh:
        dest = Path(fh.name)
    try:
        shutil.copy2(src, dest)
        record = {
            "original": str(src),
            "backup": str(dest),
            "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "sha256": _sha256(dest),
        }
        with (bdir / BACKUP_MANIFEST).open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        dest.unlink(missing_ok=True)
        raise
    return dest


def _registered_backups(file_path: str, backup_dir: str) -> dict[Path, str]:
    src = Path(file_path).expanduser().resolve()
    bdir = Path(backup_dir).expanduser().resolve()
    manifest = bdir / BACKUP_MANIFEST
    if not manifest.is_file():
        return {}
    records = {}
    with manifest.open(encoding="utf-8") as fh:
        for line in fh:
            try:
                record = json.loads(line)
                original = Path(record["original"])
                stored = Path(record["backup"])
                digest = record["sha256"]
            except (ValueError, KeyError, TypeError):
                continue
            # Legacy manifests may store a relative backup path. Only the local file
            # beside this manifest is eligible; the original vhost must still match.
            candidate = bdir / stored.name
            if stored.is_absolute() and stored != candidate:
                continue
            if not stored.name.startswith(original.name + ".bak."):
                continue
            # A legacy filename could have been overwritten. Use its last entry only.
            records.pop(candidate, None)
            if original == src and isinstance(digest, str):
                records[candidate] = digest
    return {p: digest for p, digest in reversed(records.items())
            if not p.is_symlink() and p.is_file()}


def list_backups(file_path: str, backup_dir: str) -> list[Path]:
    return list(_registered_backups(file_path, backup_dir))


def restore_file(file_path: str, backup_dir: str, backup: Optional[str],
                 apply: bool) -> int:
    src = Path(file_path).expanduser().resolve()
    items = _registered_backups(file_path, backup_dir)
    if backup:
        chosen = Path(os.path.abspath(Path(backup).expanduser()))
        if chosen not in items:
            print("[sidecar] 指定备份未登记在当前 vhost 下。", file=sys.stderr)
            return 1
    else:
        chosen = next(iter(items), None)
        if chosen is None:
            print("[sidecar] 没有找到当前 vhost 的已登记备份（目录 %s）。" % backup_dir)
            return 1
    print("[sidecar] 将恢复: %s" % src)
    print("[sidecar] 备份来源: %s" % chosen)
    if not apply:
        if _sha256(chosen) != items[chosen]:
            print("[sidecar] 备份校验失败，未恢复。", file=sys.stderr)
            return 1
        print("[sidecar] dry-run：未写任何文件。确认无误后加 --apply 执行恢复。")
        return 0
    with tempfile.NamedTemporaryFile(dir=src.parent, prefix=".shieldwaf-restore-", delete=False) as fh:
        staged = Path(fh.name)
    try:
        shutil.copy2(chosen, staged)
        if _sha256(staged) != items[chosen]:
            print("[sidecar] 备份校验失败，未恢复。", file=sys.stderr)
            return 1
        if hasattr(os, "chown") and src.is_file():
            current = src.stat()
            copied = staged.stat()
            if (current.st_uid, current.st_gid) != (copied.st_uid, copied.st_gid):
                os.chown(staged, current.st_uid, current.st_gid)
        os.replace(staged, src)
    finally:
        staged.unlink(missing_ok=True)
    print("[sidecar] 已恢复。下一步必须执行 nginx -t，通过后再 nginx -s reload。")
    return 0


def clean_generated(outdir: str, apply: bool) -> int:
    odir = Path(outdir).expanduser().resolve()
    manifest = odir / MANIFEST_NAME
    names = list(GENERATED_FILES)
    if manifest.is_file():
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
            names = list(data.get("files", names))
        except (ValueError, OSError):
            pass
    targets = []
    for name in names:
        p = odir / name
        # 安全检查：必须严格位于 outdir 内，且文件名属于受管清单
        try:
            p.resolve().relative_to(odir)
        except ValueError:
            continue
        if p.is_file() and p.name in GENERATED_FILES:
            targets.append(p)
    if not targets:
        print("[sidecar] 没有可清理的受管生成文件（%s）。" % odir)
        return 0
    for p in targets:
        print(("[apply] 删除 " if apply else "[dry-run] 将删除 ") + str(p))
    if apply:
        for p in targets:
            p.unlink()
        if manifest.is_file():
            manifest.unlink()
        print("[sidecar] 已清理受管文件。原始宝塔 vhost 未被删除。")
    else:
        print("[sidecar] dry-run：未删除任何文件。加 --apply 执行。")
    return 0


# --------------------------------------------------------------------------- #
# nginx 校验 / 受保护 reload
# --------------------------------------------------------------------------- #

def nginx_check(nginx_conf: Optional[str] = None) -> int:
    nginx = shutil.which("nginx")
    if not nginx:
        print("[sidecar] 本机未找到 nginx 可执行文件，跳过 nginx -t（在目标服务器上执行）。")
        return 0
    cmd = [nginx, "-t"]
    if nginx_conf:
        cmd = [nginx, "-t", "-c", nginx_conf]
    print("[sidecar] 执行: %s" % " ".join(cmd))
    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if proc.stdout:
        print(proc.stdout)
    if proc.stderr:
        print(proc.stderr, file=sys.stderr)
    if proc.returncode != 0:
        print("[sidecar] nginx -t 失败（returncode=%s）。" % proc.returncode, file=sys.stderr)
    return proc.returncode


def _run_nginx_test(nginx: str, conf_path: Path, prefix: Path) -> int:
    bootstrap_log = prefix / "logs" / "bootstrap.log"
    cmd = [nginx, "-g", f"error_log {bootstrap_log} warn;",
           "-t", "-c", str(conf_path), "-p", str(prefix)]
    print("[sidecar] 执行: %s" % " ".join(cmd))
    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if proc.stdout:
        print(proc.stdout)
    if proc.stderr:
        print(proc.stderr, file=sys.stderr)
    return proc.returncode


def syntax_check(waf_port: int = 18081,
                 http_port: int = 18080,
                 server_name: str = "example.com",
                 body_limit: str = "100m",
                 websocket: bool = True,
                 buffering: str = "on",
                 xff_overwrite: bool = True) -> int:
    """用临时 prefix 校验公网反代片段和内部源站骨架。

    这里只验证 Nginx 配置语法，不启动服务、不占用业务端口、不 reload。
    生成的 server 仅监听临时配置中的回环端口，且测试结束后清理临时目录。
    """
    nginx = shutil.which("nginx")
    if not nginx:
        print("[sidecar] 本机未找到 nginx 可执行文件，跳过渲染片段语法检查。")
        return 0

    location = render_location(
        waf_port=waf_port,
        body_limit=body_limit,
        websocket=websocket,
        buffering=buffering,
        xff_overwrite=xff_overwrite,
    )
    origin = render_origin(http_port=http_port, server_name=server_name)

    with tempfile.TemporaryDirectory(prefix="shieldwaf-nginx-test-") as td:
        root = Path(td)
        for dirname in ("logs", "client_body_temp", "proxy_temp",
                        "fastcgi_temp", "uwsgi_temp", "scgi_temp"):
            (root / dirname).mkdir(parents=True, exist_ok=True)

        edge_conf = f"""# AUTO-GENERATED by nginx_sidecar.py syntax-check; do not deploy directly.
pid {root / 'nginx.pid'};
events {{
    worker_connections 64;
}}
http {{
    access_log off;
    {render_websocket_map()}
    server {{
        listen 127.0.0.1:18080;
        server_name {server_name};
{location}
    }}
}}
"""
        origin_conf = f"""# AUTO-GENERATED by nginx_sidecar.py syntax-check; do not deploy directly.
pid {root / 'nginx-origin.pid'};
events {{
    worker_connections 64;
}}
http {{
    access_log off;
{origin}
}}
"""

        edge_path = root / "edge.conf"
        origin_path = root / "origin.conf"
        edge_path.write_text(edge_conf, encoding="utf-8")
        origin_path.write_text(origin_conf, encoding="utf-8")

        rc = _run_nginx_test(nginx, edge_path, root)
        if rc != 0:
            print("[sidecar] 公网反代片段 nginx -t 失败。", file=sys.stderr)
            return rc
        rc = _run_nginx_test(nginx, origin_path, root)
        if rc != 0:
            print("[sidecar] 内部源站骨架 nginx -t 失败。", file=sys.stderr)
            return rc

    print("[sidecar] 渲染片段本地语法检查通过（未修改任何系统配置）。")
    return 0


def guarded_reload(apply: bool, restore_vhost: Optional[str],
                   backup_dir: str) -> int:
    if not apply:
        print("[sidecar] dry-run：将先 `nginx -t`，通过后 `nginx -s reload`；"
              "若失败且指定 --restore-vhost，会自动恢复最近备份。加 --apply 执行。")
        return 0
    nginx = shutil.which("nginx")
    if not nginx:
        print("[sidecar] 找不到 nginx 可执行文件，未校验或 reload。", file=sys.stderr)
        return 1
    rc = nginx_check()
    if rc != 0:
        if restore_vhost:
            print("[sidecar] nginx -t 失败，尝试自动恢复备份: %s" % restore_vhost)
            restore_rc = restore_file(restore_vhost, backup_dir, None, apply=True)
            if restore_rc != 0:
                print("[sidecar] 自动恢复失败，请手工从备份恢复并排查配置。", file=sys.stderr)
                return 1
            print("[sidecar] 已恢复备份，请重新 nginx -t 后再 reload。", file=sys.stderr)
        else:
            print("[sidecar] nginx -t 失败且未指定 --restore-vhost，未执行 reload。",
                  file=sys.stderr)
        return 1
    proc = subprocess.run([nginx, "-s", "reload"], capture_output=True, text=True, errors="replace")
    if proc.stdout:
        print(proc.stdout)
    if proc.stderr:
        print(proc.stderr, file=sys.stderr)
    if proc.returncode != 0:
        print("[sidecar] nginx -s reload 失败（returncode=%s）。" % proc.returncode,
              file=sys.stderr)
        return proc.returncode
    print("[sidecar] nginx reload 完成。")
    return 0


# --------------------------------------------------------------------------- #
# render-all
# --------------------------------------------------------------------------- #

def render_all(outdir: str, args: argparse.Namespace) -> int:
    odir = Path(outdir).expanduser()
    odir.mkdir(parents=True, exist_ok=True)
    files = {
        "shieldwaf-public-location.conf": render_location(
            waf_port=args.waf_port, body_limit=args.body_limit,
            websocket=not args.no_ws, buffering=args.buffering,
            xff_overwrite=not args.xff_append),
        "shieldwaf-origin.conf": render_origin(
            http_port=args.http_port, https_port=args.https_port,
            with_https=args.with_https, server_name=args.server_name,
            cert_file=args.cert or "", cert_key=args.cert_key or ""),
        "shieldwaf-origin-https.conf": render_origin(
            http_port=args.http_port, https_port=args.https_port,
            with_https=True, server_name=args.server_name,
            cert_file=args.cert or "", cert_key=args.cert_key or ""),
        "sidecar.env": render_env(
            waf_port=args.waf_port, http_port=args.http_port,
            https_port=args.https_port, body_bytes=args.body_bytes,
            inspect_bytes=args.inspect_bytes, trust_proxy=not args.no_trust_proxy,
            listen_host=args.listen_host, real_ip_header=args.real_ip_header,
            trusted_cidrs=args.trusted_cidrs,
            upstream_scheme=args.upstream_scheme,
            enable_https=args.enable_https, upstream_timeout=args.upstream_timeout),
        "websocket-map.conf": render_websocket_map(),
    }
    # websocket-map 也登记进清单（属于本助手生成文件）
    manifest_files = list(files.keys())
    for name, content in files.items():
        p = odir / name
        p.write_text(content, encoding="utf-8")
        os.chmod(p, 0o644)
        print("[sidecar] 已生成 %s" % p)
    manifest = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "files": manifest_files}
    (odir / MANIFEST_NAME).write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print("[sidecar] 完成。这些是片段/环境文件，未修改任何宝塔 vhost，也未 reload。")
    print("[sidecar] 下一步：阅读 deploy/nginx-sidecar/README.md §4-§5，"
          "人工复制内部源站、注入公网 location，然后 nginx -t。")
    return 0


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def _add_render_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--waf-port", type=int, default=18081)
    parser.add_argument("--http-port", type=int, default=18080)
    parser.add_argument("--https-port", type=int, default=18443)
    parser.add_argument("--body-limit", default="100m",
                        help="Nginx client_max_body_size，如 100m")
    parser.add_argument("--body-bytes", type=int, default=16777216,
                        help="WAF SHIELDWAF_BODY_HARD_LIMIT（字节）")
    parser.add_argument("--inspect-bytes", type=int, default=131072,
                        help="WAF SHIELDWAF_BODY_INSPECT_LIMIT（字节）")
    parser.add_argument("--no-ws", action="store_true", help="不生成 WebSocket 头")
    parser.add_argument("--buffering", choices=("on", "off"), default="on",
                        help="响应缓冲策略；SSE 用 off")
    parser.add_argument("--xff-append", action="store_true",
                        help="使用 $proxy_add_x_forwarded_for（默认覆盖为 $remote_addr）")
    parser.add_argument("--no-trust-proxy", action="store_true",
                        help="不设置 SHIELDWAF_TRUST_PROXY=true（默认 true）")
    parser.add_argument("--with-https", action="store_true",
                        help="render-origin 同时输出 HTTPS 内部源站示例")
    parser.add_argument("--server-name", default="example.com")
    parser.add_argument("--cert", default="", help="HTTPS 源站证书路径（可选）")
    parser.add_argument("--cert-key", default="", help="HTTPS 源站私钥路径（可选）")
    parser.add_argument("--listen-host", default="127.0.0.1")
    parser.add_argument("--real-ip-header", default="X-Real-IP")
    parser.add_argument("--trusted-cidrs", default="",
                        help="可信 CDN/LB/代理 CIDR，逗号或空白分隔；同机 Nginx 无需填写")
    parser.add_argument("--upstream-scheme", default="http", choices=("http", "https"))
    parser.add_argument("--enable-https", action="store_true",
                        help="WAF 自身终止 TLS（sidecar 边缘终止时不要加）")
    parser.add_argument("--upstream-timeout", type=int, default=30)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nginx_sidecar.py",
        description="ShieldWAF Nginx sidecar 本地渲染/校验/备份助手（不自动改写 vhost）")
    sub = parser.add_subparsers(dest="command")

    p_loc = sub.add_parser("render-location", help="渲染公网反代 location 片段")
    _add_render_args(p_loc)

    p_ori = sub.add_parser("render-origin", help="渲染内部源站 server 骨架")
    _add_render_args(p_ori)

    p_env = sub.add_parser("render-env", help="渲染 systemd 环境变量")
    _add_render_args(p_env)

    p_all = sub.add_parser("render-all", help="渲染全部产物到 outdir")
    _add_render_args(p_all)
    p_all.add_argument("--outdir", required=True)

    p_chk = sub.add_parser("check", help="执行 nginx -t（无 nginx 则跳过）")
    p_chk.add_argument("--nginx-conf", default="", help="可选：指定主 nginx.conf 路径")

    p_syntax = sub.add_parser(
        "syntax-check",
        help="渲染公网/源站片段并用临时 prefix 执行 nginx -t（不修改系统配置）")
    _add_render_args(p_syntax)

    p_bak = sub.add_parser("backup", help="备份单个 vhost 文件")
    p_bak.add_argument("--file", required=True)
    p_bak.add_argument("--backup-dir", default="")

    p_ls = sub.add_parser("list-backups", help="列出某文件的备份")
    p_ls.add_argument("--file", required=True)
    p_ls.add_argument("--backup-dir", default="")

    p_res = sub.add_parser("restore", help="恢复备份（默认 dry-run）")
    p_res.add_argument("--file", required=True)
    p_res.add_argument("--backup-dir", default="")
    p_res.add_argument("--backup", default="", help="指定备份文件路径（默认最新）")
    p_res.add_argument("--apply", action="store_true", help="真正写入恢复")

    p_clean = sub.add_parser("clean-generated", help="清理 render-all 生成的受管文件")
    p_clean.add_argument("--outdir", required=True)
    p_clean.add_argument("--apply", action="store_true")

    p_rel = sub.add_parser("reload", help="nginx -t 通过后 reload；失败可自动回滚备份")
    p_rel.add_argument("--apply", action="store_true")
    p_rel.add_argument("--restore-vhost", default="")
    p_rel.add_argument("--backup-dir", default="")

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0

    try:
        if args.command == "render-location":
            print(render_location(
                waf_port=args.waf_port, body_limit=args.body_limit,
                websocket=not args.no_ws, buffering=args.buffering,
                xff_overwrite=not args.xff_append))
        elif args.command == "render-origin":
            print(render_origin(
                http_port=args.http_port, https_port=args.https_port,
                with_https=args.with_https, server_name=args.server_name,
                cert_file=args.cert, cert_key=args.cert_key))
        elif args.command == "render-env":
            print(render_env(
                waf_port=args.waf_port, http_port=args.http_port,
                https_port=args.https_port, body_bytes=args.body_bytes,
                inspect_bytes=args.inspect_bytes, trust_proxy=not args.no_trust_proxy,
                listen_host=args.listen_host, real_ip_header=args.real_ip_header,
                trusted_cidrs=args.trusted_cidrs,
                upstream_scheme=args.upstream_scheme,
                enable_https=args.enable_https, upstream_timeout=args.upstream_timeout))
        elif args.command == "render-all":
            return render_all(args.outdir, args)
        elif args.command == "check":
            return nginx_check(args.nginx_conf or None)
        elif args.command == "syntax-check":
            return syntax_check(
                waf_port=args.waf_port,
                http_port=args.http_port,
                server_name=args.server_name,
                body_limit=args.body_limit,
                websocket=not args.no_ws,
                buffering=args.buffering,
                xff_overwrite=not args.xff_append)
        elif args.command == "backup":
            bdir = args.backup_dir or DEFAULT_BACKUP_DIR
            dest = backup_file(args.file, bdir)
            print("[sidecar] 已备份: %s" % dest)
        elif args.command == "list-backups":
            bdir = args.backup_dir or DEFAULT_BACKUP_DIR
            items = list_backups(args.file, bdir)
            if not items:
                print("[sidecar] 无备份（%s）。" % bdir)
                return 0
            for p in items:
                print(p)
        elif args.command == "restore":
            bdir = args.backup_dir or DEFAULT_BACKUP_DIR
            return restore_file(args.file, bdir, args.backup or None, args.apply)
        elif args.command == "clean-generated":
            return clean_generated(args.outdir, args.apply)
        elif args.command == "reload":
            bdir = args.backup_dir or DEFAULT_BACKUP_DIR
            return guarded_reload(args.apply, args.restore_vhost or None, bdir)
        else:
            parser.print_help()
            return 2
    except (FileNotFoundError, PermissionError, OSError) as exc:
        print("[sidecar] 错误: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
