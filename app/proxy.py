"""反向代理 + 请求检测：WAF 的核心数据面。

- 监听 80 / 443（端口可配置），按 Host 回源到本机 Nginx 的回环端口（18080 / 18443）；
- HTTPS 用 SNI 选择站点证书（从宝塔站点配置的 ssl_certificate 读取）后终止 TLS；
- 每个请求依次经过：封禁检查 → 站点模式 → CC 限流 → 登录爆破 → 规则引擎 → 转发；
- 命中阻断规则返回 403 拦截页（JSON 客户端返回 JSON），CC 超限返回 429；
- 观察模式下只记录事件、照常转发。WebSocket / Upgrade 请求走裸 TCP 隧道透传。
"""
from __future__ import annotations

import http.client
import json
import re
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from . import config, store
from .state import WafState, get_state

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
    "transfer-encoding", "upgrade", "proxy-connection",
}

BLOCK_PAGE = """<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>403 请求被拦截</title>
<style>body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh}
.box{max-width:560px;padding:36px 40px;background:#1e293b;border-radius:14px;border:1px solid #334155}
h1{margin:0 0 6px;font-size:28px}p{margin:8px 0;line-height:1.7;color:#94a3b8}
code{color:#fbbf24;font-family:ui-monospace,Consolas,monospace}.id{font-size:12px;color:#64748b;margin-top:18px}</style>
</head><body><div class="box"><h1>403 Forbidden</h1>
<p>您的请求被 <strong>ShieldWAF</strong> 防火墙拦截。</p>
<p>命中规则：<code>__RULE__</code> — __NAME__</p>
<p>如为误报，请联系站点管理员在 WAF 后台按规则/路径添加白名单。</p>
<p class="id">Request ID: __EID__</p></div></body></html>"""


def _env_int(name: str, default: int) -> int:
    return int(getattr(config, name, default))


class WafHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr: tuple[str, int], handler, state: WafState, tls_ctx: ssl.SSLContext | None = None):
        self.state = state
        self.tls_ctx = tls_ctx
        super().__init__(addr, handler)

    def process_request_thread(self, request, client_address):  # noqa: D401 - stdlib override
        if self.tls_ctx is not None:
            try:
                request.settimeout(15)
                request = self.tls_ctx.wrap_socket(request, server_side=True)
                request.settimeout(None)
            except (ssl.SSLError, OSError):
                try:
                    request.close()
                except OSError:
                    pass
                return
        try:
            self.finish_request(request, client_address)
        except Exception:  # noqa: BLE001 - 单个连接异常不能拖垮服务
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)


class WafHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ShieldWAF"
    sys_version = ""

    def log_message(self, fmt: str, *args: Any) -> None:  # 静默；事件写 SQLite
        return

    def __getattr__(self, name: str):
        if name.startswith("do_"):
            return self._handle_any
        raise AttributeError(name)

    # ------------------------------------------------------------------ helpers

    @property
    def state(self) -> WafState:
        return self.server.state  # type: ignore[attr-defined]

    @property
    def is_tls(self) -> bool:
        return isinstance(self.connection, ssl.SSLSocket)

    def _client_ip(self) -> str:
        return self.client_address[0] if self.client_address else "0.0.0.0"

    def _send(self, status: int, body: bytes, ctype: str = "text/html; charset=utf-8",
              extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header("X-ShieldWAF", "1")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except OSError:
                pass
        self.close_connection = True

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        self._send(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _read_body(self) -> bytes:
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            chunks: list[bytes] = []
            total = 0
            while True:
                line = self.rfile.readline(65536)
                if not line:
                    break
                try:
                    size = int(line.split(b";")[0].strip(), 16)
                except ValueError:
                    break
                if size == 0:
                    while True:
                        trailer = self.rfile.readline(65536)
                        if not trailer or trailer in (b"\r\n", b"\n"):
                            break
                    break
                total += size
                if total > config.BODY_HARD_LIMIT:
                    return b""  # 让上层走 413
                chunks.append(self.rfile.read(size))
                self.rfile.read(2)
            return b"".join(chunks)
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return b""
        if length > config.BODY_HARD_LIMIT:
            return b""  # 交由调用方根据 Content-Length 判断 413
        return self.rfile.read(length)

    # ------------------------------------------------------------------ main flow

    def _handle_any(self) -> None:
        state = self.state
        state.bump("requests")
        ip = self._client_ip()
        method = self.command
        raw_path = self.path or "/"
        parts = urlsplit(raw_path)
        host_header = self.headers.get("Host") or self.headers.get(":authority") or ""
        host = host_header.split(":")[0].strip().lower()
        ua = self.headers.get("User-Agent", "") or ""
        path_only = parts.path or "/"

        # 0) 封禁
        if state.is_banned(ip):
            state.bump("blocked")
            eid = store.add_event(ip, host, method, raw_path, None, "ban", "ban", 403, ua, "IP 在封禁列表")
            return self._block(403, "BANNED", "IP 已被封禁", eid)

        # 1) 站点模式
        mode = state.site_mode(host)
        if mode == "off":
            return self._forward_passthrough(ip, host, method, parts)

        # 2) CC 限流
        settings = state.engine.settings
        if (settings.get("cc_enabled") or "1") == "1":
            try:
                rate = float(settings.get("cc_rate") or 20)
                burst = float(settings.get("cc_burst") or 40)
            except ValueError:
                rate, burst = 20.0, 40.0
            key = f"{ip}|{host}"
            if not state.limiter.allow(key, rate, burst):
                state.bump("cc")
                state.bump("blocked")
                violations = state.limiter.hit(f"cc|{ip}|{host}", float(settings.get("cc_window_seconds") or 60))
                if violations >= int(settings.get("cc_violations") or 5) and (settings.get("cc_ban_enabled") or "1") == "1":
                    minutes = int(settings.get("cc_ban_minutes") or 30)
                    state.ban(ip, minutes, f"CC 超限 {violations} 次", by="cc")
                eid = store.add_event(ip, host, method, raw_path, None, "cc", "cc", 429, ua, f"rate={rate}/s burst={burst}")
                return self._block(429, "CC", "请求过于频繁", eid, retry=30)

        # 3) 登录爆破（同一 IP 对登录路径的 POST 次数）
        if method == "POST" and settings.get("login_paths"):
            try:
                is_login = re.search(settings["login_paths"], path_only, re.IGNORECASE) is not None
            except re.error:
                is_login = False
            if is_login:
                window = float(settings.get("login_window") or 300)
                n = state.limiter.hit(f"login|{ip}|{host}", window)
                if n > int(settings.get("login_burst") or 8):
                    minutes = int(settings.get("login_ban_minutes") or 30)
                    state.ban(ip, minutes, f"登录爆破 {n} 次 / {int(window)} 秒", by="login")
                    state.bump("blocked")
                    eid = store.add_event(ip, host, method, raw_path, None, "bruteforce", "ban", 403, ua, f"POST x{n}")
                    return self._block(403, "BRUTE", "疑似登录爆破，已封禁", eid)

        # 4) 升级请求（WebSocket）→ 仅做 URL 规则检查后隧道透传
        if (self.headers.get("Upgrade") or "").lower() == "websocket":
            verdict = state.engine.inspect({"method": method, "path": parts.path or "/", "query": parts.query,
                                            "headers": {k.lower(): v for k, v in self.headers.items()},
                                            "body": b"", "ip": ip, "host": host})
            if verdict["action"] == "block" and mode == "block":
                state.bump("blocked")
                eid = store.add_event(ip, host, method, raw_path, verdict["rule_id"], verdict["category"], "block", 403, ua, verdict.get("note", ""))
                return self._block(403, verdict["rule_id"], verdict["name"], eid)
            return self._tunnel_upgrade(ip, host, method, raw_path)

        # 5) 读取请求体
        try:
            clen = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            clen = 0
        if clen > config.BODY_HARD_LIMIT:
            eid = store.add_event(ip, host, method, raw_path, None, "protocol", "block", 413, ua, f"content-length {clen}")
            return self._block(413, "BODY", "请求体过大", eid)

        body = self._read_body() if (clen > 0 or (self.headers.get("Transfer-Encoding") or "").lower().find("chunked") >= 0) else b""

        # 6) 规则引擎
        headers_lower = {k.lower(): v for k, v in self.headers.items()}
        req = {"method": method, "path": path_only, "query": parts.query, "headers": headers_lower,
               "body": body, "ip": ip, "host": host}
        verdict = state.engine.inspect(req)

        if verdict["action"] == "block":
            if mode == "observe":
                state.bump("observe")
                store.add_event(ip, host, method, raw_path, verdict["rule_id"], verdict["category"], "observe", 0, ua,
                                f"{verdict['name']}（观察模式，未拦截）")
                return self._forward(ip, host, method, parts, body, ua)
            state.bump("blocked")
            eid = store.add_event(ip, host, method, raw_path, verdict["rule_id"], verdict["category"], "block", 403, ua,
                                  verdict["name"])
            return self._block(403, verdict["rule_id"], verdict["name"], eid)

        if verdict["action"] == "log":
            store.add_event(ip, host, method, raw_path, verdict["rule_id"], verdict["category"], "log", 0, ua,
                            verdict["name"])
            return self._forward(ip, host, method, parts, body, ua)

        return self._forward(ip, host, method, parts, body, ua)

    # ------------------------------------------------------------------ responses

    def _block(self, status: int, rule_id: str, name: str, event_id: int, retry: int | None = None) -> None:
        wants_json = False
        accept = self.headers.get("Accept") or ""
        if "application/json" in accept and "text/html" not in accept:
            wants_json = True
        if wants_json:
            payload = {"error": "blocked", "rule": rule_id, "message": name, "request_id": event_id}
            self._send_json(status, payload)
            return
        html = BLOCK_PAGE.replace("__RULE__", str(rule_id or "CC")).replace("__NAME__", str(name or ""))
        html = html.replace("__EID__", str(event_id))
        extra = {"Retry-After": str(retry)} if retry else None
        self._send(status, html.encode("utf-8"), "text/html; charset=utf-8", extra)

    # ------------------------------------------------------------------ upstream

    def _upstream_conn(self) -> http.client.HTTPConnection:
        host, port = config.UPSTREAM_HTTPS if self.is_tls else config.UPSTREAM_HTTP
        if self.is_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return http.client.HTTPSConnection(host, port, timeout=config.UPSTREAM_TIMEOUT, context=ctx)
        return http.client.HTTPConnection(host, port, timeout=config.UPSTREAM_TIMEOUT)

    def _headers_for_upstream(self) -> dict[str, str]:
        out = {}
        for k, v in self.headers.items():
            if k.lower() in HOP_BY_HOP or k.lower() == "content-length":
                continue
            out[k] = v
        out["X-Forwarded-For"] = self._client_ip()
        out["X-Forwarded-Proto"] = "https" if self.is_tls else "http"
        out["X-ShieldWAF"] = "1"
        return out

    def _forward(self, ip: str, host: str, method: str, parts, body: bytes, ua: str):
        try:
            conn = self._upstream_conn()
            headers = self._headers_for_upstream()
            target = parts.path or "/"
            if parts.query:
                target += "?" + parts.query
            conn.request(method, target, body=body if body else None, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            self.send_response(resp.status, resp.reason)
            for k, v in resp.getheaders():
                if k.lower() in HOP_BY_HOP or k.lower() in ("content-length", "server", "date"):
                    continue
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-ShieldWAF", "1")
            self.send_header("Connection", "close")
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(data)
            conn.close()
            self.close_connection = True
        except (OSError, http.client.HTTPException) as exc:
            self.state.bump("errors")
            self._send(502, f"<h1>502 Bad Gateway</h1><p>ShieldWAF 无法连接上游 Nginx：{type(exc).__name__}</p>".encode("utf-8"))

    def _forward_passthrough(self, ip: str, host: str, method: str, parts):
        body = self._read_body() if self.headers.get("Content-Length") or self.headers.get("Transfer-Encoding") else b""
        return self._forward(ip, host, method, parts, body, "")

    def _tunnel_upgrade(self, ip: str, host: str, method: str, raw_path: str) -> None:
        up_host, up_port = config.UPSTREAM_HTTPS if self.is_tls else config.UPSTREAM_HTTP
        try:
            upstream = socket.create_connection((up_host, up_port), timeout=10)
        except OSError:
            self._send(502, b"502 upstream unreachable")
            return
        if self.is_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            upstream = ctx.wrap_socket(upstream, server_hostname=host or None)
        try:
            lines = [f"{method} {raw_path} HTTP/1.1"]
            for k, v in self.headers.items():
                if k.lower() == "x-forwarded-for":
                    continue
                lines.append(f"{k}: {v}")
            lines.append(f"X-Forwarded-For: {ip}")
            upstream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace"))
            self._pipe(self.connection, upstream, public=False)
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    def _pipe(self, client: socket.socket, upstream: socket.socket, public: bool) -> None:
        import select

        client.setblocking(False)
        upstream.setblocking(False)
        sockets = [client, upstream]
        deadline = time.time() + 3600
        while time.time() < deadline:
            try:
                r, _, _ = select.select(sockets, [], [], 5)
            except OSError:
                break
            if not r:
                continue
            for s in r:
                other = upstream if s is client else client
                try:
                    data = s.recv(65536)
                except (BlockingIOError, OSError):
                    data = b""
                if not data:
                    return
                try:
                    other.sendall(data)
                except OSError:
                    return
