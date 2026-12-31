"""管理 API（只监听 127.0.0.1，需要 X-Waf-Token）与守护进程入口。

接口一览（GET 查询 / POST JSON）：
  GET  /api/health                 （免 token）
  GET  /api/overview               概览计数
  GET  /api/sites                  站点列表（含宝塔 vhost 解析与接管状态）
  POST /api/sites/mode             {host, mode}   off | observe | block
  GET  /api/events                 事件列表 ?limit&ip&rule&action&host
  GET  /api/export/events          CSV 导出
  GET  /api/bans                   封禁列表
  POST /api/bans/add               {ip, minutes, reason}
  POST /api/bans/remove            {ip}
  GET  /api/rules                  规则列表
  POST /api/rules/save             保存自定义规则 / 改内置规则的启用与动作
  POST /api/rules/delete           {rule_id}
  POST /api/rules/test             {pattern, target, url, method, body}
  GET  /api/settings               设置
  POST /api/settings               保存设置
  GET  /api/whitelist              白名单
  POST /api/whitelist/add          {kind, value, note}
  POST /api/whitelist/delete       {id}
  POST /api/simulate               {method, url, body, headers, ip}
  POST /api/reload                 重新加载规则 / 设置 / 封禁
  POST /api/emergency              应急：还原 Nginx 直连并停止代理监听
  POST /api/shutdown               停止守护进程
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import secrets
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import __version__, config, nginx_scan, store
from .engine import TARGETS, simulate
from .engine import Engine, decode_value
from .proxy import WafHTTPServer, WafHandler
from .state import WafState, get_state
from .tlsutil import build_server_context


def read_token() -> str:
    try:
        return config.TOKEN_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def ensure_token() -> str:
    token = read_token()
    if token:
        return token
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    token = secrets.token_urlsafe(24)
    config.TOKEN_FILE.write_text(token, encoding="utf-8")
    try:
        os.chmod(config.TOKEN_FILE, 0o600)
    except OSError:
        pass
    return token


class AdminServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, state: WafState, token: str):
        self.state = state
        self.token = token
        super().__init__(addr, handler)


class AdminHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ShieldWAF-admin"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    # ------------------------------------------------------------------ helpers

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _text(self, status: int, text: str, ctype: str = "text/plain; charset=utf-8",
              extra: dict[str, str] | None = None) -> None:
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _authed(self) -> bool:
        token = self.headers.get("X-Waf-Token", "")
        return bool(token) and secrets.compare_digest(token, self.server.token)  # type: ignore[attr-defined]

    def _body(self) -> dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if length > 0 else b""
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except (ValueError, UnicodeDecodeError):
            return {}

    # ------------------------------------------------------------------ GET

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        q = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        if path == "/api/health":
            return self._json(200, {"ok": True, "version": __version__, "time": time.time()})
        if not self._authed():
            return self._json(401, {"ok": False, "error": "unauthorized"})
        state = self.server.state  # type: ignore[attr-defined]
        try:
            if path == "/api/overview":
                return self._json(200, self._overview(state))
            if path == "/api/sites":
                return self._json(200, {"ok": True, "sites": self._sites(state)})
            if path == "/api/events":
                items = store.list_events(int(q.get("limit") or 100), q.get("ip"), q.get("rule"),
                                          q.get("action"), q.get("host"))
                return self._json(200, {"ok": True, "events": items})
            if path == "/api/export/events":
                return self._export_events(q)
            if path == "/api/bans":
                return self._json(200, {"ok": True, "bans": store.list_bans()})
            if path == "/api/rules":
                return self._json(200, {"ok": True, "rules": store.list_rules(), "targets": list(TARGETS)})
            if path == "/api/settings":
                return self._json(200, {"ok": True, "settings": store.all_settings()})
            if path == "/api/whitelist":
                return self._json(200, {"ok": True, "items": store.list_whitelist()})
            if path == "/api/stats":
                hours = int(q.get("hours") or 24)
                since = time.time() - hours * 3600
                return self._json(200, {"ok": True, "hourly": store.event_stats(hours), "top_rules": store.top_rules(since),
                                        "top_ips": store.top_ips(since)})
            return self._json(404, {"ok": False, "error": "not found"})
        except Exception as exc:  # noqa: BLE001
            return self._json(500, {"ok": False, "error": f"{type(exc).__name__}: {exc}"})

    # ------------------------------------------------------------------ POST

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if not self._authed():
            return self._json(401, {"ok": False, "error": "unauthorized"})
        state = self.server.state  # type: ignore[attr-defined]
        data = self._body()
        try:
            if path == "/api/sites/mode":
                host = str(data.get("host") or "").strip().lower()
                mode = str(data.get("mode") or "").strip().lower()
                if not host or mode not in ("off", "observe", "block"):
                    return self._json(400, {"ok": False, "error": "host 必填，mode 只能是 off/observe/block"})
                store.set_site_mode(host, mode)
                return self._json(200, {"ok": True, "host": host, "mode": mode})
            if path == "/api/bans/add":
                ip = str(data.get("ip") or "").strip()
                if not _valid_ip_or_cidr(ip):
                    return self._json(400, {"ok": False, "error": "IP 格式无效"})
                minutes = int(data.get("minutes") or 60)
                reason = str(data.get("reason") or "manual")
                state.ban(ip, minutes, reason, by="manual")
                return self._json(200, {"ok": True, "ip": ip, "minutes": minutes})
            if path == "/api/bans/remove":
                ip = str(data.get("ip") or "").strip()
                state.unban(ip)
                state.limiter.reset(f"{ip}|")
                return self._json(200, {"ok": True, "ip": ip})
            if path == "/api/rules/save":
                return self._save_rule(state, data)
            if path == "/api/rules/delete":
                ok = store.delete_rule(str(data.get("rule_id") or ""))
                state.reload()
                return self._json(200, {"ok": ok, "deleted": ok})
            if path == "/api/rules/test":
                return self._test_rule(state, data)
            if path == "/api/settings":
                return self._save_settings(state, data)
            if path == "/api/whitelist/add":
                kind = str(data.get("kind") or "").strip()
                value = str(data.get("value") or "").strip()
                if kind not in ("ip", "path", "rule") or not value:
                    return self._json(400, {"ok": False, "error": "kind 只能是 ip/path/rule，且 value 必填"})
                if kind == "ip" and not _valid_ip_or_cidr(value):
                    return self._json(400, {"ok": False, "error": "IP/CIDR 格式无效"})
                item = store.add_whitelist(kind, value, str(data.get("note") or ""))
                state.reload()
                return self._json(200, {"ok": True, "item": item})
            if path == "/api/whitelist/delete":
                ok = store.delete_whitelist(int(data.get("id") or 0))
                state.reload()
                return self._json(200, {"ok": ok})
            if path == "/api/simulate":
                headers = data.get("headers") or {}
                if isinstance(headers, str):
                    try:
                        headers = json.loads(headers) if headers.strip().startswith("{") else _parse_header_lines(headers)
                    except ValueError:
                        headers = {}
                verdict = simulate(str(data.get("method") or "GET"), str(data.get("url") or "/"),
                                   str(data.get("body") or ""), headers if isinstance(headers, dict) else {},
                                   str(data.get("ip") or "127.0.0.1"))
                return self._json(200, {"ok": True, "verdict": verdict})
            if path == "/api/reload":
                state.reload()
                return self._json(200, {"ok": True})
            if path == "/api/emergency":
                result = nginx_scan.restore()
                state.bump("emergency")
                return self._json(200, {"ok": True, "restored": result.get("restored", []),
                                        "note": "已还原 Nginx 站点配置文件；请重载 Nginx（nginx -s reload）"})
            if path == "/api/shutdown":
                threading.Thread(target=_shutdown_later, args=(self.server,), daemon=True).start()
                return self._json(200, {"ok": True, "stopping": True})
            return self._json(404, {"ok": False, "error": "not found"})
        except (ValueError, TypeError) as exc:
            return self._json(400, {"ok": False, "error": str(exc)})
        except Exception as exc:  # noqa: BLE001
            return self._json(500, {"ok": False, "error": f"{type(exc).__name__}: {exc}"})

    # ------------------------------------------------------------------ payload builders

    def _overview(self, state: WafState) -> dict[str, Any]:
        now = time.time()
        day_ago = now - 86400
        bans = store.list_bans(active_only=True)
        sites = self._sites(state)
        rules = store.list_rules()
        return {
            "ok": True, "version": __version__, "uptime": int(now - state.started_at),
            "stats": dict(state.stats), "bans_active": len(bans),
            "sites_total": len(sites), "sites_protected": sum(1 for s in sites if s["mode"] in ("block", "observe")),
            "rules_enabled": sum(1 for r in rules if r["enabled"]), "rules_total": len(rules),
            "events_total": store.count_events(), "events_today": store.count_events(since=day_ago),
            "blocked_today": store.count_events(since=day_ago, action="block"),
            "limiter": state.limiter.stats(),
            "listen": {"http": config.HTTP_PORT, "https": config.HTTPS_PORT if config.ENABLE_HTTPS else None},
            "upstream": {"http": list(config.UPSTREAM_HTTP), "https": list(config.UPSTREAM_HTTPS)},
            "mode_default": state.engine.settings.get("mode_default", "block"),
            "taken_over": nginx_scan.taken_over_count(),
        }

    def _sites(self, state: WafState) -> list[dict[str, Any]]:
        out = []
        for site in nginx_scan.list_sites():
            for name in (site["names"] or ["(未命名)"]):
                out.append({
                    "host": name, "file": site["file"], "ssl": site["ssl"], "root": site["root"],
                    "listens": site["listens"], "taken_over": site["taken_over"],
                    "mode": state.site_mode(name),
                })
        return out

    def _export_events(self, q: dict[str, str]) -> None:
        items = store.list_events(int(q.get("limit") or 5000), q.get("ip"), q.get("rule"), q.get("action"), q.get("host"))
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["time", "ip", "host", "method", "path", "rule", "category", "action", "status", "ua", "detail"])
        for e in items:
            writer.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"])), e["ip"], e["host"], e["method"],
                             e["path"], e["rule_id"], e["category"], e["action"], e["status"], e["ua"], e["detail"]])
        self._text(200, buf.getvalue(), "text/csv; charset=utf-8",
                   {"Content-Disposition": 'attachment; filename="shieldwaf-events.csv"'})

    def _save_rule(self, state: WafState, data: dict[str, Any]) -> None:
        rid = str(data.get("rule_id") or "").strip()
        builtin = store.get_rule(rid) is not None and (store.get_rule(rid) or {}).get("builtin")
        if builtin:
            store.save_rule({"rule_id": rid, "enabled": bool(data.get("enabled", True)), "action": data.get("action") or "block"})
            state.reload()
            return self._json(200, {"ok": True, "rule": store.get_rule(rid)})
        pattern = str(data.get("pattern") or "").strip()
        if not rid or not pattern:
            return self._json(400, {"ok": False, "error": "rule_id 与 pattern 必填"})
        if not re.fullmatch(r"[A-Za-z0-9_.\-]{2,40}", rid):
            return self._json(400, {"ok": False, "error": "rule_id 只能包含字母、数字、_ . -"})
        try:
            re.compile(pattern)
        except re.error as exc:
            return self._json(400, {"ok": False, "error": f"正则无法编译: {exc}"})
        target = str(data.get("target") or "url")
        if target not in TARGETS:
            return self._json(400, {"ok": False, "error": f"target 只能是 {', '.join(TARGETS)}"})
        action = str(data.get("action") or "block")
        if action not in ("block", "log"):
            return self._json(400, {"ok": False, "error": "action 只能是 block 或 log"})
        rule = store.save_rule({
            "rule_id": rid, "name": str(data.get("name") or rid), "category": str(data.get("category") or "custom"),
            "target": target, "pattern": pattern, "severity": int(data.get("severity") or 3), "action": action,
            "enabled": bool(data.get("enabled", True)), "cve": data.get("cve"), "note": data.get("note"),
        })
        state.reload()
        return self._json(200, {"ok": True, "rule": rule})

    def _test_rule(self, state: WafState, data: dict[str, Any]) -> None:
        pattern = str(data.get("pattern") or "").strip()
        if not pattern:
            rid = str(data.get("rule_id") or "")
            rule = store.get_rule(rid)
            if not rule:
                return self._json(404, {"ok": False, "error": "规则不存在"})
            pattern = rule["pattern"]
        try:
            rx = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            return self._json(400, {"ok": False, "error": f"正则无法编译: {exc}"})
        url = str(data.get("url") or "/")
        text = decode_value(url)
        hit = rx.search(text) is not None
        return self._json(200, {"ok": True, "matched": hit, "pattern": pattern, "sample": text[:300]})

    def _save_settings(self, state: WafState, data: dict[str, Any]) -> None:
        allowed = set(store.DEFAULT_SETTINGS)
        changed = {}
        for k, v in data.items():
            if k not in allowed:
                continue
            value = str(v)
            if k in ("cc_rate", "cc_burst", "cc_ban_minutes", "cc_violations", "cc_window_seconds", "login_burst",
                     "login_window", "login_ban_minutes", "ban_default_minutes", "block_status"):
                try:
                    int(value)
                except ValueError:
                    return self._json(400, {"ok": False, "error": f"{k} 必须是整数"})
            if k == "mode_default" and value not in ("off", "observe", "block"):
                return self._json(400, {"ok": False, "error": "mode_default 只能是 off/observe/block"})
            store.set_setting(k, value)
            changed[k] = value
        state.reload()
        return self._json(200, {"ok": True, "changed": changed})

    # keep reference for type checkers
    _Engine = Engine


def _parse_header_lines(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def _valid_ip_or_cidr(value: str) -> bool:
    import ipaddress

    try:
        if "/" in value:
            ipaddress.ip_network(value, strict=False)
        else:
            ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _shutdown_later(server) -> None:
    time.sleep(0.2)
    try:
        server.shutdown()
    except Exception:  # noqa: BLE001
        pass


# --------------------------------------------------------------------------- daemon entry


class Daemon:
    """把管理 API、HTTP 代理、HTTPS 代理三个监听线程装在一起。"""

    def __init__(self, state: WafState | None = None, http_port: int | None = None, https_port: int | None = None,
                 admin_port: int | None = None, enable_https: bool | None = None):
        self.state = state or get_state()
        self.http_port = config.HTTP_PORT if http_port is None else http_port
        self.https_port = config.HTTPS_PORT if https_port is None else https_port
        self.admin_port = config.ADMIN_PORT if admin_port is None else admin_port
        self.enable_https = config.ENABLE_HTTPS if enable_https is None else enable_https
        self.token = ensure_token()
        self.admin: AdminServer | None = None
        self.http_server: WafHTTPServer | None = None
        self.https_server: WafHTTPServer | None = None
        self._threads: list[threading.Thread] = []

    def start(self) -> dict[str, Any]:
        self.admin = AdminServer((config.ADMIN_HOST, self.admin_port), AdminHandler, self.state, self.token)
        self._threads.append(self._serve(self.admin, "admin"))
        self.http_server = WafHTTPServer(("0.0.0.0", self.http_port), WafHandler, self.state)
        self._threads.append(self._serve(self.http_server, "http"))
        if self.enable_https:
            ctx = build_server_context(self.state)
            if ctx is not None:
                self.https_server = WafHTTPServer(("0.0.0.0", self.https_port), WafHandler, self.state, tls_ctx=ctx)
                self._threads.append(self._serve(self.https_server, "https"))
        config.DATA_DIR.mkdir(parents=True, exist_ok=True)
        config.PID_FILE.write_text(str(os.getpid()), encoding="utf-8")
        return {"admin_port": self.admin_port, "http_port": self.http_port, "https_port": self.https_port if self.https_server else None,
                "token_file": str(config.TOKEN_FILE)}

    def _serve(self, server, name: str) -> threading.Thread:
        t = threading.Thread(target=server.serve_forever, name=f"shieldwaf-{name}", daemon=True)
        t.start()
        return t

    def stop(self) -> None:
        for srv in (self.http_server, self.https_server, self.admin):
            if srv is not None:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:  # noqa: BLE001
                    pass

    def wait(self) -> None:
        try:
            while True:
                time.sleep(0.5)
        except KeyboardInterrupt:
            self.stop()


def run_daemon(http_port: int | None = None, https_port: int | None = None, admin_port: int | None = None,
               enable_https: bool | None = None, enable_proxy: bool = True) -> Daemon:
    store.init_db()
    daemon = Daemon(http_port=http_port, https_port=https_port, admin_port=admin_port, enable_https=enable_https)
    if not enable_proxy:
        daemon.enable_https = False
    daemon.start()
    return daemon
