#!/usr/bin/env python3
"""ShieldWAF 集成测试：代理检测链路（阻断 / 观察 / 关闭 / CC / 爆破 / 白名单）、管理 API、
HTTPS SNI 证书选择、宝塔插件入口类。

全部使用本地临时端口 + 本地假上游，不访问外网、不改系统配置。
"""
from __future__ import annotations

import importlib.util
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="shieldwaf-it-")
VHOSTS = os.path.join(TMP, "vhosts")
os.makedirs(VHOSTS, exist_ok=True)
os.environ.update({
    "SHIELDWAF_HOME": TMP,
    "SHIELDWAF_DATA": os.path.join(TMP, "data"),
    "SHIELDWAF_DB": os.path.join(TMP, "data", "waf.db"),
    "SHIELDWAF_TOKEN_FILE": os.path.join(TMP, "data", "token"),
    "SHIELDWAF_PID_FILE": os.path.join(TMP, "data", "shieldwafd.pid"),
    "SHIELDWAF_VHOST_DIR": VHOSTS,
})
sys.path.insert(0, str(ROOT))

# Windows 控制台默认 cp1252，直接 print 中文会 UnicodeEncodeError；统一把输出流切成 UTF-8。
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


from app import config, nginx_scan, store  # noqa: E402
from app.daemon import Daemon  # noqa: E402


def check(name: str, cond: bool, detail: str = "") -> None:
    if not cond:
        raise AssertionError(f"{name} 失败: {detail}")
    print(f"[PASS] {name}")


# --------------------------------------------------------------------------- 假上游（HTTP + HTTPS）


class Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        return

    def _reply(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        host = self.headers.get("Host", "")
        body = f"UPSTREAM host={host} path={self.path} xff={self.headers.get('X-Forwarded-For', '')}".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Upstream", "1")
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = _reply


def make_cert(cn: str, directory: str) -> tuple[str, str]:
    from datetime import datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(datetime.utcnow() - timedelta(days=1))
            .not_valid_after(datetime.utcnow() + timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path = os.path.join(directory, cn + ".crt")
    key_path = os.path.join(directory, cn + ".key")
    with open(cert_path, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                    serialization.NoEncryption()))
    return cert_path, key_path


# 站点 vhost（给 HTTPS SNI 与 /api/sites 用）
cert_a, key_a = make_cert("a.test", TMP)
cert_b, key_b = make_cert("b.test", TMP)
Path(VHOSTS, "a.test.conf").write_text(
    "server {\n    listen 80;\n    listen 443 ssl http2;\n    server_name a.test;\n"
    f"    ssl_certificate {cert_a};\n    ssl_certificate_key {key_a};\n    root /www/wwwroot/a;\n}}\n", encoding="utf-8")
Path(VHOSTS, "b.test.conf").write_text(
    "server {\n    listen 443 ssl;\n    server_name b.test;\n"
    f"    ssl_certificate {cert_b};\n    ssl_certificate_key {key_b};\n}}\n", encoding="utf-8")

up_http = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
threading.Thread(target=up_http.serve_forever, daemon=True).start()
config.UPSTREAM_HTTP = ("127.0.0.1", up_http.server_address[1])

up_tls = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
uctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
uctx.load_cert_chain(cert_a, key_a)
up_tls.socket = uctx.wrap_socket(up_tls.socket, server_side=True)
threading.Thread(target=up_tls.serve_forever, daemon=True).start()
config.UPSTREAM_HTTPS = ("127.0.0.1", up_tls.server_address[1])

# --------------------------------------------------------------------------- 启动守护进程

store.init_db()
daemon = Daemon(http_port=0, https_port=0, admin_port=0, enable_https=True)
info = daemon.start()
HP = daemon.http_server.server_address[1]
SP = daemon.https_server.server_address[1] if daemon.https_server else None
AP = daemon.admin.server_address[1]
TOKEN = daemon.token
config.ADMIN_PORT = AP
check("HTTPS 监听已启动（按站点证书构建 SNI 上下文）", SP is not None, str(info))


def waf_request(method: str, path: str, host: str = "a.test", headers: dict | None = None,
                body: bytes | None = None) -> tuple[int, str]:
    import http.client

    conn = http.client.HTTPConnection("127.0.0.1", HP, timeout=10)
    hdrs = {"Host": host, "User-Agent": "Mozilla/5.0"}
    hdrs.update(headers or {})
    conn.request(method, path, body=body, headers=hdrs)
    resp = conn.getresponse()
    data = resp.read().decode("utf-8", "replace")
    conn.close()
    return resp.status, data


def admin(method: str, path: str, payload: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    import urllib.error

    url = f"http://127.0.0.1:{AP}{path}"
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"X-Waf-Token": TOKEN if token is None else token,
                                          "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


# 1) 良性请求放行并回源 -------------------------------------------------------
st, body = waf_request("GET", "/hello")
check("良性 GET 回源 200", st == 200 and "UPSTREAM" in body and "path=/hello" in body, f"{st} {body[:80]}")
check("转发带上 X-Forwarded-For", "xff=127.0.0.1" in body, body[:120])

# 2) 攻击拦截 + 事件落库 -----------------------------------------------------
st, body = waf_request("GET", "/item?id=1%20union%20select%201,2,3")
check("UNION SELECT 被 403 拦截", st == 403 and "SQLI-001" in body, f"{st} {body[:120]}")
events = store.list_events(5)
check("拦截事件写入数据库", any(e["rule_id"] == "SQLI-001" and e["action"] == "block" for e in events), str(events[:1]))

st, body = waf_request("GET", "/item?id=1%20union%20select%201", headers={"Accept": "application/json"})
check("Accept: application/json 返回 JSON 拦截体", st == 403 and body.lstrip().startswith("{") and "blocked" in body, body[:120])

st, body = waf_request("GET", "/.env")
check("敏感文件探测被拦截", st == 403 and "SENS-001" in body, f"{st} {body[:80]}")

st, body = waf_request("GET", "/x?q=<script>alert(1)</script>")
check("XSS 被拦截", st == 403 and "XSS-001" in body, f"{st} {body[:80]}")

# 3) 站点模式：观察 / 关闭 / 拦截 ---------------------------------------------
code, res = admin("POST", "/api/sites/mode", {"host": "a.test", "mode": "observe"})
check("切换站点为观察模式", code == 200 and res.get("ok"), str(res))
st, body = waf_request("GET", "/item?id=1%20union%20select%201")
check("观察模式：攻击请求放行到上游", st == 200 and "UPSTREAM" in body, f"{st} {body[:60]}")
ev = store.list_events(3)
check("观察模式：事件动作记为 observe", any(e["action"] == "observe" and e["rule_id"] == "SQLI-001" for e in ev), str(ev[:1]))

admin("POST", "/api/sites/mode", {"host": "a.test", "mode": "off"})
st, body = waf_request("GET", "/item?id=1%20union%20select%201")
check("关闭模式：不检测直接放行", st == 200 and "UPSTREAM" in body, f"{st}")
admin("POST", "/api/sites/mode", {"host": "a.test", "mode": "block"})
st, _ = waf_request("GET", "/item?id=1%20union%20select%201")
check("切回拦截模式恢复 403", st == 403, str(st))

# 4) 路径白名单 --------------------------------------------------------------
code, res = admin("POST", "/api/whitelist/add", {"kind": "path", "value": "/safe", "note": "测试"})
check("添加路径白名单", code == 200 and res.get("ok"), str(res))
st, _ = waf_request("GET", "/safe/item?id=1%20union%20select%201")
check("白名单路径放行", st == 200, str(st))
wl = store.list_whitelist()
admin("POST", "/api/whitelist/delete", {"id": [w for w in wl if w["value"] == "/safe"][0]["id"]})

# 5) CC 限流与自动封禁 --------------------------------------------------------
admin("POST", "/api/settings", {"cc_rate": "1", "cc_burst": "2", "cc_violations": "2", "cc_ban_minutes": "5",
                                "cc_window_seconds": "60"})
codes = [waf_request("GET", "/cc-test", host="cc.test")[0] for _ in range(6)]
check("超过 burst 后返回 429", 429 in codes, str(codes))
st, body = waf_request("GET", "/cc-test", host="cc.test")
check("连续超限触发封禁并返回 403", st == 403 and "BANNED" in body, f"{st}")
bans = store.list_bans(active_only=True)
check("封禁记录落库", any(b["ip"] == "127.0.0.1" for b in bans), str(bans[:1]))
admin("POST", "/api/bans/remove", {"ip": "127.0.0.1"})
admin("POST", "/api/settings", {"cc_rate": "20", "cc_burst": "40", "cc_violations": "5"})

# 6) 登录爆破 ----------------------------------------------------------------
admin("POST", "/api/settings", {"login_burst": "2", "login_window": "300", "login_ban_minutes": "5"})
codes = []
for _ in range(4):
    codes.append(waf_request("POST", "/login", host="login.test", body=b"user=a&pass=b",
                             headers={"Content-Type": "application/x-www-form-urlencoded"})[0])
check("登录 POST 超限触发封禁", 403 in codes and codes[-1] == 403, str(codes))
admin("POST", "/api/bans/remove", {"ip": "127.0.0.1"})
admin("POST", "/api/settings", {"login_burst": "8"})

# 7) 管理 API：鉴权 / 概览 / 事件 / 统计 / 模拟 / 规则 -------------------------
code, _ = admin("GET", "/api/overview", token="wrong")
check("错误 token 返回 401", code == 401, str(code))
code, ov = admin("GET", "/api/overview")
check("概览包含计数与版本", code == 200 and ov["ok"] and ov["version"] and ov["stats"]["blocked"] >= 1, str(ov)[:200])
code, res = admin("GET", "/api/sites")
hosts = [s["host"] for s in res["sites"]]
check("站点列表来自 vhost 解析", "a.test" in hosts and "b.test" in hosts, str(hosts))
code, res = admin("POST", "/api/simulate", {"method": "GET", "url": "/x?a=1' or '1'='1"})
check("模拟接口判定为 block", res["verdict"]["action"] == "block" and res["verdict"]["rule_id"] == "SQLI-002", str(res)[:200])
code, res = admin("POST", "/api/simulate", {"method": "GET", "url": "/index.php?page=2"})
check("模拟接口判定为 pass", res["verdict"]["action"] == "pass", str(res)[:200])

code, res = admin("POST", "/api/rules/save", {"rule_id": "BAD-1", "pattern": "([unclosed", "target": "url"})
check("非法正则在保存时被拒绝", code == 400 and not res.get("ok"), str(res))
code, res = admin("POST", "/api/rules/save", {"rule_id": "CUSTOM-100", "name": "拦截 /internal", "target": "path",
                                               "pattern": "^/internal/", "action": "block", "severity": 4})
check("保存自定义规则成功", code == 200 and res["rule"]["rule_id"] == "CUSTOM-100", str(res)[:200])
st, body = waf_request("GET", "/internal/metrics?x=1%20union%20select%201")
check("自定义规则即时生效", st == 403, str(st))
code, res = admin("POST", "/api/rules/delete", {"rule_id": "CUSTOM-100"})
check("删除自定义规则", code == 200 and res.get("deleted"), str(res))
st, _ = waf_request("GET", "/internal/metrics?x=1%20union%20select%201")
check("删除后规则失效", st == 403)  # 仍被 SQLI-001 命中 → 403
st, _ = waf_request("GET", "/internal/metrics")
check("删除后 /internal 正常放行", st == 200, str(st))

# 导出接口返回 CSV 文本，_admin 用 JSON 解析会失败 → 单独取原文
req = urllib.request.Request(f"http://127.0.0.1:{AP}/api/export/events?limit=50", headers={"X-Waf-Token": TOKEN})
with urllib.request.urlopen(req, timeout=10) as resp:
    csv_text = resp.read().decode("utf-8")
check("事件 CSV 导出", csv_text.startswith("time,ip,host") and "SQLI-001" in csv_text, csv_text[:80])

# 8) HTTPS：SNI 选择站点证书 + 回源 HTTPS 上游 ---------------------------------
client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
client_ctx.check_hostname = False
client_ctx.verify_mode = ssl.CERT_NONE


def https_request(sni: str, path: str) -> tuple[int, str, str]:
    raw = socket.create_connection(("127.0.0.1", SP), timeout=10)
    sock = client_ctx.wrap_socket(raw, server_hostname=sni)
    der = sock.getpeercert(binary_form=True)
    from cryptography import x509

    cn = x509.load_der_x509_certificate(der).subject.get_attributes_for_oid(
        __import__("cryptography.x509.oid", fromlist=["NameOID"]).NameOID.COMMON_NAME)[0].value
    sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {sni}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".encode())
    chunks = []
    while True:
        data = sock.recv(65536)
        if not data:
            break
        chunks.append(data)
    sock.close()
    text = b"".join(chunks).decode("utf-8", "replace")
    status = int(text.split(" ", 2)[1]) if text.startswith("HTTP/") else 0
    return status, cn, text


st, cn, text = https_request("a.test", "/hello")
check("SNI a.test 选到 a.test 证书", cn == "a.test", cn)
check("HTTPS 良性请求回源 200", st == 200 and "UPSTREAM" in text, f"{st} {text[:60]}")
st, cn, text = https_request("b.test", "/hello")
check("SNI b.test 选到 b.test 证书", cn == "b.test", cn)
st, cn, text = https_request("a.test", "/item?id=1%20union%20select%201")
check("HTTPS 攻击同样被拦", st == 403 and "SQLI-001" in text, str(st))

# 9) 宝塔插件入口类 ---------------------------------------------------------
os.environ["SHIELDWAF_HOME"] = str(ROOT)
spec = importlib.util.spec_from_file_location("shieldwaf_main", ROOT / "plugin" / "shieldwaf" / "shieldwaf_main.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
plugin = mod.shieldwaf_main()

html = plugin.index({})
check("插件 index() 返回界面 HTML", "ShieldWAF" in html and "__SW_CSRF__" not in html and "shieldwaf" in html, html[:80])
ov = plugin.get_overview({})
check("插件 get_overview 转发到守护进程", ov.get("status") is True and "version" in ov, str(ov)[:200])
sim = plugin.simulate({"data": json.dumps({"method": "GET", "url": "/?q=<script>alert(1)</script>"})})
check("插件 simulate 返回判定", sim.get("status") is True and sim["verdict"]["action"] == "block", str(sim)[:200])
sv = plugin.save_rule({"data": json.dumps({"rule_id": "CUSTOM-200", "name": "测试", "target": "url",
                                           "pattern": "secret-word", "action": "block"})})
check("插件 save_rule 成功", sv.get("status") is True, str(sv)[:200])
plugin.delete_rule({"rule_id": "CUSTOM-200"})
b = plugin.add_ban({"ip": "203.0.113.9", "minutes": "5", "reason": "it"})
check("插件 add_ban 成功", b.get("status") is True, str(b))
plugin.remove_ban({"ip": "203.0.113.9"})
h = plugin.health({})
check("插件 health 返回运行中", h.get("status") is True, str(h))

# 10) 关停 ---------------------------------------------------------------
code, res = admin("POST", "/api/shutdown", {})
check("shutdown 接口返回", code == 200, str(res))
time.sleep(0.8)
daemon.stop()
up_http.shutdown()
up_tls.shutdown()

print("SHIELDWAF_PROXY_TESTS_OK")
