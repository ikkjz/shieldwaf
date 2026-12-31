"""规则引擎：请求规范化 → 白名单 → 规则匹配 → 处置建议。"""
from __future__ import annotations

import ipaddress
import re
import threading
import urllib.parse
from typing import Any

from . import store

TARGETS = ("url", "path", "query", "body", "ua", "headers", "cookie", "method")


def decode_value(raw: str) -> str:
    """最多两层 URL 解码（%2527 → %27 → '），并清掉空字节，避免编码绕过。"""
    s = raw or ""
    for _ in range(2):
        try:
            nxt = urllib.parse.unquote_plus(s)
        except Exception:
            break
        if nxt == s:
            break
        s = nxt
    return s.replace("\x00", "")


def _ip_in(ip: str, value: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    try:
        if "/" in value:
            return addr in ipaddress.ip_network(value, strict=False)
        return addr == ipaddress.ip_address(value)
    except ValueError:
        return False


class Engine:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.rules: list[dict[str, Any]] = []
        self.whitelist: list[dict[str, Any]] = []
        self.settings: dict[str, str] = {}
        self.generation = 0
        self.reload()

    def reload(self) -> None:
        with self._lock:
            compiled: list[dict[str, Any]] = []
            for rule in store.list_rules():
                if not rule["enabled"]:
                    continue
                try:
                    rx = re.compile(rule["pattern"], re.IGNORECASE)
                except re.error:
                    continue  # 非法正则在保存时已被拒绝，这里只是兜底
                compiled.append({**rule, "rx": rx})
            self.rules = compiled
            self.whitelist = store.list_whitelist()
            self.settings = store.all_settings()
            self.generation += 1

    # ------------------------------------------------------------------ whitelist

    def whitelisted(self, ip: str, path: str) -> tuple[bool, str]:
        for entry in self.whitelist:
            kind, value = entry.get("kind"), entry.get("value") or ""
            if kind == "ip" and _ip_in(ip, value):
                return True, f"ip:{value}"
            if kind == "path" and path.startswith(value):
                return True, f"path:{value}"
        return False, ""

    def rule_exempt(self, rule_id: str, path: str) -> bool:
        for entry in self.whitelist:
            if entry.get("kind") != "rule":
                continue
            value = entry.get("value") or ""
            rid, _, prefix = value.partition(":")
            if rid == rule_id and path.startswith(prefix or "/"):
                return True
        return False

    # ------------------------------------------------------------------ inspect

    def inspect(self, req: dict[str, Any]) -> dict[str, Any]:
        ip = req.get("ip") or ""
        path = req.get("path") or "/"
        path_dec = decode_value(path)
        query_dec = decode_value(req.get("query") or "")
        body = req.get("body") or b""
        body_text = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else str(body)
        headers = req.get("headers") or {}
        ua = headers.get("user-agent", "") if isinstance(headers, dict) else ""
        cookie = headers.get("cookie", "") if isinstance(headers, dict) else ""
        header_text = "\n".join(f"{k}: {v}" for k, v in headers.items()) if isinstance(headers, dict) else str(headers)

        fields = {
            "url": path_dec + ("?" + query_dec if query_dec else ""),
            "path": path_dec,
            "query": query_dec,
            "body": decode_value(body_text[:50000]),
            "ua": ua,
            "headers": decode_value(header_text[:10000]),
            "cookie": decode_value(cookie[:4000]),
            "method": (req.get("method") or "GET").upper(),
        }

        ok, note = self.whitelisted(ip, path_dec)
        if ok:
            return {"action": "pass", "rule_id": None, "name": "", "category": "", "severity": 0,
                    "matches": [], "note": f"白名单放行（{note}）"}

        matches: list[dict[str, Any]] = []
        block_rule = None
        for rule in self.rules:
            target = rule["target"] if rule["target"] in fields else "url"
            if rule["rx"].search(fields[target]):
                if self.rule_exempt(rule["rule_id"], path_dec):
                    continue
                matches.append({"rule_id": rule["rule_id"], "name": rule["name"], "category": rule["category"],
                                "severity": rule["severity"], "action": rule["action"], "target": target})
                if rule["action"] == "block" and block_rule is None:
                    block_rule = rule
        if block_rule is not None:
            return {"action": "block", "rule_id": block_rule["rule_id"], "name": block_rule["name"],
                    "category": block_rule["category"], "severity": block_rule["severity"],
                    "matches": matches, "note": ""}
        if matches:
            top = max(matches, key=lambda m: m["severity"])
            return {"action": "log", "rule_id": top["rule_id"], "name": top["name"], "category": top["category"],
                    "severity": top["severity"], "matches": matches, "note": "仅记录（规则动作为 log）"}
        return {"action": "pass", "rule_id": None, "name": "", "category": "", "severity": 0,
                "matches": [], "note": ""}


def simulate(method: str, url: str, body: str = "", headers: dict[str, str] | None = None,
             ip: str = "127.0.0.1") -> dict[str, Any]:
    """攻击演练：对一条手工构造的请求跑一遍规则。"""
    parsed = urllib.parse.urlsplit(url if url.startswith("/") or "://" in url else "/" + url)
    host = parsed.hostname or ""
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    req = {
        "method": (method or "GET").upper(),
        "path": parsed.path or "/",
        "query": parsed.query,
        "headers": hdrs,
        "body": (body or "").encode("utf-8", "replace"),
        "ip": ip,
        "host": host,
    }
    engine = Engine()
    verdict = engine.inspect(req)
    verdict["url"] = url
    verdict["method"] = req["method"]
    return verdict
