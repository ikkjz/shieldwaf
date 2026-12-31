"""SQLite 存储：设置 / 站点模式 / 规则 / 封禁 / 事件 / 白名单。"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from typing import Any

from . import config
from .rules_builtin import BUILTIN_RULES

_lock = threading.RLock()

DEFAULT_SETTINGS: dict[str, str] = {
    "mode_default": "block",          # off / observe / block
    "cc_enabled": "1",
    "cc_rate": "20",                  # 每 IP+host 每秒补充令牌
    "cc_burst": "40",
    "cc_ban_enabled": "1",
    "cc_ban_minutes": "30",
    "cc_violations": "5",             # 窗口内超限次数达到后自动封禁
    "cc_window_seconds": "60",
    "login_paths": r"(?i)(/login|/admin\.php|/wp-login\.php|/user/login|/signin|/wp-login\.php)",
    "login_burst": "8",               # 窗口内该 IP 对登录路径的 POST 次数上限
    "login_window": "300",
    "login_ban_minutes": "30",
    "ban_default_minutes": "60",
    "body_scan_enabled": "1",
    "static_ext": "css,js,png,jpg,jpeg,gif,ico,svg,woff,woff2,ttf,eot,mp4,webp",
    "block_status": "403",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS rules (
    rule_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'custom',
    target TEXT NOT NULL DEFAULT 'url',
    pattern TEXT NOT NULL,
    severity INTEGER NOT NULL DEFAULT 3,
    action TEXT NOT NULL DEFAULT 'block',
    enabled INTEGER NOT NULL DEFAULT 1,
    builtin INTEGER NOT NULL DEFAULT 0,
    cve TEXT,
    note TEXT,
    created_at REAL,
    updated_at REAL
);
CREATE TABLE IF NOT EXISTS bans (
    ip TEXT PRIMARY KEY,
    until REAL NOT NULL,
    reason TEXT,
    created_at REAL,
    created_by TEXT,
    hits INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    ip TEXT,
    host TEXT,
    method TEXT,
    path TEXT,
    rule_id TEXT,
    category TEXT,
    action TEXT,
    status INTEGER,
    ua TEXT,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip);
CREATE TABLE IF NOT EXISTS sites (
    host TEXT PRIMARY KEY,
    mode TEXT NOT NULL DEFAULT 'block',
    updated_at REAL
);
CREATE TABLE IF NOT EXISTS whitelist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,          -- ip / path / rule
    value TEXT NOT NULL,         -- CIDR / 路径前缀 / rule_id:路径前缀
    note TEXT,
    created_at REAL
);
"""


def connect() -> sqlite3.Connection:
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(config.DB_PATH), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _with(fn):
    with _lock:
        conn = connect()
        try:
            out = fn(conn)
            conn.commit()
            return out
        finally:
            conn.close()


def init_db() -> None:
    def go(conn):
        conn.executescript(SCHEMA)
        for key, value in DEFAULT_SETTINGS.items():
            conn.execute("INSERT OR IGNORE INTO settings(key, value) VALUES(?, ?)", (key, value))
        for rule in BUILTIN_RULES:
            conn.execute(
                "INSERT OR IGNORE INTO rules(rule_id, name, category, target, pattern, severity, action, enabled, builtin, cve, note, created_at, updated_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (rule["rule_id"], rule["name"], rule.get("category", "custom"), rule.get("target", "url"),
                 rule["pattern"], int(rule.get("severity", 3)), rule.get("action", "block"), 1, 1,
                 rule.get("cve"), rule.get("note") , time.time(), time.time()),
            )
    _with(go)


# --------------------------------------------------------------------------- settings

def get_setting(key: str, default: str | None = None) -> str | None:
    def go(conn):
        row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default
    return _with(go)


def get_int(key: str, default: int) -> int:
    raw = get_setting(key, None)
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def get_bool(key: str, default: bool = False) -> bool:
    raw = (get_setting(key, "") or "").strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return default


def set_setting(key: str, value: Any) -> None:
    def go(conn):
        conn.execute("INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                     (key, str(value)))
    _with(go)


def all_settings() -> dict[str, str]:
    def go(conn):
        return {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM settings")}
    return _with(go)


# --------------------------------------------------------------------------- rules

def _row_rule(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    d["enabled"] = bool(d.get("enabled"))
    d["builtin"] = bool(d.get("builtin"))
    return d


def list_rules() -> list[dict[str, Any]]:
    def go(conn):
        return [_row_rule(r) for r in conn.execute(
            "SELECT * FROM rules ORDER BY builtin DESC, category, rule_id")]
    return _with(go)


def get_rule(rule_id: str) -> dict[str, Any] | None:
    def go(conn):
        row = conn.execute("SELECT * FROM rules WHERE rule_id=?", (rule_id,)).fetchone()
        return _row_rule(row) if row else None
    return _with(go)


def save_rule(rule: dict[str, Any]) -> dict[str, Any]:
    """新增或更新规则。内置规则只能改启用状态与动作，不能改匹配内容。"""
    rule_id = (rule.get("rule_id") or "").strip()
    now = time.time()

    def go(conn):
        existing = conn.execute("SELECT * FROM rules WHERE rule_id=?", (rule_id,)).fetchone()
        if existing is not None and existing["builtin"]:
            conn.execute("UPDATE rules SET enabled=?, action=?, updated_at=? WHERE rule_id=?",
                         (1 if rule.get("enabled", True) else 0, rule.get("action", existing["action"]), now, rule_id))
            return
        if existing is None:
            conn.execute(
                "INSERT INTO rules(rule_id, name, category, target, pattern, severity, action, enabled, builtin, cve, note, created_at, updated_at)"
                " VALUES(?,?,?,?,?,?,?,?,0,?,?,?,?)",
                (rule_id, rule.get("name") or rule_id, rule.get("category") or "custom", rule.get("target") or "url",
                 rule["pattern"], int(rule.get("severity") or 3), rule.get("action") or "block",
                 1 if rule.get("enabled", True) else 0, rule.get("cve"), rule.get("note"), now, now),
            )
        else:
            conn.execute(
                "UPDATE rules SET name=?, category=?, target=?, pattern=?, severity=?, action=?, enabled=?, cve=?, note=?, updated_at=? WHERE rule_id=?",
                (rule.get("name") or rule_id, rule.get("category") or existing["category"], rule.get("target") or existing["target"],
                 rule["pattern"], int(rule.get("severity") or existing["severity"]), rule.get("action") or existing["action"],
                 1 if rule.get("enabled", True) else 0, rule.get("cve"), rule.get("note"), now, rule_id),
            )
    _with(go)
    return get_rule(rule_id) or {}


def delete_rule(rule_id: str) -> bool:
    def go(conn):
        cur = conn.execute("DELETE FROM rules WHERE rule_id=? AND builtin=0", (rule_id,))
        return cur.rowcount > 0
    return _with(go)


# --------------------------------------------------------------------------- bans

def add_ban(ip: str, minutes: int = 60, reason: str = "", by: str = "manual") -> dict[str, Any]:
    until = time.time() + max(1, minutes) * 60

    def go(conn):
        conn.execute(
            "INSERT INTO bans(ip, until, reason, created_at, created_by) VALUES(?,?,?,?,?) "
            "ON CONFLICT(ip) DO UPDATE SET until=excluded.until, reason=excluded.reason, created_at=excluded.created_at, created_by=excluded.created_by",
            (ip, until, reason, time.time(), by),
        )
    _with(go)
    return {"ip": ip, "until": until, "reason": reason, "minutes": minutes}


def remove_ban(ip: str) -> bool:
    def go(conn):
        return conn.execute("DELETE FROM bans WHERE ip=?", (ip,)).rowcount > 0
    return _with(go)


def list_bans(active_only: bool = False) -> list[dict[str, Any]]:
    def go(conn):
        sql = "SELECT * FROM bans" + (" WHERE until > ?" if active_only else "") + " ORDER BY until DESC"
        args = (time.time(),) if active_only else ()
        return [dict(r) for r in conn.execute(sql, args)]
    return _with(go)


def all_bans() -> list[dict[str, Any]]:
    """内存判定用：列出所有未过期封禁。"""
    return list_bans(active_only=True)


def purge_expired_bans() -> int:
    def go(conn):
        return conn.execute("DELETE FROM bans WHERE until <= ?", (time.time(),)).rowcount
    return _with(go)


# --------------------------------------------------------------------------- events

def add_event(ip: str, host: str, method: str, path: str, rule_id: str | None, category: str | None,
              action: str, status: int, ua: str = "", detail: str = "") -> int:
    def go(conn):
        cur = conn.execute(
            "INSERT INTO events(ts, ip, host, method, path, rule_id, category, action, status, ua, detail)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), ip, host, method, path[:2000], rule_id, category, action, status, (ua or "")[:300], (detail or "")[:1000]),
        )
        return cur.lastrowid
    return _with(go)


def list_events(limit: int = 100, ip: str | None = None, rule_id: str | None = None,
                action: str | None = None, host: str | None = None) -> list[dict[str, Any]]:
    def go(conn):
        sql = "SELECT * FROM events WHERE 1=1"
        args: list[Any] = []
        if ip:
            sql += " AND ip=?"
            args.append(ip)
        if rule_id:
            sql += " AND rule_id=?"
            args.append(rule_id)
        if action:
            sql += " AND action=?"
            args.append(action)
        if host:
            sql += " AND host=?"
            args.append(host)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(max(1, min(int(limit), 1000)))
        return [dict(r) for r in conn.execute(sql, args)]
    return _with(go)


def event_stats(hours: int = 24) -> list[dict[str, Any]]:
    """按小时聚合：返回 [{hour, total, blocked}]，时间升序。"""
    def go(conn):
        since = time.time() - hours * 3600
        rows = conn.execute(
            "SELECT CAST(ts / 3600 AS INTEGER) AS h, COUNT(*) AS total, SUM(CASE WHEN action IN ('block','ban','cc') THEN 1 ELSE 0 END) AS blocked"
            " FROM events WHERE ts >= ? GROUP BY h ORDER BY h", (since,)).fetchall()
        return [{"hour": r["h"], "total": r["total"], "blocked": r["blocked"] or 0} for r in rows]
    return _with(go)


def count_events(since: float | None = None, action: str | None = None) -> int:
    def go(conn):
        sql = "SELECT COUNT(*) AS c FROM events WHERE 1=1"
        args: list[Any] = []
        if since:
            sql += " AND ts >= ?"
            args.append(since)
        if action:
            sql += " AND action=?"
            args.append(action)
        return int(conn.execute(sql, args).fetchone()["c"])
    return _with(go)


def top_rules(since: float, limit: int = 10) -> list[dict[str, Any]]:
    def go(conn):
        rows = conn.execute(
            "SELECT rule_id, category, COUNT(*) AS c FROM events WHERE ts >= ? AND rule_id IS NOT NULL"
            " GROUP BY rule_id, category ORDER BY c DESC LIMIT ?", (since, limit)).fetchall()
        return [{"rule_id": r["rule_id"], "category": r["category"], "count": r["c"]} for r in rows]
    return _with(go)


def top_ips(since: float, limit: int = 10) -> list[dict[str, Any]]:
    def go(conn):
        rows = conn.execute(
            "SELECT ip, COUNT(*) AS c FROM events WHERE ts >= ? AND action IN ('block','ban','cc') GROUP BY ip ORDER BY c DESC LIMIT ?",
            (since, limit)).fetchall()
        return [{"ip": r["ip"], "count": r["c"]} for r in rows]
    return _with(go)


# --------------------------------------------------------------------------- sites

def list_site_modes() -> dict[str, str]:
    def go(conn):
        return {r["host"]: r["mode"] for r in conn.execute("SELECT host, mode FROM sites")}
    return _with(go)


def set_site_mode(host: str, mode: str) -> None:
    def go(conn):
        conn.execute(
            "INSERT INTO sites(host, mode, updated_at) VALUES(?,?,?) ON CONFLICT(host) DO UPDATE SET mode=excluded.mode, updated_at=excluded.updated_at",
            (host, mode, time.time()))
    _with(go)


def site_mode(host: str, default: str = "block") -> str:
    def go(conn):
        row = conn.execute("SELECT mode FROM sites WHERE host=?", (host,)).fetchone()
        return row["mode"] if row else default
    return _with(go)


# --------------------------------------------------------------------------- whitelist

def list_whitelist() -> list[dict[str, Any]]:
    def go(conn):
        return [dict(r) for r in conn.execute("SELECT * FROM whitelist ORDER BY id DESC")]
    return _with(go)


def add_whitelist(kind: str, value: str, note: str = "") -> dict[str, Any]:
    def go(conn):
        cur = conn.execute("INSERT INTO whitelist(kind, value, note, created_at) VALUES(?,?,?,?)",
                           (kind, value, note, time.time()))
        return {"id": cur.lastrowid, "kind": kind, "value": value, "note": note}
    return _with(go)


def delete_whitelist(item_id: int) -> bool:
    def go(conn):
        return conn.execute("DELETE FROM whitelist WHERE id=?", (item_id,)).rowcount > 0
    return _with(go)
