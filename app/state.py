"""进程内共享状态：引擎、限流器、封禁内存表、计数。"""
from __future__ import annotations

import threading
import time
from typing import Any

from . import config, store
from .engine import Engine
from .ratelimit import RateLimiter


class WafState:
    def __init__(self) -> None:
        self.engine = Engine()
        self.limiter = RateLimiter()
        self.started_at = time.time()
        self._bans: dict[str, float] = {}
        self._bans_lock = threading.Lock()
        self._stats_lock = threading.Lock()
        self.stats = {"requests": 0, "blocked": 0, "cc": 0, "banned": 0, "errors": 0, "observe": 0}
        self._certs: dict[str, tuple[str, str]] = {}
        self.load_bans()

    # ---------------------------------------------------------------- reload

    def reload(self) -> None:
        self.engine.reload()
        self.load_bans()
        self._certs = {}

    def load_bans(self) -> None:
        bans = {b["ip"]: b["until"] for b in store.all_bans()}
        with self._bans_lock:
            self._bans = bans

    # ---------------------------------------------------------------- bans

    def is_banned(self, ip: str) -> bool:
        with self._bans_lock:
            until = self._bans.get(ip)
            if until is None:
                return False
            if until < time.time():
                self._bans.pop(ip, None)
                return False
            return True

    def ban(self, ip: str, minutes: int, reason: str, by: str = "auto") -> None:
        store.add_ban(ip, minutes, reason, by)
        with self._bans_lock:
            self._bans[ip] = time.time() + max(1, minutes) * 60
        self.bump("banned")

    def unban(self, ip: str) -> None:
        store.remove_ban(ip)
        with self._bans_lock:
            self._bans.pop(ip, None)

    # ---------------------------------------------------------------- counters

    def bump(self, key: str, n: int = 1) -> None:
        with self._stats_lock:
            self.stats[key] = self.stats.get(key, 0) + n

    # ---------------------------------------------------------------- sites & certs

    def site_mode(self, host: str) -> str:
        host = (host or "").lower().split(":")[0]
        default = (self.engine.settings.get("mode_default") or "block").strip() or "block"
        if not host:
            return default
        mode = store.site_mode(host, default)
        return mode if mode in ("off", "observe", "block") else default

    def cert_for(self, name: str | None) -> tuple[str, str] | None:
        """按 SNI 主机名找站点证书（精确 → 通配符 * 前缀 → None）。"""
        if not name:
            return None
        name = name.lower().rstrip(".")
        if not self._certs:
            from . import nginx_scan

            self._certs = nginx_scan.ssl_certs()
        exact = self._certs.get(name)
        if exact:
            return exact
        parts = name.split(".")
        for i in range(1, len(parts)):
            wildcard = "*." + ".".join(parts[i:])
            hit = self._certs.get(wildcard)
            if hit:
                return hit
        return None


STATE: WafState | None = None


def get_state() -> WafState:
    global STATE
    if STATE is None:
        STATE = WafState()
    return STATE
