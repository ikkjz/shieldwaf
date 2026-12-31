"""CC 限流（令牌桶）、登录爆破计数、自动封禁判定（纯内存，封禁结果落库由调用方完成）。"""
from __future__ import annotations

import threading
import time


class RateLimiter:
    def __init__(self, max_keys: int = 60000) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, list[float]] = {}   # key -> [tokens, last_monotonic]
        self._hits: dict[str, list[float]] = {}      # key -> [monotonic timestamps]
        self._max_keys = max_keys

    # ---------------------------------------------------------------- token bucket

    def allow(self, key: str, rate: float, burst: float) -> bool:
        """消费一个令牌；返回 False 表示超限。"""
        now = time.monotonic()
        with self._lock:
            state = self._buckets.get(key)
            if state is None:
                state = [burst, now]
                self._buckets[key] = state
                if len(self._buckets) > self._max_keys:
                    self._prune_locked(now)
            tokens, last = state
            tokens = min(burst, tokens + (now - last) * rate)
            if tokens < 1.0:
                state[0] = tokens
                state[1] = now
                return False
            state[0] = tokens - 1.0
            state[1] = now
            return True

    # ---------------------------------------------------------------- sliding window counters

    def hit(self, key: str, window_seconds: float) -> int:
        """记录一次事件，返回窗口内的累计次数。"""
        now = time.monotonic()
        with self._lock:
            items = self._hits.get(key)
            if items is None:
                items = []
                self._hits[key] = items
            cutoff = now - window_seconds
            if items and items[0] < cutoff:
                items = [t for t in items if t >= cutoff]
                self._hits[key] = items
            items.append(now)
            if len(self._hits) > self._max_keys:
                self._prune_locked(now)
            return len(items)

    def count(self, key: str, window_seconds: float) -> int:
        now = time.monotonic()
        with self._lock:
            items = self._hits.get(key) or []
            cutoff = now - window_seconds
            return sum(1 for t in items if t >= cutoff)

    def reset(self, key: str) -> None:
        with self._lock:
            self._buckets.pop(key, None)
            self._hits.pop(key, None)

    def _prune_locked(self, now: float) -> None:
        stale = [k for k, v in self._buckets.items() if now - v[1] > 600]
        for k in stale:
            self._buckets.pop(k, None)
        stale2 = [k for k, v in self._hits.items() if not v or now - v[-1] > 3600]
        for k in stale2:
            self._hits.pop(k, None)

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {"buckets": len(self._buckets), "hit_keys": len(self._hits)}
