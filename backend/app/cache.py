"""Thread-safe, bounded in-memory TTL cache for rarely changing external and aggregate data."""

from __future__ import annotations

import hashlib
import threading
import time
from collections import OrderedDict
from typing import Any

from app.config import get_settings


class TTLCache:
    """Thread-safe LRU + TTL in-memory cache with prefix invalidation."""

    def __init__(self, max_entries: int = 256) -> None:
        self._max_entries = max(1, max_entries)
        self._store: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: str) -> Any | None:
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            expires_at, value = entry
            if expires_at <= now:
                self._store.pop(key, None)
                return None
            self._store.move_to_end(key)
            return value

    def set(self, key: str, value: Any, ttl_seconds: float) -> None:
        if ttl_seconds <= 0:
            return
        expires_at = time.monotonic() + ttl_seconds
        with self._lock:
            self._store[key] = (expires_at, value)
            self._store.move_to_end(key)
            while len(self._store) > self._max_entries:
                self._store.popitem(last=False)

    def delete(self, key: str) -> None:
        with self._lock:
            self._store.pop(key, None)

    def delete_prefix(self, prefix: str) -> None:
        with self._lock:
            keys = [k for k in self._store if k.startswith(prefix)]
            for k in keys:
                self._store.pop(k, None)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()


github_cache = TTLCache(max_entries=256)
overview_cache = TTLCache(max_entries=512)

GITHUB_REPOS_TTL_SECONDS = 300.0  # 5 minutes for repo lists
GITHUB_REPO_META_TTL_SECONDS = 600.0  # 10 minutes for individual repo metadata
OVERVIEW_TTL_SECONDS = 60.0  # 60 seconds (also explicitly invalidated on writes)


def is_cache_enabled() -> bool:
    """Disable external response caching in automated test runs to prevent cross-test bleed."""
    return get_settings().APP_ENV != "test"


def token_fingerprint(token: str | None) -> str:
    """Hash a token into a short non-reversible cache key suffix."""
    cleaned = (token or "").strip()
    if not cleaned:
        return "anon"
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:16]


def invalidate_user_overview(user_id: int) -> None:
    """Invalidate cached overview KPIs for a user after any repo/scan mutation."""
    overview_cache.delete(f"overview:{user_id}")
