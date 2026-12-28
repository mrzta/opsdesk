"""Short-lived in-process TTL cache for slow helper/service reads (Flask-free)."""

import logging
import threading
import time
from collections.abc import Callable
from typing import Any

from opsdesk.errors import HelperError
from opsdesk.logging_setup import degraded

_log = logging.getLogger(__name__)
_cache: dict[str, tuple[float, dict[str, Any], float]] = {}  # key -> (fetched at, value, keep for)
_cache_locks: dict[str, threading.Lock] = {}
CACHE_SECS = 60.0  # server settings and network state barely change: ask the helper once a minute
FAIL_RETRY_SECS = 5.0  # a failed fetch is retried this soon, not after the full ttl


def cached(key: str, fetch: Callable[[], Any], ttl: float = CACHE_SECS) -> dict[str, Any]:
    """fetch() at most once per `ttl` seconds. A failed fetch returns {} (the callers cope), is
    logged, and is retried after FAIL_RETRY_SECS instead of being remembered for the whole ttl."""
    hit = _cache.get(key)
    if hit and time.monotonic() - hit[0] < hit[2]:
        return hit[1]
    with _cache_locks.setdefault(key, threading.Lock()):  # concurrent misses share one fetch
        now = time.monotonic()
        hit = _cache.get(key)
        if hit and now - hit[0] < hit[2]:
            return hit[1]
        try:
            val = fetch() or {}
        except (HelperError, ValueError, AttributeError) as e:
            degraded(_log, "cached %s" % key, e)
            _cache[key] = (time.monotonic(), {}, min(ttl, FAIL_RETRY_SECS))
            return {}
        _cache[key] = (time.monotonic(), val, ttl)
        return val


def invalidate(*keys: str) -> None:
    """Drop cached entries by key."""
    for key in keys:
        _cache.pop(key, None)
