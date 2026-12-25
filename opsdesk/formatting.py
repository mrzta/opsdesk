"""Display formatting shared by the pages, and the JSON API."""

import datetime
import time
from collections.abc import Callable
from typing import Any

from opsdesk.logging_setup import degraded


def now(value=None):
    return int(time.time() if value is None else value)


def plural(n: int, word: str) -> str:
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def guard(log: Any, what: str, fn: Callable[[], Any], fallback: Any) -> Any:
    try:
        return fn()
    except Exception as e:  # noqa: BLE001 - one failing source must never blank a summary
        degraded(log, what, e)
        return fallback


def human_bytes(n):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0
    return ""  # unreachable


def ago(ts, now):
    """The one relative-time format used everywhere (pages and the dashboard):
    two largest units at most, e.g. "3 d 4 h ago". Empty ts means "never"."""
    if not ts:
        return "never"
    d = max(0, int(now - ts))  # a handshake "in the future" (clock skew) reads as now
    if d < 60:
        return "%d s ago" % d
    if d < 3600:
        return "%d min ago" % (d // 60)
    if d < 86400:
        h, m = divmod(d // 60, 60)
        return ("%d h %d min ago" % (h, m)) if m else ("%d h ago" % h)
    if d < 30 * 86400:
        days, h = divmod(d // 3600, 24)
        return ("%d d %d h ago" % (days, h)) if h else ("%d d ago" % days)
    return "%d d ago" % (d // 86400)


def duration_words(secs):
    """Two useful units at most: "1 h 12 min", "42 min", "3 d 4 h", "just now"."""
    secs = max(0, int(secs))
    if secs < 60:
        return "just now"
    if secs < 3600:
        return "%d min" % (secs // 60)
    if secs < 86400:
        h, m = divmod(secs // 60, 60)
        return ("%d h %d min" % (h, m)) if m else ("%d h" % h)
    days, h = divmod(secs // 3600, 24)
    return ("%d d %d h" % (days, h)) if h else ("%d d" % days)


def rate_units(bps):
    """A live rate in bits per second, with a unit: "1.2 Mbps", "80 kbps", "0 kbps"."""
    bits = max(0.0, float(bps)) * 8
    if bits >= 1_000_000:
        mbps = bits / 1_000_000
        return ("%.1f Mbps" % mbps) if mbps < 100 else ("%d Mbps" % round(mbps))
    if bits >= 1_000:
        kbps = bits / 1_000
        return ("%.0f kbps" % kbps) if kbps >= 10 else ("%.1f kbps" % kbps)
    return "%d kbps" % 0 if bits < 1 else "%d bps" % round(bits)


def abs_time(ts):
    """Exact local time for hover titles, e.g. "2026-12-12 09:41:03 UTC". Empty when there is
    no timestamp to show."""
    if not ts:
        return ""
    return datetime.datetime.fromtimestamp(ts).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
