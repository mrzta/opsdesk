"""Live throughput per WireGuard peer (Flask-free).

One process holds one tracker (RATES): the Overview, the Clients list and the client sheet all
read it. Callers look it up as `rates.RATES` at call time so tests can swap it.
"""

import threading
import time
from collections.abc import Callable
from typing import Any


class RateTracker:
    """Throughput per peer from consecutive snapshots (one gunicorn worker, so one tracker).
    Each poll compares the counters with the ones seen at least MIN_DT ago; until there is
    such a pair (first view, or the page was closed for a while) the history collector's
    one-minute samples give the rate instead."""

    MIN_DT, MAX_DT = 3.0, 120.0

    def __init__(self, clock: Callable[[], float] = time.monotonic, min_dt: float | None = None) -> None:
        self.clock = clock
        self.min_dt = self.MIN_DT if min_dt is None else min_dt
        self._lock = threading.Lock()
        self._prev: dict[str, tuple[float, int, int]] = {}
        self._rates: dict[str, tuple[float, float]] = {}

    def reset(self) -> None:
        with self._lock:
            self._prev.clear()
            self._rates.clear()

    def update(self, peers: list[dict[str, Any]], mono: float) -> dict[str, tuple[float, float]]:
        with self._lock:
            for p in peers:
                key, rx, tx = p["pubkey"], int(p["rx"]), int(p["tx"])
                prev = self._prev.get(key)
                if prev is None or not 0 <= mono - prev[0] <= self.MAX_DT or rx < prev[1] or tx < prev[2]:
                    self._prev[key] = (mono, rx, tx)
                    self._rates.pop(key, None)
                    continue
                dt = mono - prev[0]
                if dt >= self.min_dt:
                    self._rates[key] = ((rx - prev[1]) / dt, (tx - prev[2]) / dt)
                    self._prev[key] = (mono, rx, tx)
            return dict(self._rates)


RATES = RateTracker()


def current_rates(peers: list[dict[str, Any]]) -> dict[str, tuple[float, float]]:
    """Update the shared tracker with these peers and return {pubkey: (rx_bps, tx_bps)}."""
    return RATES.update(peers, RATES.clock())


def rate_h(bps: float) -> str:
    """A live rate in megabits per second, one decimal ("0 Mbps" when there is next to nothing)."""
    mbps = max(0.0, float(bps)) * 8 / 1_000_000
    return "0 Mbps" if mbps < 0.05 else "%.1f Mbps" % mbps
