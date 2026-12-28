"""The shared status snapshot and the short-lived WireGuard status cache.

Every open tab polls. One `snapshot` helper call (the client list, `wg show dump` and the
interface) serves them all for `ttl` seconds; requests that arrive while it runs wait for it
instead of starting their own. Any change drops it, so it shows on the next poll. One gunicorn
worker, so one cache.
"""

import logging
import threading
from typing import Any

from opsdesk.errors import HelperError
from opsdesk.logging_setup import degraded
from opsdesk.ports import Clock
from opsdesk.services.helper_client import HelperClient

log = logging.getLogger(__name__)


class StatusService:
    def __init__(self, helper: HelperClient, clock: Clock, snapshot_ttl=4.0, status_ttl=30.0):
        self._helper = helper
        self._clock = clock
        self.snapshot_ttl = snapshot_ttl
        self.status_ttl = status_ttl
        self._lock = threading.Lock()
        self._snap: dict[str, Any] = {"at": 0.0, "data": None}
        self._status: dict[str, Any] = {"at": 0.0, "st": {}}

    def snapshot(self):
        with self._lock:
            if (
                self._snap["data"] is not None
                and self._clock.monotonic() - self._snap["at"] < self.snapshot_ttl
            ):
                return self._snap["data"]
            data = self._helper.json("snapshot")  # a failure is raised and not cached
            self._snap.update(at=self._clock.monotonic(), data=data)
            return data

    def drop(self):
        with self._lock:
            self._snap.update(at=0.0, data=None)

    def find_client(self, name):
        """The record of one client (name, pubkey, ip, ip6, enabled, ...), or None."""
        return next((c for c in self.snapshot()["clients"] if c["name"] == name), None)

    # Traffic counters are cumulative since the interface came up, so the dashboard says when
    # that was. Asking the helper for status on every poll would triple the cost: cache it.
    def status(self):
        with self._lock:
            now = self._clock.monotonic()
            if self._status["st"] and now - self._status["at"] < self.status_ttl:
                return self._status["st"]
            try:
                st = self._helper.json("status")
            except (HelperError, ValueError) as e:
                degraded(log, "WireGuard status", e)
                st = {}
            self._status.update(at=self._clock.monotonic(), st=st)
            return st

    def remember_status(self, st):
        with self._lock:
            self._status.update(at=self._clock.monotonic(), st=st)

    def drop_status(self):
        with self._lock:
            self._status.update(at=0.0, st={})

    def interface_since(self):
        """Epoch when the WireGuard interface last came up, or 0 when unknown."""
        try:
            return int(self.status().get("since") or 0)
        except TypeError, ValueError:
            return 0
