"""Typed access to the privileged helper: JSON in, JSON out, one failure type."""

import json
import logging
import threading
import time

from opsdesk.errors import HelperError
from opsdesk.logging_setup import degraded
from opsdesk.ports import Helper

log = logging.getLogger(__name__)


# Read-only views that are slow (each is a helper process; some query DNS) and change only when the
# admin acts. A repeat view gets the last answer at once while one background call refreshes it.
SLOW_READS = frozenset({
    "zone-status", "server-dns-status", "dns-status", "dns-server-status", "dns-bypass-status",
    "net-status", "cert-status",
})  # fmt: skip
READ_TTL = 20.0  # seconds before a refresh starts
READ_MAX_STALE = 300.0  # never show an answer older than this


class HelperClient:
    def __init__(self, helper: Helper):
        self._helper = helper
        self._reads: dict[str, tuple[float, str]] = {}
        self._refreshing: set[str] = set()
        self._lock = threading.Lock()
        self._epoch = 0
        self._cmd_epoch: dict[str, int] = {}
        self.remember_reads = True

    def invalidate(self, command=None):
        """Forget remembered read answers (after any change, or one command before a re-read)."""
        with self._lock:
            if command is None:
                self._epoch += 1
                self._reads.clear()
            else:
                self._cmd_epoch[command] = self._cmd_epoch.get(command, 0) + 1
                self._reads.pop(command, None)

    def _read(self, command, timeout):
        with self._lock:
            epoch = self._epoch
            cmd_epoch = self._cmd_epoch.get(command, 0)
        out = self._helper(command, input=None, timeout=timeout)
        text = out.decode() if isinstance(out, bytes) else out
        with self._lock:
            if epoch == self._epoch and cmd_epoch == self._cmd_epoch.get(command, 0):
                self._reads[command] = (time.monotonic(), text)
        return text

    def _refresh(self, command, timeout):
        try:
            self._read(command, timeout)
        except HelperError as e:
            degraded(log, "refresh %s" % command, e)
            with self._lock:
                self._reads.pop(command, None)
        finally:
            with self._lock:
                self._refreshing.discard(command)

    def _slow_read(self, command, timeout):
        with self._lock:
            hit = self._reads.get(command)
            age = time.monotonic() - hit[0] if hit else None
            if hit and age is not None and age < READ_MAX_STALE:
                if age >= READ_TTL and command not in self._refreshing:
                    self._refreshing.add(command)
                    threading.Thread(target=self._refresh, args=(command, timeout), daemon=True).start()
                return hit[1]
        return self._read(command, timeout)

    def __call__(self, *args, binary=False, timeout=150, input=None):
        return self._helper(*args, binary=binary, timeout=timeout, input=input)

    def json(self, *args, input=None, timeout=150):
        if self.remember_reads and len(args) == 1 and args[0] in SLOW_READS and input is None:
            return json.loads(self._slow_read(args[0], timeout))
        return json.loads(self._helper(*args, input=input, timeout=timeout))

    def info(self):
        """Profile values read by the helper from server.conf (and optional
        OPSDESK_VPN_SPLIT_* environment overrides); empty when the helper cannot say."""
        try:
            return self.json("info")
        except (HelperError, ValueError) as e:
            degraded(log, "helper info", e)
            return {}
