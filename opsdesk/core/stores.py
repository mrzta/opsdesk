"""Shared per-path History connection pool and demo seeding (Flask-free)."""

import atexit
import logging
import threading

from opsdesk import history as histmod
from opsdesk import logs_store as logsmod
from opsdesk.container import Container
from opsdesk.logging_setup import degraded

log = logging.getLogger(__name__)


_open: dict[str, histmod.History] = {}
_open_lock = threading.Lock()
_logs_open: dict[str, logsmod.LogsStore] = {}
_logs_lock = threading.Lock()


def history_store(container: Container) -> histmod.History:
    """One connection per database per process (it was a new, never-closed one per call)."""
    path = container.config.history_db
    with _open_lock:
        hist = _open.get(path)
        if hist is None:
            for other in list(_open):
                if other != path:
                    _open.pop(other).close()
            hist = _open[path] = histmod.History(path)
    if container.config.backend == "fake" and not hist.has_samples():
        try:
            snap = container.status.snapshot()
            peers = {p["pubkey"]: p for p in snap.get("peers", [])}
            names = []
            for c in snap["clients"]:
                p = peers.get(c["pubkey"])
                never = bool(
                    c.get("enabled") and (not p or not (p.get("handshake") or p.get("rx") or p.get("tx")))
                )
                if not never:
                    names.append(c["name"])
            hist.seed_demo(names)
        except Exception as e:  # noqa: BLE001 - demo seeding must never break a page
            degraded(log, "demo history seeding", e, logging.DEBUG)
    return hist


def logs_store(container: Container) -> logsmod.LogsStore:
    """One logs.db connection per database per process, seeded on the demo backend."""
    path = container.config.logs_db
    with _logs_lock:
        store = _logs_open.get(path)
        if store is None:
            for other in list(_logs_open):
                if other != path:
                    _logs_open.pop(other).close()
            store = _logs_open[path] = logsmod.LogsStore(path)
    if container.config.backend == "fake" and not store.state_get("demo"):
        try:
            store.set_state("demo", "1")
            from opsdesk.services import demo_logs

            store.add(
                demo_logs.lines(
                    now=container.clock.time(),
                    server_version=container.config.version,
                ),
                now=container.clock.time(),
            )
        except Exception as e:  # noqa: BLE001 - demo seeding must never break a page
            degraded(log, "demo log seeding", e, logging.DEBUG)
    return store


@atexit.register
def _close_open_histories() -> None:
    with _open_lock:
        for hist in _open.values():
            hist.close()
        _open.clear()
    with _logs_lock:
        for store in _logs_open.values():
            store.close()
        _logs_open.clear()
