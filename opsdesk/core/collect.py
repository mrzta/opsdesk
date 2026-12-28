"""The minute collector (docker/jobs.sh): traffic history, devices whose time is up, and exit nodes that
stopped answering (Flask-free)."""

import logging
from collections.abc import Callable
from typing import Any

from opsdesk.container import Container
from opsdesk.core import logs, sealing, vpn_providers
from opsdesk.core.context import OpContext
from opsdesk.core.stores import history_store
from opsdesk.errors import HelperError
from opsdesk.logging_setup import degraded

log = logging.getLogger(__name__)


def expire_due_clients(container: Container, now: int, snap: dict[str, Any]) -> list[str]:
    """Switch off clients whose expiry has passed, once each.

    The due list comes from clientmeta only (no helper reads); the helper's `off` is called
    only for clients still enabled, so an already-disabled client is simply marked expired."""
    c = container
    entries = c.clientmeta.load()
    due = [
        name
        for name, entry in entries.items()
        if int(entry.get("expires_at") or 0)
        and int(entry["expires_at"]) <= int(now)
        and not entry.get("expired_at")
    ]
    if not due:
        return []
    enabled = {cl["name"]: bool(cl.get("enabled")) for cl in snap.get("clients", [])}
    expired = []
    for name in due:
        if enabled.get(name):
            try:
                c.helper("off", name)
            except HelperError as e:
                degraded(log, "client expiry", e)
                continue
        try:
            c.invites.revoke_client(name)  # or the link hands out a profile that cannot connect
        except OSError as e:
            degraded(log, "client expiry", e)
            continue  # not marked expired yet: tried again next time
        c.clientmeta.mark_expired(name, now)
        c.actionlog.record(
            "expire",
            user="opsdesk",
            ip="-",
            name=name,
            result="ok",
            expires=entries[name].get("expires_at", 0),
        )
        try:
            history_store(c).add_event(now, "client_expired", name, "Expired and disabled automatically")
        except Exception as e:  # noqa: BLE001 - history must not break the collector
            degraded(log, "client expiry event", e)
        expired.append(name)
    if expired:
        c.status.drop()  # the disabled clients show on the next read
        c.helper_client.invalidate()
    return expired


def collect(ctx: OpContext) -> dict[str, Any]:
    """One run. A part that fails is logged and never stops the rest."""
    c = ctx.container
    snap = c.status.snapshot()
    now = int(c.clock.time())
    try:
        since = c.helper_client.json("status").get("since")
    except HelperError, ValueError, AttributeError:
        since = None
    events = history_store(c).collect(snap, since=since, now=now)
    expired = expire_due_clients(c, now, snap)
    steps: tuple[tuple[str, Callable[[], object]], ...] = (
        ("system log ingest", lambda: logs.ingest_system_log(c, now)),
        ("the newest Windows app", lambda: c.updates.refresh_app(3600)),
        ("daily update check", c.updates.daily_check),
        ("saved credentials", lambda: sealing.seal_all(c)),
        ("public VPN", lambda: vpn_providers.renew_lost(c, now)),
    )
    for what, step in steps:
        try:
            step()
        except Exception as e:  # noqa: BLE001 - must never break collection
            degraded(log, what, e)
    return {"events": events, "expired": expired}
