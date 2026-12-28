"""Who may use /api/agent/*: the one small gate the token-scope work plugs into.

`manage_device(request)` answers the device name for a manage-scoped token that comes from that
device's own VPN address, and None for anything else. This stand-in reads the scope/device fields
from app-tokens.json when the token-scope work stores them; the scope work replaces this body.
"""

import json
import logging

from flask import g

from opsdesk.logging_setup import degraded

log = logging.getLogger(__name__)
CHECKED = "opsdesk.manage_device"


def _token_row(container, token_hash: str) -> dict | None:
    if not token_hash:
        return None
    path = container.config.path("app-tokens.json")
    try:
        with open(path) as f:
            rows = json.load(f)
    except OSError, ValueError:
        return None
    if not isinstance(rows, list):
        return None
    for row in rows:
        if isinstance(row, dict) and str(row.get("hash") or "") == token_hash:
            return row
    return None


def _token_device(container, token_hash: str) -> str | None:
    """The device a live manage token belongs to, wherever it comes from."""
    # "manage" stops working when two-factor sign-in is turned off.
    try:
        if not container.accounts.totp_enabled():
            return None
    except Exception as e:  # noqa: BLE001 - unknown two-factor state: refuse, and say why in the log
        degraded(log, "manage token check (two-factor state)", e)
        return None
    row = _token_row(container, str(token_hash or ""))
    if row is None or str(row.get("scope") or "") != "manage":
        return None
    device = str(row.get("device") or "").strip()
    if not device:
        return None
    now = int(container.clock.time())
    return device if int(row.get("expires") or 0) > now else None


def device_for_hash(container, token_hash: str, ip: str) -> str | None:
    """The device name if this token is a live manage token for this address, else None."""
    device = _token_device(container, token_hash)
    if not device:
        return None
    try:
        snap = container.status.snapshot()
    except Exception as e:  # noqa: BLE001 - no VPN status: the address cannot be matched, refuse
        degraded(log, "manage token check (VPN status)", e)
        return None
    for client in snap.get("clients") or []:
        if str(client.get("name") or "") == device and str(client.get("ip") or "") == str(ip or ""):
            return device
    return None


def manage_device(request) -> str | None:
    """The device name for a manage token from its own VPN address, or None."""
    info = getattr(g, "app_token", None)
    if not info:
        return None
    # Worked out once per request, and kept with the request itself: never an answer about another one.
    if CHECKED in request.environ:
        return request.environ[CHECKED]
    from opsdesk.web.ctx import container

    if request.endpoint == "agent.vpn_confirm":
        # It comes from the spare address of the key being tried. The helper, which gave that address
        # out, refuses the confirmation from any other.
        device = _token_device(container(), str(info.get("hash") or ""))
    else:
        device = device_for_hash(container(), str(info.get("hash") or ""), request.remote_addr or "")
    request.environ[CHECKED] = device
    return device
