"""What the Windows and Android apps show (Flask-free): version, health, devices by name and exit nodes.
No addresses, keys or configs. This is the only read operation allowed to Bearer app tokens."""

import logging
from dataclasses import dataclass
from typing import Any

from opsdesk.container import Container
from opsdesk.core.clients import client_list_rows
from opsdesk.core.context import OpContext
from opsdesk.core.health import HealthInput
from opsdesk.core.links import LinksInput
from opsdesk.core.registry import execute, operation
from opsdesk.core.vpn_providers import direct_exits, direct_nodes
from opsdesk.logging_setup import degraded
from opsdesk.services.cache import cached

log = logging.getLogger(__name__)


def current_app_status(
    container: Container,
    app_token: dict[str, Any] | None = None,
    caller_ip: str = "-",
) -> dict[str, Any]:
    """Shared status stays cached; only `me` is caller- and device-specific."""
    shared = cached("app_status:%d" % id(container), lambda: build_shared_app_status(container), ttl=4)
    payload = dict(shared)
    payload["me"] = build_me(container, app_token, caller_ip)
    tray = payload.get("tray")
    if tray is not None:
        payload["tray"] = dict(tray)
    return payload


def build_me(
    container: Container,
    app_token: dict[str, Any] | None,
    caller_ip: str,
) -> dict[str, Any]:
    scope = str((app_token or {}).get("scope") or "")
    device = str((app_token or {}).get("device") or "")
    me: dict[str, Any] = {
        "device": "",
        "exit": "",
        "choices": [],
        "direct": [],  # those of the choices the device can connect to by itself
        "can_set_exit": False,
        "scope": scope,
    }
    if scope not in ("exit", "manage") or not device:
        return me
    try:
        client = container.status.find_client(device)
    except Exception as e:  # noqa: BLE001 - status failure means no caller/device relationship is known
        degraded(log, "companion app status (VPN status)", e)
        client = None
    if not client or str(client.get("ip") or "") != str(caller_ip or "-"):
        return me

    me["device"] = device
    try:
        lk = execute("links.list", OpContext(container, actor="app"), LinksInput())
        direct = direct_nodes(container)
        choices = [
            str(n.get("name") or "")
            for n in (lk.nodes or [])
            if n.get("exit") and (n.get("name") in direct or not int(n.get("lost") or 0))
        ]
        me["direct"] = [n for n in choices if n in direct]
        # Only what this server does for it: a device knows its own connections best.
        if device not in direct_exits(container):
            me["exit"] = str((lk.exits or {}).get(device) or "")
        me["can_set_exit"] = scope == "exit" or bool(container.accounts.totp_enabled())
    except Exception as e:  # noqa: BLE001 - unknown exit state stays safely unusable
        degraded(log, "app.status me exits", e)
        choices = []
    me["choices"] = choices
    return me


def build_shared_app_status(container: Container) -> dict[str, Any]:
    """Filtered, read-only status payload shared by `app.status` and the token SSE stream."""
    ctx = OpContext(container, actor="app")
    # What could not be read. An app must show "unknown" for these: an empty list is not good news.
    missing: list[str] = []

    # 1. Overall health
    try:
        h = execute("health.status", ctx, HealthInput())
        # When the state is unknown the detail is an error's own text: that stays in OpsDesk's log.
        known = h.state != "unknown"
        health = {"state": str(h.state), "label": str(h.label), "detail": str(h.detail) if known else ""}
        if not known:
            missing.append("health")
    except Exception as e:  # noqa: BLE001 - degrade gracefully
        degraded(log, "app.status health", e)
        health = {"state": "unknown", "label": "Status unknown", "detail": ""}
        missing.append("health")

    # 2. Devices: name and state only
    devices: list[dict[str, Any]] = []
    try:
        for d in client_list_rows(container, with_spark=False):
            on = bool(d["online"])
            devices.append(
                {
                    "id": str(d["name"]),
                    "name": str(d["display"] or d["name"]),
                    "online": on,
                    "state": str(d["state"]),
                    "tone": "ok" if on else "idle",
                    "label": str(d["state_text"]),
                    "managed": False,
                }
            )
    except Exception as e:  # noqa: BLE001
        degraded(log, "app.status devices", e)
        devices = []
        missing.append("devices")

    # 3. Exit nodes: active mapping and node availability only (no subnets/IPs)
    exits: dict[str, Any] = {"nodes": [], "devices": {}}
    try:
        lk = execute("links.list", ctx, LinksInput())
        exits = {
            "nodes": [
                {
                    "name": str(n.get("name") or ""),
                    "exit": bool(n.get("exit")),
                    "lost": int(n.get("lost") or 0),
                }
                for n in (lk.nodes or [])
            ],
            "devices": {str(k): str(v) for k, v in (lk.exits or {}).items()},
        }
    except Exception as e:  # noqa: BLE001
        degraded(log, "app.status exits", e)
        missing.append("exits")

    payload: dict[str, Any] = {
        "version": str(container.config.version),
        "server_name": str(container.config.server_name),
        "health": health,
        "alerts": [],  # apps before 4.0 expect it
        "devices": devices,
        "exits": exits,
        "missing": missing,
    }
    try:
        last_check = container.updates.load_settings().get("last_check")
        tray = (last_check or {}).get("tray") if isinstance(last_check, dict) else None
        if isinstance(tray, dict) and str(tray.get("version") or "") and str(tray.get("url") or ""):
            payload["tray"] = {"version": str(tray["version"]), "url": str(tray["url"])}
    except Exception as e:  # noqa: BLE001 - release metadata is best-effort and never blocks status
        degraded(log, "app.status tray", e)
    return payload


@dataclass(frozen=True)
class AppStatusInput:
    newest_app: bool = False  # ask for the newest Windows app now (at most twice a minute)


@dataclass(frozen=True)
class AppStatusResult:
    version: str
    server_name: str
    health: dict[str, Any]
    alerts: list[dict[str, Any]]
    devices: list[dict[str, Any]]
    exits: dict[str, Any]
    missing: list[str]
    me: dict[str, Any]
    tray: dict[str, Any] | None = None
    tray_error: str = ""


@operation(
    "app.status",
    mode="read",
    summary="Read health, device online state and exit nodes for the Windows and Android apps.",
    input_type=AppStatusInput,
    output_type=AppStatusResult,
)
def app_status(ctx: OpContext, inp: AppStatusInput) -> dict[str, Any]:
    payload = current_app_status(ctx.container, ctx.app_token, ctx.ip)
    if inp.newest_app:
        tray, error = ctx.container.updates.refresh_app(30)
        payload.pop("tray", None)
        payload |= {"tray": tray} if tray else {}
        payload |= {"tray_error": error} if error else {}
    return payload
