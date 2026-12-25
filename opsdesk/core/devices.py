"""Devices: one record per real thing on the network (Flask-free), for the interface.

A device is a VPN client, a managed machine, or both: a managed machine whose address is a
client's VPN IP is the same device as that client. This server is a device too. Each device
carries one state, worked out here and nowhere else, so every view agrees:

  managed machines  waiting (no sample yet) · live · warning (a rule is crossed) ·
                    stale (no recent sample) · down (the last check failed)
  VPN-only devices  online · offline · never (no handshake yet) · off (turned off)

Times are timestamps, never "3 min ago": the browser renders those, so a device changes
(and the stream sends it) only when something about it really changed.
"""

import logging
from dataclasses import dataclass
from typing import Any

from opsdesk.container import Container
from opsdesk.core.clients import ONLINE_SECS
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.logging_setup import degraded
from opsdesk.patching_store import is_own_host
from opsdesk.services.clientmeta import DEVICE_TYPES

log = logging.getLogger(__name__)

STALE_MIN = 300  # a managed machine with no sample for this long (or 2 x its unreachable rule) is stale

STATES = {
    "waiting": ("Waiting for first sample", "wait"),
    "live": ("Reporting", "ok"),
    "warning": ("Needs attention", "warn"),
    "stale": ("No recent check-in", "warn"),
    "down": ("Unreachable", "bad"),
    "not_connected": ("Not connected", "idle"),
    "online": ("Online", "ok"),
    "offline": ("Offline", "idle"),
    "never": ("Never connected", "idle"),
    "off": ("Turned off", "idle"),
}


@dataclass(frozen=True)
class DevicesListInput:
    pass


@dataclass(frozen=True)
class DevicesListResult:
    devices: list[dict[str, Any]]
    time: int


@dataclass(frozen=True)
class DeviceGetInput:
    id: str


@dataclass(frozen=True)
class DeviceGetResult:
    device: dict[str, Any]
    time: int


def _state(key: str, since: int = 0, detail: str = "") -> dict[str, Any]:
    label, tone = STATES[key]
    return {"key": key, "label": label, "tone": tone, "since": int(since or 0), "detail": detail}


def _metric(value: float, label: str, tone: str) -> dict[str, Any]:
    return {"value": round(float(value), 1), "label": label, "tone": tone}


def _metrics(payload: dict[str, Any], rules: dict[str, Any]) -> dict[str, Any]:
    """The four headline figures with their tone from this machine's own rules."""
    cpu = float(payload.get("cpu") or 0)
    mem = payload.get("mem") or {}
    mem_pct = float(mem.get("pct") or 0)
    disk = payload.get("disk") or {}
    worst = disk.get("worst") or disk.get("root") or {}
    disk_pct = float(worst.get("pct") or 0)
    load = payload.get("load") or {}
    load1 = float(load.get("one") or 0)
    vcpus = int((payload.get("host") or {}).get("vcpus") or 1)
    if disk_pct >= rules["disk_critical"]:
        disk_tone = "bad"
    elif disk_pct >= rules["disk_warn"]:
        disk_tone = "warn"
    else:
        disk_tone = "ok"
    return {
        "cpu": _metric(cpu, "%s%%" % round(cpu, 1), "warn" if cpu >= rules["cpu"] else "ok"),
        "mem": _metric(mem_pct, "%s%%" % round(mem_pct), "warn" if mem_pct >= rules["mem"] else "ok"),
        "disk": {
            **_metric(disk_pct, "%s%%" % round(disk_pct), disk_tone),
            "mount": str(worst.get("mount") or "/"),
        },
        "load": _metric(load1, "%.2f" % load1, "warn" if load1 >= rules["load_mult"] * vcpus else "ok"),
    }


def _machine_state(container: Container, host: dict[str, Any], now: int) -> tuple[dict, dict | None, dict]:
    """(state, metrics, facts) of a managed machine from its latest stored sample. A live sample
    taken for an open device page is stored too, so this always matches what the page shows."""
    mon = container.monitoring
    latest = mon.store.latest(host["id"])
    rules = mon.rules_for(host)
    if latest is None:
        return _state("waiting", int(host.get("created") or 0)), None, {}
    payload = latest.get("payload") or {}
    facts: dict[str, Any] = {}
    last_good = latest if latest.get("ok", True) else None
    good_payload = payload if last_good else {}
    if not good_payload and latest.get("last_good_ts"):
        facts["last_good"] = int(latest["last_good_ts"])
    info = (good_payload or payload).get("host") or {}
    facts.update(
        {
            "os": str(info.get("os") or info.get("pretty") or ""),
            "vcpus": int(info.get("vcpus") or 0),
            "ram_total": int(info.get("ram_total") or 0),
            "sampled": int(latest["ts"]),
        }
    )
    if not latest.get("ok", True):
        if host.get("transport") == "app" and str(latest.get("error") or "") == "not connected":
            detail = "The PC is off or signed out."
            return _state("not_connected", int(latest.get("ts") or 0), detail), None, facts
        st = _state("down", int(latest.get("down_since") or latest["ts"]), str(latest.get("error") or ""))
        return st, None, facts
    metrics = _metrics(payload, rules)
    stale_after = max(STALE_MIN, 2 * int(rules.get("unreachable_for") or 0))
    if now - int(latest["ts"]) > stale_after:
        return _state("stale", int(latest["ts"])), metrics, facts
    if mon.state_of(host, latest) == "warning":
        bad = [k for k, m in metrics.items() if m["tone"] != "ok"]
        failed = [s.get("name") for s in payload.get("services") or [] if s.get("state") == "failed"]
        why = ", ".join([*bad, *("service %s failed" % n for n in failed if n)])
        return _state("warning", int(latest["ts"]), why), metrics, facts
    return _state("live", 0), metrics, facts


def _updates(container: Container, host: dict[str, Any]) -> dict[str, Any] | None:
    if host.get("transport") == "app":
        try:
            pc = container.patching.store.pc_updates(host["id"])
        except Exception as e:  # noqa: BLE001 - a PC without a record still has a device row
            degraded(log, "update data for %s" % host.get("name"), e)
            return {"checked": 0, "pending": 0, "security": 0, "reboot": False, "ok": False}
        if not pc:
            return {"checked": 0, "pending": 0, "security": 0, "reboot": False, "ok": False}
        rec = pc.get("record") or {}
        waiting = [w for w in rec.get("waiting") or [] if isinstance(w, dict)]
        return {
            "checked": int(rec.get("checked") or pc.get("updated") or 0),
            "ok": bool(rec.get("ok", True)),
            "pending": len(waiting),
            "security": sum(1 for w in waiting if w.get("kind") == "security"),
            "reboot": bool(rec.get("restart")),
        }
    try:
        snap = container.patching.latest(host["id"])
    except Exception as e:  # noqa: BLE001 - a device without update data is still a device
        degraded(log, "update data for %s" % host.get("name"), e)
        return None
    if not snap:
        return {"checked": 0, "pending": 0, "security": 0, "reboot": False, "ok": False}
    payload = snap.get("payload") or {}
    pend = payload.get("pending") or {}
    return {
        "checked": int(snap["ts"]),
        "ok": bool(snap.get("ok", True)),
        "pending": int(pend.get("total") or 0),
        "security": int(pend.get("security") or 0),
        "reboot": bool((payload.get("reboot") or {}).get("required"))
        and not container.patching.restarting(host["id"]),
    }


def _vpn(client: dict[str, Any], hs: int, now: int) -> dict[str, Any]:
    enabled = bool(client.get("enabled", True))
    return {
        "name": str(client.get("name") or ""),
        "ip": str(client.get("ip") or ""),
        "enabled": enabled,
        "online": bool(enabled and hs and now - hs < ONLINE_SECS),
        "handshake": int(hs or 0),
        "endpoint": str(client.get("endpoint") or ""),
    }


def _vpn_state(vpn: dict[str, Any]) -> dict[str, Any]:
    if not vpn["enabled"]:
        return _state("off")
    if vpn["online"]:
        return _state("online", vpn["handshake"])
    if not vpn["handshake"]:
        return _state("never")
    return _state("offline", vpn["handshake"])


def _device_id(name: str) -> str:
    """A client named like a page under /devices gets an id that can't be one (no name holds "~")."""
    return name + "~" if name in ("map", "proxmox") else name


def build_devices(container: Container) -> list[dict[str, Any]]:
    now = int(container.clock.time())
    try:
        snap = container.status.snapshot()
    except Exception as e:  # noqa: BLE001 - managed machines are still listed without VPN data
        degraded(log, "VPN client list for devices", e)
        snap = {"clients": [], "peers": []}
    hs = {p.get("pubkey"): int(p.get("handshake") or 0) for p in snap.get("peers") or []}
    clients = {str(c.get("ip") or ""): c for c in snap.get("clients") or [] if c.get("name")}
    try:
        hosts = container.monitoring.hosts()
    except Exception as e:  # noqa: BLE001 - VPN devices are still listed without machine data
        degraded(log, "managed machines for devices", e)
        hosts = []
    try:
        meta = container.clientmeta.load()
    except Exception as e:  # noqa: BLE001 - icons fall back to the kind
        degraded(log, "client types for devices", e)
        meta = {}

    def vtype(name: str, default: str) -> str:
        t = str((meta.get(name) or {}).get("type") or "")
        return t if t in DEVICE_TYPES and t != "other" else default

    def shown(name: str) -> str:
        """The display name a person gave the VPN client; vpn["name"] stays the key."""
        return str((meta.get(name) or {}).get("display_name") or "")

    out: list[dict[str, Any]] = []
    used: set[str] = set()
    for h in hosts:
        client = clients.get(str(h.get("address") or ""))
        local = is_own_host(h)
        state, metrics, facts = _machine_state(container, h, now)
        if not facts.get("os") and (h.get("kind") == "windows" or h.get("transport") == "app"):
            facts["os"] = "Windows"
        vpn = _vpn(client, hs.get(client.get("pubkey"), 0), now) if client else None
        if client:
            used.add(str(client.get("ip")))
        out.append(
            {
                "id": _device_id(vpn["name"]) if vpn else "host-%s" % h["id"],
                "name": shown((vpn or {}).get("name", ""))
                or str(h.get("name") or (vpn or {}).get("name") or h["id"]),
                "kind": "server",
                "type": "server",
                "managed": True,
                "this_server": local,
                "host_id": h["id"],
                "host_name": h["name"],
                "address": "" if h["id"] == "local" else str(h.get("address") or ""),
                "vpn": vpn,
                "state": state,
                "metrics": metrics,
                "facts": facts,
                "updates": _updates(container, h),
            }
        )
    for ip, c in clients.items():
        if ip in used:
            continue
        vpn = _vpn(c, hs.get(c.get("pubkey"), 0), now)
        out.append(
            {
                "id": _device_id(vpn["name"]),
                "name": shown(vpn["name"]) or vpn["name"],
                "kind": "vpn",
                "type": vtype(vpn["name"], "other"),
                "managed": False,
                "this_server": False,
                "host_id": "",
                "host_name": "",
                "address": vpn["ip"],
                "vpn": vpn,
                "state": _vpn_state(vpn),
                "metrics": None,
                "facts": {},
                "updates": None,
            }
        )
    order = {"bad": 0, "warn": 1, "wait": 2, "ok": 3, "idle": 4}
    out.sort(key=lambda d: (not d["this_server"], order.get(d["state"]["tone"], 5), d["name"].lower()))
    return out


@operation(
    "devices.list",
    mode="read",
    summary="Every device (VPN clients and managed machines, merged) with its one state.",
    input_type=DevicesListInput,
    output_type=DevicesListResult,
)
def list_devices(ctx: OpContext, _inp: DevicesListInput) -> DevicesListResult:
    return DevicesListResult(devices=build_devices(ctx.container), time=int(ctx.container.clock.time()))


@operation(
    "devices.get",
    mode="read",
    summary="One device by id (a VPN client's name, or host-<id> for a machine without one).",
    input_type=DeviceGetInput,
    output_type=DeviceGetResult,
    errors=("not_found",),
)
def get_device(ctx: OpContext, inp: DeviceGetInput) -> DeviceGetResult:
    for d in build_devices(ctx.container):
        if d["id"] == inp.id:
            return DeviceGetResult(device=d, time=int(ctx.container.clock.time()))
    raise CoreError("not_found", "No device called %s." % inp.id, status=404)
