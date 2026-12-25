"""Device detail data for the new device page (/app/devices/<id>/<tab>, Flask-free).

`devices.detail` gathers the per-tab state for one device (identified by the same id rule as
`core/devices.py`: VPN client name, or `host-<id>` for a managed machine without one). Times
travel as timestamps so the browser formats "3 min ago", and secrets never appear in JSON.
"""

import logging
from dataclasses import dataclass
from typing import Any

from opsdesk.connectfrom import endpoint_host, label_for_endpoint
from opsdesk.container import Container
from opsdesk.core import clients as core_clients
from opsdesk.core import mounts as core_mounts
from opsdesk.core import patching as core_patching
from opsdesk.core import server as core_server
from opsdesk.core.attention import _device_lookup
from opsdesk.core.context import OpContext
from opsdesk.core.devices import build_devices
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.core.stores import history_store
from opsdesk.errors import HelperError
from opsdesk.logging_setup import degraded
from opsdesk.services import invites as invitemod
from opsdesk.services import usage as usagemod
from opsdesk.services.clientmeta import DEVICE_TYPES, TYPE_LABELS, expiry_status

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class DeviceDetailInput:
    id: str


@dataclass(frozen=True)
class DeviceDetailResult:
    device: dict[str, Any]
    health: dict[str, Any] | None
    vpn: dict[str, Any] | None
    updates: dict[str, Any] | None
    shares: dict[str, Any] | None
    time: int
    windows_updates: dict[str, Any] | None = None


def _service_row(svc: dict[str, Any]) -> dict[str, Any]:
    st = str(svc.get("state") or "unknown")
    tone = "ok" if st == "active" else ("bad" if st == "failed" else "idle")
    return {
        "name": str(svc.get("name") or ""),
        "state": st,
        "tone": tone,
        "word": st.replace("_", " "),
    }


def _health_detail(container: Container, host_id: str) -> dict[str, Any] | None:
    mon = container.monitoring
    host = mon.host(host_id)
    if not host:
        return None
    latest = mon.store.latest(host_id)
    rules = mon.rules_for(host)
    payload = (latest or {}).get("payload") or {}
    if latest and not latest.get("ok", True):
        # Fall back to the last good sample for services/processes/disks, marked stale by device.state
        last_good = mon.store.latest_ok(host_id) if hasattr(mon.store, "latest_ok") else None
        if last_good and last_good.get("payload"):
            payload = last_good["payload"]
    services = [_service_row(s) for s in payload.get("services") or [] if isinstance(s, dict)]
    processes = [
        {
            "name": str(p.get("name") or ""),
            "cpu": round(float(p.get("cpu") or 0), 1),
            "mem": int(p.get("mem") or 0),
            **({"app": str(p["app"])} if p.get("app") else {}),
        }
        for p in (payload.get("processes") or [])[:8]
        if isinstance(p, dict)
    ]
    alerts: list[dict[str, Any]] = []
    for key, st in mon.store.alert_state(host_id).items():
        if not st.get("active"):
            continue
        wait = {
            "cpu": rules["cpu_for"],
            "mem": rules["mem_for"],
            "load": rules["load_for"],
            "unreachable": rules["unreachable_for"],
        }.get(key, 0)
        alerts.append(
            {
                "key": str(key),
                "title": mon._title(host, key),
                "acked": bool(st.get("acked")),
                "acked_by": str(st.get("acked_by") or ""),
                "opened_at": int(st.get("opened_at") or 0),
                "pending": not bool(st.get("last_sent")) and not bool(st.get("acked")),
                "wait_secs": int(wait or 0),
            }
        )
    disk = payload.get("disk") or {}
    mounts = [
        {
            "mount": str(m.get("mount") or "/"),
            "device": str(m.get("device") or ""),
            "used": int(m.get("used") or 0),
            "total": int(m.get("total") or 0),
            "pct": round(float(m.get("pct") or 0), 1),
        }
        for m in (disk.get("mounts") or ([disk["root"]] if disk.get("root") else []))
        if isinstance(m, dict)
    ]
    load = payload.get("load") or {}
    mem = payload.get("mem") or {}
    checked = container.patching.latest(host_id) or {}
    return {
        "drives": (checked.get("payload") or {}).get("drives"),
        "drives_at": int((checked.get("payload") or {}).get("collected_at") or 0),
        "sampled": int((latest or {}).get("ts") or 0),
        "ok": bool(latest and latest.get("ok", True)),
        "services": services,
        "processes": processes,
        "alerts": alerts,
        "disks": mounts,
        "load": {
            "one": round(float(load.get("one") or 0), 2),
            "five": round(float(load.get("five") or 0), 2),
            "fifteen": round(float(load.get("fifteen") or 0), 2),
        },
        "mem": {
            "used": int(mem.get("used") or 0),
            "total": int(mem.get("total") or 0),
            "pct": round(float(mem.get("pct") or 0), 1),
        },
        "protection": payload.get("vpn"),
    }


def _vpn_detail(container: Container, name: str) -> dict[str, Any] | None:
    """Non-secret VPN client state for the VPN and QR code tab (never private keys or invite tokens)."""
    now = int(container.clock.time())
    snap = container.status.snapshot()
    clients = snap.get("clients") or []
    client = next((c for c in clients if c.get("name") == name), None)
    if not client:
        return None
    peers = {p.get("pubkey"): p for p in snap.get("peers") or []}
    peer = peers.get(client.get("pubkey")) or {}
    raw_ep = str(peer.get("endpoint") or "")
    endpoint = "" if raw_ep in ("", "(none)") else raw_ep
    all_eps = [
        str(p.get("endpoint") or "")
        for p in snap.get("peers") or []
        if p.get("endpoint") not in ("", "(none)")
    ]
    ep_host = endpoint_host(endpoint)
    places = container.clientmeta.load_places()
    saved_place = str(places.get(ep_host) or "") if ep_host else ""
    place_label = saved_place or (label_for_endpoint(endpoint, all_eps) if endpoint else "")

    meta_all = container.clientmeta.load()
    entry = meta_all.get(name) or {}
    tunnels = container.clientmeta.tunnels_for(clients, backfill_tunnels=False)
    t_info = tunnels.get(name) or {}
    tunnel = str(t_info.get("tunnel") or entry.get("tunnel") or "full")
    tunnel_guessed = str(t_info.get("source") or entry.get("source") or "guessed") == "guessed"
    exp = expiry_status(entry, now)

    lan_global, lan_access = False, False
    lan_exists, on_lan = True, False
    mine: dict[str, Any] | None = None
    managed = core_clients.managed_host(container, name) is not None
    try:
        st = core_clients.net_status(container)
        lan_global = bool(st.get("lan_access"))
        lan_exists, on_lan = core_server.has_lan(st), core_server.on_lan(st, endpoint)
        mine = next((s for s in st.get("split_clients") or [] if s.get("name") == name), None)
        lan_access = bool(mine.get("has_lan")) if mine else False
    except Exception as e:  # noqa: BLE001 - network status failure must not hide VPN details
        degraded(log, "LAN access status for %s" % name, e)

    dns_info = core_clients.dns_info_for(container, name)
    dns_counts = core_clients.dns_client_counts(container, str(client.get("ip") or ""))

    bounds = usagemod.month_bounds(now)
    month_rx, month_tx = 0, 0
    try:
        got = history_store(container).traffic_between(bounds["start"], bounds["end"], client=name)
        month_rx, month_tx = got.get(name, (0, 0))
    except Exception as e:  # noqa: BLE001 - history failure must not hide VPN details
        degraded(log, "monthly traffic for %s" % name, e)
    cap_bytes = int(entry.get("monthly_cap_bytes") or 0)
    cap_gib = ""
    if cap_bytes > 0:
        gib = cap_bytes / usagemod.GIB
        cap_gib = str(int(gib)) if gib == int(gib) else ("%.2f" % gib).rstrip("0").rstrip(".")

    inv_rec = container.invites.for_client(name)
    invite: dict[str, Any] | None = None
    if inv_rec:
        inv_state = invitemod.state(inv_rec, now)
        invite = {
            "state": inv_state,
            "active": inv_state == "active",
            "created": int(inv_rec.get("created") or 0),
            "expires": int(inv_rec.get("expires") or 0),
            "used_at": int(inv_rec.get("used_at") or 0),
            "used_ip": str(inv_rec.get("used_ip") or ""),
        }

    profile_available = False  # false for a PC that made its own key: no QR code or .conf here
    try:
        conf = container.helper("conf", name)
        text = conf.decode() if isinstance(conf, bytes) else str(conf)
        profile_available = "PrivateKey" in text
    except (HelperError, ValueError, TypeError) as e:
        degraded(log, "VPN profile of %s" % name, e)

    return {
        "name": name,
        "profile_available": profile_available,
        "display_name": str(entry.get("display_name") or ""),
        "ip": str(client.get("ip") or ""),
        "ip6": str(client.get("ip6") or ""),
        "enabled": bool(client.get("enabled", True)),
        "created": int(client.get("created") or 0),
        "handshake": int(peer.get("handshake") or 0),
        "rx": int(peer.get("rx") or 0),
        "tx": int(peer.get("tx") or 0),
        "endpoint": endpoint,
        "endpoint_host": ep_host,
        "place": saved_place,
        "place_label": place_label,
        "tunnel": tunnel,
        "tunnel_guessed": tunnel_guessed,
        "device_type": str(entry.get("type") or "other"),
        "device_types": [{"key": k, "label": TYPE_LABELS[k]} for k in DEVICE_TYPES],
        "note": str(entry.get("note") or ""),
        "owner": str(entry.get("owner") or ""),
        "expiry": {
            "state": str(exp["state"]),
            "expires_at": int(exp.get("expires_at") or 0),
            "expired_at": int(exp.get("expired_at") or 0),
            "label": str(exp.get("label") or ""),
        },
        "lan_global": lan_global,
        "lan_access": lan_access,
        "lan_exists": lan_exists,
        "on_lan": on_lan,
        "can_set_lan": (mine is not None or managed) and lan_global,
        "managed": managed,
        "dns": {
            "state": str(dns_info.get("dns_state") or ""),
            "label": str(dns_info.get("dns_label") or ""),
            "servers": list(dns_info.get("dns_servers") or []),
            "queries": int(dns_counts.get("queries") or 0),
            "blocked": int(dns_counts.get("blocked") or 0),
        },
        "usage": {
            "month_label": str(bounds["label"]),
            "month_rx": int(month_rx),
            "month_tx": int(month_tx),
            "month_total": int(month_rx) + int(month_tx),
            "cap_bytes": cap_bytes,
            "cap_gib": cap_gib,
        },
        "invite": invite,
    }


def _updates_detail(container: Container, host_id: str) -> dict[str, Any] | None:
    """Patching, containers, snapshots and Proxmox data for one managed device (DB/cached only)."""
    svc = container.patching
    svc.ensure_local()
    host = svc.store.get_host(host_id)
    if not host:
        return None
    hv = core_patching.host_view(container, host)
    snap = hv.get("snap") or {}
    payload = hv.get("payload") or {}
    pend = hv.get("pending") or {}
    reb = hv.get("reboot") or {}
    hinfo = hv.get("hostinfo") or {}
    ctx = hv.get("ctx") or {}
    hm = payload.get("handmade") or {}
    hm_files = list(hm.get("files") or [])
    comp = hv.get("compliance") or {}
    pv = hv.get("pve") or {}
    link = pv.get("link")
    pve_host = pv.get("pve_host")

    return {
        "host": {
            "id": str(host["id"]),
            "name": str(host["name"]),
            "kind": str(host.get("kind") or ""),
            "address": str(host.get("address") or ""),
            "ssh_user": str(host.get("ssh_user") or ""),
            "wave": str(host.get("wave") or "main"),
            "policy_id": str(host.get("policy_id") or ""),
            "updates_owner": str(host.get("updates_owner") or ""),
        },
        "checked": int(snap.get("ts") or 0),
        "ok": bool(snap and snap.get("ok", True)),
        "error": str(snap.get("error") or ""),
        "stale": bool(hv.get("stale")),
        "hostinfo": {
            "os": str(hinfo.get("os") or ""),
            "os_version": str(hinfo.get("os_version") or ""),
            "kernel_running": str(hinfo.get("kernel_running") or ""),
            "kernel_installed_newest": str(hinfo.get("kernel_installed_newest") or ""),
            "booted_at": int(hinfo.get("booted_at") or 0),
            "python": {k: str((hv.get("python") or {}).get(k) or "") for k in ("system", "latest")},
        },
        "debt": ctx.get("debt"),
        "compliance": {
            "status": str(comp.get("status") or ""),
            "why": str(comp.get("why") or ""),
            "sla_days": comp.get("sla_days"),
            "last_applied": int(comp.get("last_applied") or 0),
            "last_source": str(comp.get("last_source") or ""),
        },
        "pending": {
            "total": int(pend.get("total") or 0),
            "security": int(pend.get("security") or 0),
            "packages": list(ctx.get("packages") or []),
            "removals": list(pend.get("removals") or []),
            "careful": list(ctx.get("careful") or []),
        },
        "reboot": {
            "required": bool(reb.get("required")),
            "since": int(reb.get("since") or 0),
            "packages": list(reb.get("packages") or []),
        },
        "reboot_watch": hv.get("reboot_watch"),
        "policy": dict(hv.get("policy") or {}),
        "all_policies": [
            {"id": str(p["id"]), "name": str(p["name"]), "is_default": bool(p.get("is_default"))}
            for p in hv.get("all_policies") or []
        ],
        "next_run": int(hv.get("next_run") or 0),
        "last_auto": dict(hv.get("last_auto") or {}),
        "engine_excluded": list(hv.get("engine_excluded") or []),
        "handmade": {
            "present": bool(hm.get("present")),
            "files": hm_files,
            "os": any("apt.conf.d" in f for f in hm_files),
            "docker": any("docker-update" in f for f in hm_files),
        },
        "stacks": [
            {
                "path": str(s.get("path") or ""),
                "name": str(s.get("path") or "").rstrip("/").rsplit("/", 1)[-1] or "stack",
                "updates": str(s.get("updates") or "off"),
                "newer": bool(s.get("newer")),
                "locked": str(s.get("locked") or ""),
                "protected": bool(s.get("protected")),
                "images": [
                    {
                        "name": str(i.get("name") or ""),
                        "update_available": bool(i.get("update_available")),
                        "checked_at": int(i.get("checked_at") or 0),
                    }
                    for i in s.get("images") or []
                ],
            }
            for s in hv.get("stacks") or []
        ],
        "holds": [
            {"name": str(h.get("name") or ""), "permanent": bool(h.get("permanent"))}
            for h in payload.get("holds") or []
            if isinstance(h, dict)
        ],
        "runs": [
            {
                "id": int(r.get("id") or 0),
                "ts": int(r.get("ts") or 0),
                "kind": str(r.get("kind") or ""),
                "action": str(r.get("action") or ""),
                "result": str(r.get("result") or ""),
                "duration_secs": int(r.get("duration_secs") or 0),
                "summary": str(r.get("summary") or ""),
                "log_excerpt": str(r.get("log_excerpt") or ""),
            }
            for r in (hv.get("runs") or [])[:15]
        ],
        "freeze": hv.get("freeze"),
        "pve": {
            "link": (
                {
                    "pve_host_id": str(link.get("pve_host_id") or ""),
                    "pve_host_name": str((pve_host or {}).get("name") or ""),
                    "node": str(link.get("node") or ""),
                    "kind": str(link.get("kind") or ""),
                    "vmid": int(link.get("vmid") or 0),
                    "guest_name": str(link.get("guest_name") or ""),
                    "confirmed": bool(link.get("confirmed")),
                    "how": str(link.get("how") or ""),
                    "snapshot_on": bool(link.get("snapshot_on")),
                    "vmstate": bool(link.get("vmstate")),
                    "soak_days": int(link.get("soak_days") or 3),
                }
                if link
                else None
            ),
            # a rented server (its own public address) can't be a guest on a Proxmox here
            "choices": []
            if (payload.get("security") or {}).get("public_address")
            else list(pv.get("choices") or []),
            "will_snapshot": bool(pv.get("will_snapshot")),
            "reason": str(pv.get("reason") or ""),
            "snaps": [
                {
                    "id": int(s.get("id") or 0),
                    "name": str(s.get("name") or ""),
                    "created": int(s.get("created") or 0),
                    "expires": int(s.get("expires") or 0),
                    "state": str(s.get("state") or ""),
                    "vmstate": bool(s.get("vmstate")),
                    "detail": str(s.get("detail") or ""),
                }
                for s in pv.get("snaps") or []
            ],
        },
    }


def _windows_updates_detail(container: Container, host_id: str) -> dict[str, Any] | None:
    """The Windows PC's overview row plus its stored recent history for its own page."""
    svc = container.patching
    svc.ensure_local()
    host = svc.store.get_host(host_id)
    if not host:
        return None
    from opsdesk.core.patch_overview import _tray_version
    from opsdesk.services.patch_overview_host import build_server

    now = int(container.clock.time())
    row = build_server(svc, host, now, _tray_version(container), svc.freezes.upcoming())
    pc = svc.store.pc_updates(host_id) or {}
    record = pc.get("record") or {}
    row["recent"] = list(record.get("recent") or [])
    return row


def _shares_detail(container: Container, host_id: str) -> dict[str, Any]:
    """Folders this managed machine shares or mounts, plus managed hosts for adding a mount."""
    core_mounts.seed_demo(container)
    hosts = core_mounts._hosts(container)
    by_id = {h["id"]: h for h in hosts}
    host_dev, _ = _device_lookup(container)
    rows = []
    for m in core_mounts.mount_store(container).list():
        if m.get("source_host_id") != host_id and m.get("dest_host_id") != host_id:
            continue
        src_id = str(m.get("source_host_id") or "")
        dst_id = str(m.get("dest_host_id") or "")
        src_h = by_id.get(src_id) or {}
        dst_h = by_id.get(dst_id) or {}
        src_meta = m.get("source_meta") or {}
        dst_meta = m.get("dest_meta") or {}
        rows.append(
            {
                "id": str(m["id"]),
                "role": "shares" if src_id == host_id else "mounts",
                "source_host_id": src_id,
                "source_name": str(src_h.get("name") or src_id),
                "source_device_id": host_dev.get(src_id, "host-%s" % src_id) if src_id else "",
                "source_path": str(m.get("source_path") or ""),
                "dest_host_id": dst_id,
                "dest_name": str(dst_h.get("name") or dst_id),
                "dest_device_id": host_dev.get(dst_id, "host-%s" % dst_id) if dst_id else "",
                "dest_path": str(m.get("dest_path") or ""),
                "protocol": str(m.get("protocol") or "nfs"),
                "access": str(m.get("access") or "ro"),
                "owner_user": str(m.get("owner_user") or ""),
                "owner_uid": m.get("owner_uid"),
                "owner_gid": m.get("owner_gid"),
                "permanent": bool(m.get("permanent")),
                "boot_only_vpn": bool(m.get("boot_only_vpn")),
                "state": str(m.get("state") or "unknown"),
                "state_detail": str(m.get("state_detail") or ""),
                "created": int(m.get("created") or 0),
                "checked_at": int(m.get("checked_at") or 0),
                "fstab": str(dst_meta.get("fstab") or ""),
                "source_lines": list(src_meta.get("lines") or []),
                "source_steps": list(src_meta.get("steps") or []),
                "dest_steps": list(dst_meta.get("steps") or []),
                "has_firewall": bool(src_meta.get("firewall") or src_meta.get("firewall_tag")),
            }
        )
    return {
        "mounts": rows,
        "hosts": [
            {
                "id": str(h["id"]),
                "name": str(h.get("name") or h["id"]),
                "kind": str(h.get("kind") or ""),
                "address": str(h.get("address") or ""),
                "device_id": host_dev.get(str(h["id"]), "host-%s" % h["id"]),
            }
            for h in hosts
        ],
    }


def build_device_detail(container: Container, device_id: str) -> DeviceDetailResult:
    device = next((d for d in build_devices(container) if d["id"] == device_id), None)
    if device is None:
        raise CoreError("not_found", "No device called %s." % device_id, status=404)
    health: dict[str, Any] | None = None
    updates: dict[str, Any] | None = None
    windows_updates: dict[str, Any] | None = None
    shares: dict[str, Any] | None = None
    if device["managed"]:
        try:
            health = _health_detail(container, device["host_id"])
        except Exception as e:  # noqa: BLE001 - health failure must not hide the device
            degraded(log, "device health detail for %s" % device_id, e)
        app_pc = (container.patching.store.get_host(device["host_id"]) or {}).get("transport") == "app"
        if not app_pc:
            try:
                updates = _updates_detail(container, device["host_id"])
            except Exception as e:  # noqa: BLE001 - updates detail failure must not hide the device
                degraded(log, "device updates detail for %s" % device_id, e)
            try:
                shares = _shares_detail(container, device["host_id"])
            except Exception as e:  # noqa: BLE001 - shares detail failure must not hide the device
                degraded(log, "device shares detail for %s" % device_id, e)
        else:
            try:
                windows_updates = _windows_updates_detail(container, device["host_id"])
            except Exception as e:  # noqa: BLE001 - Windows updates detail failure must not hide the device
                degraded(log, "device Windows updates detail for %s" % device_id, e)
    vpn: dict[str, Any] | None = None
    if device.get("vpn"):
        try:
            vpn = _vpn_detail(container, str(device["vpn"]["name"]))
        except Exception as e:  # noqa: BLE001 - VPN detail failure must not hide the device
            degraded(log, "device VPN detail for %s" % device_id, e)
    return DeviceDetailResult(
        device=device,
        health=health,
        vpn=vpn,
        updates=updates,
        shares=shares,
        time=int(container.clock.time()),
        windows_updates=windows_updates,
    )


@operation(
    "devices.detail",
    mode="read",
    summary="Read the full per-tab detail for one device (health, VPN, updates and shares, without secrets).",
    input_type=DeviceDetailInput,
    output_type=DeviceDetailResult,
    errors=("not_found",),
)
def device_detail(ctx: OpContext, inp: DeviceDetailInput) -> DeviceDetailResult:
    return build_device_detail(ctx.container, inp.id)
