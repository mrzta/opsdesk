"""Attention items: needs-attention findings with server-computed targets and headline (Flask-free).

Turns `insights.report` findings into keyed items for the interface at /app. Findings about a
managed machine or VPN client point to `/app/devices/<device id>`, mapped with the same rule as
`opsdesk.core.devices`; everything else points to the current page that fixes it until that place
is rebuilt. Times are timestamps (the browser renders "3 min ago"), so an item changes — and the
live stream sends it — only when something real changed.
"""

import logging
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from opsdesk.container import Container
from opsdesk.core import insights as core_insights
from opsdesk.core.context import OpContext
from opsdesk.core.registry import operation
from opsdesk.logging_setup import degraded
from opsdesk.services.insights import SEVERITY_RANK

log = logging.getLogger(__name__)

SEVERITY_TONE = {
    "critical": "bad",
    "warning": "warn",
    "info": "idle",
}

SUBJECTS = {
    "wg-down": "WireGuard",
    "dns-stale": "DNS",
    "cert-expiring": "Certificate",
    "cert-self-signed": "Certificate",
    "update-available": "OpsDesk",
    "c2c-adopt": "VPN",
    "link-down": "Exit nodes",
    "home-new": "Home network",
}


@dataclass(frozen=True)
class AttentionListInput:
    pass


@dataclass(frozen=True)
class AttentionListResult:
    items: list[dict[str, Any]]
    headline: dict[str, Any]
    time: int


def _device_lookup(container: Container) -> tuple[dict[str, str], dict[str, str]]:
    """Return (host_id -> device_id, host_id -> host_name) using core/devices.py's exact rule:
    a managed machine whose address matches a VPN client's IP is that client's device; otherwise
    its device id is `host-<id>`."""
    try:
        snap = container.status.snapshot()
    except Exception as e:  # noqa: BLE001 - targets degrade to host-<id> without VPN data
        degraded(log, "VPN clients for attention targets", e)
        snap = {"clients": []}
    client_by_ip = {
        str(c.get("ip") or ""): str(c["name"])
        for c in snap.get("clients") or []
        if c.get("name") and c.get("ip")
    }
    try:
        hosts = container.monitoring.hosts()
    except Exception as e:  # noqa: BLE001 - targets degrade to host-<id> without host list
        degraded(log, "managed machines for attention targets", e)
        hosts = []
    host_device: dict[str, str] = {}
    host_name: dict[str, str] = {}
    for h in hosts:
        hid = str(h.get("id") or "")
        if not hid:
            continue
        addr = str(h.get("address") or "")
        cname = client_by_ip.get(addr) if addr else None
        host_device[hid] = cname if cname else "host-%s" % hid
        host_name[hid] = str(h.get("name") or cname or hid)
    return host_device, host_name


def _device_target(device_id: str, tab: str = "") -> dict[str, str]:
    """A device's page, on the tab (frontend/src/views/device.tsx) where the finding is dealt with."""
    url = "/app/devices/%s" % quote(device_id, safe="")
    if tab == "updates":  # one server's updates are its opened row on Updates
        url = "/app/updates?server=%s" % quote(device_id, safe="")
    elif tab:
        url += "/" + tab
    return {"kind": "device", "id": device_id, "url": url}


def _page_target(url: str) -> dict[str, str]:
    return {"kind": "page", "url": url}


def _subject_and_target(
    finding: dict[str, Any], host_device: dict[str, str], host_name: dict[str, str]
) -> tuple[str, dict[str, str]]:
    fid = str(finding.get("id") or "")
    action = finding.get("action") or {}
    href = str(action.get("href") or "")

    if fid.startswith("patch-"):
        hid = fid.split(":", 1)[0][len("patch-") :]
        dev_id = host_device.get(hid) or ("host-%s" % hid)
        # Unreachable: its page says since when and why. Updates, reboots, stacks: the Updates tab.
        tab = "" if fid.endswith((":unreachable", ":gone")) else "health" if ":drive" in fid else "updates"
        return host_name.get(hid) or hid, _device_target(dev_id, tab)

    if fid.startswith("client-stale:"):
        cname = fid.split(":", 1)[1]
        return cname, _device_target(cname, "vpn")

    if href.startswith("/app/devices/"):
        dev_id = href[len("/app/devices/") :].split("/", 1)[0]
        if dev_id and dev_id not in ("map", "proxmox"):
            return dev_id, _device_target(dev_id)

    if href.startswith("/app/updates/security/"):
        hid = href[len("/app/updates/security/") :].split("/", 1)[0]
        if hid:
            return host_name.get(hid) or "OpsDesk", _page_target(href)

    url = href or "/app"
    return SUBJECTS.get(fid.partition(":")[0], "OpsDesk"), _page_target(url)


def _to_item(
    finding: dict[str, Any],
    host_device: dict[str, str],
    host_name: dict[str, str],
    *,
    dismissed: bool,
) -> dict[str, Any]:
    sev = str(finding.get("severity") or "info")
    if sev not in SEVERITY_TONE:
        sev = "info"
    subject, target = _subject_and_target(finding, host_device, host_name)
    return {
        "id": str(finding["id"]),
        "severity": sev,
        "tone": SEVERITY_TONE[sev],
        "title": str(finding.get("title") or ""),
        "detail": str(finding.get("detail") or ""),
        "subject": subject,
        "since": int(finding.get("since") or 0),
        "target": target,
        "dismissible": bool(finding.get("dismissible")),
        "dismissed": dismissed,
    }


def build_headline(items: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute the Overview health headline from the attention items (server-only)."""
    active = [i for i in items if not i.get("dismissed")]
    active.sort(key=lambda i: (SEVERITY_RANK.get(i["severity"], 9), int(i.get("since") or 0), i["id"]))
    n = len(active)
    if not n:
        return {"tone": "ok", "count": 0, "title": "All good", "detail": ""}
    worst_tone = SEVERITY_TONE.get(active[0]["severity"], "idle")
    title = "1 thing needs you" if n == 1 else "%d things need you" % n
    detail = " · ".join(i["title"] for i in active[:3] if i.get("title"))
    if n > 3:
        detail = "%s · +%d more" % (detail, n - 3)
    return {"tone": worst_tone, "count": n, "title": title, "detail": detail}


def build_attention(container: Container) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Build all attention items (active + dismissed) and their headline, guarded against failure."""
    try:
        report = core_insights.insights_view(container)
    except Exception as e:  # noqa: BLE001 - a broken insights source must never blank the Overview
        degraded(log, "attention findings", e)
        report = dict(core_insights.EMPTY)
    host_device, host_name = _device_lookup(container)
    items: list[dict[str, Any]] = [
        _to_item(f, host_device, host_name, dismissed=False) for f in report.get("findings") or []
    ]
    items.extend(_to_item(f, host_device, host_name, dismissed=True) for f in report.get("dismissed") or [])
    items.sort(
        key=lambda i: (
            bool(i["dismissed"]),
            SEVERITY_RANK.get(i["severity"], 9),
            int(i.get("since") or 0),
            i["id"],
        )
    )
    return items, build_headline(items)


@operation(
    "attention.list",
    mode="read",
    summary="List needs-attention findings (active and dismissed) with fix targets and the health headline.",
    input_type=AttentionListInput,
    output_type=AttentionListResult,
)
def list_attention(ctx: OpContext, _inp: AttentionListInput) -> AttentionListResult:
    items, headline = build_attention(ctx.container)
    return AttentionListResult(items=items, headline=headline, time=int(ctx.container.clock.time()))
