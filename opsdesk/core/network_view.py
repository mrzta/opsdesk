"""Network: the state of the VPN server, DNS, LAN access and service checks (Flask-free).

One record for all four parts (`network.summary`, and the stream's `network` event) and one
record per service check (`network.services`, `service` events), for the interface at /app.
Every part carries one state, worked out here and nowhere else, so the header pill, the Network
summary and each part's page agree:

  vpn       up · partial (running, but a peer or the port is wrong) · down · unknown
  dns       answering · paused · stale (some devices use other DNS) · stopped · not_answering ·
            off (not set up) · unknown
  lan       on · off · unknown
  services  ok · slow · down · waiting · none

Times are timestamps (the browser renders "3 min ago"), so a record changes, and the stream
sends it, only when something real changed. Every source is guarded: one failing helper call
degrades its own part and is logged once, it never blanks the page.
"""

import logging
from dataclasses import dataclass
from typing import Any

from opsdesk.container import Container
from opsdesk.core import clients as core_clients
from opsdesk.core import dns as core_dns
from opsdesk.core import server as core_server
from opsdesk.core.clients import ONLINE_SECS
from opsdesk.core.context import OpContext
from opsdesk.core.registry import operation
from opsdesk.formatting import guard, plural
from opsdesk.service_checks_store import SLOW_MS
from opsdesk.services.service_checks import KIND_LABELS

log = logging.getLogger(__name__)

STATES = {
    "vpn": {
        "up": ("Running", "ok"),
        "partial": ("Needs a look", "warn"),
        "down": ("Down", "bad"),
        "unknown": ("Can't tell", "warn"),
    },
    "dns": {
        "answering": ("Answering", "ok"),
        "paused": ("Blocking paused", "warn"),
        "stale": ("Devices use other DNS", "warn"),
        "stopped": ("Stopped", "bad"),
        "not_answering": ("Not answering", "bad"),
        "off": ("Not set up", "idle"),
        "unknown": ("Can't tell", "warn"),
    },
    "lan": {
        "on": ("On", "ok"),
        "off": ("Off", "idle"),
        "none": ("None here", "idle"),
        "unknown": ("Can't tell", "warn"),
    },
    "services": {
        "ok": ("All up", "ok"),
        "slow": ("Slow", "warn"),
        "down": ("Down", "bad"),
        "waiting": ("Waiting for results", "wait"),
        "none": ("None yet", "idle"),
    },
    "service": {
        "up": ("Up", "ok"),
        "slow": ("Slow", "warn"),
        "down": ("Down", "bad"),
        "never": ("No result yet", "wait"),
        "paused": ("Paused", "idle"),
    },
}


def _state(part: str, key: str, since: int = 0, detail: str = "") -> dict[str, Any]:
    label, tone = STATES[part][key]
    return {"key": key, "label": label, "tone": tone, "since": int(since or 0), "detail": detail}


# ---------------------------------------------------------------- VPN server
def _vpn_state(st: dict[str, Any]) -> dict[str, Any]:
    if st.get("error"):
        return _state("vpn", "unknown", 0, str(st["error"]))
    if st.get("interface") != "up":
        return _state("vpn", "down", 0, "The WireGuard interface is not present: no device can connect.")
    problems: list[str] = []
    port, want = st.get("port"), st.get("configured_port")
    if want and port and int(port) != int(want):
        problems.append("listening on port %s, expected %s" % (port, want))
    loaded, expected = st.get("peer_count"), st.get("expected_peers")
    if expected is not None and loaded is not None and int(loaded) < int(expected):
        problems.append("only %d of %d enabled devices are loaded" % (int(loaded), int(expected)))
    if problems:
        return _state("vpn", "partial", int(st.get("since") or 0), "; ".join(problems))
    return _state("vpn", "up", int(st.get("since") or 0))


def build_vpn(container: Container) -> dict[str, Any]:
    now = int(container.clock.time())
    st: dict[str, Any] = guard(log, "WireGuard status", lambda: core_server.server_status(container), {})
    if not st:
        st = {"error": "The root helper did not answer."}
    info: dict[str, Any] = guard(log, "VPN profile defaults", container.helper_client.info, {})
    snap = guard(log, "VPN client list for the network summary", container.status.snapshot, {})
    hs = {p.get("pubkey"): int(p.get("handshake") or 0) for p in snap.get("peers") or []}
    clients = snap.get("clients") or []
    enabled = [c for c in clients if c.get("enabled", True)]
    online = sum(1 for c in enabled if hs.get(c.get("pubkey")) and now - hs[c["pubkey"]] < ONLINE_SECS)
    dns = guard(log, "VPN client DNS defaults", lambda: core_dns.dns_status(container), {})
    return {
        "state": _vpn_state(st),
        "unit": str(st.get("unit") or ""),
        "interface": str(info.get("iface") or ""),
        "port": st.get("port") or st.get("configured_port") or None,
        "peers_online": online,
        "peers_total": len(enabled),
        "up_since": int(st.get("since") or 0) if st.get("interface") == "up" else 0,
        "defaults": {
            "split": {
                "endpoint": str(info.get("split_endpoint") or ""),
                "allowed": str(info.get("split_allowed") or ""),
            },
            "full": {
                "endpoint": str(info.get("full_endpoint") or ""),
                "allowed": str(info.get("full_allowed") or ""),
            },
            "keepalive": str(info.get("split_keepalive") or ""),
            "dns": [d for d in (dns.get("dns1"), dns.get("dns2")) if d],
        },
    }


# ---------------------------------------------------------------- DNS
def _dns_state(srv: dict[str, Any], needs_update: int) -> dict[str, Any]:
    if srv.get("error") and not srv.get("installed"):
        return _state("dns", "unknown", 0, str(srv["error"]))
    if not srv.get("installed") or not srv.get("configured"):
        return _state("dns", "off", 0, "DNS for VPN clients is not set up on this server.")
    if not srv.get("running"):
        return _state("dns", "stopped", 0, str(srv.get("detail") or "The DNS service is not running."))
    if not srv.get("ready"):
        return _state("dns", "not_answering", 0, str(srv.get("detail") or ""))
    paused = int(srv.get("paused_until") or 0)
    if paused:
        return _state("dns", "paused", paused, "Ad blocking is paused and turns itself back on.")
    if needs_update:
        verb = "uses" if needs_update == 1 else "use"
        return _state("dns", "stale", 0, "%s still %s other DNS." % (plural(needs_update, "device"), verb))
    return _state(
        "dns", "answering", 0, "Ad blocking is on." if srv.get("blocking") else "Ad blocking is off."
    )


def build_dns(container: Container) -> dict[str, Any]:
    zs: dict[str, Any] = guard(log, "DNS zone status", lambda: core_dns.zone_status(container), {})
    srv = zs.get("server") if isinstance(zs.get("server"), dict) else None
    if srv is None:
        srv = guard(log, "DNS server status", lambda: core_dns.dns_server_status(container), {})
    cl: dict[str, Any] = guard(log, "VPN client DNS", lambda: core_dns.dns_status(container), {})
    own: dict[str, Any] = guard(
        log, "this server's DNS", lambda: core_server.server_dns_status(container), {}
    )
    stats = srv.get("stats") or {}
    today = stats.get("today") or {}
    counts = srv.get("list_counts") or {}
    needs_update = int(cl.get("needs_update_count") or 0)
    vpn_ip = str(srv.get("vpn_ip") or zs.get("vpn_ip") or "")
    drift = zs.get("drift") or {}
    records = [
        {
            "domain": str(r.get("domain") or ""),
            "answer": str(r.get("answer") or ""),
            "kind": str(r.get("kind") or ""),
            "source": str(r.get("source") or ""),
        }
        for r in zs.get("records") or []
    ]
    return {
        "state": _dns_state(srv, needs_update),
        "service": {
            "installed": bool(srv.get("installed")),
            "running": bool(srv.get("running")),
            "answering": bool(srv.get("ready")),
            "vpn_ip": vpn_ip,
            "detail": str(srv.get("detail") or srv.get("error") or ""),
        },
        "blocking": {
            "enabled": bool(srv.get("blocking")),
            "nightly": bool(srv.get("nightly")),
            "paused_until": int(srv.get("paused_until") or 0),
            "lists": [str(u) for u in srv.get("lists") or []],
            "presets": [
                {
                    "id": str(p.get("id") or ""),
                    "label": str(p.get("label") or ""),
                    "url": str(p.get("url") or ""),
                    "domains": int(counts.get(p.get("url")) or 0),
                }
                for p in srv.get("presets") or []
            ],
            "allow": [str(a) for a in srv.get("allow") or []],
            "domains_blocked": int(srv.get("blocked_count") or 0),
            "lists_updated": int(srv.get("lists_updated") or 0),
            "lists_error": str(srv.get("lists_error") or ""),
            "queries_today": int(today.get("queries") or 0),
            "blocked_today": int(today.get("blocked") or 0),
            "blocked_pct_today": float(today.get("pct") or 0),
        },
        "upstreams": [str(u) for u in srv.get("upstreams") or []],
        "internal": {
            "enabled": bool(zs.get("enabled")),
            "ready": bool(zs.get("ready")),
            "zone": str(zs.get("zone") or ""),
            "zones": [str(z) for z in zs.get("zones") or []],
            "records": records,
            "drift_add": len(drift.get("add") or []),
            "drift_remove": len(drift.get("remove") or []),
        },
        "clients": {
            "dns": [d for d in (cl.get("dns1"), cl.get("dns2")) if d],
            "uses_internal": bool(vpn_ip and cl.get("dns1") == vpn_ip),
            "needs_update": needs_update,
            "full": [
                {
                    "name": str(c.get("name") or ""),
                    "dns": [str(d) for d in c.get("dns") or []],
                    "needs_update": bool(c.get("needs_update")),
                }
                for c in cl.get("clients") or []
            ],
            "split": [
                {"name": str(c.get("name") or ""), "dns": [str(d) for d in c.get("dns") or []]}
                for c in cl.get("split_clients") or []
            ],
        },
        "resolver": {
            "via_local": bool(own.get("via_local")),
            "nameservers": [str(n) for n in own.get("nameservers") or []],
            "detail": str(own.get("detail") or own.get("error") or ""),
        },
    }


# ---------------------------------------------------------------- LAN access
def _lan_state(st: dict[str, Any]) -> dict[str, Any]:
    if st.get("error"):
        return _state("lan", "unknown", 0, str(st["error"]))
    if st.get("lan_access"):
        return _state("lan", "on", 0, "VPN devices can reach %s." % (st.get("lan_subnet") or "the LAN"))
    if not core_server.has_lan(st):
        return _state("lan", "none", 0, "This server has no private network of its own, only the VPN.")
    return _state("lan", "off", 0, "VPN devices cannot reach the server's LAN.")


def build_lan(container: Container) -> dict[str, Any]:
    st: dict[str, Any] = guard(log, "LAN access status", lambda: core_server.net_status(container), {})
    if not st:
        st = {"error": "The root helper did not answer."}
    snap: dict[str, Any] = guard(log, "VPN peers", container.status.snapshot, {})
    by_key = {p.get("pubkey"): str(p.get("endpoint") or "") for p in snap.get("peers") or []}
    endpoints = {str(c.get("name")): by_key.get(c.get("pubkey"), "") for c in snap.get("clients") or []}
    managed: set[str] = guard(log, "managed servers", lambda: core_clients.managed_names(container), set())
    return {
        "state": _lan_state(st),
        "available": core_server.has_lan(st),
        "lan_access": bool(st.get("lan_access")),
        "subnet": str(st.get("lan_subnet") or ""),
        "default_subnet": str(st.get("default_lan_subnet") or ""),
        "detected": {"device": str(st.get("lan_dev") or ""), "ip": str(st.get("lan_ip") or "")},
        "vpn_subnet": str(st.get("wg_subnet") or ""),
        "client_to_client": bool(st.get("client_to_client")),
        "c2c_source": str(st.get("c2c_source") or "off"),
        "c2c_adoptable": st.get("c2c_source") == "wg0.conf",
        "split_clients": [
            {
                "name": str(c.get("name") or ""),
                "has_lan": bool(c.get("has_lan")),
                "managed": str(c.get("name")) in managed,
                "here": core_server.on_lan(st, endpoints.get(str(c.get("name")), "")),
                "allowed": str(c.get("allowed") or ""),
            }
            for c in st.get("split_clients") or []
        ],
    }


# ---------------------------------------------------------------- service checks
SERVICE_FORM = ("path", "text", "insecure", "record", "server", "answer", "link", "section", "icon")


def _service_record(check: dict[str, Any]) -> dict[str, Any]:
    last = check.get("latest") or {}
    key = str(check.get("state") or "")
    if key not in STATES["service"]:
        key = "never"
    return {
        "id": str(check["id"]),
        "name": str(check.get("name") or ""),
        "target": str(check.get("target") or ""),
        "port": int(check.get("port") or 0),
        "kind": str(check.get("kind") or ""),
        "kind_label": KIND_LABELS.get(str(check.get("kind") or ""), str(check.get("kind") or "")),
        "expected": int(check.get("expected") or 0),
        "external": bool(check.get("external")),
        **{k: check.get(k) for k in SERVICE_FORM},
        "state": _state("service", key, 0, str(last.get("detail") or "")),
        "checked": int(last.get("ts") or 0),
        "ms": int(last.get("ms") or 0),
        "uptime_pct": check.get("uptime_pct"),
        "hours": str(check.get("hours") or ""),
        "cert_end": int(last.get("cert_end") or 0),
    }


def _services_state(records: list[dict[str, Any]]) -> dict[str, Any]:
    counts = {k: sum(1 for r in records if r["state"]["key"] == k) for k in STATES["service"]}
    if not records:
        return _state("services", "none", 0, "Add a check to watch a website, a port or a machine.")
    if counts["down"]:
        return _state("services", "down", 0, "%d of %d down." % (counts["down"], len(records)))
    if counts["slow"]:
        return _state("services", "slow", 0, "%d of %d slow." % (counts["slow"], len(records)))
    if counts["never"] == len(records):
        return _state("services", "waiting", 0, "No check has run yet.")
    return _state("services", "ok", 0, "%s answering." % plural(len(records), "check"))


def build_services(container: Container) -> list[dict[str, Any]]:
    svc = container.service_checks
    svc.ensure_demo()
    now = int(container.clock.time())
    return [_service_record(c) for c in svc.list_view(now)]


def build_network(container: Container) -> dict[str, Any]:
    """The `network` record: all four parts, each with its state."""
    services = guard(log, "service checks for the network summary", lambda: build_services(container), [])
    return {
        "id": "network",
        "vpn": build_vpn(container),
        "dns": build_dns(container),
        "lan": build_lan(container),
        "services": {
            "state": _services_state(services),
            "counts": {k: sum(1 for r in services if r["state"]["key"] == k) for k in STATES["service"]},
        },
    }


# ---------------------------------------------------------------- operations
@dataclass(frozen=True)
class NetworkSummaryInput:
    pass


@dataclass(frozen=True)
class NetworkSummaryResult:
    network: dict[str, Any]
    time: int


@dataclass(frozen=True)
class NetworkServicesInput:
    pass


@dataclass(frozen=True)
class NetworkServicesResult:
    services: list[dict[str, Any]]
    slow_ms: int
    time: int


@operation(
    "network.summary",
    mode="read",
    summary="The network record: VPN server, DNS, LAN access and services, each with its one state.",
    input_type=NetworkSummaryInput,
    output_type=NetworkSummaryResult,
)
def network_summary(ctx: OpContext, _inp: NetworkSummaryInput) -> NetworkSummaryResult:
    return NetworkSummaryResult(network=build_network(ctx.container), time=int(ctx.container.clock.time()))


@operation(
    "network.services",
    mode="read",
    summary="Every service check with its one state and when it was last checked.",
    input_type=NetworkServicesInput,
    output_type=NetworkServicesResult,
)
def network_services(ctx: OpContext, _inp: NetworkServicesInput) -> NetworkServicesResult:
    return NetworkServicesResult(
        services=build_services(ctx.container), slow_ms=SLOW_MS, time=int(ctx.container.clock.time())
    )
