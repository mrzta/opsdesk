"""Put a site on the internet: the sites, their route, certificate, DNS and forwarding (Flask-free).

Caddy runs in OpsDesk's own container on one TCP port; a visitor opens https://name.domain:port and Caddy
forwards to the app over the VPN, wherever on the managed servers it runs. The root helper does the
forwarding and the certificates (`online-apply`, `online-status`, `online-cert`); the public DNS record goes
through the same path as `cloudflare.change`. Everything is off until public access is switched on, and
OpsDesk itself can never be put online. The address of an app on a managed server is always worked out here;
only for "other", something OpsDesk does not manage, the user gives it, and it must be a private one.
"""

import json
import logging
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Any

from opsdesk.core.cloudflare import CloudflareChangeInput, _cached_records, _cached_zones, cloudflare_change
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.patching import host_or_404
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError
from opsdesk.patching_store import is_own_host
from opsdesk.services.online import (
    COMMENT,
    DEFAULT_PORT,
    REFUSED_PORTS,
    clean_name,
    longest_zone,
    private_address,
    record_kind,
    server_address,
    suggest_name,
)

log = logging.getLogger(__name__)
SERVICE_NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")

ERRORS = ("invalid_input", "not_found", "taken", "not_reachable", "helper_failed")
OTHER = "other"  # the site runs on something OpsDesk does not manage: a NAS, a camera, a VM
PROBES = 5  # at most this many ports are tested at once
APPS_SECS = 25  # all the tests of one server together
VIEW_SECS = 8  # the sites on the page together
FRESH_SECS = 20.0  # how long a test of a site is trusted by the page
NO_DOCKER_HERE = (
    "OpsDesk runs in a container of its own and can't see the apps on its own server. "
    "Add the server it runs on as a managed server, or give the port yourself."
)
_PROBED: dict[tuple[str, int, str, str], tuple[float, dict[str, Any]]] = {}
_PROBED_LOCK = threading.Lock()


# ---------------------------------------------------------------- helper and server facts
def _call(
    ctx: OpContext, command: str, *args: str, obj: Any = None, timeout: int = 60, what: str = ""
) -> dict[str, Any]:
    data = json.dumps(obj).encode() if obj is not None else None
    try:
        raw = ctx.container.helper(command, *args, input=data, timeout=timeout)
        res = json.loads(raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw))
    except (HelperError, ValueError) as e:
        raise CoreError(
            "helper_failed", "%s: %s" % (what or "The server did not answer", str(e)[:200]), 502
        ) from e
    if not isinstance(res, dict):
        raise CoreError("helper_failed", "The server gave an answer OpsDesk could not read.", status=502)
    if res.get("ok") is False:
        err = res.get("error")
        message = err.get("message") if isinstance(err, dict) else ""
        raise CoreError("helper_failed", str(message or "The server refused."), status=502)
    return res


def _status(ctx: OpContext) -> dict[str, Any]:
    return _call(ctx, "online-status", timeout=30, what="OpsDesk could not read the state of public access")


def _port_of(status: dict[str, Any]) -> int:
    try:
        return int(status.get("port") or DEFAULT_PORT)
    except TypeError, ValueError:
        return DEFAULT_PORT


def _address(ctx: OpContext, host: dict[str, Any]) -> str:
    if host["id"] == "local":
        got = server_address(str(ctx.container.patching.vpn_subnet() or ""))
        if not got:
            raise CoreError("helper_failed", "OpsDesk could not work out its own VPN address.", status=502)
        return got
    got = str(host.get("address") or "").strip()
    if not got:
        raise CoreError("not_reachable", "%s has no VPN address in OpsDesk." % host["name"], status=409)
    return got


def _place(ctx: OpContext, host_id: str, typed: str) -> dict[str, Any]:
    """Where a site runs: a managed server, or the address the user typed for something else."""
    typed = str(typed or "").strip().lower()
    if host_id != OTHER:
        if typed:
            raise CoreError("invalid_input", "OpsDesk works out the address of a managed server itself.")
        return host_or_404(ctx.container, host_id)
    address = private_address(typed)
    addresses = [address] if address else []
    if not address and SERVICE_NAME.fullmatch(typed) and not typed.replace(".", "").isdigit():
        try:
            infos = socket.getaddrinfo(typed, None, socket.AF_INET, socket.SOCK_STREAM)
        except (OSError, UnicodeError) as e:
            raise CoreError(
                "not_reachable", "OpsDesk can't find %s. Type its IP address." % typed[:80], status=409
            ) from e
        for info in infos:
            one = private_address(str(info[4][0]))
            if one and one not in addresses:
                addresses.append(one)
        address = addresses[0] if addresses else ""
    if not address:
        raise CoreError("invalid_input", "Type a private address or name, such as 192.168.1.20 or nas.lan.")
    return {"id": OTHER, "name": typed, "address": address, "addresses": addresses}


def _gone(ctx: OpContext, site: dict[str, Any]) -> bool:
    """The managed server this site ran on is not managed any more."""
    if site["host_id"] in (OTHER, "local"):
        return False
    try:
        host_or_404(ctx.container, str(site["host_id"]))
    except CoreError:
        return True
    return False


def _site_address(ctx: OpContext, site: dict[str, Any]) -> str:
    """Where to forward to, or "" for nowhere: a removed server's old address may be another device's now."""
    if site["host_id"] == OTHER:
        return str(site["address"])
    try:
        return _address(ctx, host_or_404(ctx.container, str(site["host_id"])))
    except CoreError:
        return str(site.get("address") or "") if site["host_id"] == "local" else ""


def _hosts(ctx: OpContext) -> list[dict[str, Any]]:
    c = ctx.container
    c.patching.ensure_local()
    return [
        h for h in c.patching.store.hosts()
        if h.get("transport") != "app" and (h["id"] == "local" or str(h.get("address") or "").strip())
    ]  # fmt: skip


def _cloudflare_names(ctx: OpContext) -> list[str]:
    try:
        rows = _cached_zones(ctx, False)["zones"]
    except CoreError as e:
        log.info("no Cloudflare domains for online: %s", e.message)
        return []
    return sorted({str(z["name"]) for z in rows if z.get("can_edit") and z.get("name")})


def _domains(ctx: OpContext, status: dict[str, Any]) -> list[dict[str, Any]]:
    certified = {str(z).lower() for z in status.get("zones") or []}
    names = _cloudflare_names(ctx)
    rows = [{"zone": z, "certificate": z in certified} for z in names]
    rows += [{"zone": z, "certificate": True} for z in sorted(certified - set(names))]
    return rows


def _own_addresses(ctx: OpContext) -> set[str]:
    """Addresses this server answers on: its VPN address and the LAN address the helper reports."""
    c = ctx.container
    out: set[str] = set()
    vpn = server_address(str(c.patching.vpn_subnet() or ""))
    if vpn:
        out.add(vpn)
    try:
        st = _call(ctx, "net-status", timeout=30, what="OpsDesk could not read this server's addresses")
    except CoreError as e:
        log.info("online: no LAN address from the helper: %s", e.message)
        st = {}
    lan = str(st.get("lan_ip") or "").strip()
    if lan:
        out.add(lan)
    wg = server_address(str(st.get("wg_subnet") or ""))
    if wg:
        out.add(wg)
    return out


def _check_port(ctx: OpContext, host: dict[str, Any], port: int) -> None:
    if not 1 <= port <= 65535:
        raise CoreError("invalid_input", "Choose a port between 1 and 65535.")
    addresses = [str(host.get("address") or "").strip(), *(host.get("addresses") or [])]
    own = _own_addresses(ctx)
    ours = host["id"] == "local" or any(bool(a) and str(a) in own for a in addresses)
    if ours and port in (ctx.container.config.app_port, DEFAULT_PORT):
        raise CoreError("invalid_input", "That is OpsDesk itself. It can never be put online.")
    if port in REFUSED_PORTS:
        raise CoreError("invalid_input", "Port %d is for administration or a database, not a website." % port)


# ---------------------------------------------------------------- testing a route
def _probe(ctx: OpContext, address: str, port: int, scheme: str) -> dict[str, Any]:
    """Open the page at this address from this server. A sign-in page counts as working; plain http that only
    points on to https does not. A certificate of its own is the last choice."""
    svc = ctx.container.service_checks
    host = "[%s]" % address if ":" in address else address
    tries = {
        "": (("https", False), ("http", False), ("https", True)),
        "https": (("https", False), ("https", True)),
        "http": (("http", False),),
    }[scheme]
    detail = ""
    for one, insecure in tries:
        form: dict[str, Any] = {"kind": "web", "name": "online", "address": "%s://%s:%d" % (one, host, port)}
        if insecure:
            form["insecure"] = True
        try:
            _check, got = svc.try_form(form)
        except (HelperError, ValueError, OSError) as e:
            detail = str(e)[:200]
            continue
        status = int(got.get("status") or 0)
        if status in (401, 403) or (got.get("ok") and status not in (301, 308)):
            return {"ok": True, "detail": "It answers over %s." % one, "scheme": one, "insecure": insecure}
        detail = str(got.get("detail") or detail)
    return {"ok": False, "detail": detail, "scheme": scheme or "http", "insecure": False}


def _why_not(detail: str) -> str:
    low = detail.lower()
    if "refused" in low:
        return "It only answers on the server itself."
    if "time" in low:
        return "It does not answer over the VPN."
    return "It does not answer as a web page over the VPN."


# ---------------------------------------------------------------- DNS
def _same_record(rec: dict[str, Any]) -> dict[str, Any]:
    keys = ("type", "name", "content", "ttl", "proxied", "priority")
    return {k: rec[k] for k in keys if k in rec}


def _change(ctx: OpContext, zone: str, changes: list[dict[str, Any]]) -> dict[str, Any]:
    try:
        res = cloudflare_change(ctx, CloudflareChangeInput(zone=zone, changes=changes))
    except CoreError as e:
        raise CoreError("helper_failed", "DNS was not changed: %s" % e.message, status=502) from e
    return {"changes": res.changes, "records": res.records}


def _point(
    ctx: OpContext, site: dict[str, Any], public_host: str, zones: list[str]
) -> tuple[dict[str, Any] | None, str]:
    """Make the public record for one site: (what is remembered about it, a warning). A record OpsDesk did
    not make is never touched: that is `taken`."""
    full = "%s.%s" % (site["name"], site["zone"])
    zone = longest_zone(full, zones)
    if not zone:
        return (
            None,
            "%s is not in a Cloudflare domain OpsDesk can change: add its DNS record yourself." % full,
        )
    if not public_host:
        raise CoreError("helper_failed", "OpsDesk does not know its public address yet.", status=409)
    kind = record_kind(public_host)
    mine = site.get("dns") or {}
    changes: list[dict[str, Any]] = []
    for rec in _cached_records(ctx, zone, True)["records"]:
        if str(rec.get("name") or "").lower().rstrip(".") != full:
            continue
        if mine.get("id") and rec.get("id") == mine["id"]:
            if rec.get("type") == kind and rec.get("content") == public_host:
                return mine, ""
            changes.append({"do": "delete", "id": rec["id"], "before": _same_record(rec)})
        else:
            raise CoreError(
                "taken",
                "%s already has a %s record (%s) that OpsDesk did not make. Choose another name."
                % (full, rec.get("type"), str(rec.get("content") or "")[:80]),
                status=409,
            )
    record = {
        "type": kind,
        "name": full,
        "content": public_host,
        "ttl": 1,
        "proxied": False,
        "comment": COMMENT,
    }
    changes.append({"do": "create", "record": record})
    made = _change(ctx, zone, changes)
    rid = _created_id(made, full)
    return {"zone": zone, "id": rid, "name": full, "type": kind, "content": public_host}, ""


def _created_id(made: dict[str, Any], full: str) -> str:
    rid = next((str(r.get("id")) for r in made["changes"] if r.get("do") == "create" and r.get("id")), "")
    return rid or next((str(r["id"]) for r in made["records"] if r.get("name") == full and r.get("id")), "")


def _put_back(ctx: OpContext, made: dict[str, Any], previous: dict[str, Any]) -> dict[str, Any]:
    """`made` took the place of `previous` and the save failed: give the name its earlier record again, in
    one step, so that it is never left without one."""
    zone, full = str(previous["zone"]), str(previous["name"])
    recs = _cached_records(ctx, zone, True)["records"]
    rec = next((r for r in recs if r.get("id") == made["id"]), None)
    changes = [{"do": "delete", "id": rec["id"], "before": _same_record(rec)}] if rec else []
    record = {"type": previous["type"], "name": full, "content": previous["content"]}
    changes.append({"do": "create", "record": {**record, "ttl": 1, "proxied": False, "comment": COMMENT}})
    return {**previous, "id": _created_id(_change(ctx, zone, changes), full)}


def follow_public_address(ctx: OpContext) -> list[str]:
    """The server's public address changed: the records OpsDesk made follow it, while public access is on.
    Warnings only: the new address is saved already."""
    warnings: list[str] = []
    try:
        store = ctx.container.online
        with store.lock:
            data = store.load()
            mine = [s for s in data["sites"] if s.get("on") and s.get("dns")]
            if not data["enabled"] or not mine:
                return []
            public_host = str(_status(ctx).get("public_host") or "")
            zones = _cloudflare_names(ctx)
            for s in mine:
                try:
                    point, warn = _point(ctx, s, public_host, zones)
                except CoreError as e:
                    point, warn = None, "%s.%s: %s" % (s["name"], s["zone"], e.message)
                if warn:
                    warnings.append(warn)
                if point and point != s["dns"]:
                    s["dns"] = point
                    store.put(data)  # at once: this id is what makes the record OpsDesk's own
    except Exception as e:  # noqa: BLE001 - the address is saved; this must not undo or fail that
        log.warning("DNS records after a new public address: %s: %s", type(e).__name__, str(e)[:200])
        warnings.append("The DNS records of your sites could not be updated. Save each site again.")
    for text in warnings:
        _log(ctx, "online_save", "-", "error: %s" % text[:200], why="address")
    return warnings


def _drop(ctx: OpContext, dns: dict[str, Any] | None) -> str:
    """Remove the record OpsDesk made, and only that one. A warning when it cannot be removed."""
    if not dns or not dns.get("id"):
        return ""
    try:
        recs = _cached_records(ctx, str(dns["zone"]), True)["records"]
        rec = next((r for r in recs if r.get("id") == dns["id"]), None)
        if rec is not None:
            _change(ctx, str(dns["zone"]), [{"do": "delete", "id": rec["id"], "before": _same_record(rec)}])
    except CoreError as e:
        return "The DNS record for %s could not be removed: %s" % (dns.get("name") or "the site", e.message)
    return ""


# ---------------------------------------------------------------- forwarding
def _apply(ctx: OpContext, data: dict[str, Any]) -> list[str]:
    wanted = [(s, _site_address(ctx, s)) for s in data["sites"] if s.get("on")]
    sites = [
        {
            "id": s["id"],
            "host": "%s.%s" % (s["name"], s["zone"]),
            "scheme": s["scheme"],
            "address": address,
            "port": int(s["port"]),
            "insecure": bool(s["insecure"]),
            "access": s["access"],
        }
        for s, address in wanted
        if address
    ]
    warnings = [
        "%s.%s is not online: the server it runs on has no address in OpsDesk." % (s["name"], s["zone"])
        for s, address in wanted
        if not address
    ]
    res = _call(
        ctx,
        "online-apply",
        obj={"enabled": bool(data["enabled"]), "sites": sites},
        timeout=60,
        what="The forwarding was not set",
    )
    warnings += [
        "%s has no certificate, so it is not online." % str(host)[:253] for host in res.get("left_out") or []
    ]
    if data["enabled"] and sites and not res.get("running"):
        warnings.append("Public access is on, but the forwarding is not running yet.")
    return warnings


def _log(ctx: OpContext, action: str, name: str, result: str = "ok", **extra: Any) -> None:
    ctx.log_action(action, name=name or "-", result=result, **extra)


# ---------------------------------------------------------------- what was removed
def switch_off_removed(ctx: OpContext, address: str = "") -> list[str]:
    """Switch off the sites of a managed server that was removed, and those typed in with the VPN
    `address` of a removed device. Also finishes an earlier switch-off that did not reach the forwarding
    (the minute collector calls this). Sentences for the person who removed it; it never raises, because
    a removal must not fail over this."""
    warnings: list[str] = []
    gone: list[dict[str, Any]] = []
    try:
        store = ctx.container.online
        with store.lock:
            data = store.load()
            gone = [
                s
                for s in data["sites"]
                if s.get("on")
                and (_gone(ctx, s) or (address and s["host_id"] == OTHER and s["address"] == address))
            ]
            if not gone and not any(s.get("unapplied") for s in data["sites"]):
                return []
            for s in gone:
                s.update(on=False, unapplied=True)
                full = "%s.%s" % (s["name"], s["zone"])
                warnings.append("%s was switched off: what it pointed at is gone." % full)
                log.warning("%s was switched off: what it pointed at is gone", full)
                _log(ctx, "online_save", full, on=False, why="removed")
            store.put(data)  # first: nothing that applies the list later can open them again
            warnings += _apply(ctx, data)
            for s in data["sites"]:
                if s.pop("unapplied", None):
                    failed = _drop(ctx, s.get("dns"))
                    if failed:
                        warnings.append(failed)
                    else:
                        s["dns"] = None
            store.put(data)
    except Exception as e:  # noqa: BLE001 - whatever is wrong here, the removal itself has happened
        log.warning("sites of something removed: %s: %s", type(e).__name__, str(e)[:200])
        if gone:  # once, not again at every retry
            _log(ctx, "online_save", "-", "error: %s" % str(e)[:200], why="removed")
        warnings.append("Public access could not be updated yet; OpsDesk tries again every minute.")
    return warnings


# ---------------------------------------------------------------- view
@dataclass(frozen=True)
class ViewInput:
    pass


@dataclass(frozen=True)
class ViewResult:
    enabled: bool
    ready: bool
    problems: list[str]
    port: int
    server: str
    domains: list[dict[str, Any]]
    hosts: list[dict[str, Any]]
    sites: list[dict[str, Any]]
    visitors_today: int
    refused_today: int
    refused: list[dict[str, Any]]


def _probe_site(ctx: OpContext, site: dict[str, Any], address: str) -> dict[str, Any]:
    key = (address, int(site["port"]), str(site["scheme"]), str(site["insecure"]))
    now = time.monotonic()
    with _PROBED_LOCK:
        hit = _PROBED.get(key)
    if hit and now - hit[0] < FRESH_SECS:
        return hit[1]
    got = _probe(ctx, address, int(site["port"]), str(site["scheme"]))
    with _PROBED_LOCK:
        _PROBED[key] = (now, got)
        if len(_PROBED) > 512:
            for old_k in sorted(_PROBED, key=lambda k: _PROBED[k][0])[:256]:
                _PROBED.pop(old_k, None)
    return got


def _states(
    ctx: OpContext, sites: list[dict[str, Any]], enabled: bool, certified: list[str] | None
) -> dict[str, tuple[str, str]]:
    out: dict[str, tuple[str, str]] = {}
    running: dict[Any, dict[str, Any]] = {}
    pool = ThreadPoolExecutor(PROBES)
    try:
        for s in sites:
            if _gone(ctx, s):
                out[s["id"]] = ("off", "The server it runs on is gone from OpsDesk.")
                continue
            if not (enabled and s.get("on")):
                out[s["id"]] = ("off", "Not online." if not s.get("on") else "Public access is off.")
                continue
            if certified is not None and s["zone"] not in certified:
                out[s["id"]] = ("down", "It has no certificate, so it is not online.")
                continue
            address = _site_address(ctx, s)
            if not address:
                out[s["id"]] = ("unknown", "The server it runs on has no address in OpsDesk.")
                continue
            running[pool.submit(_probe_site, ctx, s, address)] = s
        done, _late = wait(running, timeout=VIEW_SECS)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    for fut, s in running.items():
        try:
            got = fut.result() if fut in done else None
        except Exception as e:  # noqa: BLE001 - one site that cannot be tested never hides the others
            log.info("online test of %s failed: %s", s["id"], e)
            got = None
        if got is None:
            out[s["id"]] = ("unknown", "It could not be tested just now.")
        elif got["ok"]:
            out[s["id"]] = ("up", "It answers over the VPN.")
        else:
            out[s["id"]] = ("down", str(got["detail"] or "It does not answer."))
    return out


@operation(
    "online.view",
    mode="read",
    summary="The sites put online, the domains and servers to choose from, and who was turned away today.",
    input_type=ViewInput,
    output_type=ViewResult,
    errors=ERRORS,
)
def view(ctx: OpContext, _inp: ViewInput) -> ViewResult:
    c = ctx.container
    data = c.online.load()
    try:
        status = _status(ctx)
        problems = [str(p) for p in status.get("problems") or []]
        if not status.get("public_host"):
            problems.append("OpsDesk does not know its public address yet.")
        if not c.accounts.totp_enabled() and any(s["access"] == "signin" for s in data["sites"]):
            problems.append("Turn on two-factor sign-in: until then nobody can open a site that asks for it.")
    except CoreError as e:
        status, problems = {}, [e.message]
    hosts = _hosts(ctx)
    by_id = {str(h["id"]): h for h in hosts}
    certified = [str(z) for z in status["zones"]] if "zones" in status else None
    states = _states(ctx, data["sites"], bool(data["enabled"]), certified)
    port = _port_of(status)
    sites = []
    for s in data["sites"]:
        host = by_id.get(str(s["host_id"]))
        state, detail = states[s["id"]]
        sites.append(
            {
                "id": s["id"],
                "name": s["name"],
                "zone": s["zone"],
                "url": "https://%s.%s:%d" % (s["name"], s["zone"], port),
                "host_id": s["host_id"],
                "host": str(host["name"]) if host else str(s.get("host") or ""),
                "app": s["app"],
                "scheme": s["scheme"],
                "address": _site_address(ctx, s),
                "port": int(s["port"]),
                "insecure": bool(s["insecure"]),
                "access": s["access"],
                "on": bool(s["on"]),
                "state": state,
                "detail": detail,
            }
        )
    rows = []
    for h in hosts:
        snap = c.patching.latest(h["id"])
        up = is_own_host(h) or bool(snap and snap.get("ok"))
        rows.append({"id": str(h["id"]), "name": str(h["name"]), "here": is_own_host(h), "online": up})
    refused = [
        {
            "at": int(r.get("at") or 0),
            "ip": str(r.get("ip") or ""),
            "site": str(r.get("site") or ""),
            "why": str(r.get("why") or ""),
        }
        for r in status.get("refused") or []
        if isinstance(r, dict)
    ]
    return ViewResult(
        enabled=bool(data["enabled"]),
        ready=bool(status) and not problems,
        problems=problems,
        port=port,
        server=str(c.config.server_name or "This server"),
        domains=_domains(ctx, status),
        hosts=rows,
        sites=sites,
        visitors_today=int(status.get("visitors_today") or 0),
        refused_today=int(status.get("refused_today") or 0),
        refused=refused,
    )


# ---------------------------------------------------------------- apps
@dataclass(frozen=True)
class AppsInput:
    host_id: str


@dataclass(frozen=True)
class AppsResult:
    apps: list[dict[str, Any]]


@operation(
    "online.apps",
    mode="read",
    summary="The apps with an open port on one server, each tested over the VPN from here.",
    input_type=AppsInput,
    output_type=AppsResult,
    errors=ERRORS,
)
def apps(ctx: OpContext, inp: AppsInput) -> AppsResult:
    c = ctx.container
    host = host_or_404(c, inp.host_id)
    address = _address(ctx, host)
    if host["id"] == "local":
        raise CoreError("helper_failed", NO_DOCKER_HERE, status=409)
    try:
        got = c.healing.ask(host, "containers", {}, 45)
    except (HelperError, ValueError, OSError) as e:
        raise CoreError("helper_failed", "%s did not answer: %s" % (host["name"], str(e)[:200]), 502) from e
    found: list[tuple[str, int]] = []
    for row in got.get("containers") or []:
        if row.get("own"):
            continue
        for port in row.get("open") or []:
            one = (str(row["name"]), int(port))
            if one not in found and int(port) not in REFUSED_PORTS:
                found.append(one)
    pool = ThreadPoolExecutor(PROBES)
    try:
        running = {pool.submit(_probe, ctx, address, port, ""): (name, port) for name, port in found}
        done, _late = wait(running, timeout=APPS_SECS)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    out = []
    for fut, (name, port) in running.items():
        try:
            res = fut.result() if fut in done else None
        except Exception as e:  # noqa: BLE001 - one port that cannot be tested stays in the list
            log.info("online test of %s:%d failed: %s", address, port, e)
            res = None
        up = bool(res and res["ok"])
        if res is None:
            note = "It did not answer in time."
        elif up:
            note = "It has a certificate of its own, which OpsDesk accepts." if res["insecure"] else ""
        else:
            note = _why_not(str(res["detail"]))
        out.append(
            {
                "name": name,
                "app": name,
                "address": address,
                "port": port,
                "scheme": res["scheme"] if res and up else "http",
                "insecure": bool(res and up and res["insecure"]),
                "reachable": up,
                "note": note,
                "suggested_name": suggest_name(name),
            }
        )
    return AppsResult(apps=sorted(out, key=lambda a: (a["name"], a["port"])))


# ---------------------------------------------------------------- test
@dataclass(frozen=True)
class ProbeInput:
    host_id: str
    port: int
    scheme: str = ""
    address: str = ""  # only with host_id "other"


@dataclass(frozen=True)
class ProbeResult:
    ok: bool
    detail: str
    scheme: str
    insecure: bool


def _scheme(text: str, allow_empty: bool) -> str:
    scheme = str(text or "").strip().lower()
    if scheme in ("http", "https") or (allow_empty and not scheme):
        return scheme
    raise CoreError("invalid_input", "The app is reached over http or https.")


@operation(
    "online.test",
    mode="read",
    summary="Try one port of a server over the VPN from here, over http, https or both.",
    input_type=ProbeInput,
    output_type=ProbeResult,
    errors=ERRORS,
)
def test(ctx: OpContext, inp: ProbeInput) -> ProbeResult:
    host = _place(ctx, inp.host_id, inp.address)
    scheme = _scheme(inp.scheme, True)
    _check_port(ctx, host, int(inp.port))
    got = _probe(ctx, _address(ctx, host), int(inp.port), scheme)
    if not got["ok"]:
        got["detail"] = _why_not(str(got["detail"]))
    return ProbeResult(
        ok=got["ok"], detail=str(got["detail"]), scheme=got["scheme"], insecure=got["insecure"]
    )


# ---------------------------------------------------------------- save
@dataclass(frozen=True)
class SaveInput:
    id: str
    name: str
    zone: str
    host_id: str
    app: str
    port: int
    scheme: str
    insecure: bool
    access: str
    on: bool
    address: str = ""  # only with host_id "other"


@dataclass(frozen=True)
class SaveResult:
    id: str
    url: str
    warnings: list[str]


def _save(ctx: OpContext, inp: SaveInput) -> tuple[SaveResult, str]:
    c = ctx.container
    store = c.online
    data = store.load()
    old = store.copy()
    name = clean_name(inp.name)
    if not name:
        raise CoreError("invalid_input", "A name is one word of letters, digits and hyphens, up to 40.")
    zone = str(inp.zone or "").strip().lower().rstrip(".")
    status = _status(ctx)
    domains = {d["zone"]: d for d in _domains(ctx, status)}
    if zone not in domains:
        raise CoreError("invalid_input", "Choose one of your domains.")
    host = _place(ctx, inp.host_id, inp.address)
    port, scheme = int(inp.port), _scheme(inp.scheme, False)
    _check_port(ctx, host, port)
    if inp.access not in ("signin", "everyone"):
        raise CoreError("invalid_input", "Choose who can open it: signed-in people or everyone.")
    current = next((s for s in data["sites"] if s["id"] == inp.id), None) if inp.id else None
    if inp.id and current is None:
        raise CoreError("not_found", "That site is not in the list any more.", status=404)
    full = "%s.%s" % (name, zone)
    if any(s["name"] == name and s["zone"] == zone and s["id"] != inp.id for s in data["sites"]):
        raise CoreError("taken", "%s is already one of your sites." % full, status=409)
    address = _address(ctx, host)
    insecure = bool(inp.insecure) and scheme == "https"
    site: dict[str, Any] = {
        "id": inp.id or store.new_id(),
        "name": name,
        "zone": zone,
        "host_id": str(host["id"]),
        "host": str(host["name"]),
        "app": str(inp.app or "").strip()[:80],
        "scheme": scheme,
        "address": address,
        "port": port,
        "insecure": insecure,
        "access": inp.access,
        "on": bool(inp.on),
        "dns": (current or {}).get("dns"),
    }
    warnings: list[str] = []
    if site["on"]:
        tested = _probe(ctx, address, port, scheme)
        if not tested["ok"]:
            raise CoreError(
                "not_reachable",
                "OpsDesk cannot open %s:%d over the VPN. %s"
                % (address, port, _why_not(str(tested["detail"]))),
                status=409,
            )
        site["insecure"] = bool(tested["insecure"]) if scheme == "https" else False
    if not domains[zone]["certificate"]:
        _call(
            ctx, "online-cert", "zone=" + zone, timeout=320, what="The certificate for %s was not made" % zone
        )
    previous = (current or {}).get("dns")
    made: dict[str, Any] | None = None
    site["dns"] = None
    if data["enabled"] and site["on"]:
        same = previous if previous and previous.get("name") == full else None
        point, warn = _point(
            ctx, {**site, "dns": same}, str(status.get("public_host") or ""), _cloudflare_names(ctx)
        )
        if warn:
            warnings.append(warn)
        site["dns"] = point
        made = point if point != previous else None
    data["sites"] = [site if s["id"] == site["id"] else s for s in data["sites"]]
    if current is None:
        data["sites"].append(site)
    store.put(data)
    try:
        warnings += _apply(ctx, data)
    except CoreError as e:
        store.put(old)
        if made and previous and previous.get("name") == full:  # _point removed the earlier record
            try:
                restored = _put_back(ctx, made, previous)
                lost = ""
            except (CoreError, KeyError) as again:
                restored = made  # the new record stays, and stays known as OpsDesk's own
                lost = " The earlier DNS record could not be put back: %s" % getattr(again, "message", again)
            kept = store.copy()
            for s in kept["sites"]:
                if s["id"] == site["id"]:
                    s["dns"] = restored
            store.put(kept)
            if lost:
                raise CoreError(e.code, e.message + lost, status=e.status) from e
        elif made:
            _drop(ctx, made)
        raise
    if previous and previous != site["dns"] and previous != made:
        extra = _drop(ctx, previous)
        if extra:
            warnings.append(extra)
            if not site["dns"]:  # not removed: remembered, so that it stays OpsDesk's own
                site["dns"] = previous
                store.put(data)
    if site["on"] and not data["enabled"]:
        warnings.append("Public access is off, so nobody can open it yet.")
    if site["on"] and site["access"] == "everyone":
        warnings.append("Anyone on the internet can open this site.")
    return SaveResult(id=site["id"], url="https://%s:%d" % (full, _port_of(status)), warnings=warnings), full


@operation(
    "online.save",
    mode="write",
    summary="Add or change a site: test the route, get the certificate, set the DNS record and forwarding.",
    input_type=SaveInput,
    output_type=SaveResult,
    errors=ERRORS,
)
def save(ctx: OpContext, inp: SaveInput) -> SaveResult:
    full = "%s.%s" % (inp.name.strip().lower(), inp.zone.strip().lower())
    extra: dict[str, Any] = {"host": inp.host_id, "port": inp.port}
    with ctx.container.online.lock:
        try:
            res, full = _save(ctx, inp)
        except CoreError as e:
            _log(ctx, "online_save", full, "error: %s" % e.message, **extra)
            raise
    _log(ctx, "online_save", full, access=inp.access, on=inp.on, **extra)
    return res


# ---------------------------------------------------------------- remove
@dataclass(frozen=True)
class RemoveInput:
    id: str


@dataclass(frozen=True)
class RemoveResult:
    warnings: list[str]


@operation(
    "online.remove",
    mode="write",
    summary="Take a site off the internet and remove the DNS record OpsDesk made for it.",
    input_type=RemoveInput,
    output_type=RemoveResult,
    errors=ERRORS,
)
def remove(ctx: OpContext, inp: RemoveInput) -> RemoveResult:
    store = ctx.container.online
    with store.lock:
        data = store.load()
        old = store.copy()
        site = next((s for s in data["sites"] if s["id"] == inp.id), None)
        if site is None:
            raise CoreError("not_found", "That site is not in the list any more.", status=404)
        full = "%s.%s" % (site["name"], site["zone"])
        data["sites"] = [s for s in data["sites"] if s["id"] != inp.id]
        store.put(data)
        try:
            warnings = _apply(ctx, data)
        except CoreError as e:
            store.put(old)
            _log(ctx, "online_remove", full, "error: %s" % e.message)
            raise
        extra = _drop(ctx, site.get("dns"))
    _log(ctx, "online_remove", full)
    return RemoveResult(warnings=warnings + ([extra] if extra else []))


# ---------------------------------------------------------------- switch
@dataclass(frozen=True)
class SwitchInput:
    on: bool


@dataclass(frozen=True)
class SwitchResult:
    enabled: bool
    warnings: list[str]


def _switch(ctx: OpContext, on: bool) -> SwitchResult:
    store = ctx.container.online
    data = store.load()
    old = store.copy()
    warnings: list[str] = []
    made: list[dict[str, Any]] = []
    if on:
        status = _status(ctx)
        cf = _cloudflare_names(ctx)
        for s in data["sites"]:
            if not s.get("on"):
                continue
            if _gone(ctx, s):
                s["on"] = False
                full = "%s.%s" % (s["name"], s["zone"])
                warnings.append("%s was switched off: what it pointed at is gone." % full)
                _log(ctx, "online_save", full, on=False, why="removed")
                continue
            try:
                point, warn = _point(ctx, s, str(status.get("public_host") or ""), cf)
            except CoreError as e:
                warnings.append("%s.%s: %s" % (s["name"], s["zone"], e.message))
                continue
            if warn:
                warnings.append(warn)
            if point and point is not s.get("dns"):
                made.append(point)
            s["dns"] = point
    data["enabled"] = on
    store.put(data)
    try:
        warnings += _apply(ctx, data)
    except CoreError:
        store.put(old)
        for dns in made:
            _drop(ctx, dns)
        raise
    if not on:
        for s in data["sites"]:
            extra = _drop(ctx, s.get("dns"))
            if extra:
                warnings.append(extra)  # its id is kept: switching on again uses the same record
            else:
                s["dns"] = None
        store.put(data)
    return SwitchResult(enabled=on, warnings=warnings)


@operation(
    "online.switch",
    mode="write",
    summary="Turn public access on, making the missing DNS records, or off, removing the ones OpsDesk made.",
    input_type=SwitchInput,
    output_type=SwitchResult,
    errors=ERRORS,
)
def switch(ctx: OpContext, inp: SwitchInput) -> SwitchResult:
    with ctx.container.online.lock:
        try:
            res = _switch(ctx, bool(inp.on))
        except CoreError as e:
            _log(ctx, "online_switch", "-", "error: %s" % e.message, on=bool(inp.on))
            raise
    _log(ctx, "online_switch", "-", on=res.enabled)
    return res


# ---------------------------------------------------------------- an installed app moves or goes
def sites_of(ctx: OpContext, host_id: str, port: int) -> list[dict[str, Any]]:
    rows = ctx.container.online.load()["sites"]
    return [s for s in rows if s["host_id"] == host_id and int(s["port"]) == int(port)]


def public_url(site: dict[str, Any]) -> str:
    return "https://%s.%s:%d" % (site["name"], site["zone"], DEFAULT_PORT)


def app_moved(ctx: OpContext, old: dict[str, Any], new: dict[str, Any]) -> str:
    """The public address follows an app to its new server. A sentence for the job, or ''."""
    store = ctx.container.online
    with store.lock:
        data = store.load()
        before = store.copy()
        moved = [s for s in data["sites"] if s["host_id"] == old["host_id"] and s["port"] == old["port"]]
        if not moved:
            return ""
        host = host_or_404(ctx.container, new["host_id"])
        for s in moved:
            s.update(
                host_id=host["id"], host=host["name"], port=int(new["port"]), address=_address(ctx, host)
            )
        store.put(data)
        try:
            _apply(ctx, data)
        except CoreError as e:
            store.put(before)
            _log(ctx, "online_save", moved[0]["name"], "error: %s" % e.message)
            return " Its public address still points at the old server: %s" % e.message
    _log(
        ctx, "online_save", "%s.%s" % (moved[0]["name"], moved[0]["zone"]), host=host["id"], port=new["port"]
    )
    return " Its public address goes there now."
