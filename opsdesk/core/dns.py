"""DNS settings, internal zone, and dnsmasq blocklist operations (Flask-free)."""

import json
import logging
import time
from dataclasses import dataclass
from typing import Any

from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError
from opsdesk.logging_setup import degraded
from opsdesk.services.cache import invalidate

log = logging.getLogger(__name__)

PAUSE_CHOICES = {"5": 5, "60": 60}


# ---------------------------------------------------------------- pure & read helpers
def _valid_name(name: str) -> bool:
    from opsdesk.core.clients import valid_name

    return valid_name(name)


def _minutes_until_tomorrow(now: float | None = None) -> int:
    """Minutes until 06:00 tomorrow (server time), at most a day."""
    t = time.localtime(now)
    tomorrow = time.mktime((t.tm_year, t.tm_mon, t.tm_mday + 1, 6, 0, 0, 0, 0, -1))
    return max(1, min(24 * 60, int((tomorrow - time.mktime(t)) // 60)))


def dns_status(container: Container) -> dict[str, Any]:
    try:
        res: dict[str, Any] = container.helper_client.json("dns-status")
        return res
    except (HelperError, ValueError) as e:
        return {
            "error": str(e),
            "dns1": "",
            "dns2": "",
            "dns_servers": [],
            "clients": [],
            "split_count": 0,
            "needs_update_count": 0,
        }


def zone_status(container: Container) -> dict[str, Any]:
    try:
        res: dict[str, Any] = container.helper_client.json("zone-status")
        return res
    except (HelperError, ValueError) as e:
        return {
            "error": str(e),
            "enabled": False,
            "ready": False,
            "records": [],
            "manual_records": [],
            "desired_auto": [],
            "drift": {"add": [], "remove": []},
            "zone": "",
            "server": {"error": str(e), "running": False, "ready": False},
        }


def dns_server_status(container: Container) -> dict[str, Any]:
    try:
        res = container.helper_client.json("dns-server-status")
    except (HelperError, ValueError) as e:
        degraded(log, "DNS server status", e)
        return {
            "error": str(e),
            "running": False,
            "ready": False,
            "lists": [],
            "allow": [],
            "upstreams": [],
        }
    return res if isinstance(res, dict) else {}


def maybe_zone_reconcile(container: Container) -> None:
    try:
        zs = container.helper_client.json("zone-status")
        if zs.get("enabled") and zs.get("ready"):
            container.helper_client.json("zone-reconcile")
    except (HelperError, ValueError) as e:
        degraded(log, "DNS bypass status", e)


def _mark_reimport(container: Container) -> None:
    """Drop the cached client-DNS and insight views so labels update at once."""
    _forget_dns_views(container)
    invalidate("dns-bypass", "insights")


def _forget_dns_views(container: Container) -> None:
    from opsdesk.core.insights import forget_cached_report

    container.helper_client.invalidate()
    for key in ("dns-server-status", "zone-status", "dns-status", "dns-bypass-status"):
        invalidate(key)
    forget_cached_report()


# ---------------------------------------------------------------- operation types
@dataclass(frozen=True)
class EmptyInput:
    pass


@dataclass(frozen=True)
class DnsFixStaleResult:
    clients_changed: tuple[str, ...]
    backup: str
    raw: dict[str, Any]


@dataclass(frozen=True)
class DnsCheckInput:
    servers: tuple[str, ...]
    test_name: str = "example.com"


@dataclass(frozen=True)
class DnsCheckResult:
    results: list[dict[str, Any]]


@dataclass(frozen=True)
class DnsSaveInput:
    dns1: str
    dns2: str = ""
    override: bool = False
    test_name: str = "example.com"


@dataclass(frozen=True)
class DnsSaveResult:
    dns1: str
    dns2: str
    backup: str
    raw: dict[str, Any]


@dataclass(frozen=True)
class DnsRewriteInput:
    clients: tuple[str, ...]


@dataclass(frozen=True)
class DnsRewriteResult:
    clients_changed: tuple[str, ...]
    skipped_split: tuple[str, ...]
    backup: str
    raw: dict[str, Any]


@dataclass(frozen=True)
class ZoneEnableInput:
    zone: str = ""


@dataclass(frozen=True)
class ZoneResult:
    raw: dict[str, Any]


@dataclass(frozen=True)
class ZoneReconcileResult:
    added: tuple[str, ...]
    removed: tuple[str, ...]
    raw: dict[str, Any]


@dataclass(frozen=True)
class ZoneAddRecordInput:
    name: str
    answer: str
    rtype: str = "A"


@dataclass(frozen=True)
class ZoneRecordResult:
    domain: str
    answer: str
    raw: dict[str, Any]


@dataclass(frozen=True)
class ZoneDeleteRecordInput:
    name: str
    answer: str = ""


@dataclass(frozen=True)
class ZoneDeleteRecordResult:
    domain: str
    raw: dict[str, Any]


@dataclass(frozen=True)
class ZoneUpdateRecordInput:
    name: str
    answer: str = ""
    new_name: str = ""
    new_answer: str = ""
    rtype: str = ""


@dataclass(frozen=True)
class ZoneUpdateRecordResult:
    domain: str
    answer: str
    old_domain: str
    old_answer: str
    raw: dict[str, Any]


@dataclass(frozen=True)
class ZoneApplyClientDnsInput:
    clients: tuple[str, ...] = ()
    split_clients: tuple[str, ...] = ()


@dataclass(frozen=True)
class ZoneApplyClientDnsResult:
    vpn_ip: str
    clients_changed: tuple[str, ...]
    save: dict[str, Any]
    rewrite: dict[str, Any]


@dataclass(frozen=True)
class DnsServerSaveInput:
    part: str
    upstreams: tuple[str, ...] = ()
    blocking: bool = False
    nightly: bool = False
    lists: tuple[str, ...] = ()
    allow: tuple[str, ...] = ()


@dataclass(frozen=True)
class DnsServerSaveResult:
    blocked: int
    list_errors: tuple[str, ...]
    raw: dict[str, Any]


@dataclass(frozen=True)
class DnsListsUpdateResult:
    blocked: int
    skipped: bool
    list_errors: tuple[str, ...]
    raw: dict[str, Any]


@dataclass(frozen=True)
class DnsLookupInput:
    name: str


@dataclass(frozen=True)
class DnsLookupResult:
    name: str
    blocked: bool
    matched: str
    blocked_by: tuple[str, ...]
    allowed_by: str
    answer_detail: str
    raw: dict[str, Any]


@dataclass(frozen=True)
class DnsPauseInput:
    choice: str


@dataclass(frozen=True)
class DnsPauseResult:
    minutes: int
    paused_until: int
    raw: dict[str, Any]


@dataclass(frozen=True)
class DnsAllowSiteInput:
    name: str


@dataclass(frozen=True)
class DnsAllowSiteResult:
    name: str
    already_allowed: bool


# ---------------------------------------------------------------- registered operations
@operation(
    "dns.fix_stale",
    mode="write",
    summary="Rewrite the DNS line of client configs whose DNS differs from the server's.",
    input_type=EmptyInput,
    output_type=DnsFixStaleResult,
    errors=("helper_failed",),
)
def fix_stale(ctx: OpContext, inp: EmptyInput) -> DnsFixStaleResult:
    try:
        res: dict[str, Any] = ctx.container.helper_client.json("dns-fix-stale")
    except (HelperError, ValueError) as e:
        ctx.log_action("dns_fix_stale", result="error: %s" % e)
        raise CoreError("helper_failed", "Could not fix client DNS: %s" % e, status=502) from e
    changed = tuple(str(c) for c in (res.get("clients_changed") or []))
    backup = str(res.get("backup") or "")
    _mark_reimport(ctx.container)
    ctx.log_action(
        "dns_fix_stale",
        result="ok",
        clients=",".join(changed) or "-",
        backup=backup or "-",
    )
    return DnsFixStaleResult(clients_changed=changed, backup=backup, raw=res)


@operation(
    "dns.check",
    mode="read",
    summary="Test reachability of one or more DNS servers against a test domain.",
    input_type=DnsCheckInput,
    output_type=DnsCheckResult,
    errors=("helper_failed",),
)
def check_dns(ctx: OpContext, inp: DnsCheckInput) -> DnsCheckResult:
    test_name = inp.test_name.strip() or "example.com"
    results: list[dict[str, Any]] = []
    try:
        for s in inp.servers:
            server = s.strip()
            if not server:
                continue
            results.append(ctx.container.helper_client.json("dns-check", server, test_name))
    except (HelperError, ValueError) as e:
        ctx.log_action("dns_check", result="error: %s" % e)
        raise CoreError("helper_failed", "DNS check failed: %s" % e, status=400) from e
    ctx.log_action(
        "dns_check",
        result="ok" if all(r.get("reachable") for r in results) else "unreachable",
        servers=",".join(r.get("server", "") for r in results),
    )
    return DnsCheckResult(results=results)


@operation(
    "dns.save",
    mode="write",
    summary="Save the default primary and secondary DNS servers for new clients.",
    input_type=DnsSaveInput,
    output_type=DnsSaveResult,
    errors=("helper_failed",),
)
def save_dns(ctx: OpContext, inp: DnsSaveInput) -> DnsSaveResult:
    dns1 = inp.dns1.strip()
    dns2 = inp.dns2.strip()
    override = bool(inp.override)
    test_name = inp.test_name.strip() or "example.com"
    args = [
        "dns-save",
        "dns1=%s" % dns1,
        "dns2=%s" % (dns2 or "none"),
        "override=%s" % ("on" if override else "off"),
        "test=%s" % test_name,
    ]
    try:
        res: dict[str, Any] = ctx.container.helper_client.json(*args)
    except (HelperError, ValueError) as e:
        ctx.log_action("dns_save", result="error: %s" % e, dns1=dns1, dns2=dns2 or "-")
        raise CoreError("helper_failed", "Could not save DNS settings: %s" % e, status=502) from e
    out_dns1 = str(res.get("dns1", dns1))
    out_dns2 = str(res.get("dns2") or "")
    backup = str(res.get("backup") or "")
    _mark_reimport(ctx.container)
    ctx.log_action(
        "dns_save",
        result="ok",
        dns1=out_dns1,
        dns2=out_dns2 or "-",
        override="on" if override else "off",
        backup=res.get("backup", "-"),
    )
    return DnsSaveResult(dns1=out_dns1, dns2=out_dns2, backup=backup, raw=res)


@operation(
    "dns.rewrite",
    mode="write",
    summary="Rewrite the DNS line of selected client configurations to match the server.",
    input_type=DnsRewriteInput,
    output_type=DnsRewriteResult,
    errors=("invalid_clients", "helper_failed"),
)
def rewrite_dns(ctx: OpContext, inp: DnsRewriteInput) -> DnsRewriteResult:
    chosen = [n for n in inp.clients if _valid_name(n)]
    if len(chosen) != len(inp.clients) or not chosen:
        raise CoreError(
            "invalid_clients",
            "Choose at least one client (check the name is valid).",
            status=400,
        )
    try:
        res: dict[str, Any] = ctx.container.helper_client.json(
            "dns-rewrite",
            *["client=%s" % n for n in chosen],
        )
    except (HelperError, ValueError) as e:
        ctx.log_action("dns_rewrite", result="error: %s" % e)
        raise CoreError("helper_failed", "Could not rewrite client DNS: %s" % e, status=502) from e
    changed = tuple(str(c) for c in (res.get("clients_changed") or []))
    skipped = tuple(str(c) for c in (res.get("skipped_split") or []))
    backup = str(res.get("backup") or "")
    _mark_reimport(ctx.container)
    ctx.log_action(
        "dns_rewrite",
        result="ok",
        clients=",".join(changed) or "-",
        skipped=",".join(skipped) or "-",
        backup=backup or "-",
    )
    return DnsRewriteResult(clients_changed=changed, skipped_split=skipped, backup=backup, raw=res)


@operation(
    "dns.zone_enable",
    mode="write",
    summary="Enable the internal VPN DNS zone and reconcile automatic client records.",
    input_type=ZoneEnableInput,
    output_type=ZoneResult,
    errors=("helper_failed",),
)
def zone_enable(ctx: OpContext, inp: ZoneEnableInput) -> ZoneResult:
    zone = (inp.zone or "").strip().lower().rstrip(".")
    try:
        res: dict[str, Any] = ctx.container.helper_client.json(
            "zone-enable",
            *(["zone=" + zone] if zone else []),
        )
    except (HelperError, ValueError) as e:
        ctx.log_action("zone_enable", result="error: %s" % e)
        raise CoreError("helper_failed", "Could not enable internal DNS zone: %s" % e, status=502) from e
    _mark_reimport(ctx.container)
    ctx.log_action("zone_enable", result="ok")
    return ZoneResult(raw=res)


@operation(
    "dns.zone_disable",
    mode="write",
    summary="Disable the internal VPN DNS zone.",
    input_type=EmptyInput,
    output_type=ZoneResult,
    errors=("helper_failed",),
)
def zone_disable(ctx: OpContext, inp: EmptyInput) -> ZoneResult:
    try:
        res: dict[str, Any] = ctx.container.helper_client.json("zone-disable")
    except (HelperError, ValueError) as e:
        ctx.log_action("zone_disable", result="error: %s" % e)
        raise CoreError("helper_failed", "Could not disable internal DNS zone: %s" % e, status=502) from e
    _mark_reimport(ctx.container)
    ctx.log_action("zone_disable", result="ok")
    return ZoneResult(raw=res)


@operation(
    "dns.zone_reconcile",
    mode="write",
    summary="Reconcile automatic internal DNS zone records against current WireGuard clients.",
    input_type=EmptyInput,
    output_type=ZoneReconcileResult,
    errors=("helper_failed",),
)
def zone_reconcile(ctx: OpContext, inp: EmptyInput) -> ZoneReconcileResult:
    try:
        res: dict[str, Any] = ctx.container.helper_client.json("zone-reconcile")
    except (HelperError, ValueError) as e:
        ctx.log_action("zone_reconcile", result="error: %s" % e)
        raise CoreError("helper_failed", "Could not reconcile zone records: %s" % e, status=502) from e
    added = tuple(str(x) for x in (res.get("added") or []))
    removed = tuple(str(x) for x in (res.get("removed") or []))
    _mark_reimport(ctx.container)
    ctx.log_action("zone_reconcile", result="ok", added=len(added), removed=len(removed))
    return ZoneReconcileResult(added=added, removed=removed, raw=res)


@operation(
    "dns.zone_add_record",
    mode="write",
    summary="Add a manual DNS record to the internal VPN zone.",
    input_type=ZoneAddRecordInput,
    output_type=ZoneRecordResult,
    errors=("helper_failed",),
)
def zone_add_record(ctx: OpContext, inp: ZoneAddRecordInput) -> ZoneRecordResult:
    name = inp.name.strip()
    answer = inp.answer.strip()
    rtype = inp.rtype.strip().upper()
    try:
        res: dict[str, Any] = ctx.container.helper_client.json(
            "zone-add",
            "name=%s" % name,
            "answer=%s" % answer,
            "type=%s" % rtype,
        )
    except (HelperError, ValueError) as e:
        ctx.log_action("zone_add", result="error: %s" % e, name=name)
        raise CoreError("helper_failed", "Could not add DNS record: %s" % e, status=502) from e
    _mark_reimport(ctx.container)
    ctx.log_action("zone_add", result="ok", name=name, answer=answer, type=rtype)
    record = res.get("record") or {}
    return ZoneRecordResult(
        domain=str(record.get("domain", name)),
        answer=str(record.get("answer", answer)),
        raw=res,
    )


@operation(
    "dns.zone_delete_record",
    mode="write",
    summary="Delete a manual DNS record from the internal VPN zone.",
    input_type=ZoneDeleteRecordInput,
    output_type=ZoneDeleteRecordResult,
    errors=("helper_failed",),
)
def zone_delete_record(ctx: OpContext, inp: ZoneDeleteRecordInput) -> ZoneDeleteRecordResult:
    name = inp.name.strip()
    answer = inp.answer.strip()
    args = ["zone-delete", "name=%s" % name]
    if answer:
        args.append("answer=%s" % answer)
    try:
        res: dict[str, Any] = ctx.container.helper_client.json(*args)
    except (HelperError, ValueError) as e:
        ctx.log_action("zone_delete", result="error: %s" % e, name=name)
        raise CoreError("helper_failed", "Could not delete DNS record: %s" % e, status=502) from e
    _mark_reimport(ctx.container)
    ctx.log_action("zone_delete", result="ok", name=name)
    deleted = res.get("deleted") or {}
    return ZoneDeleteRecordResult(domain=str(deleted.get("domain", name)), raw=res)


@operation(
    "dns.zone_update_record",
    mode="write",
    summary="Edit one internal DNS record in one step, keeping the old record when the new one is refused.",
    input_type=ZoneUpdateRecordInput,
    output_type=ZoneUpdateRecordResult,
    errors=("not_found", "helper_failed"),
)
def zone_update_record(ctx: OpContext, inp: ZoneUpdateRecordInput) -> ZoneUpdateRecordResult:
    try:
        zs: dict[str, Any] = ctx.container.helper_client.json("zone-status")
    except (HelperError, ValueError) as e:
        ctx.log_action("zone_update", result="error: %s" % e)
        raise CoreError("helper_failed", "Could not read the internal DNS records: %s" % e, status=502) from e
    zone = str(zs.get("zone") or "").strip().lower().rstrip(".")
    want = inp.name.strip().lower().rstrip(".")
    if want and "." not in want and zone:
        want = want + "." + zone
    answer = inp.answer.strip()
    records = [r for r in (zs.get("records") or []) if isinstance(r, dict) and r.get("source") != "auto"]
    match = next(
        (
            r
            for r in records
            if str(r.get("domain") or "").lower().rstrip(".") == want
            and (not answer or str(r.get("answer") or "") == answer)
        ),
        None,
    )
    if match is None:
        ctx.log_action("zone_update", result="error: not found", name=want)
        raise CoreError("not_found", "No manual DNS record matches %s." % (want or "that name"), status=404)
    old_domain = str(match.get("domain") or want).lower().rstrip(".")
    old_answer = str(match.get("answer") or "")
    old_type = str(match.get("kind") or "A").upper()
    new_name = inp.new_name.strip() or old_domain
    new_answer = inp.new_answer.strip() or old_answer
    new_type = inp.rtype.strip().upper() or old_type
    if new_name.lower().rstrip(".") == old_domain and new_answer == old_answer and new_type == old_type:
        return ZoneUpdateRecordResult(
            domain=old_domain,
            answer=old_answer,
            old_domain=old_domain,
            old_answer=old_answer,
            raw={"ok": True, "record": {"domain": old_domain, "answer": old_answer, "kind": old_type}},
        )
    try:
        added: dict[str, Any] = ctx.container.helper_client.json(
            "zone-add", "name=" + new_name, "answer=" + new_answer, "type=" + new_type
        )
    except (HelperError, ValueError) as e:
        ctx.log_action("zone_update", result="error: %s" % e, name=old_domain, new_name=new_name)
        raise CoreError("helper_failed", "Could not change the DNS record: %s" % e, status=502) from e
    try:
        deleted: dict[str, Any] = ctx.container.helper_client.json(
            "zone-delete", "name=" + old_domain, "answer=" + old_answer
        )
    except (HelperError, ValueError) as e:
        rollback = "rolled back"
        try:
            ctx.container.helper_client.json("zone-delete", "name=" + new_name, "answer=" + new_answer)
        except (HelperError, ValueError) as _err:
            rollback = "rollback failed"
        _mark_reimport(ctx.container)
        ctx.log_action(
            "zone_update",
            result="error: %s (%s)" % (e, rollback),
            name=old_domain,
            new_name=new_name,
        )
        raise CoreError(
            "helper_failed",
            "Could not remove the old DNS record (%s; %s): %s" % (old_domain, rollback, e),
            status=502,
        ) from e
    raw_rec = added.get("record")
    rec: dict[str, Any] = raw_rec if isinstance(raw_rec, dict) else {}
    domain = str(rec.get("domain") or new_name)
    answer_out = str(rec.get("answer") or new_answer)
    _mark_reimport(ctx.container)
    ctx.log_action(
        "zone_update",
        result="ok",
        name=old_domain,
        new_name=domain,
        answer=old_answer,
        new_answer=answer_out,
        deleted=bool(deleted.get("deleted")),
    )
    return ZoneUpdateRecordResult(
        domain=domain,
        answer=answer_out,
        old_domain=old_domain,
        old_answer=old_answer,
        raw=added,
    )


@operation(
    "dns.zone_apply_client_dns",
    mode="write",
    summary="Point client DNS at the server VPN address and rewrite selected client configs with the zone.",
    input_type=ZoneApplyClientDnsInput,
    output_type=ZoneApplyClientDnsResult,
    errors=("invalid_name", "zone_not_set", "helper_failed"),
)
def zone_apply_client_dns(ctx: OpContext, inp: ZoneApplyClientDnsInput) -> ZoneApplyClientDnsResult:
    # One action: set DNS1 to the server VPN address, rewrite selected clients to DNS=<vpn_ip>, <zone>.
    zs = zone_status(ctx.container)
    if zs.get("error"):
        ctx.log_action("zone_apply_dns", result="error: %s" % zs["error"])
        raise CoreError(
            "helper_failed",
            "Could not read DNS zone settings: %s" % zs["error"],
            status=502,
        )
    vpn_ip = str(zs.get("vpn_ip") or (zs.get("server") or {}).get("vpn_ip") or "")
    if not vpn_ip:
        raise CoreError("helper_failed", "Could not determine the server VPN address.", status=502)
    zone = str(zs.get("zone") or "")
    if not zone:
        raise CoreError("zone_not_set", "Set an internal DNS zone first.", status=400)
    chosen = [n for n in inp.clients if _valid_name(n)]
    split_chosen = [n for n in inp.split_clients if _valid_name(n)]
    if len(chosen) != len(inp.clients) or len(split_chosen) != len(inp.split_clients):
        raise CoreError("invalid_name", "Invalid client name.", status=400)
    # 1) save DNS1 as the VPN address (existing dns-save)
    try:
        save_res: dict[str, Any] = ctx.container.helper_client.json(
            "dns-save",
            "dns1=%s" % vpn_ip,
            "dns2=none",
            "override=on",
            "test=example.com",
        )
    except (HelperError, ValueError) as e:
        ctx.log_action("zone_apply_dns", result="error: %s" % e)
        raise CoreError(
            "helper_failed",
            "Could not set the client DNS to %s: %s" % (vpn_ip, e),
            status=502,
        ) from e
    # 2) rewrite existing clients (existing dns-rewrite) to include search domain
    rewrite_res: dict[str, Any] = {"clients_changed": [], "skipped_split": []}
    if chosen or split_chosen:
        args = ["dns-rewrite", "search=%s" % zone]
        args += ["client=%s" % n for n in chosen]
        args += ["split_client=%s" % n for n in split_chosen]
        try:
            rewrite_res = ctx.container.helper_client.json(*args)
        except (HelperError, ValueError) as e:
            _mark_reimport(ctx.container)  # DNS1 was already saved
            ctx.log_action("zone_apply_dns", result="error: %s" % e, dns1=vpn_ip)
            raise CoreError(
                "helper_failed",
                "DNS saved to %s but rewriting clients failed: %s" % (vpn_ip, e),
                status=502,
            ) from e
    changed = tuple(str(c) for c in (rewrite_res.get("clients_changed") or []))
    _mark_reimport(ctx.container)
    ctx.log_action(
        "zone_apply_dns",
        result="ok",
        dns1=vpn_ip,
        clients=",".join(changed) or "-",
    )
    return ZoneApplyClientDnsResult(
        vpn_ip=vpn_ip,
        clients_changed=changed,
        save=save_res,
        rewrite=rewrite_res,
    )


@operation(
    "dns.server_save",
    mode="write",
    summary="Save one section (upstreams, blocking, or allowlist) of dnsmasq DNS server settings.",
    input_type=DnsServerSaveInput,
    output_type=DnsServerSaveResult,
    errors=("invalid_part", "helper_failed"),
)
def server_save(ctx: OpContext, inp: DnsServerSaveInput) -> DnsServerSaveResult:
    part = inp.part
    if part == "upstreams":
        payload: dict[str, Any] = {"upstreams": list(inp.upstreams)}
    elif part == "blocking":
        payload = {
            "blocking": bool(inp.blocking),
            "nightly": bool(inp.nightly),
            "lists": list(inp.lists),
        }
    elif part == "allow":
        payload = {"allow": list(inp.allow)}
    else:
        raise CoreError("invalid_part", "Unknown settings.", status=400)
    try:
        res: dict[str, Any] = ctx.container.helper_client.json(
            "dns-server-save",
            input=json.dumps(payload).encode(),
        )
    except (HelperError, ValueError) as e:
        ctx.log_action("dns_server_save", result="error: %s" % e, part=part)
        raise CoreError("helper_failed", "DNS settings not saved: %s" % e, status=502) from e
    _forget_dns_views(ctx.container)
    blocked = int(res.get("blocked") or 0)
    list_errors = tuple(str(x) for x in (res.get("list_errors") or []))
    ctx.log_action("dns_server_save", result="ok", part=part, blocked=blocked)
    return DnsServerSaveResult(blocked=blocked, list_errors=list_errors, raw=res)


@operation(
    "dns.lists_update",
    mode="write",
    summary="Download and rebuild the configured DNS ad-blocking lists.",
    input_type=EmptyInput,
    output_type=DnsListsUpdateResult,
    errors=("helper_failed",),
)
def lists_update(ctx: OpContext, inp: EmptyInput) -> DnsListsUpdateResult:
    try:
        res: dict[str, Any] = ctx.container.helper_client.json("dns-lists-update")
    except (HelperError, ValueError) as e:
        ctx.log_action("dns_lists_update", result="error: %s" % e)
        raise CoreError("helper_failed", "Could not update the blocklists: %s" % e, status=502) from e
    _forget_dns_views(ctx.container)
    blocked = int(res.get("blocked") or 0)
    skipped = bool(res.get("skipped"))
    list_errors = tuple(str(x) for x in (res.get("list_errors") or []))
    ctx.log_action("dns_lists_update", result="ok", blocked=blocked)
    return DnsListsUpdateResult(blocked=blocked, skipped=skipped, list_errors=list_errors, raw=res)


@operation(
    "dns.lookup",
    mode="read",
    summary="Check whether a domain is blocked, allowed, or resolved by the VPN DNS server.",
    input_type=DnsLookupInput,
    output_type=DnsLookupResult,
    errors=("lookup_failed",),
)
def lookup_dns(ctx: OpContext, inp: DnsLookupInput) -> DnsLookupResult:
    name = inp.name.strip()
    try:
        res: dict[str, Any] = ctx.container.helper_client.json("dns-lookup", name)
    except (HelperError, ValueError) as e:
        raise CoreError("lookup_failed", "Could not look that up: %s" % e, status=400) from e
    answer = res.get("answer") or {}
    return DnsLookupResult(
        name=str(res.get("name", "")),
        blocked=bool(res.get("blocked")),
        matched=str(res.get("matched") or ""),
        blocked_by=tuple(str(x) for x in (res.get("blocked_by") or [])),
        allowed_by=str(res.get("allowed_by") or ""),
        answer_detail=str(answer.get("detail") or ""),
        raw=res,
    )


@operation(
    "dns.pause",
    mode="write",
    summary="Pause DNS ad blocking for a chosen duration, or resume it immediately.",
    input_type=DnsPauseInput,
    output_type=DnsPauseResult,
    errors=("invalid_choice", "helper_failed"),
)
def pause_dns(ctx: OpContext, inp: DnsPauseInput) -> DnsPauseResult:
    choice = inp.choice
    if choice == "resume":
        minutes = 0
    elif choice == "tomorrow":
        minutes = _minutes_until_tomorrow(int(ctx.container.clock.time()))
    elif choice in PAUSE_CHOICES:
        minutes = PAUSE_CHOICES[choice]
    else:
        raise CoreError("invalid_choice", "Choose how long to pause for.", status=400)
    try:
        res: dict[str, Any] = ctx.container.helper_client.json("dns-pause", str(minutes))
    except (HelperError, ValueError) as e:
        ctx.log_action("dns_pause", result="error: %s" % e, minutes=minutes)
        raise CoreError("helper_failed", "Could not change ad blocking: %s" % e, status=502) from e
    _forget_dns_views(ctx.container)
    ctx.log_action("dns_pause", result="ok", minutes=minutes)
    paused_until = int(res.get("paused_until") or 0)
    return DnsPauseResult(minutes=minutes, paused_until=paused_until, raw=res)


@operation(
    "dns.allow_site",
    mode="write",
    summary="Add one domain name to the DNS ad-blocking allowlist.",
    input_type=DnsAllowSiteInput,
    output_type=DnsAllowSiteResult,
    errors=("invalid_site", "helper_failed"),
)
def allow_site(ctx: OpContext, inp: DnsAllowSiteInput) -> DnsAllowSiteResult:
    name = inp.name.strip().lower().rstrip(".")
    if not name or len(name) > 253:
        raise CoreError("invalid_site", "No site given.", status=400)
    status = dns_server_status(ctx.container)
    if status.get("error"):
        ctx.log_action("dns_allow_site", result="error: %s" % status["error"], name=name)
        raise CoreError(
            "helper_failed",
            "Could not read the current allowlist: %s" % status["error"],
            status=502,
        )
    current = list(status.get("allow") or [])
    if name in current:
        return DnsAllowSiteResult(name=name, already_allowed=True)
    try:
        ctx.container.helper_client.json(
            "dns-server-save",
            input=json.dumps({"allow": current + [name]}).encode(),
        )
    except (HelperError, ValueError) as e:
        ctx.log_action("dns_allow_site", result="error: %s" % e, name=name)
        raise CoreError("helper_failed", "Could not allow %s: %s" % (name, e), status=502) from e
    _forget_dns_views(ctx.container)
    ctx.log_action("dns_allow_site", result="ok", name=name)
    return DnsAllowSiteResult(name=name, already_allowed=False)
