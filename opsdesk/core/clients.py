"""Client lifecycle operations and read helpers (Flask-free)."""

import csv
import datetime
import io
import ipaddress
import logging
import re
from dataclasses import dataclass, field
from typing import Any

from opsdesk import history as histmod
from opsdesk import remote_hosts
from opsdesk.connectfrom import endpoint_host
from opsdesk.container import Container
from opsdesk.core import rates as core_rates
from opsdesk.core.context import OpContext
from opsdesk.core.dns import maybe_zone_reconcile
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.core.server import net_status, run_net_apply
from opsdesk.core.stores import history_store
from opsdesk.errors import HelperError
from opsdesk.formatting import abs_time, ago, duration_words, human_bytes, rate_units
from opsdesk.logging_setup import degraded
from opsdesk.patching_store import is_own_host
from opsdesk.services import invites as invitemod
from opsdesk.services import usage as usagemod
from opsdesk.services.cache import cached, invalidate
from opsdesk.services.clientmeta import (
    DEVICE_TYPES,
    TUNNELS,
    TYPE_LABELS,
    clean_text,
    expiry_status,
)
from opsdesk.services.dnsbypass import by_name, classify_dns

log = logging.getLogger(__name__)

NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$")
ONLINE_SECS = 180  # a handshake newer than this counts as online
CLIENT_CACHE_SECS = 5.0
OWN_KEY = (
    "This PC made its own key, which never leaves it. For another device or a fresh start, add a new device."
)

EXPIRY_PRESETS = {"1d": 86400, "7d": 7 * 86400, "30d": 30 * 86400}

BULK_ACTIONS = ("enable", "disable", "expiry", "rewrite-dns", "remove")
BULK_VERBS = {
    "enable": "Enabled",
    "disable": "Disabled",
    "expiry": "Updated expiry for",
    "rewrite-dns": "Rewrote DNS for",
    "remove": "Removed",
}


# ---------------------------------------------------------------- pure & read helpers
def valid_name(name: str) -> bool:
    return bool(name) and bool(NAME_RE.match(name)) and not name.isdigit() and name != "server"


def forget_client_caches(name: str, net: bool = False) -> None:
    """Drop the 5 s /api/client/<name> entry (and optionally Overview's cached net status)."""
    invalidate("client:%s" % name)
    if net:
        invalidate("net")


def _natural_key(name: str) -> list[Any]:
    return [int(part) if part.isdigit() else part.lower() for part in re.split(r"(\d+)", name)]


def _event_quality(
    events_by_client: dict[str, list[dict[str, Any]]],
    row: dict[str, Any],
    now: float,
) -> tuple[int, int]:
    events = events_by_client.get(row["name"], [])
    reconnects = sum(1 for e in events if e["type"] == "client_online")
    last_off: int | None = None
    longest = 0
    for e in events:
        if e["type"] == "client_offline":
            last_off = int(e["ts"])
        elif e["type"] == "client_online" and last_off is not None:
            longest = max(longest, int(e["ts"]) - last_off)
            last_off = None
    if last_off is not None and not row["online"]:
        longest = max(longest, int(now) - last_off)
    return reconnects, longest


def _parse_expiry(container: Container, expiry: str, at: str = "") -> int:
    """Epoch from expiry choice (0 for 'never'), raising CoreError on bad input."""
    choice = (expiry or "never").strip()
    now = int(container.clock.time())
    if choice == "never":
        return 0
    if choice in EXPIRY_PRESETS:
        return now + EXPIRY_PRESETS[choice]
    if choice == "at":
        raw = (at or "").strip()
        if not raw:
            raise CoreError("invalid_expiry", "Choose the date and time it should expire.", status=400)
        try:
            when = datetime.datetime.fromisoformat(raw)
        except ValueError as e:
            raise CoreError("invalid_expiry", "That date and time could not be read.", status=400) from e
        if when.tzinfo is None:
            when = when.astimezone()
        return int(when.timestamp())
    raise CoreError("invalid_expiry", "Choose when this client expires.", status=400)


def build_client_rows(
    snap: dict[str, Any],
    seen: dict[str, Any],
    now: float,
) -> list[dict[str, Any]]:
    clients = snap["clients"]
    peers = {p["pubkey"]: p for p in snap["peers"]}
    rows: list[dict[str, Any]] = []
    for c in clients:
        p = peers.get(c["pubkey"])
        hs = p["handshake"] if p else 0
        last = max(hs, int(seen.get(c["name"], 0) or 0))
        rows.append(
            {
                "name": c["name"],
                "ip": c["ip"],
                "ip6": c.get("ip6", ""),
                "enabled": c["enabled"],
                "online": bool(p and hs and now - hs < ONLINE_SECS and c["enabled"]),
                "handshake": hs,
                "last_seen": last,
                "handshake_ago": ago(last, now) if last else "never",
                "handshake_abs": abs_time(last),
                "seen_ago": ago(last, now) if last else "never",
                "seen_abs": abs_time(last),
                "endpoint": (p["endpoint"] if p and p["endpoint"] != "(none)" else ""),
                "rx": human_bytes(p["rx"]) if p else "-",
                "tx": human_bytes(p["tx"]) if p else "-",
                "rx_bytes": int(p["rx"]) if p else 0,
                "tx_bytes": int(p["tx"]) if p else 0,
                "created_ts": int(c["created"]),
                "created": datetime.datetime.fromtimestamp(c["created"])
                .astimezone()
                .strftime("%Y-%m-%d %H:%M %Z"),
            }
        )
    return rows


def dns_client_counts(container: Container, ip: str) -> dict[str, int]:
    """Today's DNS query/blocked counts for one client IP (numbers only)."""
    if not ip:
        return {"queries": 0, "blocked": 0}
    try:
        data = cached("dns-client-stats", lambda: container.helper_client.json("dns-client-stats"), ttl=60)
    except Exception as e:  # noqa: BLE001 - counts must never break a page
        degraded(log, "client DNS counts", e)
        return {"queries": 0, "blocked": 0}
    counts = (data.get("clients") or {}).get(ip) or {}
    return {
        "queries": int(counts.get("queries") or 0),
        "blocked": int(counts.get("blocked") or 0),
    }


def dns_info_for(container: Container, name: str) -> dict[str, Any]:
    """The DNS label for one client (shared by the page and the sheet refresh)."""
    try:
        bypass = cached("dns-bypass", lambda: container.helper_client.json("dns-bypass-status"), ttl=60)
    except Exception as e:  # noqa: BLE001 - a DNS label must never break the client page
        degraded(log, "client DNS label", e)
        bypass = {}
    info: dict[str, Any] = classify_dns(by_name(bypass).get(name), container.clientmeta.load().get(name))
    info["dns_servers"] = bypass.get("dns_servers") or []
    return info


def client_sheet_payload(container: Container, name: str) -> dict[str, Any]:
    """One client's sheet-refresh payload (cached for CLIENT_CACHE_SECS; rates are added
    per request in api_client, so they stay live)."""
    c = container.status.find_client(name)
    if not c:
        return {"_missing": True}
    snap = container.status.snapshot()
    now = float(container.clock.time())
    try:
        seen = history_store(container).last_seen()
    except Exception as e:  # noqa: BLE001 - history must never break the client sheet
        degraded(log, "clients history", e)
        seen = {}
    row: dict[str, Any] = next((r for r in build_client_rows(snap, seen, now) if r["name"] == name), {})
    peer: dict[str, Any] = next(
        (p for p in snap.get("peers", []) if p.get("pubkey") == c.get("pubkey")),
        {},
    )
    tunnels = container.clientmeta.tunnels_for(snap.get("clients", []))
    st = net_status(container)
    mine = next((s for s in st.get("split_clients") or [] if s.get("name") == name), None)
    rx, tx = int(peer.get("rx") or 0), int(peer.get("tx") or 0)
    entry = container.clientmeta.load().get(name) or {}
    profile_available = False
    try:
        conf = container.helper("conf", name)
        text = conf.decode() if isinstance(conf, bytes) else str(conf)
        profile_available = "PrivateKey" in text
    except HelperError, ValueError, TypeError, UnicodeDecodeError:
        profile_available = False
    return {
        "name": name,
        "enabled": bool(c.get("enabled")),
        "online": bool(row.get("online")),
        "state": row.get("state", ""),
        "state_text": row.get("state_text", ""),
        "handshake": row.get("handshake", 0),
        "handshake_ago": row.get("handshake_ago", ""),
        "handshake_abs": row.get("handshake_abs", ""),
        "endpoint": row.get("endpoint", ""),
        "ip": c.get("ip", ""),
        "ip6": c.get("ip6", ""),
        "rx": rx,
        "tx": tx,
        "rx_h": human_bytes(rx),
        "tx_h": human_bytes(tx),
        "tunnel": tunnels.get(name, {}).get("tunnel", ""),
        "type": entry.get("type") or "other",
        "type_guessed": entry.get("type_source", "guessed") != "set",
        "note": entry.get("note") or "",
        "owner": entry.get("owner") or "",
        **dns_info_for(container, name),
        "lan_access": bool(mine.get("has_lan")) if mine else None,
        "lan_global": bool(st.get("lan_access")),
        "profile_available": profile_available,
        "_pubkey": c.get("pubkey", ""),
    }


def client_list_rows(
    container: Container,
    now: float | None = None,
    with_spark: bool = True,
) -> list[dict[str, Any]]:
    """Everything the Clients page and /api/clients show for one render: live state plus
    metadata, DNS, places, traffic, quality and history-derived durations."""
    snap = container.status.snapshot()
    now_f = float(container.clock.time() if now is None else now)
    hist = None
    try:
        hist = history_store(container)
        seen = hist.last_seen()
    except Exception as e:  # noqa: BLE001 - history must never break the client list
        degraded(log, "clients history", e)
        seen = {}
    rows = build_client_rows(snap, seen, now_f)
    try:
        entries = container.clientmeta.tunnels_for(
            snap["clients"],
            backfill_tunnels=len(snap["clients"]) <= 50,
        )
    except Exception as e:  # noqa: BLE001 - metadata must never break the list
        degraded(log, "clients metadata", e)
        entries = container.clientmeta.load()
    try:
        places = container.clientmeta.load_places()
    except Exception as e:  # noqa: BLE001
        degraded(log, "clients places", e)
        places = {}
    try:
        bypass = cached("dns-bypass", lambda: container.helper_client.json("dns-bypass-status"), ttl=60)
    except Exception as e:  # noqa: BLE001
        degraded(log, "clients DNS labels", e)
        bypass = {}
    dns_by_name = by_name(bypass)
    day: dict[str, tuple[int, int]] = {}
    month: dict[str, tuple[int, int]] = {}
    hourly: dict[str, dict[int, int]] = {}
    hour0 = 0
    last_off: dict[str, int] = {}
    online_starts: dict[str, int] = {}
    events_by_client: dict[str, list[dict[str, Any]]] = {}
    try:
        if hist:
            day_start, day_end = usagemod.day_bounds(now_f)
            month_bounds = usagemod.month_bounds(now_f)
            day = hist.traffic_between(day_start, day_end)
            month = hist.traffic_between(month_bounds["start"], month_bounds["end"])
            hour0 = histmod.hour_floor(int(now_f)) - 23 * 3600
            hourly = hist.hourly_by_client(hour0)
            last_off = hist.last_offline(int(now_f) - 7 * 86400)
            online_starts = hist.online_starts(int(now_f) - 7 * 86400)
            for event in hist.event_rows(day_start, ("client_online", "client_offline")):
                events_by_client.setdefault(event["client"], []).append(event)
    except Exception as e:  # noqa: BLE001
        degraded(log, "clients history", e)
        day, month, hourly, hour0 = {}, {}, {}, 0
        last_off, online_starts, events_by_client = {}, {}, {}
    try:
        rates = core_rates.current_rates(snap.get("peers", []))
        fallback = hist.recent_rates(int(now_f) - 150) if hist else {}
    except Exception as e:  # noqa: BLE001
        degraded(log, "clients rates", e)
        rates, fallback = {}, {}
    snap_peers = {c["name"]: c.get("pubkey", "") for c in snap.get("clients", [])}
    hour_labels = (
        [datetime.datetime.fromtimestamp(hour0 + i * 3600).strftime("%H:%M") for i in range(24)]
        if hour0
        else [""] * 24
    )
    for r in rows:
        entry = entries.get(r["name"]) or {}
        r["display"] = entry.get("display_name") or r["name"]
        r["tunnel"] = entry.get("tunnel", "")
        kind = entry.get("type") or "other"
        r["type"] = kind if kind in DEVICE_TYPES else "other"
        r["type_label"] = TYPE_LABELS.get(r["type"], "Other")
        r["type_guessed"] = entry.get("type_source", "guessed") != "set"
        r["note"] = entry.get("note") or ""
        r["owner"] = entry.get("owner") or ""
        r["expiry"] = expiry_status(entry, now_f)
        r.update(classify_dns(dns_by_name.get(r["name"]), entry))
        host = endpoint_host(r["endpoint"])
        place = places.get(host, "") if host else ""
        r["from_host"] = host
        r["from_place"] = place
        r["from_display"] = place or host
        r["lan_only"] = r["tunnel"] == "split"
        r["other_dns"] = r["dns_state"] == "other"
        r["is_new"] = bool(r.get("created_ts") and -300 <= now_f - int(r["created_ts"]) < 86400)
        created = int(r.get("created_ts") or 0)
        r["key_age_days"] = max(0, int((now_f - created) // 86400)) if created else 0
        r["key_age_text"] = (
            "key new today"
            if created and r["key_age_days"] == 0
            else ("key %d day%s old" % (r["key_age_days"], "" if r["key_age_days"] == 1 else "s"))
            if created
            else "key age unknown"
        )
        if not r["enabled"]:
            state, text = "disabled", "Disabled"
        elif r["online"]:
            state = "online"
            since = online_starts.get(r["name"])
            if since is None:
                last = int(last_off.get(r["name"], 0) or 0)
                since = last + 60 if last else int(now_f)
            r["online_since"] = min(int(now_f), int(since))
            text = "Online · %s" % duration_words(now_f - r["online_since"])
        elif r["last_seen"]:
            state, text = "offline", "Seen %s" % r["handshake_ago"]
        else:
            state, text = "never", "Never connected"
        r["state"] = state
        r["state_text"] = text
        badges = []
        if r["expiry"]["state"] == "active":
            badges.append({"key": "expiry", "kind": "warning", "text": r["expiry"]["label"]})
        elif r["expiry"]["state"] == "expired":
            badges.append({"key": "expired", "kind": "warning", "text": "Expired"})
        if r["lan_only"]:
            badges.append({"key": "lan", "kind": "neutral", "text": "LAN only"})
        if r["other_dns"]:
            badges.append({"key": "other_dns", "kind": "warning", "text": "Other DNS"})
        if r["is_new"]:
            badges.append({"key": "new", "kind": "success", "text": "New"})
        r["badges"] = badges
        trx, ttx = day.get(r["name"], (0, 0))
        mrx, mtx = month.get(r["name"], (0, 0))
        r["today_rx"], r["today_tx"] = trx, ttx
        r["month_rx"], r["month_tx"] = mrx, mtx
        r["today"] = trx + ttx
        r["month"] = mrx + mtx
        r["today_down_h"] = human_bytes(ttx)
        r["today_up_h"] = human_bytes(trx)
        r["month_down_h"] = human_bytes(mtx)
        r["month_up_h"] = human_bytes(mrx)
        r["today_h"] = human_bytes(r["today"])
        r["month_h"] = human_bytes(r["month"])
        vals = [hourly.get(r["name"], {}).get(hour0 + i * 3600, 0) for i in range(24)] if hour0 else [0] * 24
        peak = max(vals) or 1
        r["spark"] = [round(100.0 * v / peak, 1) for v in vals]
        r["spark_peak_h"] = human_bytes(max(vals))
        r["spark_bars"] = []
        if with_spark:
            for i, value in enumerate(vals):
                height = max(1 if value else 0, round(100.0 * value / peak * 0.24, 2))
                r["spark_bars"].append(
                    {
                        "x": i * 4,
                        "y": round(24 - height, 2),
                        "h": height,
                        "tip": "%s · %s" % (hour_labels[i], human_bytes(value)),
                    }
                )
        if r["online"]:
            up, down = rates.get(snap_peers.get(r["name"], ""), fallback.get(r["name"], (0.0, 0.0)))
        else:
            up = down = 0.0
        r["rate_up"] = up
        r["rate_down"] = down
        r["rate_bps"] = up + down
        r["rate_up_h"] = rate_units(up)
        r["rate_down_h"] = rate_units(down)
        r["rate_h"] = rate_units(up + down)
        reconnects, longest_gap = _event_quality(events_by_client, r, now_f)
        r["reconnects_today"] = reconnects
        r["longest_gap"] = longest_gap
        r["longest_gap_h"] = duration_words(longest_gap) if longest_gap else "—"
        r["last_handshake_ago"] = r["handshake_ago"]
        r["handshake_secs"] = max(0, int(now_f - r["last_seen"])) if r["last_seen"] else ""
        r["expiring"] = r["expiry"]["state"] == "active" and r["expiry"]["left_secs"] <= 3 * 86400
        r["never_stale"] = bool(
            r["enabled"] and not r["last_seen"] and created and now_f - created > 7 * 86400
        )
        r["old_key"] = bool(created and now_f - created > 180 * 86400 and r["enabled"])
        r["reconnecting"] = bool(r["enabled"] and reconnects >= 4)
        r["expired_disabled"] = not r["enabled"] and r["expiry"]["state"] == "expired"
    return rows


class _EmptyHistory:
    """Fallback when history.db cannot be read: the usage section still renders zeroes."""

    def traffic_between(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        return {}

    def hourly_rows_between(self, *args: Any, **kwargs: Any) -> list[Any]:
        return []


# ---------------------------------------------------------------- operation types
@dataclass(frozen=True)
class AddClientInput:
    name: str
    profile: str
    expiry: str = "never"
    at: str = ""
    create_invite: bool = False


@dataclass(frozen=True)
class AddClientResult:
    name: str
    profile: str
    expires: int = 0
    invite_id: str = ""
    invite_token: str = ""
    invite_created: int = 0
    invite_expires: int = 0


@dataclass(frozen=True)
class EnableClientInput:
    name: str
    expiry: str = ""
    at: str = ""


@dataclass(frozen=True)
class ClientNameInput:
    name: str


@dataclass(frozen=True)
class RemoveClientInput:
    name: str
    confirm: str


@dataclass(frozen=True)
class ClientActionResult:
    name: str
    action: str
    expires: int = 0
    warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class SetTypeInput:
    name: str
    device_type: str


@dataclass(frozen=True)
class SetTypeResult:
    name: str
    device_type: str
    label: str
    type_guessed: bool


@dataclass(frozen=True)
class SetPlaceInput:
    host: str
    place: str = ""


@dataclass(frozen=True)
class SetPlaceResult:
    host: str
    place: str


@dataclass(frozen=True)
class RenameClientInput:
    name: str
    display_name: str = ""


@dataclass(frozen=True)
class RenameClientResult:
    name: str
    display_name: str


@dataclass(frozen=True)
class SetDetailsInput:
    name: str
    note: str = ""
    owner: str = ""


@dataclass(frozen=True)
class SetDetailsResult:
    name: str
    note: str
    owner: str


@dataclass(frozen=True)
class SetTunnelInput:
    name: str
    tunnel: str


@dataclass(frozen=True)
class SetTunnelResult:
    name: str
    tunnel: str


@dataclass(frozen=True)
class SetLanAccessInput:
    name: str
    enabled: bool


@dataclass(frozen=True)
class SetLanAccessResult:
    name: str
    lan_access: bool
    clients_changed: tuple[str, ...]
    applied: bool = False  # already in effect on the device: nothing to import there


@dataclass(frozen=True)
class SetExpiryInput:
    name: str
    expiry: str = "never"
    at: str = ""


@dataclass(frozen=True)
class SetExpiryResult:
    name: str
    expires: int


@dataclass(frozen=True)
class SetUsageCapInput:
    name: str
    cap_gib: str = ""


@dataclass(frozen=True)
class SetUsageCapResult:
    name: str
    cap_bytes: int
    cap_gib: str
    cap_h: str


@dataclass(frozen=True)
class BulkClientsInput:
    action: str
    names: tuple[str, ...]
    expiry: str = "never"
    at: str = ""
    confirm: str = ""


@dataclass(frozen=True)
class BulkClientsResult:
    action: str
    results: list[dict[str, Any]]
    revoke_reveal: bool = False


@dataclass(frozen=True)
class GetConfigInput:
    name: str
    log_as: str = ""


@dataclass(frozen=True)
class GetConfigResult:
    name: str
    config: str


@dataclass(frozen=True)
class ListClientsInput:
    with_spark: bool = True
    now: float | None = None


@dataclass(frozen=True)
class ListClientsResult:
    clients: list[dict[str, Any]]
    time: int
    interface_since: int
    interface_since_ago: str
    interface_since_abs: str


@dataclass(frozen=True)
class ExportCsvInput:
    names: tuple[str, ...] = ()


@dataclass(frozen=True)
class ExportCsvResult:
    csv_text: str
    count: int


# ---------------------------------------------------------------- registered operations
@operation(
    "clients.add",
    mode="write",
    summary="Create a new WireGuard VPN client profile with optional expiry and invite link.",
    input_type=AddClientInput,
    output_type=AddClientResult,
    errors=("invalid_name", "invalid_profile", "invalid_expiry", "helper_failed"),
)
def add_client(ctx: OpContext, inp: AddClientInput) -> AddClientResult:
    name = inp.name.strip()
    profile = inp.profile
    if not valid_name(name):
        raise CoreError(
            "invalid_name",
            "Invalid name: 1-15 chars, letters/digits/._- , must start with a letter or "
            "digit, not all digits, not 'server'.",
            status=400,
        )
    if profile not in ("full", "split"):
        raise CoreError("invalid_profile", "Choose a profile type.", status=400)
    expires = _parse_expiry(ctx.container, inp.expiry, inp.at)
    try:
        ctx.container.helper("add", name, profile)
    except HelperError as e:
        ctx.log_action("add", name, result="error: %s" % e, profile=profile)
        raise CoreError("helper_failed", "Could not add %s: %s" % (name, e), status=502) from e
    ctx.log_action("add", name, profile=profile)
    ctx.drop_state("client:%s" % name)
    try:
        c = ctx.container.status.find_client(name)
    except HelperError, ValueError:
        c = None
    ctx.container.clientmeta.set_tunnel(name, profile, "added", c["pubkey"] if c else "")
    if expires:
        ctx.container.clientmeta.set_expiry(name, expires)
        ctx.log_action("expiry", name, expires=expires)
    invite_id = ""
    invite_token = ""
    invite_created = 0
    invite_expires = 0
    if inp.create_invite:
        created_by = ctx.actor if ctx.actor not in ("", "-") else "internal"
        rec, token = ctx.container.invites.create(name, invitemod.DEFAULT_TTL, created_by)
        invite_id = str(rec["id"])
        invite_token = token
        invite_created = int(rec["created"])
        invite_expires = int(rec["expires"])
        ctx.log_action("invite_create", name, invite=rec["id"], ttl=invitemod.DEFAULT_TTL)
    maybe_zone_reconcile(ctx.container)
    return AddClientResult(
        name=name,
        profile=profile,
        expires=expires,
        invite_id=invite_id,
        invite_token=invite_token,
        invite_created=invite_created,
        invite_expires=invite_expires,
    )


@operation(
    "clients.enable",
    mode="write",
    summary="Enable a disabled VPN client, updating expiry first if it expired.",
    input_type=EnableClientInput,
    output_type=ClientActionResult,
    errors=("invalid_name", "expired", "invalid_expiry", "helper_failed"),
)
def enable_client(ctx: OpContext, inp: EnableClientInput) -> ClientActionResult:
    if not valid_name(inp.name):
        raise CoreError("invalid_name", "Invalid client name.", status=404)
    entry = ctx.container.clientmeta.load().get(inp.name) or {}
    expires = 0
    if expiry_status(entry, int(ctx.container.clock.time()))["state"] == "expired":
        if not (inp.expiry or "").strip():
            raise CoreError(
                "expired",
                "%s expired. Choose a new expiry or Never before enabling it." % inp.name,
                status=400,
            )
        expires = _parse_expiry(ctx.container, inp.expiry, inp.at)
        ctx.container.clientmeta.set_expiry(inp.name, expires)
        ctx.log_action("expiry", inp.name, expires=expires or "never")
    try:
        ctx.container.helper("on", inp.name)
    except HelperError as e:
        ctx.log_action("enable", inp.name, result="error: %s" % e)
        raise CoreError("helper_failed", "Could not enable %s: %s" % (inp.name, e), status=502) from e
    ctx.log_action("enable", inp.name)
    ctx.drop_state("client:%s" % inp.name)
    return ClientActionResult(name=inp.name, action="enable", expires=expires)


@operation(
    "clients.disable",
    mode="write",
    summary="Disable a VPN client and revoke any active invite links.",
    input_type=ClientNameInput,
    output_type=ClientActionResult,
    errors=("invalid_name", "helper_failed"),
)
def disable_client(ctx: OpContext, inp: ClientNameInput) -> ClientActionResult:
    if not valid_name(inp.name):
        raise CoreError("invalid_name", "Invalid client name.", status=404)
    try:
        ctx.container.helper("off", inp.name)
    except HelperError as e:
        ctx.log_action("disable", inp.name, result="error: %s" % e)
        raise CoreError("helper_failed", "Could not disable %s: %s" % (inp.name, e), status=502) from e
    ctx.log_action("disable", inp.name)
    ctx.drop_state("client:%s" % inp.name)
    ctx.container.invites.revoke_client(inp.name)
    return ClientActionResult(name=inp.name, action="disable")


def _end_access(ctx: OpContext, name: str) -> list[str]:
    """End a removed device's invite links and app tokens; a warning when that could not be saved."""
    try:
        ctx.container.invites.revoke_client(name)
        ctx.container.app_tokens.revoke_device(name)
    except OSError as e:
        ctx.log_action("remove", name, result="error: links or app tokens stayed: %s" % e)
        return ["The invite link or connected app of %s could not be turned off." % name]
    return []


def _stop_managing(ctx: OpContext, address: str) -> None:
    """A removed device is not a managed server any more. Its history stays."""
    patching = ctx.container.patching
    host = patching.store.host_by_address(address) if address else None
    if not host or is_own_host(host):
        return
    try:
        patching.remove_host(host, host["name"])
    except ValueError as e:
        ctx.log_action("patch_remove_host", result="error: %s" % e, host=host["name"])
        return
    ctx.log_action("patch_remove_host", result="ok", host=host["name"])


@operation(
    "clients.remove",
    mode="write",
    summary="Permanently remove a VPN client, its metadata, and its invite links.",
    input_type=RemoveClientInput,
    output_type=ClientActionResult,
    errors=("invalid_name", "confirmation_mismatch", "helper_failed"),
)
def remove_client(ctx: OpContext, inp: RemoveClientInput) -> ClientActionResult:
    if not valid_name(inp.name):
        raise CoreError("invalid_name", "Invalid client name.", status=404)
    if inp.confirm != inp.name:
        raise CoreError(
            "confirmation_mismatch",
            "Type the client name exactly to confirm removal.",
            status=400,
        )
    try:
        address = str((ctx.container.status.find_client(inp.name) or {}).get("ip") or "")
        ctx.container.helper("remove", inp.name)
    except HelperError as e:
        ctx.log_action("remove", inp.name, result="error: %s" % e)
        raise CoreError("helper_failed", "Could not remove %s: %s" % (inp.name, e), status=502) from e
    ctx.log_action("remove", inp.name)
    ctx.drop_state("client:%s" % inp.name)
    left = _end_access(ctx, inp.name)
    ctx.container.clientmeta.forget(inp.name)
    _stop_managing(ctx, address)
    from opsdesk.core.online import switch_off_removed

    warnings = left + switch_off_removed(ctx, address)
    maybe_zone_reconcile(ctx.container)
    return ClientActionResult(name=inp.name, action="remove", warnings=warnings)


@operation(
    "clients.set_type",
    mode="write",
    summary="Set a client's device type metadata.",
    input_type=SetTypeInput,
    output_type=SetTypeResult,
    errors=("invalid_name", "invalid_type", "not_found", "helper_failed"),
)
def set_client_type(ctx: OpContext, inp: SetTypeInput) -> SetTypeResult:
    if not valid_name(inp.name):
        raise CoreError("invalid_name", "Invalid client name.", status=404)
    kind = inp.device_type.strip()
    if kind not in DEVICE_TYPES:
        raise CoreError("invalid_type", "Choose a device type.", status=400)
    if not ctx.container.status.find_client(inp.name):
        raise CoreError("not_found", "Client not found.", status=404)
    ctx.container.clientmeta.set_type(inp.name, kind)
    ctx.drop_state("client:%s" % inp.name)
    ctx.log_action("client_type", inp.name, type=kind)
    return SetTypeResult(
        name=inp.name,
        device_type=kind,
        label=TYPE_LABELS[kind],
        type_guessed=False,
    )


@operation(
    "clients.set_place",
    mode="write",
    summary="Name or clear the friendly label for a public connection endpoint host.",
    input_type=SetPlaceInput,
    output_type=SetPlaceResult,
    errors=("invalid_host",),
)
def set_client_place(ctx: OpContext, inp: SetPlaceInput) -> SetPlaceResult:
    host = inp.host.strip()
    place = clean_text(inp.place)[:40]
    if not host or len(host) > 64 or any(c.isspace() or c in "/\\" for c in host):
        raise CoreError("invalid_host", "That is not a valid connection address.", status=400)
    ctx.container.clientmeta.set_place(host, place)
    ctx.log_action("place", host, place=place or "-")
    return SetPlaceResult(host=host, place=place)


@operation(
    "clients.rename",
    mode="write",
    summary="Set or clear a client's display name.",
    input_type=RenameClientInput,
    output_type=RenameClientResult,
    errors=("invalid_name", "not_found", "helper_failed"),
)
def rename_client(ctx: OpContext, inp: RenameClientInput) -> RenameClientResult:
    if not valid_name(inp.name):
        raise CoreError("invalid_name", "Invalid client name.", status=404)
    if not ctx.container.status.find_client(inp.name):
        raise CoreError("not_found", "Client not found.", status=404)
    display = clean_text(inp.display_name)
    ctx.container.clientmeta.set_details(inp.name, display_name=display)
    ctx.drop_state("client:%s" % inp.name)
    ctx.log_action("rename", inp.name, display_name=display or inp.name)
    return RenameClientResult(name=inp.name, display_name=display)


@operation(
    "clients.set_details",
    mode="write",
    summary="Save a client's note and owner metadata.",
    input_type=SetDetailsInput,
    output_type=SetDetailsResult,
    errors=("invalid_name", "not_found", "helper_failed"),
)
def set_client_details(ctx: OpContext, inp: SetDetailsInput) -> SetDetailsResult:
    if not valid_name(inp.name):
        raise CoreError("invalid_name", "Invalid client name.", status=404)
    if not ctx.container.status.find_client(inp.name):
        raise CoreError("not_found", "Client not found.", status=404)
    note, owner = clean_text(inp.note), clean_text(inp.owner)
    ctx.container.clientmeta.set_details(inp.name, note, owner)
    ctx.drop_state("client:%s" % inp.name)
    ctx.log_action("client_details", inp.name, note="yes" if note else "no", owner="yes" if owner else "no")
    return SetDetailsResult(name=inp.name, note=note, owner=owner)


@operation(
    "clients.set_tunnel",
    mode="write",
    summary="Record a client's tunnel type label (full or split).",
    input_type=SetTunnelInput,
    output_type=SetTunnelResult,
    errors=("invalid_name", "invalid_tunnel", "not_found", "helper_failed"),
)
def set_client_tunnel(ctx: OpContext, inp: SetTunnelInput) -> SetTunnelResult:
    if not valid_name(inp.name):
        raise CoreError("invalid_name", "Invalid client name.", status=404)
    tunnel = inp.tunnel
    if tunnel not in TUNNELS:
        raise CoreError("invalid_tunnel", "Choose full or split.", status=400)
    c = ctx.container.status.find_client(inp.name)
    if not c:
        raise CoreError("not_found", "Client not found.", status=404)
    ctx.container.clientmeta.set_tunnel(inp.name, tunnel, "set", c["pubkey"])
    ctx.drop_state("client:%s" % inp.name)
    ctx.log_action("tunnel", inp.name, tunnel=tunnel)
    return SetTunnelResult(name=inp.name, tunnel=tunnel)


def managed_host(container: Container, name: str) -> dict[str, Any] | None:
    """The server OpsDesk manages over SSH at this client's VPN address, if there is one."""
    ip = str((container.status.find_client(name) or {}).get("ip") or "")
    if not ip:
        return None
    for h in container.patching.store.hosts():
        if h.get("kind") != "local" and h.get("transport") != "app" and h.get("address") == ip:
            return dict(h)
    return None


def managed_names(container: Container) -> set[str]:
    """Clients that are servers OpsDesk manages over SSH."""
    at = {
        h.get("address")
        for h in container.patching.store.hosts()
        if h.get("kind") != "local" and h.get("transport") != "app"
    }
    return {str(c["name"]) for c in container.status.snapshot().get("clients") or [] if c.get("ip") in at}


def _set_managed_lan(
    ctx: OpContext, name: str, host: dict[str, Any], subnet: str, want: bool
) -> SetLanAccessResult:
    """Change the route on the server itself, then make its saved profile say the same: a server that
    joined by itself has VPN-only routes whatever the profile it started from said."""
    c = ctx.container
    ip = str((c.status.find_client(name) or {}).get("ip") or "")
    try:
        if c.config.backend == "fake":
            net = str(ipaddress.ip_network(ip + "/24", strict=False))
            res: dict[str, Any] = {"allowed": [net, *([subnet] if want else [])]}
        else:
            res = remote_hosts.run_remote(
                c.config.state,
                host,
                "vpn-route",
                input_obj={"subnet": subnet, "vpn_ip": ip, "on": want},
                timeout=60,
            )
        allowed = [str(t) for t in res.get("allowed") or []]
        saved = c.helper_client.json("client-allowed", name, ",".join(allowed))
    except (HelperError, ValueError) as e:
        ctx.log_action("client_lan_access", name, result="error: %s" % e)
        raise CoreError("remote_failed", "Could not change %s: %s" % (name, e), status=502) from e
    everything = "0.0.0.0/0" in allowed
    pubkey = str((c.status.find_client(name) or {}).get("pubkey") or "")
    c.clientmeta.set_tunnel(name, "full" if everything else "split", "set", pubkey)
    ctx.drop_state("client:%s" % name, "net")
    actual = everything or subnet in allowed
    ctx.log_action(
        "client_lan_access",
        name,
        result="ok",
        lan="on" if actual else "off",
        on_server=str(res.get("iface") or ""),
        allowed=",".join(allowed),
    )
    return SetLanAccessResult(name, actual, (name,) if saved.get("changed") else (), applied=True)


@operation(
    "clients.set_lan_access",
    mode="write",
    summary="Let one client reach this server's LAN, or stop it; a managed server is changed directly.",
    input_type=SetLanAccessInput,
    output_type=SetLanAccessResult,
    errors=("invalid_name", "not_split_client", "lan_access_disabled", "helper_failed", "remote_failed"),
)
def set_client_lan_access(ctx: OpContext, inp: SetLanAccessInput) -> SetLanAccessResult:
    if not valid_name(inp.name):
        raise CoreError("invalid_name", "Invalid client name.", status=404)
    want = bool(inp.enabled)
    st = net_status(ctx.container)
    if st.get("error"):
        ctx.log_action("client_lan_access", inp.name, result="error: %s" % st["error"])
        raise CoreError(
            "helper_failed",
            "Could not read network settings: %s" % st["error"],
            status=502,
        )
    split = {c["name"]: c for c in st.get("split_clients") or []}
    host = managed_host(ctx.container, inp.name)
    if inp.name not in split and not host:
        raise CoreError(
            "not_split_client",
            "%s sends everything through the VPN, so it can already reach the LAN." % inp.name,
            status=400,
        )
    if not st.get("lan_access"):
        raise CoreError(
            "lan_access_disabled",
            "Turn on LAN access on the VPN page first.",
            status=400,
        )
    if host:
        return _set_managed_lan(ctx, inp.name, host, str(st.get("lan_subnet") or ""), want)
    chosen = [n for n, c in split.items() if c.get("has_lan")]
    if want and inp.name not in chosen:
        chosen.append(inp.name)
    if not want:
        chosen = [n for n in chosen if n != inp.name]
    try:
        res = run_net_apply(
            ctx.container,
            True,
            bool(st.get("client_to_client")),
            st.get("lan_subnet") or "",
            chosen,
            exact=True,
        )
    except (HelperError, ValueError) as e:
        ctx.log_action("client_lan_access", inp.name, result="error: %s" % e)
        raise CoreError("helper_failed", "Could not set LAN access: %s" % e, status=502) from e
    ctx.drop_state("client:%s" % inp.name, "net")
    actual = bool(
        next(
            (c.get("has_lan", want) for c in res.get("split_clients") or [] if c.get("name") == inp.name),
            want,
        )
    )
    changed = tuple(str(x) for x in (res.get("clients_changed") or []))
    ctx.log_action(
        "client_lan_access",
        inp.name,
        result="ok",
        lan="on" if actual else "off",
        changed=",".join(changed) or "-",
    )
    return SetLanAccessResult(name=inp.name, lan_access=actual, clients_changed=changed)


@operation(
    "clients.set_expiry",
    mode="write",
    summary="Set or clear a client's automatic expiry timestamp.",
    input_type=SetExpiryInput,
    output_type=SetExpiryResult,
    errors=("invalid_name", "invalid_expiry"),
)
def set_client_expiry(ctx: OpContext, inp: SetExpiryInput) -> SetExpiryResult:
    if not valid_name(inp.name):
        raise CoreError("invalid_name", "Invalid client name.", status=404)
    expires = _parse_expiry(ctx.container, inp.expiry, inp.at)
    ctx.container.clientmeta.set_expiry(inp.name, expires)
    ctx.drop_state("client:%s" % inp.name)
    ctx.log_action("expiry", inp.name, expires=expires or "never")
    return SetExpiryResult(name=inp.name, expires=expires)


@operation(
    "clients.set_usage_cap",
    mode="write",
    summary="Set or clear a client's optional monthly data usage cap.",
    input_type=SetUsageCapInput,
    output_type=SetUsageCapResult,
    errors=("invalid_name", "not_found", "invalid_cap", "helper_failed"),
)
def set_client_usage_cap(ctx: OpContext, inp: SetUsageCapInput) -> SetUsageCapResult:
    if not valid_name(inp.name):
        raise CoreError("invalid_name", "Invalid client name.", status=404)
    if ctx.container.status.find_client(inp.name) is None:
        raise CoreError("not_found", "Client not found.", status=404)
    cap, error = usagemod.parse_cap_gib(inp.cap_gib)
    if error or cap is None:
        raise CoreError("invalid_cap", error or "Enter the monthly cap as a number of GiB.", status=400)
    ctx.container.clientmeta.set_usage_cap(inp.name, cap)
    ctx.drop_state("client:%s" % inp.name)
    ctx.log_action("usage_cap", inp.name, cap_bytes=cap or "none")
    return SetUsageCapResult(
        name=inp.name,
        cap_bytes=cap,
        cap_gib=usagemod.cap_gib_value(cap),
        cap_h=human_bytes(cap) if cap else "",
    )


@operation(
    "clients.bulk",
    mode="write",
    summary="Run a bulk action (enable, disable, expiry, rewrite-dns, remove) across selected clients.",
    input_type=BulkClientsInput,
    output_type=BulkClientsResult,
    errors=("invalid_action", "empty_selection", "invalid_expiry", "confirmation_mismatch"),
)
def bulk_clients(ctx: OpContext, inp: BulkClientsInput) -> BulkClientsResult:
    action = inp.action.strip()
    if action not in BULK_ACTIONS:
        raise CoreError("invalid_action", "Choose a bulk action.", status=400)
    names = list(dict.fromkeys(n.strip() for n in inp.names if n and n.strip()))
    if not names:
        raise CoreError("empty_selection", "Select at least one client first.", status=400)
    expires = 0
    if action == "expiry":
        expires = _parse_expiry(ctx.container, inp.expiry, inp.at)
    if action == "remove" and inp.confirm.strip() != str(len(names)):
        raise CoreError(
            "confirmation_mismatch",
            "Type the number of selected clients to confirm removal.",
            status=400,
        )
    try:
        snap = ctx.container.status.snapshot()
        existing = {c["name"]: c for c in snap.get("clients", [])}
    except HelperError as e:
        return BulkClientsResult(
            action=action,
            results=[{"name": n, "ok": False, "error": str(e)} for n in names],
            revoke_reveal=False,
        )

    results: list[dict[str, Any]] = []
    now = int(ctx.container.clock.time())

    if action == "rewrite-dns":
        valid: list[str] = []
        for name in names:
            if not valid_name(name):
                results.append({"name": name[:40], "ok": False, "error": "Invalid client name"})
            elif name not in existing:
                results.append({"name": name, "ok": False, "error": "Client not found"})
            else:
                valid.append(name)
        if valid:
            try:
                res = ctx.container.helper_client.json("dns-rewrite", *["client=%s" % n for n in valid])
            except (HelperError, ValueError) as e:
                for name in valid:
                    ctx.log_action("dns_rewrite", name, result="error: %s" % e)
                    results.append({"name": name, "ok": False, "error": str(e)})
            else:
                changed = set(res.get("clients_changed") or [])
                skipped = set(res.get("skipped_split") or [])
                extra_keys = ("dns-bypass", "insights") if (changed or skipped) else ()
                ctx.drop_state(*("client:%s" % n for n in valid), *extra_keys)
                for name in valid:
                    if name in skipped:
                        ctx.log_action("dns_rewrite", name, result="skipped: split tunnel")
                        results.append(
                            {"name": name, "ok": False, "error": "Split tunnel clients have no DNS line"}
                        )
                    else:
                        ctx.log_action("dns_rewrite", name, changed="yes" if name in changed else "no")
                        results.append({"name": name, "ok": True, "error": ""})
        by_n = {r["name"]: r for r in results}
        ordered = [by_n[k] for n in names if (k := (n[:40] if not valid_name(n) else n)) in by_n]
        return BulkClientsResult(action=action, results=ordered, revoke_reveal=False)

    revoke_reveal = False
    any_changed = False
    for name in names:
        if not valid_name(name):
            results.append({"name": name[:40], "ok": False, "error": "Invalid client name"})
            continue
        if name not in existing:
            results.append({"name": name, "ok": False, "error": "Client not found"})
            continue
        if action == "expiry":
            ctx.container.clientmeta.set_expiry(name, expires)
            forget_client_caches(name)
            ctx.log_action("expiry", name, expires=expires or "never")
            results.append({"name": name, "ok": True, "error": ""})
            any_changed = True
            continue
        if action == "enable":
            entry = ctx.container.clientmeta.load().get(name) or {}
            if expiry_status(entry, now)["state"] == "expired":
                error = "Expired: set a new expiry first"
                ctx.log_action("enable", name, result="error: %s" % error)
                results.append({"name": name, "ok": False, "error": error})
                continue
            verb, action_label = "on", "enable"
        elif action == "disable":
            verb, action_label = "off", "disable"
        else:
            verb, action_label = "remove", "remove"
        try:
            ctx.container.helper(verb, name)
        except HelperError as e:
            ctx.log_action(action_label, name, result="error: %s" % e)
            results.append({"name": name, "ok": False, "error": str(e)})
            continue
        ctx.log_action(action_label, name)
        forget_client_caches(name)
        any_changed = True
        done: dict[str, Any] = {"name": name, "ok": True, "error": ""}
        if verb in ("off", "remove"):
            revoke_reveal = True
        if verb == "off":
            try:
                ctx.container.invites.revoke_client(name)
            except OSError as e:
                ctx.log_action("disable", name, result="error: invite link stayed: %s" % e)
                done = {"name": name, "ok": False, "error": "Disabled, but its invite link still works."}
        if verb == "remove":
            left = _end_access(ctx, name)
            ctx.container.clientmeta.forget(name)
            address = str(existing[name].get("ip") or "")
            _stop_managing(ctx, address)
            from opsdesk.core.online import switch_off_removed

            warnings = left + switch_off_removed(ctx, address)
            if warnings:
                done["warnings"] = warnings
        results.append(done)
    if any_changed:
        ctx.drop_state()
    if action == "remove" and any(r["ok"] for r in results):
        maybe_zone_reconcile(ctx.container)
    return BulkClientsResult(action=action, results=results, revoke_reveal=revoke_reveal)


@operation(
    "clients.get_config",
    mode="read",
    summary="Read a client's WireGuard configuration text.",
    input_type=GetConfigInput,
    output_type=GetConfigResult,
    errors=("invalid_name", "not_found", "own_key"),
)
def get_client_config(ctx: OpContext, inp: GetConfigInput) -> GetConfigResult:
    if not valid_name(inp.name):
        raise CoreError("invalid_name", "Invalid client name.", status=404)
    try:
        raw = ctx.container.helper("conf", inp.name)
    except HelperError as e:
        raise CoreError("not_found", str(e) or "Client not found.", status=404) from e
    conf = raw.decode() if isinstance(raw, bytes) else str(raw)
    if "PrivateKey" not in conf:
        raise CoreError("own_key", OWN_KEY, status=409)
    if inp.log_as:
        ctx.log_action(inp.log_as, inp.name)
    return GetConfigResult(name=inp.name, config=conf)


@operation(
    "clients.list",
    mode="read",
    summary="List all VPN clients with live status, metadata, traffic, and interface uptime.",
    input_type=ListClientsInput,
    output_type=ListClientsResult,
    errors=("helper_failed",),
)
def list_clients(ctx: OpContext, inp: ListClientsInput) -> ListClientsResult:
    now = float(ctx.container.clock.time() if inp.now is None else inp.now)
    rows = client_list_rows(ctx.container, now=now, with_spark=inp.with_spark)
    since = ctx.container.status.interface_since()
    return ListClientsResult(
        clients=rows,
        time=int(now),
        interface_since=since,
        interface_since_ago=ago(since, now) if since else "",
        interface_since_abs=abs_time(since),
    )


@operation(
    "clients.export_csv",
    mode="read",
    summary="Export all or selected VPN clients to CSV text.",
    input_type=ExportCsvInput,
    output_type=ExportCsvResult,
    errors=("helper_failed",),
)
def export_clients_csv(ctx: OpContext, inp: ExportCsvInput) -> ExportCsvResult:
    rows = client_list_rows(ctx.container, with_spark=False)
    if inp.names:
        wanted = {n.strip() for n in inp.names if valid_name(n.strip())}
        rows = [r for r in rows if r["name"] in wanted]
    rows = sorted(rows, key=lambda r: _natural_key(r["name"]))
    now = ctx.container.clock.time()
    month: dict[str, int] = {}
    try:
        bounds = usagemod.month_bounds(now)
        got = history_store(ctx.container).traffic_between(bounds["start"], bounds["end"])
        month = {name: rx + tx for name, (rx, tx) in got.items()}
    except Exception as e:  # noqa: BLE001 - CSV export must still work without history
        degraded(log, "clients CSV history", e)
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow(["name", "ip", "type", "owner", "note", "created", "last_seen", "traffic_this_month"])
    for r in rows:
        writer.writerow(
            [
                r["name"],
                r["ip"],
                r["type"],
                r["owner"],
                r["note"],
                r["created"],
                r["handshake_abs"] if r["last_seen"] else "never",
                human_bytes(month.get(r["name"], 0)),
            ]
        )
    ctx.log_action("clients_export", result="ok", clients=len(rows))
    return ExportCsvResult(csv_text=out.getvalue(), count=len(rows))


@dataclass(frozen=True)
class SheetLiveResult:
    payload: dict[str, Any]


@operation(
    "clients.sheet_live",
    mode="read",
    summary="Read one client's sheet-refresh payload: cached base data plus live up/down rates.",
    input_type=ClientNameInput,
    output_type=SheetLiveResult,
    errors=("invalid_name", "not_found", "unavailable"),
)
def sheet_live(ctx: OpContext, inp: ClientNameInput) -> SheetLiveResult:
    """Rates follow the Overview: up = rx (what the device sent), down = tx (what it received)."""
    if not valid_name(inp.name):
        raise CoreError("invalid_name", "Invalid client name.", status=404)
    base = cached(
        "client:%s" % inp.name,
        lambda: client_sheet_payload(ctx.container, inp.name),
        ttl=CLIENT_CACHE_SECS,
    )
    if base.get("_missing"):
        raise CoreError("not_found", "No such client.", status=404)
    if not base:
        raise CoreError("unavailable", "Client status unavailable", status=502)
    rates = core_rates.current_rates(ctx.container.status.snapshot().get("peers", []))
    up, down = rates.get(base.get("_pubkey", ""), (0.0, 0.0))
    payload = {k: v for k, v in base.items() if not k.startswith("_")}
    return SheetLiveResult(
        payload={
            **payload,
            "up": up,
            "down": down,
            "up_h": core_rates.rate_h(up),
            "down_h": core_rates.rate_h(down),
        }
    )
