"""Activity feed, monthly usage report and the minute collector (Flask-free)."""

import datetime
import logging
import shutil
from dataclasses import dataclass
from typing import Any

from opsdesk import alerts as alertmod
from opsdesk import history as histmod
from opsdesk.container import Container
from opsdesk.core import actions as core_actions
from opsdesk.core import sealing, vpn_providers
from opsdesk.core.clients import ONLINE_SECS
from opsdesk.core.context import OpContext
from opsdesk.core.links import link_troubles
from opsdesk.core.registry import operation
from opsdesk.core.stores import history_store
from opsdesk.errors import HelperError
from opsdesk.formatting import abs_time, ago, human_bytes
from opsdesk.logging_setup import degraded
from opsdesk.services import usage as usagemod
from opsdesk.services.updates import version_key

log = logging.getLogger(__name__)
LINK_ALERT_SECS = 150  # an exit node must be quiet this long: a short break or a restart is no alert

EVENT_LABELS = {
    "client_online": "Came online",
    "client_offline": "Went offline",
    "tunnel_up": "Tunnel up",
    "tunnel_down": "Tunnel down",
    "server_restarted": "Server restarted",
    "client_added": "Client added",
    "client_removed": "Client removed",
    "client_enabled": "Client enabled",
    "client_disabled": "Client disabled",
    "client_expired": "Client expired",
    "patch_run_completed": "Patch run completed",
    "patch_run_failed": "Patch run failed",
    "patch_stack_completed": "Stack update completed",
    "patch_stack_failed": "Stack update failed",
    "patch_reboot_completed": "Host back after reboot",
    "patch_reboot_failed": "Host did not come back after reboot",
    "patch_host_enrolled": "Host enrolled for patching",
    "patch_batch_completed": "Update all finished",
    "patch_batch_failed": "Update all failed",
    "patch_batch_cancelled": "Update all stopped",
    "update_completed": "Update completed",
    "update_failed": "Update failed",
    "update_rolled_back": "Update rolled back",
    "lan_new_host": "New device at home",
    "machine_alert": "Host alert",
    "machine_alert_resolved": "Host alert resolved",
    "machine_ack": "Host alert acknowledged",
    "ai_audit": "AI audit completed",
    "backup_drill_ok": "Restore drill passed",
    "backup_drill_failed": "Restore drill failed",
    "terminal_opened": "Terminal opened",
    "terminal_closed": "Terminal closed",
    "service_down": "Service went down",
    "service_up": "Service is back",
    "heal_ok": "Fixed by OpsDesk",
    "heal_failed": "The fix did not help",
}


# ------------------------------------------------------------------ helpers
def _bucket_points(
    hist: histmod.History, client: str, table: str, buckets: int, bucket_secs: int, now: int
) -> list[dict[str, Any]]:
    """Zero-filled traffic series for the last `buckets` buckets, chart-ready."""
    floor = histmod.hour_floor if bucket_secs == 3600 else histmod.day_floor
    last = floor(int(now))
    starts = [last - (buckets - 1 - i) * bucket_secs for i in range(buckets)]
    got = {r["start"]: r for r in hist.traffic_series(client, table, starts[0])}
    fmt = "%m-%d %H:%M" if bucket_secs == 3600 else "%Y-%m-%d"
    rows: list[dict[str, Any]] = []
    peak = 0
    for s in starts:
        r = got.get(s, {"rx": 0, "tx": 0})
        peak = max(peak, r["rx"] + r["tx"])
        rows.append(
            {
                "start": s,
                "label": (
                    datetime.datetime.fromtimestamp(s).strftime(fmt)
                    if bucket_secs == 3600
                    else datetime.datetime.fromtimestamp(s, datetime.UTC).strftime(fmt)
                ),
                "rx": r["rx"],
                "tx": r["tx"],
                "rx_h": human_bytes(r["rx"]),
                "tx_h": human_bytes(r["tx"]),
            }
        )
    for i, r in enumerate(rows):
        r["x"] = i * 100.0 / buckets
        r["w"] = 100.0 / buckets * 0.82
        r["rx_pct"] = (100.0 * r["rx"] / peak) if peak else 0.0
        r["tx_pct"] = (100.0 * r["tx"] / peak) if peak else 0.0
    return rows


def _usage_caps(container: Container) -> dict[str, int]:
    """{client: monthly cap in bytes} from client metadata; never breaks the page."""
    try:
        return {
            name: int((entry or {}).get("monthly_cap_bytes") or 0)
            for name, entry in container.clientmeta.load().items()
        }
    except Exception as e:  # noqa: BLE001
        degraded(log, "usage caps", e)
        return {}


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


# ------------------------------------------------------------------ inputs and results
@dataclass(frozen=True)
class ClientHistoryInput:
    name: str
    range_key: str = "24h"


@dataclass(frozen=True)
class ClientHistoryResult:
    range: str
    points: list[dict[str, Any]]
    periods: list[dict[str, Any]]
    has_data: bool
    peak: int
    peak_h: str
    half_h: str


@dataclass(frozen=True)
class FeedInput:
    client: str = ""
    type: str = ""
    machine: str = ""
    month: str = ""


@dataclass(frozen=True)
class FeedResult:
    events: list[dict[str, Any]]
    clients: list[str]
    current_names: list[str]
    types: dict[str, str]
    has_data: bool
    usage_rows: list[dict[str, Any]]
    usage_month: dict[str, Any]
    current_month: dict[str, Any]
    prev_month: dict[str, Any]
    next_month: dict[str, Any] | None


@dataclass(frozen=True)
class ExpireInput:
    pass


@dataclass(frozen=True)
class ExpireResult:
    expired: list[str]


@dataclass(frozen=True)
class CollectInput:
    pass


@dataclass(frozen=True)
class CollectResult:
    events: list[dict[str, Any]]
    expired: list[str]
    alerts_sent: int
    deliveries: list[dict[str, Any]]
    morning_due: bool


# ------------------------------------------------------------------ read operations
@operation(
    "activity.client_history",
    mode="read",
    summary="Read one client's traffic chart (24h, 7d or 30d) and its recent online periods.",
    input_type=ClientHistoryInput,
    output_type=ClientHistoryResult,
)
def client_history(ctx: OpContext, inp: ClientHistoryInput) -> ClientHistoryResult:
    rng = inp.range_key if inp.range_key in ("24h", "7d", "30d") else "24h"
    hist = history_store(ctx.container)
    now = int(ctx.container.clock.time())
    if rng == "24h":
        points = _bucket_points(hist, inp.name, "hourly", 24, 3600, now)
    elif rng == "7d":
        points = _bucket_points(hist, inp.name, "daily", 7, 86400, now)
    else:
        points = _bucket_points(hist, inp.name, "daily", 30, 86400, now)
    peak = max((p["rx"] + p["tx"] for p in points), default=0)
    periods = hist.online_periods(inp.name, now - 7 * 86400)[-10:]
    for p in periods:
        p["start_abs"], p["end_abs"] = abs_time(p["start"]), abs_time(p["end"])
        p["ago"] = ago(p["start"], now)
    return ClientHistoryResult(
        range=rng,
        points=points,
        periods=periods,
        has_data=hist.has_samples(),
        peak=peak,
        peak_h=human_bytes(peak),
        half_h=human_bytes(peak / 2),
    )


@operation(
    "activity.feed",
    mode="read",
    summary="Read the activity feed (filterable by client, event type or host) and the monthly usage report.",
    input_type=FeedInput,
    output_type=FeedResult,
)
def feed(ctx: OpContext, inp: FeedInput) -> FeedResult:
    c = ctx.container
    hist = history_store(c)
    machine_filter = inp.machine.strip()
    try:
        current_names = {x["name"] for x in c.status.snapshot()["clients"]}
    except Exception as exc:  # noqa: BLE001 - the page still works from history alone
        degraded(log, "activity client list", exc)
        current_names = set()
    try:
        names = sorted(set(hist.known_clients()) | current_names)
    except Exception as exc:  # noqa: BLE001 - usage still works from the snapshot names
        degraded(log, "activity history client list", exc)
        names = sorted(current_names)
    if machine_filter:
        events = [
            e
            for e in hist.events(client=machine_filter, etype=inp.type or None, limit=300)
            if e["type"].startswith("machine_")
        ][:100]
    else:
        events = hist.events(inp.client or None, inp.type or None, limit=100)
    now = int(c.clock.time())
    for e in events:
        e["ago"] = ago(e["ts"], now)
        e["abs"] = abs_time(e["ts"])
        e["label"] = EVENT_LABELS.get(e["type"], e["type"])
    current_month = usagemod.month_bounds(now)
    selected = usagemod.parse_month(inp.month or None) or current_month
    prev_month = usagemod.shift_month(selected, -1)
    next_month = usagemod.shift_month(selected, 1) if selected["key"] < current_month["key"] else None
    try:
        usage_rows = usagemod.all_clients_month(hist, names, selected, cap_bytes=_usage_caps(c))
    except Exception as e:  # noqa: BLE001 - the monthly report must never break Activity
        degraded(log, "activity usage report", e)
        usage_rows = []
    return FeedResult(
        events=events,
        clients=names,
        current_names=sorted(current_names),
        types=EVENT_LABELS,
        has_data=hist.has_samples() or bool(events),
        usage_rows=usage_rows,
        usage_month=selected,
        current_month=current_month,
        prev_month=prev_month,
        next_month=next_month,
    )


# ------------------------------------------------------------------ write operations
@operation(
    "activity.expire_clients",
    mode="write",
    summary="Switch off clients whose expiry has passed, once each.",
    input_type=ExpireInput,
    output_type=ExpireResult,
)
def expire_clients(ctx: OpContext, _inp: ExpireInput) -> ExpireResult:
    c = ctx.container
    return ExpireResult(expired=expire_due_clients(c, int(c.clock.time()), c.status.snapshot()))


@operation(
    "activity.collect",
    mode="write",
    summary=(
        "Run one minute-collector pass: sample the snapshot, detect events, collect host metrics, "
        "DNS counts and service checks, expire clients, evaluate and send alerts."
    ),
    input_type=CollectInput,
    output_type=CollectResult,
)
def collect(ctx: OpContext, _inp: CollectInput) -> CollectResult:
    return collect_history(ctx)


# The alerts this collector alone raises, so it alone ends the ones that can no longer clear.
OWN_ALERTS = ("client_offline_long", "link_down", "heal_failed", "disk_low", "dns_down", "tunnel_down")


def _over(
    key: str,
    events: dict[str, Any],
    conditions: dict[str, Any],
    unchecked: set[str],
    checks: dict[str, Any] | None,
) -> bool:
    """A saved alert that ends without a message: it was switched off, or what it is about is gone.
    A check that only failed to run keeps it."""
    base, _, rest = key.partition(":")
    if base not in (*OWN_ALERTS, "service_down", "service_cert", "lan_unknown"):
        return False
    setting = events.get(base, True)
    if not (setting.get("enabled") if isinstance(setting, dict) else setting):
        return True
    if key in conditions or base == "lan_unknown":
        return False
    if base in ("service_down", "service_cert"):
        if checks is None:
            return False
        if rest not in checks:
            return True
        last = (checks[rest] or {}).get("latest") or {}
        return base == "service_cert" and last.get("state") == "up" and not last.get("cert_end")
    return base not in unchecked


def collect_history(ctx: OpContext) -> CollectResult:
    """One collector run (docker/jobs.sh): sample one snapshot, store it,
    detect events, evaluate alerts, switch off expired clients. Never raises for delivery problems."""
    c = ctx.container
    cfg = c.config
    snap = c.status.snapshot()
    now = int(c.clock.time())
    try:
        since = c.helper_client.json("status").get("since")
    except HelperError, ValueError, AttributeError:
        since = None
    hist = history_store(c)
    emitted = hist.collect(snap, since=since, now=now)
    try:  # lines the root helper daemon and docker/jobs.sh wrote to their own file
        from opsdesk.core import logs as core_logs

        core_logs.ingest_system_log(c, now)
    except Exception as e:  # noqa: BLE001 - reading system.log must never break the minute collector
        degraded(log, "system log ingest", e)
    try:  # for the daily news: which public addresses devices use
        from opsdesk.core import daily

        daily.note_addresses(c, now, snap)
    except Exception as e:  # noqa: BLE001 - counting must never break the minute collector
        degraded(log, "addresses devices connect from", e)
    try:
        c.monitoring.collect_all(timeout=20)
    except Exception as e:  # noqa: BLE001 - monitoring must never break the minute collector
        degraded(log, "host metrics collection", e)
    try:  # DNS query counts: dnsmasq's in-memory log, counted and emptied every minute
        c.helper_client.json("dns-stats-collect")
    except Exception as e:  # noqa: BLE001 - counting must never break collection
        degraded(log, "DNS query counts", e)
    service_results = []
    unchecked: set[str] = set()  # kinds of alert whose check could not run this time
    try:  # service checks for things on the VPN/LAN, run from this server through the helper
        service_results = c.service_checks.collect_all(now)
        for etype, text in c.service_checks.events(service_results):
            log.info("%s: %s", etype, text)
            if c.patching.record_event is not None:
                c.patching.record_event(now, etype, text)
    except Exception as e:  # noqa: BLE001 - checks must never break the minute collector
        degraded(log, "service checks", e)
    expired_now = expire_due_clients(c, now, snap)
    try:  # a join command that was never used must not leave a working VPN profile behind
        from opsdesk.core import patching as core_patching

        core_patching.drop_unused_joins(ctx)
    except Exception as e:  # noqa: BLE001 - tidying must never break the minute collector
        degraded(log, "unused join commands", e)
    try:  # a public site of something removed must not stay forwarded
        from opsdesk.core import online as core_online

        core_online.switch_off_removed(ctx)
    except Exception as e:  # noqa: BLE001 - tidying must never break the minute collector
        degraded(log, "public sites of removed servers", e)
    try:  # "<host> reboots in 30 min" with a Postpone link (scheduled patching reboots)
        core_actions.reboot_notices(c, now)
    except Exception as e:  # noqa: BLE001 - a notice must never break the minute collector
        degraded(log, "reboot notices", e)
    aset = alertmod.load_settings(cfg.alerts_file)
    ev, conditions = aset["events"], {}
    iface_up = bool((snap.get("interface") or {}).get("up"))
    if ev.get("tunnel_down"):
        conditions["tunnel_down"] = (not iface_up, "")
    if ev.get("tunnel_up") and any(e["type"] == "tunnel_up" for e in emitted):
        conditions["tunnel_up"] = (True, "")
    peers = {p["pubkey"]: p for p in snap.get("peers", [])}

    def client_state(name: str) -> tuple[dict[str, Any], bool, int] | None:
        cl = next((x for x in snap.get("clients", []) if x["name"] == name), None)
        if not cl:
            return None
        p = peers.get(cl["pubkey"])
        hs = int(p["handshake"]) if p else 0
        online = bool(cl.get("enabled") and p and hs and now - hs < ONLINE_SECS)
        return cl, online, hs

    long_cfg = ev.get("client_offline_long") or {}
    if long_cfg.get("enabled") and long_cfg.get("client"):
        got = client_state(long_cfg["client"])
        if got:
            cl, online, hs = got
            since_off = hs or int(cl.get("created") or now)
            minutes = int(long_cfg.get("minutes") or 60)
            conditions["client_offline_long"] = (
                bool(cl.get("enabled") and not online and now - since_off > minutes * 60),
                long_cfg["client"],
            )
    back_cfg = ev.get("client_online_back") or {}
    if (
        back_cfg.get("enabled")
        and back_cfg.get("client")
        and any(e["type"] == "client_online" and e["client"] == back_cfg["client"] for e in emitted)
    ):
        conditions["client_online_back"] = (True, back_cfg["client"])
    if ev.get("client_expired", True):
        for name in expired_now:
            conditions["client_expired:%s" % name] = (True, name)
    if ev.get("client_usage_cap", True):
        try:
            bounds = usagemod.month_bounds(now)
            totals = hist.traffic_between(bounds["start"], bounds["end"])
            entries = c.clientmeta.load()
            conditions.update(usagemod.cap_conditions(entries, totals, now))
        except Exception as e:  # noqa: BLE001 - cap alerts must never break collection
            degraded(log, "client usage caps", e)
    disk_cfg = ev.get("disk_low") or {}
    if disk_cfg.get("enabled"):
        try:
            free_mb = shutil.disk_usage(cfg.state).free // (1024 * 1024)
        except OSError:
            free_mb = None
        if free_mb is not None:
            conditions["disk_low"] = (free_mb < int(disk_cfg.get("threshold_mb") or 512), cfg.state)
        else:
            unchecked.add("disk_low")
    if ev.get("dns_down"):
        try:
            servers = c.helper_client.json("dns-status").get("dns_servers") or []
        except (HelperError, ValueError, AttributeError) as e:
            degraded(log, "DNS servers", e)
            unchecked.add("dns_down")
            servers = []
        down = False
        for server in servers:
            try:
                if not c.helper_client.json("dns-check", server).get("reachable"):
                    down = True
            except (HelperError, ValueError, AttributeError) as e:
                degraded(log, "DNS check %s" % server, e)
                down = True
        if servers:
            conditions["dns_down"] = (down, ", ".join(servers))
    told = c.service_checks.alert_conditions(service_results, now, healing=c.healing)
    for key, value in {**told, **c.healing.alert_conditions()}.items():
        if ev.get(key.split(":")[0], True):
            conditions[key] = value
    if ev.get("lan_unknown", True):
        conditions.update(c.home.alert_conditions())
    if ev.get("link_down", True):
        try:
            links = c.helper_client.json("links-status")
            bad = {x["name"]: x for x in link_troubles(links) if x["secs"] >= LINK_ALERT_SECS}
            for n in links["nodes"]:
                text = [bad[n["name"]]["text"]] if n["name"] in bad else []
                conditions["link_down:%s" % n["name"]] = (bool(text), n["name"], *text)  # type: ignore[assignment]
        except Exception as e:  # noqa: BLE001 - must never break collection
            degraded(log, "exit nodes", e)
            unchecked.add("link_down")
    try:
        c.updates.refresh_app(3600)
    except Exception as e:  # noqa: BLE001 - must never break collection
        degraded(log, "the newest Windows app", e)
    # Daily update check + once-per-version "update available" alert (1.5).
    update_notified = None
    if ev.get("update_available"):
        try:
            uview = c.updates.daily_check() or {}
            latest_v = (uview.get("latest") or {}).get("version", "")
            ucfg = c.updates.load_settings()
            if (
                latest_v
                and version_key(latest_v) > version_key(cfg.version)
                and ucfg["notified_version"] != latest_v
            ):
                conditions["update_available"] = (True, latest_v)
                update_notified = latest_v
        except Exception as e:  # noqa: BLE001 - update check must never break collection
            degraded(log, "daily update check", e)
    checks: dict[str, Any] | None = None  # the service checks there are now, with this run's results
    try:
        results = {r["id"]: r for r in service_results}
        listed = c.service_checks.store.list_checks()
        checks = {x["id"]: results.get(x["id"]) for x in listed if not x["paused"]}
    except Exception as e:  # noqa: BLE001 - must never break collection
        degraded(log, "the list of service checks", e)
    morning_due = False
    try:  # optional daily morning summary: only mark it, docker/jobs.sh runs it in its own loop
        from opsdesk.core import morning as morningmod

        morning_due = morningmod.due(c, now)
        if not morning_due:
            daily.due(c, now)
    except Exception as e:  # noqa: BLE001 - the morning summary flag must never break collection
        degraded(log, "morning summary flag", e)
    path = cfg.alerts_state_file
    with alertmod.locked(path):
        state = alertmod.load_state(path)
        messages, new_cond = alertmod.evaluate(
            conditions,
            state.get("conditions") or {},
            now,
            cooldown=int(aset.get("cooldown_secs") or alertmod.DEFAULT_COOLDOWN),
            server_name=cfg.server_name,
        )
        if update_notified and isinstance(new_cond.get("update_available"), dict):
            # Notified once for this version: keep the condition quiet until a newer one exists.
            new_cond["update_available"]["active"] = False
        state["conditions"] = {
            k: v for k, v in new_cond.items() if not _over(k, ev, conditions, unchecked, checks)
        }
        # Saved before anything is sent: a tap on the first message must find its alert.
        alertmod.queue_messages(state, "activity", messages)
        alertmod.save_json(path, state)
    if update_notified:
        c.updates.mark_notified(update_notified)

    def send(msg: dict[str, Any]) -> list[dict[str, Any]]:
        try:  # signed one-tap links (Acknowledge / the action for this alert)
            core_actions.decorate(c, msg, now)
        except Exception as e:  # noqa: BLE001 - links never block delivery
            degraded(log, "alert action links", e)
        return list(alertmod.send_to_destinations(aset, msg))

    deliveries: list[dict[str, Any]] = alertmod.send_queued(path, "activity", send, now)
    sealing.seal_all(c)
    try:
        vpn_providers.renew_lost(c, now)
    except Exception as e:  # noqa: BLE001 - must never break collection
        degraded(log, "public VPN", e)
    return CollectResult(
        events=emitted,
        expired=expired_now,
        alerts_sent=len(messages),
        deliveries=deliveries,
        morning_due=morning_due,
    )
