"""The one activity timeline and the patching report, for the interface (Flask-free).

`timeline.feed` turns the history event log into rows that carry everything a page shows: a
label, a kind (action, alert or change), a tone and the device the row is about, mapped with the
same rule as `core/devices.py` and `core/attention.py`. The stream's `activity` event carries the
same fields (`decorate_events`), so a live row and a loaded row are identical and the browser only
compares them to its filters. Times are timestamps, the browser writes "3 min ago".
"""

import logging
from collections import Counter
from dataclasses import dataclass
from typing import Any

from opsdesk.container import Container
from opsdesk.core import activity_sources as sources
from opsdesk.core.activity import EVENT_LABELS
from opsdesk.core.attention import _device_lookup
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.core.stores import history_store
from opsdesk.logging_setup import degraded

log = logging.getLogger(__name__)

KINDS = {"actions": "Actions", "alerts": "Alerts", "changes": "Changes"}

EXTRA_LABELS = {
    "patch_wave_stopped": "Update all stopped",
    "patch_reboot_postponed": "Reboot postponed",
    "patch_daily_summary": "Patching daily summary",
    "mount_remounted": "Shared folder remounted",
    "mount_remount_failed": "Shared folder not remounted",
}

ALERT_TYPES = {
    "machine_alert",
    "machine_alert_resolved",
    "machine_ack",
    "tunnel_down",
    "patch_wave_stopped",
    "patch_batch_cancelled",
    "service_down",
    "service_up",
    "heal_ok",
}
CHANGE_TYPES = {"client_online", "client_offline", "tunnel_up", "lan_new_host", "client_expired"}
BAD_TYPES = {"tunnel_down", "patch_wave_stopped", "service_down", "heal_failed"}


def event_kind(etype: str) -> str:
    if etype in ALERT_TYPES or etype.endswith("_failed"):
        return "alerts"
    if etype in CHANGE_TYPES:
        return "changes"
    return "actions"


def event_tone(etype: str) -> str:
    if etype in BAD_TYPES or etype.endswith("_failed"):
        return "bad"
    if etype in ("machine_alert", "patch_batch_cancelled", "client_expired"):
        return "warn"
    if etype in ("machine_alert_resolved", "tunnel_up", "backup_drill_ok"):
        return "ok"
    return "idle"


def event_label(etype: str) -> str:
    return EVENT_LABELS.get(etype) or EXTRA_LABELS.get(etype) or etype.replace("_", " ").capitalize()


def _names(container: Container) -> dict[str, tuple[str, str]]:
    """Every name an event can carry (VPN client or machine) -> (device id, device name)."""
    out: dict[str, tuple[str, str]] = {}
    try:
        snap = container.status.snapshot()
        for c in snap.get("clients") or []:
            if c.get("name"):
                out[str(c["name"])] = (str(c["name"]), str(c["name"]))
    except Exception as e:  # noqa: BLE001 - rows are still listed, just without device links
        degraded(log, "VPN clients for the timeline", e)
    host_device, host_name = _device_lookup(container)
    for hid, dev in host_device.items():
        out[host_name.get(hid) or hid] = (dev, host_name.get(hid) or dev)
    return out


def _device_of(ev: dict[str, Any], names: dict[str, tuple[str, str]]) -> tuple[str, str]:
    client = str(ev.get("client") or "")
    if client in names:
        return names[client]
    detail = str(ev.get("detail") or "")
    best = ""
    for name in names:
        if (
            len(name) > len(best)
            and detail.startswith(name)
            and detail[len(name) : len(name) + 1] in (":", " ")
        ):
            best = name
    return names[best] if best else ("", "")


def decorate_events(container: Container, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Add label, kind, tone and device to history rows (stream and feed share this)."""
    names = _names(container) if rows else {}
    out = []
    for r in rows:
        dev_id, dev_name = _device_of(r, names)
        etype = str(r.get("type") or "")
        out.append(
            {
                **r,
                "label": event_label(etype),
                "kind": event_kind(etype),
                "tone": event_tone(etype),
                "category": sources.event_category(etype),
                "device": dev_id,
                "device_name": dev_name,
            }
        )
    return out


@dataclass(frozen=True)
class TimelineInput:
    kind: str = ""
    device: str = ""
    since_hours: int = 0
    category: str = ""
    search: str = ""
    limit: int = 200


@dataclass(frozen=True)
class TimelineResult:
    events: list[dict[str, Any]]
    total: int
    alerts: int
    categories: list[dict[str, Any]]
    kinds: dict[str, str]
    devices: list[dict[str, str]]
    time: int


@operation(
    "timeline.feed",
    mode="read",
    summary="Events, update runs and who did what, newest first; by category, device, age or text.",
    input_type=TimelineInput,
    output_type=TimelineResult,
)
def timeline_feed(ctx: OpContext, inp: TimelineInput) -> TimelineResult:
    """Without a category, devices connecting and routine background work are left out; `categories`
    says how many there are. `category` "all" shows everything."""
    c = ctx.container
    now = int(c.clock.time())
    names = _names(c)
    events = decorate_events(c, history_store(c).events(limit=5000))
    more: list[dict[str, Any]] = []
    for what, rows in (("update runs", sources.run_rows), ("the action log", sources.action_rows)):
        try:
            more += rows(c)
        except Exception as e:  # noqa: BLE001 - the other sources are still worth showing
            degraded(log, "%s for the timeline" % what, e)
    for r in more:
        r["device"], r["device_name"] = names.get(r["client"], ("", ""))
    # An update run is also noted as an event: keep the run, which knows more.
    ran = [(r["device"], r["ts"]) for r in more if "run_id" in r]
    events = [
        e
        for e in events
        if not (
            e["type"].startswith(sources.RUN_EVENTS)
            and any(d == e["device"] and abs(t - int(e["ts"])) < 900 for d, t in ran)
        )
    ]
    events = sorted(events + more, key=lambda e: int(e["ts"]), reverse=True)
    if inp.device:
        events = [e for e in events if e["device"] == inp.device]
    if inp.since_hours > 0:
        cutoff = now - inp.since_hours * 3600
        events = [e for e in events if int(e["ts"]) >= cutoff]
    if inp.search.strip():
        want = inp.search.lower().split()
        keys = ("label", "detail", "client", "device_name", "who", "ip")
        events = [
            e for e in events if all(w in " ".join(str(e.get(k) or "") for k in keys).lower() for w in want)
        ]
    count = Counter(str(ev["category"]) for ev in events)
    alerts = sum(e["kind"] == "alerts" for e in events)
    if inp.kind in KINDS:
        events = [e for e in events if e["kind"] == inp.kind]
    elif inp.category in sources.CATEGORIES:
        events = [e for e in events if e["category"] == inp.category]
    elif inp.category != "all":
        events = [e for e in events if e["category"] not in sources.QUIET or e["kind"] == "alerts"]
    by_id: dict[str, str] = {}
    for i, n in names.values():
        by_id.setdefault(i, n)  # one entry per device id
    devices = sorted(({"id": i, "name": n} for i, n in by_id.items()), key=lambda d: d["name"].lower())
    return TimelineResult(
        events=events[: max(1, min(inp.limit, 1000))],
        total=len(events),
        alerts=alerts,
        categories=[
            {"key": k, "label": label, "count": count[k], "quiet": k in sources.QUIET}
            for k, label in sources.CATEGORIES.items()
        ],
        kinds=KINDS,
        devices=devices,
        time=now,
    )


@dataclass(frozen=True)
class RunLogInput:
    run_id: int


@dataclass(frozen=True)
class RunLogResult:
    log: str


@operation(
    "timeline.run_log",
    mode="read",
    summary="The saved output of one update run.",
    input_type=RunLogInput,
    output_type=RunLogResult,
    errors=("not_found",),
)
def run_log(ctx: OpContext, inp: RunLogInput) -> RunLogResult:
    rows = ctx.container.patching.store.runs_after_id(inp.run_id - 1)
    if not rows or int(rows[0]["id"]) != inp.run_id:
        raise CoreError("not_found", "That update run is no longer kept.", status=404)
    return RunLogResult(log=str(rows[0]["log_excerpt"] or ""))


# ------------------------------------------------------------------ the AI audit as a live job
def audit_job(container: Container) -> dict[str, Any]:
    """The AI audit as a keyed `job` record: it changes (and the stream sends it) with each step."""
    ai = container.ai
    try:
        prog = ai.progress()
        running = bool(prog.get("status") == "running" and ai.busy())
    except Exception as e:  # noqa: BLE001 - the job record must never break the stream
        degraded(log, "AI audit progress", e)
        prog, running = {}, False
    status = (
        "running" if running else ("idle" if prog.get("status") in (None, "", "running") else prog["status"])
    )
    steps = [
        {"name": str(s.get("name") or ""), "ok": bool(s.get("ok"))}
        for s in (prog.get("progress") or [])[-12:]
        if isinstance(s, dict)
    ]
    usage = prog.get("usage") or {}
    return {
        "id": "ai_audit",
        "kind": "ai_audit",
        "label": "AI audit",
        "status": status,
        "running": running,
        "report_id": str(prog.get("report_id") or ""),
        "started": int(prog.get("started") or 0),
        "note": str(prog.get("note") or ""),
        "tool_calls": len(prog.get("progress") or []),
        "input_tokens": int(usage.get("input_tokens") or 0),
        "output_tokens": int(usage.get("output_tokens") or 0),
        "steps": steps,
    }


@dataclass(frozen=True)
class AuditJobInput:
    pass


@dataclass(frozen=True)
class AuditJobResult:
    job: dict[str, Any]
    time: int


@operation(
    "timeline.audit_job",
    mode="read",
    summary="The AI audit as a job record: running or not, its steps so far and its report id.",
    input_type=AuditJobInput,
    output_type=AuditJobResult,
)
def audit_job_view(ctx: OpContext, _inp: AuditJobInput) -> AuditJobResult:
    return AuditJobResult(job=audit_job(ctx.container), time=int(ctx.container.clock.time()))
