"""Live host monitoring: fleet and host pages, charts, alert rules, snooze, retention and the
one-time acknowledge links (Flask-free)."""

import time
from dataclasses import dataclass
from typing import Any

from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.formatting import abs_time, human_bytes
from opsdesk.monitoring_store import FLEET_RULES_KEY

METRICS = ("cpu", "mem", "disk", "load")
CHART_RANGES = ("1h", "24h", "7d")


def _host(container: Container, host_id: str) -> dict[str, Any]:
    host: dict[str, Any] | None = container.monitoring.host(host_id)
    if not host:
        raise CoreError("not_found", "No such host.", status=404)
    return host


def _metric_value(row: dict[str, Any], metric: str) -> float:
    if metric == "cpu":
        return float(row.get("cpu") or 0)
    if metric == "mem":
        return float(row.get("mem") or 0)
    if metric == "disk":
        return float(row.get("disk") or 0)
    return float(row.get("load") or 0)


def _trim(value: Any) -> str:
    num = float(value)
    return str(int(num)) if num == int(num) else ("%.1f" % num)


def _chart(container: Container, view: dict[str, Any], metric: str) -> dict[str, Any]:
    mon = container.monitoring
    payload = view["payload"]
    rules = view["rules"]
    vcpus = int((payload.get("host") or {}).get("vcpus") or 1)
    scale = 100.0
    rows = view["series"]
    if metric == "load":
        peak = max([float(r.get("load") or 0) for r in rows] + [rules["load_mult"] * vcpus, 1])
        scale = max(peak * 1.2, 1.0)
    if metric == "cpu":
        threshold = rules["cpu"]
    elif metric == "mem":
        threshold = rules["mem"]
    elif metric == "disk":
        threshold = rules["disk_warn"]
    else:
        threshold = rules["load_mult"] * vcpus
    now = mon._now()
    range_key = view["range_key"]
    bucket = 60 if range_key == "1h" else (300 if range_key == "24h" else 3600)
    hosts = mon.hosts()
    by_host = []
    for h in hosts:
        series = rows if h["id"] == view["host"]["id"] else mon.store.series(h["id"], range_key, now)
        by_host.append({(int(r["ts"]) // bucket) * bucket: _metric_value(r, metric) for r in series})
    fleet_points = []
    for i, row in enumerate(rows):
        key = (int(row["ts"]) // bucket) * bucket
        vals = [m[key] for m in by_host if key in m]
        if vals:
            fleet_points.append((i, sum(vals) / len(vals)))

    def x_at(i: int, n: int) -> float:
        return 56 + (1124.0 * i / max(1, n - 1))  # viewBox 1200 wide: about 1:1 on a desktop

    def y_at(v: float) -> float:
        return 184 - (168.0 * min(scale, max(0.0, v)) / scale)

    n = len(rows)
    points = [(x_at(i, n), y_at(_metric_value(r, metric))) for i, r in enumerate(rows)]
    fpoints = [(x_at(i, n), y_at(v)) for i, v in fleet_points]
    dots = [
        {
            "x": round(points[i][0], 1),
            "y": round(points[i][1], 1),
            "value": round(_metric_value(r, metric), 1),
            "time": abs_time(r["ts"]),
        }
        for i, r in enumerate(rows)
    ][:360]
    labels = []
    if rows:
        picks = [0, n // 2, n - 1] if n > 2 else list(range(n))
        fmt = "%H:%M" if range_key == "1h" else ("%H:%M" if range_key == "24h" else "%m-%d")
        labels = [
            {"x": round(x_at(i, n), 1), "text": time.strftime(fmt, time.localtime(rows[i]["ts"]))}
            for i in picks
        ]
    step = max(1, n // 24)
    table_rows = []
    if rows:
        seen = set()
        for i in list(range(0, n, step)) + [n - 1]:
            if i in seen:
                continue
            seen.add(i)
            table_rows.append(
                {
                    "time": abs_time(rows[i]["ts"]),
                    "value": round(_metric_value(rows[i], metric), 1),
                }
            )
    unit = "%" if metric != "load" else ""
    return {
        "metric": metric,
        "scale": scale,
        "threshold_y": round(y_at(threshold), 1),
        "threshold_label": "%s%s" % (_trim(threshold), unit),
        "points": " ".join("%.1f,%.1f" % p for p in points),
        "fleet_points": " ".join("%.1f,%.1f" % p for p in fpoints),
        "dots": dots,
        "labels": labels,
        "table_rows": table_rows,
        "unit": unit,
        "y_ticks": [
            {
                "y": 184 - 168 * frac,
                "text": "%s%s" % (_trim(scale * frac), unit),
            }
            for frac in (0, 0.25, 0.5, 0.75, 1.0)
        ],
        "has_data": bool(rows),
    }


def _rules_form(rules: dict[str, Any]) -> dict[str, Any]:
    return {
        "cpu": _trim(rules["cpu"]),
        "cpu_for": _trim(rules["cpu_for"] / 60),
        "mem": _trim(rules["mem"]),
        "mem_for": _trim(rules["mem_for"] / 60),
        "disk_warn": _trim(rules["disk_warn"]),
        "disk_critical": _trim(rules["disk_critical"]),
        "load_mult": _trim(rules["load_mult"]),
        "load_for": _trim(rules["load_for"] / 60),
        "unreachable_for": _trim(rules["unreachable_for"] / 60),
        "services": "\n".join(rules.get("services") or []),
        "notify_mode": rules.get("notify_mode") or "default",
        "notify_topic": rules.get("notify_topic") or "",
    }


def _tiles(payload: dict[str, Any], rules: dict[str, Any]) -> list[dict[str, Any]]:
    disk = payload.get("disk") or {}
    root = disk.get("root") or {}
    worst = disk.get("worst") or root
    cpu = float(payload.get("cpu") or 0)
    mem = float((payload.get("mem") or {}).get("pct") or 0)
    disk_pct = float(root.get("pct") or 0)
    worst_pct = float(worst.get("pct") or 0)
    load1 = float((payload.get("load") or {}).get("one") or 0)
    vcpus = int((payload.get("host") or {}).get("vcpus") or 1)
    load_warn = float(rules["load_mult"]) * vcpus
    return [
        {
            "key": "cpu",
            "label": "CPU",
            "value": "%s%%" % _trim(cpu),
            "sub": "%d core%s" % (vcpus, "" if vcpus == 1 else "s"),
            "state": "critical" if cpu >= 95 else ("warning" if cpu >= rules["cpu"] else ""),
            "word": "Critical" if cpu >= 95 else ("High" if cpu >= rules["cpu"] else "OK"),
        },
        {
            "key": "mem",
            "label": "Memory",
            "value": "%s%%" % _trim(mem),
            "sub": "%s of %s"
            % (
                human_bytes((payload.get("mem") or {}).get("used") or 0),
                human_bytes((payload.get("mem") or {}).get("total") or 0),
            ),
            "state": "critical" if mem >= 95 else ("warning" if mem >= rules["mem"] else ""),
            "word": "Critical" if mem >= 95 else ("High" if mem >= rules["mem"] else "OK"),
        },
        {
            "key": "disk",
            "label": "Disk /",
            "value": "%s%%" % _trim(disk_pct),
            "sub": "%s of %s%s"
            % (
                human_bytes(root.get("used") or 0),
                human_bytes(root.get("total") or 0),
                (
                    " · worst %s %s%%" % (worst.get("mount"), _trim(worst_pct))
                    if worst.get("mount") not in (None, "/") and worst_pct > disk_pct
                    else ""
                ),
            ),
            "state": "critical"
            if max(disk_pct, worst_pct) >= rules["disk_critical"]
            else ("warning" if max(disk_pct, worst_pct) >= rules["disk_warn"] else ""),
            "word": "Critical"
            if max(disk_pct, worst_pct) >= rules["disk_critical"]
            else ("Warning" if max(disk_pct, worst_pct) >= rules["disk_warn"] else "OK"),
        },
        {
            "key": "load",
            "label": "Load 1 min",
            "value": "%.2f" % load1,
            "sub": "5 min %.2f · 15 min %.2f"
            % ((payload.get("load") or {}).get("five") or 0, (payload.get("load") or {}).get("fifteen") or 0),
            "state": "critical" if load1 >= load_warn * 1.5 else ("warning" if load1 >= load_warn else ""),
            "word": "Critical" if load1 >= load_warn * 1.5 else ("High" if load1 >= load_warn else "OK"),
        },
    ]


def _active_alerts(container: Container, host: dict[str, Any], rules: dict[str, Any]) -> list[dict[str, Any]]:
    mon = container.monitoring
    out = []
    for key, st in mon.store.alert_state(host["id"]).items():
        if not st.get("active"):
            continue
        wait = {
            "cpu": rules["cpu_for"],
            "mem": rules["mem_for"],
            "load": rules["load_for"],
            "unreachable": rules["unreachable_for"],
        }.get(key, 0)
        out.append(
            {
                "key": key,
                "title": mon._title(host, key),
                "acked": bool(st.get("acked")),
                "acked_by": st.get("acked_by") or "",
                "opened_label": abs_time(st.get("opened_at")),
                "pending": not bool(st.get("last_sent")) and not bool(st.get("acked")),
                "wait_min": _trim(wait / 60) if wait else "",
            }
        )
    return out


# ------------------------------------------------------------------ inputs and results
@dataclass(frozen=True)
class FleetInput:
    pass


@dataclass(frozen=True)
class FleetResult:
    fleet: dict[str, Any]
    fleet_rules: dict[str, Any]
    stats: dict[str, Any]
    now: int


@dataclass(frozen=True)
class HostViewInput:
    host_id: str
    range_key: str = "1h"
    metric: str = "cpu"


@dataclass(frozen=True)
class HostViewResult:
    view: dict[str, Any]
    host: dict[str, Any]
    payload: dict[str, Any]
    chart: dict[str, Any]
    metric: str
    tiles: list[dict[str, Any]]
    services: list[dict[str, Any]]
    processes: list[dict[str, Any]]
    alerts: list[dict[str, Any]]
    rules_form: dict[str, Any]
    maintenance: dict[str, Any] | None
    range_key: str
    now: int


@dataclass(frozen=True)
class HostChartResult:
    chart: dict[str, Any]


@dataclass(frozen=True)
class FleetRulesInput:
    rules: dict[str, str]


@dataclass(frozen=True)
class HostRulesInput:
    host_id: str
    rules: dict[str, str]


@dataclass(frozen=True)
class RulesSavedResult:
    host_id: str
    name: str


@dataclass(frozen=True)
class SnoozeInput:
    host_id: str
    minutes: str = "60"
    reason: str = ""
    clear: bool = False


@dataclass(frozen=True)
class SnoozeResult:
    host_id: str
    name: str
    minutes: int
    cleared: bool


@dataclass(frozen=True)
class RetentionInput:
    raw_hours: str = "48"
    hourly_days: str = "90"
    prune: bool = False


@dataclass(frozen=True)
class RetentionResult:
    pruned_samples: int
    pruned_hourly: int
    pruned: bool


@dataclass(frozen=True)
class AckInput:
    host_id: str
    key: str
    by: str = "admin"


@dataclass(frozen=True)
class AckResult:
    host_id: str
    name: str
    acked: bool


# ------------------------------------------------------------------ operations
@operation(
    "machines.fleet",
    mode="read",
    summary="Read the fleet overview: every host's state, fleet alert defaults and history storage.",
    input_type=FleetInput,
    output_type=FleetResult,
)
def fleet(ctx: OpContext, _inp: FleetInput) -> FleetResult:
    mon = ctx.container.monitoring
    return FleetResult(
        fleet=mon.fleet(),
        fleet_rules=_rules_form(mon.fleet_rules()),
        stats=mon.storage_stats(),
        now=mon._now(),
    )


@operation(
    "machines.host",
    mode="read",
    summary="Read one host's live view: tiles, services, processes, active alerts, rules and a chart.",
    input_type=HostViewInput,
    output_type=HostViewResult,
    errors=("not_found",),
)
def host_view(ctx: OpContext, inp: HostViewInput) -> HostViewResult:
    c = ctx.container
    host = _host(c, inp.host_id)
    metric = inp.metric if inp.metric in METRICS else "cpu"
    view = c.monitoring.host_view(host, inp.range_key)
    chart = _chart(c, view, metric)
    payload = view["payload"] or {}
    rules = view["rules"]
    services = []
    for svc in payload.get("services") or []:
        st = svc.get("state") or "unknown"
        services.append(
            {
                "name": svc.get("name"),
                "state": st,
                "dot": "online" if st == "active" else ("error" if st == "failed" else "offline"),
                "word": st.replace("_", " "),
            }
        )
    return HostViewResult(
        view=view,
        host=host,
        payload=payload,
        chart=chart,
        metric=metric,
        tiles=_tiles(payload, rules),
        services=services,
        processes=(payload.get("processes") or [])[:8],
        alerts=_active_alerts(c, host, rules),
        rules_form=_rules_form(rules),
        maintenance=view.get("maintenance"),
        range_key=view["range_key"],
        now=c.monitoring._now(),
    )


@operation(
    "machines.chart",
    mode="read",
    summary="Read one host's chart data for a metric (cpu, mem, disk, load) and range (1h, 24h, 7d).",
    input_type=HostViewInput,
    output_type=HostChartResult,
    errors=("not_found",),
)
def host_chart(ctx: OpContext, inp: HostViewInput) -> HostChartResult:
    c = ctx.container
    host = _host(c, inp.host_id)
    metric = inp.metric if inp.metric in METRICS else "cpu"
    range_key = inp.range_key if inp.range_key in CHART_RANGES else "1h"
    return HostChartResult(chart=_chart(c, c.monitoring.host_view(host, range_key), metric))


@operation(
    "machines.save_fleet_rules",
    mode="write",
    summary="Validate and save the fleet-wide alert rule defaults.",
    input_type=FleetRulesInput,
    output_type=RulesSavedResult,
    errors=("invalid_rules",),
)
def save_fleet_rules(ctx: OpContext, inp: FleetRulesInput) -> RulesSavedResult:
    try:
        ctx.container.monitoring.save_rules(FLEET_RULES_KEY, inp.rules)
    except ValueError as e:
        raise CoreError("invalid_rules", str(e)) from e
    ctx.log_action("machine_rules", "fleet")
    return RulesSavedResult(host_id=FLEET_RULES_KEY, name="fleet")


@operation(
    "machines.save_host_rules",
    mode="write",
    summary="Validate and save one host's alert rules.",
    input_type=HostRulesInput,
    output_type=RulesSavedResult,
    errors=("not_found", "invalid_rules"),
)
def save_host_rules(ctx: OpContext, inp: HostRulesInput) -> RulesSavedResult:
    host = _host(ctx.container, inp.host_id)
    try:
        ctx.container.monitoring.save_rules(host["id"], inp.rules)
    except ValueError as e:
        raise CoreError("invalid_rules", str(e)) from e
    ctx.log_action("machine_rules", host["name"])
    return RulesSavedResult(host_id=host["id"], name=host["name"])


@operation(
    "machines.snooze",
    mode="write",
    summary="Pause a host's alerts for 1-10080 minutes, or resume them.",
    input_type=SnoozeInput,
    output_type=SnoozeResult,
    errors=("not_found", "invalid_minutes"),
)
def snooze(ctx: OpContext, inp: SnoozeInput) -> SnoozeResult:
    mon = ctx.container.monitoring
    host = _host(ctx.container, inp.host_id)
    if inp.clear:
        mon.pause_alerts(host["id"], 0)
        ctx.log_action("machine_snooze", host["name"], cleared=True)
        return SnoozeResult(host_id=host["id"], name=host["name"], minutes=0, cleared=True)
    try:
        minutes = int(float(inp.minutes))
        if minutes < 1:
            raise ValueError
        mon.pause_alerts(host["id"], minutes, inp.reason)
    except ValueError as e:
        raise CoreError("invalid_minutes", "Pause must be between 1 and 10080 minutes.") from e
    ctx.log_action("machine_snooze", host["name"], minutes=minutes)
    return SnoozeResult(host_id=host["id"], name=host["name"], minutes=minutes, cleared=False)


@operation(
    "machines.save_retention",
    mode="write",
    summary="Save how long raw and hourly host samples are kept, optionally pruning now.",
    input_type=RetentionInput,
    output_type=RetentionResult,
    errors=("invalid_retention",),
)
def save_retention(ctx: OpContext, inp: RetentionInput) -> RetentionResult:
    try:
        raw_hours = int(inp.raw_hours)
        hourly_days = int(inp.hourly_days)
        result = ctx.container.monitoring.save_retention(raw_hours, hourly_days, prune=inp.prune)
    except (TypeError, ValueError) as e:
        raise CoreError("invalid_retention", str(e) or "Retention values must be whole numbers.") from e
    ctx.log_action("machine_retention", raw_hours=raw_hours, hourly_days=hourly_days, prune=inp.prune)
    deleted = result.get("deleted") or {}
    return RetentionResult(
        pruned_samples=int(deleted.get("samples", 0)),
        pruned_hourly=int(deleted.get("hourly", 0)),
        pruned=bool(deleted),
    )


@operation(
    "machines.ack",
    mode="write",
    summary="Acknowledge an active host alert so it stays quiet until it clears.",
    input_type=AckInput,
    output_type=AckResult,
    errors=("not_found",),
)
def ack(ctx: OpContext, inp: AckInput) -> AckResult:
    host = _host(ctx.container, inp.host_id)
    key = inp.key.strip()
    if key:
        ctx.container.monitoring.ack(host["id"], key, inp.by)
        ctx.log_action("machine_ack", host["name"], key=key)
    return AckResult(host_id=host["id"], name=host["name"], acked=bool(key))
