"""Coming up, lately and the last 90 days for patching.overview."""

from __future__ import annotations

import datetime
from typing import Any

from opsdesk.services.patch_overview_rows import RUN_KINDS, changed_of
from opsdesk.services.patch_rules import host_tz

BAD_RESULTS = ("failed", "dryrun_changed", "rolled_back")
AUTOMATIC = ("", "opsdesk", "collector", "update-all", "alert-link", "postpone link")


def build_coming_up(
    rows: list[dict[str, Any]], svc: Any, freezes: list[dict[str, Any]], now: int
) -> list[dict[str, Any]]:
    today = datetime.date.fromtimestamp(now)
    horizon = [today + datetime.timedelta(days=i) for i in range(7)]
    horizon_iso = [d.isoformat() for d in horizon]
    all_hosts = {str(r["host_id"]) for r in rows if not r.get("is_windows")}
    row_names = {str(r["host_id"]): str(r["name"]) for r in rows}

    def freeze_on(date_iso: str):
        return next((f for f in freezes if str(f["start"]) <= date_iso <= str(f["end"])), None)

    # Daily signatures: date -> (time, kind, what) -> host ids.
    daily: dict[str, dict[tuple[str, str, str], set[str]]] = {d: {} for d in horizon_iso}
    for row in rows:
        auto = row.get("auto") or {}
        if not auto.get("enabled"):
            continue
        try:
            hh, mm = (int(x) for x in str(auto.get("start") or "03:00").split(":"))
        except TypeError, ValueError:
            continue
        tz = host_tz(auto.get("offset"), auto.get("zone"))
        start_day = datetime.datetime.fromtimestamp(now, tz).date()
        time_text = "%02d:%02d" % (hh, mm)
        what = str(auto.get("what") or "Automatic updates")
        for i in range(7):
            day = start_day + datetime.timedelta(days=i)
            ts = int(datetime.datetime.combine(day, datetime.time(hh, mm), tzinfo=tz).timestamp())
            if ts < now:
                continue
            date = day.isoformat()
            if date not in daily or freeze_on(date):
                continue
            daily[date].setdefault((time_text, "update", what), set()).add(str(row["host_id"]))

    def server_label(host_ids: list[str]) -> str:
        if host_ids and all_hosts and set(host_ids) == all_hosts:
            return "All servers"
        names = [row_names.get(h, h) for h in host_ids]
        if len(names) == 1:
            return names[0]
        if len(names) > 3:
            return "%d servers" % len(names)
        return ", ".join(names)

    def days_text(dates: list[str]) -> str:
        if len(dates) == 1:
            return ""
        nums = [datetime.date.fromisoformat(d).toordinal() for d in dates]
        if all(b == a + 1 for a, b in zip(nums, nums[1:], strict=False)):
            return "Every day"
        parts = []
        tomorrow = (today + datetime.timedelta(days=1)).isoformat()
        for iso in dates:
            d = datetime.date.fromisoformat(iso)
            if iso == today.isoformat():
                parts.append("Today")
            elif iso == tomorrow:
                parts.append("Tomorrow")
            else:
                parts.append(d.strftime("%a"))
        return ", ".join(parts)

    events: list[dict[str, Any]] = []
    # Same time, servers and work on several days become one line.
    combos: dict[tuple[str, str, str, tuple[str, ...]], list[str]] = {}
    for date in horizon_iso:
        for (time_text, kind, what), host_set in daily[date].items():
            key = (time_text, kind, what, tuple(sorted(host_set)))
            combos.setdefault(key, []).append(date)
    for (time_text, kind, what, host_tuple), dates in combos.items():
        first_date = datetime.date.fromisoformat(dates[0])
        ts = int(datetime.datetime.combine(first_date, datetime.time(0, 0)).timestamp())
        # Use the first scheduled moment for sorting (time parsed from time_text).
        try:
            hh, mm = (int(x) for x in time_text.split(":"))
            ts = int(datetime.datetime.combine(first_date, datetime.time(hh, mm)).timestamp())
        except ValueError:
            pass
        host_list = list(host_tuple)
        events.append(
            {
                "ts": ts,
                "time": time_text,
                "kind": kind,
                "what": what,
                "paused": False,
                "days": days_text(dates),
                "dates": dates,
                "host_ids": host_list,
                "host_names": [row_names.get(h, h) for h in host_list],
                "server": server_label(host_list),
            }
        )
    # Scheduled restarts and safe-copy expiries, on days not inside a pause.
    for run in svc.store.pending_reboots():
        if run.get("action") != "scheduled":
            continue
        at = int((run.get("checks") or {}).get("expected_at") or 0)
        if not at or not (now <= at <= now + 7 * 86400):
            continue
        date = datetime.datetime.fromtimestamp(at).date().isoformat()
        if freeze_on(date):
            continue
        hid = str(run.get("host_id") or "")
        events.append(
            {
                "ts": at,
                "time": datetime.datetime.fromtimestamp(at).strftime("%H:%M"),
                "kind": "reboot",
                "what": "Restart scheduled",
                "paused": False,
                "days": "",
                "dates": [date],
                "host_ids": [hid],
                "host_names": [row_names.get(hid, hid)],
                "server": row_names.get(hid, hid) or "All servers",
            }
        )
    for snap in svc.store.vm_snaps(live_only=True, limit=500):
        at = int(snap.get("expires") or 0)
        if not at or not (now <= at <= now + 7 * 86400):
            continue
        date = datetime.datetime.fromtimestamp(at).date().isoformat()
        if freeze_on(date):
            continue
        hid = str(snap.get("host_id") or "")
        events.append(
            {
                "ts": at,
                "time": datetime.datetime.fromtimestamp(at).strftime("%H:%M"),
                "kind": "snapshot",
                "what": "Safe copy expires",
                "paused": False,
                "days": "",
                "dates": [date],
                "host_ids": [hid],
                "host_names": [row_names.get(hid, hid)],
                "server": row_names.get(hid, hid) or "All servers",
            }
        )
    # One line per pause in the next 7 days; the days inside it carry no schedule rows.
    for f in freezes:
        try:
            start = datetime.date.fromisoformat(str(f["start"]))
            end = datetime.date.fromisoformat(str(f["end"]))
        except ValueError:
            continue
        first = max(start, today)
        last = min(end, horizon[-1])
        if first > last:
            continue
        ts = int(datetime.datetime.combine(first, datetime.time(0, 0)).timestamp())
        events.append(
            {
                "ts": ts,
                "time": "all day",
                "kind": "pause",
                "what": "Paused: %s (until %s)" % (f.get("reason") or "no automatic updates", f["end"]),
                "paused": True,
                "days": "Paused",
                "dates": [first.isoformat()] if first == last else [first.isoformat(), last.isoformat()],
                "host_ids": [],
                "host_names": [],
                "server": "All servers",
            }
        )
    events.sort(key=lambda e: (e["ts"], e["kind"], e["what"]))
    return events


def build_lately(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in runs:
        kind, action, result = (
            str(r.get("kind") or ""),
            str(r.get("action") or ""),
            str(r.get("result") or ""),
        )
        if kind == "os":
            what = (
                "Security updates"
                if action == "security"
                else ("Chosen updates" if action == "chosen" else "Updates")
            )
        elif kind == "stacks":
            what = "Containers"
        elif kind == "reboot":
            what = (
                "Restart cancelled"
                if action == "cancel"
                else ("Restart scheduled" if action == "scheduled" else "Restart")
            )
        else:
            what = (
                "Safe copy rollback"
                if action == "rollback"
                else ("Safe copy delete" if action == "delete" else "Safe copy")
            )
        actor = str(r.get("actor") or "")
        bad = result in BAD_RESULTS
        out.append(
            {
                "host_id": str(r.get("host_id") or ""),
                "host_name": str(r.get("host_name") or r.get("host_id") or ""),
                "ts": int(r.get("ts") or 0),
                "kind": kind,
                "what": what,
                "packages": changed_of(r) if kind == "os" else None,
                "took": _dur(r),
                "result": result,
                "who": "automatic" if actor in AUTOMATIC else actor,
                "bad": bad,
                "failed_why": str(r.get("summary") or "").splitlines()[0][:180] if bad else "",
            }
        )
    return out


def _dur(r: dict[str, Any]) -> int:
    d = int(r.get("duration_secs") or 0)
    if d:
        return d
    ts, fin = int(r.get("ts") or 0), int(r.get("finished") or 0)
    return max(0, fin - ts) if fin > ts else 0


def build_history(svc: Any, now: int) -> dict[str, Any]:
    cutoff = now - 90 * 86400
    runs = [r for r in svc.store.runs_since(cutoff, RUN_KINDS) if r.get("result") != "running"]
    week = 7 * 86400
    weeks: list[dict[str, Any]] = []
    for i in range(13):
        start = cutoff + i * week
        current = i == 12
        weeks.append(
            {
                "start": int(start),
                "label": "this week" if current else datetime.datetime.fromtimestamp(start).strftime("%d %b"),
                "current": current,
                "runs": 0,
                "failed": 0,
            }
        )
    failed = 0
    packages = 0
    for r in runs:
        idx = min(12, max(0, (int(r.get("ts") or 0) - cutoff) // week))
        weeks[idx]["runs"] += 1
        if str(r.get("result") or "") in BAD_RESULTS:
            weeks[idx]["failed"] += 1
            failed += 1
        if r.get("kind") == "os" and r.get("result") == "ok":
            packages += changed_of(r) or 0
    earliest = svc.store.oldest_history_ts()
    return {
        "available": bool(earliest and now - int(earliest) >= 14 * 86400),
        "weeks": weeks,
        "runs": len(runs),
        "failed": failed,
        "packages": packages,
    }
