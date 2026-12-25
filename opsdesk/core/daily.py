"""The daily news on the Overview: what the network did in the last day, in figures OpsDesk counted itself,
and a few lines about it. The lines are the morning summary's own (docs/ARCHITECTURE.md, "Overview
carousel"), so the model is asked once a day, not twice, and it never supplies a figure."""

import ipaddress
import json
import logging
import os
import re
import time
from collections import Counter
from contextlib import suppress
from dataclasses import dataclass
from typing import Any

from opsdesk import geo
from opsdesk.ai.store import locked
from opsdesk.alerts import save_json
from opsdesk.connectfrom import endpoint_host
from opsdesk.core import morning
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.core.stores import history_store
from opsdesk.formatting import human_bytes
from opsdesk.logging_setup import degraded

log = logging.getLogger(__name__)

FILE = "daily-news.json"
DAY = 86400
TRY_AGAIN = 6 * 3600  # after a day's news that failed
ONLINE_SECS = 180
UNKNOWN = "Unknown"
REFRESH_FILE = "daily-refresh.json"
REFRESH_COOLDOWN = 60
REFRESH_TIMEOUT = 180


def _refresh_read(c) -> dict[str, Any]:
    try:
        with open(c.config.path(REFRESH_FILE)) as f:
            got = json.load(f)
        return got if isinstance(got, dict) else {}
    except OSError, ValueError:
        return {}


def _refresh_save(c, state: dict[str, Any]) -> None:
    save_json(c.config.path(REFRESH_FILE), state)


def _refresh_status(c, now: int) -> tuple[str, str]:
    state = _refresh_read(c)
    writing = int(state.get("writing_at") or 0)
    if writing:
        if now - writing < REFRESH_TIMEOUT:
            return "writing", ""
        reason = "The news refresh did not finish."
        state.update(writing_at=0, failed_at=now, reason=reason)
        _refresh_save(c, state)
        return "failed", reason
    requested = int(state.get("requested_at") or 0)
    finished = int(state.get("finished_at") or 0)
    failed = int(state.get("failed_at") or 0)
    if requested and requested > finished and requested > failed:
        if now - requested < REFRESH_TIMEOUT:
            return "writing", ""
        reason = "The news refresh did not finish."
        state.update(failed_at=now, reason=reason)
        _refresh_save(c, state)
        return "failed", reason
    reason = str(state.get("reason") or "")
    if failed and failed >= finished:
        return "failed", reason or "The news could not be written."
    return "idle", ""


# ------------------------------------------------------------------ counting
def note_addresses(c, now, snap) -> None:
    """Every minute: the public addresses devices are connected from now."""
    names = {cl["pubkey"]: cl["name"] for cl in snap.get("clients", [])}
    seen = []
    for p in snap.get("peers", []):
        name, host = names.get(p.get("pubkey")), endpoint_host(p.get("endpoint"))
        if not name or not 0 <= now - int(p.get("handshake") or 0) < ONLINE_SECS:
            continue
        try:
            public = ipaddress.ip_address(host).is_global
        except ValueError:
            continue
        if public:
            seen.append((name, host))
    history_store(c).note_addresses(seen, now)


def _data(c, now) -> dict[str, Any]:
    hist = history_store(c)
    since = now - DAY
    by_name = {k: rx + tx for k, (rx, tx) in hist.traffic_between(since, now + 1).items()}
    total = sum(by_name.values())
    # Usual: the average of the days before it that have any traffic, once there are three.
    before = [
        sum(rx + tx for rx, tx in hist.traffic_between(since - n * DAY, since - (n - 1) * DAY).values())
        for n in range(1, 8)
    ]
    before = [b for b in before if b]
    change = None
    if len(before) >= 3:
        change = round(100 * (total / (sum(before) / len(before)) - 1))
    hours = [(r["rx"] + r["tx"], r["start"]) for r in hist.traffic_series(None, "hourly", since)]
    top = sorted(by_name.items(), key=lambda kv: -kv[1])[:3]
    return {
        "total": total,
        "change": change,
        "top": [t for t in top if t[1]],
        "hour": max(hours, default=None),
    }


def _bans(c, now) -> dict[str, Any]:
    """Addresses banned by CrowdSec in the last day and the day before, on every server that has it."""
    from opsdesk.core.security_advice import _security_of
    from opsdesk.core.security_center import SecurityCrowdsecInput, crowdsec

    out: dict[str, Any] = {"day": None, "before": None, "countries": Counter(), "servers": []}
    ctx = OpContext(container=c)
    for host in c.patching.store.hosts():
        if (
            host.get("detached")
            or host.get("transport") == "app"
            or not isinstance(_security_of(c, host).get("crowdsec"), dict)
        ):
            continue
        try:
            live = crowdsec(ctx, SecurityCrowdsecInput(host_id=str(host["id"]))).crowdsec
            got = (live or {}).get("ban_days")
        except Exception as e:  # noqa: BLE001 - one server that is away must not cost the whole page
            degraded(log, "bans for the daily news from %s" % host["id"], e)
            continue
        if not isinstance(got, dict):
            continue
        try:  # what another server answered: all of it or nothing
            day, before = int(got["day"]), int(got["before"])
            where = Counter({str(r["country"]): int(r["count"]) for r in got["countries"]})
        except (KeyError, TypeError, ValueError) as e:
            degraded(log, "bans for the daily news from %s" % host["id"], e)
            continue
        out["day"], out["before"] = (out["day"] or 0) + day, (out["before"] or 0) + before
        out["countries"].update(where)
        out["servers"].append({"server": str(host["name"]), "banned": day})
    return out


def _updates(c, now) -> tuple[int, int]:
    """(packages installed, servers) in the last day, from the update runs OpsDesk made."""
    count, servers = 0, 0
    for host in c.patching.store.hosts():
        if host.get("transport") == "app":
            continue
        n = 0
        for r in c.patching.store.runs(host["id"], 50):
            m = re.match(r"(\d+) package", str(r["summary"] or ""))
            if m and r["kind"] == "os" and r["result"] == "ok" and now - DAY <= int(r["ts"]) <= now:
                n += int(m[1])
        count, servers = count + n, servers + bool(n)
    return count, servers


def _countries(counts: Counter[str]) -> list[dict[str, Any]]:
    """The four with the most; where the country is not known comes last."""
    rows = sorted(counts.items(), key=lambda kv: (not kv[0], -kv[1], kv[0]))
    return [{"name": geo.country_name(code) if code else UNKNOWN, "count": n} for code, n in rows if n][:4]


def numbers(c, now) -> dict[str, Any]:
    now = int(now)
    data, bans, (updates, servers) = _data(c, now), _bans(c, now), _updates(c, now)
    hosts = history_store(c).addresses_since(now - DAY)
    places = Counter(geo.country(h) for h in hosts)
    change = None if not bans["before"] and not bans["day"] else (bans["day"] or 0) - (bans["before"] or 0)
    return {
        "figures": {
            "data": data["total"],
            "data_change": data["change"],
            "addresses": len(hosts),
            "countries": len([k for k in places if k]),
            "banned": bans["day"],
            "banned_change": change if bans["day"] is not None else None,
            "updates": updates,
            "updates_servers": servers,
        },
        "from": _countries(places),
        "banned_from": _countries(bans["countries"]),
        "story": {
            "used_most": [{"device": k, "data": human_bytes(v)} for k, v in data["top"]],
            "busiest_hour": {"at": time.strftime("%H:00", time.localtime(data["hour"][1])),
                             "data": human_bytes(data["hour"][0])} if data["hour"] else None,
            "banned_by_server": bans["servers"],
        },
    }  # fmt: skip


def _than(change: int, unit: str, what: str) -> str:
    return "%d%s%s %s" % (abs(change), unit, "more" if change > 0 else "less", what) if change else "the same"


def for_model(got: dict[str, Any]) -> dict[str, Any]:
    """The same figures in words, so that the model has nothing to work out. No addresses."""
    f = got["figures"]
    out: dict[str, Any] = {
        "data_used_last_24_hours": human_bytes(f["data"]),
        "devices_connected_from": got["from"],
        **{k: v for k, v in got["story"].items() if v},
    }
    if f["data_change"] is not None:  # in words: a bare 255 was told as "255% of usual"
        out["data_compared_with_usual"] = _than(f["data_change"], "% ", "than usual")
    if f["banned"] is not None:
        out["addresses_banned_last_24_hours"] = f["banned"]
        if f["banned_change"] is not None:
            out["addresses_banned_compared"] = _than(f["banned_change"], " ", "than the day before")
        out["banned_addresses_based_in"] = got["banned_from"]
    if f["updates"]:
        out["packages_updated"] = f["updates"]
    return out


# ------------------------------------------------------------------ keeping it
def _read(c) -> dict[str, Any]:
    try:
        with open(c.config.path(FILE)) as f:
            got = json.load(f)
        if not isinstance(got, dict):
            return {}
        news = got.get("news")
        whole = isinstance(news, dict) and isinstance(news.get("figures"), dict) and news.get("lines")
        return got if whole else {**got, "news": None}
    except OSError, ValueError:
        return {}


def save(c, now, lines, source, got) -> None:
    news = {k: got[k] for k in ("figures", "from", "banned_from")}
    save_json(c.config.path(FILE), {"news": {"at": int(now), "source": source, "lines": lines, **news}})


def due(c, now) -> bool:
    """Is there news to write that the morning summary does not? The first one ever, and every day's when the
    summary is switched off. Leaves the flag docker/jobs.sh watches."""
    now, had = int(now), _read(c)
    if now - int(had.get("tried") or 0) < TRY_AGAIN:
        return False
    news = had.get("news")
    if news:
        if c.ai.load_settings().get("nightly"):
            return False
        at = morning._scheduled_epoch(now, morning.morning_time(c))
        if now < at or int(news.get("at") or 0) >= at:
            return False
    with open(c.config.path(morning.FLAG), "w"):
        pass
    return True


def run_due(c, now=None) -> bool:
    """Called by `app.py morning` after the summary. Nothing is sent to anyone.

    A manual refresh is a separate pending request: it passes TRY_AGAIN and never calls
    the morning sender. Automatic runs keep their existing once-a-day retry rule.
    """
    now = int(now if now is not None else c.clock.time())
    manual = False
    with locked(c.config.path(REFRESH_FILE)):
        state = _refresh_read(c)
        writing = int(state.get("writing_at") or 0)
        if writing:
            if now - writing < REFRESH_TIMEOUT:
                return False
            state.update(writing_at=0, failed_at=now, reason="The news refresh did not finish.")
            _refresh_save(c, state)
            return False
        requested = int(state.get("requested_at") or 0)
        finished = int(state.get("finished_at") or 0)
        failed = int(state.get("failed_at") or 0)
        manual = bool(requested and requested > finished and requested > failed)
        if manual:
            if now - requested >= REFRESH_TIMEOUT:
                state.update(failed_at=now, reason="The news refresh did not finish.")
                _refresh_save(c, state)
                return False
            state.update(writing_at=now, kind="manual")
            _refresh_save(c, state)
        else:
            if not due(c, now):
                return False
            state.update(writing_at=now, kind="scheduled", reason="")
            _refresh_save(c, state)

    with suppress(FileNotFoundError):  # before the work: a flag set during it is for the next run
        os.remove(c.config.path(morning.FLAG))
    if not manual:
        save_json(c.config.path(FILE), {**_read(c), "tried": now})  # a failure is not tried every minute
    try:
        facts, got = morning.facts_with_numbers(c, now, now - DAY)
        if got is None:
            raise RuntimeError("The news figures could not be counted.")
        if c.ai.load_settings().get("nightly"):
            text, source, *_rest = morning._summary(c, facts, now)
            lines = text.splitlines()
        else:
            lines, source = morning.plain_lines(facts), "plain"
        save(c, now, lines, source, got)
        with locked(c.config.path(REFRESH_FILE)):
            state = _refresh_read(c)
            state.update(writing_at=0, failed_at=0, reason="")
            if manual:
                state.update(finished_at=now)
            _refresh_save(c, state)
        return True
    except Exception as e:  # noqa: BLE001 - a refresh failure stays on the old news
        degraded(log, "daily news refresh" if manual else "daily news", e)
        with locked(c.config.path(REFRESH_FILE)):
            state = _refresh_read(c)
            reason = "The news could not be written."
            state.update(writing_at=0, failed_at=now, reason=reason)
            _refresh_save(c, state)
        return False


@dataclass(frozen=True)
class DailyInput:
    pass


@dataclass(frozen=True)
class DailyResult:
    news: dict[str, Any] | None
    ai_why: str
    state: str
    reason: str


@dataclass(frozen=True)
class DailyRefreshInput:
    pass


@dataclass(frozen=True)
class DailyRefreshResult:
    state: str


@operation(
    "daily.refresh",
    mode="write",
    summary="Request a fresh daily news summary from the last 24 hours.",
    input_type=DailyRefreshInput,
    output_type=DailyRefreshResult,
    errors=("busy", "too_soon"),
)
def refresh(ctx: OpContext, _inp: DailyRefreshInput) -> DailyRefreshResult:
    c = ctx.container
    now = int(c.clock.time())
    with locked(c.config.path(REFRESH_FILE)):
        state = _refresh_read(c)
        writing = int(state.get("writing_at") or 0)
        if writing and now - writing < REFRESH_TIMEOUT:
            raise CoreError("busy", "The news is already being written.", status=409)
        requested = int(state.get("requested_at") or 0)
        if requested and now - requested < REFRESH_COOLDOWN:
            raise CoreError("too_soon", "Wait a minute before refreshing the news again.", status=429)
        state.update(requested_at=now, writing_at=0, reason="")
        _refresh_save(c, state)
    with open(c.config.path(morning.FLAG), "w"):
        pass
    return DailyRefreshResult("writing")


@operation(
    "daily.latest",
    mode="read",
    summary="Read the daily news: a few lines, the last day's figures and where addresses are based.",
    input_type=DailyInput,
    output_type=DailyResult,
)
def latest(ctx: OpContext, _inp: DailyInput) -> DailyResult:
    c = ctx.container
    settings = c.ai.load_settings()
    got = _read(c)
    news = got.get("news")
    why = ""
    if not settings.get("nightly"):
        why = "The morning summary is switched off. A plain version was written."
    else:
        why = c.ai.why_not(settings, "nightly")
        if not why and news and news.get("source") == "plain":
            why = "AI could not be used. A plain version was written."
    with locked(c.config.path(REFRESH_FILE)):
        state, reason = _refresh_status(c, int(c.clock.time()))
    return DailyResult(news=news, ai_why=why, state=state, reason=reason)


@dataclass(frozen=True)
class DayInput:
    pass


@dataclass(frozen=True)
class DayResult:
    hours: list[dict[str, int]]
    used: list[dict[str, Any]]
    total: int


@operation(
    "daily.network",
    mode="read",
    summary="Read the VPN's data of the last 24 hours: per hour, and the devices that used the most.",
    input_type=DayInput,
    output_type=DayResult,
)
def network_day(ctx: OpContext, _inp: DayInput) -> DayResult:
    c = ctx.container
    now = int(c.clock.time())
    hist, first = history_store(c), now // 3600 * 3600 - 23 * 3600
    got = {int(r["start"]): int(r["rx"] + r["tx"]) for r in hist.traffic_series(None, "hourly", first)}
    hours = [{"start": h, "bytes": got.get(h, 0)} for h in range(first, first + DAY, 3600)]
    by_name = {k: rx + tx for k, (rx, tx) in hist.traffic_between(first, now + 1).items()}
    used = sorted(((n, k) for k, n in by_name.items() if n), reverse=True)[:5]
    total = sum(h["bytes"] for h in hours)
    return DayResult(hours=hours, used=[{"name": k, "bytes": n} for n, k in used], total=total)
