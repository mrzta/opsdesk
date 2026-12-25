"""One alert and what can be done about it (Flask-free): the fix, the log, snooze, acknowledge.

An alert has an id: the key of its condition ("service_down:svc-1a2b3c4d"), or for a server's own alerts
"machine:<host id>:<what>". The buttons on a phone's notification (core/actions.py, signed links) and the
page /app/alerts/<id> offer the same things and run the same code here.
"""

import logging
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Literal

from opsdesk import alerts as alertmod
from opsdesk.container import Container
from opsdesk.core import jobs
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError
from opsdesk.push import page_for
from opsdesk.services.healing import CLEAN_WORTH
from opsdesk.services.homenet import title

log = logging.getLogger(__name__)

ASK_SECS = 12  # the alert waits for this answer before it is sent
WAIT_SECS = 20  # how long a tap waits for the outcome before it says "you will hear"


def split(aid: str) -> tuple[str, str]:
    """(host id, condition) of a server's own alert, or ("", id)."""
    if aid.startswith("machine:"):
        host_id, _, cond = aid[len("machine:") :].partition(":")
        return host_id, cond
    return "", aid


def lasting(aid: str) -> bool:
    """Something that is wrong until it is fixed, so there is a point in snoozing it."""
    base = aid.partition(":")[0]
    return bool(base) and not (
        base in alertmod.INSTANT_KEYS
        or base.startswith(alertmod.ONCE_PREFIXES)
        or base in ("update_available", "patch_reboot_notice", "ai_audit_new", "test")
    )


# ------------------------------------------------------------------ the fix
def _container_of(c: Container, check: dict[str, Any]) -> dict[str, Any] | None:
    """The container behind a check, asked for now: a rule that restarts it, or None."""
    from opsdesk.core.healing import container_rows, match

    hosts = [
        h for h in c.patching.store.hosts()
        if h["id"] != "local" and not h.get("detached") and h.get("transport") != "app"
    ]  # fmt: skip

    def one(host: dict[str, Any]) -> tuple[dict[str, Any], str]:
        try:
            got = c.healing.ask(host, "containers", {}, ASK_SECS)
        except (HelperError, ValueError, OSError) as e:
            log.info("alert: containers of %s: %s", host["name"], str(e)[:200])
            return host, ""
        return host, match(check, host, container_rows(got))

    if not hosts:
        return None
    with ThreadPoolExecutor(max_workers=min(8, len(hosts))) as pool:
        found = [(h, name) for h, name in pool.map(one, hosts) if name]
    if len(found) != 1:  # none, or two servers have one by that name: don't guess
        return None
    host, name = found[0]
    return {"kind": "service", "target": check["id"], "host_id": host["id"], "fix": "container", "name": name}


def _rule_for(c: Container, aid: str) -> dict[str, Any] | None:
    """The self-healing rule that would help, one of yours or one made up for this alert."""
    host_id, cond = split(aid)
    base, _, ident = cond.partition(":")
    rules = c.healing.store.rules()
    if host_id:
        host = c.patching.store.get_host(host_id)
        if not host or host_id == "local" or host.get("transport") == "app":
            return None
        if base == "service" and not ident.startswith("wg-quick@"):
            return {"kind": "unit", "target": ident, "host_id": host_id, "fix": "unit", "name": ident}
        if base == "unreachable":
            d = c.home.sleeper(host)
            return d and {
                "kind": "wake",
                "target": d["id"],
                "host_id": host_id,
                "fix": "wake",
                "name": host["name"],
            }
        if base in ("disk", "disk_critical"):
            try:
                got = c.healing.ask(host, "docker-clean", {"look": True}, ASK_SECS)
            except (HelperError, ValueError, OSError) as e:  # no Docker there: nothing to clear
                log.info("alert: old images on %s: %s", host["name"], str(e)[:200])
                return None
            if int(got.get("bytes") or 0) < CLEAN_WORTH:
                return None
            pct = int(c.monitoring.rules_for(host)["disk_warn"])
            return {"kind": "disk", "target": "/", "host_id": host_id, "fix": "clean", "name": "", "pct": pct}
        return None
    if base == "lan_unknown":
        d = c.home.by_alert(ident)
        return d and {"kind": "know", "target": d["id"], "host_id": "local", "fix": "know", "name": title(d)}
    if base == "heal_failed":
        return dict(c.healing.store.get(ident) or {}) or None
    if base == "service_down":
        for r in rules:
            if r["kind"] == "service" and r["target"] == ident:
                return dict(r)
        check = c.service_checks.store.get(ident)
        return _container_of(c, check) if check else None
    return None


def describe(host: dict[str, Any], rule: dict[str, Any]) -> dict[str, Any]:
    """{label, ask, rule}: a button that does this fix, and what it asks first."""
    keep = {k: rule.get(k) for k in ("id", "kind", "target", "host_id", "fix", "name")}
    keep |= {"id": rule.get("id") or "hand", "pct": int(rule.get("pct") or 90)}
    if rule["fix"] == "know":
        label, ask = "It's mine", "%s is yours. OpsDesk stops asking about it." % rule["name"]
    elif rule["fix"] == "wake":
        label = "Wake %s" % rule["name"]
        ask = "Send %s the signal that wakes it. That helps when it sleeps or is switched off." % rule["name"]
    elif rule["fix"] == "clean":
        label, ask = "Clear old images", "Delete the Docker images on %s that nothing uses." % host["name"]
    else:
        label = "Restart %s" % rule["name"]
        ask = "Restart %s on %s. It is away for a moment." % (rule["name"], host["name"])
    return {"label": label, "ask": ask, "rule": keep}


def fix_for(c: Container, aid: str) -> dict[str, Any] | None:
    """{label, ask, rule} for the button that may fix this alert, or None when there is none."""
    rule = _rule_for(c, aid)
    host = c.patching.store.get_host(rule["host_id"]) if rule else None
    if rule and rule["fix"] == "know":
        return describe({}, rule)
    if not rule or not host or host.get("detached"):
        return None
    return describe(host, rule)


def run_fix(c: Container, aid: str, fix: dict[str, Any]) -> str:
    """Do it in the background and wait a little for the outcome. Raises CoreError when it failed."""
    rule, kind = dict(fix["rule"]), "fix:" + aid
    if rule["fix"] == "know":
        from opsdesk.core.homenet import know

        d = c.home.store.device(rule["target"])
        if d:
            know(c, d)
        return "Noted: %s is yours." % rule["name"]
    host = c.patching.store.get_host(str(rule.get("host_id") or ""))
    if not host or host.get("detached"):
        raise CoreError("action_failed", "OpsDesk no longer manages that server.", status=409)

    def work(_c: Any) -> str:
        if rule["fix"] == "wake":
            d = c.home.store.device(rule["target"])
            if d is None:
                raise RuntimeError("%s is no longer on the home map." % rule["name"])
            return str(c.home.wake(d, say=lambda text: jobs.tell(kind, text)))
        done = c.healing.fix(rule, 0, "was asked to by hand", say=lambda text: jobs.tell(kind, text))
        if not done["ok"]:
            raise RuntimeError(done["text"])
        return str(done["text"])

    jobs.start(c, kind, fix["label"], work)
    end = time.monotonic() + WAIT_SECS
    while time.monotonic() < end:
        job = jobs.last(kind)
        if job["state"] == "done":
            return str(job["detail"])
        if job["state"] == "failed":
            raise CoreError("action_failed", str(job["detail"]), status=502)
        time.sleep(0.2)
    return "%s is under way. You get a message when it works again." % fix["label"]


# ------------------------------------------------------------------ snooze and acknowledge
def _engine_state(c: Container) -> dict[str, Any]:
    state = alertmod._load_json(c.config.alerts_state_file, {"conditions": {}, "last_delivery": None})
    state.setdefault("conditions", {})
    return dict(state)


def quiet(c: Container, aid: str, until: int = 0, *, ack: bool = False, by: str = "admin") -> bool:
    """Keep an alert quiet: until a time, or (ack) until it clears; neither means: speak up again.
    False when it has cleared already."""
    host_id, cond = split(aid)
    now = int(c.clock.time())
    if host_id:
        st = c.monitoring.store.alert_state(host_id).get(cond)
        if not st or not st["active"]:
            return False
        if ack:
            c.monitoring.ack(host_id, cond, by)
        else:
            c.monitoring.store.set_alert(host_id, cond, True, acked=0, acked_by="", snoozed=until)
        return True
    with alertmod.locked(c.config.alerts_state_file):
        state = _engine_state(c)
        cur = state["conditions"].get(aid)
        if not isinstance(cur, dict) or not cur.get("active"):
            return False
        cur["acked"], cur["snoozed"] = (now if ack else 0), until
        if not until:
            cur["last_sent"] = now
        alertmod.save_json(c.config.alerts_state_file, state)
    return True


def forget(c: Container, aid: str) -> None:
    """The reason for an alert is settled: it ends without a message."""
    with alertmod.locked(c.config.alerts_state_file):
        state = _engine_state(c)
        if state["conditions"].pop(aid, None) is not None:
            alertmod.save_json(c.config.alerts_state_file, state)


# ------------------------------------------------------------------ operations
def open_alerts(c: Container) -> list[dict[str, Any]]:
    """What is wrong now and was said, newest first."""
    rows = []
    for key, st in _engine_state(c)["conditions"].items():
        if isinstance(st, dict) and st.get("active") and st.get("title") and lasting(key):
            rows.append(_row(key, st["title"], st.get("text"), st.get("since"), st))
    for host in c.monitoring.hosts():
        for cond, st in c.monitoring.store.alert_state(host["id"]).items():
            if st["active"] and st["last_sent"]:
                title = c.monitoring._title(host, cond)
                rows.append(
                    _row("machine:%s:%s" % (host["id"], cond), title, st["text"], st["opened_at"], st)
                )
    return sorted(rows, key=lambda r: -r["since"])


def _row(aid: str, title: Any, text: Any, since: Any, st: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": aid,
        "title": str(title),
        "text": str(text or ""),
        "since": int(since or 0),
        "snoozed": int(st.get("snoozed") or 0),
        "acked": bool(st.get("acked")),
    }


@dataclass(frozen=True)
class AlertInput:
    id: str


@dataclass(frozen=True)
class AlertResult:
    alert: dict[str, Any] | None  # None: it has cleared
    fix: dict[str, Any] | None
    log: dict[str, Any] | None  # {host_id, server, name}: the container whose log says more
    page: str


@operation(
    "alerts.open",
    mode="read",
    summary="One alert that is active now: what it said, the fix it can have, and where its log is.",
    input_type=AlertInput,
    output_type=AlertResult,
)
def open_alert(ctx: OpContext, inp: AlertInput) -> AlertResult:
    c = ctx.container
    alert = next((a for a in open_alerts(c) if a["id"] == inp.id), None)
    host_id, cond = split(inp.id)
    page = page_for(cond if not host_id else "")
    if host_id:
        from opsdesk.core.attention import _device_lookup

        page = "/app/devices/%s/health" % (_device_lookup(c)[0].get(host_id) or "host-%s" % host_id)
    fix = fix_for(c, inp.id)
    where = None
    if fix and fix["rule"]["fix"] == "container":
        host = c.patching.store.get_host(fix["rule"]["host_id"]) or {}
        where = {"host_id": host.get("id"), "server": host.get("name"), "name": fix["rule"]["name"]}
    return AlertResult(
        alert=alert, fix={k: fix[k] for k in ("label", "ask")} if fix else None, log=where, page=page
    )


@dataclass(frozen=True)
class AlertActInput:
    id: str
    do: Literal["fix", "snooze", "ack", "wake"]
    hours: int = 1


@dataclass(frozen=True)
class AlertActResult:
    message: str


@operation(
    "alerts.act",
    mode="write",
    summary="Do something about an active alert: try its fix, snooze it, acknowledge it, or undo those.",
    input_type=AlertActInput,
    output_type=AlertActResult,
    errors=("not_found", "invalid_input", "action_failed", "busy"),
)
def act(ctx: OpContext, inp: AlertActInput) -> AlertActResult:
    c = ctx.container
    if inp.do == "fix":
        fix = fix_for(c, inp.id)
        if not fix:
            raise CoreError("not_found", "There is nothing OpsDesk can do about this by itself.", status=404)
        said = run_fix(c, inp.id, fix)
    else:
        if not 1 <= inp.hours <= 168:
            raise CoreError("invalid_input", "Snooze for 1 hour to 7 days.", status=400)
        until = int(c.clock.time()) + inp.hours * 3600 if inp.do == "snooze" else 0
        if not quiet(c, inp.id, until, ack=inp.do == "ack", by=ctx.actor or "admin"):
            raise CoreError("not_found", "This has cleared already.", status=404)
        said = {"snooze": snoozed_text(inp.hours), "ack": ACKED, "wake": "No longer snoozed."}[inp.do]
    ctx.log_action("alert_" + inp.do, alert=inp.id, result=said[:120])
    return AlertActResult(message=said)


ACKED = "Alert acknowledged; it stays quiet until it clears."


def snoozed_text(hours: int) -> str:
    return "Snoozed for %s. You hear about it again if it is still wrong then." % (
        "an hour" if hours == 1 else "%d hours" % hours
    )
