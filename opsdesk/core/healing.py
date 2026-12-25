"""Self-healing rules: what is watched, the fix that is tried, and suggestions (Flask-free).
The work itself is services/healing.py, run by its own job every half minute."""

import logging
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from opsdesk.core import jobs
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.patching import host_or_404
from opsdesk.core.registry import operation
from opsdesk.core.settings_view import register_part, state
from opsdesk.errors import HelperError
from opsdesk.services.healing import HealError

log = logging.getLogger(__name__)


def _state(container: Any) -> dict[str, Any]:
    rules = container.healing.view()
    on = [r for r in rules if r["enabled"]]
    bad = [r for r in on if r["last"] and not r["last"]["ok"] and not r["last"]["running"]]
    if not on:
        return state("off", "No rules yet", "idle", detail="Restart what stops, before you hear about it.")
    if bad:
        return state("failed", "A fix did not help", "warn", bad[0]["last"]["at"], bad[0]["last"]["text"])
    return state("on", "%d rule%s on" % (len(on), "" if len(on) == 1 else "s"), "ok")


register_part("healing", "Self-healing", "/settings/healing", _state, order=15)


@dataclass(frozen=True)
class ListInput:
    pass


@dataclass(frozen=True)
class ListResult:
    rules: list[dict[str, Any]]


@operation(
    "healing.list",
    mode="read",
    summary="The self-healing rules, each with the last fix it tried.",
    input_type=ListInput,
    output_type=ListResult,
)
def list_rules(ctx: OpContext, _inp: ListInput) -> ListResult:
    return ListResult(rules=ctx.container.healing.view())


@dataclass(frozen=True)
class ChoicesInput:
    host_id: str


@dataclass(frozen=True)
class ChoicesResult:
    docker: bool
    containers: list[dict[str, str]]
    units: list[str]
    disk: dict[str, Any] = field(default_factory=dict)


def container_rows(got: dict[str, Any]) -> list[dict[str, str]]:
    """What a server said about its containers, as names and open ports; without OpsDesk's own."""
    rows = [
        {
            "name": str(x["name"]),
            "word": str(x["word"]),
            "open": ",".join(str(p) for p in x.get("open") or []),
        }
        for x in got.get("containers") or []
        if not x.get("own")
    ]
    return sorted(rows, key=lambda x: x["name"])


def _choices(ctx: OpContext, host: dict[str, Any]) -> ChoicesResult:
    c = ctx.container
    got = c.healing.ask(host, "containers", {}, 45)
    disk = c.healing.ask(host, "docker-clean", {"look": True}, 90) if got.get("docker") else {}
    seen = (c.monitoring.store.latest(host["id"]) or {}).get("payload") or {}
    units = [str(s["name"]) for s in seen.get("services") or [] if s.get("state") in ("active", "failed")]
    return ChoicesResult(
        docker=bool(got.get("docker")),
        containers=container_rows(got),
        units=[u for u in units if not u.startswith("wg-quick@")],
        disk=disk,
    )


@operation(
    "healing.choices",
    mode="read",
    summary="What a rule can restart or clear on one server, asked live.",
    input_type=ChoicesInput,
    output_type=ChoicesResult,
    errors=("not_found", "helper_failed"),
)
def choices(ctx: OpContext, inp: ChoicesInput) -> ChoicesResult:
    try:
        return _choices(ctx, host_or_404(ctx.container, inp.host_id))
    except (HelperError, ValueError) as e:
        raise CoreError("helper_failed", str(e), status=502) from e


@dataclass(frozen=True)
class SuggestResult:
    suggestions: list[dict[str, Any]]


def match(check: dict[str, Any], host: dict[str, Any], rows: list[dict[str, str]]) -> str:
    """The container that answers this check: by its address and port, else by a name only one has."""
    if check["kind"] in ("http", "https", "tcp") and check["target"] == host["address"]:
        return next((r["name"] for r in rows if str(check["port"]) in r["open"].split(",")), "")
    names = {check["name"].lower(), check["target"].split(".")[0].lower()}
    same = [r["name"] for r in rows if r["name"].lower() in names]
    return same[0] if len(same) == 1 else ""


@operation(
    "healing.suggest",
    mode="read",
    summary="Rules that fit your servers: apps that can be restarted, disks that can be cleared.",
    input_type=ListInput,
    output_type=SuggestResult,
)
def suggest(ctx: OpContext, _inp: ListInput) -> SuggestResult:
    c = ctx.container
    hosts = [
        h for h in c.patching.store.hosts()
        if h["id"] != "local" and not h.get("detached") and h.get("transport") != "app"
    ]  # fmt: skip
    rules, checks = c.healing.store.rules(), c.service_checks.store.list_checks()
    ruled = {r["target"] for r in rules if r["kind"] == "service"}
    disks = {r["host_id"] for r in rules if r["kind"] == "disk"}

    def one(host: dict[str, Any]) -> list[dict[str, Any]]:
        try:
            got = _choices(ctx, host)
        except (HelperError, ValueError, OSError) as e:
            log.info("no suggestions for %s: %s", host["name"], e)
            return []
        base = {"host_id": str(host["id"]), "server": str(host["name"])}
        out = []
        for check in checks:
            name = match(check, host, got.containers) if check["id"] not in ruled else ""
            if name:
                rule = {"kind": "service", "target": check["id"], "fix": "container", "name": name}
                out.append({**base, **rule, "subject": check["name"]})
        if got.docker and host["id"] not in disks:
            out.append({**base, "kind": "disk", "target": str(got.disk.get("mount") or "/"), "fix": "clean",
                        "name": "", "subject": "The disk of %s" % host["name"],
                        "bytes": int(got.disk.get("bytes") or 0)})  # fmt: skip
        return out

    if not hosts:
        return SuggestResult(suggestions=[])
    with ThreadPoolExecutor(max_workers=min(8, len(hosts))) as pool:
        found = [s for rows in pool.map(one, hosts) for s in rows]
    return SuggestResult(suggestions=sorted(found, key=lambda s: (s["kind"] == "disk", s["subject"].lower())))


@dataclass(frozen=True)
class SaveInput:
    kind: str
    fix: str
    host_id: str
    target: str = ""
    name: str = ""
    minutes: int = 2
    pct: int = 90
    id: str = ""


@dataclass(frozen=True)
class SaveResult:
    id: str


@operation(
    "healing.save",
    mode="write",
    summary="Add a self-healing rule, or change one.",
    input_type=SaveInput,
    output_type=SaveResult,
    errors=("invalid_input",),
)
def save(ctx: OpContext, inp: SaveInput) -> SaveResult:
    svc = ctx.container.healing
    try:
        rule = svc.save({k: getattr(inp, k) for k in inp.__dataclass_fields__})
    except HealError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    ctx.log_action(
        "heal_rule", rule=svc.subject(rule), fix=rule["name"] or rule["fix"], host=svc.host_name(rule)
    )
    return SaveResult(id=rule["id"])


def _rule(ctx: OpContext, rule_id: str) -> dict[str, Any]:
    rule = ctx.container.healing.store.get(rule_id)
    if not rule:
        raise CoreError("not_found", "That rule is gone.", status=404)
    return dict(rule)


@dataclass(frozen=True)
class SwitchInput:
    rule_id: str
    on: bool


@dataclass(frozen=True)
class RuleInput:
    rule_id: str


@dataclass(frozen=True)
class DoneResult:
    ok: bool = True


@operation(
    "healing.switch",
    mode="write",
    summary="Turn a self-healing rule on or off.",
    input_type=SwitchInput,
    output_type=DoneResult,
    errors=("not_found",),
)
def switch(ctx: OpContext, inp: SwitchInput) -> DoneResult:
    svc, rule = ctx.container.healing, _rule(ctx, inp.rule_id)
    svc.store.set(rule["id"], enabled=int(inp.on), stopped=0, since=0)
    ctx.log_action("heal_rule_on" if inp.on else "heal_rule_off", rule=svc.subject(rule))
    return DoneResult()


@operation(
    "healing.remove",
    mode="write",
    summary="Remove a self-healing rule.",
    input_type=RuleInput,
    output_type=DoneResult,
    errors=("not_found",),
)
def remove(ctx: OpContext, inp: RuleInput) -> DoneResult:
    svc, rule = ctx.container.healing, _rule(ctx, inp.rule_id)
    subject = svc.subject(rule)
    svc.store.remove(rule["id"])
    ctx.log_action("heal_rule_remove", rule=subject)
    return DoneResult()


@operation(
    "healing.try",
    mode="write",
    summary="Do a rule's fix now, in the background, and check that it works.",
    input_type=RuleInput,
    output_type=DoneResult,
    errors=("not_found", "busy"),
)
def try_now(ctx: OpContext, inp: RuleInput) -> DoneResult:
    svc, rule = ctx.container.healing, _rule(ctx, inp.rule_id)
    host = svc.patching.store.get_host(rule["host_id"])
    if host is None or host.get("detached"):
        raise CoreError(
            "not_found",
            "That server is no longer managed by OpsDesk, so its fix was not tried.",
            status=404,
        )
    kind = "heal:" + rule["id"]
    since = int(rule.get("since") or 0)
    if rule["kind"] == "service":
        outage = svc.checks.store.open_outage(rule["target"])
        since = int((outage or {}).get("started") or 0)

    def work(_c: Any) -> str:
        done = svc.fix(rule, since, "was asked to by hand", say=lambda text: jobs.tell(kind, text))
        if not done["ok"]:
            raise CoreError("fix_failed", done["text"], status=400)
        return str(done["text"])

    jobs.start(ctx.container, kind, "Trying the fix for %s" % svc.subject(rule), work)
    ctx.log_action("heal_try", rule=svc.subject(rule), host=svc.host_name(rule))
    return DoneResult()
