"""Alert destinations and event settings (Flask-free)."""

import logging
from dataclasses import dataclass
from typing import Any

from opsdesk import alerts as alertmod
from opsdesk import push
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.core.stores import history_store
from opsdesk.logging_setup import degraded

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class AlertsGetInput:
    pass


@dataclass(frozen=True)
class AlertsGetResult:
    settings: dict[str, Any]
    clients: list[str]
    last_delivery: dict[str, Any] | None


@dataclass(frozen=True)
class AlertsSaveInput:
    # The submitted settings tree, shaped like alerts.json; secrets use "__clear__" to erase.
    submitted: dict[str, Any]


@dataclass(frozen=True)
class AlertsSaveResult:
    webhook: bool
    ntfy: bool
    smtp: bool


@dataclass(frozen=True)
class AlertsTestInput:
    destination: str = ""  # webhook, ntfy, smtp or push; empty: every one that is on


@dataclass(frozen=True)
class AlertsTestResult:
    ok: bool
    message: str
    results: list[dict[str, Any]]


@operation(
    "alerts.get",
    mode="read",
    summary="Read alert settings (secrets withheld), the client names for the rules, and the last delivery.",
    input_type=AlertsGetInput,
    output_type=AlertsGetResult,
)
def alerts_get(ctx: OpContext, _inp: AlertsGetInput) -> AlertsGetResult:
    c = ctx.container
    try:
        names = [x["name"] for x in c.status.snapshot()["clients"]]
    except Exception as e:  # noqa: BLE001
        degraded(log, "alerts client list", e)
        names = history_store(c).known_clients()
    state = alertmod._load_json(c.config.alerts_state_file, {})
    return AlertsGetResult(
        settings=alertmod.public_settings(alertmod.load_settings(c.config.alerts_file)),
        clients=names,
        last_delivery=state.get("last_delivery"),
    )


@operation(
    "alerts.save",
    mode="write",
    summary="Validate and save alert destinations, events and cooldown.",
    input_type=AlertsSaveInput,
    output_type=AlertsSaveResult,
    errors=("invalid_settings",),
)
def alerts_save(ctx: OpContext, inp: AlertsSaveInput) -> AlertsSaveResult:
    path = ctx.container.config.alerts_file
    saved = alertmod.load_settings(path)
    merged = alertmod.merge_submitted(saved, inp.submitted)
    try:
        alertmod.secrets_stay_home(saved, inp.submitted)
        alertmod.validate_settings(merged)
    except ValueError as e:
        raise CoreError("invalid_settings", "Alerts not saved: %s" % e) from e
    alertmod.save_settings(path, merged)
    flags = {k: bool(merged[k]["enabled"]) for k in ("webhook", "ntfy", "smtp")}
    ctx.log_action(
        "alerts_save",
        result="ok",
        webhook="on" if flags["webhook"] else "off",
        ntfy="on" if flags["ntfy"] else "off",
        smtp="on" if flags["smtp"] else "off",
    )
    return AlertsSaveResult(**flags)


@operation(
    "alerts.test",
    mode="write",
    summary="Send a test alert to one destination, or every enabled one, and record the delivery.",
    input_type=AlertsTestInput,
    output_type=AlertsTestResult,
    errors=("invalid_input",),
)
def alerts_test(ctx: OpContext, inp: AlertsTestInput) -> AlertsTestResult:
    c = ctx.container
    aset = alertmod.load_settings(c.config.alerts_file)
    msg = {
        "key": "test",
        "kind": "alert",
        "title": "OpsDesk VPN test alert",
        "message": "This is a test alert from OpsDesk VPN on %s." % c.config.server_name,
        "server": c.config.server_name,
    }
    if inp.destination and inp.destination not in alertmod.enabled_destinations(aset):
        raise CoreError("invalid_input", "Turn it on and save it first.", status=400)
    results = alertmod.send_to_destinations(aset, msg, only=inp.destination)
    with alertmod.locked(c.config.alerts_state_file):
        state = alertmod.load_state(c.config.alerts_state_file)
        state["last_delivery"] = {"ts": int(c.clock.time()), "results": results}
        alertmod.save_json(c.config.alerts_state_file, state)
    ok = bool(results) and all(r["ok"] for r in results)
    summary = (
        "; ".join("%s: %s" % (r["destination"], r["detail"]) for r in results) or "no destination enabled"
    )
    ctx.log_action("alerts_test", result="ok" if ok else "error: %s" % summary)
    return AlertsTestResult(ok=ok, message=summary, results=results)


@dataclass(frozen=True)
class PushKeyInput:
    pass


@dataclass(frozen=True)
class PushKeyResult:
    key: str


@dataclass(frozen=True)
class PushAddInput:
    endpoint: str
    p256dh: str
    auth: str
    name: str = ""


@dataclass(frozen=True)
class PushDeviceResult:
    id: str
    name: str


@dataclass(frozen=True)
class PushRemoveInput:
    id: str


@operation(
    "alerts.push_key",
    mode="write",
    summary="The public key a browser needs before it can take notifications (made on first use).",
    input_type=PushKeyInput,
    output_type=PushKeyResult,
    errors=("not_saved",),
)
def push_key(ctx: OpContext, _inp: PushKeyInput) -> PushKeyResult:
    path = ctx.container.config.alerts_file
    settings = alertmod.load_settings(path)
    if not settings["push"]["key"]:
        try:
            settings = alertmod.set_push_devices(path, lambda devices: devices)
        except OSError as e:
            raise CoreError("not_saved", "Could not save the key: %s" % e, status=500) from e
    return PushKeyResult(push.public_key(settings["push"]["key"]))


@operation(
    "alerts.push_add",
    mode="write",
    summary="Send alerts to this phone or browser as notifications.",
    input_type=PushAddInput,
    output_type=PushDeviceResult,
    errors=("invalid_input",),
)
def push_add(ctx: OpContext, inp: PushAddInput) -> PushDeviceResult:
    c = ctx.container
    try:  # a VPN device asks from its own address: use the name it has here
        clients = c.status.snapshot()["clients"]
    except Exception as e:  # noqa: BLE001 - only the name is less good
        degraded(log, "the name of the device that turns on notifications", e)
        clients = []
    known = next((str(x["name"]) for x in clients if x.get("ip") and x["ip"] == ctx.ip), "")
    name = "%s (%s)" % (known, inp.name) if known and inp.name else known or inp.name
    try:
        dev = push.device(inp.endpoint, inp.p256dh, inp.auth, name, c.clock.time())
    except ValueError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    alertmod.set_push_devices(
        c.config.alerts_file,
        lambda ds: [*[d for d in ds if d["id"] != dev["id"]][-(push.MAX_DEVICES - 1) :], dev],
    )
    ctx.log_action("push_add", dev["name"], result="ok")
    return PushDeviceResult(id=dev["id"], name=dev["name"])


@operation(
    "alerts.push_remove",
    mode="write",
    summary="Stop sending notifications to one phone or browser.",
    input_type=PushRemoveInput,
    output_type=PushDeviceResult,
    errors=("not_found",),
)
def push_remove(ctx: OpContext, inp: PushRemoveInput) -> PushDeviceResult:
    path = ctx.container.config.alerts_file
    found = next((d for d in alertmod.push_devices(alertmod.load_settings(path)) if d["id"] == inp.id), None)
    if not found:
        raise CoreError("not_found", "That device no longer gets notifications.", status=404)
    alertmod.set_push_devices(path, lambda ds: [d for d in ds if d["id"] != inp.id])
    ctx.log_action("push_remove", found["name"], result="ok")
    return PushDeviceResult(id=found["id"], name=found["name"])
