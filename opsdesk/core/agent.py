"""Power, lock and Windows update actions on a Windows PC managed by the tray app (Flask-free)."""

from dataclasses import dataclass
from typing import Any, Literal

from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.patching import host_or_404, windows_refusal
from opsdesk.core.registry import operation
from opsdesk.services.agents import AgentError
from opsdesk.services.pc_updates import (
    SERVICE_MISSING,
    UpdatesError,
    apply_install_record,
    install_from_record,
    validate_updates,
)

ERRORS = (
    "not_found",
    "not_supported",
    "confirm_mismatch",
    "not_connected",
    "agent_failed",
    "two_factor_required",
)
UPDATE_ERRORS = (*ERRORS, "invalid_input", "already_running")
NEEDS_2FA = "Turn on two-factor sign-in first: changing a Windows PC from here needs it."


def _device(container: Container, host: dict[str, Any]) -> str:
    address = str(host.get("address") or "")
    try:
        snap = container.status.snapshot()
        for client in snap.get("clients") or []:
            if address and str(client.get("ip") or "") == address and client.get("name"):
                return str(client["name"])
    except Exception:  # noqa: BLE001
        return str(host.get("name") or "")
    return str(host.get("name") or "")


def _windows_host(ctx: OpContext, host_id: str) -> tuple[dict[str, Any], str]:
    host = host_or_404(ctx.container, host_id)
    if host.get("transport") != "app":
        raise CoreError("not_supported", "That is not a Windows PC managed by the tray app.", status=409)
    device = _device(ctx.container, host)
    if not ctx.container.agents.reachable(device):
        raise CoreError("not_connected", "%s is not connected." % host["name"], status=409)
    return host, device


def _update_lock(ctx: OpContext) -> str:
    """Same two-factor rule as the other PC management actions (the demo has none)."""
    c = ctx.container
    if c.config.backend == "fake":
        return ""
    if not c.auth.enabled:
        return "Windows PC actions need a sign-in: this OpsDesk runs without one."
    return "" if c.accounts.totp_enabled() else NEEDS_2FA


def _allowed(ctx: OpContext) -> None:
    locked = _update_lock(ctx)
    if locked:
        raise CoreError("two_factor_required", locked, status=403)


def _run(ctx: OpContext, host: dict[str, Any], device: str, op: str, inp: dict[str, Any], action: str):
    try:
        ctx.container.agents.call(device, op, inp, timeout=15)
    except AgentError as e:
        ctx.log_action(action, result="error: %s" % e.message, host=host["name"])
        code = "not_connected" if e.code == "not_connected" else "agent_failed"
        raise CoreError(code, e.message, e.status if e.status in (409, 502, 504) else 502) from e
    ctx.log_action(action, result="ok", host=host["name"])


@dataclass(frozen=True)
class AgentActionInput:
    host_id: str
    confirm: str = ""


@dataclass(frozen=True)
class AgentPowerInput:
    host_id: str
    confirm: str = ""
    delay: int = 60


@dataclass(frozen=True)
class AgentActionResult:
    host_id: str
    host_name: str


@dataclass(frozen=True)
class AgentUpdatesInstallInput:
    host_id: str
    mode: Literal["security", "all", "chosen"] = "chosen"
    ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class AgentUpdatesResult:
    host_id: str
    host_name: str
    ids: tuple[str, ...] = ()
    run_id: int = 0


@operation(
    "agent.restart",
    mode="write",
    summary="Restart a Windows PC after its name is typed to confirm (60 seconds' notice, or a delay).",
    input_type=AgentPowerInput,
    output_type=AgentActionResult,
    errors=ERRORS,
)
def restart(ctx: OpContext, inp: AgentPowerInput) -> AgentActionResult:
    _allowed(ctx)
    host, device = _windows_host(ctx, inp.host_id)
    if inp.confirm != host["name"]:
        raise CoreError("confirm_mismatch", "Type the PC name exactly to restart it.", status=400)
    delay = max(0, min(int(inp.delay), 86400))
    _run(ctx, host, device, "power.restart", {"delay": delay}, "win_restart")
    return AgentActionResult(host_id=host["id"], host_name=host["name"])


@operation(
    "agent.shutdown",
    mode="write",
    summary="Shut a Windows PC down after its name was typed to confirm (60 seconds' notice).",
    input_type=AgentPowerInput,
    output_type=AgentActionResult,
    errors=ERRORS,
)
def shutdown(ctx: OpContext, inp: AgentPowerInput) -> AgentActionResult:
    _allowed(ctx)
    host, device = _windows_host(ctx, inp.host_id)
    if inp.confirm != host["name"]:
        raise CoreError("confirm_mismatch", "Type the PC name exactly to shut it down.", status=400)
    delay = max(0, min(int(inp.delay), 3600))
    _run(ctx, host, device, "power.shutdown", {"delay": delay}, "win_shutdown")
    return AgentActionResult(host_id=host["id"], host_name=host["name"])


@operation(
    "agent.cancel_power",
    mode="write",
    summary="Cancel a restart or shutdown that is still waiting on a Windows PC.",
    input_type=AgentActionInput,
    output_type=AgentActionResult,
    errors=ERRORS,
)
def cancel_power(ctx: OpContext, inp: AgentActionInput) -> AgentActionResult:
    _allowed(ctx)
    host, device = _windows_host(ctx, inp.host_id)
    _run(ctx, host, device, "power.cancel", {}, "win_cancel_power")
    return AgentActionResult(host_id=host["id"], host_name=host["name"])


@operation(
    "agent.lock",
    mode="write",
    summary="Lock the screen of a Windows PC.",
    input_type=AgentActionInput,
    output_type=AgentActionResult,
    errors=ERRORS,
)
def lock(ctx: OpContext, inp: AgentActionInput) -> AgentActionResult:
    _allowed(ctx)
    host, device = _windows_host(ctx, inp.host_id)
    _run(ctx, host, device, "lock", {}, "win_lock")
    return AgentActionResult(host_id=host["id"], host_name=host["name"])


@operation(
    "agent.updates_check",
    mode="write",
    summary="Ask a Windows PC to check Windows Update now.",
    input_type=AgentActionInput,
    output_type=AgentUpdatesResult,
    errors=UPDATE_ERRORS,
)
def updates_check(ctx: OpContext, inp: AgentActionInput) -> AgentUpdatesResult:
    _allowed(ctx)
    host, device = _windows_host(ctx, inp.host_id)
    c = ctx.container
    now = int(c.clock.time())
    pc = c.patching.store.pc_updates(host["id"])
    if pc is None:
        raise CoreError(
            "not_supported", "Update the OpsDesk app on this PC to see its Windows updates.", status=409
        )
    if c.patching.backend == "fake":
        record = validate_updates({**pc["record"], "checked": now, "ok": True, "error": ""}, now)
        c.patching.store.save_pc_updates(host["id"], record, now=now)
        apply_install_record(c.patching.store, host["id"], record, now)
    else:
        try:
            raw = c.agents.call(device, "updates.check", {}, timeout=320)
        except AgentError as e:
            ctx.log_action("win_check_updates", result="error: %s" % e.message, host=host["name"])
            code = "not_connected" if e.code == "not_connected" else "agent_failed"
            raise CoreError(code, e.message, e.status if e.status in (409, 502, 504) else 502) from e
        try:
            record = validate_updates(raw, now)
        except UpdatesError as e:
            raise CoreError("agent_failed", str(e), status=502) from e
        c.patching.store.save_pc_updates(host["id"], record, now=now)
        apply_install_record(c.patching.store, host["id"], record, now)
    ctx.log_action("win_check_updates", result="ok", host=host["name"])
    return AgentUpdatesResult(host_id=host["id"], host_name=host["name"])


@operation(
    "agent.updates_install",
    mode="write",
    summary="Install chosen Windows updates on a Windows PC without restarting it.",
    input_type=AgentUpdatesInstallInput,
    output_type=AgentUpdatesResult,
    errors=UPDATE_ERRORS,
)
def updates_install(ctx: OpContext, inp: AgentUpdatesInstallInput) -> AgentUpdatesResult:
    _allowed(ctx)
    host, device = _windows_host(ctx, inp.host_id)
    c = ctx.container
    store = c.patching.store
    now = int(c.clock.time())
    pc = store.pc_updates(host["id"])
    if pc is None:
        raise CoreError(
            "not_supported", "Update the OpsDesk app on this PC to see its Windows updates.", status=409
        )
    record = pc["record"]
    if record.get("can_install") is False:
        raise CoreError("not_supported", SERVICE_MISSING, status=409)
    install = record.get("install") or {}
    if isinstance(install, dict) and install.get("state") in ("searching", "downloading", "installing"):
        raise CoreError(
            "already_running", "A Windows update run is already in progress on this PC.", status=409
        )
    if inp.mode not in ("security", "all", "chosen"):
        raise CoreError(
            "invalid_input", "Choose security updates, all updates or particular updates.", status=400
        )
    try:
        chosen = install_from_record(record, inp.mode, inp.ids)
    except UpdatesError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    ids = tuple(str(u["id"]) for u in chosen)
    action = inp.mode
    fake = c.patching.backend == "fake"
    started = max(0, now - 5) if fake else now
    run_id = store.record_run(
        host["id"],
        "os",
        action,
        "running",
        summary="Installing %d Windows update%s" % (len(chosen), "" if len(chosen) == 1 else "s"),
        actor=ctx.actor,
        finished=False,
        now=started,
        checks={
            "windows": True,
            "ids": list(ids),
            "titles": [str(u.get("title") or u.get("kb") or "")[:200] for u in chosen],
            "total": len(chosen),
            "started": started,
        },
    )
    if fake:
        waiting = [
            w for w in record.get("waiting") or [] if isinstance(w, dict) and str(w.get("id")) not in ids
        ]
        recent = [
            {
                "title": str(u.get("title") or u.get("kb") or "Windows update"),
                "kb": str(u.get("kb") or ""),
                "at": now,
                "ok": True,
                "code": "0",
            }
            for u in chosen
        ] + list(record.get("recent") or [])
        reboot = bool(record.get("restart") or any(u.get("restart") for u in chosen))
        updated = validate_updates(
            {
                **record,
                "waiting": waiting,
                "recent": recent[:50],
                "restart": reboot,
                "checked": now,
                "ok": True,
                "error": "",
                "install": {
                    "state": "done",
                    "done": len(chosen),
                    "total": len(chosen),
                    "error": "",
                    "reboot": reboot,
                    "started": started,
                    "finished": now,
                    "ids": list(ids),
                },
            },
            now,
        )
        store.save_pc_updates(host["id"], updated, now=now)
        apply_install_record(store, host["id"], updated, now)
        ctx.log_action(
            "win_install_updates",
            result="ok",
            host=host["name"],
            count=len(ids),
            ids=",".join(ids)[:500],
        )
        return AgentUpdatesResult(host_id=host["id"], host_name=host["name"], ids=ids, run_id=run_id)
    try:
        c.agents.call(device, "updates.install", {"ids": list(ids)}, timeout=60)
    except AgentError as e:
        store.update_run(
            run_id,
            "failed",
            finished=now,
            duration_secs=max(0, now - started),
            summary="Windows update failed: %s" % e.message,
            now=now,
        )
        ctx.log_action(
            "win_install_updates",
            result="error: %s" % e.message,
            host=host["name"],
            count=len(ids),
            ids=",".join(ids)[:500],
        )
        code = (
            "not_connected"
            if e.code == "not_connected"
            else ("not_supported" if "Windows' own settings" in e.message else "agent_failed")
        )
        raise CoreError(code, e.message, e.status if e.status in (409, 502, 504) else 502) from e
    ctx.log_action(
        "win_install_updates",
        result="ok",
        host=host["name"],
        count=len(ids),
        ids=",".join(ids)[:500],
    )
    return AgentUpdatesResult(host_id=host["id"], host_name=host["name"], ids=ids, run_id=run_id)


# Keep windows_refusal importable for callers that check app hosts before actions.
__all__ = [
    "cancel_power",
    "lock",
    "restart",
    "shutdown",
    "updates_check",
    "updates_install",
    "windows_refusal",
]
