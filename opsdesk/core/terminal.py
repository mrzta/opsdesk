"""A shell on a managed server, in the browser (Flask-free). Sessions live in services/terminal.py.

Needs two-factor sign-in: a session is full control of another server. Only servers whose OpsDesk key
allows a shell can open one; the older key type runs a single fixed command and stays that way."""

import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from opsdesk import remote_hosts
from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.patching import host_or_404
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError
from opsdesk.services.terminal import AgentSession, Session, TerminalError

NEEDS_2FA = "Turn on two-factor sign-in first: a terminal is full control of your servers."


def locked(container: Container) -> str:
    """Why no terminal can be opened at all; empty when they can."""
    if container.config.backend == "fake":
        return ""  # the demo has a pretend shell and listens on loopback only
    if not container.auth.enabled:
        return "Terminals need a sign-in: this OpsDesk runs without one."
    return "" if container.accounts.totp_enabled() else NEEDS_2FA


def _app_device(container: Container, host: dict[str, Any]) -> str:
    """The VPN client name (which is the manage token's device) for a Windows PC host."""
    address = str(host.get("address") or "")
    try:
        snap = container.status.snapshot()
        for client in snap.get("clients") or []:
            if address and str(client.get("ip") or "") == address and client.get("name"):
                return str(client["name"])
    except Exception:  # noqa: BLE001 - fall back to the host name
        return str(host.get("name") or "")
    return str(host.get("name") or "")


def _event(container: Container, etype: str, detail: str) -> None:
    if container.patching.record_event is not None:
        container.patching.record_event(int(container.clock.time()), etype, detail)


def _host_problem(host: dict[str, Any]) -> str:
    if host["id"] == "local":
        return "This is OpsDesk's own container. Add the server it runs on as a managed server."
    if host.get("transport") == "app":
        return ""
    if host.get("transport") != "stream":
        return (
            "The OpsDesk key there only allows updates and health checks. "
            "Remove the server and add it again to use a terminal."
        )
    return ""


@dataclass(frozen=True)
class TargetsInput:
    pass


@dataclass(frozen=True)
class TargetsResult:
    locked: str
    hosts: list[dict[str, Any]]
    sessions: list[dict[str, Any]]


@operation(
    "terminal.targets",
    mode="read",
    summary="Servers a terminal can be opened on (or why not) and this browser's open sessions.",
    input_type=TargetsInput,
    output_type=TargetsResult,
)
def targets(ctx: OpContext, _inp: TargetsInput) -> TargetsResult:
    c = ctx.container
    c.patching.ensure_local()
    hosts = [
        {
            "host_id": str(h["id"]),
            "name": str(h["name"]),
            "address": str(h.get("address") or ""),
            "user": str(h.get("ssh_user") or "root"),
            "problem": _host_problem(h),
        }
        for h in c.patching.store.hosts()
        if h["id"] != "local" and not h.get("detached")
    ]
    sessions = [
        {"id": s.id, "host_id": s.host_id, "name": s.name, "started": int(s.started)}
        for s in c.terminals.listing(ctx.sid)
    ]
    return TargetsResult(locked=locked(c), hosts=sorted(hosts, key=lambda h: h["name"]), sessions=sessions)


@dataclass(frozen=True)
class OpenInput:
    host_id: str
    cols: int = 80
    rows: int = 24
    guest: int = 0


@dataclass(frozen=True)
class OpenResult:
    id: str
    name: str


@operation(
    "terminal.open",
    mode="write",
    summary="Start a shell on a managed server over SSH, or a container console on a Proxmox host.",
    input_type=OpenInput,
    output_type=OpenResult,
    errors=("two_factor_required", "not_found", "not_supported", "terminal_failed"),
)
def open_terminal(ctx: OpContext, inp: OpenInput) -> OpenResult:
    c = ctx.container
    why = locked(c)
    if why:
        raise CoreError("two_factor_required", why, status=403)
    host = host_or_404(c, inp.host_id)
    problem = _host_problem(host)
    if problem:
        raise CoreError("not_supported", problem, status=409)
    name = str(host["name"])
    guest_cmd = ""
    if inp.guest:
        inv = c.patching.store.inventories().get(str(host["id"]))
        if inv is None:
            raise CoreError(
                "not_supported", "%s is not a Proxmox host OpsDesk has listed." % name, status=409
            )
        found = next(
            (g for g in inv.get("guests") or [] if int(g.get("vmid") or 0) == int(inp.guest)),
            None,
        )
        if found is None:
            raise CoreError(
                "not_found", "Guest %d is not in %s's last listing." % (inp.guest, name), status=404
            )
        if str(found.get("kind") or "") != "lxc":
            raise CoreError(
                "not_supported", "Guest %d is a virtual machine, not a container." % inp.guest, status=409
            )
        if str(found.get("status") or "") != "running":
            raise CoreError("not_supported", "Container %d is not running." % inp.guest, status=409)
        guest_name = str(found.get("name") or inp.guest)
        name = "%s on %s" % (guest_name, name)
        sudo = "" if (host.get("ssh_user") or "root") == "root" else "sudo -n "
        guest_cmd = "%spct enter %d" % (sudo, int(inp.guest))

    def ended(s: Session, code: int) -> None:
        mins = max(1, round((time.time() - s.started) / 60))
        why = s.reason or ("connection failed or lost" if code == 255 else "closed")
        ctx.log_action("terminal_close", name=name, minutes=mins, why=why)
        _event(c, "terminal_closed", "%s: %s after %d min" % (name, why, mins))

    s: Session | AgentSession
    try:
        if c.config.backend == "fake":
            demo = Path(__file__).resolve().parents[2] / "devtools" / "fakeshell.py"
            argv = [sys.executable, "-I", str(demo), name]
            s = c.terminals.open(
                argv, owner=ctx.sid, host_id=str(host["id"]), name=name, cols=inp.cols,
                rows=inp.rows, on_end=ended,
            )  # fmt: skip
        elif host.get("transport") == "app":
            device = _app_device(c, host)
            if not c.agents.reachable(device):
                raise CoreError("terminal_failed", "%s is not connected." % name, status=409)
            from opsdesk.services.agents import AgentError

            try:
                job = c.agents.start(
                    device,
                    "term.open",
                    {"cols": inp.cols, "rows": inp.rows},
                    timeout=8 * 3600,
                    terminal=True,
                )
            except AgentError as e:
                raise CoreError("terminal_failed", e.message, status=409) from e
            try:
                s = c.terminals.open_agent(
                    c.agents,
                    job,
                    owner=ctx.sid,
                    host_id=str(host["id"]),
                    name=name,
                    cols=inp.cols,
                    rows=inp.rows,
                    on_end=ended,
                )
            except TerminalError:
                c.agents.cancel(job, "The terminal could not open.")
                raise
        else:
            argv = remote_hosts.terminal_argv(c.config.state, host)
            if guest_cmd:
                argv = [*argv, guest_cmd]
            s = c.terminals.open(
                argv,
                owner=ctx.sid,
                host_id=str(host["id"]),
                name=name,
                cols=inp.cols,
                rows=inp.rows,
                on_end=ended,
            )
    except CoreError:
        raise
    except (TerminalError, HelperError) as e:
        raise CoreError("terminal_failed", str(e), status=409) from e
    except OSError as e:
        raise CoreError("terminal_failed", "Could not start the terminal: %s" % e, status=500) from e
    ctx.log_action("terminal_open", name=name)
    _event(c, "terminal_opened", "%s: by %s from %s" % (name, ctx.actor, ctx.ip))
    return OpenResult(id=s.id, name=name)


def session_or_404(ctx: OpContext, sid: str) -> Session | AgentSession:
    s = ctx.container.terminals.get(sid, ctx.sid)
    if s is None:
        raise CoreError("not_found", "This session has ended.", status=404)
    return s


@dataclass(frozen=True)
class TypeInput:
    id: str
    data: str


@dataclass(frozen=True)
class DoneResult:
    ok: bool = True


@operation(
    "terminal.type",
    mode="write",
    summary="Send keystrokes to a terminal session.",
    input_type=TypeInput,
    output_type=DoneResult,
    errors=("not_found", "terminal_failed"),
)
def type_text(ctx: OpContext, inp: TypeInput) -> DoneResult:
    try:
        session_or_404(ctx, inp.id).type(inp.data.encode("utf-8", "replace"))
    except TerminalError as e:
        raise CoreError("terminal_failed", str(e), status=409) from e
    return DoneResult()


@dataclass(frozen=True)
class ResizeInput:
    id: str
    cols: int
    rows: int


@operation(
    "terminal.resize",
    mode="write",
    summary="Tell a terminal session its new size.",
    input_type=ResizeInput,
    output_type=DoneResult,
    errors=("not_found",),
)
def resize(ctx: OpContext, inp: ResizeInput) -> DoneResult:
    session_or_404(ctx, inp.id).resize(inp.cols, inp.rows)
    return DoneResult()


@dataclass(frozen=True)
class CloseInput:
    id: str


@operation(
    "terminal.close",
    mode="write",
    summary="End a terminal session.",
    input_type=CloseInput,
    output_type=DoneResult,
    errors=("not_found",),
)
def close(ctx: OpContext, inp: CloseInput) -> DoneResult:
    session_or_404(ctx, inp.id).close("closed")
    return DoneResult()
