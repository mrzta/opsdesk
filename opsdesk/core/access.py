"""Access watch operations (Flask-free): what ways into a managed server exist, what changed,
and accepting new ones as mine ("This is mine"). Reads come from the container's access watch
store; writes only change that store and are audit logged."""

import logging
from dataclasses import dataclass, field
from typing import Any

from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.patching import host_or_404
from opsdesk.core.registry import operation
from opsdesk.logging_setup import best_effort

log = logging.getLogger(__name__)


def _prepare(c: Container) -> None:
    """Make sure the local host and (in the demo) the demo hosts exist and were watched."""
    with best_effort(log, "local server record"):
        c.patching.ensure_local()


@dataclass(frozen=True)
class SecurityAccessInput:
    host_id: str


@dataclass(frozen=True)
class SecurityAccessResult:
    host_id: str
    name: str
    items: dict[str, list[dict[str, Any]]]
    changes: list[dict[str, Any]]
    first_at: int
    seen_at: int
    accepted: list[str] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)
    never_checked: bool = False
    proxmox_host: str = ""


def _result(c: Container, host: dict[str, Any], view: dict[str, Any]) -> SecurityAccessResult:
    return SecurityAccessResult(
        host_id=str(host["id"]),
        name=str(host["name"]),
        items=view["items"],
        changes=view["changes"],
        first_at=int(view["first_at"]),
        seen_at=int(view["seen_at"]),
        accepted=list(view["accepted"]),
        unknown=list(view["unknown"]),
        never_checked=bool(view["never_checked"]),
        proxmox_host=c.patching.proxmox_owner(host),
    )


@operation(
    "security.access",
    mode="read",
    summary="Read every way into one server, what changed, and which items were accepted.",
    input_type=SecurityAccessInput,
    output_type=SecurityAccessResult,
    errors=("not_found",),
)
def access(ctx: OpContext, inp: SecurityAccessInput) -> SecurityAccessResult:
    c = ctx.container
    _prepare(c)
    host = host_or_404(c, inp.host_id)
    return _result(c, host, c.access.view(str(host["id"])))


@dataclass(frozen=True)
class SecurityAccessAcceptInput:
    host_id: str
    ids: tuple[str, ...] = ()
    all: bool = False


@operation(
    "security.access_accept",
    mode="write",
    summary="Say that new ways into a server are mine, so they stop showing as new.",
    input_type=SecurityAccessAcceptInput,
    output_type=SecurityAccessResult,
    errors=("not_found", "invalid_input"),
)
def access_accept(ctx: OpContext, inp: SecurityAccessAcceptInput) -> SecurityAccessResult:
    c = ctx.container
    _prepare(c)
    host = host_or_404(c, inp.host_id)
    ids = [str(x) for x in inp.ids if str(x)]
    if not inp.all and not ids:
        raise CoreError("invalid_input", "Choose at least one item, or all of them.", status=400)
    view = c.access.accept(str(host["id"]), ids=ids, all=bool(inp.all))
    if view is None:
        raise CoreError("not_found", "This server has not been checked yet.", status=404)
    said_ids = ids if not inp.all else list(view["accepted"])
    ctx.log_action(
        "access_accept",
        host=str(host["name"]),
        ids=",".join(said_ids)[:500] or "all",
        count=len(said_ids),
    )
    return _result(c, host, view)
