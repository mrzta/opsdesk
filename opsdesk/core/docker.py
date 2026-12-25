"""Docker containers on the managed servers: what runs, its log, and start, stop, restart (Flask-free).

Everything is asked live over SSH; nothing is stored. The work is done by the helper's containers section,
which ships in opsdesk-remote."""

import logging
import re
from dataclasses import dataclass
from typing import Any, Literal

from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.patching import host_or_404
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError
from opsdesk.services import demo_docker

log = logging.getLogger(__name__)
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
NO_DOCKER_HERE = (
    "OpsDesk runs in a container of its own and can't see the others on this server. "
    "Add the server it runs on as a managed server to see them."
)


def _ask(ctx: OpContext, host_id: str, op: str, req: dict[str, Any], timeout: int = 45) -> dict[str, Any]:
    svc = ctx.container.patching
    host = host_or_404(ctx.container, host_id)
    if host["id"] == "local":
        raise CoreError("not_supported", NO_DOCKER_HERE, status=409)
    if host.get("transport") == "app":
        raise CoreError(
            "not_supported",
            "%s is a Windows PC managed by the tray app; Docker is not shown there." % host["name"],
            status=409,
        )
    if req.get("name") is not None and not NAME.fullmatch(str(req["name"])):
        raise CoreError("invalid_input", "That is not a container name.", status=400)
    if svc.backend == "fake":
        return demo_docker.answer(host["name"], op, req)
    try:
        return dict(svc._remote_op(host, op, input_obj=req, timeout=timeout) or {})
    except (HelperError, ValueError) as e:
        if op == "container-act":
            ctx.log_action(
                "container_" + req["act"], result="error: %s" % e, host=host["name"], container=req["name"]
            )
        raise CoreError("docker_failed", str(e), status=502) from e


@dataclass(frozen=True)
class ServersInput:
    pass


@dataclass(frozen=True)
class ServersResult:
    servers: list[dict[str, Any]]


@operation(
    "docker.servers",
    mode="read",
    summary="Managed servers whose containers can be asked for.",
    input_type=ServersInput,
    output_type=ServersResult,
)
def servers(ctx: OpContext, _inp: ServersInput) -> ServersResult:
    rows = [
        {"host_id": str(h["id"]), "name": str(h["name"])}
        for h in ctx.container.patching.store.hosts()
        if h["id"] != "local" and not h.get("detached") and h.get("transport") != "app"
    ]
    return ServersResult(servers=sorted(rows, key=lambda h: h["name"]))


@dataclass(frozen=True)
class ContainersInput:
    host_id: str
    stats: bool = False


@dataclass(frozen=True)
class ContainersResult:
    docker: bool
    containers: list[dict[str, Any]]


@operation(
    "docker.containers",
    mode="read",
    summary="Every container on one server, with processor and memory use when asked for.",
    input_type=ContainersInput,
    output_type=ContainersResult,
    errors=("not_found", "not_supported", "docker_failed"),
)
def containers(ctx: OpContext, inp: ContainersInput) -> ContainersResult:
    got = _ask(ctx, inp.host_id, "containers", {"stats": inp.stats})
    return ContainersResult(docker=bool(got.get("docker")), containers=list(got.get("containers") or []))


@dataclass(frozen=True)
class LogsInput:
    host_id: str
    name: str
    lines: int = 200
    since: str = ""


@dataclass(frozen=True)
class LogsResult:
    container: dict[str, Any]
    lines: list[list[str]]
    cut: bool


@operation(
    "docker.logs",
    mode="read",
    summary="The last lines of a container's log, or those since a moment.",
    input_type=LogsInput,
    output_type=LogsResult,
    errors=("not_found", "invalid_input", "not_supported", "docker_failed"),
)
def logs(ctx: OpContext, inp: LogsInput) -> LogsResult:
    req = {"name": inp.name, "lines": max(1, min(2000, inp.lines)), "since": inp.since}
    got = _ask(ctx, inp.host_id, "container-logs", req)
    return LogsResult(
        container=dict(got.get("container") or {}),
        lines=list(got.get("lines") or []),
        cut=bool(got.get("cut")),
    )


@dataclass(frozen=True)
class ActInput:
    host_id: str
    name: str
    act: Literal["start", "stop", "restart"]


@dataclass(frozen=True)
class ActResult:
    container: dict[str, Any]


@operation(
    "docker.act",
    mode="write",
    summary="Start, stop or restart a container, and say how it is three seconds later.",
    input_type=ActInput,
    output_type=ActResult,
    errors=("not_found", "invalid_input", "not_supported", "docker_failed"),
)
def act(ctx: OpContext, inp: ActInput) -> ActResult:
    if inp.act not in ("start", "stop", "restart"):
        raise CoreError("invalid_input", "Choose start, stop or restart.", status=400)
    host = host_or_404(ctx.container, inp.host_id)
    got = _ask(ctx, inp.host_id, "container-act", {"name": inp.name, "act": inp.act}, timeout=180)
    row = dict(got.get("container") or {})
    ctx.container.healing.container_stopped(inp.host_id, inp.name, inp.act == "stop")
    ctx.log_action(
        "container_" + inp.act, result=str(row.get("word") or "ok"), host=host["name"], container=inp.name
    )
    return ActResult(container=row)
