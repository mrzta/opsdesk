"""Stored outstanding CVEs per server (read-only operation security.cves)."""

from dataclasses import dataclass
from typing import Any

from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation


@dataclass(frozen=True)
class SecurityCvesInput:
    server: str = ""
    state: str = ""
    attacked: bool = False
    since: int = 0  # generated_at of the list the caller has: the same one is not sent again


@dataclass(frozen=True)
class SecurityCvesResult:
    schema: int
    ready: bool
    generated_at: int
    lists_at: int
    lists: dict[str, Any]
    notes: list[str]
    servers: list[dict[str, Any]]
    items: list[dict[str, Any]]
    unchanged: bool = False


@operation(
    "security.cves",
    mode="read",
    summary="Read the stored outstanding CVEs and per-server totals for managed servers.",
    input_type=SecurityCvesInput,
    output_type=SecurityCvesResult,
    errors=("invalid_input",),
)
def cves(ctx: OpContext, inp: SecurityCvesInput) -> SecurityCvesResult:
    if inp.since and inp.since == ctx.container.cves.generated_at():
        return SecurityCvesResult(1, True, inp.since, 0, {}, [], [], [], unchanged=True)
    try:
        data = ctx.container.cves.query(inp.server, inp.state, inp.attacked)
    except ValueError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    return SecurityCvesResult(
        schema=int(data.get("schema", 1)),
        ready=bool(data.get("ready", False)),
        generated_at=int(data.get("generated_at") or 0),
        lists_at=int(data.get("lists_at") or 0),
        lists=data.get("lists") or {},
        notes=list(data.get("notes") or []),
        servers=list(data.get("servers") or []),
        items=list(data.get("items") or []),
    )
