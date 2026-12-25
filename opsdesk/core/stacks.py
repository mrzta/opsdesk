"""Docker stacks OpsDesk makes on managed servers from a compose file (Flask-free).

The work is done on the server by the helper's stacks section, which ships in opsdesk-remote. A compose
file can take full control of a server, so what reads or starts one needs two-factor sign-in, as a
terminal does. The file, its env file and single settings (`env_set`) travel in the request body only and
are never logged. A setting picked from the password vault arrives as its value alone, with the ids of
where it came from (opsdesk/core/stack_vault.py); the server never sees the vault."""

from dataclasses import dataclass, field
from typing import Any

from opsdesk.core import stack_vault
from opsdesk.core.context import OpContext
from opsdesk.core.docker import _ask
from opsdesk.core.errors import CoreError
from opsdesk.core.patching import host_or_404
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError
from opsdesk.helper import STACK_NAME, stack_env_asked

NEEDS_2FA = "Turn on two-factor sign-in first: a stack can take full control of your server."
ERRORS = ("not_found", "invalid_input", "not_supported", "docker_failed")
LOCKED_ERRORS = (*ERRORS, "two_factor_required")
FILE_ERRORS = (*LOCKED_ERRORS, "risks_not_accepted", "port_in_use")


def _locked(ctx: OpContext) -> str:
    c = ctx.container
    if c.config.backend == "fake":
        return ""
    if not c.auth.enabled:
        return "Stacks need a sign-in: this OpsDesk runs without one."
    return "" if c.accounts.totp_enabled() else NEEDS_2FA


def _stack(
    ctx: OpContext, host_id: str, do: str, *, locked: bool = True, timeout: int = 90, **req: Any
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Ask the server; (host, answer). A refusal by the server becomes the operation's error."""
    why = _locked(ctx) if locked else ""
    if why:
        raise CoreError("two_factor_required", why, status=403)
    host = host_or_404(ctx.container, host_id)
    if host["id"] != "local" and host.get("transport") not in ("stream", "app"):
        why = (
            "The OpsDesk key there only allows updates and health checks. Remove the server and add it again."
        )
        raise CoreError("not_supported", why, status=409)
    if "name" in req and not STACK_NAME.fullmatch(req["name"]):
        why = "A stack name is up to 40 small letters, numbers, - or _, and starts with a letter or number."
        raise CoreError("invalid_input", why, status=400)
    try:
        got = _ask(ctx, host_id, "stack", {"do": do, **req}, timeout=timeout)
    except HelperError as e:  # the demo's refusals
        raise CoreError("docker_failed", str(e), status=502) from e
    if got.get("refused") == "ports":
        raise CoreError("port_in_use", " ".join(got["problems"]), status=409, problems=got["problems"])
    if got.get("refused") == "risks":
        why = "Accept these risks, word for word, to go on: " + " ".join(got["risks"])
        raise CoreError("risks_not_accepted", why, status=409, risks=got["risks"])
    return host, got


def _record(
    ctx: OpContext, host: dict[str, Any], action: str, name: str, got: dict[str, Any], stopped: bool
) -> None:
    if stopped or got.get("started") is not False:
        for c in got.get("containers") or []:
            ctx.container.healing.container_stopped(str(host["id"]), str(c.get("name") or ""), stopped)
    result = "did not start" if got.get("started") is False and got.get("reason") else "ok"
    ctx.log_action(action, name=name, result=result, host=host["name"])


def _asked(env_set: dict[str, str], env_unset: list[str]) -> dict[str, Any]:
    """The single settings of a request, checked here so a refusal is a plain 400."""
    try:
        stack_env_asked(env_set, env_unset)
    except ValueError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    return {"env_set": env_set, "env_unset": env_unset}


@dataclass(frozen=True)
class StacksInput:
    host_id: str


@dataclass(frozen=True)
class StacksResult:
    stacks: list[dict[str, Any]]


@operation(
    "docker.stacks",
    mode="read",
    summary="The stacks OpsDesk made on one server, with their containers.",
    input_type=StacksInput,
    output_type=StacksResult,
    errors=ERRORS,
)
def stacks(ctx: OpContext, inp: StacksInput) -> StacksResult:
    _, got = _stack(ctx, inp.host_id, "list", locked=False)
    return StacksResult(stacks=list(got.get("stacks") or []))


@dataclass(frozen=True)
class StackInput:
    host_id: str
    name: str


@dataclass(frozen=True)
class StackResult:
    folder: str
    compose: str
    env_keys: list[str]
    containers: list[dict[str, Any]]
    vault_refs: dict[str, Any] = field(default_factory=dict)


@operation(
    "docker.stack",
    mode="read",
    summary="One stack's compose file, the names in its env file (never the values), which came from the "
    "vault, and its containers.",
    input_type=StackInput,
    output_type=StackResult,
    errors=LOCKED_ERRORS,
)
def stack(ctx: OpContext, inp: StackInput) -> StackResult:
    host, got = _stack(ctx, inp.host_id, "get", name=inp.name)
    keys = list(got.get("env_keys") or [])
    refs = stack_vault.read(ctx.container, str(host["id"]), inp.name)
    return StackResult(
        folder=str(got.get("folder") or ""),
        compose=str(got.get("compose") or ""),
        env_keys=keys,
        containers=list(got.get("containers") or []),
        vault_refs={k: v for k, v in refs.items() if k in keys},
    )


@dataclass(frozen=True)
class CheckInput:
    host_id: str
    name: str
    compose: str
    env: str | None = field(default="", metadata={"secret": True})  # None: the one the stack has
    env_set: dict[str, str] = field(default_factory=dict, metadata={"secret": True})
    env_unset: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class CheckResult:
    services: list[dict[str, Any]]
    images: list[str]
    risks: list[str]
    problems: list[str]
    exists: bool


@operation(
    "docker.stack_check",
    mode="write",
    summary="Read a compose file on the server and report its services, ports and risks, keeping nothing.",
    input_type=CheckInput,
    output_type=CheckResult,
    errors=LOCKED_ERRORS,
)
def check(ctx: OpContext, inp: CheckInput) -> CheckResult:
    _, got = _stack(
        ctx, inp.host_id, "check", timeout=400, name=inp.name, compose=inp.compose, env=inp.env,
        **_asked(inp.env_set, inp.env_unset),
    )  # fmt: skip
    return CheckResult(
        services=list(got.get("services") or []),
        images=list(got.get("images") or []),
        risks=list(got.get("risks") or []),
        problems=list(got.get("problems") or []),
        exists=bool(got.get("exists")),
    )


@dataclass(frozen=True)
class CreateInput:
    host_id: str
    name: str
    compose: str
    env: str = field(default="", metadata={"secret": True})
    accepted_risks: list[str] = field(default_factory=list)
    env_set: dict[str, str] = field(default_factory=dict, metadata={"secret": True})
    env_unset: list[str] = field(default_factory=list)
    vault_refs: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ChangeInput:
    host_id: str
    name: str
    compose: str = ""  # empty: keep the file the stack has
    env: str | None = field(default=None, metadata={"secret": True})
    accepted_risks: list[str] = field(default_factory=list)
    env_set: dict[str, str] = field(default_factory=dict, metadata={"secret": True})
    env_unset: list[str] = field(default_factory=list)
    vault_refs: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class StartInput:
    host_id: str
    name: str
    accepted_risks: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class UpResult:
    started: bool
    reason: str
    output: str
    containers: list[dict[str, Any]]
    restored: bool = False
    vault_note: str = ""


def _up(got: dict[str, Any], vault_note: str = "") -> UpResult:
    return UpResult(
        vault_note=vault_note,
        started=bool(got.get("started")),
        reason=str(got.get("reason") or ""),
        output=str(got.get("output") or ""),
        containers=list(got.get("containers") or []),
        restored=bool(got.get("restored")),
    )


@operation(
    "docker.stack_create",
    mode="write",
    summary="Make a new stack from a compose file and start it, never over one that exists.",
    input_type=CreateInput,
    output_type=UpResult,
    errors=FILE_ERRORS,
)
def create(ctx: OpContext, inp: CreateInput) -> UpResult:
    asked = _asked(inp.env_set, inp.env_unset)
    refs = stack_vault.checked(inp.vault_refs, inp.env_set)
    host, got = _stack(
        ctx, inp.host_id, "create", timeout=1400, name=inp.name, compose=inp.compose, env=inp.env,
        accepted=inp.accepted_risks, **asked,
    )  # fmt: skip
    _record(ctx, host, "stack_create", inp.name, got, False)
    return _up(got, stack_vault.update(ctx.container, str(host["id"]), inp.name, refs))


@operation(
    "docker.stack_change",
    mode="write",
    summary="Change a stack's compose file; if it runs it restarts, and a failure puts the old one back.",
    input_type=ChangeInput,
    output_type=UpResult,
    errors=FILE_ERRORS,
)
def change(ctx: OpContext, inp: ChangeInput) -> UpResult:
    asked = _asked(inp.env_set, inp.env_unset)
    refs = stack_vault.checked(inp.vault_refs, inp.env_set)
    host, got = _stack(
        ctx, inp.host_id, "change", timeout=2400, name=inp.name, compose=inp.compose, env=inp.env,
        accepted=inp.accepted_risks, **asked,
    )  # fmt: skip
    _record(ctx, host, "stack_change", inp.name, got, False)
    if got.get("restored"):  # the old env file is back, and so are its links
        return _up(got)
    # A whole new env file ends every link; a value written by hand ends that name's link.
    forget = None if inp.env is not None else [*inp.env_set, *inp.env_unset]
    return _up(got, stack_vault.update(ctx.container, str(host["id"]), inp.name, refs, forget=forget))


@operation(
    "docker.stack_start",
    mode="write",
    summary="Start a stack OpsDesk made, after reading its file again.",
    input_type=StartInput,
    output_type=UpResult,
    errors=FILE_ERRORS,
)
def start(ctx: OpContext, inp: StartInput) -> UpResult:
    host, got = _stack(ctx, inp.host_id, "start", timeout=1400, name=inp.name, accepted=inp.accepted_risks)
    _record(ctx, host, "stack_start", inp.name, got, False)
    return _up(got)


@dataclass(frozen=True)
class StopResult:
    containers: list[dict[str, Any]]


@operation(
    "docker.stack_stop",
    mode="write",
    summary="Stop every container of a stack OpsDesk made.",
    input_type=StackInput,
    output_type=StopResult,
    errors=ERRORS,
)
def stop(ctx: OpContext, inp: StackInput) -> StopResult:
    host, got = _stack(ctx, inp.host_id, "stop", locked=False, timeout=400, name=inp.name)
    _record(ctx, host, "stack_stop", inp.name, got, True)
    return StopResult(containers=list(got.get("containers") or []))


@dataclass(frozen=True)
class RemoveInput:
    host_id: str
    name: str
    confirm: str
    volumes: bool = False


@dataclass(frozen=True)
class RemoveResult:
    kept_folder: str


@operation(
    "docker.stack_remove",
    mode="write",
    summary="Remove a stack after its name was typed, keeping its volumes and data unless asked.",
    input_type=RemoveInput,
    output_type=RemoveResult,
    errors=(*LOCKED_ERRORS, "confirm_mismatch"),
)
def remove(ctx: OpContext, inp: RemoveInput) -> RemoveResult:
    if inp.confirm != inp.name:
        raise CoreError("confirm_mismatch", "Type the stack name exactly to remove it.", status=400)
    host, got = _stack(ctx, inp.host_id, "remove", timeout=1300, name=inp.name, volumes=inp.volumes)
    _record(ctx, host, "stack_remove", inp.name, got, True)
    # A link that could not be dropped is harmless: a new stack of this name starts with none.
    stack_vault.update(ctx.container, str(host["id"]), inp.name, {})
    return RemoveResult(kept_folder=str(got.get("kept_folder") or ""))
