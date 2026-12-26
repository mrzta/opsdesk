"""Backups: encrypted copies of Docker stacks, folders and OpsDesk itself (Flask-free).

The work itself is in `opsdesk/services/backup_plans.py`, run by `app.py backups` from
`docker/jobs.sh` (every 300 s, and within 5 s when `$STATE/backup-now` is left). Nothing here
ever prints, logs or stores the recovery key outside `secretbox`.
"""

from dataclasses import dataclass, field
from typing import Any

from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.passkeys import require_confirmed
from opsdesk.core.registry import operation
from opsdesk.services.backup_plans import BackupError

ERRORS = (
    "same_disk",
    "not_found",
    "unreachable",
    "busy",
    "bad_path",
    "confirmation_mismatch",
    "key_not_saved",
    "invalid_input",
    "not_supported",
    "in_use",
    "confirm_needed",
)


def _raise(e: BackupError) -> CoreError:
    return CoreError(e.code, e.message, status=e.status)


# ------------------------------------------------------------------ reads
@dataclass(frozen=True)
class ViewInput:
    pass


@dataclass(frozen=True)
class ViewResult:
    places: list[dict[str, Any]]
    plans: list[dict[str, Any]]
    running: list[dict[str, Any]]
    key: dict[str, Any]
    unprotected: list[dict[str, Any]]


@operation(
    "backup_plans.view",
    mode="read",
    summary="Overview of backup places, plans, running jobs, recovery key state and unprotected stacks.",
    input_type=ViewInput,
    output_type=ViewResult,
)
def view(ctx: OpContext, _inp: ViewInput) -> ViewResult:
    got = ctx.container.backup_plans.view()
    return ViewResult(
        places=got["places"],
        plans=got["plans"],
        running=got["running"],
        key=got["key"],
        unprotected=got["unprotected"],
    )


@dataclass(frozen=True)
class LookInput:
    host_id: str


@dataclass(frozen=True)
class LookResult:
    stacks: list[dict[str, Any]]
    disks: list[dict[str, Any]]
    tools: bool


@operation(
    "backup_plans.look",
    mode="read",
    summary="Inspect Docker stacks, physical disks and backup tools on one managed Linux server.",
    input_type=LookInput,
    output_type=LookResult,
    errors=("not_found", "unreachable"),
)
def look(ctx: OpContext, inp: LookInput) -> LookResult:
    try:
        got = ctx.container.backup_plans.look(inp.host_id)
    except BackupError as e:
        raise _raise(e) from e
    return LookResult(stacks=got["stacks"], disks=got["disks"], tools=got["tools"])


@dataclass(frozen=True)
class SuggestInput:
    host_id: str
    plan_id: str = ""


@dataclass(frozen=True)
class SuggestResult:
    items: list[dict[str, Any]]
    remade: list[str]
    place_disks: dict[str, Any]


@operation(
    "backup_plans.suggest",
    mode="read",
    summary="Folders on one managed Linux server that are worth a backup, with their size (up to 45 s).",
    input_type=SuggestInput,
    output_type=SuggestResult,
    errors=("not_found", "unreachable"),
)
def suggest(ctx: OpContext, inp: SuggestInput) -> SuggestResult:
    try:
        got = ctx.container.backup_plans.suggest(inp.host_id, inp.plan_id)
    except BackupError as e:
        raise _raise(e) from e
    return SuggestResult(items=got["items"], remade=got["remade"], place_disks=got["place_disks"])


@dataclass(frozen=True)
class HistoryInput:
    plan_id: str = ""


@dataclass(frozen=True)
class HistoryResult:
    runs: list[dict[str, Any]]


@operation(
    "backup_plans.history",
    mode="read",
    summary="Newest 100 backup, check and restore runs, optionally filtered to one plan.",
    input_type=HistoryInput,
    output_type=HistoryResult,
)
def history(ctx: OpContext, inp: HistoryInput) -> HistoryResult:
    return HistoryResult(runs=ctx.container.backup_plans.history(plan_id=inp.plan_id.strip()))


@dataclass(frozen=True)
class CopiesInput:
    id: str


@dataclass(frozen=True)
class CopiesResult:
    copies: list[dict[str, Any]]
    used: int


@operation(
    "backup_plans.copies",
    mode="read",
    summary="List the stored copies of one backup plan and the space they use.",
    input_type=CopiesInput,
    output_type=CopiesResult,
    errors=("not_found", "unreachable"),
)
def copies(ctx: OpContext, inp: CopiesInput) -> CopiesResult:
    try:
        got = ctx.container.backup_plans.copies(inp.id)
    except BackupError as e:
        raise _raise(e) from e
    return CopiesResult(copies=got["copies"], used=got["used"])


@dataclass(frozen=True)
class ListFilesInput:
    id: str
    copy: str
    dir: str = "/"


@dataclass(frozen=True)
class ListFilesResult:
    entries: list[dict[str, Any]]
    more: bool


@operation(
    "backup_plans.list",
    mode="read",
    summary="List one folder level inside a stored backup copy.",
    input_type=ListFilesInput,
    output_type=ListFilesResult,
    errors=("not_found", "invalid_input", "bad_path", "unreachable"),
)
def list_files(ctx: OpContext, inp: ListFilesInput) -> ListFilesResult:
    try:
        got = ctx.container.backup_plans.list_files(inp.id, inp.copy, inp.dir)
    except BackupError as e:
        raise _raise(e) from e
    return ListFilesResult(entries=got["entries"], more=got["more"])


# ------------------------------------------------------------------ places
@dataclass(frozen=True)
class PlaceAddInput:
    host_id: str
    path: str


@dataclass(frozen=True)
class PlaceAddResult:
    id: str
    message: str


@operation(
    "backup_plans.place_add",
    mode="write",
    summary="Add a folder on a managed Linux server as a place where backups are kept.",
    input_type=PlaceAddInput,
    output_type=PlaceAddResult,
    errors=("not_found", "bad_path", "invalid_input", "unreachable"),
)
def place_add(ctx: OpContext, inp: PlaceAddInput) -> PlaceAddResult:
    try:
        got = ctx.container.backup_plans.place_add(inp.host_id, inp.path)
    except BackupError as e:
        raise _raise(e) from e
    ctx.log_action("backup_place_add", name=got["id"], host=inp.host_id)
    return PlaceAddResult(id=got["id"], message=got["message"])


@dataclass(frozen=True)
class PlaceRemoveInput:
    place_id: str


@dataclass(frozen=True)
class MessageResult:
    message: str


@operation(
    "backup_plans.place_remove",
    mode="write",
    summary="Remove a backup place (refused while any plan still uses it).",
    input_type=PlaceRemoveInput,
    output_type=MessageResult,
    errors=("not_found", "in_use"),
)
def place_remove(ctx: OpContext, inp: PlaceRemoveInput) -> MessageResult:
    try:
        got = ctx.container.backup_plans.place_remove(inp.place_id)
    except BackupError as e:
        raise _raise(e) from e
    ctx.log_action("backup_place_remove", name=inp.place_id)
    return MessageResult(message=got["message"])


# ------------------------------------------------------------------ plans
@dataclass(frozen=True)
class SaveInput:
    name: str
    kind: str
    host_id: str
    place_id: str
    id: str = ""
    stack: str = ""
    paths: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    stop: bool = False
    every: str = "day"
    weekday: int = 0
    at: str = "03:00"
    daily: int = 7
    weekly: int = 4
    monthly: int = 6


@dataclass(frozen=True)
class SaveResult:
    id: str
    message: str


@operation(
    "backup_plans.save",
    mode="write",
    summary="Create or update a backup plan for a Docker stack, folders or OpsDesk itself.",
    input_type=SaveInput,
    output_type=SaveResult,
    errors=("same_disk", "not_found", "unreachable", "bad_path", "invalid_input"),
)
def save(ctx: OpContext, inp: SaveInput) -> SaveResult:
    data = {f: getattr(inp, f) for f in inp.__dataclass_fields__}
    try:
        got = ctx.container.backup_plans.save(data)
    except BackupError as e:
        raise _raise(e) from e
    ctx.log_action("backup_plan_save", name=inp.name, kind=inp.kind)
    return SaveResult(id=got["id"], message=got["message"])


@dataclass(frozen=True)
class RemoveInput:
    id: str
    delete_copies: bool = False
    confirm: str = ""


@operation(
    "backup_plans.remove",
    mode="write",
    summary="Remove a backup plan and optionally delete all of its copies at the place.",
    input_type=RemoveInput,
    output_type=MessageResult,
    errors=("not_found", "confirmation_mismatch", "busy", "unreachable"),
)
def remove(ctx: OpContext, inp: RemoveInput) -> MessageResult:
    try:
        got = ctx.container.backup_plans.remove(inp.id, inp.delete_copies, inp.confirm)
    except BackupError as e:
        raise _raise(e) from e
    ctx.log_action("backup_plan_remove", name=inp.id, deleted=str(bool(inp.delete_copies)).lower())
    return MessageResult(message=got["message"])


@dataclass(frozen=True)
class PlanIdInput:
    id: str


@operation(
    "backup_plans.run",
    mode="write",
    summary="Queue a backup run for one plan right now.",
    input_type=PlanIdInput,
    output_type=MessageResult,
    errors=("not_found", "key_not_saved", "busy"),
)
def run_now(ctx: OpContext, inp: PlanIdInput) -> MessageResult:
    try:
        got = ctx.container.backup_plans.queue_run(inp.id)
    except BackupError as e:
        raise _raise(e) from e
    ctx.log_action("backup_run_start", name=inp.id)
    return MessageResult(message=got["message"])


@dataclass(frozen=True)
class StopRunInput:
    run_id: int


@operation(
    "backup_plans.stop_run",
    mode="write",
    summary="Ask a waiting or running backup, check or restore job to stop.",
    input_type=StopRunInput,
    output_type=MessageResult,
    errors=("not_found",),
)
def stop_run(ctx: OpContext, inp: StopRunInput) -> MessageResult:
    try:
        got = ctx.container.backup_plans.stop_run(inp.run_id)
    except BackupError as e:
        raise _raise(e) from e
    ctx.log_action("backup_run_stop", name=str(inp.run_id))
    return MessageResult(message=got["message"])


@dataclass(frozen=True)
class PauseInput:
    id: str
    paused: bool


@operation(
    "backup_plans.pause",
    mode="write",
    summary="Pause or resume scheduled backups for one plan.",
    input_type=PauseInput,
    output_type=MessageResult,
    errors=("not_found",),
)
def pause(ctx: OpContext, inp: PauseInput) -> MessageResult:
    try:
        got = ctx.container.backup_plans.pause(inp.id, inp.paused)
    except BackupError as e:
        raise _raise(e) from e
    ctx.log_action("backup_plan_pause" if inp.paused else "backup_plan_resume", name=inp.id)
    return MessageResult(message=got["message"])


@operation(
    "backup_plans.check",
    mode="write",
    summary="Queue a check of one backup plan's stored copies right now.",
    input_type=PlanIdInput,
    output_type=MessageResult,
    errors=("not_found", "key_not_saved", "busy"),
)
def check_now(ctx: OpContext, inp: PlanIdInput) -> MessageResult:
    try:
        got = ctx.container.backup_plans.queue_check(inp.id)
    except BackupError as e:
        raise _raise(e) from e
    ctx.log_action("backup_check_start", name=inp.id)
    return MessageResult(message=got["message"])


# ------------------------------------------------------------------ restore
@dataclass(frozen=True)
class RestoreInput:
    id: str
    copy: str
    include: list[str] = field(default_factory=list)
    host_id: str = ""
    target: str = ""
    in_place: bool = False
    confirm: str = ""


@dataclass(frozen=True)
class RestoreResult:
    run_id: int
    target: str
    message: str


@operation(
    "backup_plans.restore",
    mode="write",
    summary="Queue a restore from a stored copy into a new folder or in place.",
    input_type=RestoreInput,
    output_type=RestoreResult,
    errors=(
        "not_found",
        "key_not_saved",
        "busy",
        "bad_path",
        "confirmation_mismatch",
        "invalid_input",
        "not_supported",
    ),
)
def restore(ctx: OpContext, inp: RestoreInput) -> RestoreResult:
    try:
        got = ctx.container.backup_plans.queue_restore(
            inp.id, inp.copy, inp.include, inp.host_id, inp.target, inp.in_place, inp.confirm
        )
    except BackupError as e:
        raise _raise(e) from e
    ctx.log_action(
        "backup_restore_start",
        name=inp.id,
        in_place=str(bool(inp.in_place)).lower(),
    )
    return RestoreResult(run_id=got["run_id"], target=got["target"], message=got["message"])


# ------------------------------------------------------------------ recovery key
@dataclass(frozen=True)
class KeyInput:
    pass


@dataclass(frozen=True)
class KeyResult:
    key: str


@operation(
    "backup_plans.key",
    mode="write",
    summary="Reveal the recovery key for all backups (needs recent confirmation when passkeys are on).",
    input_type=KeyInput,
    output_type=KeyResult,
    errors=("not_found", "confirm_needed"),
)
def show_key(ctx: OpContext, _inp: KeyInput) -> KeyResult:
    require_confirmed(ctx, renew=True)
    try:
        key = ctx.container.backup_plans.reveal_key()
    except BackupError as e:
        raise _raise(e) from e
    ctx.log_action("backup_key_shown")
    return KeyResult(key=key)


@operation(
    "backup_plans.key_saved",
    mode="write",
    summary="Confirm that the recovery key has been saved safely so backup plans can run.",
    input_type=KeyInput,
    output_type=MessageResult,
    errors=("not_found",),
)
def key_saved(ctx: OpContext, _inp: KeyInput) -> MessageResult:
    try:
        ctx.container.backup_plans.mark_key_saved()
    except BackupError as e:
        raise _raise(e) from e
    ctx.log_action("backup_key_saved")
    return MessageResult(message="Recovery key marked as saved. Your backup plans can run now.")


def stream_backup_file(ctx: OpContext, plan_id: str, copy_id: str) -> tuple[Any, str]:
    """Stream the single archive file of an `opsdesk` backup copy for `/api/v1/files/backup-plans/...`."""
    require_confirmed(ctx, renew=True)
    try:
        stream, filename = ctx.container.backup_plans.stream_file(plan_id, copy_id)
    except BackupError as e:
        raise _raise(e) from e
    ctx.log_action("backup_file_download", name=plan_id, copy=copy_id)
    return stream, filename
