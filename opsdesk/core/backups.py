"""The backup file of the VPN: made here, and restored on this server or a new one (Flask-free)."""

import datetime
import json
import logging
import re
from dataclasses import dataclass
from typing import Any

from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.core.server import finish_new_server, vpn_ready
from opsdesk.errors import HelperError

log = logging.getLogger(__name__)

BACKUP_ID_RE = re.compile(r"^(upload|pre-restore)-\d{8}-\d{6}-[0-9a-f]{8}$")


def backup_server_name(container: Container) -> str:
    """container.config.server_name made safe for a file name and a helper argument."""
    name = re.sub(r"[^A-Za-z0-9._-]", "-", container.config.server_name).strip(".-_")[:63]
    return name or "server"


def backup_args(container: Container) -> list[str]:
    return [
        "server=%s" % backup_server_name(container),
        "version=%s" % re.sub(r"[^0-9A-Za-z.+~-]", "", container.config.version),
    ]


def valid_backup_id(backup_id: str) -> bool:
    return bool(BACKUP_ID_RE.match(backup_id))


def _require_backup_id(backup_id: str) -> str:
    if not valid_backup_id(backup_id):
        raise CoreError("invalid_id", "Invalid backup ID.", status=404)
    return backup_id


@dataclass(frozen=True)
class CreateBackupInput:
    pass


@dataclass(frozen=True)
class CreateBackupResult:
    filename: str
    data: bytes


@dataclass(frozen=True)
class StageBackupInput:
    data: bytes


@dataclass(frozen=True)
class StageBackupResult:
    backup_id: str
    raw: dict[str, Any]


@dataclass(frozen=True)
class BackupIdInput:
    backup_id: str


@dataclass(frozen=True)
class PreviewBackupResult:
    preview: dict[str, Any]


@dataclass(frozen=True)
class RestoreBackupInput:
    backup_id: str
    ack: bool = False


@dataclass(frozen=True)
class RestoreBackupResult:
    pre_restore: str
    clients: int
    unit: str
    peer_count: int | None
    notes: tuple[str, ...]
    raw: dict[str, Any]


@dataclass(frozen=True)
class DiscardBackupResult:
    backup_id: str
    discarded: bool


@operation(
    "backups.create",
    mode="read",
    summary="Create and return a compressed backup archive of server configuration and state.",
    input_type=CreateBackupInput,
    output_type=CreateBackupResult,
    errors=("helper_failed",),
)
def create_backup(ctx: OpContext, inp: CreateBackupInput) -> CreateBackupResult:
    try:
        raw = ctx.container.helper("backup-create", *backup_args(ctx.container), binary=True)
    except HelperError as e:
        ctx.log_action("backup", result="error: %s" % e)
        raise CoreError("helper_failed", "Backup failed: %s" % e, status=502) from e
    data = raw if isinstance(raw, bytes) else raw.encode()
    fn = "opsdesk-vpn-backup-%s-%s.tar.gz" % (
        backup_server_name(ctx.container),
        datetime.datetime.now().strftime("%Y%m%d-%H%M%S"),
    )
    ctx.log_action("backup", file=fn, size=len(data))
    return CreateBackupResult(filename=fn, data=data)


@operation(
    "backups.stage",
    mode="write",
    summary="Validate and stage an uploaded backup archive for restore preview.",
    input_type=StageBackupInput,
    output_type=StageBackupResult,
    errors=("empty_file", "too_large", "invalid_backup"),
)
def stage_backup(ctx: OpContext, inp: StageBackupInput) -> StageBackupResult:
    limit = ctx.container.config.backup_max_upload
    if not inp.data:
        raise CoreError("empty_file", "Choose a backup file (.tar.gz) to upload.", status=400)
    if len(inp.data) > limit:
        raise CoreError(
            "too_large",
            "That file is larger than %d MiB: not a backup from this app." % (limit // 1048576),
            status=413,
        )
    try:
        res: dict[str, Any] = json.loads(ctx.container.helper("backup-stage", input=inp.data))
    except (HelperError, ValueError) as e:
        ctx.log_action("restore_upload", result="rejected: %s" % e, size=len(inp.data))
        raise CoreError("invalid_backup", "Backup not accepted: %s" % e, status=400) from e
    backup_id = str(res.get("id") or "")
    ctx.log_action("restore_upload", backup=backup_id or "-", size=len(inp.data))
    return StageBackupResult(backup_id=backup_id, raw=res)


@operation(
    "backups.preview",
    mode="read",
    summary="Preview the contents and diff of a staged or automatic backup before restoring.",
    input_type=BackupIdInput,
    output_type=PreviewBackupResult,
    errors=("invalid_id", "helper_failed"),
)
def preview_backup(ctx: OpContext, inp: BackupIdInput) -> PreviewBackupResult:
    backup_id = _require_backup_id(inp.backup_id)
    try:
        pv: dict[str, Any] = ctx.container.helper_client.json("backup-preview", "id=%s" % backup_id)
    except (HelperError, ValueError) as e:
        raise CoreError("helper_failed", "Cannot restore that backup: %s" % e, status=502) from e
    return PreviewBackupResult(preview=pv)


@operation(
    "backups.restore",
    mode="write",
    summary="Restore a staged or automatic backup, saving the current state first.",
    input_type=RestoreBackupInput,
    output_type=RestoreBackupResult,
    errors=("invalid_id", "not_confirmed", "helper_failed"),
)
def restore_backup(ctx: OpContext, inp: RestoreBackupInput) -> RestoreBackupResult:
    backup_id = _require_backup_id(inp.backup_id)
    if not inp.ack:
        raise CoreError("not_confirmed", "Tick the box to confirm the restore.", status=400)
    new_machine = not vpn_ready(ctx.container)
    try:
        res: dict[str, Any] = ctx.container.helper_client.json(
            "backup-restore", "id=%s" % backup_id, *backup_args(ctx.container)
        )
    except (HelperError, ValueError) as e:
        ctx.log_action("restore", backup=backup_id, result="error: %s" % e)
        raise CoreError("helper_failed", "%s" % e, status=502) from e
    ctx.container.status.drop_status()
    ctx.container.helper_client.invalidate()
    ctx.log_action(
        "restore",
        backup=backup_id,
        pre_restore=res.get("pre_restore", "-"),
        clients=res.get("clients"),
    )
    peer_count_raw = res.get("peer_count")
    peer_count = int(peer_count_raw) if peer_count_raw is not None else None
    notes = tuple(str(n) for n in (res.get("notes") or []))
    if new_machine:
        try:
            ctx.container.helper("server-settle", timeout=90)
        except HelperError as e:
            log.warning("restore on a new machine: %s", str(e)[:300])
            notes += (str(e),)
        notes += tuple(finish_new_server(ctx.container))
    return RestoreBackupResult(
        pre_restore=str(res.get("pre_restore") or ""),
        clients=int(res.get("clients") or 0),
        unit=str(res.get("unit") or ""),
        peer_count=peer_count,
        notes=notes,
        raw=res,
    )


@operation(
    "backups.discard",
    mode="write",
    summary="Discard a staged uploaded backup without making any changes.",
    input_type=BackupIdInput,
    output_type=DiscardBackupResult,
    errors=("invalid_id",),
)
def discard_backup(ctx: OpContext, inp: BackupIdInput) -> DiscardBackupResult:
    backup_id = _require_backup_id(inp.backup_id)
    if not backup_id.startswith("upload-"):
        return DiscardBackupResult(backup_id=backup_id, discarded=False)
    try:
        ctx.container.helper("backup-discard", "id=%s" % backup_id)
    except HelperError as e:
        log.warning("discarding uploaded backup %s failed: %s", backup_id, str(e)[:200])
    ctx.log_action("restore_discard", backup=backup_id)
    return DiscardBackupResult(backup_id=backup_id, discarded=True)
