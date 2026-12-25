"""Backup files (made for, and restored on, a new server) and S3 connection/bucket/key operations."""

import contextlib
import datetime
import json
import logging
import os
import re
import secrets
import tempfile
import threading
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from opsdesk import secretbox
from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.core.server import finish_new_server, vpn_ready
from opsdesk.errors import HelperError
from opsdesk.jsonstate import read_json
from opsdesk.s3client import MemoryS3, S3Client, S3Error

log = logging.getLogger(__name__)

BACKUP_ID_RE = re.compile(r"^(upload|pre-restore)-\d{8}-\d{6}-[0-9a-f]{8}$")

BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
UPLOAD_MAX = 5 * 1024**3  # 5 GiB: one PUT, streamed from the request's temp file

type ClientFactory = Callable[[dict[str, Any]], Any]

_s3_lock = threading.Lock()
_memory: dict[str, MemoryS3] = {}  # demo backend: connection id -> MemoryS3


# ------------------------------------------------------------------ backup helpers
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


# ------------------------------------------------------------------ S3 store & helpers
def _s3_path(container: Container) -> str:
    return container.config.path("s3-connections.json")


def load_s3_connections(container: Container) -> dict[str, dict[str, Any]]:
    data = read_json(_s3_path(container), {}, log, "S3 connections", dict)
    for cid, conn in data.items():  # encrypted at rest (opsdesk.secretbox)
        if conn.get("secret_key"):
            conn["secret_key"] = secretbox.unseal_or_blank(
                conn["secret_key"], "s3.%s.secret_key" % cid, container.config.state
            )
    return data


def save_s3_connections(container: Container, data: dict[str, dict[str, Any]]) -> None:
    path = _s3_path(container)
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    sealed = {
        cid: {
            **conn,
            "secret_key": secretbox.seal(
                conn["secret_key"], "s3.%s.secret_key" % cid, container.config.state
            ),
        }
        if conn.get("secret_key")
        else conn
        for cid, conn in data.items()
    }
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".s3-")
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), 0o600)
            json.dump(sealed, f, indent=1)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def ensure_s3_connections(container: Container) -> dict[str, dict[str, Any]]:
    """Saved connections, seeding the demo one on the fake backend when there are none."""
    conns = load_s3_connections(container)
    if container.config.backend == "fake" and not conns:
        conns = {"demo": {"name": "storage (demo)", "endpoint": "https://s3.example.com", "demo": True}}
        save_s3_connections(container, conns)
    return conns


def get_s3_connection(container: Container, cid: str) -> dict[str, Any]:
    conn = load_s3_connections(container).get(cid)
    if not conn:
        raise CoreError("not_found", "S3 connection not found.", status=404)
    return dict(conn, id=cid)


def parse_s3_link(link: str | None) -> tuple[str, str, str]:
    """'https://s3.example.com/bucket/folder/' -> ('https://s3.example.com', 'bucket', 'folder/').
    Virtual-host links (bucket.s3.amazonaws.com) keep the host as the endpoint."""
    cleaned = (link or "").strip()
    if cleaned.startswith("s3://"):
        raise ValueError("Give the endpoint's web address (https://...), not an s3:// path")
    u = urllib.parse.urlsplit(cleaned if "://" in cleaned else "https://" + cleaned)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("That isn't a web address. Example: https://s3.example.com/my-bucket")
    parts = [p for p in u.path.split("/") if p]
    endpoint = "%s://%s" % (u.scheme, u.netloc)
    bucket = parts[0] if parts else ""
    prefix = "/".join(parts[1:]) + "/" if len(parts) > 1 else ""
    if bucket and not BUCKET_RE.match(bucket):
        raise ValueError("%r is not a valid bucket name" % bucket)
    return endpoint, bucket, prefix


def _seed_demo(mem: MemoryS3) -> None:
    mem.create_bucket("estate-terraform")
    mem.put_object("estate-terraform", "prod/terraform.tfstate", b'{"version": 4}')
    mem.put_object("estate-terraform", "dev/terraform.tfstate", b'{"version": 4}')
    mem.create_bucket("backups")
    mem.set_versioning("backups", True)
    mem.put_lifecycle(
        "backups",
        [
            {
                "id": "expire-old",
                "enabled": True,
                "prefix": "",
                "expire_days": 90,
                "noncurrent_days": 30,
                "abort_days": 7,
            }
        ],
    )
    mem.put_object("backups", "nextcloud/2026-12-12.tar.zst", b"x" * 2048)
    mem.create_key("terraform", ["estate-terraform"])


def _demo_down() -> list[dict[str, Any]]:
    raise S3Error(0, "Unreachable", "The storage did not answer (demo).")


def s3_client(
    container: Container,
    conn: dict[str, Any],
    *,
    memory: dict[str, MemoryS3] | None = None,
) -> Any:
    if container.config.backend == "fake":
        mem_store = _memory if memory is None else memory
        with _s3_lock:
            mem = mem_store.get(conn["id"])
            if mem is None:
                mem = mem_store[conn["id"]] = MemoryS3()
                if conn.get("demo"):
                    _seed_demo(mem)
                if conn.get("demo_down"):  # devtools/demo_places.py: a store that doesn't answer
                    mem.list_buckets = _demo_down  # type: ignore[method-assign]
            return mem
    return S3Client(
        conn["endpoint"],
        conn["access_key"],
        conn["secret_key"],
        conn.get("region") or "us-east-1",
        verify=conn.get("verify", True),
    )


def _open_s3(
    container: Container,
    conn: dict[str, Any],
    client_factory: ClientFactory | None = None,
) -> Any:
    if client_factory is not None:
        return client_factory(conn)
    return s3_client(container, conn)


def s3_err(e: BaseException) -> str:
    if isinstance(e, S3Error):
        if e.code == "Unreachable":
            return str(e)
        if e.code in ("InvalidAccessKeyId", "SignatureDoesNotMatch") or e.status == 403:
            return "The endpoint refused these keys (%s)." % (e.code or "access denied")
        return str(e)
    return str(e)


def s3_conn_view(
    container: Container,
    cid: str,
    *,
    client_factory: ClientFactory | None = None,
) -> dict[str, Any]:
    conn = get_s3_connection(container, cid)
    c = _open_s3(container, conn, client_factory)
    buckets: list[dict[str, Any]] = []
    keys: list[dict[str, Any]] = []
    error = ""
    keys_error = ""
    try:
        buckets = c.list_buckets()
        container.searchindex.remember("s3", cid, [b["name"] for b in buckets])
        for b in buckets:
            try:
                b["versioning"] = c.get_versioning(b["name"])
                b["rules"] = len(c.get_lifecycle(b["name"]))
            except S3Error:
                b["versioning"], b["rules"] = "", 0
    except S3Error as e:
        error = s3_err(e)
    if not error:
        try:
            keys = c.list_keys()
        except S3Error as e:
            keys_error = "This endpoint doesn't offer key management to these credentials (%s)." % (
                e.code or e.status
            )
    return {
        "conn": conn,
        "buckets": buckets,
        "keys": keys,
        "error": error,
        "keys_error": keys_error,
    }


def s3_bucket_view(
    container: Container,
    cid: str,
    bucket: str,
    *,
    tab: str = "files",
    prefix: str = "",
    token: str | None = None,
    include_usage: bool = False,
    client_factory: ClientFactory | None = None,
) -> dict[str, Any]:
    conn = get_s3_connection(container, cid)
    if tab not in ("files", "rules", "settings"):
        tab = "files"
    c = _open_s3(container, conn, client_factory)
    view: dict[str, Any] = {"conn": conn, "bucket": bucket, "tab": tab, "prefix": prefix, "error": ""}
    try:
        if tab == "files":
            view["listing"] = c.list_objects(bucket, prefix=prefix, token=token, max_keys=1000)
            crumbs: list[tuple[str, str]] = []
            acc = ""
            for part in [p for p in prefix.split("/") if p]:
                acc += part + "/"
                crumbs.append((part, acc))
            view["crumbs"] = crumbs
        elif tab == "rules":
            view["rules"] = c.get_lifecycle(bucket)
            view["versioning"] = c.get_versioning(bucket)
        else:
            view["versioning"] = c.get_versioning(bucket)
            if include_usage:
                view["usage"] = c.bucket_usage(bucket)
    except S3Error as e:
        view["error"] = s3_err(e)
    return view


def s3_open_object(
    container: Container,
    cid: str,
    bucket: str,
    key: str,
    *,
    client_factory: ClientFactory | None = None,
    start: int = 0,
    end: int | None = None,
) -> Any:
    """An object as a stream; bytes `start` to `end` (inclusive) when asked."""
    conn = get_s3_connection(container, cid)
    try:
        c = _open_s3(container, conn, client_factory)
        return (
            c.get_object(bucket, key, start, end) if start or end is not None else c.get_object(bucket, key)
        )
    except S3Error as e:
        raise CoreError("s3_error", "Could not download: %s" % s3_err(e), status=502) from e


def s3_upload_streams(
    ctx: OpContext,
    cid: str,
    bucket: str,
    prefix: str,
    files: list[tuple[str, Any, str]],
    *,
    new_only: bool = False,
    client_factory: ClientFactory | None = None,
) -> int:
    """`new_only`: a name that is already there is refused, never written over."""
    conn = get_s3_connection(ctx.container, cid)
    if not files:
        raise CoreError("no_files", "Choose one or more files to upload.", status=400)
    c = _open_s3(ctx.container, conn, client_factory)
    n = 0
    for filename, stream, mimetype in files:
        name = (filename or "").replace("\\", "/").lstrip("/")
        parts = [p for p in name.split("/") if p not in ("", ".")]
        if not parts or any(p == ".." for p in parts):
            raise CoreError("invalid_name", "That file name is not valid.", status=400)
        name = "/".join(parts)
        stream.seek(0, os.SEEK_END)
        size = stream.tell()
        stream.seek(0)
        try:
            if new_only:
                taken = CoreError("exists", "%s is already there, so nothing was changed." % name, status=409)
                try:
                    c.head_object(bucket, prefix + name)
                    raise taken
                except S3Error as e:
                    if e.status != 404:
                        raise
                if size <= 16 * 1024 * 1024:
                    # Conditional, so one made since that look is not replaced either.
                    kind = mimetype or "application/octet-stream"
                    data = stream.read()
                    try:
                        c.put_object(bucket, prefix + name, data, kind, if_none_match="*")
                    except S3Error as e:
                        if e.status == 412:
                            raise taken from e
                        if e.status != 501:  # a store without conditional writes: the look above counts
                            raise
                        c.put_object(bucket, prefix + name, data, kind)
                    n += 1
                    continue
            if size > 16 * 1024 * 1024 and hasattr(c, "create_multipart_upload"):
                upload_id = c.create_multipart_upload(
                    bucket, prefix + name, mimetype or "application/octet-stream"
                )
                done: list[tuple[int, str]] = []
                try:
                    part = 1
                    while True:
                        chunk = stream.read(8 * 1024 * 1024)
                        if not chunk:
                            break
                        done.append((part, c.upload_part(bucket, prefix + name, upload_id, part, chunk)))
                        part += 1
                    c.complete_multipart_upload(bucket, prefix + name, upload_id, done)
                except Exception:
                    with contextlib.suppress(S3Error, OSError):
                        c.abort_multipart_upload(bucket, prefix + name, upload_id)
                    raise
            else:
                c.put_object_stream(
                    bucket, prefix + name, stream, size, mimetype or "application/octet-stream"
                )
            n += 1
        except S3Error as e:
            raise CoreError(
                "s3_error", "Uploaded %d, then %s failed: %s" % (n, name, s3_err(e)), status=502
            ) from e
    ctx.log_action("s3_upload", bucket=bucket, files=n, conn=conn["name"])
    return n


# ------------------------------------------------------------------ operation types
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


@dataclass(frozen=True)
class S3ConnectInput:
    link: str
    access_key: str
    secret_key: str
    name: str = ""
    region: str = "us-east-1"
    insecure: bool = False
    client_factory: Any = None


@dataclass(frozen=True)
class S3ConnectResult:
    cid: str
    name: str
    endpoint: str
    bucket: str
    prefix: str


@dataclass(frozen=True)
class S3ConnIdInput:
    cid: str


@dataclass(frozen=True)
class S3ForgetResult:
    cid: str
    name: str


@dataclass(frozen=True)
class S3BucketCreateInput:
    cid: str
    name: str
    versioning: bool = False
    client_factory: Any = None


@dataclass(frozen=True)
class S3BucketResult:
    cid: str
    bucket: str


@dataclass(frozen=True)
class S3BucketDeleteInput:
    cid: str
    bucket: str
    confirm: str
    client_factory: Any = None


@dataclass(frozen=True)
class S3FolderCreateInput:
    cid: str
    bucket: str
    prefix: str
    name: str
    client_factory: Any = None


@dataclass(frozen=True)
class S3FolderResult:
    cid: str
    bucket: str
    prefix: str
    name: str


@dataclass(frozen=True)
class S3ObjectDeleteInput:
    cid: str
    bucket: str
    key: str
    client_factory: Any = None


@dataclass(frozen=True)
class S3ObjectDeleteResult:
    cid: str
    bucket: str
    key: str


@dataclass(frozen=True)
class S3VersioningInput:
    cid: str
    bucket: str
    enabled: bool
    client_factory: Any = None


@dataclass(frozen=True)
class S3VersioningResult:
    cid: str
    bucket: str
    enabled: bool


@dataclass(frozen=True)
class S3RuleSaveInput:
    cid: str
    bucket: str
    rule_id: str = ""
    prefix: str = ""
    expire_days: str = ""
    noncurrent_days: str = ""
    abort_days: str = ""
    client_factory: Any = None


@dataclass(frozen=True)
class S3RuleResult:
    cid: str
    bucket: str
    rule_id: str


@dataclass(frozen=True)
class S3RuleDeleteInput:
    cid: str
    bucket: str
    rule_id: str
    client_factory: Any = None


@dataclass(frozen=True)
class S3KeyCreateInput:
    cid: str
    name: str
    buckets: tuple[str, ...]
    read_only: bool = False
    client_factory: Any = None


@dataclass(frozen=True)
class S3KeyCreateResult:
    cid: str
    name: str
    buckets: tuple[str, ...]
    read_only: bool
    creds: dict[str, Any]


@dataclass(frozen=True)
class S3KeyRevokeInput:
    cid: str
    access_key: str
    confirm: str
    client_factory: Any = None


@dataclass(frozen=True)
class S3KeyRevokeResult:
    cid: str
    access_key: str


# ------------------------------------------------------------------ registered backup operations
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


# ------------------------------------------------------------------ registered S3 operations
def _parse_days(v: str | None) -> int:
    cleaned = (v or "").strip()
    if not cleaned:
        return 0
    if not cleaned.isdigit() or not 0 < int(cleaned) <= 36500:
        raise ValueError("Days must be a whole number between 1 and 36500.")
    return int(cleaned)


@operation(
    "s3.connect",
    mode="write",
    summary="Test and save an S3 endpoint connection.",
    input_type=S3ConnectInput,
    output_type=S3ConnectResult,
    errors=("invalid_link", "missing_credentials", "s3_error"),
)
def s3_connect(ctx: OpContext, inp: S3ConnectInput) -> S3ConnectResult:
    try:
        endpoint, bucket, prefix = parse_s3_link(inp.link)
    except ValueError as e:
        raise CoreError("invalid_link", str(e), status=400) from e
    ak = (inp.access_key or "").strip()
    sk = (inp.secret_key or "").strip()
    if not ak or not sk:
        raise CoreError(
            "missing_credentials", "Both the access key and the secret key are needed.", status=400
        )
    name = (inp.name or "").strip()[:60] or (urllib.parse.urlsplit(endpoint).hostname or "")
    conn = {
        "name": name,
        "endpoint": endpoint,
        "access_key": ak,
        "secret_key": sk,
        "region": (inp.region or "").strip() or "us-east-1",
        "verify": not inp.insecure,
    }
    cid = "c-" + secrets.token_hex(4)
    conn_test = dict(conn, id=cid)
    try:
        c = _open_s3(ctx.container, conn_test, inp.client_factory)
        if bucket:
            c.list_objects(bucket, prefix=prefix, max_keys=1)
        else:
            c.list_buckets()
    except (S3Error, ValueError) as e:
        ctx.log_action("s3_connect", result="error: %s" % s3_err(e), endpoint=endpoint)
        raise CoreError("s3_error", "Could not connect: %s" % s3_err(e), status=502) from e
    with _s3_lock:
        data = load_s3_connections(ctx.container)
        data[cid] = conn
        save_s3_connections(ctx.container, data)
    ctx.log_action("s3_connect", endpoint=endpoint, name=name)
    return S3ConnectResult(cid=cid, name=name, endpoint=endpoint, bucket=bucket, prefix=prefix)


@operation(
    "s3.forget",
    mode="write",
    summary="Remove a saved S3 connection from OpsDesk without changing the remote endpoint.",
    input_type=S3ConnIdInput,
    output_type=S3ForgetResult,
    errors=("not_found",),
)
def s3_forget(ctx: OpContext, inp: S3ConnIdInput) -> S3ForgetResult:
    conn = get_s3_connection(ctx.container, inp.cid)
    with _s3_lock:
        data = load_s3_connections(ctx.container)
        data.pop(inp.cid, None)
        save_s3_connections(ctx.container, data)
    _memory.pop(inp.cid, None)
    ctx.log_action("s3_forget", name=conn["name"])
    return S3ForgetResult(cid=inp.cid, name=str(conn["name"]))


@operation(
    "s3.bucket_create",
    mode="write",
    summary="Create a new S3 bucket on a saved connection.",
    input_type=S3BucketCreateInput,
    output_type=S3BucketResult,
    errors=("not_found", "invalid_bucket", "s3_error"),
)
def s3_bucket_create(ctx: OpContext, inp: S3BucketCreateInput) -> S3BucketResult:
    conn = get_s3_connection(ctx.container, inp.cid)
    name = (inp.name or "").strip().lower()
    if not BUCKET_RE.match(name) or ".." in name:
        raise CoreError(
            "invalid_bucket",
            "Bucket names are 3-63 lowercase letters, digits, dots or hyphens.",
            status=400,
        )
    try:
        c = _open_s3(ctx.container, conn, inp.client_factory)
        c.create_bucket(name)
        if inp.versioning:
            c.set_versioning(name, True)
    except S3Error as e:
        raise CoreError("s3_error", "Could not create %s: %s" % (name, s3_err(e)), status=502) from e
    ctx.log_action("s3_bucket_create", name=name, conn=conn["name"])
    return S3BucketResult(cid=inp.cid, bucket=name)


@operation(
    "s3.bucket_delete",
    mode="write",
    summary="Delete an empty S3 bucket after typed confirmation.",
    input_type=S3BucketDeleteInput,
    output_type=S3BucketResult,
    errors=("not_found", "confirmation_mismatch", "bucket_not_empty", "s3_error"),
)
def s3_bucket_delete(ctx: OpContext, inp: S3BucketDeleteInput) -> S3BucketResult:
    conn = get_s3_connection(ctx.container, inp.cid)
    if (inp.confirm or "") != inp.bucket:
        raise CoreError("confirmation_mismatch", "Type the bucket name exactly to delete it.", status=400)
    try:
        _open_s3(ctx.container, conn, inp.client_factory).delete_bucket(inp.bucket)
    except S3Error as e:
        if e.code == "BucketNotEmpty":
            raise CoreError(
                "bucket_not_empty",
                "%s still has files. Delete them first (or add an expiry rule)." % inp.bucket,
                status=409,
            ) from e
        raise CoreError("s3_error", "Could not delete %s: %s" % (inp.bucket, s3_err(e)), status=502) from e
    ctx.log_action("s3_bucket_delete", name=inp.bucket, conn=conn["name"])
    return S3BucketResult(cid=inp.cid, bucket=inp.bucket)


@operation(
    "s3.folder_create",
    mode="write",
    summary="Create a zero-byte folder marker object inside an S3 bucket.",
    input_type=S3FolderCreateInput,
    output_type=S3FolderResult,
    errors=("not_found", "invalid_name", "s3_error"),
)
def s3_folder_create(ctx: OpContext, inp: S3FolderCreateInput) -> S3FolderResult:
    conn = get_s3_connection(ctx.container, inp.cid)
    name = (inp.name or "").strip().strip("/")
    if not name or "/" in name:
        raise CoreError("invalid_name", "Give the folder a name without slashes.", status=400)
    new_prefix = inp.prefix + name + "/"
    try:
        _open_s3(ctx.container, conn, inp.client_factory).put_object(inp.bucket, new_prefix, b"")
    except S3Error as e:
        raise CoreError("s3_error", "Could not create the folder: %s" % s3_err(e), status=502) from e
    return S3FolderResult(cid=inp.cid, bucket=inp.bucket, prefix=new_prefix, name=name)


@operation(
    "s3.object_delete",
    mode="write",
    summary="Delete a single object from an S3 bucket.",
    input_type=S3ObjectDeleteInput,
    output_type=S3ObjectDeleteResult,
    errors=("not_found", "missing_key", "s3_error"),
)
def s3_object_delete(ctx: OpContext, inp: S3ObjectDeleteInput) -> S3ObjectDeleteResult:
    conn = get_s3_connection(ctx.container, inp.cid)
    if not inp.key:
        raise CoreError("missing_key", "Nothing to delete.", status=400)
    try:
        _open_s3(ctx.container, conn, inp.client_factory).delete_object(inp.bucket, inp.key)
    except S3Error as e:
        raise CoreError("s3_error", "Could not delete %s: %s" % (inp.key, s3_err(e)), status=502) from e
    ctx.log_action("s3_delete_object", bucket=inp.bucket, key=inp.key, conn=conn["name"])
    return S3ObjectDeleteResult(cid=inp.cid, bucket=inp.bucket, key=inp.key)


@operation(
    "s3.versioning_set",
    mode="write",
    summary="Enable or suspend object versioning for an S3 bucket.",
    input_type=S3VersioningInput,
    output_type=S3VersioningResult,
    errors=("not_found", "s3_error"),
)
def s3_versioning_set(ctx: OpContext, inp: S3VersioningInput) -> S3VersioningResult:
    conn = get_s3_connection(ctx.container, inp.cid)
    try:
        _open_s3(ctx.container, conn, inp.client_factory).set_versioning(inp.bucket, inp.enabled)
    except S3Error as e:
        raise CoreError("s3_error", "Could not change versioning: %s" % s3_err(e), status=502) from e
    ctx.log_action("s3_versioning", bucket=inp.bucket, enabled=inp.enabled, conn=conn["name"])
    return S3VersioningResult(cid=inp.cid, bucket=inp.bucket, enabled=inp.enabled)


@operation(
    "s3.rule_save",
    mode="write",
    summary="Add or replace an S3 bucket lifecycle rule.",
    input_type=S3RuleSaveInput,
    output_type=S3RuleResult,
    errors=("not_found", "invalid_rule", "s3_error"),
)
def s3_rule_save(ctx: OpContext, inp: S3RuleSaveInput) -> S3RuleResult:
    conn = get_s3_connection(ctx.container, inp.cid)
    try:
        rule_id = re.sub(r"[^A-Za-z0-9._-]", "-", (inp.rule_id or "").strip())[
            :64
        ] or "rule-" + secrets.token_hex(3)
        rule = {
            "id": rule_id,
            "enabled": True,
            "prefix": (inp.prefix or "").strip(),
            "expire_days": _parse_days(inp.expire_days),
            "noncurrent_days": _parse_days(inp.noncurrent_days),
            "abort_days": _parse_days(inp.abort_days),
        }
    except ValueError as e:
        raise CoreError("invalid_rule", str(e), status=400) from e
    if not (rule["expire_days"] or rule["noncurrent_days"] or rule["abort_days"]):
        raise CoreError("invalid_rule", "Set at least one of the day counts.", status=400)
    c = _open_s3(ctx.container, conn, inp.client_factory)
    try:
        rules = [r for r in c.get_lifecycle(inp.bucket) if r["id"] != rule_id] + [rule]
        c.put_lifecycle(inp.bucket, rules)
    except S3Error as e:
        raise CoreError("s3_error", "Could not save the rule: %s" % s3_err(e), status=502) from e
    ctx.log_action("s3_rule_add", bucket=inp.bucket, rule=rule_id, conn=conn["name"])
    return S3RuleResult(cid=inp.cid, bucket=inp.bucket, rule_id=rule_id)


@operation(
    "s3.rule_delete",
    mode="write",
    summary="Delete a lifecycle rule from an S3 bucket.",
    input_type=S3RuleDeleteInput,
    output_type=S3RuleResult,
    errors=("not_found", "s3_error"),
)
def s3_rule_delete(ctx: OpContext, inp: S3RuleDeleteInput) -> S3RuleResult:
    conn = get_s3_connection(ctx.container, inp.cid)
    c = _open_s3(ctx.container, conn, inp.client_factory)
    try:
        c.put_lifecycle(inp.bucket, [r for r in c.get_lifecycle(inp.bucket) if r["id"] != inp.rule_id])
    except S3Error as e:
        raise CoreError("s3_error", "Could not delete the rule: %s" % s3_err(e), status=502) from e
    ctx.log_action("s3_rule_delete", bucket=inp.bucket, rule=inp.rule_id, conn=conn["name"])
    return S3RuleResult(cid=inp.cid, bucket=inp.bucket, rule_id=inp.rule_id)


@operation(
    "s3.key_create",
    mode="write",
    summary="Create a scoped S3 access key limited to the chosen buckets.",
    input_type=S3KeyCreateInput,
    output_type=S3KeyCreateResult,
    errors=("not_found", "invalid_input", "s3_error"),
)
def s3_key_create(ctx: OpContext, inp: S3KeyCreateInput) -> S3KeyCreateResult:
    conn = get_s3_connection(ctx.container, inp.cid)
    name = re.sub(r"[^A-Za-z0-9._ -]", "", (inp.name or "").strip())[:32]
    buckets = tuple(b for b in inp.buckets if BUCKET_RE.match(b))
    if not name or not buckets:
        raise CoreError("invalid_input", "Give the key a name and pick at least one bucket.", status=400)
    try:
        creds: dict[str, Any] = _open_s3(ctx.container, conn, inp.client_factory).create_key(
            name, list(buckets), read_only=inp.read_only
        )
    except S3Error as e:
        raise CoreError("s3_error", "Could not create the key: %s" % s3_err(e), status=502) from e
    ctx.log_action(
        "s3_key_create",
        name=name,
        buckets=",".join(buckets),
        read_only=inp.read_only,
        conn=conn["name"],
    )
    return S3KeyCreateResult(
        cid=inp.cid,
        name=name,
        buckets=buckets,
        read_only=inp.read_only,
        creds=creds,
    )


@operation(
    "s3.key_revoke",
    mode="write",
    summary="Revoke an S3 access key after typed confirmation.",
    input_type=S3KeyRevokeInput,
    output_type=S3KeyRevokeResult,
    errors=("not_found", "confirmation_mismatch", "protected_key", "s3_error"),
)
def s3_key_revoke(ctx: OpContext, inp: S3KeyRevokeInput) -> S3KeyRevokeResult:
    conn = get_s3_connection(ctx.container, inp.cid)
    ak = inp.access_key or ""
    if (inp.confirm or "") != "revoke":
        raise CoreError("confirmation_mismatch", "Type revoke to confirm.", status=400)
    if ak == conn.get("access_key"):
        raise CoreError(
            "protected_key",
            "That is the key OpsDesk itself uses for this connection.",
            status=400,
        )
    try:
        _open_s3(ctx.container, conn, inp.client_factory).delete_key(ak)
    except S3Error as e:
        raise CoreError("s3_error", "Could not revoke the key: %s" % s3_err(e), status=502) from e
    ctx.log_action("s3_key_revoke", access_key=ak, conn=conn["name"])
    return S3KeyRevokeResult(cid=inp.cid, access_key=ak)
