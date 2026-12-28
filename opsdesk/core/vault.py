"""Zero-knowledge KeePass vault storage (Flask-free).

The server never receives master passwords, keyfiles, derived keys, or decrypted entries.
It stores only opaque encrypted `.kdbx` blobs (either on disk under `<state>/vaults/` or in an
existing S3 connection via `opsdesk.core.backups`) with ETag optimistic locking and rolling local
encrypted backups."""

import contextlib
import datetime
import hashlib
import json
import logging
import os
import re
import secrets
import tempfile
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from opsdesk.container import Container
from opsdesk.core import backups as core_backups
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.passkeys import require_confirmed
from opsdesk.core.registry import operation
from opsdesk.s3client import S3Error

log = logging.getLogger(__name__)

VAULT_ID_RE = re.compile(r"^v-[0-9a-f]{8}$")
BACKUP_TS_RE = re.compile(r"^\d{8}T\d{6}Z$")
KDBX_MAGIC = b"\x03\xd9\xa2\x9a"
MAX_VAULT_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_BACKUPS = 10
MAX_DAILY_BACKUPS = 14
_lock = threading.Lock()
_blob_locks: dict[str, threading.Lock] = {}


def _blob_lock(vid: str) -> threading.Lock:
    with _lock:
        return _blob_locks.setdefault(vid, threading.Lock())


def _registry_path(container: Container) -> str:
    return container.config.path("vaults.json")


def _vaults_dir(container: Container) -> str:
    return container.config.path("vaults")


def _history_dir(container: Container) -> str:
    return os.path.join(_vaults_dir(container), ".history")


def _require_id(vid: str) -> str:
    vid = (vid or "").strip()
    if not VAULT_ID_RE.match(vid):
        raise CoreError("invalid_id", "Invalid vault ID.", status=404)
    return vid


def _require_ts(ts: str) -> str:
    ts = (ts or "").strip()
    if not BACKUP_TS_RE.match(ts):
        raise CoreError("invalid_id", "Invalid backup timestamp.", status=404)
    return ts


def _clean_name(name: str) -> str:
    name = " ".join((name or "").split()).strip()
    if not name:
        raise CoreError("invalid_input", "Enter a name for the vault.", status=400)
    return name[:80]


def _clean_s3_key(key: str) -> str:
    key = (key or "").strip().lstrip("/")
    if not key or ".." in key.split("/") or "\x00" in key:
        raise CoreError("invalid_input", "Enter a valid S3 object key (e.g. vault/main.kdbx).", status=400)
    if not key.lower().endswith(".kdbx"):
        raise CoreError("invalid_input", "The S3 object key must end with .kdbx.", status=400)
    return key


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _norm_etag(etag: str) -> str:
    return (etag or "").strip().strip('"').strip()


def validate_kdbx(data: bytes) -> None:
    if not data:
        raise CoreError("empty_file", "The vault file is empty.", status=400)
    if len(data) > MAX_VAULT_BYTES:
        raise CoreError(
            "too_large",
            "Vault files cannot be larger than %d MiB." % (MAX_VAULT_BYTES // 1048576),
            status=413,
        )
    if len(data) < 4 or data[:4] != KDBX_MAGIC:
        raise CoreError("invalid_kdbx", "That does not look like a KeePass (.kdbx) file.", status=400)


def load_registry(container: Container) -> dict[str, dict[str, Any]]:
    path = _registry_path(container)
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        raise CoreError(
            "corrupt_registry",
            "vaults.json is damaged and cannot be read. Move or repair it before making changes.",
            status=500,
        ) from e
    if not isinstance(data, dict):
        raise CoreError(
            "corrupt_registry",
            "vaults.json is damaged (expected an object). Move or repair it before making changes.",
            status=500,
        )
    return data


def save_registry(container: Container, data: dict[str, dict[str, Any]]) -> None:
    path = _registry_path(container)
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".vaults-")
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), 0o600)
            json.dump(data, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _local_path(container: Container, vid: str) -> str:
    return os.path.join(_vaults_dir(container), "%s.kdbx" % _require_id(vid))


def _atomic_write_bytes(path: str, data: bytes) -> None:
    d = os.path.dirname(path) or "."
    os.makedirs(d, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".kdbx-")
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _read_nofollow(path: str) -> bytes | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise CoreError("storage_error", "Could not read vault file: %s" % e, status=500) from e
    try:
        with os.fdopen(fd, "rb") as f:
            return f.read(MAX_VAULT_BYTES + 1)
    except OSError as e:
        raise CoreError("storage_error", "Could not read vault file: %s" % e, status=500) from e


def _list_backup_files(container: Container, vid: str) -> list[dict[str, Any]]:
    hdir = _history_dir(container)
    prefix = "%s-" % _require_id(vid)
    out: list[dict[str, Any]] = []
    try:
        names = os.listdir(hdir)
    except OSError:
        return []
    for name in names:
        if not (name.startswith(prefix) and name.endswith(".kdbx")):
            continue
        ts = name[len(prefix) : -5]
        if not BACKUP_TS_RE.match(ts):
            continue
        full = os.path.join(hdir, name)
        try:
            st = os.stat(full)
        except OSError:
            continue
        out.append({"ts": ts, "size": st.st_size, "mtime": int(st.st_mtime)})
    out.sort(key=lambda r: r["ts"], reverse=True)
    return out


def _write_backup(container: Container, vid: str, old_data: bytes) -> None:
    hdir = _history_dir(container)
    os.makedirs(hdir, mode=0o700, exist_ok=True)
    ts = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    path = os.path.join(hdir, "%s-%s.kdbx" % (vid, ts))
    if not os.path.exists(path):
        _atomic_write_bytes(path, old_data)
    backups = _list_backup_files(container, vid)
    # Keep the 10 most recent saves, plus the newest copy per day for the last 14 days.
    keep: set[str] = {b["ts"] for b in backups[:MAX_BACKUPS]}
    days_seen: set[str] = set()
    for b in backups:
        day = b["ts"][:8]
        if day not in days_seen and len(days_seen) < MAX_DAILY_BACKUPS:
            days_seen.add(day)
            keep.add(b["ts"])
    for extra in backups:
        if extra["ts"] not in keep:
            with contextlib.suppress(OSError):
                os.unlink(os.path.join(hdir, "%s-%s.kdbx" % (vid, extra["ts"])))


def get_entry(container: Container, vid: str) -> dict[str, Any]:
    vid = _require_id(vid)
    reg = load_registry(container)
    entry = reg.get(vid)
    if not entry:
        raise CoreError("not_found", "Vault not found.", status=404)
    return entry


def _s3_for(container: Container, cid: str) -> Any:
    return core_backups.s3_client(container, core_backups.get_s3_connection(container, cid))


def _create_bucket(ctx: OpContext, cid: str, bucket: str) -> None:
    """A new vault in a bucket that does not exist yet: make the bucket."""
    try:
        if bucket != bucket.lower():
            raise CoreError("invalid_bucket", "Bucket names are lowercase.", status=400)
        core_backups.s3_bucket_create(ctx, core_backups.S3BucketCreateInput(cid=cid, name=bucket))
    except CoreError as e:
        raise CoreError(
            "s3_error",
            "There is no bucket called %s, and OpsDesk could not create it. %s" % (bucket, e.message),
            status=502,
        ) from e


def get_blob(container: Container, vid: str) -> tuple[bytes | None, str, str]:
    """Return `(bytes | None, etag, filename)` for the encrypted `.kdbx` blob.
    `None` means the vault slot exists but has not been initialized with a `.kdbx` yet."""
    entry = get_entry(container, vid)
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "-", entry.get("name") or vid).strip(".-_")[:48] or vid
    filename = safe_name if safe_name.lower().endswith(".kdbx") else "%s.kdbx" % safe_name
    if entry.get("source") == "s3":
        cid = str(entry.get("s3_cid") or "")
        bucket = str(entry.get("s3_bucket") or "")
        key = str(entry.get("s3_key") or "")
        client = _s3_for(container, cid)
        try:
            head = client.head_object(bucket, key)
        except S3Error as e:
            if e.status == 404:
                return None, "none", filename
            raise CoreError("s3_error", core_backups.s3_err(e), status=502) from e
        etag = _norm_etag(head.get("etag") or "")
        try:
            body = client.get_object(bucket, key)
            try:
                data = body.read(MAX_VAULT_BYTES + 1)
            finally:
                body.close()
        except S3Error as e:
            raise CoreError("s3_error", core_backups.s3_err(e), status=502) from e
        if len(data) > MAX_VAULT_BYTES:
            raise CoreError("too_large", "Vault file on S3 is larger than 16 MiB.", status=413)
        return data, etag or _sha256(data), filename
    data = _read_nofollow(_local_path(container, vid))
    if data is None:
        return None, "none", filename
    return data, _sha256(data), filename


def put_blob(
    ctx: OpContext,
    vid: str,
    data: bytes,
    if_match: str = "",
    if_none_match: str = "",
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Atomically store an encrypted `.kdbx` blob with optimistic concurrency."""
    validate_kdbx(data)
    container = ctx.container
    req_tag = _norm_etag(if_match)
    create_only = if_none_match.strip() == "*"
    now = int(time.time())
    vid = _require_id(vid)
    with _lock:
        reg = load_registry(container)
        entry = reg.get(vid)
        if not entry:
            raise CoreError("not_found", "Vault not found.", status=404)
        entry_copy = dict(entry)
    with _blob_lock(vid):
        if entry_copy.get("source") == "s3":
            cid = str(entry_copy.get("s3_cid") or "")
            bucket = str(entry_copy.get("s3_bucket") or "")
            key = str(entry_copy.get("s3_key") or "")
            client = _s3_for(container, cid)
            exists = False
            cur_etag = ""
            try:
                head = client.head_object(bucket, key)
                exists = True
                cur_etag = _norm_etag(head.get("etag") or "")
            except S3Error as e:
                if e.status != 404:
                    raise CoreError("s3_error", core_backups.s3_err(e), status=502) from e
            if create_only and exists:
                raise CoreError(
                    "conflict",
                    "A vault already exists at this S3 location. Reload to open it.",
                    status=409,
                )
            if (
                not force
                and not create_only
                and exists
                and (not req_tag or (cur_etag and req_tag != cur_etag))
            ):
                raise CoreError(
                    "conflict",
                    "This vault changed on S3 since you opened it. Reload or merge before saving.",
                    status=409,
                )
            if exists:
                # Keep a local encrypted copy before overwriting S3; abort if we cannot.
                try:
                    old_body = client.get_object(bucket, key)
                    try:
                        old_data = old_body.read(MAX_VAULT_BYTES + 1)
                    finally:
                        old_body.close()
                except S3Error as e:
                    raise CoreError(
                        "s3_error",
                        "Could not back up the current S3 vault before saving: %s" % core_backups.s3_err(e),
                        status=502,
                    ) from e
                if not old_data or len(old_data) > MAX_VAULT_BYTES or old_data[:4] != KDBX_MAGIC:
                    raise CoreError(
                        "storage_error",
                        "Could not back up the current S3 vault before saving (invalid file).",
                        status=502,
                    )
                _write_backup(container, vid, old_data)

            def put() -> None:
                client.put_object(
                    bucket,
                    key,
                    data,
                    content_type="application/x-keepass2",
                    if_match=('"%s"' % cur_etag) if (not force and exists and cur_etag) else "",
                    if_none_match="*" if create_only else "",
                )

            try:
                try:
                    put()
                except S3Error as e:
                    if e.code != "NoSuchBucket" or not create_only:
                        raise
                    _create_bucket(ctx, cid, bucket)
                    put()
            except S3Error as e:
                if e.status == 412:
                    raise CoreError(
                        "conflict",
                        "This vault changed on S3 since you opened it. Reload or merge before saving.",
                        status=409,
                    ) from e
                raise CoreError("s3_error", core_backups.s3_err(e), status=502) from e
            try:
                new_head = client.head_object(bucket, key)
                new_etag = _norm_etag(new_head.get("etag") or "") or _sha256(data)
            except S3Error:
                new_etag = _sha256(data)
        else:
            path = _local_path(container, vid)
            old = _read_nofollow(path)
            if create_only and old is not None:
                raise CoreError(
                    "conflict",
                    "A vault already exists in this slot. Reload to open it.",
                    status=409,
                )
            if old is not None:
                cur_etag = _sha256(old)
                if not force and not create_only and (not req_tag or req_tag != cur_etag):
                    raise CoreError(
                        "conflict",
                        "This vault changed since you opened it. Merge or reload before saving.",
                        status=409,
                    )
                _write_backup(container, vid, old)
            _atomic_write_bytes(path, data)
            new_etag = _sha256(data)
        with _lock:
            reg = load_registry(container)
            cur_entry = reg.get(vid)
            if cur_entry is not None:
                cur_entry["updated_at"] = now
                save_registry(container, reg)
    ctx.log_action("vault.save", vid)
    return {"id": vid, "etag": new_etag, "size": len(data), "updated_at": now}


def get_backup(container: Container, vid: str, ts: str) -> tuple[bytes, str]:
    vid = _require_id(vid)
    ts = _require_ts(ts)
    get_entry(container, vid)
    path = os.path.join(_history_dir(container), "%s-%s.kdbx" % (vid, ts))
    data = _read_nofollow(path)
    if data is None:
        raise CoreError("not_found", "Backup not found.", status=404)
    return data, "%s-%s.kdbx" % (vid, ts)


def restore_backup(ctx: OpContext, vid: str, ts: str) -> dict[str, Any]:
    data, _ = get_backup(ctx.container, vid, ts)
    res = put_blob(ctx, vid, data, force=True)
    ctx.log_action("vault.restore", "%s:%s" % (vid, ts))
    return res


def _vault_summary(container: Container, vid: str, entry: dict[str, Any]) -> dict[str, Any]:
    source = str(entry.get("source") or "local")
    size: int | None = None
    etag = "none"
    initialized = False
    backup_count = 0
    error = ""
    if source == "s3":
        cid = str(entry.get("s3_cid") or "")
        bucket = str(entry.get("s3_bucket") or "")
        key = str(entry.get("s3_key") or "")
        try:
            client = _s3_for(container, cid)
            head = client.head_object(bucket, key)
            initialized = True
            size = int(head.get("content-length") or 0)
            etag = _norm_etag(head.get("etag") or "") or "unknown"
        except S3Error as e:
            if e.status != 404:
                error = core_backups.s3_err(e)
        except CoreError as e:
            error = e.message
    else:
        data = _read_nofollow(_local_path(container, vid))
        if data is not None:
            initialized = True
            size = len(data)
            etag = _sha256(data)
    backup_count = len(_list_backup_files(container, vid))
    return {
        "id": vid,
        "name": entry.get("name") or vid,
        "source": source,
        "s3_cid": entry.get("s3_cid") or "",
        "s3_bucket": entry.get("s3_bucket") or "",
        "s3_key": entry.get("s3_key") or "",
        "auto_lock_secs": int(entry.get("auto_lock_secs") or 300),
        "created_at": int(entry.get("created_at") or 0),
        "updated_at": int(entry.get("updated_at") or 0),
        "initialized": initialized,
        "size": size,
        "etag": etag,
        "backup_count": backup_count,
        "error": error,
    }


# ------------------------------------------------------------------ core operations
@dataclass(frozen=True)
class ListVaultsInput:
    pass


@dataclass(frozen=True)
class ListVaultsResult:
    vaults: list[dict[str, Any]] = field(default_factory=list)


@operation(
    "vault.list",
    mode="read",
    summary="List registered zero-knowledge KeePass vaults (metadata only)",
    input_type=ListVaultsInput,
    output_type=ListVaultsResult,
)
def vault_list(ctx: OpContext, inp: ListVaultsInput) -> ListVaultsResult:
    reg = load_registry(ctx.container)
    items = [
        _vault_summary(ctx.container, vid, entry) for vid, entry in reg.items() if VAULT_ID_RE.match(vid)
    ]
    items.sort(key=lambda r: (r["created_at"], r["name"].lower()))
    return ListVaultsResult(vaults=items)


@dataclass(frozen=True)
class CreateSlotInput:
    name: str
    source: str = "local"
    s3_cid: str = ""
    s3_bucket: str = ""
    s3_key: str = ""
    auto_lock_secs: int = 300


@dataclass(frozen=True)
class CreateSlotResult:
    vault: dict[str, Any]


@operation(
    "vault.create_slot",
    mode="write",
    summary="Register a new local or S3-backed KeePass vault slot",
    input_type=CreateSlotInput,
    output_type=CreateSlotResult,
    errors=("invalid_input", "not_found"),
)
def vault_create_slot(ctx: OpContext, inp: CreateSlotInput) -> CreateSlotResult:
    name = _clean_name(inp.name)
    source = (inp.source or "local").strip().lower()
    if source not in ("local", "s3"):
        raise CoreError("invalid_input", "Source must be 'local' or 's3'.", status=400)
    auto_lock = max(60, min(3600, int(inp.auto_lock_secs or 300)))
    s3_cid = ""
    s3_bucket = ""
    s3_key = ""
    if source == "s3":
        s3_cid = (inp.s3_cid or "").strip()
        s3_bucket = (inp.s3_bucket or "").strip()
        s3_key = _clean_s3_key(inp.s3_key)
        if not s3_cid or not s3_bucket:
            raise CoreError("invalid_input", "Choose an S3 connection and bucket.", status=400)
        core_backups.get_s3_connection(ctx.container, s3_cid)
    vid = "v-" + secrets.token_hex(4)
    now = int(time.time())
    entry: dict[str, Any] = {
        "name": name,
        "source": source,
        "auto_lock_secs": auto_lock,
        "created_at": now,
        "updated_at": 0,
    }
    if source == "s3":
        entry.update({"s3_cid": s3_cid, "s3_bucket": s3_bucket, "s3_key": s3_key})
    with _lock:
        reg = load_registry(ctx.container)
        reg[vid] = entry
        save_registry(ctx.container, reg)
    ctx.log_action("vault.create", vid)
    return CreateSlotResult(vault=_vault_summary(ctx.container, vid, entry))


@dataclass(frozen=True)
class DeleteVaultInput:
    id: str
    delete_file: bool = False
    confirm: bool = False


@dataclass(frozen=True)
class DeleteVaultResult:
    deleted: str


@operation(
    "vault.delete",
    mode="write",
    summary="Remove a vault registration (and optionally its local .kdbx and backups)",
    input_type=DeleteVaultInput,
    output_type=DeleteVaultResult,
    errors=("invalid_id", "confirm_required", "not_found"),
)
def vault_delete(ctx: OpContext, inp: DeleteVaultInput) -> DeleteVaultResult:
    vid = _require_id(inp.id)
    if not inp.confirm:
        raise CoreError("confirm_required", "Confirm before removing this vault.", status=400)
    require_confirmed(ctx, renew=True)
    with _lock:
        reg = load_registry(ctx.container)
        entry = reg.pop(vid, None)
        if entry is None:
            raise CoreError("not_found", "Vault not found.", status=404)
        save_registry(ctx.container, reg)
    if inp.delete_file:
        if entry.get("source") != "s3":
            with contextlib.suppress(OSError):
                os.unlink(_local_path(ctx.container, vid))
        hdir = _history_dir(ctx.container)
        for b in _list_backup_files(ctx.container, vid):
            with contextlib.suppress(OSError):
                os.unlink(os.path.join(hdir, "%s-%s.kdbx" % (vid, b["ts"])))
    ctx.log_action("vault.delete", vid)
    return DeleteVaultResult(deleted=vid)


@dataclass(frozen=True)
class VaultBackupsInput:
    id: str


@dataclass(frozen=True)
class VaultBackupsResult:
    id: str
    backups: list[dict[str, Any]] = field(default_factory=list)


@operation(
    "vault.backups",
    mode="read",
    summary="List encrypted .kdbx backup revisions for a vault",
    input_type=VaultBackupsInput,
    output_type=VaultBackupsResult,
)
def vault_backups(ctx: OpContext, inp: VaultBackupsInput) -> VaultBackupsResult:
    vid = _require_id(inp.id)
    get_entry(ctx.container, vid)
    return VaultBackupsResult(id=vid, backups=_list_backup_files(ctx.container, vid))
