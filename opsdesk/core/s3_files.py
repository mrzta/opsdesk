"""Extra S3 file-management operations: metadata, copy/move, recursive folders, links and versions."""

from dataclasses import dataclass
from typing import Any

from opsdesk.core import backups as core_backups
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.s3client import S3Error

BUCKET_RE = core_backups.BUCKET_RE


def _check_bucket(name: str) -> str:
    name = (name or "").strip()
    if not BUCKET_RE.match(name):
        raise CoreError("invalid_bucket", "Invalid bucket name.", status=400)
    return name


def _check_key(key: str) -> str:
    key = (key or "").strip()
    if not key or "\x00" in key or "\n" in key or "\r" in key:
        raise CoreError("missing_key", "Choose a file first.", status=400)
    return key


def _err(e: S3Error, what: str) -> CoreError:
    return CoreError("s3_error", "%s: %s" % (what, core_backups.s3_err(e)), status=502)


def _all_keys(c: Any, bucket: str, prefix: str, limit: int = 50000) -> list[str]:
    out: list[str] = []
    token, seen = None, 0
    while True:
        page = c.list_objects(bucket, prefix=prefix, delimiter="", token=token, max_keys=1000)
        out.extend(str(o["key"]) for o in page.get("objects") or [] if o.get("key"))
        seen += len(page.get("objects") or [])
        token = page.get("next") or ""
        if not token or seen >= limit:
            return out


@dataclass(frozen=True)
class S3ObjectRefInput:
    cid: str
    bucket: str
    key: str


@dataclass(frozen=True)
class S3ObjectMetaResult:
    cid: str
    bucket: str
    key: str
    size: int
    content_type: str
    etag: str
    last_modified: str
    storage_class: str
    metadata: dict[str, str]


@operation(
    "s3.object_meta",
    mode="read",
    summary="Read one S3 object's size, type, ETag, modification time and custom metadata.",
    input_type=S3ObjectRefInput,
    output_type=S3ObjectMetaResult,
)
def object_meta(ctx: OpContext, inp: S3ObjectRefInput) -> S3ObjectMetaResult:
    bucket, key = _check_bucket(inp.bucket), _check_key(inp.key)
    conn = core_backups.get_s3_connection(ctx.container, inp.cid)
    try:
        headers = core_backups._open_s3(ctx.container, conn).head_object(bucket, key)
    except S3Error as e:
        raise _err(e, "Could not read the file details") from e
    try:
        size = int(headers.get("content-length") or 0)
    except ValueError:
        size = 0
    meta = {k[len("x-amz-meta-") :]: v for k, v in headers.items() if k.startswith("x-amz-meta-")}
    return S3ObjectMetaResult(
        cid=inp.cid,
        bucket=bucket,
        key=key,
        size=size,
        content_type=headers.get("content-type", "application/octet-stream"),
        etag=headers.get("etag", "").strip('"'),
        last_modified=headers.get("last-modified", ""),
        storage_class=headers.get("x-amz-storage-class", "STANDARD"),
        metadata=meta,
    )


@dataclass(frozen=True)
class S3CopyInput:
    cid: str
    bucket: str
    key: str
    dest_key: str
    dest_bucket: str = ""
    move: bool = False


@dataclass(frozen=True)
class S3CopyResult:
    cid: str
    bucket: str
    key: str
    dest_bucket: str
    dest_key: str
    moved: bool


@operation(
    "s3.object_copy",
    mode="write",
    summary="Copy one S3 object to another key or bucket.",
    input_type=S3CopyInput,
    output_type=S3CopyResult,
    errors=("not_found", "missing_key", "invalid_input", "s3_error"),
)
def object_copy(ctx: OpContext, inp: S3CopyInput) -> S3CopyResult:
    return _copy_or_move(ctx, inp, move=False)


@operation(
    "s3.object_move",
    mode="write",
    summary="Move or rename one S3 object to another key or bucket.",
    input_type=S3CopyInput,
    output_type=S3CopyResult,
    errors=("not_found", "missing_key", "invalid_input", "s3_error"),
)
def object_move(ctx: OpContext, inp: S3CopyInput) -> S3CopyResult:
    return _copy_or_move(ctx, inp, move=True)


def _copy_or_move(ctx: OpContext, inp: S3CopyInput, move: bool) -> S3CopyResult:
    c = ctx.container
    bucket, key = _check_bucket(inp.bucket), _check_key(inp.key)
    dest_bucket = _check_bucket(inp.dest_bucket or inp.bucket)
    dest_key = _check_key(inp.dest_key)
    if bucket == dest_bucket and key == dest_key:
        raise CoreError(
            "invalid_input", "The new location must be different from the current one.", status=400
        )
    conn = core_backups.get_s3_connection(c, inp.cid)
    try:
        client = core_backups._open_s3(c, conn)
        client.copy_object(bucket, key, dest_bucket, dest_key)
        if move:
            client.delete_object(bucket, key)
    except S3Error as e:
        raise _err(e, "Could not move the file" if move else "Could not copy the file") from e
    ctx.log_action(
        "s3_move" if move else "s3_copy",
        bucket=bucket,
        key=key,
        dest="%s/%s" % (dest_bucket, dest_key),
        conn=conn["name"],
    )
    return S3CopyResult(
        cid=inp.cid,
        bucket=bucket,
        key=key,
        dest_bucket=dest_bucket,
        dest_key=dest_key,
        moved=move,
    )


@dataclass(frozen=True)
class S3PresignInput:
    cid: str
    bucket: str
    key: str
    expires: str = "3600"


@dataclass(frozen=True)
class S3PresignResult:
    url: str
    expires: int


@operation(
    "s3.presign",
    mode="read",
    summary="Create a temporary signed download link for one S3 object.",
    input_type=S3PresignInput,
    output_type=S3PresignResult,
)
def presign(ctx: OpContext, inp: S3PresignInput) -> S3PresignResult:
    bucket, key = _check_bucket(inp.bucket), _check_key(inp.key)
    try:
        expires = int(inp.expires or 3600)
    except ValueError:
        expires = 3600
    if not 30 <= expires <= 604800:
        raise CoreError("invalid_input", "The link lifetime must be 30 seconds to 7 days.", status=400)
    conn = core_backups.get_s3_connection(ctx.container, inp.cid)
    client = core_backups._open_s3(ctx.container, conn)
    url = client.presigned_get(bucket, key, expires)
    ctx.log_action("s3_presign", bucket=bucket, key=key, expires=expires, conn=conn["name"])
    return S3PresignResult(url=url, expires=expires)


@dataclass(frozen=True)
class S3PrefixDeleteInput:
    cid: str
    bucket: str
    prefix: str
    confirm: str = ""


@dataclass(frozen=True)
class S3PrefixResult:
    cid: str
    bucket: str
    prefix: str
    dest_prefix: str
    keys: int


@operation(
    "s3.prefix_delete",
    mode="write",
    summary="Delete every object under an S3 folder prefix after typed confirmation.",
    input_type=S3PrefixDeleteInput,
    output_type=S3PrefixResult,
    errors=("not_found", "invalid_input", "confirmation_mismatch", "s3_error"),
)
def prefix_delete(ctx: OpContext, inp: S3PrefixDeleteInput) -> S3PrefixResult:
    c = ctx.container
    bucket, prefix = _check_bucket(inp.bucket), (inp.prefix or "").strip()
    if not prefix:
        raise CoreError("invalid_input", "Choose a folder to delete.", status=400)
    name = prefix.rstrip("/").rsplit("/", 1)[-1]
    if (inp.confirm or "") != name:
        raise CoreError("confirmation_mismatch", "Type the folder name to confirm.", status=400)
    conn = core_backups.get_s3_connection(c, inp.cid)
    try:
        client = core_backups._open_s3(c, conn)
        keys = _all_keys(client, bucket, prefix)
        if keys:
            client.delete_objects(bucket, keys)
    except S3Error as e:
        raise _err(e, "Could not delete the folder") from e
    ctx.log_action("s3_prefix_delete", bucket=bucket, prefix=prefix, files=len(keys), conn=conn["name"])
    return S3PrefixResult(cid=inp.cid, bucket=bucket, prefix=prefix, dest_prefix="", keys=len(keys))


@dataclass(frozen=True)
class S3PrefixMoveInput:
    cid: str
    bucket: str
    prefix: str
    dest_prefix: str
    dest_bucket: str = ""


@operation(
    "s3.prefix_move",
    mode="write",
    summary="Copy or rename an S3 folder prefix to another prefix or bucket.",
    input_type=S3PrefixMoveInput,
    output_type=S3PrefixResult,
    errors=("not_found", "invalid_input", "s3_error"),
)
def prefix_move(ctx: OpContext, inp: S3PrefixMoveInput) -> S3PrefixResult:
    c = ctx.container
    bucket = _check_bucket(inp.bucket)
    prefix = (inp.prefix or "").strip()
    dest_prefix = (inp.dest_prefix or "").strip()
    if not prefix or not dest_prefix:
        raise CoreError("invalid_input", "Give both the current and new folder paths.", status=400)
    if not prefix.endswith("/"):
        prefix += "/"
    if not dest_prefix.endswith("/"):
        dest_prefix += "/"
    if dest_prefix.startswith(prefix) or (dest_prefix == prefix and not inp.dest_bucket):
        raise CoreError("invalid_input", "The destination cannot be inside the source folder.", status=400)
    dest_bucket = _check_bucket(inp.dest_bucket or bucket)
    conn = core_backups.get_s3_connection(c, inp.cid)
    try:
        client = core_backups._open_s3(c, conn)
        keys = _all_keys(client, bucket, prefix)
        for key in keys:
            dest_key = dest_prefix + key[len(prefix) :]
            client.copy_object(bucket, key, dest_bucket, dest_key)
        if keys:
            client.delete_objects(bucket, keys)
    except S3Error as e:
        raise _err(e, "Could not move the folder") from e
    ctx.log_action(
        "s3_prefix_move",
        bucket=bucket,
        prefix=prefix,
        dest="%s/%s" % (dest_bucket, dest_prefix),
        files=len(keys),
        conn=conn["name"],
    )
    return S3PrefixResult(cid=inp.cid, bucket=bucket, prefix=prefix, dest_prefix=dest_prefix, keys=len(keys))


@dataclass(frozen=True)
class S3VersionsInput:
    cid: str
    bucket: str
    prefix: str = ""


@dataclass(frozen=True)
class S3VersionsResult:
    versions: list[dict[str, Any]]


@operation(
    "s3.versions",
    mode="read",
    summary="List stored object versions in an S3 bucket.",
    input_type=S3VersionsInput,
    output_type=S3VersionsResult,
)
def versions(ctx: OpContext, inp: S3VersionsInput) -> S3VersionsResult:
    bucket = _check_bucket(inp.bucket)
    conn = core_backups.get_s3_connection(ctx.container, inp.cid)
    try:
        rows = core_backups._open_s3(ctx.container, conn).list_object_versions(bucket, inp.prefix or "")
    except S3Error as e:
        raise _err(e, "Could not list versions") from e
    return S3VersionsResult(
        versions=[
            {
                "key": str(v.get("key") or ""),
                "version_id": str(v.get("version_id") or ""),
                "last_modified": str(v.get("last_modified") or ""),
                "size": int(v.get("size") or 0),
                "etag": str(v.get("etag") or ""),
                "is_latest": bool(v.get("is_latest")),
                "delete_marker": bool(v.get("delete_marker")),
            }
            for v in rows
        ]
    )


@dataclass(frozen=True)
class S3VersionDeleteInput:
    cid: str
    bucket: str
    key: str
    version_id: str
    confirm: str = ""


@dataclass(frozen=True)
class S3VersionDeleteResult:
    cid: str
    bucket: str
    key: str
    version_id: str


@operation(
    "s3.version_delete",
    mode="write",
    summary="Delete one stored S3 object version after confirmation.",
    input_type=S3VersionDeleteInput,
    output_type=S3VersionDeleteResult,
    errors=("not_found", "missing_key", "confirmation_mismatch", "s3_error"),
)
def version_delete(ctx: OpContext, inp: S3VersionDeleteInput) -> S3VersionDeleteResult:
    bucket, key = _check_bucket(inp.bucket), _check_key(inp.key)
    if (inp.confirm or "") != "delete":
        raise CoreError("confirmation_mismatch", "Type delete to confirm.", status=400)
    conn = core_backups.get_s3_connection(ctx.container, inp.cid)
    try:
        core_backups._open_s3(ctx.container, conn).delete_object_version(bucket, key, inp.version_id)
    except S3Error as e:
        raise _err(e, "Could not delete the version") from e
    ctx.log_action("s3_version_delete", bucket=bucket, key=key, version=inp.version_id, conn=conn["name"])
    return S3VersionDeleteResult(cid=inp.cid, bucket=bucket, key=key, version_id=inp.version_id)
