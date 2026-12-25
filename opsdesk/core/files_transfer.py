"""Files across stores: copy or move a file between S3 and SFTP, and search by name (Flask-free).

A copy runs in the transfer queue (core/transfers.py), streamed from one store to the other: no size
limit, nothing held in memory or on this server's disk on the way.
"""

import os
import posixpath
import re
from dataclasses import dataclass
from typing import Any

from opsdesk.core import backups as core_backups
from opsdesk.core import local_files as core_local
from opsdesk.core import sftp as core_sftp
from opsdesk.core import transfers
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.s3client import S3Error
from opsdesk.sftpclient import SFTPError

KINDS = ("s3", "sftp", "local", "app")
SEARCH_LIMIT = 200
SEARCH_SCAN_LIMIT = 50000  # entries looked at before the search stops and says it is partial
SEARCH_DEPTH = 8


@dataclass(frozen=True)
class FileRef:
    kind: str  # "s3" or "sftp"
    cid: str
    path: str  # S3: the object key; SFTP: the file path
    bucket: str = ""  # S3 only


def _ref(kind: str, cid: str, bucket: str, path: str, what: str) -> FileRef:
    if kind not in KINDS:
        raise CoreError("invalid_input", "%s must be a local, S3, SFTP or PC location." % what, status=400)
    path = (path or "").strip()
    if not path or "\x00" in path or "\n" in path or "\r" in path:
        raise CoreError("missing_key", "Choose the %s file." % what.lower(), status=400)
    if kind == "s3":
        bucket = (bucket or "").strip()
        if not core_backups.BUCKET_RE.match(bucket):
            raise CoreError("invalid_bucket", "Invalid bucket name.", status=400)
        path = path.lstrip("/")
        if not path:
            raise CoreError("missing_key", "Choose the %s file." % what.lower(), status=400)
    elif kind == "sftp" and ".." in path.split("/"):
        raise CoreError("invalid_input", "That path is not valid.", status=400)
    elif kind == "local" and not path.strip("/"):
        raise CoreError("missing_key", "Choose the %s file." % what.lower(), status=400)
    elif kind == "app":
        path = path.replace("\\", "/")
        if not re.match(r"^[A-Za-z]:(/|$)", path) or ".." in path.split("/"):
            raise CoreError("invalid_input", "A Windows path starts with a drive.", status=400)
        from opsdesk.core.files_explorer import _clean

        path = _clean(path)
        if len(path) == 2:
            path += "/"
        path = path[:2].upper() + path[2:]
    return FileRef(kind=kind, cid=cid, path=path, bucket=bucket if kind == "s3" else "")


def _app_store(ctx: OpContext, cid: str) -> Any:
    from opsdesk.core import files_explorer as fx

    host, device = fx._resolve_app(ctx.container, cid)
    return fx.AppStore(ctx.container, host, device)


def _s3_err(e: S3Error, what: str) -> CoreError:
    return CoreError("s3_error", "%s: %s" % (what, core_backups.s3_err(e)), status=502)


def _s3_client(ctx: OpContext, cid: str) -> tuple[Any, dict[str, Any]]:
    conn = core_backups.get_s3_connection(ctx.container, cid)
    return core_backups._open_s3(ctx.container, conn), conn


def _exists(ctx: OpContext, ref: FileRef) -> bool:
    if ref.kind == "s3":
        client, _ = _s3_client(ctx, ref.cid)
        try:
            client.head_object(ref.bucket, ref.path)
            return True
        except S3Error as e:
            if e.status == 404:
                return False
            raise _s3_err(e, "Could not check the destination") from e
    if ref.kind == "local":
        return os.path.lexists(core_local.resolve(ctx.container, ref.path, must_exist=False)[1])
    if ref.kind == "app":
        return _app_store(ctx, ref.cid).look(ref.path) is not None
    conn = core_sftp.get_sftp_connection(ctx.container, ref.cid)
    with core_sftp._session(ctx.container, conn) as client:
        try:
            client.stat(core_sftp._full_path(conn, ref.path))
            return True
        except SFTPError:
            return False


def _size(ctx: OpContext, ref: FileRef) -> int:
    """The source file's size; refuses a folder."""
    if ref.kind == "s3":
        client, _ = _s3_client(ctx, ref.cid)
        try:
            return int(client.head_object(ref.bucket, ref.path).get("content-length") or 0)
        except S3Error as e:
            if e.status == 404:
                raise CoreError("not_found", "%s is not there." % ref.path, status=404) from e
            raise _s3_err(e, "Could not read the source file") from e
    if ref.kind == "local":
        _, full = core_local.resolve(ctx.container, ref.path)
        if not os.path.isfile(full):
            raise CoreError("invalid_input", "Only files can be copied or moved.", status=400)
        return os.path.getsize(full)
    if ref.kind == "app":
        store = _app_store(ctx, ref.cid)
        entry = store.look(ref.path)
        if entry is None:
            raise CoreError("not_found", "%s is not there." % ref.path, status=404)
        if entry.get("kind") != "file":
            raise CoreError("invalid_input", "Only files can be copied or moved.", status=400)
        return int(entry.get("size") or 0)
    conn = core_sftp.get_sftp_connection(ctx.container, ref.cid)
    with core_sftp._session(ctx.container, conn) as client:
        try:
            entry = client.stat(core_sftp._full_path(conn, ref.path), follow=True)
        except SFTPError as e:
            raise CoreError("not_found", "%s is not there." % ref.path, status=404) from e
    if entry.get("kind") != "file":
        raise CoreError("invalid_input", "Only files can be copied or moved.", status=400)
    return int(entry.get("size") or 0)


@dataclass(frozen=True)
class TransferInput:
    src_kind: str
    src_cid: str
    src_path: str
    dst_kind: str
    dst_cid: str
    dst_path: str
    src_bucket: str = ""
    dst_bucket: str = ""
    move: bool = False
    overwrite: bool = False


@dataclass(frozen=True)
class TransferResult:
    bytes: int
    moved: bool
    dst_kind: str
    dst_cid: str
    dst_bucket: str
    dst_path: str
    note: str = ""  # what of a replaced file's owner or permissions could not be kept


@operation(
    "files.transfer",
    mode="write",
    summary="Copy or move one file between any two S3 or SFTP locations (not folders).",
    input_type=TransferInput,
    output_type=TransferResult,
    errors=(
        "not_found",
        "invalid_input",
        "missing_key",
        "invalid_bucket",
        "exists",
        "transfer_failed",
        "s3_error",
        "sftp_error",
        "host_key_changed",
        "two_factor_required",
    ),
)
def transfer(ctx: OpContext, inp: TransferInput) -> TransferResult:
    src = _ref(inp.src_kind, inp.src_cid, inp.src_bucket, inp.src_path, "Source")
    dst = _ref(inp.dst_kind, inp.dst_cid, inp.dst_bucket, inp.dst_path, "Destination")
    if (src.kind, src.cid, src.bucket, src.path) == (dst.kind, dst.cid, dst.bucket, dst.path):
        raise CoreError(
            "invalid_input", "The new location must be different from the current one.", status=400
        )
    if not inp.overwrite and _exists(ctx, dst):
        raise CoreError(
            "exists",
            "%s already exists there. Choose another name or allow overwrite." % dst.path,
            status=409,
        )
    size = _size(ctx, src)
    # The transfer queue does the work: straight from one store to the other, any size, under a
    # `.part` name until its size is checked; the source of a move is deleted only then.
    dest_parent = posixpath.dirname(dst.path.rstrip("/"))
    plan = {
        "items": [src.path],
        "dest": dest_parent,
        "label": "%s:%s" % (dst.kind, dst.path),
        "src_label": "%s:%s" % (src.kind, src.path),
        "whole": [],
        "folders": [],
        "markers": [],
        "files": [[src.path, dst.path, size]],
        "src_folders": [],
        "keep": [],
        "skipped": 0,
        "links": 0,
        "verb": "move" if inp.move else "copy",
        "src": {"kind": src.kind, "cid": src.cid, "bucket": src.bucket},
        "dst": {"kind": dst.kind, "cid": dst.cid, "bucket": dst.bucket},
        "conflicts": "replace" if inp.overwrite else "",
    }
    q = transfers.queue(ctx.container)
    tid = q.add(ctx, plan)["id"]
    rec = q.wait(tid)
    if rec["state"] != "done":
        raise CoreError("transfer_failed", rec["error"] or "The transfer stopped.", status=502)
    return TransferResult(
        bytes=size,
        moved=bool(inp.move),
        dst_kind=dst.kind,
        dst_cid=dst.cid,
        dst_bucket=dst.bucket,
        dst_path=dst.path,
        note=str(rec.get("note") or ""),
    )


@dataclass(frozen=True)
class SearchInput:
    kind: str
    cid: str
    query: str
    bucket: str = ""
    path: str = ""  # S3: key prefix; SFTP: folder to search under
    limit: int = SEARCH_LIMIT


@dataclass(frozen=True)
class SearchResult:
    query: str
    hits: list[dict[str, Any]]
    partial: bool  # stopped at the result or scan limit
    scanned: int


def _matches(name: str, needle: str) -> bool:
    return needle in name.lower()


def _search_s3(ctx: OpContext, inp: SearchInput, needle: str, limit: int) -> SearchResult:
    bucket = (inp.bucket or "").strip()
    if not core_backups.BUCKET_RE.match(bucket):
        raise CoreError("invalid_bucket", "Invalid bucket name.", status=400)
    client, _ = _s3_client(ctx, inp.cid)
    prefix = (inp.path or "").lstrip("/")
    hits: list[dict[str, Any]] = []
    scanned, token, partial = 0, None, False
    try:
        while True:
            page = client.list_objects(bucket, prefix=prefix, delimiter="", token=token, max_keys=1000)
            for o in page.get("objects") or []:
                scanned += 1
                key = str(o.get("key") or "")
                if key and _matches(posixpath.basename(key.rstrip("/")) or key, needle):
                    hits.append(
                        {
                            "kind": "file",
                            "name": posixpath.basename(key),
                            "path": key,
                            "size": int(o.get("size") or 0),
                            "modified": str(o.get("modified") or ""),
                        }
                    )
                    if len(hits) >= limit:
                        return SearchResult(inp.query, hits, True, scanned)
            token = page.get("next") or ""
            if not token:
                break
            if scanned >= SEARCH_SCAN_LIMIT:
                partial = True
                break
    except S3Error as e:
        raise _s3_err(e, "Could not search") from e
    return SearchResult(inp.query, hits, partial, scanned)


def _search_local(ctx: OpContext, inp: SearchInput, needle: str, limit: int) -> SearchResult:
    root, start = core_local.resolve(ctx.container, inp.path)
    hits: list[dict[str, Any]] = []
    scanned = 0
    for folder, dirs, names in os.walk(start):  # links are not followed, so nothing outside the root
        if folder[len(start) :].count(os.sep) >= SEARCH_DEPTH:
            dirs[:] = []
        for name in dirs + names:
            scanned += 1
            if _matches(name, needle):
                hits.append(core_local.entry(root, folder, name))
                if len(hits) >= limit:
                    return SearchResult(inp.query, hits, True, scanned)
            if scanned >= SEARCH_SCAN_LIMIT:
                return SearchResult(inp.query, hits, True, scanned)
    return SearchResult(inp.query, hits, False, scanned)


def _search_sftp(ctx: OpContext, inp: SearchInput, needle: str, limit: int) -> SearchResult:
    conn = core_sftp.get_sftp_connection(ctx.container, inp.cid)
    start = core_sftp._full_path(conn, inp.path)
    hits: list[dict[str, Any]] = []
    scanned, partial = 0, False
    with core_sftp._session(ctx.container, conn) as client:
        queue = [(start, 0)]
        try:
            while queue:
                folder, depth = queue.pop(0)
                for e in client.listdir(folder):
                    scanned += 1
                    if _matches(str(e.get("name") or ""), needle):
                        hits.append(
                            {
                                "kind": "dir" if e.get("kind") == "dir" else "file",
                                "name": e["name"],
                                "path": e["path"],
                                "size": int(e.get("size") or 0),
                                "modified": int(e.get("modified") or 0),
                            }
                        )
                        if len(hits) >= limit:
                            return SearchResult(inp.query, hits, True, scanned)
                    if e.get("kind") == "dir" and depth < SEARCH_DEPTH:
                        queue.append((str(e["path"]), depth + 1))
                    if scanned >= SEARCH_SCAN_LIMIT:
                        return SearchResult(inp.query, hits, True, scanned)
        except SFTPError as e:
            raise core_sftp._err(e, "Could not search") from e
    return SearchResult(inp.query, hits, partial, scanned)


def _search_app(ctx: OpContext, inp: SearchInput, needle: str, limit: int) -> SearchResult:
    store = _app_store(ctx, inp.cid)
    start = store.clean(inp.path) if inp.path else ""
    hits: list[dict[str, Any]] = []
    scanned, partial = 0, False
    todo = [(start, 0)]
    while todo:
        folder, depth = todo.pop(0)
        try:
            entries = store.ls(folder)
        except CoreError as e:
            if folder == start and e.code == "not_found":
                raise CoreError("not_found", "%s is not there." % (start or "That folder"), status=404) from e
            if folder == start:
                raise
            continue
        for item in entries:
            scanned += 1
            base = folder if not folder or folder.endswith("/") else folder + "/"
            path = base + item["name"]
            if item["kind"] == "dir":
                path += "/"
            if _matches(str(item["name"]), needle):
                hits.append(
                    {
                        "kind": "dir" if item["kind"] == "dir" else "file",
                        "name": item["name"],
                        "path": path,
                        "size": int(item.get("size") or 0),
                        "modified": int(item.get("modified") or 0),
                    }
                )
                if len(hits) >= limit:
                    return SearchResult(inp.query, hits, True, scanned)
            if item["kind"] == "dir" and depth < SEARCH_DEPTH:
                todo.append((path, depth + 1))
            if scanned >= SEARCH_SCAN_LIMIT:
                return SearchResult(inp.query, hits, True, scanned)
    return SearchResult(inp.query, hits, partial, scanned)


@operation(
    "files.search",
    mode="read",
    summary="Find files and folders by name under an S3 prefix or SFTP folder (bounded scan).",
    input_type=SearchInput,
    output_type=SearchResult,
    errors=(
        "not_found",
        "invalid_input",
        "invalid_bucket",
        "s3_error",
        "sftp_error",
        "host_key_changed",
        "two_factor_required",
    ),
)
def search(ctx: OpContext, inp: SearchInput) -> SearchResult:
    needle = (inp.query or "").strip().lower()
    if len(needle) < 2:
        raise CoreError("invalid_input", "Type at least two characters to search.", status=400)
    if inp.kind not in KINDS:
        raise CoreError("invalid_input", "Search a local, S3, SFTP or PC location.", status=400)
    limit = max(1, min(int(inp.limit or SEARCH_LIMIT), SEARCH_LIMIT))
    if inp.kind == "s3":
        return _search_s3(ctx, inp, needle, limit)
    if inp.kind == "local":
        return _search_local(ctx, inp, needle, limit)
    if inp.kind == "app":
        return _search_app(ctx, inp, needle, limit)
    return _search_sftp(ctx, inp, needle, limit)
