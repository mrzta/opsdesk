"""What the file explorer (files_explorer) does inside S3: paste, rename, delete and measure, with
the store copying its own objects.

A selection is a tuple of items: an object key, or a folder prefix ending in "/". Nothing is removed
until every copy has worked, so a failed move leaves the originals where they were."""

import posixpath
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from opsdesk.core import backups as core_backups
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.s3_files import _check_bucket, _err
from opsdesk.s3client import S3Error

MAX_OBJECTS = 50000  # objects one action may touch
COPY_THREADS = 8
SHOWN = 50


def _item(key: str) -> str:
    if not key or key == "/" or any(c in key for c in "\x00\r\n"):
        raise CoreError("invalid_input", "Choose a file or folder first.", status=400)
    return key


def _items(items: tuple[str, ...]) -> list[str]:
    if not items:
        raise CoreError("invalid_input", "Choose a file or folder first.", status=400)
    return [_item(i) for i in items]


def _name(name: str) -> str:
    name = (name or "").strip()
    if not name or name in (".", "..") or any(c in name for c in "/\x00\r\n"):
        raise CoreError("invalid_name", "A name can't be empty or contain a slash.", status=400)
    return name


def where(store: str, folder: str) -> str:
    """Where a transfer goes from or to, as the tray says it: the store, then the folder."""
    return "%s: %s" % (store, folder) if folder.strip("/") else store


def split_item(item: str) -> tuple[str, str]:
    """("docs/2026/", "a.txt") for a file, ("docs/", "2026/") for a folder."""
    cut = item.rstrip("/").rfind("/") + 1
    return item[:cut], item[cut:]


def _numbered(path: str, suffix: str) -> str:
    """The same path with `suffix` before the extension (or before a folder's slash)."""
    parent, name = split_item(path)
    if name.endswith("/"):
        return "%s%s%s/" % (parent, name.rstrip("/"), suffix)
    stem, ext = posixpath.splitext(name)
    return "%s%s%s%s" % (parent, stem, suffix, ext)


def _walk(client: Any, bucket: str, item: str) -> list[tuple[str, int]]:
    """Every object of an item as (key, size); a file is just itself."""
    if not item.endswith("/"):
        return [(item, 0)]
    out: list[tuple[str, int]] = []
    token = None
    while True:
        page = client.list_objects(bucket, prefix=item, delimiter="", token=token, max_keys=1000)
        out.extend((str(o["key"]), int(o.get("size") or 0)) for o in page.get("objects") or [])
        if len(out) > MAX_OBJECTS:
            raise CoreError(
                "too_many", "%s holds more than %d files: do it in parts." % (item, MAX_OBJECTS), status=413
            )
        token = page.get("next") or ""
        if not token:
            return out


def _exists(client: Any, bucket: str, path: str) -> bool:
    if path.endswith("/"):
        page = client.list_objects(bucket, prefix=path, delimiter="", max_keys=1)
        return bool(page.get("objects"))
    try:
        client.head_object(bucket, path)
        return True
    except S3Error as e:
        if e.status == 404:
            return False
        raise


def _taken(client: Any, bucket: str, targets: list[str]) -> set[str]:
    """Which of these file keys are already there."""
    by_folder: dict[str, list[str]] = {}
    for t in targets:
        by_folder.setdefault(split_item(t)[0], []).append(t)
    taken: set[str] = set()
    for folder, keys in by_folder.items():
        if len(keys) <= 20:
            with ThreadPoolExecutor(COPY_THREADS) as pool:
                found = pool.map(lambda k: _exists(client, bucket, k), keys)
                taken.update(k for k, there in zip(keys, found, strict=True) if there)
            continue
        token = None
        there_now: set[str] = set()
        while True:
            page = client.list_objects(bucket, prefix=folder, delimiter="/", token=token, max_keys=1000)
            there_now.update(str(o["key"]) for o in page.get("objects") or [])
            token = page.get("next") or ""
            if not token:
                break
        taken.update(there_now.intersection(keys))
    return taken


def _free(client: Any, bucket: str, path: str, used: set[str], copy: bool = False) -> str:
    """A name nothing has yet: "a (2).txt", or "a - Copy.txt" for a copy beside its original."""
    for n in range(1, 1000):
        suffix = (" - Copy" if n == 1 else " - Copy (%d)" % n) if copy else " (%d)" % (n + 1)
        candidate = _numbered(path, suffix)
        if candidate not in used and not _exists(client, bucket, candidate):
            used.add(candidate)
            return candidate
    raise CoreError("exists", "Too many copies of %s are there already." % path, status=409)


def _copy_all(pairs: list[tuple[str, str]], one: Callable[[tuple[str, str]], None], threads: int) -> None:
    with ThreadPoolExecutor(threads) as pool:
        jobs = [pool.submit(one, p) for p in pairs]
        try:
            for j in jobs:
                j.result()
        except BaseException:
            for j in jobs:
                j.cancel()
            raise


@dataclass(frozen=True)
class S3PasteInput:
    cid: str
    bucket: str
    items: tuple[str, ...]
    dest_prefix: str
    dest_bucket: str = ""
    dest_cid: str = ""
    move: bool = False
    on_conflict: str = "ask"


@dataclass(frozen=True)
class S3PasteResult:
    done: bool
    files: int
    skipped: int
    conflicts: tuple[str, ...]
    conflict_count: int


def plan_paste(ctx: OpContext, inp: S3PasteInput) -> dict[str, Any] | S3PasteResult:
    """What a paste between buckets will do, for the transfer queue: every object with its size and new
    key. With `on_conflict` "ask", keys that are already there are returned instead, before anything
    changes; "replace", "skip" and "keep" (both) settle them."""
    c = ctx.container
    items = _items(inp.items)
    bucket, dest_bucket = _check_bucket(inp.bucket), _check_bucket(inp.dest_bucket or inp.bucket)
    dest = inp.dest_prefix or ""
    if dest and not dest.endswith("/"):
        dest += "/"
    if any(ch in dest for ch in "\x00\r\n"):
        raise CoreError("invalid_input", "That folder name can't be used.", status=400)
    dest_cid = inp.dest_cid or inp.cid
    conn = core_backups.get_s3_connection(c, inp.cid)
    dest_conn = conn if dest_cid == inp.cid else core_backups.get_s3_connection(c, dest_cid)
    same_bucket = dest_cid == inp.cid and dest_bucket == bucket
    src = core_backups._open_s3(c, conn)
    dst = src if dest_cid == inp.cid else core_backups._open_s3(c, dest_conn)
    used: set[str] = set()
    pairs: list[tuple[str, str, int]] = []
    for item in items:
        parent, name = split_item(item)
        if same_bucket and item.endswith("/") and dest.startswith(item):
            raise CoreError("invalid_input", "A folder can't be put inside itself.", status=400)
        target = dest + name
        if same_bucket and parent == dest:
            if inp.move:
                continue  # already there
            target = _free(dst, dest_bucket, target, used, copy=True)
        found = _walk(src, bucket, item)
        if not item.endswith("/"):
            found = [(item, int(src.head_object(bucket, item).get("content-length") or 0))]
        pairs.extend((key, target + key[len(item) :], n) for key, n in found)
    if len(pairs) > MAX_OBJECTS:
        raise CoreError("too_many", "That is more than %d files at once." % MAX_OBJECTS, status=413)

    taken = _taken(dst, dest_bucket, [d for _, d, _ in pairs if not d.endswith("/")])
    if taken and inp.on_conflict == "ask":
        return S3PasteResult(False, 0, 0, tuple(sorted(taken)[:SHOWN]), len(taken))
    skipped: list[str] = []
    if taken and inp.on_conflict == "skip":
        skipped = [s for s, d, _ in pairs if d in taken]
        pairs = [p for p in pairs if p[1] not in taken]
    elif taken and inp.on_conflict == "keep":
        used.update(d for _, d, _ in pairs)
        pairs = [(s, _free(dst, dest_bucket, d, used) if d in taken else d, n) for s, d, n in pairs]
    # Two chosen files with one name (from different folders) must not land on one key.
    used.update(d for _, d, _ in pairs)
    landed: set[str] = set()
    for i, (s, d, n) in enumerate(pairs):
        if d in landed and not d.endswith("/"):
            pairs[i] = (s, _free(dst, dest_bucket, d, used), n)
        landed.add(pairs[i][1])
    # A folder that still holds skipped files keeps its marker on a move.
    keep = [s for s, _, _ in pairs if s.endswith("/") and any(k.startswith(s) for k in skipped)]
    return {
        "items": items,
        "dest": dest,
        "label": where("%s/%s" % (dest_conn["name"], dest_bucket), dest),
        "src_label": where("%s/%s" % (conn["name"], bucket), split_item(items[0])[0]),
        "whole": [],
        "folders": [],
        "markers": [],
        "files": pairs,
        "src_folders": [],
        "keep": keep,
        "skipped": len(skipped),
        "links": 0,
    }


@dataclass(frozen=True)
class S3RenameInput:
    cid: str
    bucket: str
    item: str
    name: str


@dataclass(frozen=True)
class S3RenameResult:
    item: str
    files: int


def item_rename(ctx: OpContext, inp: S3RenameInput) -> S3RenameResult:
    c = ctx.container
    bucket, item, name = _check_bucket(inp.bucket), _item(inp.item), _name(inp.name)
    folder = item.endswith("/")
    target = split_item(item)[0] + name + ("/" if folder else "")
    if target == item:
        return S3RenameResult(item, 0)
    conn = core_backups.get_s3_connection(c, inp.cid)
    try:
        client = core_backups._open_s3(c, conn)
        bare = target.rstrip("/")
        if _exists(client, bucket, bare) or _exists(client, bucket, bare + "/"):
            raise CoreError("exists", "%s is already in this folder." % name, status=409)
        pairs = [(k, target + k[len(item) :]) for k, _ in _walk(client, bucket, item)]
        _copy_all(pairs, lambda p: client.copy_object(bucket, p[0], bucket, p[1]), COPY_THREADS)
        client.delete_objects(bucket, [s for s, _ in pairs])
    except S3Error as e:
        raise _err(e, "Could not rename it") from e
    ctx.log_action("s3_rename", bucket=bucket, item=item, to=target, files=len(pairs), conn=conn["name"])
    return S3RenameResult(target, len(pairs))


@dataclass(frozen=True)
class S3ItemsInput:
    cid: str
    bucket: str
    items: tuple[str, ...]


@dataclass(frozen=True)
class S3ItemsResult:
    files: int
    bytes: int


def items_delete(ctx: OpContext, inp: S3ItemsInput) -> S3ItemsResult:
    c = ctx.container
    bucket, items = _check_bucket(inp.bucket), _items(inp.items)
    conn = core_backups.get_s3_connection(c, inp.cid)
    try:
        client = core_backups._open_s3(c, conn)
        found = [o for item in items for o in _walk(client, bucket, item)]
        if found:
            client.delete_objects(bucket, [k for k, _ in found])
    except S3Error as e:
        raise _err(e, "Could not delete everything") from e
    files = sum(1 for k, _ in found if not k.endswith("/"))
    ctx.log_action(
        "s3_delete",
        bucket=bucket,
        items=", ".join(items[:5]) + (" and %d more" % (len(items) - 5) if len(items) > 5 else ""),
        files=files,
        conn=conn["name"],
    )
    return S3ItemsResult(files, sum(n for _, n in found))


def items_size(ctx: OpContext, inp: S3ItemsInput) -> S3ItemsResult:
    bucket, items = _check_bucket(inp.bucket), _items(inp.items)
    conn = core_backups.get_s3_connection(ctx.container, inp.cid)
    files = total = 0
    try:
        client = core_backups._open_s3(ctx.container, conn)
        for item in items:
            if not item.endswith("/"):
                try:
                    total += int(client.head_object(bucket, item).get("content-length") or 0)
                    files += 1
                except S3Error as e:
                    if e.status != 404:  # 404: just moved or deleted, so there is nothing to count
                        raise
                continue
            for key, size in _walk(client, bucket, item):
                files += not key.endswith("/")
                total += size
    except S3Error as e:
        raise _err(e, "Could not measure it") from e
    return S3ItemsResult(files, total)


@dataclass(frozen=True)
class S3TakenInput:
    cid: str
    bucket: str
    prefix: str
    names: tuple[str, ...]


@dataclass(frozen=True)
class S3TakenResult:
    taken: dict[str, str] = field(default_factory=dict)


def names_taken(ctx: OpContext, inp: S3TakenInput) -> S3TakenResult:
    """Asked before an upload; names may hold folders ("photos/a.jpg")."""
    bucket = _check_bucket(inp.bucket)
    paths = [inp.prefix + _item(n) for n in inp.names]
    conn = core_backups.get_s3_connection(ctx.container, inp.cid)
    try:
        client = core_backups._open_s3(ctx.container, conn)
        used = set(paths)
        return S3TakenResult(
            {
                p[len(inp.prefix) :]: _free(client, bucket, p, used)[len(inp.prefix) :]
                for p in sorted(_taken(client, bucket, paths))
            }
        )
    except S3Error as e:
        raise _err(e, "Could not check the folder") from e
