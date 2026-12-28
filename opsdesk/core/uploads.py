"""Uploads in pieces, each written straight to where the file goes (Flask-free).

`files.upload_start` opens a session for one file; the browser then sends it in pieces of PIECE bytes
(`POST /api/v1/files/upload/<id>?offset=N`), one after the other. On this server and on SFTP each piece
is written at its offset into a `.part` file beside the target, through a writer kept open between
pieces, so a big file streams as one pipelined write; to S3 each piece is a multipart part (a file of
one piece is one PUT). A piece is only acknowledged once it is stored, so the bar means "stored". A
failed piece is sent again alone; after a dropped connection or a restart `files.upload_status` says
where to carry on. `files.upload_finish` checks the size and gives the file its name.

Sessions are kept in `uploads/` in the state directory and forgotten (with their half-written file)
after KEEP seconds without a piece.
"""

import contextlib
import json
import logging
import mimetypes
import os
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

from opsdesk.core import files_explorer as fx
from opsdesk.core import spool as core_spool
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.core.s3_explorer import split_item
from opsdesk.s3client import S3Error

log = logging.getLogger(__name__)

PIECE = 8 * 1024 * 1024
CHUNK = 256 * 1024
MAX_PARTS = 10000  # S3: so the largest upload is PIECE * MAX_PARTS (80 GB); others have no limit
IDLE = 60.0  # seconds a writer stays open waiting for the next piece
TURN = 60.0  # seconds a piece waits for the one before it
KEEP = 2 * 86400  # seconds an unfinished session is kept

_lock = threading.RLock()
_open: dict[str, _Open] = {}  # session id -> its open destination
_done: dict[str, UploadResult] = {}  # the last finished ones, for a finish whose answer was lost
_reaper: threading.Thread | None = None
_conns: dict[str, list[Any]] = {}  # SFTP connection -> [signed-in client, last used]


def _sftp_store(ctx: OpContext, cid: str) -> Any:
    """A store on its own SFTP channel of a connection shared by uploads to that server: a small file
    then costs a channel (one round trip), not a sign-in."""
    from opsdesk.core import sftp as core_sftp

    conn = core_sftp.get_sftp_connection(ctx.container, cid)
    key = "%s:%s" % (cid, conn.get("fingerprint") or "")
    for _ in range(2):
        with _lock:
            shared = _conns.get(key)
            if shared is not None:
                shared[1] = time.monotonic()
        if shared is not None and not shared[0].alive():
            with _lock:
                if _conns.get(key) is shared:
                    _conns.pop(key, None)
            with contextlib.suppress(Exception):
                shared[0].close()
            shared = None
        if shared is None:
            client = core_sftp._client_from_conn(ctx.container, conn)
            try:
                client.connect(expected_fingerprint=str(conn.get("fingerprint") or ""))
            except Exception as e:  # noqa: BLE001
                raise core_sftp._err(e) from e
            with _lock:
                shared = _conns.setdefault(key, [client, time.monotonic()])
                shared[1] = time.monotonic()
            if shared[0] is not client:
                client.close()  # another upload signed in at the same time
        try:
            return fx.SftpStore(conn, shared[0].channel())
        except Exception as e:  # noqa: BLE001 - a connection that died: sign in again, once
            with _lock:
                if _conns.get(key) is shared:
                    _conns.pop(key, None)
            with contextlib.suppress(Exception):
                shared[0].close()
            last = e
    raise core_sftp._err(last, "Could not reach the SFTP server")


class _Open:
    """A session's record, store and writer, kept between pieces so a big file is one stream."""

    def __init__(self, ctx: OpContext, rec: dict[str, Any]):
        self.ctx, self.rec = ctx, rec
        self.stack = contextlib.ExitStack()
        self.store: Any = None
        try:
            if rec["kind"] == "sftp":
                self.store = _sftp_store(ctx, rec["cid"])
                self.stack.callback(self.store.client.close)  # its channel; the connection stays
            else:
                self.store = self.stack.enter_context(fx._store(ctx, rec["kind"], rec["cid"], rec["bucket"]))
            if rec["kind"] == "s3" or "tmp" not in rec:  # S3, or being started
                self.have = int(rec.get("have") or 0)
            else:
                self.have = int(self.store.size(rec["tmp"]) or 0)
        except BaseException:
            self.stack.close()
            raise
        self.writer: Any = None
        self.closed = False
        self.used = time.monotonic()
        self.turn = threading.Condition()
        self.coming: list[int] = []  # offsets of pieces being received

    def close(self) -> None:
        self.closed = True
        if self.writer is not None:
            with contextlib.suppress(Exception):
                self.writer.close()
            self.writer = None
        with contextlib.suppress(Exception):
            self.stack.close()


def _dir(ctx: OpContext) -> str:
    return ctx.container.config.path("uploads")


def _path(ctx: OpContext, sid: str) -> str:
    if not sid or not all(c in "0123456789abcdef-" for c in sid):
        raise CoreError("not_found", "That upload is not there any more.", status=404)
    return os.path.join(_dir(ctx), sid + ".json")


def _piece_path(ctx: OpContext, sid: str) -> str:
    return _path(ctx, sid) + ".piece"


def _load(ctx: OpContext, sid: str) -> dict[str, Any]:
    try:
        with open(_path(ctx, sid)) as f:
            return dict(json.load(f))
    except OSError, ValueError:
        raise CoreError("not_found", "That upload is not there any more.", status=404) from None


def _save(ctx: OpContext, rec: dict[str, Any]) -> None:
    os.makedirs(_dir(ctx), 0o700, exist_ok=True)
    tmp = _path(ctx, rec["id"]) + ".new"
    with open(tmp, "w") as f:
        json.dump(rec, f, separators=(",", ":"))
    os.replace(tmp, _path(ctx, rec["id"]))


def _close(sid: str) -> None:
    with _lock:
        o = _open.pop(sid, None)
    if o is not None:
        with o.turn:
            o.close()


def _close_idle(sid: str, o: _Open) -> None:
    """Close a session nobody is sending to. A slow piece still coming in keeps it open."""
    with o.turn:
        if o.coming or time.monotonic() - o.used <= IDLE:
            return
        with _lock:
            if _open.get(sid) is o:
                del _open[sid]
        o.close()


def _reap() -> None:
    """Close the writers of uploads that stopped sending (the next piece opens one again)."""
    while True:
        time.sleep(IDLE / 2)
        try:
            now = time.monotonic()
            with _lock:
                idle = [(sid, o) for sid, o in _open.items() if now - o.used > IDLE]
            for sid, o in idle:
                _close_idle(sid, o)
            with _lock:
                if not _open:
                    gone = [_conns.pop(k)[0] for k, v in list(_conns.items()) if now - v[1] > IDLE]
                else:
                    gone = []
            for client in gone:
                with contextlib.suppress(Exception):
                    client.close()
        except Exception as e:  # noqa: BLE001 - it must keep running
            log.warning("uploads: closing idle writers failed: %s", e)


def _watch() -> None:
    global _reaper
    with _lock:
        if _reaper is None:
            _reaper = threading.Thread(target=_reap, name="opsdesk-upload-reaper", daemon=True)
            _reaper.start()


def _opened(ctx: OpContext, sid: str) -> _Open:
    with _lock:
        o = _open.get(sid)
    if o is None:
        new = _Open(ctx, _load(ctx, sid))  # outside the lock: it may sign in to a server
        with _lock:
            o = _open.setdefault(sid, new)
        if o is not new:
            new.close()
    o.used = time.monotonic()
    _watch()
    return o


def _discard(ctx: OpContext, rec: dict[str, Any]) -> None:
    """Remove a session and its half-written file or multipart upload."""
    _close(rec["id"])
    try:
        with fx._store(ctx, rec["kind"], rec["cid"], rec["bucket"]) as store:
            s: Any = store
            if rec.get("upload_id"):
                s.client.abort_multipart_upload(s.bucket, rec["target"], rec["upload_id"])
            elif rec.get("tmp") and s.size(rec["tmp"]) is not None:
                s.remove(rec["tmp"])
    except Exception as e:  # noqa: BLE001 - best effort: S3 lifecycle rules catch the rest
        log.info("upload %s: could not remove its unfinished file: %s", rec["id"], e)
    for path in (_path(ctx, rec["id"]), _piece_path(ctx, rec["id"])):
        with contextlib.suppress(OSError):
            os.remove(path)


def _tidy(ctx: OpContext) -> None:
    """Forget sessions nobody has sent a piece to for KEEP seconds."""
    try:
        names = os.listdir(_dir(ctx))
    except FileNotFoundError:
        return
    now = time.time()
    for n in names:
        if not n.endswith(".json"):
            continue
        try:
            rec = _load(ctx, n[: -len(".json")])
        except CoreError:
            continue
        if now - float(rec.get("touched") or 0) > KEEP:
            _discard(ctx, rec)


@dataclass(frozen=True)
class StartInput:
    kind: str
    name: str  # may hold folders, which are made
    size: int
    cid: str = ""
    bucket: str = ""
    path: str = ""  # the folder (S3: the key prefix)


@dataclass(frozen=True)
class UploadResult:
    id: str
    have: int  # bytes stored: send from here
    piece: int  # bytes per piece
    item: str = ""
    note: str = ""  # what of a replaced file's owner or permissions could not be kept


@dataclass(frozen=True)
class IdInput:
    id: str


ERRORS = (
    "not_found",
    "invalid_input",
    "invalid_name",
    "exists",
    "transfer_failed",
    "s3_error",
    "sftp_error",
    "two_factor_required",
)


@operation(
    "files.upload_start",
    mode="write",
    summary="Start uploading one file: then send it in pieces to /api/v1/files/upload/<id> and finish it.",
    input_type=StartInput,
    output_type=UploadResult,
    errors=(*ERRORS, "host_key_changed", "too_large"),
)
def upload_start(ctx: OpContext, inp: StartInput) -> UploadResult:
    _tidy(ctx)
    size = int(inp.size)
    if size < 0:
        raise CoreError("invalid_input", "That size is not valid.", status=400)
    sid = "%x-%s" % (int(time.time()), secrets.token_hex(6))
    rec: dict[str, Any] = {
        "id": sid,
        "kind": inp.kind,
        "cid": inp.cid,
        "bucket": inp.bucket,
        "size": size,
        "user": ctx.actor,
        "started": time.time(),
        "touched": time.time(),
    }
    with fx._errors("The upload could not start"):
        o = _Open(ctx, rec)
    try:
        with fx._errors("The upload could not start"):
            s = o.store
            name = inp.name.replace("\\", "/").lstrip("/")
            if isinstance(s, fx.S3Store):
                parts = [p for p in name.split("/") if p not in ("", ".")]
                if not parts or ".." in parts or any(c in name for c in "\x00\r\n"):
                    raise CoreError("invalid_name", "That file name is not valid.", status=400)
                if size > PIECE * MAX_PARTS:
                    raise CoreError(
                        "too_large", "S3 takes at most %d GB in one upload." % (PIECE * MAX_PARTS // 10**9)
                    )
                prefix = (inp.path or "").strip("/")
                rec["target"] = (prefix + "/" if prefix else "") + "/".join(parts)
                if size > PIECE:
                    kind = mimetypes.guess_type(rec["target"])[0] or "application/octet-stream"
                    rec.update(
                        upload_id=s.client.create_multipart_upload(s.bucket, rec["target"], kind), parts=[]
                    )
                rec["label"] = "%s/%s" % (s.label, rec["target"])
            else:
                dest = fx._clean(inp.path, folder=True) or s.root
                target = dest + fx._clean(name)
                if target == dest or target.endswith("/"):
                    raise CoreError("invalid_name", "That file name is not valid.", status=400)
                names = fx._Names(s)
                if names.kind(target) == "dir":
                    raise CoreError("exists", "%s is a folder there." % name, status=409)
                if s.kind == "app":
                    core_spool.make_room(ctx.container, size)
                fx._make_folders(s, split_item(target)[0], names)
                real = s.write_target(target)  # through a link, so its file is written beside itself
                tmp = "%s.opsdesk-up-%s.part" % (split_item(real)[0], sid)
                rec.update(target=target, tmp=tmp, label=s.label + ": " + target)
                try:
                    fx._prepare(s, tmp, real)
                except BaseException:
                    with contextlib.suppress(Exception):
                        s.remove(tmp)
                    raise
    except BaseException:
        o.close()
        raise
    with _lock:
        _open[sid] = o
    _watch()
    _save(ctx, rec)
    log.info("upload %s started: %s, %d bytes", sid, rec["label"], size)
    return UploadResult(sid, 0, PIECE)


def put_piece(ctx: OpContext, sid: str, offset: int, stream: Any, length: int) -> int:
    """Store bytes offset..offset+length of a session's file; returns how many are stored. The body is
    read first, so a stalled request holds nothing; then the piece waits (up to TURN seconds) for the
    one before it, so the browser can send the next piece while this one is written. A piece that is
    already stored is acknowledged again; one that can't follow on is refused with `have` (409)."""
    o = _opened(ctx, sid)
    rec = o.rec
    size = int(rec["size"])
    if length > PIECE or offset < 0 or offset + length > size or length < 0 or (size and not length):
        raise CoreError("invalid_input", "That piece does not fit the file.", status=400)
    if (
        rec["kind"] == "s3"
        and rec.get("upload_id")
        and (offset % PIECE != 0 or (length != PIECE and offset + length != size))
    ):
        raise CoreError("invalid_input", "S3 multipart pieces must align to %d bytes." % PIECE, status=400)
    with o.turn:
        o.coming.append(offset)
    try:
        data = bytearray()
        while len(data) < length:
            chunk = stream.read(min(CHUNK, length - len(data)))
            if not chunk:
                raise CoreError("transfer_failed", "The piece ended early.", status=400)
            data += chunk
    except BaseException:
        with o.turn:
            o.coming.remove(offset)
            o.turn.notify_all()
        raise
    with o.turn:
        o.coming.remove(offset)
        o.used = time.monotonic()
        deadline = time.monotonic() + TURN
        # Wait for the piece before this one while it is on its way.
        while (
            not o.closed
            and offset > o.have
            and any(o.have <= c < offset for c in o.coming)
            and time.monotonic() < deadline
        ):
            o.turn.wait(deadline - time.monotonic())
        if o.closed:
            o = _opened(ctx, sid)
            with o.turn:
                return _store_piece(ctx, sid, o, offset, bytes(data), size)
        return _store_piece(ctx, sid, o, offset, bytes(data), size)


def _store_piece(ctx: OpContext, sid: str, o: _Open, offset: int, data: bytes, size: int) -> int:
    rec = o.rec
    length = len(data)
    if offset + length <= o.have:
        return o.have  # sent again after its answer was lost
    if offset != o.have:
        raise Elsewhere(o.have)
    try:
        with fx._errors("The upload stopped"):
            if rec["kind"] == "s3":
                _to_s3(o, offset, data)
            else:
                if o.writer is None:
                    o.writer = (
                        o.store.open_write(rec["tmp"], offset, size)
                        if rec["kind"] == "app"
                        else o.store.open_write(rec["tmp"], offset)
                    )
                for at in range(0, len(data), CHUNK):
                    o.writer.write(data[at : at + CHUNK])
                if rec["kind"] != "app" or offset + length == size:  # a PC gets the whole file at the end
                    o.writer.finish()  # every byte acknowledged: now it is stored
    except BaseException:
        if rec["kind"] != "s3":
            with _lock:
                if _open.get(sid) is o:
                    _open.pop(sid, None)  # opened again, and asked where it got to, by the next try
            o.close()
        o.turn.notify_all()  # the piece after this one can't follow on: don't let it wait
        raise
    o.have = offset + length
    o.used = time.monotonic()
    rec["have"], rec["touched"] = o.have, time.time()
    _save(ctx, rec)
    o.turn.notify_all()
    return o.have


class Elsewhere(CoreError):
    def __init__(self, have: int):
        super().__init__("offset", "Send from byte %d." % have, status=409)
        self.have = have


def _to_s3(o: _Open, offset: int, data: bytes) -> None:
    s, rec = o.store, o.rec
    if not rec.get("upload_id"):
        # A file of one piece waits in the state folder (at most PIECE bytes) until finish() stores it,
        # so stopping never leaves or replaces the final object in the bucket.
        path = _piece_path(o.ctx, rec["id"])
        os.makedirs(os.path.dirname(path), 0o700, exist_ok=True)
        with open(path, "r+b" if offset else "wb") as f:
            f.seek(offset)
            f.write(data)
            f.truncate(offset + len(data))
    else:
        n = offset // PIECE + 1
        rec["parts"] = [p for p in rec.get("parts", []) if int(p[0]) != n]
        rec["parts"].append([n, s.client.upload_part(s.bucket, rec["target"], rec["upload_id"], n, data)])


@operation(
    "files.upload_status",
    mode="read",
    summary="How much of an upload is stored, to carry on after a dropped connection.",
    input_type=IdInput,
    output_type=UploadResult,
)
def upload_status(ctx: OpContext, inp: IdInput) -> UploadResult:
    with fx._errors("Could not check the upload"):
        o = _opened(ctx, inp.id)
    with o.turn:
        return UploadResult(inp.id, o.have, PIECE)


@operation(
    "files.upload_finish",
    mode="write",
    summary="Check an uploaded file's size and give it its name.",
    input_type=IdInput,
    output_type=UploadResult,
    errors=ERRORS,
)
def upload_finish(ctx: OpContext, inp: IdInput) -> UploadResult:
    if inp.id in _done:
        return _done[inp.id]  # asked again after the answer was lost
    with fx._errors("The upload could not be finished"):
        o = _opened(ctx, inp.id)
    rec = o.rec
    size = int(rec["size"])
    kept = True
    note = ""
    try:
        with o.turn, fx._errors("The upload could not be finished"):
            deadline = time.monotonic() + TURN
            while not o.closed and o.coming and time.monotonic() < deadline:
                o.turn.wait(deadline - time.monotonic())
            if o.coming:
                raise CoreError("busy", "A piece of this upload is still arriving. Try again.", status=409)
            if o.closed:
                o = _opened(ctx, inp.id)
            s = o.store
            there: int | None
            if isinstance(s, fx.S3Store):
                if rec.get("upload_id"):
                    parts = sorted((int(n), str(e)) for n, e in rec["parts"])
                    try:
                        s.client.complete_multipart_upload(s.bucket, rec["target"], rec["upload_id"], parts)
                    except S3Error as e:
                        if e.code != "NoSuchUpload":  # completed before, answer lost: the size says so
                            raise
                    there = int(s.client.head_object(s.bucket, rec["target"]).get("content-length") or -1)
                else:
                    data = b""
                    if size:
                        try:
                            with open(_piece_path(ctx, inp.id), "rb") as f:
                                data = f.read(size + 1)
                        except OSError:
                            data = b""
                    if len(data) == size:
                        kind = mimetypes.guess_type(rec["target"])[0] or "application/octet-stream"
                        s.client.put_object(s.bucket, rec["target"], data, kind)
                        there = int(s.client.head_object(s.bucket, rec["target"]).get("content-length") or -1)
                    else:
                        there = len(data)
            else:
                if o.writer is not None:
                    o.writer.close()
                    o.writer = None
                elif not size and s.size(rec["tmp"]) is None:
                    zero = s.open_write(rec["tmp"], 0)
                    try:
                        zero.finish()
                    finally:
                        zero.close()
                there = s.size(rec["tmp"])
                if there == size:
                    real = s.write_target(rec["target"])
                    note = fx._keep_access(s, rec["tmp"], real)
                    s.rename(rec["tmp"], real)
            if there != size:
                kept = False
                raise CoreError(
                    "transfer_failed",
                    "%s arrived with %s bytes instead of %d, so it was not kept."
                    % (split_item(rec["target"])[1], there, size),
                    status=502,
                )
    except CoreError as e:
        log.warning("upload %s failed: %s", inp.id, e.message)
        ctx.log_action("files_upload", file=rec["label"], bytes=size, result="failed: %s" % e.message)
        if kept:
            _close(inp.id)  # what is stored is good: finishing can be tried again
        else:
            _discard(ctx, rec)
        raise
    _close(inp.id)
    for path in (_path(ctx, inp.id), _piece_path(ctx, inp.id)):
        with contextlib.suppress(OSError):
            os.remove(path)
    seconds = round(time.time() - float(rec["started"]), 1)
    log.info("upload %s done: %d bytes in %.1f s", inp.id, size, seconds)
    ctx.log_action("files_upload", file=rec["label"], bytes=size, seconds=seconds, result="ok")
    with _lock:
        _done[inp.id] = UploadResult(inp.id, size, PIECE, rec["target"], note)
        while len(_done) > 200:
            del _done[next(iter(_done))]
        return _done[inp.id]


@operation(
    "files.upload_abort",
    mode="write",
    summary="Stop an upload and remove what it had stored.",
    input_type=IdInput,
    output_type=UploadResult,
    errors=("not_found",),
)
def upload_abort(ctx: OpContext, inp: IdInput) -> UploadResult:
    with _lock:
        o = _open.get(inp.id)
    rec = o.rec if o is not None else _load(ctx, inp.id)
    _discard(ctx, rec)
    ctx.log_action("files_upload", file=rec["label"], bytes=rec["size"], result="stopped")
    return UploadResult(inp.id, 0, PIECE)
