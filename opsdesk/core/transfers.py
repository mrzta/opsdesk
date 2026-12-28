"""Copies and moves that run on the server, in a queue that outlives the page and a restart (Flask-free).

`files.paste` plans a copy (what goes where, name clashes settled) and hands it here. At most WORKERS run
at once, in threads of the web process. Each file is written under a `.part` name, or as an S3 multipart
upload, its size is checked, and only then does it get its name and, for a move, is its original deleted.

Everything is kept in `transfers/` in the state directory: `<id>.plan.json` (written once) and `<id>.json`
(the state, rewritten at most every SAVE_EVERY seconds while bytes move). When the web server starts
(`resume`), unfinished transfers go on by themselves: a `.part` file or a multipart upload continues from
its last good byte; a copy the SFTP server did itself starts that file again. Network errors are tried
again after TRIES seconds; then the transfer fails with the reason and can be tried again, from where it
stopped. Each transfer is its own `job` record (`transfer:<id>`) on the live stream.
"""

import contextlib
import json
import logging
import math
import mimetypes
import os
import secrets
import socket
import tempfile
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from opsdesk.container import Container
from opsdesk.core import backups as core_backups
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError, plain_reason
from opsdesk.s3client import S3Error
from opsdesk.sftpclient import SFTPError, Stopped

log = logging.getLogger(__name__)

WORKERS = 2  # transfers at once: the web server has 32 threads and the machine is small
TRIES = (3, 10, 30, 60)  # seconds before each new try after a network error
CHUNK = 256 * 1024
PART = 8 * 1024 * 1024  # S3 multipart part, grown for files over 10,000 parts
MAX_PARTS = 10000
SINGLE_PUT = 16 * 1024 * 1024  # to S3 in one request up to this size
S3_COPY_MAX = 5 * 1024**3  # one CopyObject; above it the store copies parts
SERVER_COPIES = 8  # small objects copied by S3 itself at once
SAVE_EVERY = 2.0
STOP_WAIT = 1.5  # seconds a stopped transfer gets to end by itself before its connections are closed
KEEP_FINISHED = 50
FINISHED = ("done", "failed", "stopped")

_lock = threading.RLock()
_queues: dict[str, Queue] = {}


def queue(container: Container) -> Queue:
    """This state directory's queue. Loading it starts nothing: only `resume` (the web server) and
    new work do, so a command-line job that reads it never runs a transfer twice."""
    with _lock:
        q = _queues.get(container.config.state)
        if q is None:
            q = _queues[container.config.state] = Queue(container)
        return q


def resume(container: Container) -> int:
    """Called once when the web server starts: carry on with what a restart broke off."""
    return queue(container).resume()


def _network(e: BaseException) -> bool:
    """A dropped or refused connection, a timeout, a server that is busy: worth trying again."""
    import paramiko

    seen: set[int] = set()
    cur: BaseException | None = e
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, S3Error):
            return cur.status in (0, 408, 429) or cur.status >= 500
        if isinstance(cur, (FileNotFoundError, PermissionError, IsADirectoryError, NotADirectoryError)):
            return False
        if isinstance(cur, (paramiko.AuthenticationException, paramiko.BadHostKeyException)):
            return False
        if isinstance(cur, (EOFError, ConnectionError, TimeoutError, socket.gaierror, paramiko.SSHException)):
            return True
        if isinstance(cur, OSError) and cur.errno in (101, 103, 104, 110, 111, 112, 113):
            return True
        if type(cur) is OSError and cur.errno is None and "socket is closed" in str(cur).lower():
            return True
        cur = cur.__cause__ or cur.__context__
    return False


_EXPECTED = (CoreError, S3Error, SFTPError, HelperError, OSError, EOFError)


def _reason(e: BaseException) -> str:
    if isinstance(e, CoreError):
        return e.message
    if plain := plain_reason(e):
        return plain
    if isinstance(e, S3Error):
        return core_backups.s3_err(e)
    if isinstance(e, (TimeoutError, socket.timeout)):
        return "The other side stopped answering."
    if isinstance(e, (ConnectionError, EOFError)):
        return "The connection dropped."
    if not isinstance(e, _EXPECTED):  # a bug, not the network: no raw exception text for the person
        return "OpsDesk had a problem with this transfer. Try it again; the log has the details."
    return str(e) or type(e).__name__


def _name(path: str) -> str:
    return path.rstrip("/").rsplit("/", 1)[-1] or path


class _End:
    """One side of a transfer: a store opened when first used and opened again after a network error."""

    def __init__(self, ctx: OpContext, spot: dict[str, str]):
        self.ctx, self.spot = ctx, spot
        self._lock = threading.Lock()
        self.stack: contextlib.ExitStack | None = None
        self._store: Any = None

    @property
    def store(self) -> Any:
        from opsdesk.core import files_explorer as fx

        with self._lock:
            if self._store is not None:
                return self._store
        stack = contextlib.ExitStack()
        try:
            opened = stack.enter_context(
                fx._store(self.ctx, self.spot["kind"], self.spot["cid"], self.spot.get("bucket", ""))
            )
        except BaseException:
            stack.close()
            raise
        with self._lock:
            if self._store is not None:
                with contextlib.suppress(Exception):
                    stack.close()
                return self._store
            self._store = opened
            self.stack = stack
            return self._store

    def reset(self) -> None:
        with self._lock:
            stack, self.stack, self._store = self.stack, None, None
        if stack is not None:
            with contextlib.suppress(Exception):
                stack.close()


class Queue:
    def __init__(self, container: Container):
        self.c = container
        self.dir = container.config.path("transfers")
        self.lock = threading.RLock()
        self.recs: dict[str, dict[str, Any]] = {}
        self.running: dict[str, threading.Thread] = {}
        self.runs: dict[str, _Run] = {}
        self.stops: dict[str, threading.Event] = {}
        self.speed: dict[str, deque[tuple[float, int]]] = {}
        self.saved: dict[str, float] = {}
        self._load()

    # ------------------------------------------------------------------ files
    def _path(self, tid: str, plan: bool = False) -> str:
        return os.path.join(self.dir, "%s%s.json" % (tid, ".plan" if plan else ""))

    def _write(self, path: str, data: str) -> None:
        os.makedirs(self.dir, 0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=".t-")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(data)
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def _save(self, rec: dict[str, Any]) -> None:
        with self.lock:
            data = json.dumps({k: v for k, v in rec.items() if not k.startswith("_")}, separators=(",", ":"))
        self.saved[rec["id"]] = time.monotonic()
        try:
            self._write(self._path(rec["id"]), data)
        except OSError as e:
            log.warning("transfer %s: could not save its state: %s", rec["id"], e)

    def _plan(self, tid: str) -> dict[str, Any]:
        with open(self._path(tid, plan=True)) as f:
            return dict(json.load(f))

    def _load(self) -> None:
        try:
            names = sorted(os.listdir(self.dir))
        except FileNotFoundError:
            return
        for n in names:
            if not n.endswith(".json") or n.endswith(".plan.json") or n.startswith("."):
                continue
            try:
                with open(os.path.join(self.dir, n)) as f:
                    rec = json.load(f)
                if isinstance(rec, dict) and rec.get("id") == n[: -len(".json")]:
                    self.recs[rec["id"]] = rec
            except (OSError, ValueError) as e:
                log.warning("transfers: %s can't be read: %s", n, e)

    # ------------------------------------------------------------------ the queue
    def add(self, ctx: OpContext, plan: dict[str, Any]) -> dict[str, Any]:
        tid = "%x-%s" % (int(time.time()), secrets.token_hex(4))
        files = plan["files"]
        rec = {
            "id": tid,
            "verb": plan["verb"],
            "state": "queued",
            "created": int(self.c.clock.time()),
            "started": 0,
            "finished": 0,
            "user": ctx.actor,
            "ip": ctx.ip,
            "title": _name(plan["items"][0]) if len(plan["items"]) == 1 else "%d items" % len(plan["items"]),
            "from": plan.get("src_label", ""),
            "to": plan.get("label", ""),
            "files_total": len(files) + len(plan["whole"]),
            "bytes_total": sum(int(n) for _, _, n in files),
            "next": 0,
            "bytes_done": 0,
            "prepared": False,
            "skipped": int(plan.get("skipped") or 0),
            "links": int(plan.get("links") or 0),
            "error": "",
            "tries": 0,
            "cur": None,
        }
        self._write(self._path(tid, plan=True), json.dumps(plan, separators=(",", ":")))
        with self.lock:
            self.recs[tid] = rec
        self._save(rec)
        ctx.log_action(
            "files_move" if plan["verb"] == "move" else "files_copy",
            source=rec["from"],
            dest=rec["to"],
            files=rec["files_total"],
            bytes=rec["bytes_total"],
            skipped=rec["skipped"],
            conflicts=plan.get("conflicts", ""),
            transfer=tid,
            result="queued",
        )
        self._tidy()
        self.kick()
        return dict(rec)

    def kick(self) -> None:
        """Start the oldest waiting transfers while fewer than WORKERS run."""
        with self.lock:
            waiting = sorted(
                (r for r in self.recs.values() if r["state"] == "queued" and r["id"] not in self.running),
                key=lambda r: r["created"],
            )
            for rec in waiting[: max(0, WORKERS - len(self.running))]:
                t = threading.Thread(
                    target=self._work, args=(rec["id"],), name="opsdesk-transfer", daemon=True
                )
                self.running[rec["id"]] = t
                self.stops.setdefault(rec["id"], threading.Event())
                t.start()

    def resume(self) -> int:
        n = 0
        with self.lock:
            for rec in self.recs.values():
                if rec["state"] == "stopping":  # its worker ends at once and tidies up
                    self.stops.setdefault(rec["id"], threading.Event()).set()
                if rec["state"] in ("running", "stopping", "queued"):
                    rec["state"] = "queued"
                    n += 1
        if n:
            log.warning("transfers: carrying on with %d after a restart", n)
        self.kick()
        return n

    def wait(self, tid: str, every: float = 0.1) -> dict[str, Any]:
        """Until a transfer has ended (files.transfer answers when its one file is there)."""
        while True:
            rec = self.get(tid)
            if rec["state"] in FINISHED:
                return dict(rec)
            time.sleep(every)

    def get(self, tid: str) -> dict[str, Any]:
        with self.lock:
            rec = self.recs.get(tid)
            if rec is None:
                raise CoreError("not_found", "That transfer is not there any more.", status=404)
            return rec

    def stop(self, tid: str) -> dict[str, Any]:
        rec = self.get(tid)
        with self.lock:
            if rec["state"] in FINISHED:
                return dict(rec)
            self.stops.setdefault(tid, threading.Event()).set()
            if tid in self.running:
                rec["state"] = "stopping"
                timer = threading.Timer(STOP_WAIT, self._hang_up, args=(tid, self.running[tid]))
                timer.daemon = True
                timer.start()
                return dict(rec)
            rec["state"] = "stopped"
            rec["finished"] = int(self.c.clock.time())
        self._cleanup_later(rec)
        self._save(rec)
        return dict(rec)

    def _hang_up(self, tid: str, worker: threading.Thread) -> None:
        """A transfer still running after Stop waits on a slow or silent network: close its connections.
        Not those of a new run, when it was tried again meanwhile."""
        with self.lock:
            run = self.runs.get(tid) if self.running.get(tid) is worker else None
        if run is not None:
            log.info("transfer %s: closing its connections so it stops", tid)
            run.src.reset()
            run.dst.reset()

    def retry(self, tid: str) -> dict[str, Any]:
        rec = self.get(tid)
        with self.lock:
            if rec["state"] not in ("failed", "stopped"):
                raise CoreError(
                    "invalid_input", "Only a transfer that stopped can be tried again.", status=400
                )
            rec.update(state="queued", error="", finished=0, tries=0)
            self.stops.setdefault(tid, threading.Event()).clear()
        self._save(rec)
        self.kick()
        return dict(rec)

    def dismiss(self, tid: str) -> None:
        rec = self.get(tid)
        if rec["state"] not in FINISHED:
            raise CoreError("busy", "Stop it before you remove it from the list.", status=409)
        self._forget(rec)

    def _forget(self, rec: dict[str, Any]) -> None:
        if rec.get("cur"):
            self._cleanup_later(rec)
        with self.lock:
            self.recs.pop(rec["id"], None)
            self.stops.pop(rec["id"], None)
            self.speed.pop(rec["id"], None)
            self.saved.pop(rec["id"], None)
        for plan in (False, True):
            with contextlib.suppress(OSError):
                os.remove(self._path(rec["id"], plan))

    def _tidy(self) -> None:
        with self.lock:
            done = sorted(
                (r for r in self.recs.values() if r["state"] in FINISHED), key=lambda r: r["finished"]
            )
        for rec in done[: max(0, len(done) - KEEP_FINISHED)]:
            self._forget(rec)

    def _cleanup_later(self, rec: dict[str, Any]) -> None:
        """Remove a half-written file of a transfer that no longer runs, without waiting for it."""
        cur = dict(rec.get("cur") or {})
        if not cur:
            return
        try:
            plan = self._plan(rec["id"])
        except OSError, ValueError:
            return
        ctx = OpContext(self.c, actor=str(rec.get("user") or "-"))

        def clean() -> None:
            end = _End(ctx, plan["dst"])
            try:
                _discard(end.store, cur)
            except Exception as e:  # noqa: BLE001 - best effort; S3 lifecycle rules catch the rest
                log.info("transfer %s: could not remove its unfinished file: %s", rec["id"], e)
            finally:
                end.reset()

        threading.Thread(target=clean, name="opsdesk-transfer-clean", daemon=True).start()
        with self.lock:
            rec["cur"] = None

    # ------------------------------------------------------------------ progress
    def _progress(self, rec: dict[str, Any], in_file: int) -> None:
        now = time.monotonic()
        with self.lock:
            rec["_in_file"] = in_file
            done = int(rec["bytes_done"]) + in_file
            samples = self.speed.setdefault(rec["id"], deque())
            samples.append((now, done))
            while len(samples) > 2 and now - samples[0][0] > 10:
                samples.popleft()
        if now - self.saved.get(rec["id"], 0) >= SAVE_EVERY:
            self._save(rec)

    def job(self, rec: dict[str, Any]) -> dict[str, Any]:
        """The live record of one transfer, as a `job`: its own id and kind."""
        with self.lock:
            done = min(int(rec["bytes_total"]), int(rec["bytes_done"]) + int(rec.get("_in_file") or 0))
            samples = self.speed.get(rec["id"]) or deque()
            speed = 0.0
            if rec["state"] == "running" and len(samples) >= 2 and samples[-1][0] - samples[0][0] >= 1:
                speed = (samples[-1][1] - samples[0][1]) / (samples[-1][0] - samples[0][0])
            left = (int(rec["bytes_total"]) - done) / speed if speed > 0 else 0
            state = rec["state"]
            verb = "Moving" if rec["verb"] == "move" else "Copying"
            transfer = {
                "id": rec["id"],
                "verb": rec["verb"],
                "state": state,
                "title": rec["title"],
                "from": rec["from"],
                "to": rec["to"],
                "bytes": done,
                "bytes_total": int(rec["bytes_total"]),
                "file": min(int(rec["files_total"]), int(rec["next"]) + (1 if state == "running" else 0)),
                "files": int(rec["files_total"]),
                "current": str(rec.get("current") or ""),
                "speed": int(speed),
                "left": int(left),
                "error": rec["error"],
                "note": str(rec.get("note") or ""),
                "detail": str(rec.get("_detail") or ""),
                "skipped": int(rec.get("skipped") or 0),
                "links": int(rec.get("links") or 0),
                "created": int(rec["created"]),
            }
            return {
                "id": "transfer:%s" % rec["id"],
                "kind": "transfer:%s" % rec["id"],
                "label": "%s %s" % (verb, rec["title"]),
                "state": "done"
                if state == "done"
                else "failed"
                if state in ("failed", "stopped")
                else "running",
                "started": int(rec["started"] or rec["created"]),
                "finished": int(rec["finished"] or 0),
                "detail": rec["error"] or str(rec.get("current") or ""),
                "transfer": transfer,
            }

    def jobs(self) -> list[dict[str, Any]]:
        with self.lock:
            recs = list(self.recs.values())
        return [self.job(r) for r in recs]

    # ------------------------------------------------------------------ the work
    def _work(self, tid: str) -> None:
        rec = self.get(tid)
        stop = self.stops.setdefault(tid, threading.Event())
        ctx = OpContext(self.c, actor=str(rec.get("user") or "-"), ip=str(rec.get("ip") or "-"))
        started = time.monotonic()
        moved_from = int(rec["bytes_done"])
        with self.lock:
            rec.update(state="running", error="", _detail="")
            rec["started"] = rec["started"] or int(self.c.clock.time())
        self._save(rec)
        log.info(
            "transfer %s started: %s %d files, %d bytes",
            tid,
            rec["verb"],
            rec["files_total"],
            rec["bytes_total"],
        )
        result = "ok"
        try:
            if stop.is_set():
                raise Stopped()
            plan = self._plan(tid)
            run = _Run(self, rec, plan, ctx, stop)
            with self.lock:
                self.runs[tid] = run
            run.run()
            with self.lock:
                rec.update(state="done", cur=None, current="")
        except Stopped:
            with self.lock:
                rec.update(state="stopped", current="")
            self._cleanup_later(rec)
            result = "stopped"
        except Exception as e:  # noqa: BLE001 - a failed transfer is a record the user can try again
            reason = _reason(e)[-300:]
            log.warning(
                "transfer %s failed: %s: %s",
                tid,
                type(e).__name__,
                str(e)[-300:],
                exc_info=not isinstance(e, _EXPECTED),
            )
            with self.lock:
                rec.update(state="failed", error=reason)
            result = "failed: %s" % reason
        finally:
            seconds = round(time.monotonic() - started, 1)
            with self.lock:
                rec["finished"] = int(self.c.clock.time())
                rec["_in_file"] = 0
                rec["_detail"] = ""
                self.running.pop(tid, None)
                self.runs.pop(tid, None)
            self._save(rec)
            moved = int(rec["bytes_done"]) - moved_from  # in this run: a restart carries on
            log.info("transfer %s %s: %d bytes in %.1f s", tid, result, moved, seconds)
            ctx.log_action(
                "files_move" if rec["verb"] == "move" else "files_copy",
                source=rec["from"],
                dest=rec["to"],
                files=rec["next"],
                bytes=rec["bytes_done"],
                seconds=seconds,
                transfer=tid,
                result=result,
            )
            self._tidy()
            self.kick()


def _discard(store: Any, cur: dict[str, Any]) -> None:
    """Remove a half-written `.part` file or a multipart upload."""
    from opsdesk.core.files_explorer import S3Store

    if cur.get("upload_id") and isinstance(store, S3Store):
        with contextlib.suppress(S3Error):
            store.client.abort_multipart_upload(store.bucket, cur["key"], cur["upload_id"])
    elif cur.get("tmp") and not isinstance(store, S3Store) and store.size(cur["tmp"]) is not None:
        store.remove(cur["tmp"])


class _Run:
    """One transfer from where it stands to the end."""

    def __init__(
        self, q: Queue, rec: dict[str, Any], plan: dict[str, Any], ctx: OpContext, stop: threading.Event
    ):
        self.q, self.rec, self.plan, self.stop = q, rec, plan, stop
        self.src = _End(ctx, plan["src"])
        same = (plan["src"]["kind"], plan["src"]["cid"]) == (plan["dst"]["kind"], plan["dst"]["cid"])
        self.same = same and plan["src"]["kind"] != "s3"  # one disk store: one connection for both sides
        self.dst = self.src if self.same else _End(ctx, plan["dst"])
        self.s3_server = same and plan["src"]["kind"] == "s3"  # S3 copies its own objects
        self.move = plan["verb"] == "move"
        self.names: Any = None
        self.made: set[str] = set()

    def run(self) -> None:
        try:
            if not self.rec["prepared"]:
                self._try(self._prepare)
                with self.q.lock:
                    self.rec["prepared"] = True
                self.q._save(self.rec)
            files = self.plan["files"]
            while self.rec["next"] < len(files):
                i = int(self.rec["next"])
                batch = self._batch(i)
                if batch > 1:
                    self._try(lambda i=i, batch=batch: self._server_copies(i, batch))
                else:
                    self._try(lambda i=i: self._file(i))
                with self.q.lock:
                    self.rec["next"] = i + batch
                    self.rec["bytes_done"] = int(self.rec["bytes_done"]) + sum(
                        int(f[2]) for f in files[i : i + batch]
                    )
                    self.rec["_in_file"] = 0
                    self.rec["cur"] = None
                self.q._save(self.rec)
            if self.move:
                self._try(self._tidy_source)
        finally:
            self.src.reset()
            self.dst.reset()

    def _try(self, step: Any) -> None:
        for n in range(len(TRIES) + 1):
            if self.stop.is_set():
                raise Stopped()
            try:
                step()
                return
            except Stopped:
                raise
            except Exception as e:
                if self.stop.is_set():
                    raise Stopped() from e  # its connection was closed to stop it
                if not _network(e) or n == len(TRIES):
                    raise
                wait = TRIES[n]
                log.warning(
                    "transfer %s: %s; trying again in %d s (%d of %d)",
                    self.rec["id"],
                    _reason(e)[-200:],
                    wait,
                    n + 1,
                    len(TRIES),
                )
                with self.q.lock:
                    self.rec["tries"] = int(self.rec.get("tries") or 0) + 1
                    self.rec["_detail"] = "The connection dropped; trying again in %d s" % wait
                self.src.reset()
                self.dst.reset()
                if self.stop.wait(wait):
                    raise Stopped() from None
                with self.q.lock:
                    self.rec["_detail"] = ""

    def _prepare(self) -> None:
        """Folders first, and what a move inside one store does in one step."""
        from opsdesk.core import files_explorer as fx

        src, dst = self.src.store, self.dst.store
        for a, b in self.plan["whole"]:
            if src.look(a) is None and dst.look(b) is not None:
                continue  # done before a restart
            src.rename(a, b)
        if isinstance(dst, fx.S3Store):
            for m in self.plan["markers"]:
                dst.client.put_object(dst.bucket, m, b"")
        else:
            names = fx._Names(dst)
            for f in self.plan["folders"]:
                fx._make_folders(dst, f, names)

    def _batch(self, i: int) -> int:
        """Small objects S3 copies itself go several at once; everything else one by one."""
        if not self.s3_server:
            return 1
        files = self.plan["files"]
        n = 0
        while i + n < len(files) and n < SERVER_COPIES * 4 and int(files[i + n][2]) <= S3_COPY_MAX:
            n += 1
        return max(1, n)

    def _server_copies(self, i: int, n: int) -> None:
        src, dst = self.src.store, self.dst.store
        keep = set(self.plan.get("keep") or [])

        def one(f: list[Any]) -> None:
            a, b, size = f
            if self.stop.is_set():
                raise Stopped()
            try:
                dst.client.copy_object(src.bucket, a, dst.bucket, b)
            except S3Error as e:
                # A retry after a network error can meet a source this move already removed:
                # that item counts as done only when its copy is there with the right size.
                if not (self.move and e.status == 404):
                    raise
                got = dst.client.head_object(dst.bucket, b)
                if int(got.get("content-length") or -1) != int(size):
                    raise
                return
            self._check_s3(dst, b, int(size))
            if self.move and a not in keep:
                src.client.delete_object(src.bucket, a)

        with self.q.lock:
            self.rec["current"] = _name(self.plan["files"][i][1])
        with ThreadPoolExecutor(SERVER_COPIES) as pool:
            for _ in pool.map(one, self.plan["files"][i : i + n]):
                pass

    def _file(self, i: int) -> None:
        from opsdesk.core import files_explorer as fx

        a, b, size = self.plan["files"][i]
        size = int(size)
        with self.q.lock:
            self.rec["current"] = _name(b)
            self.rec["_in_file"] = 0
        src, dst = self.src.store, self.dst.store
        if self.same and self.move:
            if src.look(a) is None and dst.look(b) is not None:
                return  # done before a restart
            self._move_here(dst, a, b)
            return
        cur = self.rec.get("cur") or {}
        if cur.get("i") != i:
            cur = {"i": i}
            with self.q.lock:
                self.rec["cur"] = cur
        size = int(cur.get("size") or size)
        now = self._source_size(src, a)
        if now != size:
            # Changed since it was planned: copy what is there now, from the start.
            log.info("transfer %s: %s is %d bytes now, not %d", self.rec["id"], a, now, size)
            with self.q.lock:
                self.rec["bytes_total"] = int(self.rec["bytes_total"]) + now - size
                self.plan["files"][i] = [a, b, now]
                old_cur = dict(cur)
                cur.clear()
                cur.update(i=i, size=now)
            _discard(dst, old_cur)
            size = now
        try:
            if isinstance(dst, fx.S3Store):
                self._to_s3(src, a, dst, b, size, cur)
            else:
                self._to_disk(src, a, dst, b, size, cur)
        except Stopped:
            with contextlib.suppress(Exception):
                _discard(dst, cur)
            with self.q.lock:
                self.rec["cur"] = None
            raise
        if self.move and a not in set(self.plan.get("keep") or []):
            if isinstance(src, fx.S3Store):
                src.client.delete_object(src.bucket, a)
            else:
                src.remove(a)

    def _move_here(self, store: Any, a: str, b: str) -> None:
        """A move inside one store is a rename. A file it replaces hands over its permissions; if the
        rename fails, the one being moved gets its own back."""
        from opsdesk.core import files_explorer as fx

        real = self._target(a, store, b)
        own = store.access(a)
        try:
            note = fx._keep_access(store, a, real)
            store.rename(a, real)
        except BaseException:
            if own is not None:
                with contextlib.suppress(Exception):
                    store.chown(a, own[1], own[2])
                with contextlib.suppress(Exception):
                    store.chmod(a, own[0])
            raise
        self._note(note)

    def _target(self, a: str, dst: Any, b: str) -> str:
        """Where the new content of `b` goes (through a link), never onto its own source."""
        real = str(dst.write_target(b))
        if self.same and real != b and dst.same_file(a, real):
            raise CoreError(
                "invalid_input",
                "%s there is a link to the file itself, so nothing was changed." % _name(b),
                status=400,
            )
        return real

    def _note(self, note: str) -> None:
        if note:
            with self.q.lock:
                self.rec["note"] = ("%s %s" % (self.rec.get("note") or "", note)).strip()[-600:]

    def _source_size(self, src: Any, a: str) -> int:
        from opsdesk.core import files_explorer as fx

        if isinstance(src, fx.S3Store):
            try:
                return int(src.client.head_object(src.bucket, a).get("content-length") or 0)
            except S3Error as e:
                if e.status == 404:
                    raise CoreError("not_found", "%s is not there any more." % a, status=404) from e
                raise
        n = src.size(a)
        if n is None:
            raise CoreError("not_found", "%s is not there any more." % a, status=404)
        return int(n)

    def _reader(self, src: Any, a: str, offset: int) -> Any:
        from opsdesk.core import files_explorer as fx

        if isinstance(src, fx.S3Store):
            return src.client.get_object(src.bucket, a, start=offset)
        return src.open_at(a, offset)

    def _pump(self, reader: Any, writer: Any, start: int, end: int) -> int:
        """Bytes start..end from reader to writer; returns where it got to."""
        at = start
        while at < end:
            if self.stop.is_set():
                raise Stopped()
            chunk = reader.read(min(CHUNK, end - at))
            if not chunk:
                break
            writer.write(chunk)
            at += len(chunk)
            self.q._progress(self.rec, at)
        return at

    def _to_disk(self, src: Any, a: str, dst: Any, b: str, size: int, cur: dict[str, Any]) -> None:
        from opsdesk.core import files_explorer as fx
        from opsdesk.core.s3_explorer import split_item

        parent = split_item(b)[0]
        if parent not in self.made:
            if self.names is None or self.names.store is not dst:
                self.names = fx._Names(dst)
            fx._make_folders(dst, parent, self.names)  # an S3 folder without a marker has none yet
            self.made.add(parent)
        real = self._target(a, dst, b)
        if not cur.get("tmp"):
            cur["tmp"] = "%s.opsdesk-%s-%d.part" % (split_item(real)[0], self.rec["id"], cur["i"])
        tmp = cur["tmp"]
        fx._prepare(dst, tmp, real)
        if self.same and self.plan["src"]["kind"] == "sftp":
            # The SFTP server copies the file itself when it can: nothing travels. From the start.
            client = dst.client
            client.copy(
                dst.path(a),
                dst.path(tmp),
                progress=lambda n: self.q._progress(self.rec, n),
                stop=self.stop.is_set,
            )
        else:
            there = dst.size(tmp)
            offset = there if there is not None and there <= size else 0
            if dst.kind == "app" and offset < size:
                offset = 0  # a PC takes whole files only
            if offset:
                log.info("transfer %s: %s continues at byte %d", self.rec["id"], b, offset)
            self.q._progress(self.rec, offset)
            reader = self._reader(src, a, offset) if offset < size else None
            writer = dst.open_write(tmp, offset, size) if dst.kind == "app" else dst.open_write(tmp, offset)
            try:
                got = self._pump(reader, writer, offset, size) if reader is not None else offset
                writer.finish()
            finally:
                with contextlib.suppress(Exception):
                    writer.close()
                if reader is not None:
                    with contextlib.suppress(Exception):
                        reader.close()
            if got < size:
                raise CoreError("transfer_failed", "%s ended at %d of %d bytes." % (a, got, size), status=502)
        there = dst.size(tmp)
        if there != size:
            with contextlib.suppress(Exception):
                dst.remove(tmp)
            cur.pop("tmp", None)
            raise CoreError(
                "transfer_failed",
                "%s arrived with %s bytes instead of %d, so it was not kept." % (_name(b), there, size),
                status=502,
            )
        note = fx._keep_access(dst, tmp, real)
        dst.rename(tmp, real)
        self._note(note)

    def _to_s3(self, src: Any, a: str, dst: Any, b: str, size: int, cur: dict[str, Any]) -> None:
        from opsdesk.core import files_explorer as fx

        kind = mimetypes.guess_type(b)[0] or "application/octet-stream"
        if self.s3_server and isinstance(src, fx.S3Store) and size <= S3_COPY_MAX:
            dst.client.copy_object(src.bucket, a, dst.bucket, b)
        elif size <= SINGLE_PUT and not self.s3_server:
            reader = self._reader(src, a, 0)
            try:
                buf = bytearray()
                while len(buf) < size:
                    if self.stop.is_set():
                        raise Stopped()
                    chunk = reader.read(min(CHUNK, size - len(buf)))
                    if not chunk:
                        break
                    buf += chunk
                    self.q._progress(self.rec, len(buf))
            finally:
                reader.close()
            if len(buf) != size:
                raise CoreError(
                    "transfer_failed",
                    "%s ended at %d of %d bytes." % (_name(a), len(buf), size),
                    status=502,
                )
            dst.client.put_object(dst.bucket, b, bytes(buf), kind)
        else:
            try:
                self._multipart(src, a, dst, b, size, cur, kind)
            except S3Error as e:
                if e.code != "NoSuchUpload":
                    raise
                # The store forgot the unfinished upload (a lifecycle rule, a long pause): start again.
                log.info("transfer %s: the upload of %s was gone; starting it again", self.rec["id"], b)
                for k in ("upload_id", "parts", "key", "psize"):
                    cur.pop(k, None)
                self._multipart(src, a, dst, b, size, cur, kind)
        self._check_s3(dst, b, size)

    def _multipart(
        self, src: Any, a: str, dst: Any, b: str, size: int, cur: dict[str, Any], kind: str
    ) -> None:
        """A large object in parts. Each part is kept in the state, so a restart continues at the next."""
        psize = max(PART, math.ceil(size / MAX_PARTS / (1024 * 1024)) * 1024 * 1024)
        count = max(1, math.ceil(size / psize))
        if not (cur.get("upload_id") and cur.get("psize") == psize and cur.get("key") == b):
            cur.update(
                upload_id=dst.client.create_multipart_upload(dst.bucket, b, kind),
                key=b,
                psize=psize,
                parts=[],
            )
            self.q._save(self.rec)
        parts: list[list[Any]] = cur["parts"]
        first = len(parts) + 1
        if first > 1:
            log.info("transfer %s: %s continues at part %d of %d", self.rec["id"], b, first, count)
        self.q._progress(self.rec, min(size, (first - 1) * psize))
        reader = None
        try:
            for n in range(first, count + 1):
                if self.stop.is_set():
                    raise Stopped()
                start = (n - 1) * psize
                end = min(size, start + psize)
                if self.s3_server:
                    etag = dst.client.upload_part_copy(
                        src.bucket, a, dst.bucket, b, cur["upload_id"], n, start, end - 1
                    )
                else:
                    if reader is None:
                        reader = self._reader(src, a, start)
                    buf = bytearray()
                    while len(buf) < end - start:
                        if self.stop.is_set():
                            raise Stopped()
                        chunk = reader.read(min(CHUNK, end - start - len(buf)))
                        if not chunk:
                            raise CoreError("transfer_failed", "%s ended early." % a, status=502)
                        buf += chunk
                        self.q._progress(self.rec, start + len(buf))
                    etag = dst.client.upload_part(dst.bucket, b, cur["upload_id"], n, bytes(buf))
                parts.append([n, etag])
                self.q._progress(self.rec, end)
                self.q._save(self.rec)
        finally:
            if reader is not None:
                with contextlib.suppress(Exception):
                    reader.close()
        dst.client.complete_multipart_upload(dst.bucket, b, cur["upload_id"], [(n, e) for n, e in parts])
        cur.pop("upload_id", None)

    def _check_s3(self, dst: Any, b: str, size: int) -> None:
        there = int(dst.client.head_object(dst.bucket, b).get("content-length") or -1)
        if there != size:
            raise CoreError(
                "transfer_failed", "%s is %d bytes there instead of %d." % (_name(b), there, size), status=502
            )

    def _tidy_source(self) -> None:
        """After a move: the source folders it emptied, deepest first. One still holding something stays."""
        from opsdesk.core import files_explorer as fx

        src = self.src.store
        folders = self.plan.get("src_folders") or []
        if isinstance(src, fx.S3Store):
            if folders:
                src.client.delete_objects(src.bucket, folders)
            return
        for f in reversed(folders):
            if src.look(f) is not None and not src.ls(f):
                src.rmdir(f)


# ---------------------------------------------------------------------- operations
ERRORS = ("not_found", "invalid_input", "busy")


@dataclass(frozen=True)
class ListInput:
    pass


@dataclass(frozen=True)
class ListResult:
    transfers: list[dict[str, Any]]
    time: int


@dataclass(frozen=True)
class IdInput:
    id: str


@dataclass(frozen=True)
class OneResult:
    transfer: dict[str, Any]


@dataclass(frozen=True)
class DismissResult:
    id: str


@operation(
    "transfers.list",
    mode="read",
    summary="Copies, moves and uploads that run on the server, with their progress; live as `job` events.",
    input_type=ListInput,
    output_type=ListResult,
)
def transfers_list(ctx: OpContext, _inp: ListInput) -> ListResult:
    jobs = queue(ctx.container).jobs()
    return ListResult(
        transfers=sorted((j["transfer"] for j in jobs), key=lambda t: t["created"]),
        time=int(ctx.container.clock.time()),
    )


@operation(
    "transfers.stop",
    mode="write",
    summary="Stop a transfer: its unfinished file is removed, and a move keeps the original.",
    input_type=IdInput,
    output_type=OneResult,
    errors=ERRORS,
)
def transfers_stop(ctx: OpContext, inp: IdInput) -> OneResult:
    q = queue(ctx.container)
    q.stop(inp.id)
    ctx.log_action("files_transfer_stop", transfer=inp.id)
    return OneResult(q.job(q.get(inp.id))["transfer"])


@operation(
    "transfers.retry",
    mode="write",
    summary="Try a failed or stopped transfer again, from where it stopped.",
    input_type=IdInput,
    output_type=OneResult,
    errors=ERRORS,
)
def transfers_retry(ctx: OpContext, inp: IdInput) -> OneResult:
    q = queue(ctx.container)
    q.retry(inp.id)
    ctx.log_action("files_transfer_retry", transfer=inp.id)
    return OneResult(q.job(q.get(inp.id))["transfer"])


@operation(
    "transfers.dismiss",
    mode="write",
    summary="Remove a finished, failed or stopped transfer from the list.",
    input_type=IdInput,
    output_type=DismissResult,
    errors=ERRORS,
)
def transfers_dismiss(ctx: OpContext, inp: IdInput) -> DismissResult:
    queue(ctx.container).dismiss(inp.id)
    return DismissResult(inp.id)
