"""The hub for Windows PCs managed by the OpsDesk tray app (docs/ARCHITECTURE.md).

Everything here is in memory: the one live Server-Sent Events connection per PC, the jobs waiting
for an answer, their data pieces and their single-use random result ids. Gunicorn runs one worker
with a few dozen threads, so waiting for a PC never holds a lock: a request waits on its own Event
and a job is answered by a separate result request. Limits keep an outside machine from using the
server's memory or threads: 6 connected PCs, 4 waiting jobs (2 of them terminals at most) per PC,
1 MiB data pieces and 4 MiB results.
"""

import base64
import contextlib
import hashlib
import logging
import math
import queue
import secrets
import threading
import time
from collections import OrderedDict
from typing import Any, TypeGuard

log = logging.getLogger("opsdesk.agents")

MAX_PCS = 6
MAX_JOBS = 4  # waiting jobs per PC, including terminals
MAX_TERMINAL_SECS = 8 * 3600
MAX_TERMINALS = 2
MAX_PIECE = 1024 * 1024
MAX_RESULT = 4 * 1024 * 1024
MAX_METRICS = 128 * 1024
MAX_BUFFER = 4 * 1024 * 1024  # backpressure for data the PC sends before it is read
TOKEN_CHECK = 5.0
RECENT_IDS = 512


class AgentError(Exception):
    """A problem talking to a PC; code/message/status are safe to send back."""

    def __init__(self, code: str, message: str, status: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


class Job:
    def __init__(
        self,
        device: str,
        op: str,
        input_obj: dict[str, Any],
        timeout: int,
        *,
        terminal: bool,
        outgoing: Any = None,
    ):
        self.id = "j-" + secrets.token_urlsafe(18)
        self.device = device
        self.op = op
        self.input = input_obj or {}
        self.timeout = int(timeout)
        self.terminal = terminal
        self.created = time.monotonic()
        self.deadline = self.created + self.timeout
        self.state = "pending"  # pending | done | failed | timeout | cancelled
        self.result: dict[str, Any] | None = None
        self.error = ""
        self.done = threading.Event()
        self.cond = threading.Condition()
        self.incoming = bytearray()
        self.in_seq = 0
        self.out_source = outgoing
        self.out_lock = threading.Lock()
        self.out_produced = 0
        self.out_cache: dict[int, bytes] = {}
        self.out_finished = False
        self.out_error = ""
        self._conn: Connection | None = None


class Connection:
    MAX_EVENTS = 512

    def __init__(self, hub: AgentHub, device: str, ip: str, token_hash: str):
        self.hub = hub
        self.device = device
        self.ip = ip
        self.token_hash = token_hash
        self.events: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=self.MAX_EVENTS)
        self.closed = False
        self.replaced = False
        self.jobs: dict[str, Job] = {}

    def signal_close(self) -> None:
        while True:
            try:
                self.events.put_nowait(None)
                return
            except queue.Full:
                with contextlib.suppress(queue.Empty):
                    self.events.get_nowait()


class AgentHub:
    def __init__(self, config, clock):
        self.config = config
        self.clock = clock
        self.backend = getattr(config, "backend", "system")
        self._lock = threading.Lock()
        self._connections: dict[str, Connection] = {}
        self._jobs: dict[str, Job] = {}
        self._recent: OrderedDict[str, tuple[str, str]] = OrderedDict()
        self.on_hello = None  # (device, ip, result) -> None
        self.on_disconnect = None  # (device, ip) -> None
        self.patching: Any = None  # bound by the container
        self.monitoring: Any = None
        self._fake_fs: dict[str, dict[str, Any]] | None = None

    # ------------------------------------------------------------------ helpers
    def _now(self) -> int:
        return int(self.clock.time())

    def is_fake(self, device: str = "") -> bool:
        return self.backend == "fake" and (not device or device == "office-pc")

    def reachable(self, device: str) -> bool:
        if self.is_fake(device):
            return True
        with self._lock:
            conn = self._connections.get(device)
            return conn is not None and not conn.closed

    def connected(self) -> list[str]:
        with self._lock:
            return sorted(self._connections)

    def _remember_locked(self, job_id: str, device: str, state: str) -> None:
        self._recent[job_id] = (device, state)
        while len(self._recent) > RECENT_IDS:
            self._recent.popitem(last=False)

    def _finish_locked(
        self, job: Job, state: str, result: dict[str, Any] | None = None, error: str = ""
    ) -> bool:
        if job.state != "pending":
            return False
        job.state = state
        job.result = result
        job.error = error
        if job._conn is not None:
            job._conn.jobs.pop(job.id, None)
        self._jobs.pop(job.id, None)
        self._remember_locked(job.id, job.device, state)
        return True

    def _notify(self, job: Job) -> None:
        job.done.set()
        with job.cond:
            job.cond.notify_all()

    def _finish(self, job: Job, state: str, result: dict[str, Any] | None = None, error: str = "") -> bool:
        with self._lock:
            ok = self._finish_locked(job, state, result, error)
        if ok:
            self._notify(job)
        return ok

    def _fail_jobs(self, jobs: list[Job], error: str) -> None:
        for job in jobs:
            self._finish(job, "failed", error=error)

    # ------------------------------------------------------------------ connections
    def connect(self, device: str, ip: str, token_hash: str) -> Connection:
        device = str(device or "").strip()[:60]
        if not device:
            raise AgentError("forbidden", "No device for this token.", 403)
        old_jobs: list[Job] = []
        with self._lock:
            old = self._connections.get(device)
            if old is None and len(self._connections) >= MAX_PCS:
                raise AgentError("too_many_pcs", "At most %d PCs can be connected at once." % MAX_PCS, 503)
            if old is not None:
                old.closed = True
                old.replaced = True
                old_jobs = list(old.jobs.values())
                old.signal_close()
            conn = Connection(self, device, str(ip or "-"), str(token_hash or ""))
            self._connections[device] = conn
        # A job that was still waiting on the old connection is failed, never sent again.
        self._fail_jobs(old_jobs, "The PC connected again before answering. Check whether the job was done.")
        if not self.is_fake(device):
            threading.Thread(
                target=self._hello, args=(conn,), name="agent-hello-%s" % device, daemon=True
            ).start()
        return conn

    def disconnect(self, conn: Connection) -> None:
        jobs: list[Job] = []
        was_current = False
        with self._lock:
            if self._connections.get(conn.device) is conn:
                self._connections.pop(conn.device, None)
                was_current = True
            conn.closed = True
            conn.signal_close()
            jobs = list(conn.jobs.values())
        self._fail_jobs(jobs, "The PC disconnected before it answered.")
        if was_current and self.on_disconnect is not None:
            try:
                self.on_disconnect(conn.device, conn.ip)
            except Exception as e:  # noqa: BLE001 - cleanup must never break disconnecting
                log.warning("agent disconnect callback for %s failed: %s", conn.device, e)

    def current(self, conn: Connection) -> bool:
        with self._lock:
            return self._connections.get(conn.device) is conn and not conn.closed

    def _hello(self, conn: Connection) -> None:
        if not self.current(conn):
            return
        try:
            result = self.call(conn.device, "hello", {}, timeout=15)
        except Exception as e:  # noqa: BLE001 - the PC may go away right after connecting
            log.info("agent hello from %s failed: %s: %s", conn.device, type(e).__name__, str(e)[:200])
            return
        if self.current(conn) and self.on_hello is not None:
            try:
                self.on_hello(conn.device, conn.ip, result)
            except Exception as e:  # noqa: BLE001
                log.warning("agent hello callback for %s failed: %s", conn.device, e)

    def send_event(self, job: Job, event: str, data: dict[str, Any]) -> None:
        conn = job._conn
        if conn is None:
            raise AgentError("not_connected", "The PC is not connected.", 409)
        with self._lock:
            if job.state != "pending" or conn.closed:
                raise AgentError("not_connected", "The PC is not connected.", 409)
            try:
                conn.events.put_nowait({"event": event, "data": data})
            except queue.Full:
                raise AgentError("busy", "The PC connection is backed up.", 503) from None

    # ------------------------------------------------------------------ jobs
    def start(
        self,
        device: str,
        op: str,
        input_obj: dict[str, Any] | None = None,
        *,
        timeout: int = 60,
        terminal: bool = False,
        outgoing: Any = None,
    ) -> Job:
        input_obj = input_obj or {}
        timeout = self._whole_timeout(timeout)
        if op == "term.open":
            timeout = min(timeout, MAX_TERMINAL_SECS)
        if self.is_fake(device):
            if op != "files.read" or terminal:
                raise AgentError("not_supported", "The demo PC runs jobs internally.", 409)
            body = bytearray()
            result = self._fake_call(op, input_obj, sink=body.extend)
            job = Job(device, op, input_obj, timeout, terminal=False, outgoing=outgoing)
            job.incoming += body
            with self._lock:
                job.state = "done"
                job.result = result
            job.done.set()
            return job
        with self._lock:
            conn = self._connections.get(device)
            if conn is None or conn.closed:
                raise AgentError("not_connected", "%s is not connected." % device, 409)
            total = sum(1 for j in conn.jobs.values() if j.state == "pending")
            terms = sum(1 for j in conn.jobs.values() if j.terminal and j.state == "pending")
            if total >= MAX_JOBS:
                raise AgentError("too_many", "This PC is busy with other jobs. Try again shortly.", 409)
            if terminal and terms >= MAX_TERMINALS:
                raise AgentError("too_many", "Two terminals are already open on this PC.", 409)
            job = Job(device, op, input_obj, timeout, terminal=terminal, outgoing=outgoing)
            job._conn = conn
            conn.jobs[job.id] = job
            self._jobs[job.id] = job
            conn.events.put(
                {
                    "event": "job",
                    "data": {"id": job.id, "op": op, "input": input_obj, "timeout": timeout},
                }
            )
        return job

    @staticmethod
    def _whole_timeout(timeout: Any) -> int:
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise AgentError("invalid_input", "timeout must be a whole number of seconds.", 400)
        value = float(timeout)
        if not math.isfinite(value) or value <= 0 or value != int(value):
            raise AgentError("invalid_input", "timeout must be a whole number of seconds.", 400)
        return int(value)

    def wait(self, job: Job) -> dict[str, Any]:
        wait_for = max(0.0, job.deadline - time.monotonic())
        job.done.wait(wait_for)
        if not job.done.is_set():
            cancelled = self.cancel(job, "The PC did not answer in time.", state="timeout")
            if not job.done.wait(0.2 if cancelled else 0.0):
                raise AgentError("timeout", "%s did not answer in time." % job.device, 504)
        if job.state == "done":
            return dict(job.result or {})
        if job.state == "timeout":
            raise AgentError("timeout", job.error or "%s did not answer in time." % job.device, 504)
        if job.state == "cancelled":
            raise AgentError("cancelled", job.error or "The job was cancelled.", 409)
        raise AgentError("agent_failed", job.error or "The PC could not do that.", 502)

    def call(
        self,
        device: str,
        op: str,
        input_obj: dict[str, Any] | None = None,
        *,
        timeout: int = 60,
        outgoing: Any = None,
    ) -> dict[str, Any]:
        if self.is_fake(device):
            data = b""
            if outgoing is not None:
                parts = []
                while True:
                    chunk = outgoing.read(MAX_PIECE)
                    if not chunk:
                        break
                    parts.append(bytes(chunk))
                data = b"".join(parts)
            return self._fake_call(op, input_obj or {}, data)
        job = self.start(device, op, input_obj, timeout=timeout, outgoing=outgoing)
        return self.wait(job)

    def cancel(self, job: Job, reason: str = "cancelled", *, state: str = "cancelled") -> bool:
        conn = job._conn
        with self._lock:
            if job.state != "pending":
                return False
            self._finish_locked(job, state, error=reason)
        if conn is not None and not conn.closed:
            conn.events.put({"event": "cancel", "data": {"id": job.id}})
        self._notify(job)
        return True

    # ------------------------------------------------------------------ from the PC
    def _lookup(self, job_id: str, device: str) -> Job:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is not None:
                if job.device != device:
                    raise AgentError("not_found", "No such job.", 404)
                return job
            recent = self._recent.get(job_id)
            if recent is None or recent[0] != device:
                raise AgentError("not_found", "No such job.", 404)
            raise AgentError("already_used", "That job is no longer waiting for an answer.", 409)

    def post_result(self, job_id: str, device: str, body: Any) -> None:
        if not isinstance(body, dict):
            raise AgentError("invalid_input", "The result must be a JSON object.", 400)
        ok = body.get("ok")
        if not isinstance(ok, bool):
            raise AgentError("invalid_input", "ok must be true or false.", 400)
        result: dict[str, Any] = {}
        error = ""
        if ok:
            raw = body.get("result", {})
            if not isinstance(raw, dict):
                raise AgentError("invalid_input", "result must be a JSON object.", 400)
            result = raw
        else:
            raw_err = body.get("error")
            if not isinstance(raw_err, str) or not raw_err.strip():
                raise AgentError("invalid_input", "error must say in plain words what failed.", 400)
            error = " ".join(raw_err.split())[:500]
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                recent = self._recent.get(job_id)
                if recent is None or recent[0] != device:
                    raise AgentError("not_found", "No such job.", 404)
                raise AgentError("already_used", "That result was already received.", 409)
            if job.device != device:
                raise AgentError("not_found", "No such job.", 404)
            if job.state != "pending":
                raise AgentError("already_used", "That result was already received.", 409)
            self._finish_locked(job, "done" if ok else "failed", result if ok else None, error)
        self._notify(job)

    def post_data(self, job_id: str, device: str, seq: int, data: bytes) -> None:
        if seq < 0:
            raise AgentError("invalid_input", "seq must be a whole number from 0.", 400)
        if len(data) > MAX_PIECE:
            raise AgentError("too_large", "A data piece is at most 1 MiB.", 413)
        job = self._lookup(job_id, device)
        with job.cond:
            if job.state != "pending":
                raise AgentError("already_used", "That job is no longer waiting for data.", 409)
            if seq != job.in_seq:
                raise AgentError("bad_sequence", "Pieces must arrive in order, starting at 0.", 409)
            deadline = time.monotonic() + 30
            while len(job.incoming) + len(data) > MAX_BUFFER and job.state == "pending":
                if time.monotonic() > deadline:
                    raise AgentError("busy", "The server is not reading the data right now.", 429)
                job.cond.wait(0.5)
            if job.state != "pending":
                raise AgentError("already_used", "That job is no longer waiting for data.", 409)
            if seq != job.in_seq:  # the same piece, sent again, got in while this one waited
                raise AgentError("bad_sequence", "Pieces must arrive in order, starting at 0.", 409)
            job.incoming += data
            job.in_seq += 1
            job.cond.notify_all()

    def get_data(self, job_id: str, device: str, seq: int) -> bytes | None:
        if seq < 0:
            raise AgentError("invalid_input", "seq must be a whole number from 0.", 400)
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                recent = self._recent.get(job_id)
                if recent is None or recent[0] != device:
                    raise AgentError("not_found", "No such job.", 404)
                return None  # finished: the PC stops asking
            if job.device != device:
                raise AgentError("not_found", "No such job.", 404)
        with job.out_lock:
            if job.out_finished:
                if seq in job.out_cache:
                    return job.out_cache[seq]
                if seq == job.out_produced:
                    return None
                raise AgentError("bad_sequence", "Pieces must be requested in order.", 409)
            if seq < job.out_produced:
                piece = job.out_cache.get(seq)
                if piece is not None:
                    return piece
                raise AgentError("bad_sequence", "That piece is no longer available.", 409)
            if seq > job.out_produced:
                raise AgentError("bad_sequence", "Pieces must be requested in order.", 409)
            if job.out_source is None:
                job.out_finished = True
                return None
            parts: list[bytes] = []
            left = MAX_PIECE
            try:
                while left > 0:
                    chunk = job.out_source.read(left)
                    if not chunk:
                        break
                    if not isinstance(chunk, (bytes, bytearray, memoryview)):
                        raise TypeError("the source did not return bytes")
                    piece = bytes(chunk)
                    parts.append(piece)
                    left -= len(piece)
            except Exception as e:  # noqa: BLE001 - a broken source fails the job, not the server
                job.out_error = "Could not read the file to send."
                job.out_finished = True
                self._finish(job, "failed", error=job.out_error)
                log.warning("agent job %s source failed: %s", job.id, e)
                return None
            if not parts:
                job.out_finished = True
                return None
            out = b"".join(parts)
            job.out_cache[seq] = out
            job.out_produced += 1
            # Keep only the newest few pieces for a retried request.
            while len(job.out_cache) > 4:
                job.out_cache.pop(min(job.out_cache))
            return out

    def read_incoming(self, job: Job, max_bytes: int = MAX_PIECE) -> bytes:
        with job.cond:
            while not job.incoming and job.state == "pending":
                job.cond.wait(1.0)
            if job.incoming:
                n = min(max_bytes, len(job.incoming))
                data = bytes(job.incoming[:n])
                del job.incoming[:n]
                job.cond.notify_all()
                return data
            return b""

    def send_input(self, job: Job, data: bytes) -> None:
        self.send_event(job, "input", {"id": job.id, "data": base64.b64encode(data).decode("ascii")})

    def send_resize(self, job: Job, cols: int, rows: int) -> None:
        self.send_event(job, "resize", {"id": job.id, "cols": int(cols), "rows": int(rows)})

    # ------------------------------------------------------------------ demo PC
    def _fake_tree(self) -> dict[str, dict[str, Any]]:
        if self._fake_fs is not None:
            return self._fake_fs
        now = self._now()
        tree: dict[str, dict[str, Any]] = {}

        def folder(path: str) -> None:
            tree[path] = {"kind": "dir", "modified": now - 3600}

        def file(path: str, data: bytes) -> None:
            tree[path] = {"kind": "file", "data": data, "modified": now - 1800}

        for p in (
            "C:/",
            "C:/Users/",
            "C:/Users/Reception/",
            "C:/Users/Reception/Documents/",
            "C:/Users/Reception/Desktop/",
            "C:/Projects/",
            "D:/",
            "D:/Backups/",
        ):
            folder(p)
        file("C:/Users/Reception/Documents/notes.txt", b"Reception desk notes\n\nPrinter: 10.8.0.20\n")
        file("C:/Users/Reception/Documents/shift-plan.csv", b"name,shift\nMaya,Mon-Fri\n")
        file("C:/Users/Reception/Desktop/todo.txt", b"Call the supplier\nRenew the certificate\n")
        file("C:/Projects/readme.txt", b"Office PC demo files (Demo data).\n")
        file("D:/Backups/last.txt", b"Last backup: yesterday 02:00\n")
        self._fake_fs = tree
        return tree

    @staticmethod
    def _fake_norm(path: str, *, folder: bool = False) -> str:
        raw = str(path or "").replace("\\", "/").strip()
        if not raw:
            return ""
        if not (len(raw) >= 2 and raw[1] == ":" and raw[0].isalpha()):
            raise AgentError("invalid_input", "A Windows path starts with a drive, such as C:\\Users.", 400)
        segs = [x for x in raw[2:].split("/") if x]
        if any(x in (".", "..") for x in segs):
            raise AgentError("invalid_input", "That path is not valid.", 400)
        out = raw[0].upper() + ":" + ("/" + "/".join(segs) if segs else "")
        if folder or raw.endswith("/"):
            out += "/"
        return out

    def _fake_call(
        self, op: str, inp: dict[str, Any], data: bytes = b"", *, sink: Any = None
    ) -> dict[str, Any]:
        if not self.is_fake("office-pc") and self.backend == "fake":
            raise AgentError("not_connected", "That PC is not connected.", 409)
        tree = self._fake_tree()
        now = self._now()

        def entry(path: str, e: dict[str, Any]) -> dict[str, Any]:
            name = path.rstrip("/").rsplit("/", 1)[-1] or path
            return {
                "name": name,
                "type": "dir" if e["kind"] == "dir" else "file",
                "size": 0 if e["kind"] == "dir" else len(e["data"]),
                "mtime": e["modified"],
            }

        def winpath(path: str) -> str:
            raw = path.rstrip("/")
            if not raw:
                return ""
            if len(raw) == 2 and raw[1] == ":":
                return raw + "\\"
            return raw.replace("/", "\\")

        def node(path: str) -> dict[str, Any] | None:
            found = tree.get(path)
            if found is None and not path.endswith("/"):
                found = tree.get(path + "/")
            return found

        if op == "hello":
            return {
                "computer": "OFFICE-PC",
                "edition": "Windows 11 Pro",
                "version": "10.0.26100",
                "app_version": "1.1.0",
                "user": "Reception",
                "is_admin": False,
                "restart_pending": False,
            }
        if op in ("power.restart", "power.shutdown", "power.cancel", "lock"):
            return {"ok": True}
        if op == "files.list":
            path = self._fake_norm(inp.get("path", ""), folder=True)
            if not path:
                drives = [
                    {"name": "C:", "type": "dir", "size": 0, "mtime": now},
                    {"name": "D:", "type": "dir", "size": 0, "mtime": now},
                ]
                return {"path": "", "entries": drives, "truncated": False}
            if path not in tree or tree[path]["kind"] != "dir":
                raise AgentError("not_found", "There is no folder %s." % path.rstrip("/"), 404)
            rows: list[dict[str, Any]] = []
            for p, item in tree.items():
                if p != path and p.startswith(path) and "/" not in p[len(path) :].rstrip("/"):
                    rows.append(entry(p, item))
            rows.sort(key=lambda row: (row["type"] != "dir", row["name"].lower()))
            return {"path": winpath(path), "entries": rows, "truncated": False}
        if op in ("files.stat",):
            path = self._fake_norm(inp.get("path", ""))
            found = node(path)
            if found is None:
                raise AgentError("not_found", "That item is not there.", 404)
            out = entry(path, found)
            out["path"] = winpath(path)
            return out
        if op == "files.read":
            path = self._fake_norm(inp.get("path", ""))
            found = node(path)
            if found is None or found["kind"] != "file":
                raise AgentError("not_found", "That file is not there.", 404)
            offset = max(0, int(inp.get("offset") or 0))
            body = bytes(found["data"][offset:])
            if sink is not None:
                sink(body)
            return {"size": len(body), "sha256": hashlib.sha256(body).hexdigest()}
        if op == "files.write":
            path = self._fake_norm(inp.get("path", ""))
            payload = bytes(data)
            parent = path.rsplit("/", 1)[0] + "/"
            if parent not in tree:
                raise AgentError("not_found", "The folder is not there.", 404)
            if "size" in inp and inp["size"] is not None and int(inp["size"]) != len(payload):
                raise AgentError("invalid_input", "Not all of the file arrived, or too much of it.", 400)
            tree[path] = {"kind": "file", "data": payload, "modified": now}
            return {"size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
        if op == "files.mkdir":
            path = self._fake_norm(inp.get("path", ""), folder=True)
            parent = path.rstrip("/").rsplit("/", 1)[0] + "/"
            if parent not in tree:
                raise AgentError("not_found", "The folder above is not there.", 404)
            tree[path] = {"kind": "dir", "modified": now}
            return {}
        if op == "files.rename":
            src = self._fake_norm(inp.get("path", ""))
            dst = self._fake_norm(inp.get("to", ""))
            if node(src) is None:
                raise AgentError("not_found", "That item is not there.", 404)
            if node(dst) is not None:
                raise AgentError("already_exists", "That name is already used.", 409)
            moved = {p: e for p, e in tree.items() if p == src or p.startswith(src.rstrip("/") + "/")}
            if not moved:  # a folder asked without its trailing slash
                src = src.rstrip("/") + "/"
                moved = {p: e for p, e in tree.items() if p == src or p.startswith(src)}
            for p in moved:
                del tree[p]
            for p, e in moved.items():
                tree[dst.rstrip("/") + p[len(src.rstrip("/")) :]] = e
            return {}
        if op == "files.delete":
            path = self._fake_norm(inp.get("path", ""))
            if node(path) is None:
                raise AgentError("not_found", "That item is not there.", 404)
            for p in [p for p in tree if p == path or p.startswith(path.rstrip("/") + "/")]:
                del tree[p]
            return {"recycled": True}
        raise AgentError("not_supported", "That job is not available on the demo PC.", 409)


# ------------------------------------------------------------------ outside metrics: strict checks
def _is_num(value: Any) -> TypeGuard[int | float]:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _clean_text(value: Any, limit: int, what: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise AgentError("invalid_metrics", "%s must be text." % what, 400)
    text = value.strip()
    if not allow_empty and not text:
        raise AgentError("invalid_metrics", "%s must not be empty." % what, 400)
    if len(text) > limit:
        raise AgentError("invalid_metrics", "%s is too long." % what, 400)
    if any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise AgentError("invalid_metrics", "%s has control characters." % what, 400)
    return text


def _int_in(value: Any, lo: int, hi: int, what: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not lo <= value <= hi:
        raise AgentError("invalid_metrics", "%s must be a whole number from %d to %d." % (what, lo, hi), 400)
    return int(value)


def _pct(value: Any, what: str) -> float:
    if not _is_num(value) or not 0 <= float(value) <= 100:
        raise AgentError("invalid_metrics", "%s must be a number from 0 to 100." % what, 400)
    return round(float(value), 1)


def _mount(row: Any, what: str) -> dict[str, Any]:
    if not isinstance(row, dict):
        raise AgentError("invalid_metrics", "%s must be an object." % what, 400)
    allowed = {"mount", "device", "total", "used", "free", "pct"}
    unknown = set(row) - allowed
    if unknown:
        raise AgentError("invalid_metrics", "%s has an unknown field: %s." % (what, sorted(unknown)[0]), 400)
    mount = _clean_text(row.get("mount"), 260, what + ".mount")
    total = _int_in(row.get("total"), 0, 2**53, what + ".total")
    used = _int_in(row.get("used"), 0, 2**53, what + ".used")
    free = _int_in(row.get("free", max(0, total - used)), 0, 2**53, what + ".free")
    if used > total or free > total:
        raise AgentError("invalid_metrics", "%s used and free cannot exceed total." % what, 400)
    pct = _pct(row.get("pct"), what + ".pct")
    device = _clean_text(row.get("device", ""), 260, what + ".device", allow_empty=True)
    return {"mount": mount, "device": device, "total": total, "used": used, "free": free, "pct": pct}


def _process(row: Any, index: int) -> dict[str, Any]:
    what = "processes[%d]" % index
    if not isinstance(row, dict):
        raise AgentError("invalid_metrics", "%s must be an object." % what, 400)
    unknown = set(row) - {"name", "cpu", "mem"}
    if unknown:
        raise AgentError("invalid_metrics", "%s has an unknown field: %s." % (what, sorted(unknown)[0]), 400)
    name = _clean_text(row.get("name"), 120, what + ".name")
    if not _is_num(row.get("cpu")) or not 0 <= float(row["cpu"]) <= 100:
        raise AgentError("invalid_metrics", "%s.cpu must be a number from 0 to 100." % what, 400)
    mem = _int_in(row.get("mem"), 0, 2**53, what + ".mem")
    return {"name": name, "cpu": round(float(row["cpu"]), 1), "mem": mem}


def validate_metrics(raw: Any, now: int) -> dict[str, Any]:
    """Check the fields of metrics sent by an outside PC and return the Linux-compatible payload.
    A bad or unknown part is left out and logged, never the whole sample; a sample with no
    readings left is refused."""
    if not isinstance(raw, dict):
        raise AgentError("invalid_metrics", "Metrics must be a JSON object.", 400)
    dropped: set[tuple[str, str]] = set()

    def drop(what: str, message: str) -> None:
        key = (what, message)
        if key in dropped:
            return
        dropped.add(key)
        log.warning("metrics: %.80r left out: %.200r", what, message)

    allowed = {
        "schema",
        "ts",
        "host",
        "cpu",
        "mem",
        "disk",
        "load",
        "network",
        "temperature",
        "processes",
        "services",
        "vpn",
    }
    for key in sorted(set(raw) - allowed):
        drop("field %s" % key, "Unknown metrics field.")
    if "schema" in raw and raw["schema"] != 1:
        drop("schema", "schema must be 1.")
    if "ts" in raw and (not _is_num(raw["ts"]) or not 0 <= float(raw["ts"]) <= 1e12):
        drop("ts", "ts must be an epoch time.")
    out: dict[str, Any] = {"schema": 1, "ts": int(now)}
    if "host" in raw:
        host = raw["host"]
        if not isinstance(host, dict):
            drop("host", "host must be an object.")
        else:
            host_allowed = {"name", "os", "vcpus", "ram_total", "uptime"}
            for key in sorted(set(host) - host_allowed):
                drop("host.%s" % key, "Unknown host field.")
            hout: dict[str, Any] = {}
            for key, limit, allow_empty in (("name", 120, True), ("os", 120, True)):
                if key in host:
                    try:
                        hout[key] = _clean_text(host[key], limit, "host." + key, allow_empty=allow_empty)
                    except AgentError as e:
                        drop("host." + key, e.message)
            if "vcpus" in host:
                try:
                    hout["vcpus"] = _int_in(host["vcpus"], 1, 1024, "host.vcpus")
                except AgentError as e:
                    drop("host.vcpus", e.message)
            if "ram_total" in host:
                try:
                    hout["ram_total"] = _int_in(host["ram_total"], 0, 2**53, "host.ram_total")
                except AgentError as e:
                    drop("host.ram_total", e.message)
            if "uptime" in host:
                try:
                    hout["uptime"] = _int_in(host["uptime"], 0, 10**12, "host.uptime")
                except AgentError as e:
                    drop("host.uptime", e.message)
            if hout:
                out["host"] = hout
    if "cpu" in raw:
        try:
            out["cpu"] = _pct(raw["cpu"], "cpu")
        except AgentError as e:
            drop("cpu", e.message)
    if "mem" in raw:
        mem = raw["mem"]
        if not isinstance(mem, dict):
            drop("mem", "mem must be an object.")
        else:
            for key in sorted(set(mem) - {"used", "total", "pct"}):
                drop("mem.%s" % key, "Unknown mem field.")
            try:
                total = _int_in(mem.get("total"), 1, 2**53, "mem.total")
                used = _int_in(mem.get("used"), 0, 2**53, "mem.used")
                if used > total:
                    raise AgentError("invalid_metrics", "mem.used cannot be more than mem.total.", 400)
                pct = _pct(mem.get("pct", round(100.0 * used / total, 1)), "mem.pct")
                out["mem"] = {"used": used, "total": total, "pct": pct}
            except AgentError as e:
                drop("mem", e.message)
    if "disk" in raw:
        disk = raw["disk"]
        if not isinstance(disk, dict):
            drop("disk", "disk must be an object.")
        else:
            for key in sorted(set(disk) - {"root", "worst", "mounts"}):
                drop("disk.%s" % key, "Unknown disk field.")
            mounts: list[dict[str, Any]] = []
            mounts_raw = disk.get("mounts")
            if mounts_raw is not None:
                if not isinstance(mounts_raw, list) or len(mounts_raw) > 32:
                    drop("disk.mounts", "disk.mounts must be a list of at most 32 mounts.")
                else:
                    for i, row in enumerate(mounts_raw):
                        try:
                            mounts.append(_mount(row, "disk.mounts[%d]" % i))
                        except AgentError as e:
                            drop("disk.mounts[%d]" % i, e.message)
            root: dict[str, Any] | None = None
            worst: dict[str, Any] | None = None
            if "root" in disk:
                try:
                    root = _mount(disk["root"], "disk.root")
                except AgentError as e:
                    drop("disk.root", e.message)
            if "worst" in disk:
                try:
                    worst = _mount(disk["worst"], "disk.worst")
                except AgentError as e:
                    drop("disk.worst", e.message)
            if root is None and mounts:
                root = next((m for m in mounts if m["mount"] == "/"), mounts[0])
            if worst is None:
                if mounts:
                    worst = max(mounts, key=lambda m: m["pct"])
                elif root is not None:
                    worst = root
            if root is not None:
                if not mounts:
                    mounts = [root]
                elif not any(m["mount"] == root["mount"] for m in mounts):
                    mounts.insert(0, root)
                out["disk"] = {"root": root, "worst": worst or root, "mounts": mounts[:32]}
    if "processes" in raw:
        rows = raw["processes"]
        if not isinstance(rows, list) or len(rows) > 50:
            drop("processes", "processes must be a list of at most 50.")
        else:
            procs: list[dict[str, Any]] = []
            for i, row in enumerate(rows):
                try:
                    procs.append(_process(row, i))
                except AgentError as e:
                    drop("processes[%d]" % i, e.message)
            if procs:
                out["processes"] = procs[:20]
    if "network" in raw:
        net = raw["network"]
        nout: list[dict[str, Any]] = []

        def net_row(row: Any, what: str, name: Any = None) -> dict[str, Any]:
            if not isinstance(row, dict):
                raise AgentError("invalid_metrics", "%s must be an object." % what, 400)
            unknown = set(row) - {"name", "rx", "tx", "up"}
            if unknown:
                raise AgentError("invalid_metrics", "Unknown network field: %s." % sorted(unknown)[0], 400)
            item: dict[str, Any] = {
                "name": _clean_text(name if name is not None else row.get("name"), 120, what + ".name"),
                "rx": _int_in(row.get("rx", 0), 0, 2**53, what + ".rx"),
                "tx": _int_in(row.get("tx", 0), 0, 2**53, what + ".tx"),
            }
            if "up" in row:
                if not isinstance(row["up"], bool):
                    raise AgentError("invalid_metrics", "%s.up must be true or false." % what, 400)
                item["up"] = row["up"]
            return item

        if isinstance(net, dict) and ({"rx_bytes", "tx_bytes"} & set(net)):
            extra = set(net) - {"rx_bytes", "tx_bytes"}
            if extra:
                drop("network", "Unknown network field: %s." % sorted(extra)[0])
            else:
                try:
                    rx = _int_in(net.get("rx_bytes"), 0, 2**53, "network.rx_bytes")
                    tx = _int_in(net.get("tx_bytes"), 0, 2**53, "network.tx_bytes")
                    nout.append({"name": "Total", "rx": rx, "tx": tx})
                except AgentError as e:
                    drop("network", e.message)
        elif isinstance(net, dict):
            for key, value in net.items():
                if not isinstance(value, dict):
                    drop("network.%s" % key, "must be an object.")
                    continue
                try:
                    nout.append(net_row(value, "network.%s" % key, name=key))
                except AgentError as e:
                    drop("network.%s" % key, e.message)
        elif isinstance(net, list):
            if len(net) > 32:
                drop("network", "network has too many entries.")
            else:
                for i, row in enumerate(net):
                    try:
                        nout.append(net_row(row, "network[%d]" % i))
                    except AgentError as e:
                        drop("network[%d]" % i, e.message)
        else:
            drop("network", "network must be an object or a list.")
        if nout:
            out["network"] = nout
    if "temperature" in raw:
        temp = raw["temperature"]
        trows: list[Any] | None
        if isinstance(temp, dict):
            trows = [{"name": k, **v} if isinstance(v, dict) else v for k, v in temp.items()]
        elif isinstance(temp, list):
            trows = temp
        else:
            drop("temperature", "temperature must be an object or a list.")
            trows = None
        if trows is not None:
            if len(trows) > 32:
                drop("temperature", "temperature has too many entries.")
            else:
                tout: list[dict[str, Any]] = []
                for i, row in enumerate(trows):
                    what = "temperature[%d]" % i
                    try:
                        if not isinstance(row, dict):
                            raise AgentError("invalid_metrics", "%s must be an object." % what, 400)
                        unknown = set(row) - {"name", "celsius"}
                        if unknown:
                            raise AgentError(
                                "invalid_metrics",
                                "Unknown temperature field: %s." % sorted(unknown)[0],
                                400,
                            )
                        c = row.get("celsius")
                        if not _is_num(c) or not -100 <= float(c) <= 200:
                            raise AgentError(
                                "invalid_metrics", "%s.celsius must be a temperature." % what, 400
                            )
                        tout.append(
                            {
                                "name": _clean_text(row.get("name"), 120, what + ".name"),
                                "celsius": round(float(c), 1),
                            }
                        )
                    except AgentError as e:
                        drop(what, e.message)
                if tout:
                    out["temperature"] = tout
    if "load" in raw:
        load = raw["load"]
        if not isinstance(load, dict):
            drop("load", "load must be an object.")
        else:
            for key in sorted(set(load) - {"one", "five", "fifteen"}):
                drop("load.%s" % key, "Unknown load field.")
            lout: dict[str, float] = {}
            for key in ("one", "five", "fifteen"):
                if key in load:
                    if not _is_num(load[key]) or not 0 <= float(load[key]) <= 1e6:
                        drop("load." + key, "load.%s is out of range." % key)
                    else:
                        lout[key] = round(float(load[key]), 2)
            if lout:
                out["load"] = lout
    if "services" in raw:
        rows = raw["services"]
        if not isinstance(rows, list) or len(rows) > 32:
            drop("services", "services must be a list of at most 32.")
        else:
            sout: list[dict[str, Any]] = []
            for i, row in enumerate(rows):
                what = "services[%d]" % i
                try:
                    if not isinstance(row, dict) or set(row) - {"name", "state"}:
                        raise AgentError("invalid_metrics", "%s is not a service." % what, 400)
                    sout.append(
                        {
                            "name": _clean_text(row.get("name"), 80, what + ".name"),
                            "state": _clean_text(row.get("state"), 20, what + ".state"),
                        }
                    )
                except AgentError as e:
                    drop(what, e.message)
            if sout:
                out["services"] = sout
    if "vpn" in raw:  # what the app's own VPN has in place
        vpn = raw["vpn"]
        if isinstance(vpn, dict) and all(isinstance(vpn.get(k), bool) for k in ("dns", "kill")):
            out["vpn"] = {"dns": vpn["dns"], "kill": vpn["kill"]}
        else:
            drop("vpn", "vpn must say true or false for dns and kill.")
    if not any(key not in ("schema", "ts", "vpn") for key in out):
        raise AgentError("invalid_metrics", "The metrics sample has no readings.", 400)
    return out
