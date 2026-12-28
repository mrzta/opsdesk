"""Terminal sessions in the browser: one `ssh` on a pseudo-terminal per session (Flask-free).

The web layer sends keystrokes in and streams output out (web/blueprints/terminal.py); this keeps
the processes. A session belongs to the browser sign-in that opened it. Its last output is kept, so
a reloaded page or a dropped connection picks up where it was. It ends when the shell exits, when
that sign-in ends, or after a time without a viewer or without typing.
"""

import contextlib
import fcntl
import logging
import os
import pty
import secrets
import select
import signal
import struct
import subprocess
import termios
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any

log = logging.getLogger(__name__)

KEEP = 256 * 1024  # output kept for a viewer that comes back
CHUNK = 32 * 1024
MAX_INPUT = 64 * 1024


class TerminalError(Exception):
    """The message is safe to show."""


def _size(cols: int, rows: int) -> tuple[int, int]:
    return max(20, min(int(cols), 500)), max(5, min(int(rows), 200))


class Session:
    def __init__(self, argv: list[str], *, owner: str, host_id: str, name: str, cols: int, rows: int):
        self.id = secrets.token_urlsafe(16)
        self.owner, self.host_id, self.name = owner, host_id, name
        self.started = time.time()
        self.typed = self.seen = time.monotonic()
        self.reason = ""  # why it was ended, when it was not the shell itself
        self.ended = False
        self.viewer = 0  # number of the newest viewer; an older one stops
        self._at: int | None = None  # how far the viewer has read; None: nobody is watching
        self._buf = bytearray()
        self._base = 0  # stream position of _buf[0]
        self._more = threading.Condition()
        self._write = threading.Lock()
        self._fd, child = pty.openpty()
        try:
            self._winsize(cols, rows)
            env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG", "LC_ALL")}
            self._proc = subprocess.Popen(
                argv,
                stdin=child,
                stdout=child,
                stderr=child,
                start_new_session=True,
                env={**env, "TERM": "xterm-256color"},
            )
        except BaseException:
            os.close(self._fd)
            raise
        finally:
            os.close(child)
        os.set_blocking(self._fd, False)

    # ------------------------------------------------------------ output
    def pump(self) -> int:
        """Read the shell's output until it ends; returns the exit status."""
        code = 1
        try:
            while True:
                with self._more:
                    # A viewer that cannot keep up slows the shell down instead of losing output.
                    while self._at is not None and self._base + len(self._buf) - self._at > KEEP // 2:
                        if not self._more.wait(1.0) and self._proc.poll() is not None:
                            break
                ready, _, _ = select.select([self._fd], [], [], 1.0)
                if not ready:
                    if self._proc.poll() is not None:
                        break
                    continue
                try:
                    data = os.read(self._fd, CHUNK)
                except BlockingIOError:
                    continue
                except OSError:  # Linux: the other side is closed
                    break
                if not data:
                    break
                with self._more:
                    self._buf += data
                    if len(self._buf) > KEEP:
                        cut = len(self._buf) - KEEP
                        del self._buf[:cut]
                        self._base += cut
                    self._more.notify_all()
        finally:
            try:
                code = self._proc.wait(5)
            except subprocess.TimeoutExpired:
                self._signal(signal.SIGKILL)
                code = self._proc.wait()
            with self._write, self._more:
                self.ended = True
                with contextlib.suppress(OSError):
                    os.close(self._fd)
                self._more.notify_all()
        return code

    @property
    def end(self) -> int:
        with self._more:
            return self._base + len(self._buf)

    def watch(self, start: int, beat: float = 15.0) -> Iterator[tuple[int, bytes] | None]:
        """Output from stream position `start` as (position after it, bytes); None as a heartbeat.
        Stops when the session has ended or a newer viewer took over."""
        with self._more:
            self.viewer += 1
            me = self.viewer
            at = min(max(start, self._base), self._base + len(self._buf))
            self._at = at
            self._more.notify_all()
        try:
            while True:
                with self._more:
                    if self.viewer != me:
                        return
                    self.seen = time.monotonic()
                    at = max(at, self._base)
                    self._at = at
                    self._more.notify_all()
                    data = bytes(self._buf[at - self._base : at - self._base + CHUNK])
                    if not data:
                        if self.ended:
                            return
                        self._more.wait(beat)
                        if self.viewer != me:
                            return
                        data = bytes(self._buf[max(at, self._base) - self._base :][:CHUNK])
                        at = max(at, self._base)
                at += len(data)
                yield (at, data) if data else None
        finally:
            with self._more:
                if self.viewer == me:
                    self._at = None
                    self.seen = time.monotonic()
                    self._more.notify_all()

    @property
    def watched(self) -> bool:
        return self._at is not None

    # ------------------------------------------------------------- input
    def type(self, data: bytes) -> None:
        if len(data) > MAX_INPUT:
            raise TerminalError("That is too much to paste at once (64 KB at most).")
        until = time.monotonic() + 5
        with self._write:
            if self.ended:
                raise TerminalError("This session has ended.")
            self.typed = time.monotonic()
            while data:
                if time.monotonic() > until:
                    raise TerminalError("The server is not taking input right now.")
                _, ready, _ = select.select([], [self._fd], [], 0.5)
                if not ready:
                    continue
                try:
                    data = data[os.write(self._fd, data[:4096]) :]
                except BlockingIOError:
                    continue
                except OSError as e:
                    raise TerminalError("This session has ended.") from e

    def _winsize(self, cols: int, rows: int) -> None:
        cols, rows = _size(cols, rows)
        fcntl.ioctl(self._fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def resize(self, cols: int, rows: int) -> None:
        with self._write:
            if not self.ended:
                self._winsize(cols, rows)
                self._signal(signal.SIGWINCH)  # ssh has no controlling terminal, so nobody else tells it

    def _signal(self, sig: int) -> None:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(self._proc.pid, sig)

    def close(self, reason: str = "") -> None:
        """Hang up; the pump notices, and records the end."""
        if not self.ended and self._proc.poll() is None:
            self.reason = self.reason or reason
            self._signal(signal.SIGHUP)
            self._signal(signal.SIGTERM)


class AgentSession:
    """A terminal on a Windows PC, driven by an agent job through the same interface as Session."""

    def __init__(self, agent, job, *, owner: str, host_id: str, name: str, cols: int, rows: int):
        self.id = secrets.token_urlsafe(16)
        self.owner, self.host_id, self.name = owner, host_id, name
        self.agent, self.job = agent, job
        self.started = time.time()
        self.typed = self.seen = time.monotonic()
        self.reason = ""
        self.ended = False
        self.viewer = 0
        self._at: int | None = None
        self._buf = bytearray()
        self._base = 0
        self._more = threading.Condition()
        self._write = threading.Lock()

    @property
    def end(self) -> int:
        with self._more:
            return self._base + len(self._buf)

    def pump(self) -> int:
        try:
            while True:
                with self._more:
                    while self._at is not None and self._base + len(self._buf) - self._at > KEEP // 2:
                        if self.ended or self.job.state != "pending":
                            break
                        self._more.wait(1.0)
                data = self.agent.read_incoming(self.job, CHUNK)
                if not data:
                    break
                with self._more:
                    self._buf += data
                    if len(self._buf) > KEEP:
                        cut = len(self._buf) - KEEP
                        del self._buf[:cut]
                        self._base += cut
                    self._more.notify_all()
        finally:
            with self._write, self._more:
                if not self.reason:
                    self.reason = self.job.error or (
                        "closed" if self.job.state == "done" else "connection failed or lost"
                    )
                self.ended = True
                self._more.notify_all()
        return 0 if self.job.state == "done" else 1

    def watch(self, start: int, beat: float = 15.0) -> Iterator[tuple[int, bytes] | None]:
        with self._more:
            self.viewer += 1
            me = self.viewer
            at = min(max(start, self._base), self._base + len(self._buf))
            self._at = at
            self._more.notify_all()
        try:
            while True:
                with self._more:
                    if self.viewer != me:
                        return
                    self.seen = time.monotonic()
                    at = max(at, self._base)
                    self._at = at
                    self._more.notify_all()
                    data = bytes(self._buf[at - self._base : at - self._base + CHUNK])
                    if not data:
                        if self.ended:
                            return
                        self._more.wait(beat)
                        if self.viewer != me:
                            return
                        data = bytes(self._buf[max(at, self._base) - self._base :][:CHUNK])
                        at = max(at, self._base)
                at += len(data)
                yield (at, data) if data else None
        finally:
            with self._more:
                if self.viewer == me:
                    self._at = None
                    self.seen = time.monotonic()
                    self._more.notify_all()

    @property
    def watched(self) -> bool:
        return self._at is not None

    def type(self, data: bytes) -> None:
        if len(data) > MAX_INPUT:
            raise TerminalError("That is too much to paste at once (64 KB at most).")
        with self._write:
            if self.ended:
                raise TerminalError("This session has ended.")
            self.typed = time.monotonic()
            try:
                self.agent.send_input(self.job, data)
            except Exception as e:  # noqa: BLE001 - AgentError means the PC went away
                raise TerminalError("This session has ended.") from e

    def resize(self, cols: int, rows: int) -> None:
        cols, rows = _size(cols, rows)
        with self._write:
            if not self.ended:
                with contextlib.suppress(Exception):
                    self.agent.send_resize(self.job, cols, rows)

    def close(self, reason: str = "") -> None:
        if not self.ended:
            self.reason = self.reason or reason
            with contextlib.suppress(Exception):
                self.agent.cancel(self.job, self.reason or "closed")
            with self._more:
                self._more.notify_all()


class TerminalHub:
    MAX = 6
    UNWATCHED = 300.0  # the page was closed or lost its connection
    IDLE = 3600.0  # nobody typed
    SWEEP = 10.0

    def __init__(self, signed_in: Callable[[str], bool]):
        self.signed_in = signed_in  # owner -> its sign-in is still valid
        self._sessions: dict[str, Session | AgentSession] = {}
        self._lock = threading.Lock()
        self._sweeping = False

    def open(
        self,
        argv: list[str],
        *,
        owner: str,
        host_id: str,
        name: str,
        cols: int,
        rows: int,
        on_end: Callable[[Any, int], None],
    ) -> Session:
        with self._lock:
            if len(self._sessions) >= self.MAX:
                raise TerminalError("%d terminals are open already. Close one first." % self.MAX)
            s = Session(argv, owner=owner, host_id=host_id, name=name, cols=cols, rows=rows)
            self._sessions[s.id] = s
            if not self._sweeping:
                self._sweeping = True
                threading.Thread(target=self._sweep, name="terminal-sweep", daemon=True).start()

        def run() -> None:
            code = -1
            try:
                code = s.pump()
            except Exception:
                log.exception("terminal on %s stopped", name)
                s.close("OpsDesk had a problem")
            finally:
                try:
                    on_end(s, code)
                except Exception:
                    log.exception("could not record the end of the terminal on %s", name)
                time.sleep(2)  # a viewer that is just reconnecting still gets the last lines
                with self._lock:
                    self._sessions.pop(s.id, None)

        threading.Thread(target=run, name="terminal-%s" % name, daemon=True).start()
        return s

    def open_agent(
        self,
        agent,
        job,
        *,
        owner: str,
        host_id: str,
        name: str,
        cols: int,
        rows: int,
        on_end: Callable[[Any, int], None],
    ) -> AgentSession:
        with self._lock:
            if len(self._sessions) >= self.MAX:
                raise TerminalError("%d terminals are open already. Close one first." % self.MAX)
            s = AgentSession(agent, job, owner=owner, host_id=host_id, name=name, cols=cols, rows=rows)
            self._sessions[s.id] = s
            if not self._sweeping:
                self._sweeping = True
                threading.Thread(target=self._sweep, name="terminal-sweep", daemon=True).start()

        def run() -> None:
            code = -1
            try:
                code = s.pump()
            except Exception:
                log.exception("agent terminal on %s stopped", name)
                s.close("OpsDesk had a problem")
            finally:
                try:
                    on_end(s, code)
                except Exception:
                    log.exception("could not record the end of the terminal on %s", name)
                time.sleep(2)
                with self._lock:
                    self._sessions.pop(s.id, None)

        threading.Thread(target=run, name="terminal-%s" % name, daemon=True).start()
        return s

    def get(self, sid: str, owner: str) -> Session | AgentSession | None:  # noqa: D401
        """Only the sign-in that opened a session reaches it."""
        with self._lock:
            s = self._sessions.get(sid)
        if s is not None and secrets.compare_digest(s.owner.encode(), owner.encode()):
            return s
        return None

    def listing(self, owner: str) -> list[Session | AgentSession]:
        with self._lock:
            return [s for s in self._sessions.values() if s.owner == owner and not s.ended]

    def _sweep(self) -> None:
        while True:
            time.sleep(self.SWEEP)
            with self._lock:
                rows = list(self._sessions.values())
                if not rows:
                    self._sweeping = False
                    return
            now = time.monotonic()
            for s in rows:
                try:
                    if not self.signed_in(s.owner):
                        s.close("signed out")
                    elif not s.watched and now - s.seen > self.UNWATCHED:
                        s.close("page closed")
                    elif now - s.typed > self.IDLE:
                        s.close("idle for an hour")
                except Exception:
                    log.exception("terminal check failed; closing the session on %s", s.name)
                    s.close("OpsDesk had a problem")
