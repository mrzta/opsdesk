"""Runs opsdesk/backup_agent.py over SSH on managed Linux servers.

Each call streams the script and its JSON request line without buffering stdin,
so `relay` can join a source host and a place host directly through OpsDesk's
pipes without opening a port or storing keys on either server. Passwords and
requests are never logged.
"""

from __future__ import annotations

import contextlib
import errno
import json
import logging
import os
import select
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from opsdesk.remote_hosts import RemoteError, command_argv

COPY_CHUNK = 65536
MAX_ANSWER = 32 * 1024 * 1024
MAX_STDERR = 256 * 1024

# The newest Python OpsDesk keeps on the server, or the system's own where there is none yet.
NEWEST_PYTHON = (
    "p=$(ls -d /opt/opsdesk/python/3.*/bin/python3.* 2>/dev/null"
    " | grep -E 'python3[.][0-9]+$' | sort -V | tail -n 1); "
    '[ -x "$p" ] || p=python3; exec "$p" -I -c "$1"'
)
# Reads the script byte count line and then exact script bytes unbuffered from fd 0,
# leaving the request JSON line and any binary stream untouched for the agent.
BOOT = (
    "import os\n"
    "b=bytearray()\n"
    'while(c:=os.read(0,1))not in(b"",b"\\n")and len(b)<32:b+=c\n'
    "n=int(b);s=bytearray()\n"
    "while len(s)<n:\n"
    " c=os.read(0,n-len(s))\n"
    " if not c:raise SystemExit(2)\n"
    " s+=c\n"
    'exec(compile(bytes(s),"backup_agent.py","exec"),'
    '{"__name__":"__main__","__file__":"backup_agent.py"})\n'
)


def _write_all(fd: int, data: bytes | memoryview) -> None:
    mv = memoryview(data)
    sent = 0
    total = len(mv)
    while sent < total:
        n = os.write(fd, mv[sent:])
        if n <= 0:
            raise OSError(errno.EPIPE, "write closed")
        sent += n


def _redact(text: str, secret: str) -> str:
    if not text:
        return ""
    if secret and secret in text:
        return text.replace(secret, "***")
    return text


def _host_label(host: dict[str, Any]) -> str:
    return str(host.get("name") or host.get("address") or "server")


def _extract_error(stderr_lines: list[str], secret: str, fallback: str) -> str:
    for raw in reversed(stderr_lines):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("{"):
            with contextlib.suppress(ValueError):
                obj = json.loads(line)
                if isinstance(obj, dict) and obj.get("ev") == "error" and obj.get("message"):
                    return _redact(str(obj["message"]), secret)[:500]
        return _redact(line, secret)[:500]
    return fallback


class BackupRunner:
    """Streams opsdesk/backup_agent.py to managed hosts over SSH."""

    def __init__(self, config: Any, log: logging.Logger | None = None) -> None:
        self.config = config
        self.log = log or logging.getLogger(__name__)

    def _agent_bytes(self) -> bytes:
        root = Path(getattr(self.config, "root", Path(__file__).resolve().parent.parent.parent))
        cand = root / "opsdesk" / "backup_agent.py"
        if not cand.is_file():
            cand = Path(__file__).resolve().parent.parent / "backup_agent.py"
        try:
            return cand.read_bytes()
        except OSError as e:
            raise RemoteError("The backup script is missing from this install.") from e

    def _prefix(self, op: str, req: dict[str, Any] | None) -> tuple[bytes, str]:
        script = self._agent_bytes()
        payload = dict(req or {})
        payload["op"] = op
        secret = str(payload.get("password") or "")
        head = f"{len(script)}\n".encode("ascii") + script
        req_line = json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"
        return head + req_line, secret

    def _spawn(self, host: dict[str, Any]) -> subprocess.Popen[bytes]:
        argv = command_argv(self.config.state, host, ["sh", "-c", NEWEST_PYTHON, "opsdesk", BOOT])
        try:
            return subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
            )
        except OSError as e:
            raise RemoteError(f"Could not start SSH to {_host_label(host)}: {e}") from None

    @staticmethod
    def _close_pipe(pipe: Any) -> None:
        if pipe is not None:
            with contextlib.suppress(OSError):
                pipe.close()

    @staticmethod
    def _kill_proc(proc: subprocess.Popen[bytes], wait_secs: float = 3.0) -> None:
        if proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.terminate()
            try:
                proc.wait(timeout=wait_secs)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    proc.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=3.0)

    def _drain_stderr_lines(
        self,
        pipe: Any,
        lines: list[str],
        on_obj: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        if pipe is None:
            return
        buf = bytearray()
        total = 0
        with contextlib.suppress(OSError):
            while True:
                chunk = os.read(pipe.fileno(), 8192)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    idx = buf.index(b"\n")
                    raw = bytes(buf[:idx]).decode("utf-8", "replace").strip()
                    del buf[: idx + 1]
                    if not raw:
                        continue
                    if total < MAX_STDERR:
                        lines.append(raw)
                        total += len(raw)
                        if len(lines) > 200:
                            del lines[:50]
                    if on_obj is not None and raw.startswith("{"):
                        with contextlib.suppress(ValueError):
                            obj = json.loads(raw)
                            if isinstance(obj, dict):
                                on_obj(obj)
            if buf:
                raw = bytes(buf).decode("utf-8", "replace").strip()
                if raw:
                    lines.append(raw)
                    if on_obj is not None and raw.startswith("{"):
                        with contextlib.suppress(ValueError):
                            obj = json.loads(raw)
                            if isinstance(obj, dict):
                                on_obj(obj)

    def call(
        self,
        host: dict[str, Any],
        op: str,
        req: dict[str, Any] | None = None,
        timeout: float = 180.0,
    ) -> dict[str, Any]:
        """Run a non-relay agent op and return its JSON answer."""
        prefix, secret = self._prefix(op, req)
        proc = self._spawn(host)
        label = _host_label(host)
        started = time.monotonic()
        out_buf = bytearray()
        err_lines: list[str] = []
        flooded = threading.Event()

        def write_prefix() -> None:
            with contextlib.suppress(OSError):
                if proc.stdin is not None:
                    _write_all(proc.stdin.fileno(), prefix)
            self._close_pipe(proc.stdin)

        def read_out() -> None:
            if proc.stdout is None:
                return
            with contextlib.suppress(OSError):
                fd = proc.stdout.fileno()
                while True:
                    chunk = os.read(fd, COPY_CHUNK)
                    if not chunk:
                        break
                    if len(out_buf) + len(chunk) > MAX_ANSWER:
                        flooded.set()
                        self._kill_proc(proc, 1.0)
                        return
                    out_buf.extend(chunk)

        t_in = threading.Thread(target=write_prefix, daemon=True)
        t_out = threading.Thread(target=read_out, daemon=True)
        t_err = threading.Thread(target=self._drain_stderr_lines, args=(proc.stderr, err_lines), daemon=True)
        t_in.start()
        t_out.start()
        t_err.start()
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self._kill_proc(proc)
            self.log.warning("backup op %s on %s timed out after %.0fs", op, label, timeout)
            raise RemoteError(f"Timed out reaching {label}.") from None
        finally:
            t_in.join(timeout=3.0)
            t_out.join(timeout=5.0)
            t_err.join(timeout=5.0)
            self._close_pipe(proc.stdin)
            self._close_pipe(proc.stdout)
            self._close_pipe(proc.stderr)

        if flooded.is_set():
            raise RemoteError(f"{label} sent back too much data; stopped.")
        if rc != 0:
            msg = _extract_error(err_lines, secret, f"Could not run backup step on {label}.")
            self.log.warning(
                "backup op %s on %s failed (exit %d, %.1fs): %s",
                op,
                label,
                rc,
                time.monotonic() - started,
                msg,
            )
            raise RemoteError(msg)
        try:
            data = json.loads(bytes(out_buf).decode("utf-8"))
        except UnicodeDecodeError, ValueError:
            raise RemoteError(f"Received an invalid answer from {label}.") from None
        if not isinstance(data, dict):
            raise RemoteError(f"Received an invalid answer from {label}.")
        return data

    def feed(
        self,
        place_host: dict[str, Any],
        op: str,
        req: dict[str, Any] | None,
        fileobj: Any,
        timeout: float = 3600.0,
    ) -> dict[str, Any]:
        """Stream a file-like object into an agent op (such as `own`) and return its JSON answer."""
        prefix, secret = self._prefix(op, req)
        proc = self._spawn(place_host)
        label = _host_label(place_host)
        started = time.monotonic()
        out_buf = bytearray()
        err_lines: list[str] = []
        write_err: list[str] = []

        def send_body() -> None:
            try:
                if proc.stdin is None:
                    return
                fd = proc.stdin.fileno()
                _write_all(fd, prefix)
                while True:
                    chunk = fileobj.read(COPY_CHUNK)
                    if not chunk:
                        break
                    _write_all(fd, chunk)
            except OSError as e:
                write_err.append(str(e))
            finally:
                self._close_pipe(proc.stdin)

        def read_out() -> None:
            if proc.stdout is None:
                return
            with contextlib.suppress(OSError):
                fd = proc.stdout.fileno()
                while True:
                    chunk = os.read(fd, COPY_CHUNK)
                    if not chunk:
                        break
                    if len(out_buf) < MAX_ANSWER:
                        out_buf.extend(chunk[: MAX_ANSWER - len(out_buf)])

        t_in = threading.Thread(target=send_body, daemon=True)
        t_out = threading.Thread(target=read_out, daemon=True)
        t_err = threading.Thread(target=self._drain_stderr_lines, args=(proc.stderr, err_lines), daemon=True)
        t_in.start()
        t_out.start()
        t_err.start()
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self._kill_proc(proc)
            self.log.warning("backup feed %s on %s timed out after %.0fs", op, label, timeout)
            raise RemoteError(f"Sending the backup to {label} took too long.") from None
        finally:
            t_in.join(timeout=5.0)
            t_out.join(timeout=5.0)
            t_err.join(timeout=5.0)
            self._close_pipe(proc.stdin)
            self._close_pipe(proc.stdout)
            self._close_pipe(proc.stderr)

        if rc != 0:
            msg = _extract_error(err_lines, secret, f"Sending the backup to {label} failed.")
            self.log.warning(
                "backup feed %s on %s failed (exit %d, %.1fs): %s",
                op,
                label,
                rc,
                time.monotonic() - started,
                msg,
            )
            raise RemoteError(msg)
        if write_err and not out_buf:
            raise RemoteError(f"Connection to {label} dropped while sending the backup.")
        try:
            data = json.loads(bytes(out_buf).decode("utf-8"))
        except UnicodeDecodeError, ValueError:
            raise RemoteError(f"Received an invalid answer from {label}.") from None
        if not isinstance(data, dict):
            raise RemoteError(f"Received an invalid answer from {label}.")
        return data

    def stream(
        self,
        place_host: dict[str, Any],
        op: str,
        req: dict[str, Any] | None = None,
        timeout: float = 1800.0,
    ) -> Iterator[bytes]:
        """Yield raw bytes from an agent op (such as `dump`)."""
        prefix, secret = self._prefix(op, req)
        proc = self._spawn(place_host)
        label = _host_label(place_host)
        err_lines: list[str] = []
        deadline = time.monotonic() + timeout

        def write_prefix() -> None:
            with contextlib.suppress(OSError):
                if proc.stdin is not None:
                    _write_all(proc.stdin.fileno(), prefix)
            self._close_pipe(proc.stdin)

        t_in = threading.Thread(target=write_prefix, daemon=True)
        t_err = threading.Thread(target=self._drain_stderr_lines, args=(proc.stderr, err_lines), daemon=True)
        t_in.start()
        t_err.start()
        completed = False
        try:
            if proc.stdout is not None:
                fd = proc.stdout.fileno()
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise RemoteError(f"Reading the backup file from {label} took too long.")
                    ready, _, _ = select.select([fd], [], [], min(5.0, remaining))
                    if not ready:
                        continue
                    chunk = os.read(fd, COPY_CHUNK)
                    if not chunk:
                        break
                    yield chunk
            rc = proc.wait(timeout=max(1.0, deadline - time.monotonic()))
            completed = True
        except subprocess.TimeoutExpired:
            raise RemoteError(f"Reading the backup file from {label} took too long.") from None
        finally:
            if not completed:
                self._kill_proc(proc, 2.0)
            t_in.join(timeout=3.0)
            t_err.join(timeout=5.0)
            self._close_pipe(proc.stdin)
            self._close_pipe(proc.stdout)
            self._close_pipe(proc.stderr)
        if rc != 0:
            msg = _extract_error(err_lines, secret, f"Could not read the backup file from {label}.")
            self.log.warning("backup stream %s on %s failed (exit %d): %s", op, label, rc, msg)
            raise RemoteError(msg)

    def relay(
        self,
        source_host: dict[str, Any],
        source_op: str,
        req: dict[str, Any],
        place_host: dict[str, Any],
        place_path: str,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        should_stop: Callable[[], bool] | None = None,
        timeout: float = 14400.0,
    ) -> dict[str, Any]:
        """Join a source agent op with `serve` on the place host and return the `done` event."""
        src_prefix, secret = self._prefix(source_op, req)
        plc_prefix, _ = self._prefix("serve", {"path": place_path})
        src_label = _host_label(source_host)
        plc_label = _host_label(place_host)
        started = time.monotonic()

        src_proc = self._spawn(source_host)
        try:
            plc_proc = self._spawn(place_host)
        except Exception:
            self._kill_proc(src_proc, 1.0)
            self._close_pipe(src_proc.stdin)
            self._close_pipe(src_proc.stdout)
            self._close_pipe(src_proc.stderr)
            raise

        src_err_lines: list[str] = []
        plc_err_lines: list[str] = []
        done_ev: list[dict[str, Any]] = []
        src_err_info: list[tuple[float, str]] = []
        plc_err_info: list[tuple[float, str]] = []
        prefix_err: list[str] = []

        def on_src_obj(obj: dict[str, Any]) -> None:
            ev = obj.get("ev")
            if ev == "error":
                msg = _redact(str(obj.get("message") or ""), secret)[:500]
                if msg:
                    src_err_info.append((time.monotonic(), msg))
                return
            if ev == "done":
                done_ev.append(obj)
            if on_event is not None:
                try:
                    on_event(obj)
                except Exception as e:
                    self.log.warning("backup event callback failed: %s", e)

        def on_plc_obj(obj: dict[str, Any]) -> None:
            if obj.get("ev") == "error":
                msg = _redact(str(obj.get("message") or ""), secret)[:500]
                if msg:
                    plc_err_info.append((time.monotonic(), msg))

        def send_prefix(proc: subprocess.Popen[bytes], data: bytes, who: str) -> None:
            try:
                if proc.stdin is not None:
                    _write_all(proc.stdin.fileno(), data)
            except OSError as e:
                prefix_err.append(f"Could not start backup on {who}: {e}")

        t_ps = threading.Thread(target=send_prefix, args=(src_proc, src_prefix, src_label), daemon=True)
        t_pp = threading.Thread(target=send_prefix, args=(plc_proc, plc_prefix, plc_label), daemon=True)
        t_se = threading.Thread(
            target=self._drain_stderr_lines,
            args=(src_proc.stderr, src_err_lines, on_src_obj),
            daemon=True,
        )
        t_pe = threading.Thread(
            target=self._drain_stderr_lines,
            args=(plc_proc.stderr, plc_err_lines, on_plc_obj),
            daemon=True,
        )
        t_ps.start()
        t_pp.start()
        t_se.start()
        t_pe.start()

        t_ps.join(timeout=30.0)
        t_pp.join(timeout=30.0)
        if t_ps.is_alive():
            prefix_err.append(f"Starting the backup on {src_label} took too long.")
        if t_pp.is_alive():
            prefix_err.append(f"Starting the backup on {plc_label} took too long.")

        def pump(src_pipe: Any, dst_pipe: Any) -> None:
            try:
                if src_pipe is None or dst_pipe is None:
                    return
                rfd = src_pipe.fileno()
                wfd = dst_pipe.fileno()
                with contextlib.suppress(OSError):
                    while True:
                        chunk = os.read(rfd, COPY_CHUNK)
                        if not chunk:
                            break
                        _write_all(wfd, chunk)
            finally:
                self._close_pipe(dst_pipe)

        t_s2p = threading.Thread(target=pump, args=(src_proc.stdout, plc_proc.stdin), daemon=True)
        t_p2s = threading.Thread(target=pump, args=(plc_proc.stdout, src_proc.stdin), daemon=True)
        stopped = False
        timed_out = False
        src_fail_at: float | None = None
        plc_fail_at: float | None = None

        try:
            if not prefix_err:
                t_s2p.start()
                t_p2s.start()
            deadline = time.monotonic() + timeout
            while not prefix_err:
                if should_stop is not None and should_stop():
                    stopped = True
                    break
                if time.monotonic() > deadline:
                    timed_out = True
                    break
                s_rc = src_proc.poll()
                p_rc = plc_proc.poll()
                if s_rc is not None and s_rc != 0 and src_fail_at is None:
                    src_fail_at = time.monotonic()
                if p_rc is not None and p_rc != 0 and plc_fail_at is None:
                    plc_fail_at = time.monotonic()
                if s_rc is not None:
                    # Source ended; give place a moment to exit after stdin EOF.
                    if p_rc is None:
                        with contextlib.suppress(subprocess.TimeoutExpired):
                            plc_proc.wait(timeout=15.0)
                    break
                if p_rc is not None and not done_ev:
                    # Place ended before source reported done.
                    if plc_fail_at is None:
                        plc_fail_at = time.monotonic()
                    break
                time.sleep(0.2)
        finally:
            self._kill_proc(src_proc, 3.0)
            self._kill_proc(plc_proc, 3.0)
            t_se.join(timeout=5.0)
            t_pe.join(timeout=5.0)
            if t_s2p.is_alive():
                t_s2p.join(timeout=2.0)
            if t_p2s.is_alive():
                t_p2s.join(timeout=2.0)
            for proc in (src_proc, plc_proc):
                self._close_pipe(proc.stdin)
                self._close_pipe(proc.stdout)
                self._close_pipe(proc.stderr)

        if stopped:
            raise RemoteError("The backup task was stopped.")
        if timed_out:
            raise RemoteError("The backup task took too long and was stopped.")
        if prefix_err:
            raise RemoteError(prefix_err[0])

        src_rc = src_proc.returncode if src_proc.returncode is not None else 1
        plc_rc = plc_proc.returncode if plc_proc.returncode is not None else 1

        if done_ev and src_rc == 0:
            self.log.info(
                "backup relay %s (%s -> %s) finished in %.1fs",
                source_op,
                src_label,
                plc_label,
                time.monotonic() - started,
            )
            return done_ev[-1]

        # Decide the winning error: last error sentence of either side; place wins if it failed first.
        plc_msg = plc_err_info[-1][1] if plc_err_info else _extract_error(plc_err_lines, secret, "")
        src_msg = src_err_info[-1][1] if src_err_info else _extract_error(src_err_lines, secret, "")
        plc_ts = plc_err_info[-1][0] if plc_err_info else plc_fail_at
        src_ts = src_err_info[-1][0] if src_err_info else src_fail_at

        if plc_msg and src_msg:
            winner = plc_msg if plc_ts is not None and (src_ts is None or plc_ts <= src_ts) else src_msg
        else:
            winner = plc_msg or src_msg or f"The backup failed ({src_label} -> {plc_label})."

        self.log.warning(
            "backup relay %s (%s -> %s) failed (src=%d plc=%d, %.1fs): %s",
            source_op,
            src_label,
            plc_label,
            src_rc,
            plc_rc,
            time.monotonic() - started,
            winner,
        )
        raise RemoteError(winner)
