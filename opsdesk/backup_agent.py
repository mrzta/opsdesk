"""OpsDesk backup agent: stdlib-only Python >= 3.9 script streamed over SSH.

Never stored on a managed server. One JSON request line arrives on stdin; relay
ops (`backup`, `serve`, `restore`) then speak a framed binary stream on
stdin/stdout and emit JSON event lines on stderr. Other ops write one JSON
object (or raw bytes for `dump`) on stdout.
"""

from __future__ import annotations

import bz2
import calendar
import contextlib
import ctypes
import errno
import fnmatch
import glob
import hashlib
import json
import os
import platform
import posixpath
import re
import secrets
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from typing import Any

RESTIC_VERSION = "0.20.0"
RCLONE_VERSION = "v1.76.1"
BIN_DIR = "/usr/local/lib/opsdesk/bin"
RESTIC_BIN = BIN_DIR + "/restic"
RCLONE_BIN = BIN_DIR + "/rclone"
CACHE_DIR = "/var/cache/opsdesk-backup"
STATE_DIR = "/var/lib/opsdesk-backup"
STOPPED_FILE = STATE_DIR + "/stopped.json"
OWN_TITLE = "OpsDesk VPN"

RESTIC_BASE_URL = f"https://github.com/restic/restic/releases/download/v{RESTIC_VERSION}"
RCLONE_BASE_URL = f"https://github.com/rclone/rclone/releases/download/{RCLONE_VERSION}"
# The archives' own checksums, so a changed download is refused wherever it comes from. A new version
# above needs new ones here (packaging: the SHA256SUMS file of each release).
SHA256 = {
    "restic_0.20.0_linux_amd64.bz2": "0ccd9fa7885074a24603b051e01bf9bd8b5e45d6a1791e9d9887e9e9372107f7",
    "restic_0.20.0_linux_arm64.bz2": "1188daded239bccb5952a01d2ad33e77a0d3dc34f9d9fc1e7fdda618d44938ef",
    "rclone-v1.76.1-linux-amd64.zip": "76e009a1d5d9325eeec3f9e0f6140c48f7b06a8cc66cec4d8ce8f1024ffa6c31",
    "rclone-v1.76.1-linux-arm64.zip": "3eef4b7ed3f71f9d8c37ab63939caafb35f61441819bb91c53b4ce5c1181c698",
}

F_OPEN = 1
F_DATA = 2
F_EOF = 3
F_CLOSE = 4
F_ERR = 5
MAX_FRAME = 1024 * 1024
COPY_CHUNK = 65536
MAX_REQ_LINE = 1024 * 1024
MAX_UNREAD = 20
MAX_LIST_ENTRIES = 1000
MAX_CHECK_FILES = 20
MAX_CHECK_BYTES = 50 * 1024 * 1024
MAX_CHECK_SCAN = 5000
SIZE_TIME_LIMIT = 60.0

FORBIDDEN_ROOTS = ("/proc", "/sys", "/dev", "/run")
SKIP_BIND_PATHS = ("/", "/etc/localtime", "/etc/timezone", "/var/run/docker.sock", "/run/docker.sock")
PSEUDO_FS = frozenset(
    {
        "autofs",
        "binfmt_misc",
        "bpf",
        "cgroup",
        "cgroup2",
        "configfs",
        "debugfs",
        "devpts",
        "devtmpfs",
        "efivarfs",
        "fusectl",
        "hugetlbfs",
        "iso9660",
        "mqueue",
        "nfsd",
        "nsfs",
        "overlay",
        "proc",
        "pstore",
        "ramfs",
        "rpc_pipefs",
        "securityfs",
        "squashfs",
        "sysfs",
        "tmpfs",
        "tracefs",
    }
)
NETWORK_FS = frozenset({"nfs", "nfs4", "cifs", "smb3", "smbfs"})
ALLOWED_RESTIC_ENTRIES = frozenset({"config", "data", "index", "keys", "locks", "snapshots"})

COPY_ID_RE = re.compile(r"^[0-9a-fA-F]{8,64}\Z")
TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
PART_RE = re.compile(r"^([1-9]\d{0,2})/([1-9]\d{0,2})\Z")
RFC3339_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:\d{2})\Z")
DOCKER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
CONTAINER_ID_RE = re.compile(r"^[0-9a-fA-F]{12,64}\Z")

RELAY_SCRIPT = r"""import os, socket, sys, threading
sock_path = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sock_path)
def up():
    try:
        while True:
            d = os.read(0, 65536)
            if not d:
                try:
                    s.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                return
            s.sendall(d)
    except OSError:
        try:
            s.shutdown(socket.SHUT_WR)
        except OSError:
            pass
t = threading.Thread(target=up, daemon=True)
t.start()
try:
    while True:
        d = s.recv(65536)
        if not d:
            break
        mv = memoryview(d)
        sent = 0
        while sent < len(mv):
            n = os.write(1, mv[sent:])
            if n <= 0:
                raise OSError("short write")
            sent += n
except OSError:
    pass
finally:
    try:
        s.close()
    except OSError:
        pass
"""

WATCHDOG_SCRIPT = r"""import json, os, subprocess, sys, time
mine = sys.argv[1:3]
state_file, docker = sys.argv[3:5]
def note():  # only this backup's own: the next one has a guard of its own
    try:
        with open(state_file) as f:
            data = json.load(f)
        return data if data.get("owner") == mine else None
    except (OSError, ValueError, AttributeError):
        return None
def alive():
    try:
        with open("/proc/%s/stat" % mine[0]) as f:
            rest = f.read().rsplit(")", 1)[1].split()
        return rest[19] == mine[1] and rest[0] != "Z"
    except (OSError, IndexError):
        return False
while note() and alive():
    time.sleep(1)
for wait in (0, 5, 20, 60):
    time.sleep(wait)
    data = note()
    if not data:
        break
    ids = [x for x in data.get("ids") or [] if isinstance(x, str) and x]
    try:
        if not ids or subprocess.run([docker, "start", "--", *ids], stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, timeout=180).returncode == 0:
            os.unlink(state_file)
            break
    except (OSError, subprocess.SubprocessError):
        pass
"""

_err_lock = threading.Lock()
_child_lock = threading.Lock()
_active_children: list[int] = []
_stop_event = threading.Event()
_in_cleanup = False
_secret_key = ""

_PRCTL: Any = None
if sys.platform == "linux":
    with contextlib.suppress(OSError, AttributeError):
        _libc = ctypes.CDLL(None)
        _PRCTL = _libc.prctl


class AgentError(Exception):
    """A failure whose message is safe and plain for a person to read."""


class _SignalStop(BaseException):
    """Raised on the main thread when SIGTERM/SIGHUP/SIGINT arrives."""


def _redact(text: str) -> str:
    if not text:
        return ""
    if _secret_key and _secret_key in text:
        return text.replace(_secret_key, "***")
    return text


def _write_all(fd: int, data: bytes | memoryview) -> None:
    mv = memoryview(data)
    total = len(mv)
    sent = 0
    while sent < total:
        n = os.write(fd, mv[sent:])
        if n <= 0:
            raise OSError(errno.EPIPE, "write closed")
        sent += n


def _read_exact(fd: int, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = os.read(fd, n - len(buf))
        if not chunk:
            if not buf:
                return None
            raise EOFError("stream ended mid-frame")
        buf += chunk
    return bytes(buf)


def _read_line_unbuffered(fd: int, limit: int = MAX_REQ_LINE) -> bytes:
    buf = bytearray()
    while True:
        ch = os.read(fd, 1)
        if not ch:
            if not buf:
                raise AgentError("No request received.")
            break
        if ch == b"\n":
            break
        buf += ch
        if len(buf) > limit:
            raise AgentError("The request line is too large.")
    return bytes(buf)


def _emit(ev: dict[str, Any]) -> None:
    line = (json.dumps(ev, separators=(",", ":")) + "\n").encode("utf-8")
    with _err_lock, contextlib.suppress(OSError):
        _write_all(2, line)


def _emit_error(message: str) -> None:
    _emit({"ev": "error", "message": _redact(message).strip()[:500] or "The backup operation failed."})


def _register_child(pid: int) -> None:
    with _child_lock:
        _active_children.append(pid)


def _unregister_child(pid: int) -> None:
    with _child_lock, contextlib.suppress(ValueError):
        _active_children.remove(pid)


def _kill_pg(pid: int, sig: int = signal.SIGTERM) -> None:
    with contextlib.suppress(OSError):
        os.killpg(pid, sig)


def _kill_all_children(sig: int = signal.SIGTERM) -> None:
    with _child_lock:
        pids = list(_active_children)
    for pid in pids:
        _kill_pg(pid, sig)


def _preexec_child() -> None:
    """Place child in its own process group and ask Linux to terminate it if we die."""
    os.setsid()
    if _PRCTL is not None:
        with contextlib.suppress(OSError):
            _PRCTL(1, signal.SIGTERM, 0, 0, 0)  # PR_SET_PDEATHSIG = 1


def _handle_signal(signum: int, _frame: Any) -> None:
    _stop_event.set()
    if _in_cleanup:
        return  # a stopped stack is being started again: that is finished first
    _kill_all_children(signal.SIGTERM)
    if threading.current_thread() is threading.main_thread():
        raise _SignalStop(f"stopped by signal {signum}")


def _install_signals() -> None:
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        with contextlib.suppress(OSError, ValueError):
            signal.signal(sig, _handle_signal)


# ------------------------------------------------------------------ validation
def _has_control(text: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in text)


def _norm_abs_path(raw: Any, label: str = "path") -> str:
    if not isinstance(raw, str) or not raw:
        raise AgentError(f"Missing {label}.")
    if len(raw) > 4096 or _has_control(raw):
        raise AgentError(f"Invalid {label}.")
    if not raw.startswith("/"):
        raise AgentError(f"The {label} must be an absolute path.")
    norm = posixpath.normpath("/" + raw.lstrip("/"))  # normpath keeps a leading //
    if norm == "/":
        raise AgentError(f"The {label} cannot be the whole server (/). Choose a folder inside it.")
    for bad in FORBIDDEN_ROOTS:
        if norm == bad or norm.startswith(bad + "/"):
            raise AgentError(f"The {label} cannot be inside {bad}.")
    return norm


def _norm_copy_path(raw: Any, allow_root: bool = True) -> str:
    if raw is None or raw == "":
        if allow_root:
            return "/"
        raise AgentError("Missing file path inside the backup.")
    if not isinstance(raw, str) or len(raw) > 4096 or _has_control(raw):
        raise AgentError("Invalid file path inside the backup.")
    if not raw.startswith("/"):
        raw = "/" + raw
    norm = posixpath.normpath(raw)
    if not allow_root and norm == "/":
        raise AgentError("Choose a file inside the backup, not /.")
    return norm


def _check_secret(raw: Any) -> str:
    if not isinstance(raw, str) or not raw:
        raise AgentError("Missing backup key.")
    if _has_control(raw):
        raise AgentError("Invalid backup key.")
    return raw


def _check_copy_id(raw: Any) -> str:
    s = str(raw or "").strip()
    if not COPY_ID_RE.match(s):
        raise AgentError("Invalid backup copy ID.")
    return s.lower()


def _check_tag(raw: Any) -> str:
    s = str(raw or "").strip()
    if not TAG_RE.match(s):
        raise AgentError("Invalid backup tag.")
    return s


def _check_excludes(raw: Any) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise AgentError("Exclude list must be a list of paths or patterns.")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item or len(item) > 1024 or _has_control(item):
            raise AgentError("Invalid exclude pattern.")
        out.append(item)
    return out


def _check_paths(raw: Any) -> list[str]:
    if not isinstance(raw, list) or not raw:
        raise AgentError("Choose at least one folder or file.")
    return [_norm_abs_path(p, "path") for p in raw]


def _ensure_private_dir(path: str) -> str:
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise AgentError(f"Refusing to use {path}: it is not a folder.")
    if st.st_uid != os.geteuid():
        raise AgentError(f"Refusing to use {path}: it is owned by another user.")
    os.chmod(path, 0o700)
    return path


def _make_run_dir() -> str:
    base = "/run" if os.path.isdir("/run") and os.access("/run", os.W_OK) else None
    if base:
        _clear_dead_run_dirs(base)
    d = tempfile.mkdtemp(prefix="opsdesk-backup-", dir=base)
    os.chmod(d, 0o700)
    with open(os.path.join(d, "owner.json"), "w") as f:
        json.dump(_me(), f)
    return d


def _clear_dead_run_dirs(base: str) -> None:
    """Remove the folders of backups that were killed before they could tidy up."""
    for d in glob.glob(os.path.join(glob.escape(base), "opsdesk-backup-*")):
        try:
            st = os.lstat(d)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
                continue
            with open(os.path.join(d, "owner.json")) as f:
                pid, start = json.load(f)
            if _born(int(pid)) != start:
                shutil.rmtree(d, ignore_errors=True)
        except (OSError, ValueError, TypeError):
            continue


def _low_prio_prefix() -> list[str]:
    prefix: list[str] = []
    nice = shutil.which("nice")
    if nice:
        prefix += [nice, "-n", "10"]
    ionice = shutil.which("ionice")
    if ionice:
        prefix += [ionice, "-c", "3"]
    return prefix


def _clean_env(secret: str | None = None, cache_dir: str | None = None) -> dict[str, str]:
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": "/root",
    }
    if cache_dir:
        env["RESTIC_CACHE_DIR"] = cache_dir
    if secret is not None:
        env["RESTIC_PASSWORD"] = secret
    return env


def _spawn(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    stdin: Any = subprocess.DEVNULL,
    stdout: Any = subprocess.PIPE,
    stderr: Any = subprocess.PIPE,
) -> subprocess.Popen[bytes]:
    proc = subprocess.Popen(
        argv,
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
        env=env,
        cwd="/",
        bufsize=0,
        preexec_fn=_preexec_child,
    )
    _register_child(proc.pid)
    return proc


def _stop_proc(proc: subprocess.Popen[bytes], wait_secs: float = 5.0) -> None:
    if proc.poll() is None:
        _kill_pg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=wait_secs)
        except subprocess.TimeoutExpired:
            _kill_pg(proc.pid, signal.SIGKILL)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=5.0)
    _unregister_child(proc.pid)


def _run_capture(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: float = 60.0,
) -> tuple[int, bytes, bytes]:
    proc = _spawn(argv, env=env)
    out_buf = bytearray()
    err_buf = bytearray()

    def drain(pipe: Any, dst: bytearray, limit: int) -> None:
        if pipe is None:
            return
        with contextlib.suppress(OSError):
            while True:
                chunk = pipe.read(COPY_CHUNK)
                if not chunk:
                    break
                if len(dst) < limit:
                    dst += chunk[: limit - len(dst)]

    t_out = threading.Thread(target=drain, args=(proc.stdout, out_buf, 16 * 1024 * 1024), daemon=True)
    t_err = threading.Thread(target=drain, args=(proc.stderr, err_buf, 256 * 1024), daemon=True)
    t_out.start()
    t_err.start()
    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        _stop_proc(proc, 3.0)
        raise AgentError("The command took too long and was stopped.") from None
    finally:
        _unregister_child(proc.pid)
    t_out.join(timeout=5.0)
    t_err.join(timeout=5.0)
    for pipe in (proc.stdout, proc.stderr):
        if pipe is not None:
            with contextlib.suppress(OSError):
                pipe.close()
    return rc, bytes(out_buf), bytes(err_buf)


def _parse_rfc3339(text: str) -> int:
    m = RFC3339_RE.match((text or "").strip())
    if not m:
        return 0
    y, mo, d, h, mi, s = (int(m.group(i)) for i in range(1, 7))
    tz = m.group(7)
    ts = calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0))
    if tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        oh, om = int(tz[1:3]), int(tz[4:6])
        ts -= sign * (oh * 3600 + om * 60)
    return int(ts)


def _plain_restic_error(raw: bytes, fallback: str = "The backup command failed.") -> str:
    text = _redact(raw.decode("utf-8", "replace")).strip()
    low = text.lower()
    if "wrong password" in low or "no key found" in low or "wrong key" in low:
        return "The recovery key does not match this backup folder."
    if "already locked" in low or "unable to create lock" in low:
        return "This backup folder is busy with another task. Try again shortly."
    if "no space left on device" in low:
        return "The backup disk is full."
    if "permission denied" in low:
        return "Permission denied while reading or writing files."
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    for ln in reversed(lines):
        if ln.startswith("{"):
            with contextlib.suppress(ValueError):
                obj = json.loads(ln)
                if isinstance(obj, dict) and obj.get("message"):
                    return str(obj["message"])[:300]
        return ln[:300]
    return fallback


# ------------------------------------------------------------------ framing
class FrameWriter:
    """Thread-safe writer for `[1B type][4B length][payload]` frames."""

    def __init__(self, fd: int) -> None:
        self._fd = fd
        self._lock = threading.Lock()

    def send(self, ftype: int, payload: bytes = b"") -> None:
        if ftype == F_DATA and len(payload) > COPY_CHUNK:
            mv = memoryview(payload)
            for off in range(0, len(mv), COPY_CHUNK):
                chunk = mv[off : off + COPY_CHUNK]
                hdr = struct.pack(">BI", ftype, len(chunk))
                with self._lock:
                    _write_all(self._fd, hdr)
                    _write_all(self._fd, chunk)
            return
        hdr = struct.pack(">BI", ftype, len(payload))
        with self._lock:
            _write_all(self._fd, hdr)
            if payload:
                _write_all(self._fd, payload)


def _read_frame(fd: int) -> tuple[int, bytes] | None:
    hdr = _read_exact(fd, 5)
    if hdr is None:
        return None
    ftype, length = struct.unpack(">BI", hdr)
    if length > MAX_FRAME:
        raise AgentError("Received an oversized stream frame.")
    if length == 0:
        return ftype, b""
    payload = _read_exact(fd, length)
    if payload is None:
        raise EOFError("stream ended mid-payload")
    return ftype, payload


# ------------------------------------------------------------------ tools
def _detect_arch() -> str:
    mach = platform.machine().lower()
    if mach in ("x86_64", "amd64"):
        return "amd64"
    if mach in ("aarch64", "arm64"):
        return "arm64"
    if mach.startswith("armv7") or mach == "armhf":
        return "arm"
    if mach in ("i386", "i686", "x86"):
        return "386"
    return mach


def _binary_version(path: str) -> str:
    if not os.path.isfile(path) or not os.access(path, os.X_OK):
        return ""
    try:
        rc, out, _ = _run_capture([path, "version"], env=_clean_env(), timeout=15.0)
    except (AgentError, OSError):
        return ""
    if rc != 0:
        return ""
    return out.decode("utf-8", "replace").strip().splitlines()[0] if out else ""


def _tools_ok() -> bool:
    rv = _binary_version(RESTIC_BIN)
    cv = _binary_version(RCLONE_BIN)
    return f"restic {RESTIC_VERSION}" in rv and f"rclone {RCLONE_VERSION}" in cv


def _require_restic() -> str:
    rv = _binary_version(RESTIC_BIN)
    if f"restic {RESTIC_VERSION}" not in rv:
        raise AgentError("Backup tools are not installed on this server yet.")
    return RESTIC_BIN


def _require_rclone() -> str:
    cv = _binary_version(RCLONE_BIN)
    if f"rclone {RCLONE_VERSION}" not in cv:
        raise AgentError("Backup transfer tools are not installed on this server yet.")
    return RCLONE_BIN


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        if not newurl.startswith("https://"):
            raise AgentError("Refusing a non-HTTPS redirect while downloading backup tools.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _https_open(url: str, timeout: float = 60.0) -> Any:
    if not url.startswith("https://"):
        raise AgentError("Refusing a non-HTTPS download URL.")
    opener = urllib.request.build_opener(_HttpsOnlyRedirect())
    req = urllib.request.Request(url, headers={"User-Agent": "opsdesk-backup-agent"})  # noqa: S310
    return opener.open(req, timeout=timeout)  # noqa: S310


def _download_verified(url: str, expected_sha: str, dest: str) -> None:
    h = hashlib.sha256()
    try:
        with _https_open(url, timeout=180.0) as resp, open(dest, "wb") as out:
            while True:
                chunk = resp.read(COPY_CHUNK)
                if not chunk:
                    break
                h.update(chunk)
                out.write(chunk)
    except (OSError, urllib.error.URLError) as e:
        raise AgentError(f"Could not download backup tool: {e}") from None
    if h.hexdigest() != expected_sha:
        raise AgentError("Downloaded backup tool failed its checksum check.")


def _install_binary(tmp_bin: str, dest: str, expected_needle: str) -> None:
    os.chmod(tmp_bin, 0o755)  # noqa: S103 - a program anyone may run
    with contextlib.suppress(OSError):
        if os.geteuid() == 0:
            os.chown(tmp_bin, 0, 0)
    ver = _binary_version(tmp_bin)
    if expected_needle not in ver:
        raise AgentError(f"Downloaded binary did not report expected version ({expected_needle}).")
    os.replace(tmp_bin, dest)


def _fetch_restic(arch: str, work_dir: str) -> None:
    filename = f"restic_{RESTIC_VERSION}_linux_{arch}.bz2"
    sha = SHA256[filename]
    arc_path = os.path.join(work_dir, filename)
    _download_verified(f"{RESTIC_BASE_URL}/{filename}", sha, arc_path)
    fd, tmp_bin = tempfile.mkstemp(prefix=".restic-", dir=BIN_DIR)
    try:
        decomp = bz2.BZ2Decompressor()
        with os.fdopen(fd, "wb") as out, open(arc_path, "rb") as src:
            while True:
                chunk = src.read(COPY_CHUNK)
                if not chunk:
                    break
                out.write(decomp.decompress(chunk))
            if decomp.unused_data:
                raise AgentError("restic archive contains unexpected trailing data.")
        _install_binary(tmp_bin, RESTIC_BIN, f"restic {RESTIC_VERSION}")
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_bin)
        raise


def _fetch_rclone(arch: str, work_dir: str) -> None:
    filename = f"rclone-{RCLONE_VERSION}-linux-{arch}.zip"
    sha = SHA256[filename]
    arc_path = os.path.join(work_dir, filename)
    _download_verified(f"{RCLONE_BASE_URL}/{filename}", sha, arc_path)
    fd, tmp_bin = tempfile.mkstemp(prefix=".rclone-", dir=BIN_DIR)
    try:
        with zipfile.ZipFile(arc_path, "r") as zf:
            member = None
            for info in zf.infolist():
                if info.filename.endswith("/rclone") and not info.is_dir():
                    member = info
                    break
            if member is None:
                raise AgentError("rclone binary was not found inside the downloaded archive.")
            with zf.open(member, "r") as src, os.fdopen(fd, "wb") as out:
                shutil.copyfileobj(src, out, length=COPY_CHUNK)
        _install_binary(tmp_bin, RCLONE_BIN, f"rclone {RCLONE_VERSION}")
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_bin)
        raise


def op_tools(_req: dict[str, Any]) -> dict[str, str]:
    os.makedirs(BIN_DIR, mode=0o755, exist_ok=True)
    os.chmod(BIN_DIR, 0o755)  # noqa: S103
    arch = _detect_arch()
    if arch not in ("amd64", "arm64"):
        raise AgentError(f"Backups need a 64-bit Intel, AMD or ARM processor; this server has {arch}.")
    need_restic = f"restic {RESTIC_VERSION}" not in _binary_version(RESTIC_BIN)
    need_rclone = f"rclone {RCLONE_VERSION}" not in _binary_version(RCLONE_BIN)
    if need_restic or need_rclone:
        work_dir = _make_run_dir()
        try:
            if need_restic:
                _fetch_restic(arch, work_dir)
            if need_rclone:
                _fetch_rclone(arch, work_dir)
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)
    return {"restic": RESTIC_VERSION, "rclone": RCLONE_VERSION}


# ------------------------------------------------------------------ disks
def _unescape_mount(text: str) -> str:
    return text.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")


def _read_mounts() -> list[tuple[str, str, str]]:
    """Return [(source, mountpoint, fstype)] from /proc/mounts."""
    out: list[tuple[str, str, str]] = []
    with contextlib.suppress(OSError), open("/proc/mounts") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 3:
                out.append((_unescape_mount(parts[0]), _unescape_mount(parts[1]), parts[2]))
    return out


def _physical_disks_from_sys(sys_dev_path: str, seen: set[str] | None = None) -> set[str]:
    if seen is None:
        seen = set()
    real = os.path.realpath(sys_dev_path)
    if real in seen:
        return set()
    seen.add(real)
    # Partition node: move up to the parent disk directory.
    if os.path.exists(os.path.join(real, "partition")):
        parent = os.path.dirname(real)
        if os.path.exists(os.path.join(parent, "dev")):
            return _physical_disks_from_sys(parent, seen)
    # Stacked devices (LVM, dm-crypt, md RAID, multipath): descend into slaves/.
    slaves_dir = os.path.join(real, "slaves")
    if os.path.isdir(slaves_dir):
        entries = os.listdir(slaves_dir)
        if entries:
            disks: set[str] = set()
            for name in entries:
                disks |= _physical_disks_from_sys(os.path.join(slaves_dir, name), seen)
            if disks:
                return disks
    name = os.path.basename(real)
    return {name} if name else set()


def _disks_for_device(dev_num: int) -> list[str]:
    maj = os.major(dev_num)
    min_ = os.minor(dev_num)
    sys_path = f"/sys/dev/block/{maj}:{min_}"
    if os.path.exists(sys_path):
        disks = _physical_disks_from_sys(sys_path)
        if disks:
            return sorted(disks)
    return []


def _disks_for_source(source: str, fstype: str) -> list[str]:
    if fstype in NETWORK_FS:
        return [f"remote:{source}"]
    if fstype == "zfs":
        pool = source.split("/", 1)[0]
        return [f"zfs:{pool}"] if pool else []
    if source.startswith("/dev/"):
        with contextlib.suppress(OSError):
            st = os.stat(source)
            if stat.S_ISBLK(st.st_mode):
                return _disks_for_device(st.st_rdev)
    return []


def _mount_for_path(path: str, mounts: list[tuple[str, str, str]]) -> tuple[str, str, str] | None:
    best: tuple[str, str, str] | None = None
    best_len = -1
    for src, mp, fstype in mounts:
        if (mp == "/" or path == mp or path.startswith(mp.rstrip("/") + "/")) and len(mp) > best_len:
            best = (src, mp, fstype)
            best_len = len(mp)
    return best


def _disks_for_existing_path(path: str, mounts: list[tuple[str, str, str]]) -> list[str]:
    found: list[str] = []
    m = _mount_for_path(path, mounts)
    if m:
        found = _disks_for_source(m[0], m[2])
    if not found:
        with contextlib.suppress(OSError):
            found = _disks_for_device(os.stat(path).st_dev)
    if not found and m:
        found = [m[0]]
    return sorted(set(found))


def _list_disks() -> list[dict[str, Any]]:
    mounts = _read_mounts()
    seen_mounts: set[str] = set()
    out: list[dict[str, Any]] = []
    for src, mp, fstype in mounts:
        if fstype in PSEUDO_FS:
            continue
        if mp in seen_mounts:
            continue
        if any(mp == bad or mp.startswith(bad + "/") for bad in FORBIDDEN_ROOTS):
            continue
        if mp.startswith(("/var/lib/docker/overlay2", "/var/lib/docker/containers", "/snap/")):
            continue
        try:
            stv = os.statvfs(mp)
        except OSError:
            continue
        size = int(stv.f_blocks * stv.f_frsize)
        free = int(stv.f_bavail * stv.f_frsize)
        if size <= 0:
            continue
        disks = _disks_for_source(src, fstype)
        if not disks:
            with contextlib.suppress(OSError):
                disks = _disks_for_device(os.stat(mp).st_dev)
        seen_mounts.add(mp)
        out.append({"mount": mp, "fstype": fstype, "size": size, "free": free, "disk": sorted(set(disks))})
    out.sort(key=lambda d: d["mount"])
    return out


def op_disks(req: dict[str, Any]) -> dict[str, Any]:
    paths = _check_paths(req.get("paths"))
    mounts = _read_mounts()
    all_disks: set[str] = set()
    exists: dict[str, bool] = {}
    free_vals: list[int] = []
    for p in paths:
        exists[p] = os.path.exists(p)
        cur = p
        while not os.path.exists(cur) and cur != "/":
            parent = posixpath.dirname(cur)
            if parent == cur:
                break
            cur = parent
        with contextlib.suppress(OSError):
            stv = os.statvfs(cur)
            free_vals.append(int(stv.f_bavail * stv.f_frsize))
        for d in _disks_for_existing_path(cur, mounts):
            all_disks.add(d)
    return {"disks": sorted(all_disks), "free": min(free_vals) if free_vals else 0, "exists": exists}


# ------------------------------------------------------------------ size
def _is_excluded(path: str, name: str, excludes: list[str]) -> bool:
    for pat in excludes:
        if fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(name, pat):
            return True
        norm_pat = pat.rstrip("/")
        if norm_pat.startswith("/") and (path == norm_pat or path.startswith(norm_pat + "/")):
            return True
    return False


def op_size(req: dict[str, Any]) -> dict[str, Any]:
    paths = _check_paths(req.get("paths"))
    excludes = _check_excludes(req.get("exclude"))
    deadline = time.monotonic() + SIZE_TIME_LIMIT
    total = 0
    files = 0
    partial = False
    for root_path in paths:
        if time.monotonic() >= deadline:
            partial = True
            break
        try:
            st = os.lstat(root_path)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            if not _is_excluded(root_path, posixpath.basename(root_path), excludes):
                total += st.st_size
                files += 1
            continue
        if not stat.S_ISDIR(st.st_mode):
            continue
        stack = [root_path]
        while stack:
            if time.monotonic() >= deadline:
                partial = True
                break
            cur = stack.pop()
            if any(cur == bad or cur.startswith(bad + "/") for bad in FORBIDDEN_ROOTS):
                continue
            try:
                it = os.scandir(cur)
            except OSError:
                continue
            with it:
                for entry in it:
                    if time.monotonic() >= deadline:
                        partial = True
                        break
                    ep = entry.path
                    if _is_excluded(ep, entry.name, excludes):
                        continue
                    try:
                        est = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISREG(est.st_mode):
                        total += est.st_size
                        files += 1
                    elif stat.S_ISDIR(est.st_mode):
                        stack.append(ep)
            if partial:
                break
    res: dict[str, Any] = {"bytes": total, "files": files}
    if partial:
        res["partial"] = True
    return res


# ------------------------------------------------------------------ docker stacks
def _docker_bin() -> str | None:
    return shutil.which("docker")


def _skip_mount_path(path: str) -> bool:
    if not path or not path.startswith("/"):
        return True
    norm = posixpath.normpath(path)
    if norm in SKIP_BIND_PATHS:
        return True
    for bad in FORBIDDEN_ROOTS:
        if norm == bad or norm.startswith(bad + "/"):
            return True
    real = os.path.realpath(norm)
    if real in SKIP_BIND_PATHS:
        return True
    return any(real == bad or real.startswith(bad + "/") for bad in FORBIDDEN_ROOTS)


def _stack_containers(docker: str, stack_name: str) -> list[dict[str, Any]]:
    if not DOCKER_NAME_RE.match(stack_name):
        raise AgentError("Invalid stack name.")
    rc, out, err = _run_capture(
        [
            docker,
            "ps",
            "-a",
            "--no-trunc",
            "--filter",
            f"label=com.docker.compose.project={stack_name}",
            "--format",
            '{{.ID}}\t{{.State}}\t{{.Label "org.opencontainers.image.title"}}',
        ],
        env=_clean_env(),
        timeout=30.0,
    )
    if rc != 0:
        raise AgentError(
            "Docker could not list the stack's containers: " + err.decode("utf-8", "replace").strip()[-200:]
        )
    rows: list[dict[str, Any]] = []
    for line in out.decode("utf-8", "replace").splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        cid, state, title = parts[0].strip(), parts[1].strip(), parts[2].strip()
        if CONTAINER_ID_RE.match(cid):
            rows.append({"id": cid, "state": state, "own": title == OWN_TITLE})
    return rows


def _start_containers(docker: str, ids: list[str]) -> bool:
    clean = [c for c in ids if CONTAINER_ID_RE.match(c)]
    if not clean:
        return True
    for attempt in range(2):
        rc, _, _ = _run_capture([docker, "start", "--", *clean], env=_clean_env(), timeout=180.0)
        if rc == 0:
            return True
        if attempt == 0:
            time.sleep(2.0)
    return False


def _born(pid: int) -> str:
    """When a process started, in clock ticks since boot; "" when it is gone."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            rest = f.read().rsplit(")", 1)[1].split()
        return "" if rest[0] == "Z" else rest[19]
    except (OSError, IndexError):
        return ""


def _me() -> list[str]:
    return [str(os.getpid()), _born(os.getpid())]


def _still_working(owner: Any) -> bool:
    """The backup that stopped a stack is still running, so the stack is stopped on purpose."""
    if not isinstance(owner, list) or len(owner) != 2 or not str(owner[0]).isdigit() or not owner[1]:
        return False
    return _born(int(owner[0])) == owner[1]


def _write_stopped_file(stack_name: str, ids: list[str]) -> None:
    _ensure_private_dir(STATE_DIR)
    if os.path.exists(STOPPED_FILE):
        raise AgentError("Another backup has a stack stopped on this server. Try again in a few minutes.")
    fd, tmp = tempfile.mkstemp(prefix=".stopped-", dir=STATE_DIR)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump({"stack": stack_name, "ids": ids, "ts": int(time.time()), "owner": _me()}, f)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, STOPPED_FILE)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _clear_stopped_file() -> None:
    with contextlib.suppress(FileNotFoundError, OSError):
        os.unlink(STOPPED_FILE)


def _recover_stopped_stacks() -> None:
    if not os.path.exists(STOPPED_FILE):
        return
    docker = _docker_bin()
    if not docker:
        return
    try:
        with open(STOPPED_FILE) as f:
            data = json.load(f)
        if _still_working(data.get("owner")):
            return
        ids = [str(x) for x in data.get("ids") or [] if isinstance(x, str)]
    except (OSError, ValueError, AttributeError):
        _clear_stopped_file()
        return
    if _start_containers(docker, ids):
        _clear_stopped_file()


def _spawn_watchdog(docker: str) -> None:
    with contextlib.suppress(OSError):
        subprocess.Popen(
            [sys.executable, "-I", "-c", WATCHDOG_SCRIPT, *_me(), STOPPED_FILE, docker],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=_clean_env(),
            cwd="/",
            start_new_session=True,
            close_fds=True,
        )


def _list_stacks() -> list[dict[str, Any]]:
    docker = _docker_bin()
    if not docker:
        return []
    stacks: dict[str, dict[str, Any]] = {}
    rc, out, _ = _run_capture(
        [docker, "compose", "ls", "-a", "--format", "json"],
        env=_clean_env(),
        timeout=30.0,
    )
    if rc == 0 and out.strip():
        with contextlib.suppress(ValueError):
            items = json.loads(out.decode("utf-8", "replace"))
            if isinstance(items, list):
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    name = str(item.get("Name") or "").strip()
                    if not name:
                        continue
                    cf = str(item.get("ConfigFiles") or "")
                    files = [
                        posixpath.normpath(x.strip()) for x in cf.split(",") if x.strip().startswith("/")
                    ]
                    stacks[name] = {
                        "name": name,
                        "dir": posixpath.dirname(files[0]) if files else "",
                        "files": files,
                        "running": 0,
                        "total": 0,
                        "own": False,
                        "paths": [],
                        "_ids": [],
                    }
    fmt = (
        "{{.ID}}\t"
        '{{.Label "com.docker.compose.project"}}\t'
        '{{.Label "com.docker.compose.project.working_dir"}}\t'
        '{{.Label "com.docker.compose.project.config_files"}}\t'
        "{{.State}}\t"
        '{{.Label "org.opencontainers.image.title"}}'
    )
    rc2, out2, _ = _run_capture(
        [docker, "ps", "-a", "--no-trunc", "--format", fmt], env=_clean_env(), timeout=30.0
    )
    all_ids: list[str] = []
    if rc2 == 0:
        for line in out2.decode("utf-8", "replace").splitlines():
            parts = line.split("\t")
            if len(parts) < 6:
                continue
            cid, proj, wdir, cfiles, state, title = (p.strip() for p in parts[:6])
            if not proj:
                continue
            st = stacks.setdefault(
                proj,
                {
                    "name": proj,
                    "dir": "",
                    "files": [],
                    "running": 0,
                    "total": 0,
                    "own": False,
                    "paths": [],
                    "_ids": [],
                },
            )
            if not st["dir"] and wdir.startswith("/"):
                st["dir"] = posixpath.normpath(wdir)
            if not st["files"] and cfiles:
                st["files"] = [
                    posixpath.normpath(x.strip()) for x in cfiles.split(",") if x.strip().startswith("/")
                ]
                if not st["dir"] and st["files"]:
                    st["dir"] = posixpath.dirname(st["files"][0])
            st["total"] += 1
            if state == "running":
                st["running"] += 1
            if title == OWN_TITLE:
                st["own"] = True
            if CONTAINER_ID_RE.match(cid):
                st["_ids"].append(cid)
                all_ids.append(cid)

    mounts_by_id: dict[str, list[dict[str, Any]]] = {}
    if all_ids:
        rc3, out3, _ = _run_capture([docker, "inspect", "--", *all_ids], env=_clean_env(), timeout=30.0)
        if rc3 == 0 and out3.strip():
            with contextlib.suppress(ValueError):
                insp = json.loads(out3.decode("utf-8", "replace"))
                if isinstance(insp, list):
                    for obj in insp:
                        if isinstance(obj, dict) and isinstance(obj.get("Id"), str):
                            mounts = obj.get("Mounts")
                            mounts_by_id[obj["Id"]] = mounts if isinstance(mounts, list) else []

    result: list[dict[str, Any]] = []
    for name in sorted(stacks):
        st = stacks[name]
        seen_paths: set[str] = set()
        paths: list[dict[str, str]] = []
        sdir = st["dir"]
        if sdir and not _skip_mount_path(sdir):
            seen_paths.add(sdir)
            paths.append({"path": sdir, "kind": "compose", "name": name})
        else:
            for cf in st["files"]:
                if not _skip_mount_path(cf) and cf not in seen_paths:
                    seen_paths.add(cf)
                    paths.append({"path": cf, "kind": "compose", "name": posixpath.basename(cf)})
        for cid in st["_ids"]:
            for m in mounts_by_id.get(cid, ()):
                mtype = str(m.get("Type") or "")
                if mtype == "bind":
                    src = str(m.get("Source") or "")
                    if not src.startswith("/") or _skip_mount_path(src):
                        continue
                    norm = posixpath.normpath(src)
                    if norm not in seen_paths:
                        seen_paths.add(norm)
                        mname = posixpath.basename(norm) or str(m.get("Destination") or "").lstrip("/")
                        paths.append({"path": norm, "kind": "bind", "name": mname})
                elif mtype == "volume":
                    mp = str(m.get("Mountpoint") or m.get("Source") or "")
                    if not mp.startswith("/") or _skip_mount_path(mp):
                        continue
                    norm = posixpath.normpath(mp)
                    if norm not in seen_paths:
                        seen_paths.add(norm)
                        mname = str(m.get("Name") or posixpath.basename(norm))
                        paths.append({"path": norm, "kind": "volume", "name": mname})
        result.append(
            {
                "name": name,
                "dir": sdir,
                "files": st["files"],
                "running": st["running"],
                "total": st["total"],
                "own": st["own"],
                "paths": paths,
            }
        )
    return result


def op_look(_req: dict[str, Any]) -> dict[str, Any]:
    return {
        "arch": _detect_arch(),
        "tools": _tools_ok(),
        "disks": _list_disks(),
        "stacks": _list_stacks(),
    }


# ------------------------------------------------------------------ suggest
SUGGEST_SECS = 45.0
# Where a server keeps what cannot be installed again, and what to say about it.
SPOTS = (
    ("/etc", "Settings of the server and its programs"),
    ("/home", "Personal files of everyone with an account"),
    ("/root", "Files of the administrator"),
    ("/opt", "Apps installed by hand"),
    ("/srv", "Data this server keeps for others"),
    ("/usr/local/bin", "Scripts and programs added by hand"),
    ("/usr/local/etc", "Settings of programs added by hand"),
    ("/var/www", "Websites"),
    ("/var/spool/cron", "Scheduled tasks"),
    ("/var/mail", "Mailboxes"),
    ("/var/vmail", "Mailboxes"),
    ("/var/lib/mysql", "Databases"),
    ("/var/lib/postgresql", "Databases"),
    ("/var/lib/mongodb", "Databases"),
)
# Comes back with an installation, or is worth nothing later.
REMADE_ROOTS = (
    "/bin", "/boot", "/lib", "/lib64", "/sbin", "/snap", "/tmp", "/usr", "/var/cache",  # noqa: S108 - only left out, never written to
    "/var/lib/containerd", "/var/lib/docker", "/var/log", "/var/tmp",  # noqa: S108
)  # fmt: skip
REMADE_NAMES = ("node_modules", "__pycache__", ".cache")
# Mounted into a container these say nothing about the app: far more than its own data is in them.
TOO_BROAD = frozenset(
    {"/", "/etc", "/home", "/media", "/mnt", "/opt", "/root", "/srv", "/usr/local", "/var", "/var/lib"}
)
DB_FILES = {"PG_VERSION": "PostgreSQL", "ibdata1": "MariaDB or MySQL", "WiredTiger": "MongoDB"}


def _within(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def _outermost(paths: Any) -> list[str]:
    out: list[str] = []
    for p in sorted(set(paths)):
        if not any(_within(p, o) for o in out):
            out.append(p)
    return out


def _weigh(root: str, leave: set[str], deadline: float) -> dict[str, Any]:
    """The size of a folder without `leave` and what can be made again, and any database in it."""
    got: dict[str, Any] = {"bytes": 0, "files": 0, "partial": False, "db": "", "names": set(), "caches": []}
    todo = [root]
    while todo:
        if time.monotonic() >= deadline:
            got["partial"] = True
            break
        cur = todo.pop()
        try:
            if stat.S_ISREG(os.lstat(cur).st_mode):  # only the root itself: a single mounted file
                got["bytes"] += os.lstat(cur).st_size
                got["files"] += 1
                continue
            with os.scandir(cur) as it:
                entries = list(it)
        except OSError:
            continue
        names = {e.name for e in entries}
        if "CACHEDIR.TAG" in names and cur != root:
            got["caches"].append(cur)
            continue
        for marker, kind in DB_FILES.items():
            if marker in names:
                got["db"] = got["db"] or kind
        for e in entries:
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                got["bytes"] += st.st_size
                got["files"] += 1
            elif stat.S_ISDIR(st.st_mode) and e.path not in leave:
                if e.name in REMADE_NAMES:
                    got["names"].add(e.name)
                else:
                    todo.append(e.path)
    return got


def _docker_data() -> tuple[list[dict[str, Any]], list[str]]:
    """What containers keep on this server, by app, and where Docker keeps its own storage."""
    docker = _docker_bin()
    if not docker:
        return [], []
    apps = [
        {"stack": s["name"], "name": s["name"], "running": s["running"] > 0, "paths": s["paths"]}
        for s in _list_stacks()
        if not s["own"]  # OpsDesk has a backup of its own
    ]
    env = _clean_env()
    rc, out, _ = _run_capture([docker, "ps", "-aq", "--no-trunc"], env=env, timeout=30.0)
    ids = [i for i in out.decode("utf-8", "replace").split() if CONTAINER_ID_RE.match(i)] if rc == 0 else []
    if ids:
        rc, out, _ = _run_capture([docker, "inspect", "--", *ids], env=env, timeout=30.0)
        with contextlib.suppress(ValueError):
            for c in json.loads(out.decode("utf-8", "replace")) if rc == 0 else []:
                labels = (c.get("Config") or {}).get("Labels") or {}
                if labels.get("com.docker.compose.project") or (
                    labels.get("org.opencontainers.image.title") == OWN_TITLE
                ):
                    continue
                paths = [
                    {
                        "path": posixpath.normpath(str(m["Source"])),
                        "kind": m.get("Type"),
                        "name": m.get("Name"),
                    }
                    for m in c.get("Mounts") or []
                    if m.get("Type") in ("bind", "volume")
                    and not _skip_mount_path(str(m.get("Source") or ""))
                ]
                running = bool((c.get("State") or {}).get("Running"))
                name = str(c.get("Name") or "").lstrip("/")
                apps.append({"stack": "", "name": name, "running": running, "paths": paths})
    rc, out, _ = _run_capture([docker, "info", "--format", "{{.DockerRootDir}}"], env=env, timeout=30.0)
    root = out.decode("utf-8", "replace").strip() if rc == 0 else ""
    return apps, [posixpath.normpath(root)] if root.startswith("/") and root != "/" else []


def op_suggest(req: dict[str, Any]) -> dict[str, Any]:
    """Folders worth a backup, from what is really on this server. Reads names and sizes, never contents."""
    raw = req.get("places")
    places = _check_paths(raw) if raw else []
    deadline = time.monotonic() + SUGGEST_SECS
    mounts = _read_mounts()
    away = [
        mp for _src, mp, fs in mounts if fs in NETWORK_FS or fs in ("fuse.sshfs", "fuse.rclone")
    ]  # kept on another machine already
    apps, docker_root = _docker_data()
    never = [*places, *away, *REMADE_ROOTS, *docker_root]

    def junk(path: str) -> bool:
        return any(_within(path, n) for n in never)

    found: dict[str, dict[str, Any]] = {}
    for path, about in SPOTS:
        if (
            os.path.isdir(path)
            and not os.path.islink(path)
            and not any(_within(path, p) for p in places + away)
        ):
            found[path] = {"group": "system", "about": about, "stack": "", "name": "", "live": True}
    for app in apps:
        for m in app["paths"]:
            path = m["path"]
            real = os.path.isdir(path) or os.path.isfile(path)
            if not real or path in TOO_BROAD or path in found or _within(path, "/etc"):
                continue
            if m["kind"] != "volume" and junk(path):
                continue
            if any(_within(path, p) for p in places + away):
                continue
            loose = m["kind"] == "volume" and re.match(r"^[0-9a-f]{64}\Z", str(m.get("name") or ""))
            found[path] = {
                "group": "docker",
                "about": "App folder" if m["kind"] == "compose" else "Data",
                "stack": app["stack"],
                "name": app["name"],
                "live": app["running"],
                "loose": bool(loose),  # a volume nobody named: usually scratch space
            }
    # Of one app only the outermost folder: its settings folder often has the data in it.
    docker = _outermost(p for p, i in found.items() if i["group"] == "docker")
    found = {p: i for p, i in found.items() if i["group"] == "system" or p in docker}
    for d in _list_disks():
        mp = d["mount"]
        if mp in TOO_BROAD or mp in found or junk(mp) or any(_within(mp, p) for p in docker):
            continue
        if not os.path.isdir(mp) or _within(mp, "/etc"):  # inside a container single files are mounted too
            continue
        if d["fstype"] in NETWORK_FS or d["fstype"] == "vfat" or mp in away:
            continue
        found[mp] = {
            "group": "disk",
            "about": "Everything on this disk",
            "stack": "",
            "name": "",
            "live": False,
        }

    order = {"system": 0, "docker": 1, "disk": 2}
    todo = sorted(found, key=lambda p: (order[found[p]["group"]], found[p]["name"].lower(), p))
    items: list[dict[str, Any]] = []
    names: set[str] = set()
    caches: list[str] = []
    for n, path in enumerate(todo):
        i = found[path]
        inside = _outermost(p for p in [*found, *never] if p != path and _within(p, path))
        now = time.monotonic()
        share = max(0.0, deadline - now) / (len(todo) - n) * 2  # most folders need far less than their part
        w = _weigh(path, set(inside), min(deadline, now + share))
        if not w["files"] and not w["partial"]:
            continue
        names |= w["names"]
        caches += w["caches"]
        whole_db = bool(w["db"]) and (i["group"] == "docker" or i["about"] == "Databases")
        items.append(
            {
                "path": path,
                "group": i["group"],
                "about": i["about"],
                "stack": i["stack"],
                "name": i["name"],
                "bytes": w["bytes"],
                "files": w["files"],
                "partial": w["partial"],
                "db": w["db"] if i["live"] else "",
                "pick": i["group"] != "disk" and not i.get("loose") and not (whole_db and i["live"]),
                "leave": [p for p in inside if os.path.exists(p)],
                "disk": _disks_for_existing_path(path, mounts),
            }
        )
    return {
        "items": items,
        "remade": sorted(names) + [c for c in sorted(set(caches)) if not re.search(r"[\\*?\[\]]", c)][:20],
        "places": {p: _disks_for_existing_path(p, mounts) for p in places if os.path.exists(p)},
    }


# ------------------------------------------------------------------ local place ops
def _restic_base(restic_bin: str, path: str) -> list[str]:
    _ensure_private_dir(CACHE_DIR)
    return [*_low_prio_prefix(), restic_bin, "-r", path, "--cache-dir", CACHE_DIR, "--retry-lock", "5m"]


def _restic_unlock(restic_bin: str, path: str, env: dict[str, str]) -> tuple[int, bytes]:
    rc, _, err = _run_capture(
        [restic_bin, "-r", path, "--cache-dir", CACHE_DIR, "--retry-lock", "5m", "unlock"],
        env=env,
        timeout=60.0,
    )
    return rc, err


def _dir_size(path: str) -> int:
    total = 0
    stack = [path]
    while stack:
        cur = stack.pop()
        try:
            it = os.scandir(cur)
        except OSError:
            continue
        with it:
            for entry in it:
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    total += st.st_size
                elif stat.S_ISDIR(st.st_mode):
                    stack.append(entry.path)
    return total


def op_prepare(req: dict[str, Any]) -> dict[str, Any]:
    path = _norm_abs_path(req.get("path"), "backup folder")
    secret = _check_secret(req.get("password"))
    _ensure_private_dir(path)
    _ensure_private_dir(CACHE_DIR)
    restic_bin = _require_restic()
    env = _clean_env(secret, CACHE_DIR)
    cfg_path = os.path.join(path, "config")
    if not os.path.exists(cfg_path):
        rc, _, err = _run_capture([restic_bin, "-r", path, "init"], env=env, timeout=120.0)
        if rc != 0:
            raise AgentError(_plain_restic_error(err, "Could not prepare the backup folder."))
        return {"new": True}
    rc, err = _restic_unlock(restic_bin, path, env)
    if rc != 0:
        raise AgentError(_plain_restic_error(err, "Could not open the backup folder."))
    rc2, _, err2 = _run_capture(
        [restic_bin, "-r", path, "--cache-dir", CACHE_DIR, "--retry-lock", "5m", "cat", "config"],
        env=env,
        timeout=60.0,
    )
    if rc2 != 0:
        raise AgentError(_plain_restic_error(err2, "Could not verify the backup folder key."))
    return {"new": False}


def _parse_backup_summary(lines: list[bytes]) -> tuple[dict[str, Any], list[str]]:
    summary: dict[str, Any] = {}
    unread: list[str] = []
    for raw in lines:
        raw = raw.strip()
        if not raw or not raw.startswith(b"{"):
            continue
        with contextlib.suppress(ValueError):
            obj = json.loads(raw.decode("utf-8", "replace"))
            if not isinstance(obj, dict):
                continue
            mtype = obj.get("message_type")
            if mtype == "summary":
                summary = obj
            elif mtype == "error" and len(unread) < MAX_UNREAD:
                item = str(obj.get("item") or obj.get("message") or "").strip()
                if item and item not in unread:
                    unread.append(item[:300])
    return summary, unread


def _summary_to_done(
    summary: dict[str, Any], unread: list[str], secs: int, stopped_secs: int
) -> dict[str, Any]:
    files = summary.get("total_files_processed")
    if files is None:
        files = (
            int(summary.get("files_new") or 0)
            + int(summary.get("files_changed") or 0)
            + int(summary.get("files_unmodified") or 0)
        )
    return {
        "copy": str(summary.get("snapshot_id") or "")[:8],
        "files": int(files or 0),
        "bytes": int(summary.get("total_bytes_processed") or 0),
        "added": int(summary.get("data_added") or 0),
        "secs": int(secs),
        "stopped_secs": int(stopped_secs),
        "unread": unread[:MAX_UNREAD],
    }


def op_own(req: dict[str, Any]) -> dict[str, Any]:
    path = _norm_abs_path(req.get("path"), "backup folder")
    secret = _check_secret(req.get("password"))
    name = str(req.get("name") or "").strip()
    if not NAME_RE.match(name):
        raise AgentError("Invalid backup file name.")
    restic_bin = _require_restic()
    env = _clean_env(secret, CACHE_DIR)
    started = time.monotonic()
    cmd = [
        *_restic_base(restic_bin, path),
        "--compression",
        "auto",
        "--json",
        "backup",
        "--stdin",
        f"--stdin-filename={name}",
        "--host=opsdesk",
        "--tag=opsdesk",
    ]
    proc = _spawn(cmd, env=env, stdin=subprocess.PIPE)
    out_lines: list[bytes] = []
    err_buf = bytearray()

    def read_out() -> None:
        if proc.stdout is None:
            return
        buf = bytearray()
        with contextlib.suppress(OSError):
            while True:
                chunk = proc.stdout.read(COPY_CHUNK)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    idx = buf.index(b"\n")
                    out_lines.append(bytes(buf[:idx]))
                    del buf[: idx + 1]
        if buf:
            out_lines.append(bytes(buf))

    def read_err() -> None:
        if proc.stderr is None:
            return
        with contextlib.suppress(OSError):
            while True:
                chunk = proc.stderr.read(COPY_CHUNK)
                if not chunk:
                    break
                if len(err_buf) < 256 * 1024:
                    err_buf.extend(chunk[: 256 * 1024 - len(err_buf)])

    t_out = threading.Thread(target=read_out, daemon=True)
    t_err = threading.Thread(target=read_err, daemon=True)
    t_out.start()
    t_err.start()
    try:
        with contextlib.suppress(OSError):
            in_fd = proc.stdin.fileno() if proc.stdin is not None else -1
            while True:
                chunk = os.read(0, COPY_CHUNK)
                if not chunk:
                    break
                _write_all(in_fd, chunk)
    finally:
        if proc.stdin is not None:
            with contextlib.suppress(OSError):
                proc.stdin.close()
    rc = proc.wait()
    _unregister_child(proc.pid)
    t_out.join(timeout=10.0)
    t_err.join(timeout=10.0)
    for pipe in (proc.stdout, proc.stderr):
        if pipe is not None:
            with contextlib.suppress(OSError):
                pipe.close()
    if rc not in (0, 3):
        raise AgentError(_plain_restic_error(bytes(err_buf), "Could not save OpsDesk's own backup."))
    summary, unread = _parse_backup_summary(out_lines)
    return _summary_to_done(summary, unread, int(time.monotonic() - started), 0)


def _list_snapshots(restic_bin: str, path: str, env: dict[str, str]) -> list[dict[str, Any]]:
    rc, out, err = _run_capture(
        [*_restic_base(restic_bin, path), "snapshots", "--json"],
        env=env,
        timeout=120.0,
    )
    if rc != 0:
        raise AgentError(_plain_restic_error(err, "Could not list backup copies."))
    try:
        raw = json.loads(out.decode("utf-8", "replace") or "[]")
    except ValueError:
        raise AgentError("Could not read backup copy list.") from None
    return raw if isinstance(raw, list) else []


def op_copies(req: dict[str, Any]) -> dict[str, Any]:
    path = _norm_abs_path(req.get("path"), "backup folder")
    secret = _check_secret(req.get("password"))
    restic_bin = _require_restic()
    env = _clean_env(secret, CACHE_DIR)
    snaps = _list_snapshots(restic_bin, path, env)
    copies: list[dict[str, Any]] = []
    for s in snaps:
        if not isinstance(s, dict):
            continue
        got = s.get("summary")
        summ: dict[str, Any] = got if isinstance(got, dict) else {}
        files = summ.get("total_files_processed")
        if files is None:
            files = (
                int(summ.get("files_new") or 0)
                + int(summ.get("files_changed") or 0)
                + int(summ.get("files_unmodified") or 0)
            )
        copies.append(
            {
                "id": str(s.get("short_id") or str(s.get("id") or "")[:8]),
                "time": _parse_rfc3339(str(s.get("time") or "")),
                "files": int(files or 0),
                "bytes": int(summ.get("total_bytes_processed") or 0),
                "paths": [str(p) for p in (s.get("paths") or []) if isinstance(p, str)],
            }
        )
    copies.sort(key=lambda c: c["time"], reverse=True)
    return {"copies": copies, "used": _dir_size(path)}


def op_list(req: dict[str, Any]) -> dict[str, Any]:
    path = _norm_abs_path(req.get("path"), "backup folder")
    secret = _check_secret(req.get("password"))
    copy_id = _check_copy_id(req.get("copy"))
    target_dir = _norm_copy_path(req.get("dir"), allow_root=True)
    restic_bin = _require_restic()
    env = _clean_env(secret, CACHE_DIR)
    cmd = [*_restic_base(restic_bin, path), "ls", "--json", "--", copy_id, target_dir]
    proc = _spawn(cmd, env=env)
    err_buf = bytearray()

    def read_err() -> None:
        if proc.stderr is None:
            return
        with contextlib.suppress(OSError):
            while True:
                c = proc.stderr.read(COPY_CHUNK)
                if not c:
                    break
                if len(err_buf) < 65536:
                    err_buf.extend(c[: 65536 - len(err_buf)])

    t_err = threading.Thread(target=read_err, daemon=True)
    t_err.start()
    entries: list[dict[str, Any]] = []
    more = False
    seen_paths: set[str] = set()
    try:
        buf = bytearray()
        while proc.stdout is not None:
            chunk = proc.stdout.read(COPY_CHUNK)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                idx = buf.index(b"\n")
                raw = bytes(buf[:idx]).strip()
                del buf[: idx + 1]
                if not raw or not raw.startswith(b"{"):
                    continue
                try:
                    obj = json.loads(raw.decode("utf-8", "replace"))
                except ValueError:
                    continue
                if not isinstance(obj, dict) or obj.get("struct_type") != "node":
                    continue
                npath = posixpath.normpath(str(obj.get("path") or ""))
                if not npath or npath == target_dir or posixpath.dirname(npath) != target_dir:
                    continue
                if npath in seen_paths:
                    continue
                if len(entries) >= MAX_LIST_ENTRIES:
                    more = True
                    _stop_proc(proc, 2.0)
                    break
                seen_paths.add(npath)
                kind = "folder" if obj.get("type") == "dir" else "file"
                entries.append(
                    {
                        "name": str(obj.get("name") or posixpath.basename(npath)),
                        "path": npath,
                        "kind": kind,
                        "size": int(obj.get("size") or 0),
                        "mtime": _parse_rfc3339(str(obj.get("mtime") or "")),
                    }
                )
            if more:
                break
    finally:
        rc = proc.wait() if not more else 0
        _unregister_child(proc.pid)
        t_err.join(timeout=5.0)
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                with contextlib.suppress(OSError):
                    pipe.close()
    if not more and rc != 0:
        raise AgentError(_plain_restic_error(bytes(err_buf), "Could not list files in this backup copy."))
    entries.sort(key=lambda e: (e["kind"] != "folder", e["name"].lower()))
    return {"entries": entries, "more": more}


def op_dump(req: dict[str, Any]) -> None:
    path = _norm_abs_path(req.get("path"), "backup folder")
    secret = _check_secret(req.get("password"))
    copy_id = _check_copy_id(req.get("copy"))
    target_file = _norm_copy_path(req.get("file"), allow_root=False)
    restic_bin = _require_restic()
    env = _clean_env(secret, CACHE_DIR)
    cmd = [*_restic_base(restic_bin, path), "dump", "--", copy_id, target_file]
    proc = _spawn(cmd, env=env)
    err_buf = bytearray()

    def read_err() -> None:
        if proc.stderr is None:
            return
        with contextlib.suppress(OSError):
            while True:
                c = proc.stderr.read(COPY_CHUNK)
                if not c:
                    break
                if len(err_buf) < 65536:
                    err_buf.extend(c[: 65536 - len(err_buf)])

    t_err = threading.Thread(target=read_err, daemon=True)
    t_err.start()
    try:
        if proc.stdout is not None:
            while True:
                chunk = proc.stdout.read(COPY_CHUNK)
                if not chunk:
                    break
                _write_all(1, chunk)
    except OSError:
        _stop_proc(proc, 2.0)
    rc = proc.wait()
    _unregister_child(proc.pid)
    t_err.join(timeout=5.0)
    for pipe in (proc.stdout, proc.stderr):
        if pipe is not None:
            with contextlib.suppress(OSError):
                pipe.close()
    if rc != 0:
        raise AgentError(_plain_restic_error(bytes(err_buf), "Could not read that file from the backup."))


def _check_keep_count(raw: Any, label: str) -> int:
    try:
        val = int(raw or 0)
    except (TypeError, ValueError):
        raise AgentError(f"Invalid {label} count.") from None
    if val < 0 or val > 3650:
        raise AgentError(f"The {label} count must be between 0 and 3650.")
    return val


def op_keep(req: dict[str, Any]) -> dict[str, Any]:
    path = _norm_abs_path(req.get("path"), "backup folder")
    secret = _check_secret(req.get("password"))
    daily = _check_keep_count(req.get("daily"), "daily")
    weekly = _check_keep_count(req.get("weekly"), "weekly")
    monthly = _check_keep_count(req.get("monthly"), "monthly")
    prune = bool(req.get("prune"))
    if daily == 0 and weekly == 0 and monthly == 0:
        raise AgentError("At least one keep count must be greater than zero.")
    restic_bin = _require_restic()
    env = _clean_env(secret, CACHE_DIR)
    _restic_unlock(restic_bin, path, env)
    before = _dir_size(path)
    cmd = [
        *_restic_base(restic_bin, path),
        "forget",
        "--json",
        f"--keep-daily={daily}",
        f"--keep-weekly={weekly}",
        f"--keep-monthly={monthly}",
    ]
    if prune:
        cmd.append("--prune")
    rc, _, err = _run_capture(cmd, env=env, timeout=1800.0)
    if rc != 0:
        raise AgentError(_plain_restic_error(err, "Could not clean up old backup copies."))
    after = _dir_size(path)
    snaps = _list_snapshots(restic_bin, path, env)
    return {"left": len(snaps), "freed": max(0, before - after)}


def op_check(req: dict[str, Any]) -> dict[str, Any]:
    path = _norm_abs_path(req.get("path"), "backup folder")
    secret = _check_secret(req.get("password"))
    part = str(req.get("part") or "1/52").strip()
    m = PART_RE.match(part)
    if not m or int(m.group(1)) > int(m.group(2)):
        raise AgentError("Invalid check part (expected n/52).")
    restic_bin = _require_restic()
    env = _clean_env(secret, CACHE_DIR)
    rc, _, err = _run_capture(
        [*_restic_base(restic_bin, path), "check", f"--read-data-subset={part}"],
        env=env,
        timeout=3600.0,
    )
    if rc != 0:
        return {"ok": False, "message": _plain_restic_error(err, "The backup check found a problem.")}

    snaps = _list_snapshots(restic_bin, path, env)
    if not snaps:
        return {"ok": True, "message": f"Checked part {part} (no copies yet)."}
    snaps.sort(key=lambda s: _parse_rfc3339(str(s.get("time") or "")), reverse=True)
    latest_id = str(snaps[0].get("short_id") or str(snaps[0].get("id") or "")[:8])

    candidates: list[tuple[str, int]] = []
    proc = _spawn([*_restic_base(restic_bin, path), "ls", "--json", "--recursive", "--", latest_id], env=env)
    err_buf = bytearray()

    def read_err() -> None:
        if proc.stderr is None:
            return
        with contextlib.suppress(OSError):
            while True:
                c = proc.stderr.read(COPY_CHUNK)
                if not c:
                    break
                if len(err_buf) < 65536:
                    err_buf.extend(c[: 65536 - len(err_buf)])

    t_err = threading.Thread(target=read_err, daemon=True)
    t_err.start()
    buf = bytearray()
    stopped_early = False
    rc_ls = 0
    try:
        if proc.stdout is not None:
            while len(candidates) < MAX_CHECK_SCAN:
                chunk = proc.stdout.read(COPY_CHUNK)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    idx = buf.index(b"\n")
                    raw = bytes(buf[:idx]).strip()
                    del buf[: idx + 1]
                    if not raw or not raw.startswith(b"{"):
                        continue
                    with contextlib.suppress(ValueError):
                        obj = json.loads(raw.decode("utf-8", "replace"))
                        if (
                            isinstance(obj, dict)
                            and obj.get("struct_type") == "node"
                            and obj.get("type") == "file"
                        ):
                            fsize = int(obj.get("size") or 0)
                            fpath = str(obj.get("path") or "")
                            if fpath.startswith("/") and 0 < fsize <= 5 * 1024 * 1024:
                                candidates.append((fpath, fsize))
                                if len(candidates) >= MAX_CHECK_SCAN:
                                    stopped_early = True
                                    break
    finally:
        if stopped_early:
            _stop_proc(proc, 2.0)
        else:
            rc_ls = proc.wait(timeout=30.0)
            _unregister_child(proc.pid)
        t_err.join(timeout=5.0)
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                with contextlib.suppress(OSError):
                    pipe.close()

    if not stopped_early and rc_ls != 0:
        return {"ok": False, "message": _plain_restic_error(bytes(err_buf), "Could not inspect copy files.")}

    if not candidates:
        return {"ok": True, "message": f"Checked part {part}."}

    rng = secrets.SystemRandom()
    rng.shuffle(candidates)
    chosen: list[tuple[str, int]] = []
    chosen_bytes = 0
    for fpath, fsize in candidates:
        if len(chosen) >= MAX_CHECK_FILES:
            break
        if chosen_bytes + fsize > MAX_CHECK_BYTES:
            continue
        chosen.append((fpath, fsize))
        chosen_bytes += fsize
    if not chosen:
        return {"ok": True, "message": f"Checked part {part}."}

    work_dir = _make_run_dir()
    try:
        verify_dir = os.path.join(work_dir, "verify")
        os.mkdir(verify_dir, 0o700)
        cmd = [
            *_restic_base(restic_bin, path),
            "restore",
            f"--target={verify_dir}",
            *[f"--include={_glob_safe(fpath)}" for fpath, _ in chosen],
            "--",
            latest_id,
        ]
        rc2, _, err2 = _run_capture(cmd, env=env, timeout=600.0)
        if rc2 != 0:
            return {
                "ok": False,
                "message": _plain_restic_error(err2, "Test restore during backup check failed."),
            }
        for fpath, expected in chosen:
            restored = os.path.join(verify_dir, fpath.lstrip("/"))
            try:
                actual = os.lstat(restored).st_size
            except OSError:
                return {"ok": False, "message": f"Test restore missed file {fpath}."}
            if actual != expected:
                return {"ok": False, "message": f"Test restore size differed for {fpath}."}
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
    return {"ok": True, "message": f"Checked part {part} and verified {len(chosen)} files."}


def op_forget_all(req: dict[str, Any]) -> dict[str, Any]:
    path = _norm_abs_path(req.get("path"), "backup folder")
    if not os.path.exists(path):
        return {"ok": True}
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise AgentError("Refusing to delete: that path is not a real backup folder.")
    entries = set(os.listdir(path))
    if "config" not in entries:
        raise AgentError("Refusing to delete: this folder is not a backup folder.")
    cfg_st = os.lstat(os.path.join(path, "config"))
    if not stat.S_ISREG(cfg_st.st_mode):
        raise AgentError("Refusing to delete: the backup config file is not a regular file.")
    foreign = sorted(entries - ALLOWED_RESTIC_ENTRIES)
    if foreign:
        raise AgentError(f"Refusing to delete: this folder holds other files ({foreign[0]}).")
    shutil.rmtree(path)
    return {"ok": True}


# ------------------------------------------------------------------ place relay server
class _ServeSession:
    def __init__(self, proc: subprocess.Popen[bytes], writer: FrameWriter) -> None:
        self.proc = proc
        self.writer = writer
        self.aborted = False
        self.done = False
        self._in_lock = threading.Lock()
        self._in_closed = False
        self.err_tail = bytearray()
        self.t_out = threading.Thread(target=self._pump_stdout, daemon=True)
        self.t_err = threading.Thread(target=self._pump_stderr, daemon=True)

    def start(self) -> None:
        self.t_out.start()
        self.t_err.start()

    def write_in(self, data: bytes) -> None:
        with self._in_lock:
            if self._in_closed or self.proc.stdin is None:
                return
            try:
                _write_all(self.proc.stdin.fileno(), data)
            except OSError:
                self._close_in_locked()

    def eof_in(self) -> None:
        with self._in_lock:
            self._close_in_locked()

    def _close_in_locked(self) -> None:
        if not self._in_closed:
            self._in_closed = True
            if self.proc.stdin is not None:
                with contextlib.suppress(OSError):
                    self.proc.stdin.close()

    def abort(self) -> None:
        self.aborted = True
        self.eof_in()
        _stop_proc(self.proc, 3.0)
        self.t_out.join(timeout=5.0)
        self.t_err.join(timeout=2.0)

    def _pump_stdout(self) -> None:
        try:
            if self.proc.stdout is not None:
                fd = self.proc.stdout.fileno()
                while True:
                    chunk = os.read(fd, COPY_CHUNK)
                    if not chunk:
                        break
                    if self.aborted:
                        break
                    self.writer.send(F_DATA, chunk)
            if not self.aborted:
                self.writer.send(F_EOF)
        except OSError:
            self.aborted = True
        finally:
            if self.proc.stdout is not None:
                with contextlib.suppress(OSError):
                    self.proc.stdout.close()
            try:
                rc = self.proc.wait(timeout=10.0)
            except subprocess.TimeoutExpired:
                _stop_proc(self.proc, 3.0)
                rc = self.proc.returncode or 1
            _unregister_child(self.proc.pid)
            self.t_err.join(timeout=2.0)
            if not self.aborted:
                with contextlib.suppress(OSError):
                    if rc != 0 and self.err_tail:
                        msg = bytes(self.err_tail).decode("utf-8", "replace").strip().splitlines()[-1][:300]
                        self.writer.send(F_ERR, msg.encode("utf-8"))
                    self.writer.send(F_CLOSE)
            self.done = True

    def _pump_stderr(self) -> None:
        try:
            if self.proc.stderr is not None:
                fd = self.proc.stderr.fileno()
                with contextlib.suppress(OSError):
                    while True:
                        chunk = os.read(fd, 8192)
                        if not chunk:
                            break
                        self.err_tail += chunk
                        if len(self.err_tail) > 4096:
                            del self.err_tail[:-4096]
        finally:
            if self.proc.stderr is not None:
                with contextlib.suppress(OSError):
                    self.proc.stderr.close()


def op_serve(req: dict[str, Any]) -> None:
    path = _norm_abs_path(req.get("path"), "backup folder")
    _ensure_private_dir(path)
    rclone_bin = _require_rclone()
    writer = FrameWriter(1)
    current: _ServeSession | None = None
    try:
        while not _stop_event.is_set():
            try:
                frame = _read_frame(0)
            except (EOFError, OSError):
                break
            if frame is None:
                break
            ftype, payload = frame
            if ftype == F_OPEN:
                if current is not None:
                    current.abort()
                    current = None
                try:
                    proc = _spawn(
                        [rclone_bin, "serve", "restic", "--stdio", "--append-only", "--", path],
                        env=_clean_env(),
                        stdin=subprocess.PIPE,
                    )
                except OSError as e:
                    with contextlib.suppress(OSError):
                        writer.send(F_ERR, f"Could not start rclone: {e}".encode())
                        writer.send(F_CLOSE)
                    continue
                current = _ServeSession(proc, writer)
                current.start()
            elif ftype == F_DATA:
                if current is not None and not current.done:
                    current.write_in(payload)
            elif ftype == F_EOF:
                if current is not None and not current.done:
                    current.eof_in()
            elif ftype == F_CLOSE and current is not None:
                current.abort()
                current = None
    finally:
        if current is not None:
            current.abort()


# ------------------------------------------------------------------ source relay client
def _run_restic_relayed(
    cmd: list[str],
    env: dict[str, str],
    sock_path: str,
    on_line: Any,
    timeout: float = 14400.0,
) -> tuple[int, str, str]:
    """Run one restic command talking over the framed stdin/stdout channel.

    Returns (exit_code, stderr_tail, remote_error).
    """
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        srv.bind(sock_path)
        os.chmod(sock_path, 0o600)
        srv.listen(1)
        srv.settimeout(1.0)
    except OSError as e:
        with contextlib.suppress(OSError):
            srv.close()
        raise AgentError(f"Could not create local relay socket: {e}") from None

    writer = FrameWriter(1)
    proc = _spawn(cmd, env=env)
    err_buf = bytearray()
    remote_err: list[str] = []
    session_done = threading.Event()
    local_closed = threading.Event()
    accept_done = threading.Event()
    conn_holder: list[socket.socket | None] = [None]

    def drain_stderr() -> None:
        if proc.stderr is None:
            return
        with contextlib.suppress(OSError):
            while True:
                c = proc.stderr.read(COPY_CHUNK)
                if not c:
                    break
                if len(err_buf) < 256 * 1024:
                    err_buf.extend(c[: 256 * 1024 - len(err_buf)])

    def drain_stdout() -> None:
        if proc.stdout is None:
            return
        buf = bytearray()
        with contextlib.suppress(OSError):
            while True:
                c = proc.stdout.read(COPY_CHUNK)
                if not c:
                    break
                buf += c
                while b"\n" in buf:
                    idx = buf.index(b"\n")
                    line = bytes(buf[:idx])
                    del buf[: idx + 1]
                    on_line(line)
        if buf:
            on_line(bytes(buf))

    def pump_tx(conn: socket.socket) -> None:
        while not _stop_event.is_set() and not session_done.is_set():
            try:
                data = conn.recv(COPY_CHUNK)
            except OSError:
                break
            if not data:
                break
            try:
                writer.send(F_DATA, data)
            except OSError:
                _stop_event.set()
                break
        if not session_done.is_set() and not _stop_event.is_set():
            with contextlib.suppress(OSError):
                writer.send(F_EOF)

    def pump_rx(conn: socket.socket) -> None:
        try:
            while not _stop_event.is_set():
                try:
                    frame = _read_frame(0)
                except (EOFError, OSError):
                    _stop_event.set()
                    _kill_pg(proc.pid, signal.SIGTERM)
                    break
                if frame is None:
                    _stop_event.set()
                    _kill_pg(proc.pid, signal.SIGTERM)
                    break
                ftype, payload = frame
                if ftype == F_DATA:
                    if not local_closed.is_set():
                        try:
                            conn.sendall(payload)
                        except OSError:
                            local_closed.set()
                elif ftype == F_EOF:
                    with contextlib.suppress(OSError):
                        conn.shutdown(socket.SHUT_WR)
                elif ftype == F_ERR:
                    msg = payload.decode("utf-8", "replace").strip()
                    if msg:
                        remote_err.append(msg)
                    local_closed.set()
                    _kill_pg(proc.pid, signal.SIGTERM)
                elif ftype == F_CLOSE:
                    break
        finally:
            session_done.set()
            with contextlib.suppress(OSError):
                conn.close()

    t_tx: threading.Thread | None = None
    t_rx: threading.Thread | None = None

    def accept_loop() -> None:
        nonlocal t_tx, t_rx
        try:
            while proc.poll() is None and not _stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:  # noqa: UP041 - Python 3.9
                    continue
                except OSError:
                    break
                conn_holder[0] = conn
                writer.send(F_OPEN)
                t_tx = threading.Thread(target=pump_tx, args=(conn,), daemon=True)
                t_rx = threading.Thread(target=pump_rx, args=(conn,), daemon=True)
                t_tx.start()
                t_rx.start()
                break
        except OSError:
            _stop_event.set()
            _kill_pg(proc.pid, signal.SIGTERM)
        finally:
            accept_done.set()

    t_err = threading.Thread(target=drain_stderr, daemon=True)
    t_out = threading.Thread(target=drain_stdout, daemon=True)
    t_acc = threading.Thread(target=accept_loop, daemon=True)
    t_err.start()
    t_out.start()
    t_acc.start()

    deadline = time.monotonic() + timeout
    try:
        while proc.poll() is None:
            if _stop_event.is_set() or time.monotonic() > deadline:
                _stop_proc(proc, 3.0)
                break
            time.sleep(0.1)
    finally:
        if proc.poll() is None:
            _stop_proc(proc, 3.0)
        _unregister_child(proc.pid)
        with contextlib.suppress(OSError):
            srv.close()
        accept_done.wait(timeout=3.0)
        if t_tx is not None:
            t_tx.join(timeout=5.0)
        # Wait for place to finish flushing and send F_CLOSE before returning.
        if t_rx is not None and not session_done.wait(timeout=30.0):
            with contextlib.suppress(OSError):
                writer.send(F_CLOSE)
            if conn_holder[0] is not None:
                with contextlib.suppress(OSError):
                    conn_holder[0].close()
            t_rx.join(timeout=3.0)
        t_out.join(timeout=10.0)
        t_err.join(timeout=5.0)
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                with contextlib.suppress(OSError):
                    pipe.close()
        with contextlib.suppress(OSError):
            os.unlink(sock_path)

    rc = proc.returncode if proc.returncode is not None else 1
    rem = remote_err[-1] if remote_err else ""
    return rc, _redact(bytes(err_buf).decode("utf-8", "replace")), rem


# ------------------------------------------------------------------ backup & restore
def _check_stack_stoppable(stack: dict[str, Any] | None) -> tuple[str | None, list[str]]:
    if not stack:
        return None, []
    name = str(stack.get("name") or "").strip()
    if not name or not stack.get("stop"):
        return name or None, []
    docker = _docker_bin()
    if not docker:
        raise AgentError("Docker is not available on this server.")
    containers = _stack_containers(docker, name)
    if any(c["own"] for c in containers):
        raise AgentError("OpsDesk cannot stop its own stack during a backup.")
    running_ids = [c["id"] for c in containers if c["state"] == "running"]
    return name, running_ids


def _prepare_relay_dir(work_dir: str) -> tuple[str, str]:
    relay_py = os.path.join(work_dir, "relay.py")
    fd = os.open(relay_py, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(RELAY_SCRIPT)
    sock_path = os.path.join(work_dir, "relay.sock")
    return relay_py, sock_path


def _restic_relay_cmd(restic_bin: str, relay_py: str, sock_path: str) -> list[str]:
    _ensure_private_dir(CACHE_DIR)
    return [
        *_low_prio_prefix(),
        restic_bin,
        "-r",
        "rclone:opsdesk",
        "-o",
        f"rclone.program={sys.executable}",
        "-o",
        f"rclone.args=-I {relay_py} {sock_path}",
        "--cache-dir",
        CACHE_DIR,
        "--retry-lock",
        "5m",
    ]


def _make_progress_handler(kind: str, state: dict[str, Any], unread: list[str]) -> Any:
    last_emit = [0.0]

    def on_line(raw: bytes) -> None:
        raw = raw.strip()
        if not raw or not raw.startswith(b"{"):
            return
        with contextlib.suppress(ValueError):
            obj = json.loads(raw.decode("utf-8", "replace"))
            if not isinstance(obj, dict):
                return
            mtype = obj.get("message_type")
            if mtype == "status":
                if kind == "restore":
                    done = int(obj.get("bytes_restored") or 0)
                    total = int(obj.get("total_bytes") or 0)
                    state["files"] = int(obj.get("files_restored") or state.get("files", 0))
                    state["bytes"] = done
                else:
                    done = int(obj.get("bytes_done") or 0)
                    total = int(obj.get("total_bytes") or 0)
                now = time.monotonic()
                if now - last_emit[0] >= 2.0:
                    last_emit[0] = now
                    _emit({"ev": "progress", "done": done, "total": total})
            elif mtype == "summary":
                state["summary"] = obj
            elif mtype == "error" and len(unread) < MAX_UNREAD:
                item = str(obj.get("item") or obj.get("message") or "").strip()
                if item and item not in unread:
                    unread.append(item[:300])

    return on_line


def op_backup(req: dict[str, Any]) -> None:
    paths = _check_paths(req.get("paths"))
    excludes = _check_excludes(req.get("exclude"))
    secret = _check_secret(req.get("password"))
    tag = _check_tag(req.get("tag"))
    stack = req.get("stack") if isinstance(req.get("stack"), dict) else None
    do_stop = bool(stack and stack.get("stop"))
    restic_bin = _require_restic()
    env = _clean_env(secret, CACHE_DIR)
    stack_name, running_ids = _check_stack_stoppable(stack)
    started = time.monotonic()
    stopped_secs = 0
    work_dir = _make_run_dir()
    global _in_cleanup
    try:
        relay_py, sock_path = _prepare_relay_dir(work_dir)
        base_cmd = [
            *_restic_relay_cmd(restic_bin, relay_py, sock_path),
            "--compression",
            "auto",
            "--json",
            "backup",
            f"--host={tag}",
            f"--tag={tag}",
            *[f"--exclude={e}" for e in excludes],
            "--",
            *paths,
        ]

        _emit({"ev": "phase", "phase": "first"})
        state: dict[str, Any] = {}
        unread: list[str] = []
        rc, err, rem_err = _run_restic_relayed(
            base_cmd, env, sock_path, _make_progress_handler("backup", state, unread)
        )
        if rem_err:
            raise AgentError(rem_err)
        if rc not in (0, 3):
            raise AgentError(_plain_restic_error(err.encode("utf-8"), "The backup failed."))
        if _stop_event.is_set():
            raise AgentError("The backup was stopped.")

        if do_stop and stack_name and running_ids:
            docker = _docker_bin()
            if not docker:
                raise AgentError("Docker is not available on this server.")
            _write_stopped_file(stack_name, running_ids)
            _spawn_watchdog(docker)
            stop_started = time.monotonic()
            stopped_ok = False
            try:
                _emit({"ev": "phase", "phase": "stopping"})
                rc_s, _, err_s = _run_capture(
                    [docker, "stop", "--", *running_ids], env=_clean_env(), timeout=120.0
                )
                if rc_s != 0:
                    raise AgentError(
                        "Could not stop the stack: " + err_s.decode("utf-8", "replace").strip()[-200:]
                    )
                stopped_ok = True
                _emit({"ev": "phase", "phase": "changes"})
                state2: dict[str, Any] = {}
                unread2: list[str] = []
                rc2, err2, rem_err2 = _run_restic_relayed(
                    base_cmd, env, sock_path, _make_progress_handler("backup", state2, unread2)
                )
                if rem_err2:
                    raise AgentError(rem_err2)
                if rc2 not in (0, 3):
                    raise AgentError(_plain_restic_error(err2.encode("utf-8"), "The second pass failed."))
                state = state2
                for item in unread2:
                    if item not in unread and len(unread) < MAX_UNREAD:
                        unread.append(item)
            finally:
                prev_cleanup = _in_cleanup
                _in_cleanup = True
                try:
                    _emit({"ev": "phase", "phase": "starting"})
                    if _start_containers(docker, running_ids):
                        _clear_stopped_file()
                    if stopped_ok:
                        stopped_secs = int(time.monotonic() - stop_started)
                finally:
                    _in_cleanup = prev_cleanup

        done = _summary_to_done(
            state.get("summary") or {}, unread, int(time.monotonic() - started), stopped_secs
        )
        done["ev"] = "done"
        _emit(done)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


def _glob_safe(path: str) -> str:
    """A path as a restic pattern that matches only itself."""
    return re.sub(r"([\\*?\[\]])", r"\\\1", path)


def _copy_roots(base: list[str], copy_id: str, env: dict[str, str], sock_path: str) -> list[str]:
    """The folders and files a copy was made of."""
    lines: list[bytes] = []
    rc, err, remote = _run_restic_relayed(
        [*base, "--json", "snapshots", "--", copy_id], env, sock_path, lines.append, timeout=600.0
    )
    if remote:
        raise AgentError(remote)
    if rc != 0:
        raise AgentError(_plain_restic_error(err.encode("utf-8"), "Could not read the backup copy."))
    with contextlib.suppress(ValueError, TypeError, KeyError):
        got = json.loads(b"\n".join(lines).decode("utf-8", "replace"))
        if len(got) == 1:
            return [posixpath.normpath(str(p)) for p in got[0]["paths"]]
    raise AgentError("Could not read what the backup copy holds.")


def op_restore(req: dict[str, Any]) -> None:
    secret = _check_secret(req.get("password"))
    copy_id = _check_copy_id(req.get("copy"))
    raw_includes = req.get("include") or []
    if not isinstance(raw_includes, list):
        raise AgentError("Include list must be a list of paths.")
    includes = [_norm_abs_path(p, "include path") for p in raw_includes]
    in_place = bool(req.get("in_place"))
    stack = req.get("stack") if isinstance(req.get("stack"), dict) else None
    restic_bin = _require_restic()
    env = _clean_env(secret, CACHE_DIR)
    started = time.monotonic()

    if in_place:
        target = "/"
        if stack:
            stack = {**stack, "stop": True}
        stack_name, running_ids = _check_stack_stoppable(stack)
    else:
        target = _norm_abs_path(req.get("target"), "restore folder")
        if os.path.exists(target):
            st = os.lstat(target)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise AgentError("Choose a new or empty folder to restore into.")
            if os.listdir(target):
                raise AgentError("The chosen restore folder is not empty.")
        else:
            os.makedirs(target, mode=0o700, exist_ok=True)
            os.chmod(target, 0o700)
        stack_name, running_ids = None, []

    work_dir = _make_run_dir()
    global _in_cleanup
    try:
        relay_py, sock_path = _prepare_relay_dir(work_dir)
        base = _restic_relay_cmd(restic_bin, relay_py, sock_path)
        cmd = [*base, "--json", "restore", f"--target={target}"]
        if in_place:
            # Files made since the copy go only when a whole folder of the copy is put back. With anything
            # else --delete would empty what the copy does not hold.
            roots = _copy_roots(base, copy_id, env, sock_path)
            includes = includes or roots
            if not roots or any(_norm_abs_path(r, "folder in the copy") != r for r in roots):
                raise AgentError("This copy cannot be put back in place. Restore it into a new folder.")
            if not all(any(i == r or i.startswith(r + "/") for r in roots) for i in includes):
                raise AgentError("That is not in this backup copy.")
            if all(i in roots for i in includes):
                cmd.append("--delete")
        for inc in includes:
            cmd.append(f"--include={_glob_safe(inc)}")
        cmd += ["--", copy_id]

        def run_restore() -> dict[str, Any]:
            state: dict[str, Any] = {}
            unread: list[str] = []
            rc, err, rem_err = _run_restic_relayed(
                cmd, env, sock_path, _make_progress_handler("restore", state, unread)
            )
            if rem_err:
                raise AgentError(rem_err)
            if rc != 0:
                raise AgentError(_plain_restic_error(err.encode("utf-8"), "The restore failed."))
            return state

        if in_place and stack_name and running_ids:
            docker = _docker_bin()
            if not docker:
                raise AgentError("Docker is not available on this server.")
            _write_stopped_file(stack_name, running_ids)
            _spawn_watchdog(docker)
            try:
                _emit({"ev": "phase", "phase": "stopping"})
                rc_s, _, err_s = _run_capture(
                    [docker, "stop", "--", *running_ids], env=_clean_env(), timeout=120.0
                )
                if rc_s != 0:
                    raise AgentError(
                        "Could not stop the stack: " + err_s.decode("utf-8", "replace").strip()[-200:]
                    )
                _emit({"ev": "phase", "phase": "changes"})
                state = run_restore()
            finally:
                prev_cleanup = _in_cleanup
                _in_cleanup = True
                try:
                    _emit({"ev": "phase", "phase": "starting"})
                    if _start_containers(docker, running_ids):
                        _clear_stopped_file()
                finally:
                    _in_cleanup = prev_cleanup
        else:
            _emit({"ev": "phase", "phase": "first"})
            state = run_restore()

        summ = state.get("summary") or {}
        files = int(summ.get("files_restored") or state.get("files") or 0)
        nbytes = int(summ.get("total_bytes") or summ.get("bytes_restored") or state.get("bytes") or 0)
        _emit({"ev": "done", "files": files, "bytes": nbytes, "secs": int(time.monotonic() - started)})
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


# ------------------------------------------------------------------ main
JSON_OPS = {
    "look": op_look,
    "suggest": op_suggest,
    "tools": op_tools,
    "disks": op_disks,
    "size": op_size,
    "prepare": op_prepare,
    "own": op_own,
    "copies": op_copies,
    "list": op_list,
    "keep": op_keep,
    "check": op_check,
    "forget_all": op_forget_all,
}
RELAY_OPS = {
    "backup": op_backup,
    "serve": op_serve,
    "restore": op_restore,
}


def main() -> int:
    global _secret_key
    _install_signals()
    try:
        raw_req = _read_line_unbuffered(0)
        try:
            req = json.loads(raw_req.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise AgentError("The request is not valid JSON.") from None
        if not isinstance(req, dict):
            raise AgentError("The request must be a JSON object.")
        if isinstance(req.get("password"), str):
            _secret_key = req["password"]
        op = str(req.get("op") or "")
        if op != "serve":
            _recover_stopped_stacks()
        if op in RELAY_OPS:
            RELAY_OPS[op](req)
            return 0
        if op == "dump":
            op_dump(req)
            return 0
        handler = JSON_OPS.get(op)
        if handler is None:
            raise AgentError(f"Unknown backup action: {op}.")
        result = handler(req)
        _write_all(1, (json.dumps(result, separators=(",", ":")) + "\n").encode("utf-8"))
        return 0
    except _SignalStop:
        _emit_error("The backup task was stopped.")
        return 1
    except AgentError as e:
        _emit_error(str(e))
        return 1
    except Exception as e:
        _emit_error(f"Unexpected backup error: {e}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
