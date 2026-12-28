"""Logging backbone: stdlib logging to stderr (journald under systemd), one format everywhere.

Flask-free on purpose: the web app (factory.create_app), the CLI commands (app.py) and the
standalone root helper (opsdesk.helper.main) all call configure_logging(), so a failure looks
the same in the journal wherever it happens.

- Level: OPSDESK_VPN_LOG_LEVEL (DEBUG, INFO, WARNING, ERROR), default WARNING. An invalid
  value falls back to WARNING with one line on stderr.
- Every record carries `request_id`: the web request's id (also sent as X-Request-Id), or "-"
  outside a request. It is added by a log-record factory, so captured records (pytest's caplog,
  gunicorn's handlers) have it too, not only lines formatted by our handler.
- Idempotent: create_app() runs many times (tests); the handler is added once and marked, and
  later calls only update the level.
- Under gunicorn our handler sits on the "opsdesk" logger, next to gunicorn's own loggers; we do
  not touch the root logger or gunicorn's configuration.

Never log secrets: no passwords, tokens, form bodies, helper stdin or client configs (they hold
private keys). Log command names, exception types and truncated messages.
"""

import atexit
import contextlib
import fcntl
import logging
import os
import queue
import re
import stat
import sys
import threading
import time

ENV = "OPSDESK_VPN_LOG_LEVEL"
DEFAULT = "WARNING"
FORMAT = "%(asctime)s %(levelname)s %(name)s [%(request_id)s] %(message)s"
_MARK = "_opsdesk_handler"
SYSTEM_LOG = "/var/log/opsdesk-vpn/system.log"
SYSTEM_LOG_MAX = 1024 * 1024

_factory_installed = False


def current_request_id():
    """The id of the web request being handled, or "-" (no Flask import outside a request)."""
    flask = sys.modules.get("flask")
    if flask is None:
        return "-"
    try:
        return getattr(flask.g, "request_id", "-") if flask.has_request_context() else "-"
    except Exception:  # noqa: BLE001 - logging must never fail because of the id
        return "-"


def _install_record_factory():
    global _factory_installed
    if _factory_installed:
        return
    previous = logging.getLogRecordFactory()

    def factory(*args, **kwargs):
        record = previous(*args, **kwargs)
        if not hasattr(record, "request_id"):
            record.request_id = current_request_id()
        return record

    logging.setLogRecordFactory(factory)
    _factory_installed = True


def resolve_level(value=None):
    """A logging level from `value` or the environment; invalid → WARNING plus one stderr line."""
    name = (value if value is not None else os.environ.get(ENV, DEFAULT)).strip().upper() or DEFAULT
    level = logging.getLevelName(name)
    if isinstance(level, int):
        return level
    sys.stderr.write("opsdesk-vpn: invalid %s=%r, using %s\n" % (ENV, name, DEFAULT))
    return logging.WARNING


_hooks_installed = False


def _install_excepthooks():
    """Nothing dies unseen: an exception that ends the program or a thread is logged with its traceback.
    A thread that does lasting work restarts itself (stream hub, rollout ticker, upload reaper); this hook
    is the record for the rest."""
    global _hooks_installed
    if _hooks_installed:
        return
    _hooks_installed = True
    log = logging.getLogger("opsdesk")
    previous = sys.excepthook

    def program_hook(exc_type, exc, tb):
        if issubclass(exc_type, KeyboardInterrupt):
            previous(exc_type, exc, tb)
            return
        log.critical("unhandled %s: the program stops", exc_type.__name__, exc_info=(exc_type, exc, tb))

    def thread_hook(args):
        if args.exc_type is SystemExit:
            return
        name = args.thread.name if args.thread is not None else "?"
        log.error(
            "background task %s stopped by an unexpected %s",
            name,
            args.exc_type.__name__,
            exc_info=(args.exc_type, args.exc_value, args.exc_traceback),
        )

    sys.excepthook = program_hook
    threading.excepthook = thread_hook


def system_log_path():
    return os.environ.get("OPSDESK_VPN_SYSTEM_LOG", SYSTEM_LOG)


def _system_log_gid():
    try:
        import pwd

        return pwd.getpwnam("opsdesk-vpn").pw_gid
    except ImportError, KeyError, OSError:
        return None


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if n <= 0:
            break
        view = view[n:]


def append_system_log(text, path=None, max_bytes=SYSTEM_LOG_MAX):
    """Append one line to system.log without following links (the log folder is group-writable),
    rotating at 1 MB to one older copy. Never raises: the caller is a log writer."""
    path = path or system_log_path()
    line = str(text).replace("\r\n", "\n").replace("\r", "\n").rstrip("\n") + "\n"
    data = line.encode("utf-8", "replace")
    if len(data) > 64 * 1024:
        data = data[: 64 * 1024 - 1] + b"\n"
    fd = -1
    try:
        # Not through a link, and not waiting for a pipe: the web user may write in this folder.
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open(path, flags, 0o640)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False
        if st.st_size + len(data) > max_bytes and st.st_size > 0:
            # The helper and the jobs both write here. Only the one holding the file's lock moves it, and
            # only while it is still that file: a second move would overwrite the older copy.
            with contextlib.suppress(OSError):  # not waited for: the next line rotates instead
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if os.lstat(path).st_ino == st.st_ino:
                    os.replace(path, path + ".1")
            os.close(fd)
            fd = -1
            fd = os.open(path, flags, 0o640)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return False
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o640)
        gid = _system_log_gid()
        if gid is not None:
            with contextlib.suppress(OSError):
                os.fchown(fd, -1, gid)
        _write_all(fd, data)
        return True
    except OSError:
        return False
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


class SystemLogHandler(logging.Handler):
    """The root helper daemon's copy of the server log, next to stderr."""

    _opsdesk_system_handler = True

    def __init__(self, path=None):
        super().__init__()
        self.path = str(path or system_log_path())
        self.setFormatter(logging.Formatter(FORMAT))

    def emit(self, record):
        try:
            text = self.format(record)
        except Exception:  # noqa: BLE001 - logging must never fail
            return
        append_system_log(text, self.path)


class LogStoreHandler(logging.Handler):
    """WARNING+ records of the opsdesk logger (and a few important INFO lines) into logs.db as
    app `server`: bounded queue, one daemon thread per process, flushed at exit. The store is
    opened inside the thread (after a gunicorn fork), and a fork resets the worker."""

    _opsdesk_store_handler = True
    QUEUE_MAX = 2000
    BATCH = 100

    def __init__(self, logs_db, version=""):
        super().__init__()
        self.logs_db = str(logs_db)
        self.version = str(version)
        self._queue: queue.Queue | None = None
        self._thread: threading.Thread | None = None
        self._pid = os.getpid()
        self._lock = threading.Lock()
        self._store = None
        self._closed = False
        if hasattr(os, "register_at_fork"):
            os.register_at_fork(after_in_child=self._after_fork)

    def _after_fork(self):
        store, self._store = self._store, None
        if store is not None:
            _inherited.append(store)  # the parent's: closing it here would harm the parent's database
        self._queue = None
        self._thread = None
        self._pid = os.getpid()
        self._lock = threading.Lock()

    def _ensure_worker(self):
        if self._pid != os.getpid():
            self._after_fork()
        if self._thread is not None and self._thread.is_alive():
            return self._queue
        q: queue.Queue = queue.Queue(maxsize=self.QUEUE_MAX)
        self._queue = q
        thread = threading.Thread(target=self._worker, args=(q,), name="opsdesk-log-store", daemon=True)
        self._thread = thread
        thread.start()
        return q

    def emit(self, record):
        if getattr(record, "no_store", False):
            return
        if record.name.startswith("opsdesk.logs"):
            return  # the store's own failure line cannot loop back into the store
        if record.levelno < logging.WARNING and not (
            getattr(record, "store", False) or record.name == "opsdesk.important"
        ):
            return
        try:
            with self._lock:
                q = self._ensure_worker()
            q.put_nowait(record)
        except Exception:  # noqa: BLE001 - a request never waits for the log
            return

    def _entry(self, record, mask):
        try:
            text = record.getMessage()
        except Exception:  # noqa: BLE001
            text = str(record.msg)
        exc_text = getattr(record, "exc_text", None)
        if getattr(record, "exc_info", None) and not exc_text:
            with contextlib.suppress(Exception):
                exc_text = logging.Formatter().formatException(record.exc_info)
        if exc_text:
            text = text + "\n" + exc_text
        level = (
            "error"
            if record.levelno >= logging.ERROR
            else ("warn" if record.levelno >= logging.WARNING else "info")
        )
        part = getattr(record, "part", "") or _record_part(record)
        return {
            "at": float(record.created),
            "app": "server",
            "device": "",
            "version": self.version,
            "level": level,
            "part": part,
            "text": mask(text),
            "ref": None,
        }

    def _worker(self, q):
        store = None
        try:
            from opsdesk.core.logs import mask
            from opsdesk.logs_store import LogsStore

            store = LogsStore(self.logs_db)
            self._store = store
            while True:
                item = q.get()
                if item is None:
                    break
                batch = [item]
                stop = False
                while len(batch) < self.BATCH:
                    try:
                        nxt = q.get_nowait()
                    except queue.Empty:
                        break
                    if nxt is None:
                        stop = True
                        break
                    batch.append(nxt)
                store.add([self._entry(record, mask) for record in batch])
                if stop:
                    break
        except Exception:  # noqa: BLE001 - a logging failure is dropped, never logged
            return
        finally:
            if store is not None:
                with contextlib.suppress(Exception):
                    store.close()
            if self._store is store:
                self._store = None

    def close(self):
        if self._closed:
            return
        self._closed = True
        thread, q = self._thread, self._queue
        if thread is not None and thread.is_alive() and q is not None:
            deadline = time.monotonic() + 5.0
            sent = False
            while thread.is_alive() and time.monotonic() < deadline:
                if not sent:
                    try:
                        q.put(None, timeout=0.05)
                        sent = True
                    except queue.Full:
                        pass
                else:
                    thread.join(timeout=0.05)
        super().close()


def _record_part(record):
    name = record.name.lower()
    if name == "opsdesk.important":
        try:
            msg = record.getMessage().lower()
        except Exception:  # noqa: BLE001
            msg = ""
        if "update found" in msg:
            return "update"
        return "app"
    if "helper" in name:
        return "helper"
    if "update" in name:
        return "update"
    if any(x in name for x in ("collect", "jobs", "patch", "activity", "heal", "cves", "morning")):
        return "jobs"
    if any(x in name for x in ("auth", "signin", "sign-in", "passkey")):
        return "sign-in"
    if any(x in name for x in ("agent", "stream")):
        return "agent"
    if "client" in name:
        return "crash"
    if any(x in name for x in ("online", "link", "exit")):
        return "exit"
    if any(x in name for x in ("vpn", "wireguard")):
        return "vpn"
    return "app"


_store_handlers: list[LogStoreHandler] = []
_inherited: list = []
_store_close_registered = False


def _close_store_handlers():
    for handler in list(_store_handlers):
        with contextlib.suppress(Exception):
            handler.close()


def _in_tests():
    return "PYTEST_CURRENT_TEST" in os.environ or "pytest" in sys.modules


def _install_store_handler(logs_db, version):
    global _store_close_registered

    log = logging.getLogger("opsdesk")
    existing = next((h for h in log.handlers if getattr(h, "_opsdesk_store_handler", False)), None)
    if isinstance(existing, LogStoreHandler):
        if existing.logs_db == str(logs_db):
            existing.version = str(version)
            return existing
        log.removeHandler(existing)
        with contextlib.suppress(Exception):
            existing.close()
        if existing in _store_handlers:
            _store_handlers.remove(existing)
    handler = LogStoreHandler(logs_db, version)
    handler.setLevel(logging.DEBUG)
    log.addHandler(handler)
    _store_handlers.append(handler)
    if not _store_close_registered:
        atexit.register(_close_store_handlers)
        _store_close_registered = True
    return handler


def _install_system_handler(path):
    log = logging.getLogger("opsdesk")
    existing = next((h for h in log.handlers if getattr(h, "_opsdesk_system_handler", False)), None)
    if isinstance(existing, SystemLogHandler):
        if existing.path == str(path):
            return existing
        log.removeHandler(existing)
        with contextlib.suppress(Exception):
            existing.close()
    handler = SystemLogHandler(path)
    log.addHandler(handler)
    return handler


def important_info(msg, *args):
    """An INFO line that matters enough for the central log (start, stop, update found)."""
    logging.getLogger("opsdesk.important").info(msg, *args, extra={"store": True})


def configure_logging(level=None, *, logs_db=None, version="", system_log=None):
    """Set up the "opsdesk" logger once; returns it. Safe to call any number of times."""
    _install_record_factory()
    _install_excepthooks()
    log = logging.getLogger("opsdesk")
    log.setLevel(resolve_level(level))
    logging.getLogger("opsdesk.important").setLevel(logging.INFO)
    if not any(getattr(h, _MARK, False) for h in log.handlers):
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter(FORMAT))
        setattr(handler, _MARK, True)
        log.addHandler(handler)
    if logs_db and not _in_tests():
        _install_store_handler(logs_db, version)
    if system_log:
        _install_system_handler(system_log_path() if system_log is True else str(system_log))
    return log


class ClientGoneFilter(logging.Filter):
    """Gunicorn logs a full traceback ("Socket error processing request.") when a browser closes a
    connection mid-write and the error is not one of the three errnos it knows (a TLS close, an
    abort, a timeout). That is a client going away, not a bug: keep one short line, no traceback."""

    def filter(self, record):
        if record.getMessage() == "Socket error processing request." and record.exc_info:
            exc = record.exc_info[1]
            record.msg = "client closed the connection while the response was written: %s: %s" % (
                type(exc).__name__,
                str(exc)[:200],
            )
            record.args = ()
            record.exc_info = record.exc_text = None
        return True


# Links that carry a one-time code or a signed token; whoever has the link can use it.
_CODES = re.compile(r"(/(?:act|enrol|join|i)/|[?&](?:token|code)=)[^/?&\s\"]+")


def mask_codes(text):
    return _CODES.sub(r"\1***", str(text))


class CodeFilter(logging.Filter):
    """The access log names every address asked for: one-time codes in it are masked."""

    def filter(self, record):
        record.msg, record.args = mask_codes(record.getMessage()), ()
        return True


def quiet_client_disconnects():
    """Gunicorn's logs: ClientGoneFilter and CodeFilter (idempotent). Called from gunicorn.conf.py."""
    access = logging.getLogger("gunicorn.access")
    if not any(isinstance(f, CodeFilter) for f in access.filters):
        access.addFilter(CodeFilter())
    log = logging.getLogger("gunicorn.error")
    if not any(isinstance(f, ClientGoneFilter) for f in log.filters):
        log.addFilter(ClientGoneFilter())


DEGRADED_EVERY = 60.0  # seconds between repeats of the same degradation line
_degraded_lock = threading.Lock()
_degraded_last: dict[tuple, tuple[float, int]] = {}


def degraded(log, what, exc, level=logging.WARNING):
    """One line for an expected degradation: `what` failed, the page/collector carries on with a
    fallback. Exception type and a truncated message, no traceback (these are not bugs).

    Pages poll every few seconds, so the same failure (same logger, `what` and exception type) is
    logged at most once per DEGRADED_EVERY seconds; the line says how many were suppressed."""
    key = (log.name, what, type(exc).__name__)
    now = time.monotonic()
    with _degraded_lock:
        last = _degraded_last.get(key)
        if last is not None and now - last[0] < DEGRADED_EVERY:
            _degraded_last[key] = (last[0], last[1] + 1)
            return
        skipped = last[1] if last else 0
        _degraded_last[key] = (now, 0)
        if len(_degraded_last) > 512:  # bounded: drop the oldest entries
            for k in sorted(_degraded_last, key=lambda k: _degraded_last[k][0])[:256]:
                _degraded_last.pop(k, None)
    log.log(
        level,
        "%s failed, using fallback: %s: %s%s",
        what,
        type(exc).__name__,
        str(exc)[:300],
        " (%d more since the last report)" % skipped if skipped else "",
    )


_warned_once: set[tuple] = set()


def warn_once(log, key, msg, *args):
    """Log a warning the first time `key` is seen in this process (e.g. one corrupt file path),
    so a state file read on every poll does not repeat the same line."""
    k = (log.name, key)
    with _degraded_lock:
        if k in _warned_once or len(_warned_once) > 1024:
            return
        _warned_once.add(k)
    log.warning(msg, *args)


@contextlib.contextmanager
def best_effort(log, what, level=logging.WARNING):
    """Like contextlib.suppress(Exception), but the failure is logged (throttled, see degraded)."""
    try:
        yield
    except Exception as e:  # noqa: BLE001 - the caller asked for best effort
        degraded(log, what, e, level)


if __name__ == "__main__":  # docker/jobs.sh appends its lines through this
    for _line in sys.stdin:
        append_system_log(_line.rstrip("\n"))
