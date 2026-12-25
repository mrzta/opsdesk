"""Small JSON state files in the state directory: read without losing a damaged file, write atomically.

A damaged (half-written, hand-edited) file is never lost silently: `read_json` keeps a copy beside it
(`<name>.damaged-<hash>`, one per distinct content), logs that once, and returns the default so the
page carries on. Without the copy, the next save would overwrite the only remaining version.
`write_json` writes a temporary file in the same directory, syncs it and renames it over the old one,
so a crash or a full disk leaves the old file whole; the temporary file is always removed on failure.
"""

import contextlib
import fcntl
import hashlib
import json
import logging
import os
import shutil
import tempfile
import threading

from opsdesk.logging_setup import warn_once

_log = logging.getLogger(__name__)


@contextlib.contextmanager
def file_lock(path, wait=True):
    """Hold a lock on `path` against other threads and processes. Yields True; with wait=False, False
    when someone else holds it. The lock ends with the process, however that ends."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        got = True
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            got = False
        yield got
    finally:
        os.close(fd)  # releases the lock


class SharedLock:
    """A lock on a state file that the web server and the background jobs both change. One thread may
    take it again while it holds it. `path` may be a function, for a path that is known only later."""

    def __init__(self, path):
        self.path = path
        self._thread = threading.RLock()
        self._depth = 0
        self._held = None

    def __enter__(self):
        self._thread.acquire()
        if not self._depth:
            try:
                held = file_lock(self.path() if callable(self.path) else self.path)
                held.__enter__()
            except BaseException:
                self._thread.release()
                raise
            self._held = held
        self._depth += 1
        return self

    def __exit__(self, *exc):
        self._depth -= 1
        if not self._depth:
            held, self._held = self._held, None
            if held is not None:
                held.__exit__(None, None, None)
        self._thread.release()


def keep_damaged(path, log, what, exc):
    """Copy a damaged file beside itself (once per content) and say so in the log. Returns the copy's
    path, or "" when it could not be made."""
    try:
        with open(path, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()[:12]
    except OSError:
        digest = "unreadable"
    copy = "%s.damaged-%s" % (path, digest)
    made = os.path.exists(copy)
    if not made:
        try:
            shutil.copyfile(path, copy)
            os.chmod(copy, 0o600)  # state files can hold secrets
            made = True
        except OSError as e:
            warn_once(log, ("damaged-copy", path), "could not keep a copy of damaged %s: %s", path, e)
    warn_once(
        log,
        ("damaged", path, digest),
        "%s %s is damaged (%s: %s); %s; carrying on without it",
        what,
        path,
        type(exc).__name__,
        str(exc)[:200],
        "kept a copy as %s" % copy if made else "no copy could be kept",
    )
    return copy if made else ""


def read_json(path, default, log=None, what="state file", kind=None):
    """The JSON in `path`; `default` when it is missing. Unreadable, damaged, or not of `kind` (dict,
    list): logged once, a damaged file copied beside itself, and `default` returned."""
    log = log or _log
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return default
    except ValueError as e:  # bad JSON or bad UTF-8: the file is damaged
        keep_damaged(path, log, what, e)
        return default
    except OSError as e:
        warn_once(
            log,
            ("unreadable", path),
            "%s %s unreadable (%s: %s); using defaults",
            what,
            path,
            type(e).__name__,
            e,
        )
        return default
    if kind is not None and not isinstance(data, kind):
        keep_damaged(path, log, what, TypeError("expected a JSON %s" % kind.__name__))
        return default
    return data


def write_json(path, data, mode=0o600, end="", **dump_args):
    """Write `data` as JSON atomically (same directory, fsync, rename). Raises OSError on failure; the
    old file is then unchanged and no temporary file is left behind."""
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".%s." % os.path.basename(path), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), mode)
            json.dump(data, f, **dump_args)
            f.write(end)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):  # already gone, or the directory itself is the problem
            os.unlink(tmp)
        raise
