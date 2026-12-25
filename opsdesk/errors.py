import errno
import sqlite3
import subprocess


class HelperError(Exception):
    """A privileged operation failed; the message is safe to show to the admin."""


DB_BUSY = "The database is busy. Wait a few seconds and try again."
DISK_FULL = "The server's disk is full. Free some space on it, then try again."
TOO_SLOW = "The server took too long to answer. Try again in a minute."


def _chain(exc, limit=8):
    seen = 0
    while exc is not None and seen < limit:
        yield exc
        exc = exc.__cause__ or exc.__context__
        seen += 1


def plain_reason(exc):
    """Plain words for failures any request can run into (a locked database, a full disk, a helper or
    command that timed out), or "" when the error is none of these."""
    for e in _chain(exc):
        text = str(e).lower()
        if isinstance(e, sqlite3.OperationalError) and "locked" in text:
            return DB_BUSY
        if isinstance(e, OSError) and e.errno in (errno.ENOSPC, errno.EDQUOT):
            return DISK_FULL
        if isinstance(e, (subprocess.TimeoutExpired, TimeoutError)):
            return TOO_SLOW
        if isinstance(e, HelperError):
            if "no space left on device" in text or "disk quota exceeded" in text:
                return DISK_FULL
            if "database is locked" in text:
                return DB_BUSY
            if "timed out" in text:
                return TOO_SLOW
    return ""
