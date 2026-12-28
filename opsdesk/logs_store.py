"""SQLite store for the central log (docs/ARCHITECTURE.md, "Errors and logging").

One small database next to history.db: logs.db in the state directory, WAL mode, owned by the
web user and 0600.  It holds the server's own WARNING+ lines, reports from the website, the
Windows app and the Android app, and the lines collect-history reads from system.log.  Writes
are batched by callers (the logging handler and logs.send) and every failure here - a full
disk, a locked database, a damaged file - is swallowed: logging must never break a request and
must never make a log line about itself in a loop.

Retention: 30 days and at most 100,000 lines, whichever is less, pruned in small batches.
"""

import collections
import contextlib
import logging
import math
import os
import sqlite3
import threading
import time
from typing import Any

from opsdesk.db import migrate
from opsdesk.jsonstate import keep_damaged
from opsdesk.logging_setup import warn_once

log = logging.getLogger("opsdesk.logs")

KEEP_DAYS = 30
KEEP_SECS = KEEP_DAYS * 86400
MAX_LINES = 100000
PRUNE_BATCH = 2000
REOPEN_SECS = 30.0  # between tries to open a database that could not be opened
PRUNE_BATCHES = 200  # per call: keeps a busy collect from holding the lock too long
RATE_LINES = 3000
RATE_WINDOW = 600.0

SCHEMA = """
CREATE TABLE IF NOT EXISTS logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at REAL NOT NULL,
  app TEXT NOT NULL,
  device TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  level TEXT NOT NULL,
  part TEXT NOT NULL DEFAULT '',
  text TEXT NOT NULL,
  ref TEXT
);
CREATE INDEX IF NOT EXISTS idx_logs_at ON logs (at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_logs_ref ON logs (app, device, ref)
  WHERE ref IS NOT NULL AND ref <> '';
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT);
"""


def connect(path):
    """Open logs.db the way history.py does: WAL, busy_timeout, and a fall back to the
    default journal on a filesystem that cannot do WAL."""
    db = sqlite3.connect(str(path), check_same_thread=False, timeout=10)
    db.execute("PRAGMA busy_timeout=10000")
    try:
        db.execute("PRAGMA journal_mode=WAL")
    except sqlite3.OperationalError as e:
        warn_once(log, str(path), "logs db %s: WAL mode unavailable, using the default journal: %s", path, e)
    db.execute("PRAGMA synchronous=NORMAL")
    return db


def _damaged(exc, path):
    """Only a corrupt file (not a lock or I/O problem) is moved aside and recreated."""
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return False
    msg = str(exc).lower()
    if any(x in msg for x in ("not a database", "malformed", "corrupt", "damaged")):
        return True
    return isinstance(exc, sqlite3.DatabaseError) and not isinstance(exc, sqlite3.OperationalError)


class LogsStore:
    def __init__(self, path):
        self.path = str(path)
        self._lock = threading.RLock()
        self._rate_lock = threading.Lock()
        self._rate: dict[str, collections.deque[tuple[float, int]]] = {}
        self.db: Any = None
        self._closed = False
        self._tried = time.monotonic()
        self._open()

    def _ready(self):
        """True when the database is open. A locked or full disk passes: try again, now and then."""
        if self.db is None and not self._closed:
            with self._lock:
                if self.db is None and time.monotonic() - self._tried >= REOPEN_SECS:
                    self._tried = time.monotonic()
                    self._open()
        return self.db is not None

    def _warn(self, exc):
        warn_once(
            log,
            ("logs-db", self.path, type(exc).__name__),
            "logs database %s: %s: %s",
            self.path,
            type(exc).__name__,
            str(exc)[:200],
        )

    def _open(self):
        directory = os.path.dirname(self.path) or "."
        try:
            os.makedirs(directory, exist_ok=True)
            fd = os.open(
                self.path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
            )
            os.close(fd)
        except FileExistsError:
            pass
        except OSError as e:
            self._warn(e)
            return
        for attempt in (0, 1):
            db = None
            try:
                db = connect(self.path)
                db.row_factory = sqlite3.Row
                with self._lock, db:
                    migrate(
                        db,
                        "logs",
                        (
                            (1, SCHEMA),
                            (
                                2,
                                "CREATE INDEX IF NOT EXISTS idx_logs_app ON logs (app);\n"
                                "CREATE INDEX IF NOT EXISTS idx_logs_device ON logs (device);",
                            ),
                        ),
                    )
                for suffix in ("", "-wal", "-shm"):
                    with contextlib.suppress(OSError):
                        os.chmod(self.path + suffix, 0o600)
                self.db = db
                return
            except sqlite3.Error as e:
                if db is not None:
                    with contextlib.suppress(Exception):
                        db.close()
                if attempt == 0 and _damaged(e, self.path):
                    with contextlib.suppress(Exception):
                        keep_damaged(self.path, log, "logs database", e)
                    for suffix in ("", "-wal", "-shm"):
                        with contextlib.suppress(OSError):
                            os.unlink(self.path + suffix)
                    continue
                self._warn(e)
                return
            except OSError as e:
                if db is not None:
                    with contextlib.suppress(Exception):
                        db.close()
                self._warn(e)
                return

    def close(self):
        self._closed = True
        db = getattr(self, "db", None)
        if db is not None:
            with contextlib.suppress(Exception):
                db.close()
            self.db = None

    def __del__(self):
        self.close()

    # ---------------------------------------------------------- writing
    @staticmethod
    def _mask(text):
        try:
            from opsdesk.core.logs import mask as mask_text
        except Exception:  # noqa: BLE001 - the store must stay importable on its own
            return str(text or "")[:2000]
        return mask_text(text)

    def add(self, entries, now=None, state=None, prune=True, strict=False):
        """Insert a batch.  Returns (accepted, repeated); old lines count as accepted without
        being kept, and a repeated (app, device, ref) counts as repeated.  Never raises, except
        with `strict`: a sender that can send again must hear that nothing was kept."""
        items = list(entries or ())
        if not items:
            if state:
                self._set_state(state)
            return 0, 0
        now = float(time.time() if now is None else now)
        cutoff = now - KEEP_SECS
        limit_future = now + 3600.0
        accepted = repeated = 0
        if not self._ready():
            if strict:
                raise OSError("the logs database is not open")
            return len(items), 0
        plain: list[tuple[Any, ...]] = []
        with_ref: list[tuple[Any, ...]] = []
        for raw in items:
            if not isinstance(raw, dict):
                continue
            try:
                at = float(raw.get("at", now))
            except TypeError, ValueError:
                at = now
            if not math.isfinite(at) or at > limit_future:
                at = now
            app = str(raw.get("app") or "server")[:20]
            device = str(raw.get("device") or "")[:64]
            version = str(raw.get("version") or "")[:40]
            level = str(raw.get("level") or "info").strip().lower()[:10]
            if level not in ("info", "warn", "error"):
                level = "info"
            part = str(raw.get("part") or "")[:20]
            text = self._mask(raw.get("text") or "")
            ref = raw.get("ref")
            if at < cutoff:
                accepted += 1
                continue
            ref = str(ref) if ref else None
            row = (at, app, device, version, level, part, text, ref)
            (with_ref if ref else plain).append(row)
        try:
            with self._lock, self.db:
                if plain:
                    self.db.executemany(
                        "INSERT INTO logs (at,app,device,version,level,part,text,ref) "
                        "VALUES (?,?,?,?,?,?,?,?)",
                        plain,
                    )
                    accepted += len(plain)
                for row in with_ref:
                    cur = self.db.execute(
                        "INSERT OR IGNORE INTO logs "
                        "(at,app,device,version,level,part,text,ref) VALUES (?,?,?,?,?,?,?,?)",
                        row,
                    )
                    if cur.rowcount:
                        accepted += 1
                    else:
                        repeated += 1
                if state:
                    for key, value in state.items():
                        self.db.execute(
                            "INSERT INTO kv (key,value) VALUES (?,?) "
                            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            (str(key), str(value)),
                        )
            if prune:
                self.prune(now)
            return accepted, repeated
        except (sqlite3.Error, OSError) as e:
            self._warn(e)
            if strict:
                raise
            return len(items), 0

    def prune(self, now=None, max_lines=MAX_LINES):
        """Drop lines older than 30 days and lines beyond `max_lines`, in small batches."""
        now = float(time.time() if now is None else now)
        cutoff = now - KEEP_SECS
        if not self._ready():
            return 0
        removed = 0
        try:
            for _ in range(PRUNE_BATCHES):
                with self._lock, self.db:
                    cur = self.db.execute(
                        "DELETE FROM logs WHERE id IN "
                        "(SELECT id FROM logs WHERE at < ? ORDER BY at, id LIMIT ?)",
                        (cutoff, PRUNE_BATCH),
                    )
                    gone = int(cur.rowcount or 0)
                removed += gone
                if gone < PRUNE_BATCH:
                    break
            for _ in range(PRUNE_BATCHES):
                with self._lock:
                    row = self.db.execute("SELECT COUNT(*) FROM logs").fetchone()
                    count = int(row[0] if row else 0)
                    if count <= max_lines:
                        break
                    take = min(PRUNE_BATCH, count - max_lines)
                with self._lock, self.db:
                    cur = self.db.execute(
                        "DELETE FROM logs WHERE id IN (SELECT id FROM logs ORDER BY at, id LIMIT ?)",
                        (take,),
                    )
                    gone = int(cur.rowcount or 0)
                removed += gone
                if gone <= 0:
                    break
            return removed
        except (sqlite3.Error, OSError) as e:
            self._warn(e)
            return removed

    # ---------------------------------------------------------- querying
    def count(self):
        if not self._ready():
            return 0
        try:
            with self._lock:
                row = self.db.execute("SELECT COUNT(*) FROM logs").fetchone()
                return int(row[0] if row else 0)
        except (sqlite3.Error, OSError) as e:
            self._warn(e)
            return 0

    def list_lines(
        self,
        app="",
        device="",
        level="",
        q="",
        before=0,
        after=0,
        limit=100,
    ):
        empty = {"lines": [], "more": False, "apps": [], "devices": [], "total": 0}
        if not self._ready():
            return empty
        try:
            limit = max(1, min(int(limit or 100), 200))
            where: list[str] = []
            args: list[Any] = []
            if app:
                where.append("app=?")
                args.append(app)
            if device:
                where.append("device=?")
                args.append(device)
            level = str(level or "").strip().lower()
            if level == "warn":
                where.append("level IN ('warn','error')")
            elif level == "error":
                where.append("level='error'")
            elif level == "info":
                where.append("level='info'")
            if q:
                where.append("instr(lower(text), lower(?)) > 0")
                args.append(q)
            clause = " AND ".join(where) if where else "1=1"
            pwhere = list(where)
            pargs = list(args)
            if before and int(before) > 0:
                # From that line's place in the list: a PC may send old lines late, with a higher id.
                with self._lock:  # the connection is shared between threads
                    row = self.db.execute("SELECT at FROM logs WHERE id=?", (int(before),)).fetchone()
                if row is None:
                    pwhere.append("id < ?")
                    pargs.append(int(before))
                else:
                    pwhere.append("(at < ? OR (at = ? AND id < ?))")
                    pargs += [row[0], row[0], int(before)]
            after_only = bool(after and int(after) > 0 and not (before and int(before) > 0))
            if after and int(after) > 0:
                pwhere.append("id > ?")
                pargs.append(int(after))
            pclause = " AND ".join(pwhere) if pwhere else "1=1"
            with self._lock:
                count_query = "SELECT COUNT(*) FROM logs WHERE " + clause  # noqa: S608
                total = int(self.db.execute(count_query, args).fetchone()[0])
                apps = [
                    r[0] for r in self.db.execute("SELECT DISTINCT app FROM logs ORDER BY app").fetchall()
                ]
                devices = [
                    r[0]
                    for r in self.db.execute(
                        "SELECT DISTINCT device FROM logs WHERE device <> '' ORDER BY device"
                    ).fetchall()
                ]
                order = " ORDER BY id ASC LIMIT ?" if after_only else " ORDER BY at DESC, id DESC LIMIT ?"
                query = (
                    "SELECT id, at, app, device, version, level, part, text FROM logs WHERE "  # noqa: S608
                    + pclause
                    + order
                )
                rows = self.db.execute(query, (*pargs, limit + 1)).fetchall()
            more = len(rows) > limit
            picked = list(reversed(rows[:limit])) if after_only else rows[:limit]
            lines = [
                {
                    "id": int(r["id"]),
                    "at": float(r["at"]),
                    "app": r["app"],
                    "device": r["device"],
                    "version": r["version"],
                    "level": r["level"],
                    "part": r["part"],
                    "text": r["text"],
                }
                for r in picked
            ]
            return {
                "lines": lines,
                "more": more,
                "apps": apps,
                "devices": devices,
                "total": total,
            }
        except (sqlite3.Error, OSError, TypeError, ValueError) as e:
            self._warn(e)
            return empty

    # ---------------------------------------------------------- kv state (system.log offset)
    def state_get(self, key, default=""):
        if not self._ready():
            return default
        try:
            with self._lock:
                row = self.db.execute("SELECT value FROM kv WHERE key=?", (str(key),)).fetchone()
            return str(row[0]) if row is not None else default
        except (sqlite3.Error, OSError) as e:
            self._warn(e)
            return default

    def _set_state(self, values):
        if not self._ready():
            return
        try:
            with self._lock, self.db:
                for key, value in values.items():
                    self.db.execute(
                        "INSERT INTO kv (key,value) VALUES (?,?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (str(key), str(value)),
                    )
        except (sqlite3.Error, OSError) as e:
            self._warn(e)

    def set_state(self, key, value):
        self._set_state({key: value})

    # ---------------------------------------------------------- sender rate (3000 lines / 10 min)
    def check_rate(self, sender, count, now, limit=RATE_LINES, window=RATE_WINDOW):
        count = max(0, int(count))
        if not count:
            return True
        now = float(now)
        with self._rate_lock:
            q = self._rate.get(sender)
            if q is None:
                q = self._rate[sender] = collections.deque()
            while q and now - q[0][0] > window:
                q.popleft()
            total = sum(n for _at, n in q)
            if total + count > limit:
                return False
            q.append((now, count))
            if len(self._rate) > 1000:
                for key in [k for k, v in self._rate.items() if not v or now - v[-1][0] > window]:
                    self._rate.pop(key, None)
            return True
