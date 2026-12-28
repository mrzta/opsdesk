"""Backups: encrypted copies (restic) of Docker stacks, folders and OpsDesk itself on another disk.

Schedules, places, plans, run history and the recovery key live in history.db. Heavy work never runs
in a web request: `run`, `check` and `restore` queue a row in `backup_runs` and leave
`$STATE/backup-now` for `docker/jobs.sh`, which runs `app.py backups`. In demo mode (`backend ==
"fake"`) a background thread runs the same `run_job()` against `DemoBackupRunner`.
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import datetime
import json
import logging
import os
import posixpath
import re
import secrets
import sqlite3
import tempfile
import threading
from typing import Any

from opsdesk import alerts as alertmod
from opsdesk import secretbox
from opsdesk.backup_agent import FORBIDDEN_ROOTS
from opsdesk.db import migrate
from opsdesk.errors import HelperError
from opsdesk.formatting import human_bytes
from opsdesk.history import connect
from opsdesk.jsonstate import file_lock
from opsdesk.patching_store import is_own_host

log = logging.getLogger("opsdesk.backups")

SCHEMA = """
CREATE TABLE IF NOT EXISTS backup_places (
  id TEXT PRIMARY KEY,
  host_id TEXT NOT NULL,
  path TEXT NOT NULL,
  free INTEGER NOT NULL DEFAULT 0,
  size INTEGER NOT NULL DEFAULT 0,
  used INTEGER NOT NULL DEFAULT 0,
  seen INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS backup_plans (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  host_id TEXT NOT NULL,
  stack TEXT NOT NULL DEFAULT '',
  paths TEXT NOT NULL DEFAULT '[]',
  exclude TEXT NOT NULL DEFAULT '[]',
  stop INTEGER NOT NULL DEFAULT 0,
  place_id TEXT NOT NULL,
  every TEXT NOT NULL DEFAULT 'day',
  weekday INTEGER NOT NULL DEFAULT 0,
  at TEXT NOT NULL DEFAULT '03:00',
  daily INTEGER NOT NULL DEFAULT 7,
  weekly INTEGER NOT NULL DEFAULT 4,
  monthly INTEGER NOT NULL DEFAULT 6,
  paused INTEGER NOT NULL DEFAULT 0,
  next INTEGER NOT NULL DEFAULT 0,
  last_ok INTEGER NOT NULL DEFAULT 0,
  checked INTEGER NOT NULL DEFAULT 0,
  check_ok INTEGER NOT NULL DEFAULT 0,
  copies INTEGER NOT NULL DEFAULT 0,
  used INTEGER NOT NULL DEFAULT 0,
  last_pruned INTEGER NOT NULL DEFAULT 0,
  last_check_week TEXT NOT NULL DEFAULT '',
  retry_pending INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  last_copy TEXT NOT NULL DEFAULT '',
  stack_dir TEXT NOT NULL DEFAULT '',
  stack_files TEXT NOT NULL DEFAULT '[]',
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS backup_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  plan_id TEXT NOT NULL,
  plan_name TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL,
  started INTEGER NOT NULL,
  ended INTEGER NOT NULL DEFAULT 0,
  result TEXT NOT NULL DEFAULT 'waiting',
  phase TEXT NOT NULL DEFAULT '',
  done INTEGER NOT NULL DEFAULT 0,
  total INTEGER NOT NULL DEFAULT 0,
  text TEXT NOT NULL DEFAULT '',
  added INTEGER NOT NULL DEFAULT 0,
  files INTEGER NOT NULL DEFAULT 0,
  secs INTEGER NOT NULL DEFAULT 0,
  stopped_secs INTEGER NOT NULL DEFAULT 0,
  req TEXT NOT NULL DEFAULT '{}',
  stop_flag INTEGER NOT NULL DEFAULT 0,
  retry INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS backup_runs_plan ON backup_runs (plan_id, id DESC);
CREATE INDEX IF NOT EXISTS backup_runs_result ON backup_runs (result, id);
CREATE TABLE IF NOT EXISTS backup_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
"""

PLACE_FIELDS = ("host_id", "path", "free", "size", "used", "seen", "error", "created")
PLAN_FIELDS = (
    "name", "kind", "host_id", "stack", "paths", "exclude", "stop", "place_id",
    "every", "weekday", "at", "daily", "weekly", "monthly", "paused", "next",
    "last_ok", "checked", "check_ok", "copies", "used", "last_pruned",
    "last_check_week", "retry_pending", "last_error", "last_copy",
    "stack_dir", "stack_files", "created",
)  # fmt: skip
RUN_FIELDS = (
    "started", "ended", "result", "phase", "done", "total", "text",
    "added", "files", "secs", "stopped_secs", "stop_flag",
)  # fmt: skip

FLAG = "backup-now"
LOCK_FILE = "backups.lock"
MIN_FREE_BYTES = 5 * 1024 * 1024 * 1024  # 5 GiB
MIN_FREE_PCT = 5
RUN_TIMEOUT = 12 * 3600  # 12 h
PRUNE_SECS = 7 * 86400
LATE_GRACE_SECS = 6 * 3600
KEEP_RUNS = 500
MAX_PARALLEL = 2
SECRET_PURPOSE = "backup_plans.key"  # noqa: S105 - a name, not a secret
KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # 32 unambiguous chars (no 0/O/1/I/l)

TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
COPY_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
SAFE_SLUG_RE = re.compile(r"[^a-z0-9-]+")
BAD_PLACE_ROOTS = frozenset(
    {
        "/",
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/home",
        "/lib",
        "/lib64",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/sys",
        "/tmp",  # noqa: S108 - refused, not used
        "/usr",
        "/var",
    }
)


def _whole(value: Any, default: int) -> int:
    if value is None or value == "":
        return default
    try:
        return int(value)
    except TypeError, ValueError:
        raise BackupError(
            "invalid_input", "Use whole numbers for the schedule and the copies to keep.", status=400
        ) from None


class BackupError(ValueError):
    """Domain error with a snake_case code and HTTP status; the message is for people."""

    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


class BackupStore:
    def __init__(self, path: str) -> None:
        self._lock = threading.RLock()
        self.db = connect(str(path))
        self.db.row_factory = sqlite3.Row
        with self._lock, self.db:
            migrate(self.db, "backup_plans", ((1, SCHEMA),))

    def close(self) -> None:
        db = getattr(self, "db", None)
        if db is not None:
            with contextlib.suppress(Exception):
                db.close()
            self.db = None

    def __del__(self) -> None:
        self.close()

    # ------------------------------------------------------------ meta
    def get_meta(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self.db.execute("SELECT value FROM backup_meta WHERE key=?", (key,)).fetchone()
        return str(row["value"]) if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self._lock, self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO backup_meta (key, value) VALUES (?, ?)", (key, str(value))
            )

    def ensure_key_meta(self, sealed: str, made: str) -> bool:
        """Atomically record the first recovery key; returns True only if inserted now."""
        with self._lock, self.db:
            cur = self.db.execute(
                "INSERT OR IGNORE INTO backup_meta (key, value) VALUES ('key_sealed', ?)", (sealed,)
            )
            if not cur.rowcount:
                return False
            self.db.execute("INSERT OR IGNORE INTO backup_meta (key, value) VALUES ('key_made', ?)", (made,))
            self.db.execute("INSERT OR IGNORE INTO backup_meta (key, value) VALUES ('key_saved', '0')")
            return True

    # ------------------------------------------------------------ places
    def places(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.db.execute("SELECT * FROM backup_places ORDER BY created, id").fetchall()
        return [dict(r) for r in rows]

    def get_place(self, place_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.db.execute("SELECT * FROM backup_places WHERE id=?", (place_id,)).fetchone()
        return dict(row) if row else None

    def save_place(self, place: dict[str, Any]) -> None:
        with self._lock, self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO backup_places (id,%s) VALUES (?%s)"  # noqa: S608
                % (",".join(PLACE_FIELDS), ",?" * len(PLACE_FIELDS)),
                (place["id"], *(place[k] for k in PLACE_FIELDS)),
            )

    def update_place(self, place_id: str, **changes: Any) -> None:
        if not changes:
            return
        with self._lock, self.db:
            for k in changes:
                assert k in PLACE_FIELDS  # noqa: S101 - internal column names only
            cols = ", ".join("%s=?" % k for k in changes)
            self.db.execute(
                "UPDATE backup_places SET %s WHERE id=?" % cols,  # noqa: S608
                (*changes.values(), place_id),
            )

    def remove_place(self, place_id: str) -> None:
        with self._lock, self.db:
            self.db.execute("DELETE FROM backup_places WHERE id=?", (place_id,))

    # ------------------------------------------------------------ plans
    def plans(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.db.execute("SELECT * FROM backup_plans ORDER BY created, id").fetchall()
        return [dict(r) for r in rows]

    def get_plan(self, plan_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.db.execute("SELECT * FROM backup_plans WHERE id=?", (plan_id,)).fetchone()
        return dict(row) if row else None

    def save_plan(self, plan: dict[str, Any]) -> None:
        with self._lock, self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO backup_plans (id,%s) VALUES (?%s)"  # noqa: S608
                % (",".join(PLAN_FIELDS), ",?" * len(PLAN_FIELDS)),
                (plan["id"], *(plan[k] for k in PLAN_FIELDS)),
            )

    def update_plan(self, plan_id: str, **changes: Any) -> None:
        if not changes:
            return
        with self._lock, self.db:
            for k in changes:
                assert k in PLAN_FIELDS  # noqa: S101 - internal column names only
            cols = ", ".join("%s=?" % k for k in changes)
            self.db.execute(
                "UPDATE backup_plans SET %s WHERE id=?" % cols,  # noqa: S608
                (*changes.values(), plan_id),
            )

    def remove_plan(self, plan_id: str) -> None:
        with self._lock, self.db:
            self.db.execute("DELETE FROM backup_plans WHERE id=?", (plan_id,))
            self.db.execute("DELETE FROM backup_runs WHERE plan_id=?", (plan_id,))

    # ------------------------------------------------------------ runs
    def add_run(
        self,
        plan_id: str,
        plan_name: str,
        kind: str,
        started: int,
        *,
        result: str = "waiting",
        req: dict[str, Any] | None = None,
        retry: int = 0,
    ) -> int:
        with self._lock, self.db:
            cur = self.db.execute(
                "INSERT INTO backup_runs (plan_id, plan_name, kind, started, result, req, retry) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (plan_id, plan_name, kind, int(started), result, json.dumps(req or {}), int(retry)),
            )
            self.db.execute(
                "DELETE FROM backup_runs WHERE id NOT IN ("
                "SELECT id FROM backup_runs ORDER BY id DESC LIMIT ?)",
                (KEEP_RUNS,),
            )
            return int(cur.lastrowid or 0)

    def get_run(self, run_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self.db.execute("SELECT * FROM backup_runs WHERE id=?", (int(run_id),)).fetchone()
        return dict(row) if row else None

    def update_run(self, run_id: int, **changes: Any) -> None:
        if not changes:
            return
        with self._lock, self.db:
            for k in changes:
                assert k in RUN_FIELDS  # noqa: S101 - internal column names only
            cols = ", ".join("%s=?" % k for k in changes)
            self.db.execute(
                "UPDATE backup_runs SET %s WHERE id=?" % cols,  # noqa: S608
                (*changes.values(), int(run_id)),
            )

    def running_runs(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.db.execute(
                "SELECT * FROM backup_runs WHERE result IN ('waiting', 'running') ORDER BY id ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def runs_raw(self, plan_id: str = "", limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            if plan_id:
                rows = self.db.execute(
                    "SELECT * FROM backup_runs WHERE plan_id=? ORDER BY started DESC, id DESC LIMIT ?",
                    (plan_id, int(limit)),
                ).fetchall()
            else:
                rows = self.db.execute(
                    "SELECT * FROM backup_runs ORDER BY started DESC, id DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
        return [dict(r) for r in rows]

    def last_run_for(self, plan_id: str, kind: str = "") -> dict[str, Any] | None:
        with self._lock:
            if kind:
                row = self.db.execute(
                    "SELECT * FROM backup_runs WHERE plan_id=? AND kind=? ORDER BY id DESC LIMIT 1",
                    (plan_id, kind),
                ).fetchone()
            else:
                row = self.db.execute(
                    "SELECT * FROM backup_runs WHERE plan_id=? ORDER BY id DESC LIMIT 1",
                    (plan_id,),
                ).fetchone()
        return dict(row) if row else None


def _clean_path(raw: str, *, for_place: bool = False) -> str:
    path = str(raw or "").strip()
    if not path or "\x00" in path or len(path) > 512:
        raise BackupError("bad_path", "Enter a full folder path starting with /.", status=400)
    if not path.startswith("/"):
        raise BackupError("bad_path", "Enter a full folder path starting with /.", status=400)
    parts = [p for p in path.split("/") if p]
    if ".." in parts:
        raise BackupError("bad_path", "The folder path must not contain '..'.", status=400)
    norm = posixpath.normpath("/" + path.lstrip("/"))  # normpath keeps a leading //
    if not norm.startswith("/"):
        raise BackupError("bad_path", "Enter a full folder path starting with /.", status=400)
    if for_place and norm in BAD_PLACE_ROOTS:
        raise BackupError(
            "bad_path",
            "Choose a dedicated backup folder, not a system folder like %s." % norm,
            status=400,
        )
    return norm


def _clean_folder(raw: str) -> str:
    """A folder to copy from or restore into: refused here for what the servers' side refuses too."""
    path = _clean_path(raw)
    if path == "/":
        raise BackupError(
            "bad_path",
            "The whole server (/) cannot be chosen as one folder. "
            "Choose folders inside it, such as /etc or /home.",
            status=400,
        )
    if any(path == bad or path.startswith(bad + "/") for bad in FORBIDDEN_ROOTS):
        raise BackupError(
            "bad_path",
            "%s only exists while the server runs, so it cannot be used here. Choose another folder." % path,
            status=400,
        )
    return path


def _is_inside(path: str, parents: list[str]) -> bool:
    norm = posixpath.normpath(path)
    for parent in parents:
        p = posixpath.normpath(parent).rstrip("/") or "/"
        if p == "/" or norm == p or norm.startswith(p + "/"):
            return True
    return False


def _path_excludes(plan: dict[str, Any]) -> list[str]:
    return [x for x in _json_list(plan["exclude"]) if x.startswith("/") and x != "/"]


def _json_list(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(x) for x in raw]
    try:
        got = json.loads(str(raw or "[]"))
        return [str(x) for x in got] if isinstance(got, list) else []
    except ValueError:
        return []


def _public_run(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "plan_id": str(row["plan_id"]),
        "plan_name": str(row["plan_name"]),
        "kind": str(row["kind"]),
        "started": int(row["started"]),
        "ended": int(row["ended"]),
        "result": str(row["result"]),
        "phase": str(row["phase"]),
        "done": int(row["done"]),
        "total": int(row["total"]),
        "text": str(row["text"]),
        "added": int(row["added"]),
        "files": int(row["files"]),
        "secs": int(row["secs"]),
        "stopped_secs": int(row["stopped_secs"]),
    }


def _slug(name: str) -> str:
    s = SAFE_SLUG_RE.sub("-", str(name or "").lower()).strip("-")
    return (s or "backup")[:40]


def _pick_mount(disks: list[dict[str, Any]], path: str) -> dict[str, Any] | None:
    if not disks:
        return None
    norm = path.rstrip("/") or "/"
    best: dict[str, Any] | None = None
    best_len = -1
    for d in disks:
        m = str(d.get("mount") or "/").rstrip("/") or "/"
        if (m == "/" or norm == m or norm.startswith(m + "/")) and len(m) > best_len:
            best = d
            best_len = len(m)
    return best


def _interval_secs(every: str) -> int:
    return 7 * 86400 if every == "week" else 86400


class BackupPlansService:
    def __init__(
        self,
        config: Any,
        clock: Any,
        patching: Any,
        monitoring: Any,
        helper_client: Any,
        runner: Any = None,
        record_event: Any = None,
    ) -> None:
        self.config = config
        self.clock = clock
        self.patching = patching
        self.monitoring = monitoring
        self.helper_client = helper_client
        self.record_event = record_event
        self.store = BackupStore(config.history_db)
        self._runner = runner
        self._demo_seeded = False
        self._demo_thread_lock = threading.Lock()
        self._demo_thread: threading.Thread | None = None

    def _now(self) -> int:
        return int(self.clock.time())

    def _ensure_demo(self) -> None:
        if self._demo_seeded or self.config.backend != "fake":
            return
        try:
            from opsdesk.services import demo_backups

            if demo_backups.seed_demo(self):
                self._demo_seeded = True
        except Exception as e:  # noqa: BLE001 - demo seed must never break startup
            log.warning("demo backup seed failed: %s: %s", type(e).__name__, e)

    def _get_runner(self) -> Any:
        if self._runner is not None:
            return self._runner
        if self.config.backend == "fake":
            from opsdesk.services.demo_backups import DemoBackupRunner

            self._runner = DemoBackupRunner(self.config, log)
            return self._runner
        from opsdesk.services.backup_runner import BackupRunner

        self._runner = BackupRunner(self.config, log)
        return self._runner

    # ------------------------------------------------------------ recovery key
    @staticmethod
    def _generate_key() -> str:
        val = int.from_bytes(secrets.token_bytes(24), "big")
        chars = []
        for _ in range(40):
            chars.append(KEY_ALPHABET[val & 31])
            val >>= 5
        text = "".join(reversed(chars))
        return "-".join(text[i : i + 5] for i in range(0, 40, 5))

    def _seal(self, key: str) -> str:
        return str(secretbox.seal(key, SECRET_PURPOSE, self.config.state))

    def _unseal(self, value: str) -> str:
        return str(secretbox.unseal(value, SECRET_PURPOSE, self.config.state))

    def _ensure_key(self) -> None:
        if self.store.get_meta("key_sealed"):
            return
        self.store.ensure_key_meta(self._seal(self._generate_key()), str(self._now()))

    def key_info(self) -> dict[str, Any]:
        made_raw = self.store.get_meta("key_made", "0")
        try:
            made = int(made_raw)
        except ValueError:
            made = 0
        return {"made": made, "saved": self.store.get_meta("key_saved", "0") == "1"}

    def reveal_key(self) -> str:
        sealed = self.store.get_meta("key_sealed")
        if not sealed:
            raise BackupError(
                "not_found",
                "No recovery key exists yet. Add a backup place first.",
                status=404,
            )
        try:
            return self._unseal(sealed)
        except secretbox.SecretError as e:
            raise BackupError("not_found", str(e), status=500) from e

    def mark_key_saved(self) -> None:
        if not self.store.get_meta("key_sealed"):
            raise BackupError(
                "not_found",
                "No recovery key exists yet. Add a backup place first.",
                status=404,
            )
        self.store.set_meta("key_saved", "1")

    def _require_key_saved(self) -> str:
        info = self.key_info()
        if not info["made"] or not info["saved"]:
            raise BackupError(
                "key_not_saved",
                "Save your recovery key first before running a backup or restore.",
                status=409,
            )
        return self.reveal_key()

    def _scrub(self, text: str) -> str:
        out = str(text or "")
        sealed = self.store.get_meta("key_sealed")
        if sealed:
            with contextlib.suppress(secretbox.SecretError):
                key = self._unseal(sealed)
                if key:
                    out = out.replace(key, "[redacted]")
        return out[:500]

    # ------------------------------------------------------------ hosts / helpers
    def _linux_host(self, host_id: str) -> dict[str, Any]:
        host = self.patching.store.get_host(str(host_id or ""))
        if not host or host.get("detached") or host["id"] == "local" or host.get("transport") == "app":
            raise BackupError("not_found", "Choose one of your managed Linux servers.", status=404)
        return dict(host)

    def _host_name(self, host_id: str) -> str:
        if host_id == "local":
            return self.config.server_name or "OpsDesk"
        host = self.patching.store.get_host(host_id)
        return str(host["name"]) if host else "a server that is gone"

    def _plan_dir(self, place: dict[str, Any], plan_id: str) -> str:
        return posixpath.join(str(place["path"]).rstrip("/") or "/", plan_id)

    def _call(self, host: dict[str, Any], op: str, req: dict[str, Any], timeout: int = 60) -> dict[str, Any]:
        try:
            return dict(self._get_runner().call(host, op, req, timeout=timeout) or {})
        except BackupError:
            raise
        except Exception as e:  # noqa: BLE001 - map agent/SSH failures cleanly
            msg = self._scrub(str(e) or type(e).__name__)
            raise BackupError(
                "unreachable",
                "Could not reach %s: %s" % (host.get("name") or host.get("id"), msg),
                status=502,
            ) from e

    # ------------------------------------------------------------ schedule
    @staticmethod
    def _week_key(ts: int) -> str:
        iso = datetime.datetime.fromtimestamp(int(ts)).isocalendar()
        return "%04d-W%02d" % (iso[0], iso[1])

    @staticmethod
    def _week_part(ts: int) -> str:
        week = min(52, max(1, datetime.datetime.fromtimestamp(int(ts)).isocalendar()[1]))
        return "%d/52" % week

    @staticmethod
    def next_run(plan: dict[str, Any], after: int) -> int:
        """Next scheduled run timestamp strictly after `after`, in the server's local time zone."""
        m = TIME_RE.match(str(plan.get("at") or "03:00"))
        hour, minute = (int(m.group(1)), int(m.group(2))) if m else (3, 0)
        base = datetime.datetime.fromtimestamp(int(after))
        candidate = base.replace(hour=hour, minute=minute, second=0, microsecond=0)
        every = str(plan.get("every") or "day")
        if every == "week":
            weekday = max(0, min(6, int(plan.get("weekday") or 0)))
            days = (weekday - candidate.weekday()) % 7
            candidate += datetime.timedelta(days=days)
            if int(candidate.timestamp()) <= int(after):
                candidate += datetime.timedelta(days=7)
        else:
            if int(candidate.timestamp()) <= int(after):
                candidate += datetime.timedelta(days=1)
        return int(candidate.timestamp())

    def _is_late(self, plan: dict[str, Any], now: int) -> bool:
        if plan["paused"]:
            return False
        ref = int(plan["last_ok"] or plan["created"] or now)
        threshold = 2 * _interval_secs(str(plan["every"])) + LATE_GRACE_SECS
        return (now - ref) > threshold

    # ------------------------------------------------------------ view & history
    def _public_place(self, row: dict[str, Any], plan_counts: dict[str, int]) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "host_id": str(row["host_id"]),
            "host_name": self._host_name(str(row["host_id"])),
            "path": str(row["path"]),
            "free": int(row["free"]),
            "size": int(row["size"]),
            "used": int(row["used"]),
            "seen": int(row["seen"]),
            "error": str(row["error"]),
            "plans": int(plan_counts.get(str(row["id"]), 0)),
        }

    def _public_plan(
        self,
        row: dict[str, Any],
        running_by_plan: dict[str, dict[str, Any]],
        key_saved: bool,
        now: int,
    ) -> dict[str, Any]:
        plan_id = str(row["id"])
        last_raw = self.store.last_run_for(plan_id, "backup")
        last = _public_run(last_raw) if last_raw else None
        active = running_by_plan.get(plan_id)
        last_ok = int(row["last_ok"])
        problem = ""
        if active is not None:
            state = "running"
        elif row["paused"]:
            state = "paused"
        elif last and last["result"] in ("failed", "stopped") and last_ok <= last["ended"]:
            state = "failed"
            problem = last["text"] or str(row["last_error"] or "")
        elif self._is_late(row, now):
            state = "late"
            if last_ok:
                hours = max(1, (now - last_ok) // 3600)
                problem = "No good copy in the last %d hours." % hours
            else:
                problem = "No good copy has finished yet."
        elif last_ok == 0:
            state = "never"
            problem = "" if key_saved else "Save the recovery key first."
        else:
            state = "ok"
            if row["checked"] and not row["check_ok"]:
                problem = "The last backup check failed."
        return {
            "id": plan_id,
            "name": str(row["name"]),
            "kind": str(row["kind"]),
            "host_id": str(row["host_id"]),
            "host_name": self._host_name(str(row["host_id"])),
            "stack": str(row["stack"]),
            "paths": _json_list(row["paths"]),
            "exclude": _json_list(row["exclude"]),
            "stop": bool(row["stop"]),
            "place_id": str(row["place_id"]),
            "every": str(row["every"]),
            "weekday": int(row["weekday"]),
            "at": str(row["at"]),
            "daily": int(row["daily"]),
            "weekly": int(row["weekly"]),
            "monthly": int(row["monthly"]),
            "paused": bool(row["paused"]),
            "next": int(row["next"]),
            "last": last,
            "last_ok": last_ok,
            "checked": int(row["checked"]),
            "check_ok": bool(row["check_ok"]),
            "copies": int(row["copies"]),
            "used": int(row["used"]),
            "state": state,
            "problem": problem,
        }

    def unprotected(self, plans: list[dict[str, Any]] | None = None) -> list[dict[str, str]]:
        """Stacks known from stored server inventory that no plan covers (never OpsDesk's own)."""
        plans = self.store.plans() if plans is None else plans
        covered = {(str(p["host_id"]), str(p["stack"])) for p in plans if p["kind"] == "stack" and p["stack"]}
        out: list[dict[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for host in self.patching.store.hosts():
            if host.get("detached") or host.get("transport") == "app" or host["id"] == "local":
                continue
            hid = str(host["id"])
            hname = str(host.get("name") or hid)
            snap = self.patching.store.latest_snapshot(hid) or {}
            stacks = (snap.get("payload") or {}).get("stacks") or []
            for st in stacks:
                if not isinstance(st, dict):
                    continue
                if st.get("own") or st.get("is_own"):
                    continue
                raw_name = str(st.get("name") or "").strip()
                if not raw_name:
                    raw_path = str(st.get("path") or "").rstrip("/")
                    raw_name = posixpath.basename(raw_path) if raw_path else ""
                if not raw_name:
                    continue
                if is_own_host(host) and raw_name.lower() in ("opsdesk", "opsdesk-vpn", "opsdesk_vpn"):
                    continue
                key = (hid, raw_name)
                if key in covered or key in seen:
                    continue
                seen.add(key)
                out.append({"host_id": hid, "host_name": hname, "stack": raw_name})
        out.sort(key=lambda r: (r["host_name"].lower(), r["stack"].lower()))
        return out

    def view(self) -> dict[str, Any]:
        """DB-only fast overview of places, plans, running jobs, recovery key state and unprotected stacks."""
        self._ensure_demo()
        now = self._now()
        places_raw = self.store.places()
        plans_raw = self.store.plans()
        running_raw = self.store.running_runs()
        key = self.key_info()

        plan_counts: dict[str, int] = {}
        for p in plans_raw:
            pid = str(p["place_id"])
            plan_counts[pid] = plan_counts.get(pid, 0) + 1

        running_by_plan: dict[str, dict[str, Any]] = {}
        for r in running_raw:
            running_by_plan.setdefault(str(r["plan_id"]), r)

        return {
            "places": [self._public_place(r, plan_counts) for r in places_raw],
            "plans": [self._public_plan(r, running_by_plan, bool(key["saved"]), now) for r in plans_raw],
            "running": [_public_run(r) for r in running_raw],
            "key": key,
            "unprotected": self.unprotected(plans_raw),
        }

    def history(self, plan_id: str = "") -> list[dict[str, Any]]:
        self._ensure_demo()
        return [_public_run(r) for r in self.store.runs_raw(plan_id=plan_id, limit=100)]

    def look(self, host_id: str) -> dict[str, Any]:
        host = self._linux_host(host_id)
        got = self._call(host, "look", {}, timeout=60)
        return {
            "stacks": list(got.get("stacks") or []),
            "disks": list(got.get("disks") or []),
            "tools": bool(got.get("tools")),
        }

    def suggest(self, host_id: str, plan_id: str = "") -> dict[str, Any]:
        """Folders on a server worth a backup, and which ones another backup already copies."""
        host = self._linux_host(host_id)
        places = {str(p["path"]): str(p["id"]) for p in self.store.places() if p["host_id"] == host["id"]}
        got = self._call(host, "suggest", {"places": list(places)}, timeout=150)
        plans = [
            p
            for p in self.store.plans()
            if p["host_id"] == host["id"] and p["id"] != plan_id and p["kind"] != "opsdesk"
        ]
        items = [dict(i) for i in got.get("items") or []]
        for item in items:
            item["plan"] = ""
            for p in plans:
                paths = [x for x in _json_list(p["paths"]) if x != "/"]  # such a backup never ran
                if _is_inside(item["path"], paths) and not _is_inside(item["path"], _path_excludes(p)):
                    item["plan"], item["pick"] = str(p["name"]), False
        disks = {places[path]: list(d) for path, d in (got.get("places") or {}).items() if path in places}
        return {"items": items, "remade": list(got.get("remade") or []), "place_disks": disks}

    # ------------------------------------------------------------ places CRUD
    def place_add(self, host_id: str, path: str) -> dict[str, Any]:
        host = self._linux_host(host_id)
        clean = _clean_path(path, for_place=True)
        for existing in self.store.places():
            if existing["host_id"] == host["id"] and existing["path"] == clean:
                raise BackupError("invalid_input", "That folder is already a backup place.", status=409)
        got = self._call(host, "look", {}, timeout=60)
        disks = list(got.get("disks") or [])
        mount = _pick_mount(disks, clean)
        free = int(mount.get("free") or 0) if mount else 0
        size = int(mount.get("size") or 0) if mount else 0
        self._ensure_key()
        now = self._now()
        place_id = "pl-" + secrets.token_hex(4)
        self.store.save_place(
            {
                "id": place_id,
                "host_id": host["id"],
                "path": clean,
                "free": free,
                "size": size,
                "used": 0,
                "seen": now,
                "error": "",
                "created": now,
            }
        )
        return {"id": place_id, "message": "Added backup place %s on %s." % (clean, host["name"])}

    def place_remove(self, place_id: str) -> dict[str, Any]:
        place = self.store.get_place(place_id)
        if not place:
            raise BackupError("not_found", "That backup place does not exist.", status=404)
        used_by = [p["name"] for p in self.store.plans() if p["place_id"] == place_id]
        if used_by:
            raise BackupError(
                "in_use",
                "Cannot remove this place while plans use it: %s." % ", ".join(used_by[:5]),
                status=409,
            )
        self.store.remove_place(place_id)
        return {"message": "Removed backup place %s." % place["path"]}

    # ------------------------------------------------------------ plans CRUD
    def _check_same_disk(
        self,
        source_host: dict[str, Any],
        source_paths: list[str],
        place_host: dict[str, Any],
        place_path: str,
    ) -> None:
        if source_host["id"] != place_host["id"]:
            return
        src = self._call(source_host, "disks", {"paths": source_paths}, timeout=60)
        dst = self._call(place_host, "disks", {"paths": [place_path]}, timeout=60)
        overlap = sorted(set(src.get("disks") or []) & set(dst.get("disks") or []))
        if overlap:
            raise BackupError(
                "same_disk",
                "A backup must live on a different physical disk from what it copies (shared disk: %s)."
                % ", ".join(overlap),
                status=409,
            )

    def save(self, data: dict[str, Any]) -> dict[str, Any]:
        plan_id = str(data.get("id") or "").strip()
        old = self.store.get_plan(plan_id) if plan_id else None
        if plan_id and not old:
            raise BackupError("not_found", "That backup plan does not exist.", status=404)

        name = " ".join(str(data.get("name") or "").split()).strip()
        if not name or len(name) > 80:
            raise BackupError("invalid_input", "Enter a plan name (up to 80 characters).", status=400)
        kind = str(data.get("kind") or "").strip()
        if kind not in ("stack", "folders", "opsdesk"):
            raise BackupError("invalid_input", "Choose what to back up: a stack, folders or OpsDesk.", 400)

        place_id = str(data.get("place_id") or "").strip()
        place = self.store.get_place(place_id)
        if not place:
            raise BackupError("not_found", "Choose a backup place.", status=404)
        place_host = self._linux_host(place["host_id"])

        every = str(data.get("every") or "day").strip()
        if every not in ("day", "week"):
            raise BackupError("invalid_input", "Run every day or every week.", status=400)
        weekday = _whole(data.get("weekday"), 0)
        if not 0 <= weekday <= 6:
            raise BackupError("invalid_input", "Choose a weekday from Monday (0) to Sunday (6).", status=400)
        at = str(data.get("at") or "03:00").strip()
        if not TIME_RE.match(at):
            raise BackupError("invalid_input", "Choose a time as HH:MM (24-hour clock).", status=400)
        daily = _whole(data.get("daily"), 7)
        weekly = _whole(data.get("weekly"), 4)
        monthly = _whole(data.get("monthly"), 6)
        if any(not 0 <= n <= 365 for n in (daily, weekly, monthly)) or (daily + weekly + monthly) == 0:
            raise BackupError(
                "invalid_input",
                "Keep between 0 and 365 daily, weekly or monthly copies (at least one above 0).",
                status=400,
            )

        exclude = [str(x).strip() for x in (data.get("exclude") or []) if str(x).strip()]
        if any("\x00" in x or len(x) > 256 for x in exclude):
            raise BackupError("invalid_input", "Invalid exclude pattern.", status=400)

        stop = bool(data.get("stop"))
        stack = str(data.get("stack") or "").strip()
        stack_dir = ""
        stack_files: list[str] = []
        raw_paths = [str(p).strip() for p in (data.get("paths") or []) if str(p).strip()]

        if kind == "opsdesk":
            if stop:
                raise BackupError("invalid_input", "OpsDesk itself is copied while running.", status=400)
            host_id = "local"
            stack = ""
            paths: list[str] = []
        elif kind == "folders":
            source_host = self._linux_host(str(data.get("host_id") or ""))
            host_id = str(source_host["id"])
            if not raw_paths:
                raise BackupError("bad_path", "Add at least one folder to back up.", status=400)
            paths = [_clean_folder(p) for p in raw_paths]
            stack = ""
            self._check_same_disk(source_host, paths, place_host, place["path"])
        else:
            source_host = self._linux_host(str(data.get("host_id") or ""))
            host_id = str(source_host["id"])
            if not stack:
                raise BackupError("invalid_input", "Choose a Docker stack to back up.", status=400)
            looked = self._call(source_host, "look", {}, timeout=60)
            found = next(
                (s for s in looked.get("stacks") or [] if str(s.get("name") or "") == stack),
                None,
            )
            if found is None:
                raise BackupError(
                    "not_found",
                    "The stack %s was not found on %s." % (stack, source_host["name"]),
                    status=404,
                )
            if found.get("own") and stop:
                raise BackupError(
                    "invalid_input",
                    "OpsDesk's own stack can never be stopped for a backup.",
                    status=400,
                )
            stack_dir = str(found.get("dir") or "")
            stack_files = [str(f) for f in found.get("files") or []]
            if raw_paths:
                paths = [_clean_folder(p) for p in raw_paths]
            else:
                paths = [
                    _clean_path(str(p["path"]))
                    for p in found.get("paths") or []
                    if isinstance(p, dict) and p.get("path")
                ]
            if not paths:
                raise BackupError("bad_path", "No folders were found for that stack.", status=400)
            self._check_same_disk(source_host, paths, place_host, place["path"])

        now = self._now()
        new_id = old["id"] if old else "bp-" + secrets.token_hex(4)
        schedule = {"every": every, "weekday": weekday, "at": at}
        plan = {
            "id": new_id,
            "name": name,
            "kind": kind,
            "host_id": host_id,
            "stack": stack,
            "paths": json.dumps(paths),
            "exclude": json.dumps(exclude),
            "stop": int(stop),
            "place_id": place_id,
            "every": every,
            "weekday": weekday,
            "at": at,
            "daily": daily,
            "weekly": weekly,
            "monthly": monthly,
            "paused": int(old["paused"]) if old else 0,
            "next": self.next_run(schedule, now),
            "last_ok": int(old["last_ok"]) if old else 0,
            "checked": int(old["checked"]) if old else 0,
            "check_ok": int(old["check_ok"]) if old else 0,
            "copies": int(old["copies"]) if old else 0,
            "used": int(old["used"]) if old else 0,
            "last_pruned": int(old["last_pruned"]) if old else 0,
            "last_check_week": str(old["last_check_week"]) if old else "",
            "retry_pending": int(old["retry_pending"]) if old else 0,
            "last_error": str(old["last_error"]) if old else "",
            "last_copy": str(old["last_copy"]) if old else "",
            "stack_dir": stack_dir,
            "stack_files": json.dumps(stack_files),
            "created": int(old["created"]) if old else now,
        }
        self.store.save_plan(plan)
        msg = "Saved backup plan %s." % name
        if not self.key_info()["saved"]:
            msg += " Save the recovery key before running it."
        return {"id": new_id, "message": msg}

    def remove(self, plan_id: str, delete_copies: bool = False, confirm: str = "") -> dict[str, Any]:
        plan = self.store.get_plan(plan_id)
        if not plan:
            raise BackupError("not_found", "That backup plan does not exist.", status=404)
        if delete_copies and str(confirm or "") != str(plan["name"]):
            raise BackupError(
                "confirmation_mismatch",
                "Type the plan name (%s) to delete its copies." % plan["name"],
                status=400,
            )
        if any(r["plan_id"] == plan_id for r in self.store.running_runs()):
            raise BackupError("busy", "Wait for the running job on this plan to finish first.", status=409)
        if delete_copies:
            place = self.store.get_place(plan["place_id"])
            if place:
                place_host = self._linux_host(place["host_id"])
                plan_dir = self._plan_dir(place, plan_id)
                self._call(place_host, "forget_all", {"path": plan_dir}, timeout=120)
        place_id = str(plan["place_id"])
        self.store.remove_plan(plan_id)
        self._refresh_place_used(place_id)
        self._clear_plan_alerts(plan_id)
        return {
            "message": (
                "Removed %s and deleted its copies." % plan["name"]
                if delete_copies
                else "Removed %s. Existing copies were left at the place." % plan["name"]
            )
        }

    def pause(self, plan_id: str, paused: bool) -> dict[str, Any]:
        plan = self.store.get_plan(plan_id)
        if not plan:
            raise BackupError("not_found", "That backup plan does not exist.", status=404)
        changes: dict[str, Any] = {"paused": int(paused)}
        if not paused:
            changes["next"] = self.next_run(plan, self._now())
        self.store.update_plan(plan_id, **changes)
        return {"message": ("Paused %s." if paused else "Resumed %s.") % plan["name"]}

    # ------------------------------------------------------------ queueing
    def trigger_now(self) -> None:
        flag_path = self.config.path(FLAG)
        with contextlib.suppress(OSError), open(flag_path, "w"):
            pass
        if self.config.backend == "fake" and (
            self._runner is None or getattr(self._runner, "is_demo", False)
        ):
            self._start_demo_thread()

    def _start_demo_thread(self) -> None:
        with self._demo_thread_lock:
            if self._demo_thread is not None and self._demo_thread.is_alive():
                return

            def work() -> None:
                try:
                    self.run_job()
                except Exception:  # noqa: BLE001 - demo background worker
                    log.exception("demo backup worker failed")

            t = threading.Thread(target=work, name="demo-backups", daemon=True)
            self._demo_thread = t
            t.start()

    def queue_run(self, plan_id: str) -> dict[str, Any]:
        plan = self.store.get_plan(plan_id)
        if not plan:
            raise BackupError("not_found", "That backup plan does not exist.", status=404)
        self._require_key_saved()
        if any(r["plan_id"] == plan_id for r in self.store.running_runs()):
            raise BackupError("busy", "A backup or restore for %s is already running." % plan["name"], 409)
        self.store.add_run(plan_id, str(plan["name"]), "backup", self._now(), result="waiting")
        self.trigger_now()
        return {"message": "Started a backup of %s." % plan["name"]}

    def queue_check(self, plan_id: str) -> dict[str, Any]:
        plan = self.store.get_plan(plan_id)
        if not plan:
            raise BackupError("not_found", "That backup plan does not exist.", status=404)
        self._require_key_saved()
        if any(r["plan_id"] == plan_id for r in self.store.running_runs()):
            raise BackupError("busy", "A job for %s is already running." % plan["name"], 409)
        self.store.add_run(plan_id, str(plan["name"]), "check", self._now(), result="waiting")
        self.trigger_now()
        return {"message": "Started a check of %s." % plan["name"]}

    def stop_run(self, run_id: int) -> dict[str, Any]:
        run = self.store.get_run(run_id)
        if not run:
            raise BackupError("not_found", "That run does not exist.", status=404)
        if run["result"] not in ("waiting", "running"):
            return {"message": "That run has already finished."}
        now = self._now()
        if run["result"] == "waiting":
            self.store.update_run(run_id, stop_flag=1, result="stopped", ended=now, text="Stopped by you.")
        else:
            self.store.update_run(run_id, stop_flag=1, text="Stopping...")
        return {"message": "Stopping %s." % run["plan_name"]}

    # ------------------------------------------------------------ browse & restore
    def copies(self, plan_id: str) -> dict[str, Any]:
        plan = self.store.get_plan(plan_id)
        if not plan:
            raise BackupError("not_found", "That backup plan does not exist.", status=404)
        place = self.store.get_place(plan["place_id"])
        if not place:
            raise BackupError("not_found", "The backup place for this plan is missing.", status=404)
        key = self.reveal_key()
        place_host = self._linux_host(place["host_id"])
        try:
            got = self._call(
                place_host,
                "copies",
                {"path": self._plan_dir(place, plan_id), "password": key},
                timeout=120,
            )
        except BackupError:
            # Before the first copy there is nothing to read yet: the run itself sets the place up.
            if plan["last_ok"] or plan["copies"] or plan["last_copy"]:
                raise
            return {"copies": [], "used": 0}
        rows = [
            {
                "id": str(c.get("id") or ""),
                "time": int(c.get("time") or 0),
                "files": int(c.get("files") or 0),
                "bytes": int(c.get("bytes") or 0),
            }
            for c in got.get("copies") or []
            if isinstance(c, dict)
        ]
        used = int(got.get("used") or 0)
        self.store.update_plan(plan_id, copies=len(rows), used=used)
        self._refresh_place_used(str(place["id"]))
        return {"copies": rows, "used": used}

    def list_files(self, plan_id: str, copy_id: str, directory: str = "/") -> dict[str, Any]:
        if not COPY_ID_RE.match(str(copy_id or "")):
            raise BackupError("invalid_input", "Invalid copy id.", status=400)
        plan = self.store.get_plan(plan_id)
        if not plan:
            raise BackupError("not_found", "That backup plan does not exist.", status=404)
        place = self.store.get_place(plan["place_id"])
        if not place:
            raise BackupError("not_found", "The backup place for this plan is missing.", status=404)
        clean_dir = _clean_path(directory or "/")
        key = self.reveal_key()
        place_host = self._linux_host(place["host_id"])
        got = self._call(
            place_host,
            "list",
            {
                "path": self._plan_dir(place, plan_id),
                "password": key,
                "copy": copy_id,
                "dir": clean_dir,
            },
            timeout=120,
        )
        return {"entries": list(got.get("entries") or []), "more": bool(got.get("more"))}

    def _default_restore_target(self, target_host: dict[str, Any], plan_name: str) -> str:
        stamp = datetime.datetime.fromtimestamp(self._now()).strftime("%Y-%m-%d")
        folder = "%s-%s" % (_slug(plan_name), stamp)
        base = "/var/lib/opsdesk-restores"
        with contextlib.suppress(BackupError):
            got = self._call(target_host, "look", {}, timeout=60)
            candidates = [
                d
                for d in got.get("disks") or []
                if str(d.get("mount") or "") not in ("", "/") and int(d.get("free") or 0) >= 1024**3
            ]
            if candidates:
                biggest = max(candidates, key=lambda d: int(d.get("free") or 0))
                base = posixpath.join(str(biggest["mount"]), "opsdesk-restores")
        return posixpath.join(base, folder)

    def queue_restore(
        self,
        plan_id: str,
        copy_id: str,
        include: list[str],
        host_id: str,
        target: str,
        in_place: bool,
        confirm: str,
    ) -> dict[str, Any]:
        if not COPY_ID_RE.match(str(copy_id or "")):
            raise BackupError("invalid_input", "Invalid copy id.", status=400)
        plan = self.store.get_plan(plan_id)
        if not plan:
            raise BackupError("not_found", "That backup plan does not exist.", status=404)
        self._require_key_saved()
        if plan["kind"] == "opsdesk":
            raise BackupError(
                "not_supported",
                "Download the OpsDesk copy directly instead of running a restore job.",
                status=400,
            )
        plan_paths = _json_list(plan["paths"])
        clean_inc = [_clean_path(p) for p in (include or []) if str(p).strip()]
        if clean_inc:
            for p in clean_inc:
                if not _is_inside(p, plan_paths):
                    raise BackupError(
                        "bad_path",
                        "Each restored item must be inside the plan's folders.",
                        status=400,
                    )
        else:
            clean_inc = list(plan_paths)

        if in_place:
            if str(host_id or plan["host_id"]) != str(plan["host_id"]):
                raise BackupError(
                    "invalid_input",
                    "In-place restore can only run on the server the backup came from.",
                    status=400,
                )
            if str(confirm or "") != str(plan["name"]):
                raise BackupError(
                    "confirmation_mismatch",
                    "Type the plan name (%s) to restore in place." % plan["name"],
                    status=400,
                )
            target_host = self._linux_host(plan["host_id"])
            clean_target = "/"
        else:
            target_host = self._linux_host(host_id or plan["host_id"])
            clean_target = (
                _clean_folder(target)
                if str(target or "").strip()
                else self._default_restore_target(target_host, str(plan["name"]))
            )

        if any(r["plan_id"] == plan_id for r in self.store.running_runs()):
            raise BackupError("busy", "A job for %s is already running." % plan["name"], status=409)

        run_id = self.store.add_run(
            plan_id,
            str(plan["name"]),
            "restore",
            self._now(),
            result="waiting",
            req={
                "copy": copy_id,
                "include": clean_inc,
                "host_id": str(target_host["id"]),
                "target": clean_target,
                "in_place": bool(in_place),
            },
        )
        self.trigger_now()
        msg = (
            "Started restoring %s in place on %s." % (plan["name"], target_host["name"])
            if in_place
            else "Started restoring %s into %s on %s." % (plan["name"], clean_target, target_host["name"])
        )
        return {"run_id": run_id, "target": clean_target, "message": msg}

    def stream_file(self, plan_id: str, copy_id: str) -> tuple[Any, str]:
        if not COPY_ID_RE.match(str(copy_id or "")):
            raise BackupError("invalid_input", "Invalid copy id.", status=400)
        plan = self.store.get_plan(plan_id)
        if not plan or plan["kind"] != "opsdesk":
            raise BackupError("not_found", "That OpsDesk backup copy does not exist.", status=404)
        place = self.store.get_place(plan["place_id"])
        if not place:
            raise BackupError("not_found", "The backup place for this plan is missing.", status=404)
        key = self.reveal_key()
        place_host = self._linux_host(place["host_id"])
        plan_dir = self._plan_dir(place, plan_id)
        listed = self._call(
            place_host,
            "list",
            {"path": plan_dir, "password": key, "copy": copy_id, "dir": "/"},
            timeout=60,
        )
        files = [e for e in listed.get("entries") or [] if isinstance(e, dict) and e.get("kind") == "file"]
        if not files:
            raise BackupError("not_found", "That copy does not contain a downloadable file.", status=404)
        entry = files[0]
        filename = os.path.basename(str(entry.get("name") or "opsdesk-backup.tar.gz"))
        stream = self._get_runner().stream(
            place_host,
            "dump",
            {
                "path": plan_dir,
                "password": key,
                "copy": copy_id,
                "file": str(entry.get("path") or "/" + filename),
            },
        )
        return stream, filename

    # ------------------------------------------------------------ maintenance helper
    def _enter_maintenance(self, host_id: str, reason: str) -> dict[str, Any] | None:
        if host_id == "local":
            return None
        try:
            prev = self.monitoring.store.maintenance(host_id)
            self.monitoring.store.set_maintenance(host_id, self._now() + 7200, reason)
            return dict(prev) if prev else None
        except Exception as e:  # noqa: BLE001 - never block backup/restore
            log.warning("could not pause monitoring for %s: %s", host_id, e)
            return None

    def _exit_maintenance(self, host_id: str, prev: dict[str, Any] | None) -> None:
        if host_id == "local":
            return
        try:
            if prev and int(prev.get("until") or 0) > self._now():
                self.monitoring.store.set_maintenance(
                    host_id, int(prev["until"]), str(prev.get("reason") or "")
                )
            else:
                self.monitoring.store.set_maintenance(host_id, 0, "")
        except Exception as e:  # noqa: BLE001
            log.warning("could not resume monitoring for %s: %s", host_id, e)

    # ------------------------------------------------------------ background job
    def _refresh_place_used(self, place_id: str) -> None:
        total = sum(int(p["used"]) for p in self.store.plans() if str(p["place_id"]) == place_id)
        self.store.update_place(place_id, used=total)

    def _recover_interrupted(self, now: int) -> None:
        for row in self.store.running_runs():
            if row["result"] != "running":
                continue
            self.store.update_run(
                row["id"],
                result="stopped",
                ended=now,
                text="OpsDesk restarted while it ran.",
            )
            if row["kind"] == "backup":
                self.store.update_plan(row["plan_id"], retry_pending=1)

    def _enqueue_due(self, now: int) -> None:
        if not self.key_info()["saved"]:
            return
        busy_plans = {str(r["plan_id"]) for r in self.store.running_runs()}
        for plan in self.store.plans():
            pid = str(plan["id"])
            if plan["paused"] or pid in busy_plans:
                continue
            due_retry = bool(plan["retry_pending"])
            due_sched = int(plan["next"] or 0) > 0 and now >= int(plan["next"])
            if due_retry or due_sched:
                self.store.add_run(
                    pid,
                    str(plan["name"]),
                    "backup",
                    now,
                    result="waiting",
                    retry=1 if due_retry else 0,
                )
                if due_retry:
                    self.store.update_plan(pid, retry_pending=0)
                if due_sched:
                    self.store.update_plan(pid, next=self.next_run(plan, max(now, int(plan["next"]))))

    def run_job(self) -> dict[str, Any]:
        """Background entry point (`app.py backups`): run due and queued jobs with a lock file."""
        lock_path = self.config.path(LOCK_FILE)
        with file_lock(lock_path, wait=False) as got_lock:
            if not got_lock:
                return {"busy": True, "ran": 0}
            now = self._now()
            self._recover_interrupted(now)
            self._enqueue_due(now)

            ran = 0
            in_flight: dict[concurrent.futures.Future[Any], str] = {}
            with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_PARALLEL) as pool:
                while True:
                    waiting = [r for r in self.store.running_runs() if r["result"] == "waiting"]
                    active_places = set(in_flight.values())
                    started_any = False
                    for run in waiting:
                        if len(in_flight) >= MAX_PARALLEL:
                            break
                        plan = self.store.get_plan(run["plan_id"])
                        place_id = str(plan["place_id"]) if plan else ""
                        if place_id and place_id in active_places:
                            continue
                        self.store.update_run(run["id"], result="running", started=self._now())
                        fut = pool.submit(self._execute_run, dict(run))
                        in_flight[fut] = place_id
                        active_places.add(place_id)
                        started_any = True
                    if not in_flight:
                        if not started_any:
                            break
                        continue
                    done, _ = concurrent.futures.wait(
                        set(in_flight.keys()), return_when=concurrent.futures.FIRST_COMPLETED
                    )
                    for fut in done:
                        in_flight.pop(fut, None)
                        ran += 1
                        with contextlib.suppress(Exception):
                            fut.result()
                    self.evaluate_alerts(self._now())

            self.evaluate_alerts(self._now())
            return {"busy": False, "ran": ran}

    def _should_stop(self, run_id: int) -> bool:
        row = self.store.get_run(run_id)
        return bool(row and row.get("stop_flag"))

    def _check_space(self, place: dict[str, Any], free: int, size: int) -> None:
        if free < MIN_FREE_BYTES:
            raise BackupError(
                "no_space",
                "Less than 5 GiB is free at %s (%s free)." % (place["path"], human_bytes(free)),
                status=507,
            )
        if size > 0 and free * 100 < size * MIN_FREE_PCT:
            pct = (free * 100.0) / size
            raise BackupError(
                "no_space",
                "Less than 5%% is free at %s (%.1f%% free)." % (place["path"], pct),
                status=507,
            )

    def _refresh_place_disk(self, place_host: dict[str, Any], place: dict[str, Any]) -> tuple[int, int]:
        got = self._call(place_host, "look", {}, timeout=60)
        mount = _pick_mount(list(got.get("disks") or []), str(place["path"]))
        free = int(mount.get("free") or 0) if mount else 0
        size = int(mount.get("size") or 0) if mount else 0
        self.store.update_place(place["id"], free=free, size=size, seen=self._now(), error="")
        return free, size

    def _post_backup(
        self,
        plan: dict[str, Any],
        place: dict[str, Any],
        place_host: dict[str, Any],
        key: str,
        now: int,
    ) -> None:
        plan_dir = self._plan_dir(place, plan["id"])
        copies_res = self._call(place_host, "copies", {"path": plan_dir, "password": key}, timeout=120)
        rows = list(copies_res.get("copies") or [])
        used = int(copies_res.get("used") or 0)
        self.store.update_plan(plan["id"], copies=len(rows), used=used)
        self._refresh_place_used(str(place["id"]))

        prune = (now - int(plan["last_pruned"] or 0)) >= PRUNE_SECS
        self._call(
            place_host,
            "keep",
            {
                "path": plan_dir,
                "password": key,
                "daily": int(plan["daily"]),
                "weekly": int(plan["weekly"]),
                "monthly": int(plan["monthly"]),
                "prune": prune,
            },
            timeout=600,
        )
        if prune:
            self.store.update_plan(plan["id"], last_pruned=now)

        week = self._week_key(now)
        if str(plan["last_check_week"] or "") != week:
            chk = self._call(
                place_host,
                "check",
                {"path": plan_dir, "password": key, "part": self._week_part(now)},
                timeout=3600,
            )
            ok = bool(chk.get("ok"))
            self.store.update_plan(
                plan["id"],
                checked=now,
                check_ok=int(ok),
                last_check_week=week,
                **({"last_error": self._scrub(str(chk.get("message") or ""))} if not ok else {}),
            )

    def _emit_event(self, etype: str, detail: str) -> None:
        if self.record_event is not None:
            with contextlib.suppress(Exception):
                self.record_event(self._now(), etype, self._scrub(detail))

    def _execute_run(self, run: dict[str, Any]) -> None:
        run_id = int(run["id"])
        plan = self.store.get_plan(str(run["plan_id"]))
        if not plan:
            self.store.update_run(
                run_id, result="failed", ended=self._now(), text="The backup plan was removed."
            )
            return
        place = self.store.get_place(str(plan["place_id"]))
        if not place:
            self._finish_failed(run, plan, "The backup place was removed.")
            return
        started = self._now()
        try:
            key = self._require_key_saved()
            place_host = self._linux_host(str(place["host_id"]))
            if run["kind"] == "check":
                self._run_check(run_id, plan, place, place_host, key, started)
            elif run["kind"] == "restore":
                req = json.loads(str(run.get("req") or "{}"))
                self._run_restore(run_id, plan, place, place_host, key, req, started)
            else:
                self._run_backup(run_id, plan, place, place_host, key, started)
        except InterruptedError:
            self.store.update_run(
                run_id,
                result="stopped",
                ended=self._now(),
                secs=max(0, self._now() - started),
                text="Stopped by you.",
            )
        except BackupError as e:
            if self._should_stop(run_id):
                self.store.update_run(
                    run_id,
                    result="stopped",
                    ended=self._now(),
                    secs=max(0, self._now() - started),
                    text="Stopped by you.",
                )
            else:
                self._finish_failed(run, plan, e.message, started=started)
                if e.code == "unreachable":
                    self.store.update_place(place["id"], error=self._scrub(e.message), seen=self._now())
        except Exception as e:  # noqa: BLE001 - never leave a run stuck in "running"
            if self._should_stop(run_id):
                self.store.update_run(
                    run_id,
                    result="stopped",
                    ended=self._now(),
                    secs=max(0, self._now() - started),
                    text="Stopped by you.",
                )
            else:
                log.exception("backup run %d failed", run_id)
                self._finish_failed(run, plan, str(e) or type(e).__name__, started=started)

    def _finish_failed(
        self, run: dict[str, Any], plan: dict[str, Any], message: str, started: int = 0
    ) -> None:
        now = self._now()
        text = self._scrub(message)
        secs = max(0, now - started) if started else 0
        self.store.update_run(int(run["id"]), result="failed", ended=now, secs=secs, text=text)
        if run["kind"] == "backup":
            if int(run.get("retry") or 0) == 0:
                self.store.update_plan(plan["id"], retry_pending=1, last_error=text)
                self._emit_event("backup_failed", "%s failed (will retry once): %s" % (plan["name"], text))
            else:
                self.store.update_plan(plan["id"], retry_pending=0, last_error=text)
                self._emit_event("backup_failed", "%s failed: %s" % (plan["name"], text))
        elif run["kind"] == "check":
            self.store.update_plan(plan["id"], checked=now, check_ok=0, last_error=text)
            self._emit_event("backup_check", "%s check failed: %s" % (plan["name"], text))

    def _run_backup(
        self,
        run_id: int,
        plan: dict[str, Any],
        place: dict[str, Any],
        place_host: dict[str, Any],
        key: str,
        started: int,
    ) -> None:
        plan_dir = self._plan_dir(place, str(plan["id"]))
        self._call(place_host, "tools", {}, timeout=300)
        free, size = self._refresh_place_disk(place_host, place)
        self._check_space(place, free, size)
        self._call(place_host, "prepare", {"path": plan_dir, "password": key}, timeout=120)

        if plan["kind"] == "opsdesk":
            self.store.update_run(run_id, phase="first")
            stamp = datetime.datetime.fromtimestamp(started).strftime("%Y%m%d-%H%M%S")
            dump_name = "opsdesk-%s.tar.gz" % stamp
            temp_path = ""
            try:
                if self.config.backend == "fake":
                    fd, temp_path = tempfile.mkstemp(prefix="opsdesk-demo-", suffix=".tar.gz")
                    with os.fdopen(fd, "wb") as tf:
                        tf.write(b"demo-opsdesk-backup")
                    dump_path = temp_path
                else:
                    try:
                        got = self.helper_client.json("backup-full", timeout=600)
                        dump_path = str(got.get("path") or "")
                    except (HelperError, ValueError) as e:
                        raise BackupError(
                            "helper_failed",
                            "Could not prepare OpsDesk's own backup: %s" % self._scrub(str(e)),
                            status=502,
                        ) from e
                    if not dump_path:
                        raise BackupError("helper_failed", "OpsDesk returned no backup file.", status=502)
                with open(dump_path, "rb") as f:
                    done = dict(
                        self._get_runner().feed(
                            place_host,
                            "own",
                            {"path": plan_dir, "password": key, "name": dump_name},
                            f,
                            timeout=RUN_TIMEOUT,
                        )
                        or {}
                    )
            finally:
                if self.config.backend == "fake":
                    if temp_path:
                        with contextlib.suppress(OSError):
                            os.unlink(temp_path)
                else:
                    with contextlib.suppress(Exception):
                        self.helper_client("backup-full-clear", timeout=120)
        else:
            source_host = self._linux_host(str(plan["host_id"]))
            self._call(source_host, "tools", {}, timeout=300)
            paths = _json_list(plan["paths"])
            self._check_same_disk(source_host, paths, place_host, str(place["path"]))

            stack_arg: dict[str, Any] | None = None
            if plan["kind"] == "stack":
                sdir = str(plan["stack_dir"] or "")
                sfiles = _json_list(plan["stack_files"])
                if not sdir:
                    looked = self._call(source_host, "look", {}, timeout=60)
                    found = next(
                        (s for s in looked.get("stacks") or [] if str(s.get("name") or "") == plan["stack"]),
                        None,
                    )
                    if not found:
                        raise BackupError(
                            "not_found",
                            "The stack %s was not found on %s." % (plan["stack"], source_host["name"]),
                            status=404,
                        )
                    if found.get("own") and plan["stop"]:
                        raise BackupError(
                            "invalid_input",
                            "OpsDesk's own stack can never be stopped for a backup.",
                            status=400,
                        )
                    sdir = str(found.get("dir") or "")
                    sfiles = [str(x) for x in found.get("files") or []]
                    self.store.update_plan(plan["id"], stack_dir=sdir, stack_files=json.dumps(sfiles))
                stack_arg = {
                    "name": str(plan["stack"]),
                    "dir": sdir,
                    "files": sfiles,
                    "stop": bool(plan["stop"]),
                }

            maint_prev: dict[str, Any] | None = None
            maint_on = False
            result_box: dict[str, Any] = {}

            def on_event(ev: dict[str, Any]) -> None:
                nonlocal maint_prev, maint_on
                etype = str(ev.get("ev") or "")
                if etype == "phase":
                    phase = str(ev.get("phase") or "")
                    self.store.update_run(run_id, phase=phase)
                    if stack_arg and stack_arg.get("stop"):
                        if phase == "stopping" and not maint_on:
                            maint_prev = self._enter_maintenance(
                                str(source_host["id"]), "Backup of %s" % plan["name"]
                            )
                            maint_on = True
                        elif phase == "starting" and maint_on:
                            self._exit_maintenance(str(source_host["id"]), maint_prev)
                            maint_on = False
                elif etype == "progress":
                    self.store.update_run(
                        run_id, done=int(ev.get("done") or 0), total=int(ev.get("total") or 0)
                    )
                elif etype == "done":
                    result_box.update(ev)

            try:
                got = self._get_runner().relay(
                    source_host,
                    "backup",
                    {
                        "paths": paths,
                        "exclude": _json_list(plan["exclude"]),
                        "password": key,
                        "tag": str(plan["id"]),
                        "stack": stack_arg,
                    },
                    place_host,
                    plan_dir,
                    on_event,
                    lambda: self._should_stop(run_id),
                    timeout=RUN_TIMEOUT,
                )
                done = dict(got or result_box)
            finally:
                if maint_on:
                    self._exit_maintenance(str(source_host["id"]), maint_prev)

        now = self._now()
        files = int(done.get("files") or 0)
        total_bytes = int(done.get("bytes") or 0)
        added = int(done.get("added") or 0)
        secs = int(done.get("secs") or max(0, now - started))
        stopped_secs = int(done.get("stopped_secs") or 0)
        copy_id = str(done.get("copy") or "")
        unread = list(done.get("unread") or [])
        text = "Copied %d file%s (%s new)." % (files, "" if files == 1 else "s", human_bytes(added))
        if unread:
            text += " %d could not be read." % len(unread)
        self.store.update_run(
            run_id,
            result="ok",
            ended=now,
            phase="",
            done=total_bytes,
            total=total_bytes,
            text=text,
            added=added,
            files=files,
            secs=secs,
            stopped_secs=stopped_secs,
        )
        self.store.update_plan(
            plan["id"],
            last_ok=now,
            last_copy=copy_id,
            retry_pending=0,
            last_error="",
        )
        self._emit_event("backup_ok", "%s: %s" % (plan["name"], text))
        try:
            self._post_backup(plan, place, place_host, key, now)
        except Exception as e:  # noqa: BLE001 - copy itself succeeded; log post-step error
            log.warning("post-backup step for %s failed: %s", plan["name"], self._scrub(str(e)))

    def _run_check(
        self,
        run_id: int,
        plan: dict[str, Any],
        place: dict[str, Any],
        place_host: dict[str, Any],
        key: str,
        started: int,
    ) -> None:
        plan_dir = self._plan_dir(place, str(plan["id"]))
        self._call(place_host, "tools", {}, timeout=300)
        now = self._now()
        res = self._call(
            place_host,
            "check",
            {"path": plan_dir, "password": key, "part": self._week_part(now)},
            timeout=3600,
        )
        ok = bool(res.get("ok"))
        msg = self._scrub(str(res.get("message") or ("Looks good." if ok else "The backup check failed.")))
        end = self._now()
        self.store.update_run(
            run_id,
            result="ok" if ok else "failed",
            ended=end,
            secs=max(0, end - started),
            text=msg,
        )
        self.store.update_plan(
            plan["id"],
            checked=end,
            check_ok=int(ok),
            last_check_week=self._week_key(end),
            **({"last_error": msg} if not ok else {}),
        )
        self._emit_event("backup_check" if not ok else "backup_ok", "%s check: %s" % (plan["name"], msg))

    def _run_restore(
        self,
        run_id: int,
        plan: dict[str, Any],
        place: dict[str, Any],
        place_host: dict[str, Any],
        key: str,
        req: dict[str, Any],
        started: int,
    ) -> None:
        target_host = self._linux_host(str(req.get("host_id") or plan["host_id"]))
        self._call(target_host, "tools", {}, timeout=300)
        self._call(place_host, "tools", {}, timeout=300)
        in_place = bool(req.get("in_place"))
        stack_arg: dict[str, Any] | None = None
        if in_place and plan["kind"] == "stack":
            stack_arg = {
                "name": str(plan["stack"]),
                "dir": str(plan["stack_dir"] or ""),
                "files": _json_list(plan["stack_files"]),
                "stop": True,
            }
        maint_prev: dict[str, Any] | None = None
        maint_on = False
        result_box: dict[str, Any] = {}

        def on_event(ev: dict[str, Any]) -> None:
            nonlocal maint_prev, maint_on
            etype = str(ev.get("ev") or "")
            if etype == "phase":
                phase = str(ev.get("phase") or "")
                self.store.update_run(run_id, phase=phase)
                if stack_arg:
                    if phase == "stopping" and not maint_on:
                        maint_prev = self._enter_maintenance(
                            str(target_host["id"]), "Restore of %s" % plan["name"]
                        )
                        maint_on = True
                    elif phase == "starting" and maint_on:
                        self._exit_maintenance(str(target_host["id"]), maint_prev)
                        maint_on = False
            elif etype == "progress":
                self.store.update_run(run_id, done=int(ev.get("done") or 0), total=int(ev.get("total") or 0))
            elif etype == "done":
                result_box.update(ev)

        plan_dir = self._plan_dir(place, str(plan["id"]))
        try:
            got = self._get_runner().relay(
                target_host,
                "restore",
                {
                    "password": key,
                    "copy": str(req.get("copy") or ""),
                    "include": list(req.get("include") or []),
                    "target": str(req.get("target") or "/"),
                    "in_place": in_place,
                    "stack": stack_arg,
                },
                place_host,
                plan_dir,
                on_event,
                lambda: self._should_stop(run_id),
                timeout=RUN_TIMEOUT,
            )
            done = dict(got or result_box)
        finally:
            if maint_on:
                self._exit_maintenance(str(target_host["id"]), maint_prev)

        end = self._now()
        files = int(done.get("files") or 0)
        total_bytes = int(done.get("bytes") or 0)
        secs = int(done.get("secs") or max(0, end - started))
        text = "Restored %d file%s (%s)." % (files, "" if files == 1 else "s", human_bytes(total_bytes))
        self.store.update_run(
            run_id,
            result="ok",
            ended=end,
            phase="",
            done=total_bytes,
            total=total_bytes,
            files=files,
            secs=secs,
            text=text,
        )
        self._emit_event("backup_restore", "%s: %s" % (plan["name"], text))

    # ------------------------------------------------------------ alerts
    def alert_conditions(self, now: int | None = None) -> dict[str, tuple[bool, str, str]]:
        now = self._now() if now is None else int(now)
        out: dict[str, tuple[bool, str, str]] = {}
        for plan in self.store.plans():
            pid = str(plan["id"])
            name = str(plan["name"])
            paused = bool(plan["paused"])
            last = self.store.last_run_for(pid, "backup")
            last_ok = int(plan["last_ok"] or 0)
            failed = bool(
                not paused
                and last
                and last["result"] == "failed"
                and int(last["retry"] or 0) == 1
                and last_ok <= int(last["ended"] or 0)
            )
            reason = self._scrub(str((last or {}).get("text") or plan["last_error"] or "Unknown error."))
            out["backup_failed:%s" % pid] = (
                failed,
                name,
                "%s failed: %s" % (name, reason) if failed else "%s succeeded again." % name,
            )
            late = self._is_late(plan, now)
            out["backup_late:%s" % pid] = (
                late,
                name,
                (
                    "%s has not had a good copy for too long." % name
                    if late
                    else "%s has a recent good copy again." % name
                ),
            )
            bad_check = bool(not paused and plan["checked"] and not plan["check_ok"])
            out["backup_check:%s" % pid] = (
                bad_check,
                name,
                (
                    "The check for %s failed: %s" % (name, self._scrub(str(plan["last_error"] or "")))
                    if bad_check
                    else "The check for %s passed again." % name
                ),
            )
        return out

    def _clear_plan_alerts(self, plan_id: str) -> None:
        path = self.config.alerts_state_file
        with contextlib.suppress(Exception), alertmod.locked(path):
            state = alertmod.load_state(path)
            conds = state.get("conditions") or {}
            removed = False
            for prefix in ("backup_failed:", "backup_late:", "backup_check:"):
                if (prefix + plan_id) in conds:
                    conds.pop(prefix + plan_id, None)
                    removed = True
            if removed:
                state["conditions"] = conds
                alertmod.save_json(path, state)

    def evaluate_alerts(self, now: int | None = None) -> list[dict[str, Any]]:
        now = self._now() if now is None else int(now)
        try:
            aset = alertmod.load_settings(self.config.alerts_file)
        except Exception as e:  # noqa: BLE001 - never crash the job for alert settings
            log.warning("could not load alert settings: %s", e)
            return []
        ev = aset.get("events") or {}
        raw = self.alert_conditions(now)
        conditions = {k: v for k, v in raw.items() if ev.get(k.split(":")[0], True)}
        path = self.config.alerts_state_file
        with alertmod.locked(path):
            state = alertmod.load_state(path)
            messages, new_cond = alertmod.evaluate(
                conditions,
                state.get("conditions") or {},
                now,
                cooldown=int(aset.get("cooldown_secs") or alertmod.DEFAULT_COOLDOWN),
                server_name=self.config.server_name,
                caps=False,
            )
            state["conditions"] = new_cond
            alertmod.queue_messages(state, "backups", messages)
            alertmod.save_json(path, state)
        if not messages:
            return []
        return alertmod.send_queued(
            path, "backups", lambda msg: list(alertmod.send_to_destinations(aset, msg)), now
        )
