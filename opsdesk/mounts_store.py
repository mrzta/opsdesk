"""Mounts records (docs/MOUNTS.md): the shares OpsDesk set up between managed hosts.

Table in history.db next to the patching tables. Records hold what apply wrote on
each end (source_meta/dest_meta) so Remove can undo exactly that.
"""

import contextlib
import json
import sqlite3
import threading
import time

from opsdesk.db import migrate
from opsdesk.history import connect

SCHEMA = """
CREATE TABLE IF NOT EXISTS mounts (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  source_host_id TEXT NOT NULL,
  source_path TEXT NOT NULL,
  dest_host_id TEXT NOT NULL,
  dest_path TEXT NOT NULL,
  protocol TEXT NOT NULL,
  access TEXT NOT NULL,
  owner_uid INTEGER,
  owner_gid INTEGER,
  owner_user TEXT NOT NULL DEFAULT '',
  permanent INTEGER NOT NULL DEFAULT 1,
  boot_only_vpn INTEGER NOT NULL DEFAULT 1,
  created INTEGER NOT NULL,
  updated INTEGER NOT NULL,
  state TEXT NOT NULL DEFAULT 'new',
  state_detail TEXT NOT NULL DEFAULT '',
  checked_at INTEGER NOT NULL DEFAULT 0,
  source_meta TEXT NOT NULL DEFAULT '{}',
  dest_meta TEXT NOT NULL DEFAULT '{}');
"""

FIELDS = (
    "id", "name", "source_host_id", "source_path", "dest_host_id", "dest_path", "protocol",
    "access", "owner_uid", "owner_gid", "owner_user", "permanent", "boot_only_vpn", "created",
    "updated", "state", "state_detail", "checked_at", "source_meta", "dest_meta",
)  # fmt: skip

JSON_FIELDS = ("source_meta", "dest_meta")


def _row(r):
    out = dict(r)
    for k in JSON_FIELDS:
        try:
            out[k] = json.loads(out.get(k) or "{}")
        except ValueError:
            out[k] = {}
    return out


class MountStore:
    def __init__(self, path):
        self.path = str(path)
        self._lock = threading.RLock()
        self.db = connect(self.path)
        self.db.row_factory = sqlite3.Row
        with self._lock, self.db:
            migrate(self.db, "mounts", ((1, SCHEMA),))

    def close(self):
        db = getattr(self, "db", None)
        if db is not None:
            with contextlib.suppress(Exception):
                db.close()
            self.db = None

    def __del__(self):
        self.close()

    def list(self):
        with self._lock:
            rows = self.db.execute("SELECT * FROM mounts ORDER BY created DESC").fetchall()
        return [_row(r) for r in rows]

    def get(self, mount_id):
        with self._lock:
            r = self.db.execute("SELECT * FROM mounts WHERE id=?", (str(mount_id),)).fetchone()
        return _row(r) if r else None

    def add(self, **fields):
        now = int(time.time())
        row = {k: fields.get(k) for k in FIELDS}
        row.setdefault("created", now)
        row["created"] = row.get("created") or now
        row["updated"] = now
        row["name"] = row.get("name") or ""
        row["owner_user"] = row.get("owner_user") or ""
        row["state"] = row.get("state") or "new"
        row["state_detail"] = row.get("state_detail") or ""
        row["checked_at"] = int(row.get("checked_at") or 0)
        row["permanent"] = 1 if row.get("permanent") else 0
        row["boot_only_vpn"] = 1 if row.get("boot_only_vpn") else 0
        for k in JSON_FIELDS:
            row[k] = json.dumps(row.get(k) or {})
        cols = list(FIELDS)
        with self._lock, self.db:
            self.db.execute(
                "INSERT INTO mounts (%s) VALUES (%s)" % (", ".join(cols), ",".join("?" * len(cols))),  # noqa: S608
                [row[k] for k in cols],
            )
        return self.get(row["id"])

    def update(self, mount_id, **fields):
        sets, args = [], []
        for k, v in fields.items():
            if k not in FIELDS or k in ("id", "created"):
                continue
            if k in JSON_FIELDS:
                v = json.dumps(v or {})
            if k in ("permanent", "boot_only_vpn"):
                v = 1 if v else 0
            sets.append(k + "=?")
            args.append(v)
        if not sets:
            return self.get(mount_id)
        sets.append("updated=?")
        args += [int(time.time()), str(mount_id)]
        with self._lock, self.db:
            self.db.execute("UPDATE mounts SET %s WHERE id=?" % ", ".join(sets), args)  # noqa: S608
        return self.get(mount_id)

    def delete(self, mount_id):
        with self._lock, self.db:
            self.db.execute("DELETE FROM mounts WHERE id=?", (str(mount_id),))
