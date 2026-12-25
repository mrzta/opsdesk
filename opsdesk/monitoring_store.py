"""Storage for live host monitoring (see docs/ARCHITECTURE.md).

The schema lives in opsdesk/history.py (MACHINE_SCHEMA) next to the traffic history:
per-minute samples (48 h), hourly aggregates (90 days) and the latest full payload
(processes, services, mounts) in one JSON row per host.
"""

import contextlib
import json
import os
import sqlite3
import threading

from opsdesk.db import migrate
from opsdesk.formatting import now as clock_time
from opsdesk.history import MONITORING_MIGRATIONS, connect

RAW_SECS = 48 * 3600
HOURLY_SECS = 90 * 86400
DEFAULT_RAW_HOURS = 48
DEFAULT_HOURLY_DAYS = 90

FLEET_RULES_KEY = "*"


class MonitoringStore:
    def __init__(self, path):
        self.path = str(path)
        self._lock = threading.RLock()
        self.db = connect(self.path)
        self.db.row_factory = sqlite3.Row
        with self._lock, self.db:
            migrate(self.db, "monitoring", MONITORING_MIGRATIONS)

    def close(self):
        db = getattr(self, "db", None)
        if db is not None:
            with contextlib.suppress(Exception):
                db.close()
            self.db = None

    def __del__(self):
        self.close()

    # ---------------------------------------------------------- writing
    def record(self, host_id, payload, ok=True, error="", now=None, fetch_secs=0.0):
        now = clock_time(now)
        fetch = round(float(fetch_secs or 0.0), 3)
        with self._lock, self.db:
            prev = self.db.execute("SELECT * FROM machine_latest WHERE host_id=?", (host_id,)).fetchone()
            if ok and payload:
                self.db.execute(
                    "INSERT INTO machine_latest "
                    "(host_id,ts,last_good_ts,down_since,fetch_secs,ok,error,payload) "
                    "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(host_id) DO UPDATE SET ts=excluded.ts, "
                    "last_good_ts=excluded.last_good_ts, down_since=0, "
                    "fetch_secs=excluded.fetch_secs, ok=1, error='', payload=excluded.payload",
                    (host_id, now, now, 0, fetch, 1, "", json.dumps(payload or {})),
                )
                cpu = float(payload.get("cpu") or 0)
                mem = float((payload.get("mem") or {}).get("pct") or 0)
                disk = float(((payload.get("disk") or {}).get("root") or {}).get("pct") or 0)
                load = payload.get("load") or {}
                loads = [float(load.get(k) or 0) for k in ("one", "five", "fifteen")]
                self.db.execute(
                    "INSERT OR REPLACE INTO machine_samples VALUES (?,?,?,?,?,?,?,?)",
                    (host_id, now, cpu, mem, disk, *loads),
                )
                hour = now - (now % 3600)
                row = self.db.execute(
                    "SELECT * FROM machine_hourly WHERE host_id=? AND hour=?", (host_id, hour)
                ).fetchone()
                if row is None:
                    self.db.execute(
                        "INSERT INTO machine_hourly VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            host_id,
                            hour,
                            cpu,
                            cpu,
                            mem,
                            mem,
                            disk,
                            disk,
                            loads[0],
                            loads[0],
                            loads[1],
                            loads[1],
                            loads[2],
                            loads[2],
                            1,
                        ),
                    )
                else:
                    n = int(row["n"])
                    same = {
                        "cpu": (cpu,),
                        "mem": (mem,),
                        "disk": (disk,),
                        "load1": (loads[0],),
                        "load5": (loads[1],),
                        "load15": (loads[2],),
                    }
                    new = {}
                    for key, (v,) in same.items():
                        new[key + "_avg"] = (row[key + "_avg"] * n + v) / (n + 1)
                        new[key + "_max"] = max(row[key + "_max"], v)
                    self.db.execute(
                        "UPDATE machine_hourly SET cpu_avg=?,cpu_max=?,mem_avg=?,mem_max=?,"
                        "disk_avg=?,disk_max=?,load1_avg=?,load1_max=?,load5_avg=?,load5_max=?,"
                        "load15_avg=?,load15_max=?,n=? WHERE host_id=? AND hour=?",
                        (
                            new["cpu_avg"],
                            new["cpu_max"],
                            new["mem_avg"],
                            new["mem_max"],
                            new["disk_avg"],
                            new["disk_max"],
                            new["load1_avg"],
                            new["load1_max"],
                            new["load5_avg"],
                            new["load5_max"],
                            new["load15_avg"],
                            new["load15_max"],
                            n + 1,
                            host_id,
                            hour,
                        ),
                    )
            else:
                last_good = int(prev["last_good_ts"]) if prev else 0
                if prev and not prev["ok"] and int(prev["down_since"] or 0):
                    down_since = int(prev["down_since"])
                else:
                    down_since = now
                old_payload = prev["payload"] if prev else "{}"
                self.db.execute(
                    "INSERT INTO machine_latest "
                    "(host_id,ts,last_good_ts,down_since,fetch_secs,ok,error,payload) "
                    "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(host_id) DO UPDATE SET ts=excluded.ts, "
                    "last_good_ts=excluded.last_good_ts, down_since=excluded.down_since, "
                    "fetch_secs=excluded.fetch_secs, ok=0, error=excluded.error, "
                    "payload=excluded.payload",
                    (host_id, now, last_good, down_since, fetch, 0, str(error)[:500], old_payload),
                )
            self._prune(now)
        return payload

    def retention(self):
        """Configured retention (hours of raw samples, days of hourly roll-ups)."""
        with self._lock:
            rows = self.db.execute("SELECT key, value FROM monitor_settings").fetchall()
        vals = {r["key"]: r["value"] for r in rows}
        try:
            raw_hours = max(1, min(168, int(vals.get("raw_hours") or DEFAULT_RAW_HOURS)))
        except ValueError:
            raw_hours = DEFAULT_RAW_HOURS
        try:
            hourly_days = max(1, min(365, int(vals.get("hourly_days") or DEFAULT_HOURLY_DAYS)))
        except ValueError:
            hourly_days = DEFAULT_HOURLY_DAYS
        return {
            "raw_hours": raw_hours,
            "hourly_days": hourly_days,
            "raw_secs": raw_hours * 3600,
            "hourly_secs": hourly_days * 86400,
        }

    def set_retention(self, raw_hours, hourly_days):
        raw_hours = max(1, min(168, int(raw_hours)))
        hourly_days = max(1, min(365, int(hourly_days)))
        with self._lock, self.db:
            for key, value in (("raw_hours", raw_hours), ("hourly_days", hourly_days)):
                self.db.execute(
                    "INSERT INTO monitor_settings (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (key, str(value)),
                )
        return self.retention()

    def _prune(self, now):
        ret = self.retention()
        deleted_samples = self.db.execute(
            "DELETE FROM machine_samples WHERE ts < ?", (now - ret["raw_secs"],)
        ).rowcount
        deleted_hourly = self.db.execute(
            "DELETE FROM machine_hourly WHERE hour < ?", (now - ret["hourly_secs"],)
        ).rowcount
        return {"samples": deleted_samples, "hourly": deleted_hourly}

    def prune_now(self, now=None):
        with self._lock, self.db:
            return self._prune(clock_time(now))

    def maintenance(self, host_id):
        with self._lock:
            row = self.db.execute(
                "SELECT host_id, until, reason FROM machine_maintenance WHERE host_id=?", (host_id,)
            ).fetchone()
        return dict(row) if row else None

    def set_maintenance(self, host_id, until, reason=""):
        with self._lock, self.db:
            if int(until) <= 0:
                self.db.execute("DELETE FROM machine_maintenance WHERE host_id=?", (host_id,))
            else:
                self.db.execute(
                    "INSERT INTO machine_maintenance (host_id, until, reason) VALUES (?,?,?) "
                    "ON CONFLICT(host_id) DO UPDATE SET until=excluded.until, reason=excluded.reason",
                    (host_id, int(until), str(reason or "")[:160]),
                )
        return self.maintenance(host_id)

    def storage_stats(self):
        with self._lock:

            def one(sql):
                row = self.db.execute(sql).fetchone()
                return int(row[0] or 0) if row else 0

            rows = {
                "samples": one("SELECT COUNT(*) FROM machine_samples"),
                "hourly": one("SELECT COUNT(*) FROM machine_hourly"),
                "hosts": one("SELECT COUNT(*) FROM machine_latest"),
                "oldest_sample": one("SELECT MIN(ts) FROM machine_samples"),
                "newest_sample": one("SELECT MAX(ts) FROM machine_samples"),
            }
            try:
                rows["events"] = one("SELECT COUNT(*) FROM events")
            except sqlite3.OperationalError:
                rows["events"] = 0  # history tables not opened in this database yet
        size = 0
        for suffix in ("", "-wal", "-shm"):
            with contextlib.suppress(OSError):
                size += os.path.getsize(self.path + suffix)
        rows["db_bytes"] = size
        rows["retention"] = self.retention()
        return rows

    # ---------------------------------------------------------- reading
    def latest(self, host_id):
        with self._lock:
            row = self.db.execute("SELECT * FROM machine_latest WHERE host_id=?", (host_id,)).fetchone()
        if not row:
            return None
        out = dict(row)
        try:
            out["payload"] = json.loads(out["payload"] or "{}")
        except ValueError:
            out["payload"] = {}
        return out

    def samples(self, host_id, since=None):
        with self._lock:
            if since is None:
                rows = self.db.execute(
                    "SELECT ts,cpu,mem,disk_root,load1,load5,load15 FROM machine_samples "
                    "WHERE host_id=? ORDER BY ts",
                    (host_id,),
                ).fetchall()
            else:
                rows = self.db.execute(
                    "SELECT ts,cpu,mem,disk_root,load1,load5,load15 FROM machine_samples "
                    "WHERE host_id=? AND ts>=? ORDER BY ts",
                    (host_id, int(since)),
                ).fetchall()
        return [dict(r) for r in rows]

    def disk_trend(self, host_id, since):
        """[(hour, average percent used of /)], oldest first."""
        with self._lock:
            q = "SELECT hour, disk_avg FROM machine_hourly WHERE host_id=? AND hour>=? ORDER BY hour"
            return [(int(r[0]), float(r[1])) for r in self.db.execute(q, (host_id, int(since))).fetchall()]

    def series(self, host_id, range_key, now=None):
        now = clock_time(now)
        if range_key == "1h":
            rows = self.samples(host_id, now - 3600)
            return [
                {
                    "ts": r["ts"],
                    "cpu": r["cpu"],
                    "mem": r["mem"],
                    "disk": r["disk_root"],
                    "load": r["load1"],
                }
                for r in rows
            ]
        if range_key == "24h":
            with self._lock:
                rows = self.db.execute(
                    "SELECT (ts/300)*300 AS bucket, AVG(cpu) cpu, AVG(mem) mem, "
                    "AVG(disk_root) disk, AVG(load1) load "
                    "FROM machine_samples WHERE host_id=? AND ts>=? GROUP BY bucket ORDER BY bucket",
                    (host_id, now - 86400),
                ).fetchall()
            return [
                {
                    "ts": r["bucket"],
                    "cpu": r["cpu"],
                    "mem": r["mem"],
                    "disk": r["disk"],
                    "load": r["load"],
                }
                for r in rows
            ]
        with self._lock:
            rows = self.db.execute(
                "SELECT hour AS ts,cpu_avg cpu,mem_avg mem,disk_avg disk,load1_avg load "
                "FROM machine_hourly WHERE host_id=? AND hour>=? ORDER BY hour",
                (host_id, now - 7 * 86400),
            ).fetchall()
        return [dict(r) for r in rows]

    # ---------------------------------------------------------- rules / alerts
    def rules(self, host_id):
        with self._lock:
            row = self.db.execute("SELECT body FROM machine_rules WHERE host_id=?", (host_id,)).fetchone()
        if not row:
            return {}
        try:
            value = json.loads(row["body"] or "{}")
        except ValueError:
            return {}
        return value if isinstance(value, dict) else {}

    def save_rules(self, host_id, body, now=None):
        with self._lock, self.db:
            self.db.execute(
                "INSERT INTO machine_rules VALUES (?,?,?) ON CONFLICT(host_id) DO UPDATE SET "
                "body=excluded.body, updated=excluded.updated",
                (host_id, json.dumps(body), clock_time(now)),
            )

    def alert_state(self, host_id):
        with self._lock:
            rows = self.db.execute(
                "SELECT key,active,acked,acked_by,opened_at,last_sent,snoozed,text "
                "FROM machine_alert_state WHERE host_id=?",
                (host_id,),
            ).fetchall()
        return {r["key"]: dict(r) for r in rows}

    def set_alert(self, host_id, key, active, **fields):
        """fields: acked, acked_by, opened_at, last_sent, snoozed, text; what is left out stays."""
        row = {"active": int(active), **{k: int(v) if k == "acked" else v for k, v in fields.items()}}
        with self._lock, self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO machine_alert_state (host_id, key) VALUES (?,?)", (host_id, key)
            )
            self.db.execute(
                "UPDATE machine_alert_state SET %s WHERE host_id=? AND key=?"  # noqa: S608 - our own names
                % ", ".join("%s=?" % k for k in row),
                (*row.values(), host_id, key),
            )
