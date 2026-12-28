"""Storage for service checks (the Services and Apps pages).

The schema lives in opsdesk/history.py next to the other history tables. Kept per check: its definition,
the latest result, every answer of the last day, counts per hour for 90 days, and each outage.
"""

import contextlib
import sqlite3
import threading

from opsdesk.db import migrate
from opsdesk.formatting import now as clock_time
from opsdesk.history import SERVICE_MIGRATIONS, connect

SLOW_MS = 1000  # a check that answers, but takes this long, is shown as slow
BEAT_SECS = 86400
HOURLY_RETENTION_SECS = 90 * 86400
OUTAGE_RETENTION_SECS = 365 * 86400
FIELDS = (
    "name", "target", "port", "kind", "expected", "external", "path", "text", "insecure", "record", "server",
    "answer", "link", "section", "icon",
)  # fmt: skip
FLAGS = ("external", "insecure", "paused")


def _check_row(row):
    out = dict(row)
    for k in FLAGS:
        out[k] = bool(out.get(k))
    return out


class ServiceCheckStore:
    def __init__(self, path):
        self.path = str(path)
        self._lock = threading.RLock()
        self.db = connect(self.path)
        self.db.row_factory = sqlite3.Row
        with self._lock, self.db:
            migrate(self.db, "services", SERVICE_MIGRATIONS)

    def close(self):
        db = getattr(self, "db", None)
        if db is not None:
            with contextlib.suppress(Exception):
                db.close()
            self.db = None

    def __del__(self):
        self.close()

    def _rows(self, sql, args=()):
        with self._lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    # ---------------------------------------------------------- checks
    def save(self, check):
        """Add a check, or change one that exists (its history stays)."""
        values = [int(check[k]) if k in FLAGS else check[k] for k in FIELDS]
        with self._lock, self.db:
            if self.get(check["id"]):
                sets = ", ".join("%s=?" % k for k in FIELDS)
                self.db.execute("UPDATE service_checks SET %s WHERE id=?" % sets, (*values, check["id"]))  # noqa: S608
            else:
                self.db.execute(
                    "INSERT INTO service_checks (id,created,%s) VALUES (?,?%s)"  # noqa: S608
                    % (",".join(FIELDS), ",?" * len(FIELDS)),
                    (check["id"], int(check["created"]), *values),
                )
        return self.get(check["id"])

    def list_checks(self):
        return [_check_row(r) for r in self._rows("SELECT * FROM service_checks ORDER BY created, name, id")]

    def get(self, service_id):
        rows = self._rows("SELECT * FROM service_checks WHERE id=?", (service_id,))
        return _check_row(rows[0]) if rows else None

    def set_paused(self, service_id, paused, now=None):
        with self._lock, self.db:
            self.db.execute("UPDATE service_checks SET paused=? WHERE id=?", (int(paused), service_id))
            if paused:
                self._end_outage(service_id, clock_time(now))

    def set_external(self, service_id, external):
        with self._lock, self.db:
            self.db.execute("UPDATE service_checks SET external=? WHERE id=?", (int(external), service_id))

    def remove(self, service_id):
        with self._lock, self.db:
            self.db.execute("DELETE FROM service_checks WHERE id=?", (service_id,))
            for table in ("service_latest", "service_hourly", "service_beats", "service_outages"):
                self.db.execute("DELETE FROM %s WHERE service_id=?" % table, (service_id,))  # noqa: S608

    # ---------------------------------------------------------- results
    def record_result(self, service_id, result, now=None):
        """Store one answer. Returns the latest row, with `began` or `ended` when an outage did just now."""
        now = clock_time(now)
        ok = bool(result.get("ok"))
        ms = max(0, int(result.get("ms") or 0))
        status = max(0, int(result.get("status") or 0))
        detail = str(result.get("detail") or "")[:300]
        state = "down" if not ok else ("slow" if ms >= SLOW_MS else "up")
        change = {}
        with self._lock, self.db:
            before = self.latest(service_id)
            # Only a certificate that was read tells its end: an outage does not forget it.
            cert_end = int(result.get("cert_end") or 0) or (before or {}).get("cert_end", 0) * (not ok)
            self.db.execute(
                "INSERT OR REPLACE INTO service_latest (service_id,ts,ok,state,ms,status,detail,cert_end) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (service_id, now, int(ok), state, ms, status, detail, cert_end),
            )
            self.db.execute(
                "INSERT OR REPLACE INTO service_beats (service_id,ts,state,ms) VALUES (?,?,?,?)",
                (service_id, now, state, ms),
            )
            self.db.execute(
                "INSERT INTO service_hourly (service_id,hour,up,slow,down,total,ms_sum,ms_max) "
                "VALUES (?,?,?,?,?,1,?,?) ON CONFLICT(service_id,hour) DO UPDATE SET "
                "up=up+excluded.up, slow=slow+excluded.slow, down=down+excluded.down, "
                "total=total+1, ms_sum=ms_sum+excluded.ms_sum, ms_max=MAX(ms_max, excluded.ms_max)",
                (service_id, now - now % 3600, *(int(state == k) for k in ("up", "slow", "down")), ms, ms),
            )
            if state == "down" and not self.open_outage(service_id):
                self.db.execute(
                    "INSERT INTO service_outages (service_id,started,detail) VALUES (?,?,?)",
                    (service_id, now, detail),
                )
                change = {"began": now}
            elif state != "down":
                gone = self._end_outage(service_id, now)
                change = {"ended": gone} if gone else {}
        return {**self.latest(service_id), **change}

    def prune(self, now=None):
        now = clock_time(now)
        with self._lock, self.db:
            self.db.execute("DELETE FROM service_beats WHERE ts < ?", (now - BEAT_SECS,))
            self.db.execute("DELETE FROM service_hourly WHERE hour < ?", (now - HOURLY_RETENTION_SECS,))
            self.db.execute(
                "DELETE FROM service_outages WHERE ended > 0 AND ended < ?", (now - OUTAGE_RETENTION_SECS,)
            )

    def open_outage(self, service_id):
        rows = self._rows(
            "SELECT * FROM service_outages WHERE service_id=? AND ended=0 ORDER BY id DESC LIMIT 1",
            (service_id,),
        )
        return rows[0] if rows else None

    def _end_outage(self, service_id, now):
        """Close the open outage; returns how long it lasted (0 when there was none)."""
        gone = self.open_outage(service_id)
        if not gone:
            return 0
        self.db.execute(
            "UPDATE service_outages SET ended=? WHERE service_id=? AND ended=0", (now, service_id)
        )
        return max(1, now - gone["started"])

    def outages(self, service_id, limit=50):
        return self._rows(
            "SELECT started,ended,detail FROM service_outages WHERE service_id=? "
            "ORDER BY started DESC LIMIT ?",
            (service_id, limit),
        )

    def latest(self, service_id):
        return self.latest_all(service_id).get(service_id)

    def latest_all(self, service_id=""):
        rows = self._rows("SELECT * FROM service_latest WHERE ? IN ('', service_id)", (service_id,))
        return {r["service_id"]: {**r, "ok": bool(r["ok"])} for r in rows}

    def seed_hourly(self, service_id, hour, up=0, slow=0, down=0, ms_sum=0.0, ms_max=0):
        """Store one hour's counts directly (demo seeding only)."""
        hour = int(hour) - (int(hour) % 3600)
        with self._lock, self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO service_hourly "
                "(service_id,hour,up,slow,down,total,ms_sum,ms_max) VALUES (?,?,?,?,?,?,?,?)",
                (service_id, hour, up, slow, down, up + slow + down, float(ms_sum), int(ms_max)),
            )

    # ---------------------------------------------------------- history
    def hours_all(self, now=None, hours=24):
        """{check: "uuspd-…"}: one letter per hour, oldest first. u answered all hour, s slowly, p was away
        for part of it, d for most of it, - nothing measured."""
        start = clock_time(now) // 3600 * 3600 - (hours - 1) * 3600
        out: dict[str, list[str]] = {}
        for r in self._rows("SELECT * FROM service_hourly WHERE hour>=?", (start,)):
            i = (r["hour"] - start) // 3600
            if 0 <= i < hours and r["total"]:
                word = "d" if r["down"] * 2 > r["total"] else "p" if r["down"] else "s" if r["slow"] else "u"
                out.setdefault(r["service_id"], ["-"] * hours)[i] = word
        return {k: "".join(v) for k, v in out.items()}

    def days(self, service_id, now=None, days=90):
        """[[day start, percent answered or None], …], oldest first."""
        today = clock_time(now) // 86400 * 86400
        got = {
            r["day"]: r["pct"]
            for r in self._rows(
                "SELECT hour/86400*86400 AS day, ROUND(100.0*SUM(up+slow)/SUM(total),2) AS pct "
                "FROM service_hourly WHERE service_id=? AND hour>=? GROUP BY day",
                (service_id, today - (days - 1) * 86400),
            )
        }
        return [[d, got.get(d)] for d in range(today - (days - 1) * 86400, today + 1, 86400)]

    def beats(self, service_id, now=None):
        return self._rows(
            "SELECT ts,state,ms FROM service_beats WHERE service_id=? AND ts>? ORDER BY ts",
            (service_id, clock_time(now) - BEAT_SECS),
        )

    def uptime_one(self, service_id, now=None, hours=24):
        """Percent of checks for one service in the last `hours` that answered (slow counts)."""
        start = clock_time(now) // 3600 * 3600 - (hours - 1) * 3600
        rows = self._rows(
            "SELECT ROUND(100.0*SUM(up+slow)/SUM(total),2) AS pct FROM service_hourly "
            "WHERE service_id=? AND hour>=?",
            (service_id, start),
        )
        return rows[0]["pct"] if rows else None

    def uptime_all(self, now=None, hours=24):
        """{check: percent of the checks in the last `hours` that got an answer} (slow counts)."""
        start = clock_time(now) // 3600 * 3600 - (hours - 1) * 3600
        return {
            r["service_id"]: r["pct"]
            for r in self._rows(
                "SELECT service_id, ROUND(100.0*SUM(up+slow)/SUM(total),2) AS pct FROM service_hourly "
                "WHERE hour>=? GROUP BY service_id",
                (start,),
            )
        }
