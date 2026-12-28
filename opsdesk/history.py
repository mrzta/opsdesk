"""Activity history for OpsDesk VPN: one-minute samples, hourly/daily roll-ups,
and the event timeline.

Stored in SQLite (default /var/lib/opsdesk-vpn/history.db, owned by the app
user). A collector (see `app.py collect-history`, run every minute by
docker/jobs.sh runs `app.py collect-history`) feeds it one `wg show dump` snapshot at a time.

Counter resets: WireGuard counters restart at zero when the interface comes
up (restart/reboot). A drop therefore counts as a reset: the traffic delta
for that sample is the counter itself, never negative.

Retention: raw samples 7 days, hourly roll-ups 90 days, daily roll-ups and
events 2 years, pruned on every collect. Roll-ups are accumulated at insert time,
so pruning raw samples never loses their traffic.
"""

import contextlib
import hashlib
import json
import logging
import random
import sqlite3
import threading
import time
from typing import Any

from opsdesk.db import migrate
from opsdesk.logging_setup import warn_once

log = logging.getLogger(__name__)

RAW_SECS = 7 * 86400
HOURLY_SECS = 90 * 86400
DAILY_SECS = 730 * 86400
EVENT_PRUNE_BATCH = 2000  # rows per small delete: the first run on a big file keeps its locks short
EVENT_PRUNE_MAX = 20000  # rows caught up per collect

SCHEMA = """
CREATE TABLE IF NOT EXISTS samples (
  ts INTEGER NOT NULL, client TEXT NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL,
  handshake INTEGER NOT NULL, online INTEGER NOT NULL, PRIMARY KEY (ts, client));
CREATE TABLE IF NOT EXISTS iface_samples (ts INTEGER PRIMARY KEY, up INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS hourly (
  client TEXT NOT NULL, hour INTEGER NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL,
  PRIMARY KEY (client, hour));
CREATE TABLE IF NOT EXISTS daily (
  client TEXT NOT NULL, day INTEGER NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL,
  PRIMARY KEY (client, day));
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, type TEXT NOT NULL,
  client TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT);
CREATE INDEX IF NOT EXISTS idx_samples_client_ts ON samples (client, ts);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts);
"""

# The public addresses devices connected from, and when each was last used (the daily news on the Overview).
ADDRESS_SCHEMA = """
CREATE TABLE IF NOT EXISTS client_addresses (
  client TEXT NOT NULL, host TEXT NOT NULL, last INTEGER NOT NULL, PRIMARY KEY (client, host));
"""

# The traffic map (removed in 2.17) kept its tables in this file: dropped on first open.
LEGACY_TABLES = (
    "flow_minute",
    "flow_hourly",
    "flow_daily",
    "flow_batches",
    "dns_answers",
    "flow_names",
    "lan_seen",
    "lan_ptr",
)
DROP_LEGACY = "".join("DROP TABLE IF EXISTS %s;\n" % t for t in LEGACY_TABLES)


def hour_floor(ts):
    return ts - (ts % 3600)


def day_floor(ts):
    return ts - (ts % 86400)


def delta(prev, cur):
    """Traffic since the previous sample. A drop means the counters reset
    (interface restart): count from zero, never negative. First sight (prev
    is None) is a baseline: zero, so pre-existing counters are not a spike."""
    if prev is None:
        return 0
    return cur - prev if cur >= prev else cur


def connect(path):
    """Open the app's SQLite database for several writers (the web app and the
    minute collector): WAL so readers never block the writer, and a busy timeout so a
    write waits for another one instead of failing with "database is locked"."""
    db = sqlite3.connect(str(path), check_same_thread=False, timeout=10)
    db.execute("PRAGMA busy_timeout=10000")
    # e.g. a read-only or network filesystem: keep the default journal
    try:
        db.execute("PRAGMA journal_mode=WAL")
    except sqlite3.OperationalError as e:
        warn_once(
            log, str(path), "history db %s: WAL mode unavailable, using the default journal: %s", path, e
        )
    db.execute("PRAGMA synchronous=NORMAL")
    return db


HISTORY_V3_INDEXES = """
CREATE INDEX IF NOT EXISTS idx_hourly_hour ON hourly (hour);
CREATE INDEX IF NOT EXISTS idx_daily_day ON daily (day);
"""


class History:
    def __init__(self, path):
        self.path = str(path)
        self._lock = threading.RLock()
        self.db = connect(self.path)
        self.db.row_factory = sqlite3.Row
        with self._lock, self.db:
            migrate(
                self.db,
                "history",
                ((1, SCHEMA + DROP_LEGACY), (2, ADDRESS_SCHEMA), (3, HISTORY_V3_INDEXES)),
            )

    def close(self):
        db = getattr(self, "db", None)
        if db is not None:
            with contextlib.suppress(Exception):
                db.close()
            self.db = None

    def __del__(self):
        self.close()

    # ---------------------------------------------------------- kv state
    def _kv_get(self, key):
        row = self.db.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None

    def _kv_set(self, key, value):
        self.db.execute(
            "INSERT INTO kv VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value)
        )

    def prev_state(self):
        raw = self._kv_get("clients")
        return json.loads(raw) if raw else None

    # ---------------------------------------------------------- events
    def add_event(self, ts, etype, client=None, detail=""):
        with self._lock, self.db:
            self.db.execute(
                "INSERT INTO events (ts, type, client, detail) VALUES (?,?,?,?)",
                (int(ts), etype, client, detail),
            )

    def events(self, client=None, etype=None, limit=100):
        q, args = "SELECT id, ts, type, client, detail FROM events WHERE 1=1", []
        if client:
            q += " AND client=?"
            args.append(client)
        if etype:
            q += " AND type=?"
            args.append(etype)
        q += " ORDER BY ts DESC, id DESC LIMIT ?"
        args.append(int(limit))
        with self._lock:
            return [dict(r) for r in self.db.execute(q, args).fetchall()]

    # ---------------------------------------------------------- collecting
    def collect(self, snap, now=None, since=None, online_secs=180):
        """Store one snapshot. `snap` is the helper's snapshot dict; `since`
        is the interface-up epoch from `status` (None when unknown). Returns
        the list of events emitted: {"type":..., "client":..., "detail":...}."""
        now = int(time.time() if now is None else now)
        peers = {p["pubkey"]: p for p in snap.get("peers", [])}
        iface_up = bool((snap.get("interface") or {}).get("up"))
        emitted = []
        with self._lock, self.db:
            prev_clients = self.prev_state()  # {name: {online, enabled}}
            prev_up_raw = self._kv_get("iface_up")
            prev_since_raw = self._kv_get("iface_since")

            def emit(etype, client=None, detail=""):
                self.db.execute(
                    "INSERT INTO events (ts, type, client, detail) VALUES (?,?,?,?)",
                    (now, etype, client, detail),
                )
                emitted.append({"ts": now, "type": etype, "client": client, "detail": detail})

            # Interface transitions and restarts.
            if prev_up_raw is not None:
                if prev_up_raw == "1" and not iface_up:
                    emit("tunnel_down", None, "WireGuard interface went down")
                elif prev_up_raw == "0" and iface_up:
                    emit("tunnel_up", None, "WireGuard interface came back up")
            if since is not None and prev_since_raw is not None and int(prev_since_raw) != int(since):
                emit("server_restarted", None, "WireGuard restarted (up since %d)" % int(since))

            current = {}
            for c in snap.get("clients", []):
                name, p = c["name"], peers.get(c["pubkey"])
                hs = int(p["handshake"]) if p else 0
                rx = int(p["rx"]) if p else 0
                tx = int(p["tx"]) if p else 0
                online = bool(c.get("enabled") and p and hs and now - hs < online_secs)
                current[name] = {"online": online, "enabled": bool(c.get("enabled"))}
                prev_rx = self._kv_get("rx:%s" % name)
                prev_tx = self._kv_get("tx:%s" % name)
                drx = delta(int(prev_rx) if prev_rx is not None else None, rx)
                dtx = delta(int(prev_tx) if prev_tx is not None else None, tx)
                self._kv_set("rx:%s" % name, str(rx))
                self._kv_set("tx:%s" % name, str(tx))
                self.db.execute(
                    "INSERT OR REPLACE INTO samples VALUES (?,?,?,?,?,?)",
                    (now, name, rx, tx, hs, int(online)),
                )
                if drx or dtx:
                    self.db.execute(
                        "INSERT INTO hourly VALUES (?,?,?,?) ON CONFLICT(client,hour) "
                        "DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx",
                        (name, hour_floor(now), drx, dtx),
                    )
                    self.db.execute(
                        "INSERT INTO daily VALUES (?,?,?,?) ON CONFLICT(client,day) "
                        "DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx",
                        (name, day_floor(now), drx, dtx),
                    )
                # Per-client transitions (skipped on the baseline sample).
                if prev_clients is not None:
                    prev = prev_clients.get(name)
                    if prev is None:
                        emit("client_added", name, "Client added")
                    else:
                        if prev["enabled"] != current[name]["enabled"]:
                            emit(
                                "client_enabled" if current[name]["enabled"] else "client_disabled",
                                name,
                                "Client %s" % ("enabled" if current[name]["enabled"] else "disabled"),
                            )
                        if prev["online"] and not online and current[name]["enabled"]:
                            emit(
                                "client_offline",
                                name,
                                "Client went offline (no handshake for %d s)" % online_secs,
                            )
                        elif not prev["online"] and online:
                            emit("client_online", name, "Client came online")
            if prev_clients is not None:
                for name in prev_clients:
                    if name not in current:
                        emit("client_removed", name, "Client removed")
            self.db.execute("INSERT OR REPLACE INTO iface_samples VALUES (?,?)", (now, int(iface_up)))
            self._kv_set("iface_up", "1" if iface_up else "0")
            if since is not None:
                self._kv_set("iface_since", str(int(since)))
            self._kv_set("clients", json.dumps(current))
            pruned = self._prune_locked(now)
        if pruned >= EVENT_PRUNE_BATCH:
            self._prune_events(now)
        return emitted

    def _prune_locked(self, now):
        self.db.execute("DELETE FROM samples WHERE ts < ?", (now - RAW_SECS,))
        self.db.execute("DELETE FROM iface_samples WHERE ts < ?", (now - RAW_SECS,))
        self.db.execute("DELETE FROM hourly WHERE hour < ?", (hour_floor(now - HOURLY_SECS),))
        self.db.execute("DELETE FROM daily WHERE day < ?", (day_floor(now - DAILY_SECS),))
        cur = self.db.execute(
            "DELETE FROM events WHERE id IN (SELECT id FROM events WHERE ts < ? ORDER BY ts, id LIMIT ?)",
            (now - DAILY_SECS, EVENT_PRUNE_BATCH),
        )
        return int(cur.rowcount or 0)

    def _prune_events(self, now):
        cutoff = now - DAILY_SECS
        left = EVENT_PRUNE_MAX - EVENT_PRUNE_BATCH
        while left > 0:
            batch = min(EVENT_PRUNE_BATCH, left)
            with self._lock, self.db:
                cur = self.db.execute(
                    "DELETE FROM events WHERE id IN "
                    "(SELECT id FROM events WHERE ts < ? ORDER BY ts, id LIMIT ?)",
                    (cutoff, batch),
                )
                gone = int(cur.rowcount or 0)
            if gone < batch:
                break
            left -= gone

    # ---------------------------------------------------------- where devices connect from

    def has_samples(self):
        with self._lock:
            row = self.db.execute("SELECT COUNT(*) AS n FROM samples").fetchone()
            return row["n"] > 0

    # ---------------------------------------------------------- queries

    def sessions(self, client, since, now=None):
        """Online sessions since `since`, newest first, each with its traffic delta."""
        now = int(time.time() if now is None else now)
        with self._lock:
            rows = self.db.execute(
                "SELECT ts, rx, tx, online FROM samples WHERE client=? AND ts>=? ORDER BY ts",
                (client, int(since)),
            ).fetchall()
        out, start, prev_ts, prev_rx, prev_tx = [], None, None, None, None
        drx = dtx = 0
        for r in rows:
            if start is not None and not r["online"]:
                end = prev_ts if prev_ts is not None else start
                out.append(
                    {
                        "start": start,
                        "end": end,
                        "ongoing": False,
                        "duration": max(0, end - start),
                        "rx": drx,
                        "tx": dtx,
                    }
                )
                start = None
            if start is None and r["online"]:
                start = r["ts"]
                drx = dtx = 0
            elif start is not None and r["online"] and prev_rx is not None:
                drx += delta(prev_rx, r["rx"])
                dtx += delta(prev_tx, r["tx"])
            prev_rx, prev_tx, prev_ts = r["rx"], r["tx"], r["ts"]
        if start is not None:
            end = max(start, prev_ts or start, now)
            out.append(
                {
                    "start": start,
                    "end": end,
                    "ongoing": True,
                    "duration": max(0, end - start),
                    "rx": drx,
                    "tx": dtx,
                }
            )
        return list(reversed(out))

    def online_starts(self, since):
        """{client: start of the current online run} from the raw samples."""
        with self._lock:
            rows = self.db.execute(
                "SELECT s.client AS client, MIN(s.ts) AS start FROM samples s "
                "LEFT JOIN (SELECT client, MAX(ts) AS off_ts FROM samples "
                "           WHERE ts>=? AND online=0 GROUP BY client) o ON o.client=s.client "
                "WHERE s.ts>=? AND s.online=1 AND (o.off_ts IS NULL OR s.ts > o.off_ts) "
                "GROUP BY s.client",
                (int(since), int(since)),
            ).fetchall()
        return {r["client"]: int(r["start"]) for r in rows}

    def event_rows(self, since, types=None):
        """[{ts, type, client}] from the event log since `since` (oldest first)."""
        q, args = "SELECT ts, type, client FROM events WHERE ts>=? AND client IS NOT NULL", [int(since)]
        if types:
            q += " AND type IN (%s)" % ",".join("?" for _ in types)
            args.extend(types)
        q += " ORDER BY ts, id"
        with self._lock:
            return [dict(r) for r in self.db.execute(q, args).fetchall()]

    # ---------------------------------------------------------- overview (2.1)

    def traffic_between(self, since, until, client=None):
        """{client: (rx, tx)} from hourly roll-ups in [since, until)."""
        q = "SELECT client, SUM(rx) AS rx, SUM(tx) AS tx FROM hourly WHERE hour>=? AND hour<?"
        args: list[Any] = [int(since), int(until)]
        if client:
            q += " AND client=?"
            args.append(client)
        q += " GROUP BY client"
        with self._lock:
            rows = self.db.execute(q, args).fetchall()
        return {r["client"]: (int(r["rx"] or 0), int(r["tx"] or 0)) for r in rows}

    def hourly_rows_between(self, since, until, client):
        """[{hour, rx, tx}] hourly roll-ups for one client in [since, until)."""
        with self._lock:
            rows = self.db.execute(
                "SELECT hour, rx, tx FROM hourly WHERE hour>=? AND hour<? AND client=? ORDER BY hour",
                (int(since), int(until), client),
            ).fetchall()
        return [{"hour": int(r["hour"]), "rx": int(r["rx"]), "tx": int(r["tx"])} for r in rows]

    def hourly_by_client(self, since):
        """{client: {hour: rx+tx}} from the hourly roll-up since `since`."""
        out: dict[str, dict[int, int]] = {}
        with self._lock:
            rows = self.db.execute(
                "SELECT client, hour, rx+tx AS b FROM hourly WHERE hour>=?", (int(since),)
            ).fetchall()
        for r in rows:
            out.setdefault(r["client"], {})[r["hour"]] = r["b"]
        return out

    def last_seen(self):
        """{client: newest handshake in the raw samples} (survives WireGuard restarts)."""
        with self._lock:
            rows = self.db.execute(
                "SELECT client, MAX(handshake) AS hs FROM samples GROUP BY client"
            ).fetchall()
        return {r["client"]: int(r["hs"] or 0) for r in rows}

    def last_offline(self, since):
        """{client: newest sample ts where the client was offline} since `since`."""
        with self._lock:
            rows = self.db.execute(
                "SELECT client, MAX(ts) AS ts FROM samples WHERE ts>=? AND online=0 GROUP BY client",
                (int(since),),
            ).fetchall()
        return {r["client"]: int(r["ts"] or 0) for r in rows}

    def recent_rates(self, since):
        """{client: (rx_per_s, tx_per_s)} from the oldest and newest raw sample since `since`.
        A counter that went down (WireGuard restart) gives no rate for that client."""
        with self._lock:
            rows = self.db.execute(
                "SELECT client, ts, rx, tx FROM samples WHERE ts>=? ORDER BY ts", (int(since),)
            ).fetchall()
        first: dict[str, Any] = {}
        last: dict[str, Any] = {}
        for r in rows:
            first.setdefault(r["client"], r)
            last[r["client"]] = r
        out = {}
        for c, a in first.items():
            b = last[c]
            dt = b["ts"] - a["ts"]
            if dt > 0 and b["rx"] >= a["rx"] and b["tx"] >= a["tx"]:
                out[c] = ((b["rx"] - a["rx"]) / dt, (b["tx"] - a["tx"]) / dt)
        return out

    # ---------------------------------------------------------- demo seed
    def seed_demo(self, names, now=None):
        """Believable synthetic history for the demo backend: 30 days of hourly
        traffic (roll-ups), 7 days of hourly raw samples, a few events."""
        now = int(time.time() if now is None else now)
        now_h = hour_floor(now)
        with self._lock, self.db:
            if self.has_samples():
                return
            for idx, name in enumerate(names):
                seed = int.from_bytes(hashlib.sha256(name.encode()).digest()[:4], "big")
                rng = random.Random(seed)  # noqa: S311 - deterministic demo data only
                base_rx = rng.randint(50_000, 2_000_000)
                cum_rx, cum_tx = rng.randint(0, 10**8), rng.randint(0, 10**8)
                prev_day = None
                for back_h in range(30 * 24, -1, -1):
                    ts = now_h - back_h * 3600
                    hour_of_day = time.localtime(ts).tm_hour
                    active = 7 <= hour_of_day <= 22 and rng.random() < 0.85
                    m_rx = (
                        int(base_rx * (1.6 if 7 <= hour_of_day <= 22 else 0.15) * rng.uniform(0.3, 1.4))
                        if active
                        else rng.randint(0, 5000)
                    )
                    m_tx = int(m_rx * rng.uniform(0.1, 0.35))
                    self.db.execute("INSERT OR REPLACE INTO hourly VALUES (?,?,?,?)", (name, ts, m_rx, m_tx))
                    d = day_floor(ts)
                    self.db.execute(
                        "INSERT INTO daily VALUES (?,?,?,?) ON CONFLICT(client,day) "
                        "DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx",
                        (name, d, m_rx, m_tx),
                    )
                    if back_h <= 7 * 24:  # raw samples for the last week (hourly in demo)
                        cum_rx += m_rx
                        cum_tx += m_tx
                        hs = ts - rng.randint(10, 115) if active else max(0, ts - 7200)
                        self.db.execute(
                            "INSERT OR REPLACE INTO samples VALUES (?,?,?,?,?,?)",
                            (ts, name, cum_rx, cum_tx, hs, int(active)),
                        )
                    if prev_day is not None and time.localtime(ts).tm_mday != prev_day and idx == 0:
                        self.add_event(
                            ts, "client_online" if active else "client_offline", name, "Demo history"
                        )
                    prev_day = time.localtime(ts).tm_mday
            for idx, name in enumerate(names):
                # A few believable disconnect/reconnect gaps for the quality column.
                pairs = 4 if idx == 1 else 2
                for j in range(pairs):
                    base = now - (j + 1) * 3 * 3600 - idx * 420
                    self.add_event(base, "client_offline", name, "Demo history")
                    self.add_event(base + 900 + j * 600, "client_online", name, "Demo history")
            for back_d, etype, detail in (
                (9, "tunnel_down", "Demo: interface went down"),
                (9, "tunnel_up", "Demo: interface came back up"),
                (2, "server_restarted", "Demo: WireGuard restarted"),
            ):
                self.add_event(now - back_d * 86400, etype, None, detail)
