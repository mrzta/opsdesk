"""Patching storage: hosts, policies, snapshots and runs in history.db.

New tables (created lazily, like history.py's), 90-day retention pruned by the
collector. The DB is the source of truth for policies; the files a policy
renders into on a host are written by the helper from this state.
See docs/PATCHING.md §5.
"""

import contextlib
import json
import sqlite3
import threading
import uuid

from opsdesk.db import ensure_column, migrate
from opsdesk.formatting import now as clock_time

RETENTION_SECS = 90 * 86400

SCHEMA = """
CREATE TABLE IF NOT EXISTS patch_hosts (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL,
  address TEXT NOT NULL DEFAULT '', ssh_user TEXT NOT NULL DEFAULT 'root',
  host_key_sha256 TEXT NOT NULL DEFAULT '', host_key_type TEXT NOT NULL DEFAULT '',
  remote_script_sha256 TEXT NOT NULL DEFAULT '', remote_script_version TEXT NOT NULL DEFAULT '',
  policy_id TEXT NOT NULL DEFAULT '', supported INTEGER NOT NULL DEFAULT 1,
  unsupported_reason TEXT NOT NULL DEFAULT '', detached INTEGER NOT NULL DEFAULT 0,
  transport TEXT NOT NULL DEFAULT 'agent',
  ssh_port INTEGER NOT NULL DEFAULT 22,
  created INTEGER NOT NULL, updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS patch_policies (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, is_default INTEGER NOT NULL DEFAULT 0,
  body TEXT NOT NULL, updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS patch_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT, host_id TEXT NOT NULL, ts INTEGER NOT NULL,
  ok INTEGER NOT NULL, error TEXT NOT NULL DEFAULT '', payload TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS patch_discovered (
  ip TEXT PRIMARY KEY, client_name TEXT NOT NULL DEFAULT '', ssh_ok INTEGER NOT NULL DEFAULT 0,
  fingerprint TEXT NOT NULL DEFAULT '', key_type TEXT NOT NULL DEFAULT '', checked_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS patch_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, host_id TEXT NOT NULL, ts INTEGER NOT NULL,
  finished INTEGER, kind TEXT NOT NULL, action TEXT NOT NULL, result TEXT NOT NULL,
  duration_secs INTEGER, summary TEXT NOT NULL DEFAULT '',
  dryrun_sha256 TEXT NOT NULL DEFAULT '', checks TEXT NOT NULL DEFAULT '{}',
  log_excerpt TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_patch_snap_host_ts ON patch_snapshots (host_id, ts);
CREATE INDEX IF NOT EXISTS idx_patch_runs_host_ts ON patch_runs (host_id, ts);
"""

# Proxmox (docs/PATCHING.md §10): the guests a Proxmox host reported, which enrolled host
# each guest is, and the snapshots OpsDesk took before patching.
SCHEMA_PC = """
CREATE TABLE IF NOT EXISTS patch_pc_updates (
  host_id TEXT PRIMARY KEY, updated INTEGER NOT NULL, record TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS patch_package_seen (
  host_id TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL DEFAULT '',
  first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL, PRIMARY KEY (host_id, name, version));
CREATE INDEX IF NOT EXISTS idx_patch_seen_host ON patch_package_seen (host_id, last_ts);
"""

SCHEMA_PVE = """
CREATE TABLE IF NOT EXISTS patch_pve_inventory (
  host_id TEXT PRIMARY KEY, ts INTEGER NOT NULL, payload TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS patch_guest_links (
  host_id TEXT PRIMARY KEY, pve_host_id TEXT NOT NULL, node TEXT NOT NULL, kind TEXT NOT NULL,
  vmid INTEGER NOT NULL, guest_name TEXT NOT NULL DEFAULT '', how TEXT NOT NULL DEFAULT '',
  confirmed INTEGER NOT NULL DEFAULT 0, snapshot_on INTEGER NOT NULL DEFAULT 1,
  vmstate INTEGER NOT NULL DEFAULT 0, soak_days INTEGER NOT NULL DEFAULT 3,
  updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS patch_vm_snaps (
  id INTEGER PRIMARY KEY AUTOINCREMENT, host_id TEXT NOT NULL, pve_host_id TEXT NOT NULL,
  node TEXT NOT NULL, kind TEXT NOT NULL, vmid INTEGER NOT NULL, name TEXT NOT NULL,
  vmstate INTEGER NOT NULL DEFAULT 0, run_id INTEGER, created INTEGER NOT NULL,
  state TEXT NOT NULL, expires INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT '',
  updated INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_patch_vm_snaps_host ON patch_vm_snaps (host_id, created);
"""
SNAP_LIVE = ("kept", "held", "rolled_back")  # states whose snapshot still exists on Proxmox


def is_own_host(host):
    """Is this the machine OpsDesk runs on: its built-in "local" row, or that server added over SSH."""
    return bool(host) and (host.get("id") == "local" or bool(host.get("own")))


class PatchStore:
    def __init__(self, path):
        self.path = str(path)
        self.own_address = lambda: ""  # OpsDesk's own VPN address; bound by the service
        self._lock = threading.RLock()
        from opsdesk.history import connect

        self.db = connect(self.path)
        self.db.row_factory = sqlite3.Row

        def add_columns(db):
            ensure_column(db, "patch_hosts", "transport", "TEXT NOT NULL DEFAULT 'agent'")
            ensure_column(db, "patch_hosts", "ssh_port", "INTEGER NOT NULL DEFAULT 22")
            # '' = not decided yet, 'host' = keep its own (OpsDesk only reports), 'opsdesk' = adopted.
            ensure_column(db, "patch_hosts", "updates_owner", "TEXT NOT NULL DEFAULT ''")

        def add_freezes(db):
            # Freeze periods (§17): dates are the server's local calendar days, inclusive.
            db.execute(
                "CREATE TABLE IF NOT EXISTS patch_freezes (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "start TEXT NOT NULL, end TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', "
                "created INTEGER NOT NULL)"
            )
            # 1 while OpsDesk has paused this host's own automatic updates for a freeze.
            ensure_column(db, "patch_hosts", "frozen", "INTEGER NOT NULL DEFAULT 0")

        def add_pc_and_seen(db):
            db.executescript(SCHEMA_PC)
            # Existing history: first/last time each package version was listed in a good snapshot.
            db.execute(
                "INSERT OR IGNORE INTO patch_package_seen(host_id,name,version,first_ts,last_ts) "
                "SELECT host_id, CAST(json_extract(j.value,'$.name') AS TEXT), "
                "COALESCE(CAST(json_extract(j.value,'$.new') AS TEXT), ''), MIN(ts), MAX(ts) "
                "FROM patch_snapshots, json_each(patch_snapshots.payload,'$.pending.packages') AS j "
                "WHERE ok=1 AND json_valid(payload) "
                "AND json_extract(j.value,'$.name') IS NOT NULL "
                "GROUP BY 1, 2, 3"
            )

        def add_installed(db):
            # One current installed source-package list per host (never copied into every snapshot
            # row) plus the earlier version before the latest change, per source, with its time.
            db.execute(
                "CREATE TABLE IF NOT EXISTS patch_installed ("
                "host_id TEXT PRIMARY KEY, at INTEGER NOT NULL, status_mtime INTEGER NOT NULL DEFAULT 0, "
                "digest TEXT NOT NULL DEFAULT '', packages TEXT NOT NULL DEFAULT '[]', "
                "earlier TEXT NOT NULL DEFAULT '{}', updated INTEGER NOT NULL)"
            )

        with self._lock, self.db:
            migrate(
                self.db,
                "patching",
                (
                    (1, SCHEMA),
                    (2, add_columns),
                    (3, SCHEMA_PVE),
                    # Rollout wave for Update all: 'canary' goes first, then 'main' after a soak.
                    (4, lambda db: ensure_column(db, "patch_hosts", "wave", "TEXT NOT NULL DEFAULT 'main'")),
                    (5, add_freezes),
                    (6, add_pc_and_seen),
                    (7, add_installed),
                    (
                        8,
                        "CREATE INDEX IF NOT EXISTS idx_patch_snapshots_ts ON patch_snapshots (ts);\n"
                        "CREATE INDEX IF NOT EXISTS idx_patch_runs_ts ON patch_runs (ts);\n"
                        "CREATE INDEX IF NOT EXISTS idx_patch_package_seen_last_ts "
                        "ON patch_package_seen (last_ts);",
                    ),
                ),
            )

    def close(self):
        db = getattr(self, "db", None)
        if db is not None:
            with contextlib.suppress(Exception):
                db.close()
            self.db = None

    def __del__(self):
        self.close()

    # --------------------------------------------------------------- hosts
    def _mark_own(self, rows):
        """Flag the server enrolled at OpsDesk's own VPN address: it is the machine "local" stands for."""
        address = None
        for row in rows:
            if row.get("kind") == "remote" and row.get("transport") != "app":
                address = self.own_address() if address is None else address
                if address and row.get("address") == address:
                    row["own"] = True
        return rows

    def own_host(self):
        """OpsDesk's own server as enrolled over SSH, or None."""
        return next((h for h in self.hosts() if h.get("own")), None)

    def ensure_local(self, server_name, now=None):
        now = clock_time(now)
        with self._lock, self.db:
            row = self.db.execute("SELECT * FROM patch_hosts WHERE id='local'").fetchone()
            if row is None:
                pid = self._ensure_default_policy(now)
                self.db.execute(
                    "INSERT INTO patch_hosts (id,name,kind,policy_id,created,updated) "
                    "VALUES ('local',?,'local',?,?,?)",
                    (server_name or "This server", pid, now, now),
                )
                row = self.db.execute("SELECT * FROM patch_hosts WHERE id='local'").fetchone()
            return dict(row)

    def _ensure_default_policy(self, now):
        from opsdesk.helper import patch_default_policy

        row = self.db.execute("SELECT id FROM patch_policies WHERE is_default=1").fetchone()
        if row:
            return row["id"]
        pid = "p-default"
        self.db.execute(
            "INSERT INTO patch_policies (id,name,is_default,body,updated) VALUES (?,?,?,?,?)",
            (pid, "Default", 1, json.dumps(patch_default_policy()), now),
        )
        return pid

    def get_host(self, host_id):
        with self._lock:
            row = self.db.execute("SELECT * FROM patch_hosts WHERE id=?", (host_id,)).fetchone()
        return self._mark_own([dict(row)])[0] if row else None

    def hosts(self):
        """The managed machines. Once OpsDesk's own server is added, its "local" row is left out."""
        with self._lock:
            rows = self.db.execute(
                "SELECT * FROM patch_hosts WHERE detached=0 ORDER BY (id='local') DESC, name"
            ).fetchall()
        out = self._mark_own([dict(r) for r in rows])
        if any(h.get("own") for h in out):
            out = sorted((h for h in out if h["id"] != "local"), key=lambda h: (not h.get("own"), h["name"]))
        return out

    def add_remote_host(
        self,
        name,
        address,
        ssh_user,
        host_key_sha256,
        host_key_type,
        policy_id,
        now=None,
        transport="agent",
        ssh_port=22,
    ):
        now = clock_time(now)
        hid = "h-" + uuid.uuid4().hex[:12]
        with self._lock, self.db:
            self.db.execute(
                "INSERT INTO patch_hosts (id,name,kind,address,ssh_user,host_key_sha256,host_key_type,"
                "policy_id,transport,ssh_port,created,updated) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    hid,
                    name,
                    "remote",
                    address,
                    ssh_user or "root",
                    host_key_sha256,
                    host_key_type,
                    policy_id,
                    transport,
                    int(ssh_port or 22),
                    now,
                    now,
                ),
            )
        return self.get_host(hid)

    def add_app_host(self, name, address, policy_id="", now=None):
        """Create a Windows PC managed by the tray app (kind windows, transport app)."""
        now = clock_time(now)
        existing = self.app_host_by_address(address)
        if existing is not None:
            return existing
        hid = "h-" + uuid.uuid4().hex[:12]
        with self._lock, self.db:
            self.db.execute(
                "INSERT INTO patch_hosts (id,name,kind,address,ssh_user,policy_id,transport,created,updated) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (hid, name, "windows", address, "", policy_id or "", "app", now, now),
            )
        return self.get_host(hid)

    def app_host_by_address(self, address):
        with self._lock:
            row = self.db.execute(
                "SELECT * FROM patch_hosts WHERE address=? AND detached=0 AND transport='app'", (address,)
            ).fetchone()
        return dict(row) if row else None

    def rename_host(self, host_id, name, now=None):
        with self._lock, self.db:
            self.db.execute(
                "UPDATE patch_hosts SET name=?, updated=? WHERE id=?", (name, clock_time(now), host_id)
            )

    def update_host_enrolment(
        self, host_id, script_sha256, script_version, supported, unsupported_reason, now=None
    ):
        with self._lock, self.db:
            self.db.execute(
                "UPDATE patch_hosts SET remote_script_sha256=?, remote_script_version=?, supported=?, "
                "unsupported_reason=?, updated=? WHERE id=?",
                (
                    script_sha256,
                    script_version,
                    int(bool(supported)),
                    unsupported_reason or "",
                    clock_time(now),
                    host_id,
                ),
            )

    def set_updates_owner(self, host_id, owner, now=None):
        if owner not in ("", "host", "opsdesk"):
            raise ValueError("updates owner must be '', host or opsdesk")
        with self._lock, self.db:
            self.db.execute(
                "UPDATE patch_hosts SET updates_owner = ?, updated = ? WHERE id = ?",
                (owner, clock_time(now), host_id),
            )

    def set_host_wave(self, host_id, wave, now=None):
        with self._lock, self.db:
            self.db.execute(
                "UPDATE patch_hosts SET wave=?, updated=? WHERE id=?", (wave, clock_time(now), host_id)
            )

    def set_host_frozen(self, host_id, frozen, now=None):
        with self._lock, self.db:
            self.db.execute(
                "UPDATE patch_hosts SET frozen=?, updated=? WHERE id=?",
                (int(bool(frozen)), clock_time(now), host_id),
            )

    def freezes(self):
        with self._lock:
            return [
                dict(r) for r in self.db.execute("SELECT * FROM patch_freezes ORDER BY start, id").fetchall()
            ]

    def add_freeze(self, start, end, reason, now=None):
        with self._lock, self.db:
            cur = self.db.execute(
                "INSERT INTO patch_freezes (start,end,reason,created) VALUES (?,?,?,?)",
                (start, end, str(reason)[:200], clock_time(now)),
            )
            return cur.lastrowid

    def delete_freeze(self, freeze_id):
        with self._lock, self.db:
            return self.db.execute("DELETE FROM patch_freezes WHERE id=?", (int(freeze_id),)).rowcount

    def detach_host(self, host_id, now=None):
        with self._lock, self.db:
            self.db.execute(
                "UPDATE patch_hosts SET detached=1, updated=? WHERE id=?", (clock_time(now), host_id)
            )

    def set_host_policy(self, host_id, policy_id, now=None):
        with self._lock, self.db:
            self.db.execute(
                "UPDATE patch_hosts SET policy_id=?, updated=? WHERE id=?",
                (policy_id, clock_time(now), host_id),
            )

    # ------------------------------------------------------------ policies
    def get_policy(self, policy_id):
        with self._lock:
            row = self.db.execute("SELECT * FROM patch_policies WHERE id=?", (policy_id,)).fetchone()
        if not row:
            return None
        out = dict(row)
        out["body"] = json.loads(out["body"] or "{}")
        return out

    def default_policy(self):
        with self._lock:
            row = self.db.execute("SELECT id FROM patch_policies WHERE is_default=1").fetchone()
        return self.get_policy(row["id"]) if row else None

    def save_policy(self, policy, now=None, policy_id=None):
        """Store a validated policy body; returns its id (existing row updated in place)."""
        now = clock_time(now)
        pid = policy_id or ("p-" + uuid.uuid4().hex[:12])
        with self._lock, self.db:
            existing = self.db.execute("SELECT is_default FROM patch_policies WHERE id=?", (pid,)).fetchone()
            is_default = int(existing["is_default"]) if existing else 0
            self.db.execute(
                "INSERT INTO patch_policies (id,name,is_default,body,updated) VALUES (?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET name=excluded.name, body=excluded.body, "
                "updated=excluded.updated",
                (pid, str(policy.get("name") or "Default"), is_default, json.dumps(policy), now),
            )
        return pid

    def policies(self):
        with self._lock:
            rows = self.db.execute("SELECT id, name, is_default FROM patch_policies ORDER BY name").fetchall()
        return [dict(r) for r in rows]

    def host_policy(self, host):
        pol = self.get_policy(host.get("policy_id") or "") if host else None
        return pol or self.default_policy()

    # ---------------------------------------------------------- snapshots
    def record_snapshot(self, host_id, payload, ok=True, error="", now=None):
        now = clock_time(now)
        stored = payload if isinstance(payload, dict) else {}
        installed = None
        if "installed" in stored:
            stored = dict(stored)
            installed = stored.pop("installed")
        with self._lock, self.db:
            cur = self.db.execute(
                "INSERT INTO patch_snapshots (host_id,ts,ok,error,payload) VALUES (?,?,?,?,?)",
                (host_id, now, int(bool(ok)), str(error)[:500], json.dumps(stored)),
            )
            if ok:
                if isinstance(installed, dict):
                    self._save_installed_locked(host_id, installed, now)
                seen = []
                for pkg in (stored.get("pending") or {}).get("packages") or []:
                    if isinstance(pkg, dict) and isinstance(pkg.get("name"), str) and pkg["name"]:
                        seen.append((host_id, str(pkg["name"]), str(pkg.get("new") or ""), now, now))
                if seen:
                    self.db.executemany(
                        "INSERT INTO patch_package_seen(host_id,name,version,first_ts,last_ts) "
                        "VALUES (?,?,?,?,?) ON CONFLICT(host_id,name,version) DO UPDATE SET "
                        "first_ts=min(first_ts,excluded.first_ts), last_ts=max(last_ts,excluded.last_ts)",
                        seen,
                    )
            self._prune_locked(now)
            return cur.lastrowid

    def _installed_pairs(self, raw):
        out: dict[str, str] = {}
        if isinstance(raw, str):
            try:
                raw = json.loads(raw or "[]")
            except ValueError:
                raw = []
        if isinstance(raw, dict):
            raw = list(raw.items())
        for item in raw if isinstance(raw, list) else []:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                src, ver = str(item[0]).strip(), str(item[1]).strip()
            elif isinstance(item, dict):
                src = str(item.get("source") or item.get("name") or "").strip()
                ver = str(item.get("version") or "").strip()
            else:
                continue
            if src and ver:
                out[src] = ver
        return out

    def _save_installed_locked(self, host_id, installed, now):
        if not isinstance(installed, dict) or installed.get("error"):
            return
        row = self.db.execute("SELECT * FROM patch_installed WHERE host_id=?", (str(host_id),)).fetchone()
        old_pkgs = self._installed_pairs(row["packages"]) if row else {}
        old_at = int(row["at"] or 0) if row else 0
        old_earlier = {}
        if row:
            try:
                loaded = json.loads(row["earlier"] or "{}")
                if isinstance(loaded, dict):
                    old_earlier = loaded
            except ValueError:
                old_earlier = {}
        digest = str(installed.get("digest") or "")
        raw_pkgs = installed.get("packages")
        if raw_pkgs is None:
            if not row or not digest or digest != str(row["digest"] or ""):
                return
            # Same digest as stored: keep the list and when it was first stored.
            at_value = old_at
            new_map = old_pkgs
            earlier_out = old_earlier
        else:
            new_map = self._installed_pairs(raw_pkgs)
            at_value = int(installed.get("at") or now)
            earlier_out = {}
            for src, ver in new_map.items():
                if src in old_pkgs and old_pkgs[src] != ver:
                    earlier_out[src] = {"version": old_pkgs[src], "at": old_at}
                elif src in old_earlier and isinstance(old_earlier[src], dict):
                    earlier_out[src] = old_earlier[src]
        packages_json = json.dumps([[s, new_map[s]] for s in sorted(new_map)], separators=(",", ":"))
        self.db.execute(
            "INSERT INTO patch_installed(host_id,at,status_mtime,digest,packages,earlier,updated) "
            "VALUES (?,?,?,?,?,?,?) ON CONFLICT(host_id) DO UPDATE SET at=excluded.at, "
            "status_mtime=excluded.status_mtime, digest=excluded.digest, packages=excluded.packages, "
            "earlier=excluded.earlier, updated=excluded.updated",
            (
                str(host_id),
                int(at_value),
                int(installed.get("status_mtime") or 0),
                digest,
                packages_json,
                json.dumps(earlier_out, separators=(",", ":")),
                int(now),
            ),
        )

    def save_installed(self, host_id, installed, now=None):
        now = clock_time(now)
        with self._lock, self.db:
            self._save_installed_locked(host_id, installed, now)

    def installed_row(self, host_id):
        """The one stored installed-package list and earlier versions for a host."""
        with self._lock:
            row = self.db.execute("SELECT * FROM patch_installed WHERE host_id=?", (str(host_id),)).fetchone()
        if not row:
            return None
        try:
            packages = json.loads(row["packages"] or "[]")
        except ValueError:
            packages = []
        try:
            earlier = json.loads(row["earlier"] or "{}")
        except ValueError:
            earlier = {}
        return {
            "at": int(row["at"] or 0),
            "status_mtime": int(row["status_mtime"] or 0),
            "digest": str(row["digest"] or ""),
            "packages": packages if isinstance(packages, list) else [],
            "earlier": earlier if isinstance(earlier, dict) else {},
        }

    def latest_snapshot(self, host_id):
        with self._lock:
            row = self.db.execute(
                "SELECT * FROM patch_snapshots WHERE host_id=? ORDER BY ts DESC, id DESC LIMIT 1", (host_id,)
            ).fetchone()
        if not row:
            return None
        out = dict(row)
        out["payload"] = json.loads(out["payload"] or "{}")
        return out

    # ---------------------------------------------------------------- runs
    def record_run(
        self,
        host_id,
        kind,
        action,
        result,
        summary="",
        duration_secs=None,
        dryrun_sha256="",
        log_excerpt="",
        actor="",
        finished=None,
        now=None,
        checks="{}",
    ):
        now = clock_time(now)
        with self._lock, self.db:
            cur = self.db.execute(
                "INSERT INTO patch_runs (host_id,ts,finished,kind,action,result,duration_secs,summary,"
                "dryrun_sha256,checks,log_excerpt,actor) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    host_id,
                    now,
                    None if finished is False else (finished if finished is not None else now),
                    kind,
                    action,
                    result,
                    int(duration_secs) if duration_secs is not None else None,
                    str(summary)[:500],
                    dryrun_sha256,
                    checks if isinstance(checks, str) else json.dumps(checks),
                    str(log_excerpt or "")[:8000],
                    actor,
                ),
            )
            self._prune_locked(now)
            return cur.lastrowid

    def last_run(self, host_id, kind="os"):
        with self._lock:
            row = self.db.execute(
                "SELECT * FROM patch_runs WHERE host_id=? AND kind=? ORDER BY id DESC LIMIT 1",
                (host_id, kind),
            ).fetchone()
        return dict(row) if row else None

    # ---------------------------------------------------------------- proxmox
    def save_inventory(self, host_id, payload, now=None):
        with self._lock, self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO patch_pve_inventory (host_id,ts,payload) VALUES (?,?,?)",
                (host_id, clock_time(now), json.dumps(payload or {})),
            )

    def inventories(self):
        with self._lock:
            rows = self.db.execute("SELECT * FROM patch_pve_inventory").fetchall()
        return {r["host_id"]: {"ts": r["ts"], **json.loads(r["payload"] or "{}")} for r in rows}

    def drop_inventory(self, host_id):
        with self._lock, self.db:
            self.db.execute("DELETE FROM patch_pve_inventory WHERE host_id=?", (host_id,))

    def guest_link(self, host_id):
        with self._lock:
            row = self.db.execute("SELECT * FROM patch_guest_links WHERE host_id=?", (host_id,)).fetchone()
        return dict(row) if row else None

    def guest_links(self):
        with self._lock:
            return [dict(r) for r in self.db.execute("SELECT * FROM patch_guest_links").fetchall()]

    def save_guest_link(self, host_id, pve_host_id, node, kind, vmid, guest_name, how, confirmed, now=None):
        """Insert or move a link; the admin's snapshot settings survive a re-match."""
        with self._lock, self.db:
            self.db.execute(
                "INSERT INTO patch_guest_links "
                "(host_id,pve_host_id,node,kind,vmid,guest_name,how,confirmed,updated) "
                "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(host_id) DO UPDATE SET "
                "pve_host_id=excluded.pve_host_id, "
                "node=excluded.node, kind=excluded.kind, vmid=excluded.vmid, guest_name=excluded.guest_name, "
                "how=excluded.how, confirmed=excluded.confirmed, updated=excluded.updated",
                (
                    host_id,
                    pve_host_id,
                    node,
                    kind,
                    int(vmid),
                    guest_name,
                    how,
                    int(bool(confirmed)),
                    clock_time(now),
                ),
            )

    def set_link_options(self, host_id, snapshot_on, vmstate, soak_days, now=None):
        with self._lock, self.db:
            self.db.execute(
                "UPDATE patch_guest_links SET snapshot_on=?, vmstate=?, soak_days=?, updated=? "
                "WHERE host_id=?",
                (int(bool(snapshot_on)), int(bool(vmstate)), int(soak_days), clock_time(now), host_id),
            )

    def drop_guest_link(self, host_id):
        with self._lock, self.db:
            self.db.execute("DELETE FROM patch_guest_links WHERE host_id=?", (host_id,))

    def add_vm_snap(self, link, name, vmstate, run_id, state, now=None):
        now = clock_time(now)
        with self._lock, self.db:
            cur = self.db.execute(
                "INSERT INTO patch_vm_snaps (host_id,pve_host_id,node,kind,vmid,name,vmstate,run_id,"
                "created,state,updated) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    link["host_id"],
                    link["pve_host_id"],
                    link["node"],
                    link["kind"],
                    int(link["vmid"]),
                    name,
                    int(bool(vmstate)),
                    run_id,
                    now,
                    state,
                    now,
                ),
            )
            return cur.lastrowid

    def set_vm_snap(self, snap_id, state, expires=None, detail=None, now=None):
        sets, args = ["state=?", "updated=?"], [state, clock_time(now)]
        if expires is not None:
            sets.append("expires=?")
            args.append(int(expires))
        if detail is not None:
            sets.append("detail=?")
            args.append(str(detail)[:500])
        with self._lock, self.db:
            # Column names are fixed literals above; only values are bound.
            self.db.execute("UPDATE patch_vm_snaps SET %s WHERE id=?" % ", ".join(sets), (*args, snap_id))  # noqa: S608

    def vm_snap(self, snap_id):
        with self._lock:
            row = self.db.execute("SELECT * FROM patch_vm_snaps WHERE id=?", (snap_id,)).fetchone()
        return dict(row) if row else None

    def vm_snaps(self, host_id=None, live_only=False, limit=50):
        q, args = "SELECT * FROM patch_vm_snaps WHERE 1=1", []
        if host_id is not None:
            q += " AND host_id=?"
            args.append(host_id)
        if live_only:
            q += " AND state IN (%s)" % ",".join("?" * len(SNAP_LIVE))
            args.extend(SNAP_LIVE)
        q += " ORDER BY created DESC, id DESC LIMIT ?"
        args.append(int(limit))
        with self._lock:
            return [dict(r) for r in self.db.execute(q, args).fetchall()]

    def host_by_address(self, address):
        with self._lock:
            row = self.db.execute(
                "SELECT * FROM patch_hosts WHERE address=? AND detached=0", (address,)
            ).fetchone()
        return self._mark_own([dict(row)])[0] if row else None

    def update_run(
        self,
        run_id,
        result,
        finished=None,
        duration_secs=None,
        summary=None,
        checks=None,
        now=None,
        log_excerpt=None,
    ):
        now = clock_time(now)
        sets = ["result=?"]
        args = [result]
        if finished is not None:
            sets.append("finished=?")
            args.append(int(finished))
        if duration_secs is not None:
            sets.append("duration_secs=?")
            args.append(int(duration_secs))
        if summary is not None:
            sets.append("summary=?")
            args.append(str(summary)[:500])
        if checks is not None:
            sets.append("checks=?")
            args.append(checks if isinstance(checks, str) else json.dumps(checks))
        if log_excerpt is not None:
            sets.append("log_excerpt=?")
            args.append(str(log_excerpt)[:8000])
        args.append(int(run_id))
        with self._lock, self.db:
            # SET fragments are fixed literals built above; values are parameterized.
            self.db.execute("UPDATE patch_runs SET %s WHERE id=?" % ", ".join(sets), args)  # noqa: S608

    def pending_reboots(self, host_id=None):
        q = "SELECT * FROM patch_runs WHERE result='pending_reboot'"
        args = []
        if host_id:
            q += " AND host_id=?"
            args.append(host_id)
        q += " ORDER BY ts"
        with self._lock:
            rows = self.db.execute(q, args).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["checks"] = json.loads(d.get("checks") or "{}")
            except ValueError:
                d["checks"] = {}
            out.append(d)
        return out

    def runs(self, host_id, limit=30):
        with self._lock:
            rows = self.db.execute(
                "SELECT * FROM patch_runs WHERE host_id=? ORDER BY ts DESC, id DESC LIMIT ?",
                (host_id, int(limit)),
            ).fetchall()
        return [dict(r) for r in rows]

    def record_discovered(self, rows, now=None):
        now = clock_time(now)
        with self._lock, self.db:
            for r in rows or []:
                self.db.execute(
                    "INSERT INTO patch_discovered (ip,client_name,ssh_ok,fingerprint,key_type,checked_at) "
                    "VALUES (?,?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET client_name=excluded.client_name, "
                    "ssh_ok=excluded.ssh_ok, fingerprint=excluded.fingerprint, key_type=excluded.key_type, "
                    "checked_at=excluded.checked_at",
                    (
                        str(r["ip"]),
                        str(r.get("client_name") or ""),
                        int(bool(r.get("ssh_ok"))),
                        str(r.get("fingerprint") or ""),
                        str(r.get("key_type") or ""),
                        now,
                    ),
                )

    def discovered(self):
        with self._lock:
            rows = self.db.execute("SELECT * FROM patch_discovered ORDER BY client_name, ip").fetchall()
        return [dict(r) for r in rows]

    def runs_after_id(self, run_id):
        with self._lock:
            rows = self.db.execute(
                "SELECT * FROM patch_runs WHERE id>? ORDER BY id", (int(run_id),)
            ).fetchall()
        return [dict(r) for r in rows]

    def max_run_id(self, until_ts=None):
        q, args = "SELECT COALESCE(MAX(id),0) AS id FROM patch_runs", []
        if until_ts is not None:
            q += " WHERE ts<=?"
            args.append(int(until_ts))
        with self._lock:
            row = self.db.execute(q, args).fetchone()
        return int(row["id"])

    def package_seen(self, host_id):
        """{(name, new_version): first_ts} from the first good snapshot that listed it."""
        with self._lock:
            rows = self.db.execute(
                "SELECT name, version, first_ts FROM patch_package_seen WHERE host_id=?",
                (host_id,),
            ).fetchall()
        return {(str(r["name"]), str(r["version"])): int(r["first_ts"]) for r in rows}

    # ------------------------------------------------------- Windows PC updates
    def save_pc_updates(self, host_id, record, now=None):
        now = clock_time(now)
        with self._lock, self.db:
            self.db.execute(
                "INSERT INTO patch_pc_updates(host_id,updated,record) VALUES (?,?,?) "
                "ON CONFLICT(host_id) DO UPDATE SET updated=excluded.updated, record=excluded.record",
                (host_id, now, json.dumps(record or {})),
            )

    def pc_updates(self, host_id):
        with self._lock:
            row = self.db.execute(
                "SELECT updated, record FROM patch_pc_updates WHERE host_id=?", (host_id,)
            ).fetchone()
        if not row:
            return None
        try:
            record = json.loads(row["record"] or "{}")
        except ValueError:
            record = {}
        return {"updated": int(row["updated"] or 0), "record": record if isinstance(record, dict) else {}}

    # --------------------------------------------------------- overview reads
    def recent_runs(self, limit=20, kinds=()):
        q = (
            "SELECT r.*, COALESCE(h.name, r.host_id) AS host_name FROM patch_runs r "
            "LEFT JOIN patch_hosts h ON h.id=r.host_id WHERE COALESCE(h.detached,0)=0"
        )
        args = []
        if kinds:
            q += " AND r.kind IN (%s)" % ",".join("?" * len(kinds))
            args.extend(kinds)
        q += " ORDER BY r.ts DESC, r.id DESC LIMIT ?"
        args.append(int(limit))
        with self._lock:
            rows = self.db.execute(q, args).fetchall()
        return [dict(r) for r in rows]

    def runs_since(self, since, kinds=()):
        q = "SELECT * FROM patch_runs WHERE ts>=?"
        args = [int(since)]
        if kinds:
            q += " AND kind IN (%s)" % ",".join("?" * len(kinds))
            args.extend(kinds)
        q += " ORDER BY ts, id"
        with self._lock:
            rows = self.db.execute(q, args).fetchall()
        return [dict(r) for r in rows]

    def last_failed_run(self):
        """The newest failure still open: nothing of the same kind has worked on that server since."""
        with self._lock:
            row = self.db.execute(
                "SELECT r.*, COALESCE(h.name, r.host_id) AS host_name FROM patch_runs r "
                "LEFT JOIN patch_hosts h ON h.id=r.host_id "
                "WHERE COALESCE(h.detached,0)=0 AND r.result IN ('failed','rolled_back') "
                "AND r.kind IN ('os','stacks','reboot') "
                "AND NOT EXISTS (SELECT 1 FROM patch_runs o WHERE o.host_id=r.host_id AND o.kind=r.kind "
                "AND o.result='ok' AND (o.ts>r.ts OR (o.ts=r.ts AND o.id>r.id))) "
                "ORDER BY r.ts DESC, r.id DESC LIMIT 1"
            ).fetchone()
        return dict(row) if row else None

    def oldest_history_ts(self):
        with self._lock:
            a = self.db.execute("SELECT MIN(ts) FROM patch_snapshots").fetchone()[0]
            b = self.db.execute("SELECT MIN(ts) FROM patch_runs").fetchone()[0]
        vals = [int(x) for x in (a, b) if x]
        return min(vals) if vals else 0

    def _prune_locked(self, now):
        cutoff = now - RETENTION_SECS
        self.db.execute("DELETE FROM patch_snapshots WHERE ts < ?", (cutoff,))
        self.db.execute("DELETE FROM patch_runs WHERE ts < ?", (cutoff,))
        self.db.execute("DELETE FROM patch_package_seen WHERE last_ts < ?", (cutoff,))
