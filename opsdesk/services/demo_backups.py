"""Made-up backup agent and runner for the demo (fake backend).

Matches `BackupRunner(config, log)` so `BackupPlansService` needs no special cases in demo mode:
no SSH, no real restic/rclone, realistic stacks/disks/copies/listings, a relay that advances
progress over about 20 seconds (respecting `should_stop`), and a real small `.tar.gz` stream for
downloading an OpsDesk copy.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import secrets
import tarfile
import time
from typing import Any

GIB = 1024**3
MIB = 1024**2

_DISKS: dict[str, list[dict[str, Any]]] = {
    "nas": [
        {"mount": "/", "fstype": "ext4", "size": 120 * GIB, "free": 74 * GIB, "disk": ["nvme0n1"]},
        {"mount": "/srv/stacks", "fstype": "ext4", "size": 2000 * GIB, "free": 1240 * GIB, "disk": ["sda"]},
        {"mount": "/srv/backups", "fstype": "ext4", "size": 4000 * GIB, "free": 2310 * GIB, "disk": ["sdb"]},
    ],
    "pve": [
        {"mount": "/", "fstype": "ext4", "size": 100 * GIB, "free": 68 * GIB, "disk": ["nvme0n1"]},
        {"mount": "/mnt/backups", "fstype": "ext4", "size": 2000 * GIB, "free": 1410 * GIB, "disk": ["sdc"]},
    ],
    "mail": [
        {"mount": "/", "fstype": "ext4", "size": 80 * GIB, "free": 46 * GIB, "disk": ["vda"]},
        {"mount": "/var/vmail", "fstype": "ext4", "size": 250 * GIB, "free": 182 * GIB, "disk": ["vdb"]},
    ],
    "uk-vps": [
        {"mount": "/", "fstype": "ext4", "size": 60 * GIB, "free": 38 * GIB, "disk": ["vda"]},
    ],
}

_STACKS: dict[str, list[dict[str, Any]]] = {
    "nas": [
        {
            "name": "media",
            "dir": "/srv/stacks/media",
            "files": ["/srv/stacks/media/compose.yaml"],
            "running": 2,
            "total": 2,
            "own": False,
            "paths": [
                {"path": "/srv/stacks/media/compose.yaml", "kind": "compose", "name": "compose.yaml"},
                {"path": "/srv/stacks/media/config", "kind": "bind", "name": "config"},
                {"path": "/srv/media/library", "kind": "bind", "name": "library"},
            ],
        },
        {
            "name": "nextcloud",
            "dir": "/srv/stacks/nextcloud",
            "files": ["/srv/stacks/nextcloud/compose.yaml"],
            "running": 2,
            "total": 2,
            "own": False,
            "paths": [
                {"path": "/srv/stacks/nextcloud/compose.yaml", "kind": "compose", "name": "compose.yaml"},
                {"path": "/srv/stacks/nextcloud/data", "kind": "bind", "name": "data"},
                {
                    "path": "/var/lib/docker/volumes/nextcloud_db/_data",
                    "kind": "volume",
                    "name": "nextcloud_db",
                },
            ],
        },
        {
            "name": "immich",
            "dir": "/srv/stacks/immich",
            "files": ["/srv/stacks/immich/compose.yaml"],
            "running": 1,
            "total": 2,
            "own": False,
            "paths": [
                {"path": "/srv/stacks/immich/compose.yaml", "kind": "compose", "name": "compose.yaml"},
                {"path": "/srv/stacks/immich/photos", "kind": "bind", "name": "photos"},
            ],
        },
    ],
    "uk-vps": [
        {
            "name": "uptime",
            "dir": "/srv/stacks/uptime",
            "files": ["/srv/stacks/uptime/compose.yaml"],
            "running": 1,
            "total": 1,
            "own": False,
            "paths": [
                {"path": "/srv/stacks/uptime/compose.yaml", "kind": "compose", "name": "compose.yaml"},
                {"path": "/srv/stacks/uptime/data", "kind": "bind", "name": "data"},
            ],
        },
    ],
}


def _spot(path: str, about: str, size: int, group: str = "system", **more: Any) -> dict[str, Any]:
    base = {"stack": "", "name": "", "partial": False, "db": "", "pick": group != "disk", "leave": []}
    return {"path": path, "about": about, "group": group, "bytes": size, "files": 1200, **base, **more}


_SPOTS: dict[str, list[dict[str, Any]]] = {
    "nas": [
        _spot("/etc", "Settings of the server and its programs", 9 * MIB),
        _spot("/home", "Personal files of everyone with an account", 2400 * MIB),
        _spot("/root", "Files of the administrator", 3 * MIB),
        _spot("/srv", "Data this server keeps for others", 640 * MIB, leave=[
              "/srv/backups", "/srv/media/library", "/srv/stacks/immich", "/srv/stacks/media",
              "/srv/stacks/nextcloud"]),
        _spot("/usr/local/bin", "Scripts and programs added by hand", 12 * MIB),
        _spot("/var/spool/cron", "Scheduled tasks", 4096),
        _spot("/srv/stacks/immich", "App folder", 96 * GIB, "docker", stack="immich", name="immich"),
        _spot("/srv/media/library", "Data", 840 * GIB, "docker", stack="media", name="media", partial=True),
        _spot("/srv/stacks/media", "App folder", 310 * MIB, "docker", stack="media", name="media"),
        _spot("/srv/stacks/nextcloud", "App folder", 41 * GIB, "docker", stack="nextcloud", name="nextcloud"),
        _spot("/var/lib/docker/volumes/nextcloud_db/_data", "Data", 780 * MIB, "docker", stack="nextcloud",
              name="nextcloud", db="PostgreSQL", pick=False),
    ],
}  # fmt: skip
_DEFAULT_SPOTS = [
    _spot("/etc", "Settings of the server and its programs", 7 * MIB),
    _spot("/home", "Personal files of everyone with an account", 350 * MIB),
    _spot("/root", "Files of the administrator", 1 * MIB),
]

_DEFAULT_DISKS = [
    {"mount": "/", "fstype": "ext4", "size": 100 * GIB, "free": 60 * GIB, "disk": ["sda"]},
]


def _host_name(host: dict[str, Any] | str | None) -> str:
    if isinstance(host, dict):
        return str(host.get("name") or host.get("id") or "")
    return str(host or "")


def _disks_for(host: dict[str, Any] | str | None) -> list[dict[str, Any]]:
    return [dict(d, disk=list(d["disk"])) for d in _DISKS.get(_host_name(host), _DEFAULT_DISKS)]


def _match_mount(host: dict[str, Any] | str | None, path: str) -> dict[str, Any]:
    disks = _disks_for(host)
    best = disks[0]
    norm = path.rstrip("/") or "/"
    for d in disks:
        m = str(d["mount"]).rstrip("/") or "/"
        inside = m == "/" or norm == m or norm.startswith(m + "/")
        if inside and len(m) >= len(str(best["mount"]).rstrip("/") or "/"):
            best = d
    return best


def _copy_id(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()[:8]


def _demo_archive(plan_id: str, copy_id: str) -> bytes:
    buf = io.BytesIO()
    data = (
        "OpsDesk demo backup\nplan: %s\ncopy: %s\n"
        "In a real setup this holds your encrypted OpsDesk settings and history.\n" % (plan_id, copy_id)
    ).encode()
    info = tarfile.TarInfo(name="README.txt")
    info.size = len(data)
    info.mode = 0o600
    with (
        gzip.GzipFile(filename="opsdesk-backup.tar.gz", mode="wb", fileobj=buf, mtime=0) as gz,
        tarfile.open(fileobj=gz, mode="w") as tar,
    ):
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class DemoBackupRunner:
    """In-memory runner with the same interface as `opsdesk.services.backup_runner.BackupRunner`."""

    is_demo = True

    def __init__(self, config: Any, log: Any = None) -> None:
        self.config = config
        self.log = log
        self._copies: dict[str, list[dict[str, Any]]] = {}
        self._step_secs = 2.0  # 10 steps * 2.0 s = ~20 s live progress

    def _plan_key(self, path: str) -> str:
        return str(path).rstrip("/")

    def _copies_for(self, path: str) -> list[dict[str, Any]]:
        key = self._plan_key(path)
        if key in self._copies:
            return self._copies[key]
        now = int(time.time())
        plan_id = os.path.basename(key)
        if "opsdesk" in plan_id:
            base_bytes, count, files = 62 * MIB, 12, 1
        elif "mail" in plan_id:
            base_bytes, count, files = 4200 * MIB, 9, 4820
        else:
            base_bytes, count, files = 18_400 * MIB, 14, 1245
        rows = []
        for i in range(count):
            t = now - (i + 1) * 86400 + (3 * 3600)
            cid = _copy_id("%s:%d" % (plan_id, i))
            rows.append(
                {
                    "id": cid,
                    "time": t,
                    "files": files + (i % 5),
                    "bytes": base_bytes - i * (base_bytes // 100),
                    "paths": ["/"] if "opsdesk" in plan_id else [],
                }
            )
        self._copies[key] = rows
        return rows

    def call(
        self,
        host: dict[str, Any],
        op: str,
        req: dict[str, Any] | None = None,
        timeout: int = 60,
    ) -> dict[str, Any]:
        del timeout
        req = dict(req or {})
        name = _host_name(host)
        if op == "look":
            return {
                "arch": "x86_64",
                "tools": True,
                "disks": _disks_for(host),
                "stacks": [dict(s) for s in _STACKS.get(name, [])],
            }
        if op == "suggest":
            items = [dict(i) for i in _SPOTS.get(name, _DEFAULT_SPOTS)]
            return {
                "items": [dict(i, disk=_match_mount(host, i["path"])["disk"]) for i in items],
                "remade": [".cache", "node_modules"],
                "places": {str(p): _match_mount(host, str(p))["disk"] for p in req.get("places") or []},
            }
        if op == "tools":
            return {"restic": "0.20.0", "rclone": "v1.76.1"}
        if op == "disks":
            paths = [str(p) for p in req.get("paths") or []]
            disk_names: set[str] = set()
            free_min: int | None = None
            exists: dict[str, bool] = {}
            for p in paths or ["/"]:
                m = _match_mount(host, p)
                disk_names.update(m["disk"])
                if free_min is None or m["free"] < free_min:
                    free_min = int(m["free"])
                exists[p] = not p.startswith("/nonexistent")
            return {"disks": sorted(disk_names), "free": int(free_min or 0), "exists": exists}
        if op == "size":
            return {"bytes": 18_400 * MIB, "files": 1245}
        if op == "prepare":
            key = self._plan_key(str(req.get("path") or ""))
            is_new = key not in self._copies
            if is_new:
                self._copies[key] = []
            return {"new": is_new}
        if op == "copies":
            rows = self._copies_for(str(req.get("path") or ""))
            used = rows[0]["bytes"] if rows else 0
            return {"copies": [dict(r) for r in rows], "used": int(used)}
        if op == "list":
            copy_id = str(req.get("copy") or "")
            d = str(req.get("dir") or "/").rstrip("/") or "/"
            path = str(req.get("path") or "")
            plan_id = os.path.basename(self._plan_key(path))
            now = int(time.time())
            if "opsdesk" in plan_id:
                fname = "opsdesk-%s.tar.gz" % copy_id[:8]
                return {
                    "entries": [
                        {
                            "name": fname,
                            "path": "/" + fname,
                            "kind": "file",
                            "size": 62 * MIB,
                            "mtime": now - 86400,
                        }
                    ],
                    "more": False,
                }
            if d == "/":
                return {
                    "entries": [
                        {"name": "srv", "path": "/srv", "kind": "folder", "size": 0, "mtime": now - 3600},
                        {"name": "var", "path": "/var", "kind": "folder", "size": 0, "mtime": now - 7200},
                        {"name": "etc", "path": "/etc", "kind": "folder", "size": 0, "mtime": now - 14400},
                    ],
                    "more": False,
                }
            base = os.path.basename(d)
            return {
                "entries": [
                    {
                        "name": "compose.yaml" if base in ("media", "stacks", "srv") else "config.ini",
                        "path": d
                        + ("/compose.yaml" if base in ("media", "stacks", "srv") else "/config.ini"),
                        "kind": "file",
                        "size": 2048,
                        "mtime": now - 3600,
                    },
                    {
                        "name": "data.db",
                        "path": d + "/data.db",
                        "kind": "file",
                        "size": 48 * MIB,
                        "mtime": now - 1800,
                    },
                ],
                "more": False,
            }
        if op == "keep":
            rows = self._copies_for(str(req.get("path") or ""))
            return {"left": len(rows), "freed": 0}
        if op == "check":
            return {"ok": True, "message": "Everything in the checked part looks good."}
        if op == "forget_all":
            self._copies.pop(self._plan_key(str(req.get("path") or "")), None)
            return {"ok": True}
        raise ValueError("Unsupported demo backup operation: %s" % op)

    def relay(
        self,
        source_host: dict[str, Any],
        source_op: str,
        req: dict[str, Any],
        place_host: dict[str, Any],
        place_path: str,
        on_event: Any,
        should_stop: Any,
        timeout: int = 43200,
    ) -> dict[str, Any]:
        del source_host, place_host, timeout
        started = time.monotonic()
        total = 500 * MIB if source_op == "backup" else 120 * MIB
        steps = 10
        stopped_secs = 0
        if source_op == "backup":
            on_event({"ev": "phase", "phase": "first"})
        for i in range(1, steps + 1):
            if should_stop():
                raise InterruptedError("Stopped by you.")
            if source_op == "backup" and (req.get("stack") or {}).get("stop"):
                if i == 6:
                    on_event({"ev": "phase", "phase": "stopping"})
                elif i == 7:
                    on_event({"ev": "phase", "phase": "changes"})
                    stopped_secs = 4
                elif i == 10:
                    on_event({"ev": "phase", "phase": "starting"})
            elif source_op == "restore" and req.get("in_place") and req.get("stack"):
                if i == 2:
                    on_event({"ev": "phase", "phase": "stopping"})
                elif i == 9:
                    on_event({"ev": "phase", "phase": "starting"})
            time.sleep(self._step_secs)
            done = int(total * i / steps)
            on_event({"ev": "progress", "done": done, "total": total})
        secs = max(1, int(time.monotonic() - started))
        if source_op == "backup":
            cid = secrets.token_hex(4)
            rows = self._copies_for(place_path)
            rows.insert(
                0,
                {
                    "id": cid,
                    "time": int(time.time()),
                    "files": 1248,
                    "bytes": 18_400 * MIB,
                    "paths": list(req.get("paths") or []),
                },
            )
            ev = {
                "ev": "done",
                "copy": cid,
                "files": 1248,
                "bytes": 18_400 * MIB,
                "added": 42 * MIB,
                "secs": secs,
                "stopped_secs": stopped_secs,
                "unread": [],
            }
            on_event(ev)
            return ev
        ev = {"ev": "done", "files": 128, "bytes": total, "secs": secs}
        on_event(ev)
        return ev

    def feed(
        self,
        place_host: dict[str, Any],
        op: str,
        req: dict[str, Any],
        fileobj: Any,
        timeout: int = 43200,
    ) -> dict[str, Any]:
        del place_host, op, timeout
        data = fileobj.read() if hasattr(fileobj, "read") else b""
        size = len(data) or 62 * MIB
        cid = secrets.token_hex(4)
        rows = self._copies_for(str(req.get("path") or ""))
        rows.insert(0, {"id": cid, "time": int(time.time()), "files": 1, "bytes": size, "paths": ["/"]})
        return {
            "ev": "done",
            "copy": cid,
            "files": 1,
            "bytes": size,
            "added": size,
            "secs": 3,
            "stopped_secs": 0,
            "unread": [],
        }

    def stream(self, place_host: dict[str, Any], op: str, req: dict[str, Any]) -> Any:
        del place_host, op
        plan_id = os.path.basename(self._plan_key(str(req.get("path") or "")))
        copy_id = str(req.get("copy") or "demo")
        data = _demo_archive(plan_id, copy_id)
        for offset in range(0, len(data), 65536):
            yield data[offset : offset + 65536]


def seed_demo(service: Any) -> bool:
    """Populate realistic places, plans and history once when the demo DB is empty."""
    if service.store.places() or service.store.plans():
        return True
    service.patching.ensure_local()
    now = int(service.clock.time())
    hosts = {h["name"]: h for h in service.patching.store.hosts() if not h.get("detached")}
    nas = hosts.get("nas")
    pve = hosts.get("pve")
    mail = hosts.get("mail")
    if not (nas and pve):
        return False

    # Recovery key created and already marked saved so the demo lets you run immediately.
    service.store.set_meta("key_sealed", service._seal(service._generate_key()))
    service.store.set_meta("key_made", str(now - 30 * 86400))
    service.store.set_meta("key_saved", "1")

    pl_nas = {
        "id": "pl-nas-bk",
        "host_id": nas["id"],
        "path": "/srv/backups",
        "free": 2310 * GIB,
        "size": 4000 * GIB,
        "used": 4262 * MIB,
        "seen": now - 1200,
        "error": "",
        "created": now - 30 * 86400,
    }
    pl_pve = {
        "id": "pl-pve-bk",
        "host_id": pve["id"],
        "path": "/mnt/backups",
        "free": 1410 * GIB,
        "size": 2000 * GIB,
        "used": 18_400 * MIB,
        "seen": now - 1800,
        "error": "",
        "created": now - 30 * 86400,
    }
    service.store.save_place(pl_nas)
    service.store.save_place(pl_pve)

    p_media = {
        "id": "bp-media",
        "name": "Media stack",
        "kind": "stack",
        "host_id": nas["id"],
        "stack": "media",
        "paths": json.dumps(
            ["/srv/stacks/media/compose.yaml", "/srv/stacks/media/config", "/srv/media/library"]
        ),
        "exclude": json.dumps(["*.tmp"]),
        "stop": 1,
        "place_id": pl_pve["id"],
        "every": "day",
        "weekday": 0,
        "at": "03:00",
        "daily": 7,
        "weekly": 4,
        "monthly": 6,
        "paused": 0,
        "next": service.next_run({"every": "day", "weekday": 0, "at": "03:00"}, now),
        "last_ok": now - 14 * 3600,
        "checked": now - 2 * 86400,
        "check_ok": 1,
        "copies": 14,
        "used": 18_400 * MIB,
        "last_pruned": now - 2 * 86400,
        "last_check_week": service._week_key(now),
        "retry_pending": 0,
        "last_error": "",
        "last_copy": _copy_id("bp-media:0"),
        "stack_dir": "/srv/stacks/media",
        "stack_files": json.dumps(["/srv/stacks/media/compose.yaml"]),
        "created": now - 20 * 86400,
    }
    service.store.save_plan(p_media)

    if mail:
        p_mail = {
            "id": "bp-mail",
            "name": "Mail data",
            "kind": "folders",
            "host_id": mail["id"],
            "stack": "",
            "paths": json.dumps(["/var/vmail", "/etc/postfix"]),
            "exclude": json.dumps([]),
            "stop": 0,
            "place_id": pl_nas["id"],
            "every": "day",
            "weekday": 0,
            "at": "02:30",
            "daily": 7,
            "weekly": 4,
            "monthly": 6,
            "paused": 0,
            "next": service.next_run({"every": "day", "weekday": 0, "at": "02:30"}, now),
            "last_ok": now - 38 * 3600,
            "checked": now - 5 * 86400,
            "check_ok": 1,
            "copies": 9,
            "used": 4200 * MIB,
            "last_pruned": now - 5 * 86400,
            "last_check_week": service._week_key(now),
            "retry_pending": 0,
            "last_error": "The server mail did not answer (connection timed out).",
            "last_copy": _copy_id("bp-mail:0"),
            "stack_dir": "",
            "stack_files": json.dumps([]),
            "created": now - 15 * 86400,
        }
        service.store.save_plan(p_mail)

    p_opsdesk = {
        "id": "bp-opsdesk",
        "name": "OpsDesk itself",
        "kind": "opsdesk",
        "host_id": "local",
        "stack": "",
        "paths": json.dumps([]),
        "exclude": json.dumps([]),
        "stop": 0,
        "place_id": pl_nas["id"],
        "every": "day",
        "weekday": 0,
        "at": "04:00",
        "daily": 14,
        "weekly": 4,
        "monthly": 6,
        "paused": 0,
        "next": service.next_run({"every": "day", "weekday": 0, "at": "04:00"}, now),
        "last_ok": now - 13 * 3600,
        "checked": now - 2 * 86400,
        "check_ok": 1,
        "copies": 12,
        "used": 62 * MIB,
        "last_pruned": now - 2 * 86400,
        "last_check_week": service._week_key(now),
        "retry_pending": 0,
        "last_error": "",
        "last_copy": _copy_id("bp-opsdesk:0"),
        "stack_dir": "",
        "stack_files": json.dumps([]),
        "created": now - 25 * 86400,
    }
    service.store.save_plan(p_opsdesk)

    # Seed believable run history.
    runs = [
        (
            p_media["id"],
            p_media["name"],
            "backup",
            now - 14 * 3600 - 110,
            now - 14 * 3600,
            "ok",
            "",
            18_400 * MIB,
            18_400 * MIB,
            "Copied 1,245 files (42 MiB new).",
            42 * MIB,
            1245,
            110,
            4,
        ),
        (
            p_media["id"],
            p_media["name"],
            "check",
            now - 2 * 86400 - 35,
            now - 2 * 86400,
            "ok",
            "",
            0,
            0,
            "Everything in the checked part looks good.",
            0,
            0,
            35,
            0,
        ),
        (
            p_media["id"],
            p_media["name"],
            "backup",
            now - 38 * 3600 - 95,
            now - 38 * 3600,
            "ok",
            "",
            18_350 * MIB,
            18_350 * MIB,
            "Copied 1,242 files (18 MiB new).",
            18 * MIB,
            1242,
            95,
            3,
        ),
        (
            p_opsdesk["id"],
            p_opsdesk["name"],
            "backup",
            now - 13 * 3600 - 8,
            now - 13 * 3600,
            "ok",
            "",
            62 * MIB,
            62 * MIB,
            "Saved OpsDesk itself (62 MiB).",
            62 * MIB,
            1,
            8,
            0,
        ),
        (
            p_opsdesk["id"],
            p_opsdesk["name"],
            "backup",
            now - 37 * 3600 - 7,
            now - 37 * 3600,
            "ok",
            "",
            61 * MIB,
            61 * MIB,
            "Saved OpsDesk itself (61 MiB).",
            61 * MIB,
            1,
            7,
            0,
        ),
    ]
    if mail:
        runs += [
            (
                p_mail["id"],
                p_mail["name"],
                "backup",
                now - 15 * 3600 - 45,
                now - 15 * 3600,
                "failed",
                "",
                0,
                0,
                "The server mail did not answer (connection timed out).",
                0,
                0,
                45,
                0,
            ),
            (
                p_mail["id"],
                p_mail["name"],
                "backup",
                now - 38 * 3600 - 68,
                now - 38 * 3600,
                "ok",
                "",
                4200 * MIB,
                4200 * MIB,
                "Copied 4,820 files (14 MiB new).",
                14 * MIB,
                4820,
                68,
                0,
            ),
        ]
    for (
        plan_id,
        plan_name,
        kind,
        started,
        ended,
        result,
        phase,
        done,
        total,
        text,
        added,
        files,
        secs,
        stop_s,
    ) in runs:
        rid = service.store.add_run(plan_id, plan_name, kind, started)
        service.store.update_run(
            rid,
            ended=ended,
            result=result,
            phase=phase,
            done=done,
            total=total,
            text=text,
            added=added,
            files=files,
            secs=secs,
            stopped_secs=stop_s,
        )
    return True
