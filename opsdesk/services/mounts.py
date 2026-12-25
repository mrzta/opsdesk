"""Mounts tab: the managed hosts, live folder browsing and the facts a mount plan
needs (docs/MOUNTS.md). The same read-only ops run on this server in-process and on
remote hosts through the generated opsdesk-remote script."""

import json
import logging
import threading
import time

from opsdesk import mounts as mountmod
from opsdesk import remote_hosts
from opsdesk.logging_setup import degraded

NFS_SOURCE_PACKAGES = ("nfs-kernel-server",)
NFS_DEST_PACKAGES = ("nfs-common",)
SMB_SOURCE_PACKAGES = ("samba",)
SMB_DEST_PACKAGES = ("cifs-utils",)
# A job whose worker died (app restart mid-apply) is shown as failed after this long.
STUCK_SECS = 30 * 60
BUSY_STATES = ("applying", "removing")
# apt-get on a slow mirror plus the mount itself: generous, the job runs in the background.
APPLY_TIMEOUT = 1500


log = logging.getLogger(__name__)


class MountsService:
    def __init__(self, store, helper, patching, state_dir, backend="system"):
        self.store = store
        self.helper = helper
        self.patching = patching
        self.state_dir = state_dir
        self.backend = backend

    # ------------------------------------------------------------ hosts
    def hosts(self):
        try:  # the tab still renders with an empty list
            self.patching.ensure_local()  # seeds the local host (and the demo hosts)
        except Exception as e:  # noqa: BLE001
            degraded(log, "seeding the local host for mounts", e)
        try:
            rows = self.patching.store.hosts()
        except Exception as e:  # noqa: BLE001 - the tab still renders with an empty list
            degraded(log, "listing hosts for mounts", e)
            return []
        return [h for h in rows if not h.get("detached") and h.get("transport") != "app"]

    def host(self, host_id):
        return next((h for h in self.hosts() if h.get("id") == host_id), None)

    def host_label(self, host):
        return (host or {}).get("name") or (host or {}).get("address") or "?"

    def host_address(self, host):
        if (host or {}).get("kind") == "local":
            try:
                return str(self.patching.server_vpn_ip() or "")
            except Exception:  # noqa: BLE001 - an unknown address fails the plan with a message
                return ""
        return str((host or {}).get("address") or "")

    # ------------------------------------------------------------ host ops
    def _fake_op(self, host, op, req):
        path = str(req.get("path") or "/mnt/data")
        name = self.host_label(host).lower()
        if op == "mount-browse":
            base = path.rstrip("/")
            return {
                "path": path,
                "truncated": False,
                "dirs": [
                    {"path": base + "/media", "dir": True, "size": 734003200000, "entries": 1420},
                    {"path": base + "/media/tv", "dir": True, "size": 512000000000, "entries": 210},
                    {"path": base + "/media/films", "dir": True, "size": 210000000000, "entries": 340},
                    {"path": base + "/backup", "dir": True, "size": 88000000000, "entries": 40},
                ],
            }
        if op == "mount-facts":
            exists = "/mnt/data" in path or "media" in name
            return {
                "path": path,
                "exists": exists,
                "empty": not exists,
                "is_mountpoint": False,
                "users": [
                    {"name": "plex", "uid": 997, "gid": 997},
                    {"name": "admin", "uid": 1000, "gid": 1000},
                ],
                "wg_ifaces": ["wg0"],
                "wg_units": ["wg0"],
                "firewall": "storage" in name or "nas" in name,
                "firewall_kind": "iptables" if ("storage" in name or "nas" in name) else "",
                "owner": "admin" if exists else "",
                "drives": _fake_drives(name),
                "drive": "/mnt/data" if (path + "/").startswith("/mnt/data/") else "/",
            }
        if op == "mount-apply-source":
            time.sleep(1)  # the demo shows the "working" state for a moment
            out = {
                "ok": True,
                "steps": ["installed nothing (demo)"],
                "meta": {"protocol": req.get("protocol")},
            }
            if req.get("protocol") == "cifs":
                out.update(smb_user="opsdesk-" + str(req.get("id")), smb_password="0" * 40)
            return out
        if op == "mount-apply-dest":
            time.sleep(1)
            return {"ok": True, "steps": ["mounted (demo)"], "state": "mounted",
                    "detail": "demo mount, answered in 4 ms", "latency_ms": 4,
                    "meta": {"protocol": req.get("protocol"), "created_dir": True}}  # fmt: skip
        if op == "mount-check":
            return {"state": "mounted", "detail": "demo mount, answered in 3 ms", "latency_ms": 3,
                    "checked_at": int(time.time())}  # fmt: skip
        if op in ("mount-remove-source", "mount-remove-dest"):
            return {"ok": True, "notes": []}
        raise ValueError("unknown demo mount op: %s" % op)

    def op(self, host, op, input_obj=None, timeout=180):
        req = input_obj or {}
        if (host or {}).get("transport") == "app":
            raise ValueError(
                "%s is a Windows PC managed by the tray app; shares are not available there."
                % self.host_label(host)
            )
        if self.backend == "fake":
            return self._fake_op(host, op, req)
        started = time.monotonic()
        if (host or {}).get("kind") == "local":
            out = self.helper.json(op, input=json.dumps(req).encode(), timeout=timeout)
        else:
            out = remote_hosts.run_remote(self.state_dir, host, op, input_obj=req, timeout=timeout)
        if time.monotonic() - started > 5:
            log.info(
                "mount op %s on %s was slow: %.1f s", op, self.host_label(host), time.monotonic() - started
            )
        return out

    def browse(self, host, path):
        """The folders right inside `path`. An older helper on the host sends deeper ones too."""
        res = self.op(host, "mount-browse", {"path": path, "depth": 1})
        base = str(res.get("path") or path).rstrip("/")
        dirs = [d for d in res.get("dirs") or [] if str(d.get("path") or "").rpartition("/")[0] == base]
        return {**res, "dirs": dirs}

    def facts(self, host, path):
        return self.op(host, "mount-facts", {"path": path})

    def drives(self, host, path):
        """The drives of one host for the form: {"drives", "drive", "error"}. A host
        that cannot be reached gives an error text instead of failing the page."""
        if host is None:
            return {"drives": [], "drive": "", "error": "Pick a server first."}
        try:
            facts = self.facts(host, path or "/")
        except Exception as e:  # noqa: BLE001 - one unreachable server must not break the form
            degraded(log, "reading drives of %s" % self.host_label(host), e)
            return {"drives": [], "drive": "", "error": _msg(e)}
        return {"drives": facts.get("drives") or [], "drive": facts.get("drive") or "", "error": ""}

    # ------------------------------------------------------------ plan
    def plan(self, *, mount_id, source_host_id, source_path, dest_host_id, dest_path,
             protocol="nfs", access="ro", owner_user="", permanent=True,
             boot_only_vpn=True, overwrite_ok=False, rw_ack=False):  # fmt: skip
        """Gather the facts from both hosts and build the review plan."""
        source, dest = self.host(source_host_id), self.host(dest_host_id)
        if source is None or dest is None:
            raise mountmod.MountError("pick a source and a destination server")
        sp = mountmod.check_source_path(source_path)
        dp = mountmod.normalise_path(dest_path)
        sfacts = self.facts(source, sp)
        dfacts = self.facts(dest, dp)
        if not sfacts.get("exists"):
            raise mountmod.MountError("%s does not exist on %s" % (sp, self.host_label(source)))
        ifaces = dfacts.get("wg_ifaces") or []
        if not ifaces:
            raise mountmod.MountError(
                "no WireGuard interface found on %s: is the VPN up there?" % self.host_label(dest)
            )
        # Wait for the VPN at boot only through a unit that exists there; a host whose
        # VPN comes up another way waits for the network instead (the plan says so).
        units = dfacts.get("wg_units")
        unit_iface = ifaces[0] if units is None else next((i for i in ifaces if i in units), "")
        owner = None
        if owner_user:
            u = find_user(dfacts, owner_user)
            if u is None:
                have = ", ".join(x["name"] for x in facts_users(dfacts) if int(x["uid"]) >= 1000)[:120]
                raise mountmod.MountError(
                    "there is no user %s on %s (it has root%s)"
                    % (owner_user, self.host_label(dest), have and ", " + have)
                )
            owner = {"uid": int(u["uid"]), "gid": int(u["gid"]), "user": owner_user}
        subnet = ""
        try:
            subnet = str(self.patching.vpn_subnet() or "")
        except Exception as e:  # noqa: BLE001 - the address check then only requires a plain IP
            degraded(log, "reading the VPN subnet for a mount plan", e)
            subnet = ""
        return mountmod.plan(
            mount_id=mount_id,
            source={
                "host": source_host_id,
                "name": self.host_label(source),
                "address": self.host_address(source),
                "path": sp,
                "subnet": subnet,
                "owner": str(sfacts.get("owner") or ""),
            },
            dest={
                "host": dest_host_id,
                "name": self.host_label(dest),
                "address": self.host_address(dest),
                "path": dp,
                "subnet": subnet,
            },
            protocol=protocol,
            access=access,
            owner=owner,
            permanent=permanent,
            boot_only_vpn=boot_only_vpn,
            dest_vpn_unit=("wg-quick@%s.service" % unit_iface) if unit_iface else "",
            source_firewall=bool(sfacts.get("firewall")),
            dest_path_exists=bool(dfacts.get("exists")),
            dest_path_empty=bool(dfacts.get("empty", True)),
            dest_is_mountpoint=bool(dfacts.get("is_mountpoint")),
            overwrite_ok=overwrite_ok,
            rw_ack=rw_ack,
            source_packages=NFS_SOURCE_PACKAGES if protocol == "nfs" else SMB_SOURCE_PACKAGES,
            dest_packages=NFS_DEST_PACKAGES if protocol == "nfs" else SMB_DEST_PACKAGES,
            credentials_file="/etc/opsdesk-mounts/%s.cred" % mount_id,
            samba_user="opsdesk-%s" % mount_id,
        )

    # ------------------------------------------------------------ apply / check / remove
    def busy(self, row):
        """True while a job runs on this mount; a job older than STUCK_SECS is not."""
        return row.get("state") in BUSY_STATES and time.time() - int(row.get("updated") or 0) < STUCK_SECS

    def apply(self, *, owner_user="", name="", **kw):
        """Validate (a fresh plan from both hosts), record the mount and set it up in
        the background. Returns the stored row; the detail page follows the job."""
        plan = self.plan(owner_user=owner_user, **kw)
        mid = plan["mount"]["id"]
        if self.store.get(mid) is not None:
            raise mountmod.MountError("this mount was already set up; start a new one")
        owner = None
        if owner_user:
            dfacts = self.facts(self.host(kw["dest_host_id"]), plan["mount"]["dest"]["path"])
            u = find_user(dfacts, owner_user)
            owner = {"uid": int(u["uid"]), "gid": int(u["gid"])} if u else None
        m = plan["mount"]
        row = self.store.add(
            id=mid,
            name=name or "",
            source_host_id=kw["source_host_id"],
            source_path=m["source"]["path"],
            dest_host_id=kw["dest_host_id"],
            dest_path=m["dest"]["path"],
            protocol=m["protocol"],
            access=m["access"],
            owner_uid=(owner or {}).get("uid"),
            owner_gid=(owner or {}).get("gid"),
            owner_user=owner_user if owner else "",
            permanent=kw.get("permanent", True),
            boot_only_vpn=kw.get("boot_only_vpn", True),
            state="applying",
            state_detail="starting",
        )
        job = {
            "id": mid,
            "protocol": m["protocol"],
            "access": m["access"],
            "source_path": m["source"]["path"],
            "source_ip": m["source"]["address"],
            "dest_path": m["dest"]["path"],
            "dest_ip": m["dest"]["address"],
            "uid": (owner or {}).get("uid"),
            "gid": (owner or {}).get("gid"),
            "permanent": bool(kw.get("permanent", True)),
            "overwrite_ok": bool(kw.get("overwrite_ok")),
            "vpn_unit": _unit_from_plan(plan),
        }
        self._start(self._apply_job, kw["source_host_id"], kw["dest_host_id"], job)
        return row

    def _start(self, target, *args):
        if self.backend == "fake" and getattr(self, "sync_jobs", False):
            target(*args)
            return
        threading.Thread(target=target, args=args, daemon=True).start()

    def _step(self, mid, detail):
        try:
            self.store.update(mid, state_detail=detail[:500])
        except Exception as e:  # noqa: BLE001
            log.warning("mount %s: progress text not saved: %s: %s", mid, type(e).__name__, str(e)[:200])

    def _apply_job(self, source_id, dest_id, job):
        mid = job["id"]
        source, dest = self.host(source_id), self.host(dest_id)
        try:
            self._step(
                mid, "setting up the share on %s (installs packages if needed)" % self.host_label(source)
            )
            src = self.op(source, "mount-apply-source", {
                "id": mid, "protocol": job["protocol"], "access": job["access"], "path": job["source_path"],
                "dest_ip": job["dest_ip"], "uid": job["uid"], "gid": job["gid"],
            }, timeout=APPLY_TIMEOUT)  # fmt: skip
        except Exception as e:  # noqa: BLE001 - every failure is shown on the mount
            log.warning(
                "mount %s: setting up the source on %s failed: %s",
                mid,
                self.host_label(source),
                _msg(e)[:300],
            )
            self.store.update(mid, state="error", state_detail="%s: %s" % (self.host_label(source), _msg(e)))
            return
        smeta = dict(src.get("meta") or {})
        smeta["steps"] = src.get("steps") or []
        self.store.update(mid, source_meta=smeta)
        try:
            self._step(mid, "mounting on %s" % self.host_label(dest))
            req = {
                "id": mid, "protocol": job["protocol"], "access": job["access"],
                "source_ip": job["source_ip"], "source_path": job["source_path"],
                "dest_path": job["dest_path"], "vpn_unit": job["vpn_unit"], "permanent": job["permanent"],
                "uid": job["uid"], "gid": job["gid"], "overwrite_ok": job["overwrite_ok"],
            }  # fmt: skip
            if job["protocol"] == "cifs":
                req.update(smb_user=src.get("smb_user"), smb_password=src.get("smb_password"))
            dst = self.op(dest, "mount-apply-dest", req, timeout=APPLY_TIMEOUT)
        except Exception as e:  # noqa: BLE001 - roll the source back, then report
            why = "%s: %s" % (self.host_label(dest), _msg(e))
            log.warning(
                "mount %s: setting up the destination on %s failed: %s",
                mid,
                self.host_label(dest),
                _msg(e)[:300],
            )
            try:
                self.op(source, "mount-remove-source", {
                    "id": mid, "protocol": job["protocol"], "firewall": smeta.get("firewall") or {},
                }, timeout=300)  # fmt: skip
                why += " The share on %s was removed again." % self.host_label(source)
                self.store.update(mid, source_meta={})
            except Exception as e2:  # noqa: BLE001
                log.warning(
                    "mount %s: rolling back the source on %s failed: %s",
                    mid,
                    self.host_label(source),
                    _msg(e2)[:300],
                )
                why += " Removing the share on %s failed too: %s" % (self.host_label(source), _msg(e2))
            self.store.update(mid, state="error", state_detail=why)
            return
        dmeta = dict(dst.get("meta") or {})
        dmeta["steps"] = dst.get("steps") or []
        self.store.update(
            mid,
            dest_meta=dmeta,
            state=dst.get("state") or "mounted",
            state_detail=dst.get("detail") or "",
            checked_at=int(time.time()),
        )

    def check(self, mount_id):
        row = self.store.get(mount_id)
        if row is None:
            raise mountmod.MountError("no such mount")
        dest = self.host(row["dest_host_id"])
        if dest is None:
            raise mountmod.MountError("the destination server is no longer managed")
        out = self.op(dest, "mount-check", {"id": mount_id, "dest_path": row["dest_path"]}, timeout=60)
        return self.store.update(
            mount_id,
            state=out.get("state") or "error",
            state_detail=out.get("detail") or "",
            checked_at=int(out.get("checked_at") or time.time()),
        )

    def remove(self, mount_id):
        """Undo the mount on both machines in the background (destination first), then
        forget it. Data is never deleted; a failure keeps the row with what is left."""
        row = self.store.get(mount_id)
        if row is None:
            raise mountmod.MountError("no such mount")
        if self.busy(row):
            raise mountmod.MountError("this mount is busy (%s); wait for it to finish" % row["state"])
        self.store.update(mount_id, state="removing", state_detail="starting")
        self._start(self._remove_job, row)

    def _remove_job(self, row):
        mid = row["id"]
        problems: list[str] = []
        notes: list[str] = []
        dest, source = self.host(row["dest_host_id"]), self.host(row["source_host_id"])
        dmeta, smeta = row.get("dest_meta") or {}, row.get("source_meta") or {}
        if dest is None:
            problems.append("the destination server is no longer managed")
        else:
            self._step(mid, "unmounting on %s" % self.host_label(dest))
            try:
                out = self.op(dest, "mount-remove-dest", {
                    "id": mid, "dest_path": row["dest_path"], "created_dir": bool(dmeta.get("created_dir")),
                }, timeout=300)  # fmt: skip
                notes += out.get("notes") or []
            except Exception as e:  # noqa: BLE001
                log.warning(
                    "mount %s: removing it on %s failed: %s", mid, self.host_label(dest), _msg(e)[:300]
                )
                problems.append("%s: %s" % (self.host_label(dest), _msg(e)))
        if source is None:
            problems.append("the source server is no longer managed")
        elif not problems:  # never pull the share from under a mount still in place
            self._step(mid, "removing the share on %s" % self.host_label(source))
            try:
                out = self.op(source, "mount-remove-source", {
                    "id": mid, "protocol": row["protocol"], "firewall": smeta.get("firewall") or {},
                }, timeout=300)  # fmt: skip
                notes += out.get("notes") or []
            except Exception as e:  # noqa: BLE001
                log.warning(
                    "mount %s: removing the share on %s failed: %s",
                    mid,
                    self.host_label(source),
                    _msg(e)[:300],
                )
                problems.append("%s: %s" % (self.host_label(source), _msg(e)))
        if problems:
            self.store.update(
                mid, state="error", state_detail="Remove did not finish: " + "; ".join(problems)
            )
            return
        self.store.delete(mid)


def _fake_drives(name):
    gib = 1024**3
    drives = [
        {
            "mount": "/",
            "device": "/dev/sda1",
            "total": 50 * gib,
            "used": 21 * gib,
            "free": 29 * gib,
            "pct": 42.0,
        }
    ]
    if "media" in name or "storage" in name or "nas" in name:
        drives.append(
            {"mount": "/mnt/data", "device": "/dev/sdb1", "total": 4096 * gib, "used": 3500 * gib,
             "free": 596 * gib, "pct": 85.4}
        )  # fmt: skip
    return drives


def _msg(e):
    return str(getattr(e, "message", "") or e)[:600] or e.__class__.__name__


def _unit_from_plan(plan):
    """The x-systemd.requires unit the plan's fstab line carries, or ""."""
    for opt in (plan.get("dest_changes", {}).get("fstab_line") or "").split(" ")[3:4]:
        for o in opt.split(","):
            if o.startswith("x-systemd.requires="):
                return o.split("=", 1)[1]
    return ""


def find_user(facts, name):
    """The account a share's files belong to. Every Linux machine has root, which the facts leave out."""
    if name == "root":
        return {"name": "root", "uid": 0, "gid": 0}
    return next((x for x in facts_users(facts) if x.get("name") == name), None)


def facts_users(facts):
    users = (facts or {}).get("users") or []
    return [u for u in users if isinstance(u, dict) and u.get("name")]
