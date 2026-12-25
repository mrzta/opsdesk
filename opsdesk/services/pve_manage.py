"""Proxmox management from OpsDesk (docs/PROXMOX.md): live resources, guest power, manual
snapshots and backups, and managing VMs/containers on enrolled Proxmox VE hosts.

Everything goes through opsdesk-remote ops on the Proxmox host (`pve-*`); this module checks
the guest exists in the host's last listing, refuses what would cut OpsDesk off without warning,
records every action on the Proxmox host's history and Activity, and refreshes the listing.
Rollback and delete only ever touch snapshots OpsDesk made (checked again on the host).
"""

import logging
import re
import threading
import time

from opsdesk.errors import HelperError
from opsdesk.patching_store import is_own_host

log = logging.getLogger(__name__)

STATS_TTL = 10  # seconds: several open tabs cost one SSH round trip
STORAGE_FULL = 0.9
BACKUP_STALE_DAYS = 7
NOTE_MAX = 80
DO_POLL_SECONDS = 3
DO_MAX_SECONDS = 6 * 3600
DO_MAX_FAILED_POLLS = 5
DO_GONE = "The Proxmox server lost track of it; look at its tasks"


# Settings of the guest OpsDesk runs in that are never changed or removed: its disks and network.
OWN_GUEST_KEYS = re.compile(r"(?:net|ipconfig|scsi|sata|virtio|ide|mp)[0-9]+|rootfs|efidisk0|tpmstate0|cdrom")
OWN_GUEST_ACTIONS = ("migrate", "template", "volume_remove", "firewall_rule_change", "firewall_rule_remove")


OWN_HOST_SPARE_MB = 2048  # left for Proxmox itself: a guest that leaves less may not start again


def memory_mb(value):
    """The size in a guest's memory setting (8192, "8192", "current=8192" or its parts); 0 when unreadable."""
    if isinstance(value, dict):
        value = value.get("current")
    for part in str(value if value is not None else "").split(","):
        name, eq, size = part.strip().rpartition("=")
        if (not eq or name == "current") and size.isdigit():
            return int(size)
    return 0


class PveRefused(ValueError):
    """The Proxmox host would not do it, with a stable code (and the warnings to accept)."""

    def __init__(self, message, code="invalid_input", risks=None):
        super().__init__(message)
        self.code = code
        self.risks = list(risks or [])


def checked(out):
    if isinstance(out, dict) and out.get("ok") is False:
        raise PveRefused(
            str(out.get("message") or "Proxmox refused."),
            str(out.get("code") or "invalid_input"),
            out.get("risks"),
        )
    return out


class ProxmoxManager:
    def __init__(self, svc):
        self.svc = svc
        self.store = svc.store
        self._stats_cache = {}
        self._schema_cache = {}
        self._lock = threading.Lock()

    def _now(self):
        return self.svc._now()

    def _op(self, pve_host, op, input_obj=None, timeout=180):
        if self.svc.backend == "fake":
            return self.svc.demo_pve.call(op, input_obj or {}, self._now())
        return self.svc.pve._pve_op(pve_host, op, input_obj or {}, timeout=timeout)

    # ------------------------------------------------------------------ reading
    def inventory(self, pve_host):
        return self.store.inventories().get(pve_host["id"])

    def stats(self, pve_host, fresh=False):
        """Live resources (cached STATS_TTL seconds per Proxmox host)."""
        now = time.monotonic()
        with self._lock:
            hit = self._stats_cache.get(pve_host["id"])
            if hit and not fresh and now - hit[0] < STATS_TTL:
                return hit[1]
        data = self._op(pve_host, "pve-stats", timeout=60)
        with self._lock:
            self._stats_cache[pve_host["id"]] = (now, data)
        return data

    def guest(self, pve_host, node, kind, vmid):
        inv = self.inventory(pve_host) or {}
        for g in inv.get("guests") or []:
            if g.get("node") == node and g.get("kind") == kind and int(g.get("vmid") or 0) == int(vmid):
                return g
        raise ValueError("That guest is not in %s's last listing; refresh the page." % pve_host["name"])

    def linked_host(self, pve_host, g):
        for lk in self.store.guest_links():
            if (lk["pve_host_id"], lk["node"], lk["kind"], int(lk["vmid"])) == (
                pve_host["id"],
                g["node"],
                g["kind"],
                int(g["vmid"]),
            ):
                return self.store.get_host(lk["host_id"])
        return None

    def is_this_server(self, pve_host, g):
        """Whether this guest runs OpsDesk: by its confirmed link, or, so that a missing or wrong link
        never lifts the protection, by carrying the same name as this server."""
        h = self.linked_host(pve_host, g)
        if is_own_host(h):
            return True
        local = self.store.get_host("local") or {}
        name = str(local.get("name") or "").split(".")[0].lower()
        return bool(name) and str(g.get("name") or "").split(".")[0].lower() == name

    # ------------------------------------------------------------------ detail reads
    def guest_detail(self, pve_host, node, kind, vmid):
        self.guest(pve_host, node, kind, vmid)
        req = {"node": node, "kind": kind, "vmid": int(vmid)}
        return self._op(pve_host, "pve-guest", req, timeout=120)

    def options(self, pve_host, node):
        return self._op(pve_host, "pve-options", {"node": node}, timeout=120)

    def content(self, pve_host, node, storage, content):
        req = {"node": node, "storage": storage, "content": content}
        return self._op(pve_host, "pve-content", req, timeout=120)

    def appliances(self, pve_host, node):
        return self._op(pve_host, "pve-appliances", {"node": node}, timeout=120)

    def tasks(self, pve_host, node, vmid=None):
        req = {"node": node}
        if vmid is not None:
            req["vmid"] = int(vmid)
        return self._op(pve_host, "pve-tasks", req, timeout=120)

    def task_log(self, pve_host, node, upid):
        req = {"node": node, "upid": upid}
        return self._op(pve_host, "pve-task-log", req, timeout=120)

    # ------------------------------------------------------------------ settings (forms from the schema)
    def schema(self, pve_host, kind):
        """The host's description of a guest's settings, kept per host and Proxmox version."""
        key = (pve_host["id"], kind, str((self.inventory(pve_host) or {}).get("version") or ""))
        with self._lock:
            hit = self._schema_cache.get(key)
        if hit is None:
            hit = checked(self._op(pve_host, "pve-schema", {"kind": kind}, timeout=120))
            with self._lock:
                self._schema_cache[key] = hit
        return hit

    def guest_read(self, pve_host, op, node, kind, vmid):
        """pve-config or pve-firewall of one listed guest."""
        self.guest(pve_host, node, kind, vmid)
        req = {"node": node, "kind": kind, "vmid": int(vmid)}
        return checked(self._op(pve_host, op, req, timeout=120))

    def choices(self, pve_host, node):
        return checked(self._op(pve_host, "pve-choices", {"node": node}, timeout=120))

    def config_set(self, pve_host, node, kind, vmid, digest, changes, remove, accept, actor=""):
        g = self.guest(pve_host, node, kind, vmid)
        if self.is_this_server(pve_host, g):
            if any(OWN_GUEST_KEYS.fullmatch(str(k)) for k in [*changes, *remove]):
                raise ValueError("OpsDesk cannot change disks or network of the server it runs on.")
            if "memory" in changes or "memory" in remove:
                now = self.guest_read(pve_host, "pve-config", node, kind, vmid)
                present = (
                    memory_mb((now.get("values") or {}).get("memory")) or int(g.get("maxmem") or 0) >> 20
                )
                self._own_memory(pve_host, node, present, memory_mb(changes.get("memory")))
        req = {
            "node": node,
            "kind": kind,
            "vmid": int(vmid),
            "digest": str(digest),
            "set": changes,
            "remove": list(remove),
            "accept": list(accept),
        }
        names = ", ".join(sorted({str(k) for k in [*changes, *remove]}))
        summary = "Changed %s on %s" % (names, g["name"])
        res = self._quiet(pve_host, "config_set", "pve-config-set", req, summary, actor)
        return g, res

    def _own_memory(self, pve_host, node, present, wanted):
        """More memory is fine for the server OpsDesk runs on, up to what the Proxmox host can spare:
        if it could not start again, the VPN and OpsDesk would be gone with it."""
        if not present or wanted < present:
            raise ValueError("OpsDesk cannot lower memory on the server it runs on.")
        try:
            nodes = (self.stats(pve_host) or {}).get("nodes") or []
        except HelperError:
            nodes = []  # Proxmox itself still checks the setting
        total = next((int(n.get("maxmem") or 0) >> 20 for n in nodes if n.get("node") == node), 0)
        most = total - OWN_HOST_SPARE_MB
        if total and wanted > max(most, present):
            raise ValueError(
                "%s has %d MiB of memory in all and needs some for itself. Choose %d or less, "
                "or this server may not start again." % (pve_host["name"], total, max(most, present))
            )

    def action(self, container, pve_host, node, kind, vmid, action, params, confirm, actor=""):
        from opsdesk.helper import PVE_LONG_ACTIONS

        g = self.guest(pve_host, node, kind, vmid)
        if self.is_this_server(pve_host, g):
            self._own_guest_action(action, params)
        req = {
            "node": node,
            "kind": kind,
            "vmid": int(vmid),
            "action": action,
            "params": params,
            "confirm": confirm,
        }
        named = ", ".join(sorted(str(k) for k in params))
        summary = "%s on %s%s" % (action.replace("_", " "), g["name"], " (%s)" % named if named else "")
        summary = summary[0].upper() + summary[1:]
        if action in PVE_LONG_ACTIONS:
            res = self.start_do(container, pve_host, action, req, summary, actor, op="pve-action")
        else:
            res = self._quiet(pve_host, action, "pve-action", req, summary, actor)
        return g, res

    def _own_guest_action(self, action, params):
        blocks = False
        if action == "firewall_options":
            removed = params.get("remove") or []
            blocks = (
                str(params.get("enable") or "0") not in ("0", "False")
                or str(params.get("ipfilter") or "0") not in ("0", "False")
                or any(params.get(k) not in (None, "ACCEPT") for k in ("policy_in", "policy_out"))
                or any(k in removed for k in ("policy_in", "policy_out"))
            )
        elif action == "firewall_rule_add":
            blocks = params.get("action") != "ACCEPT"
        if blocks or action in OWN_GUEST_ACTIONS:
            raise ValueError("OpsDesk cannot do this to the server it runs on: it could cut OpsDesk off.")

    def _quiet(self, pve_host, action, op, req, summary, actor):
        """One change now. Proxmox's error text is not kept: it can repeat the values sent."""
        try:
            res = checked(self._op(pve_host, op, req, timeout=360))
        except HelperError, ValueError:
            self._record(pve_host, action, "failed", summary, actor)
            log.warning("Proxmox %s on %s failed: %s", action, pve_host["name"], summary)
            raise
        self._record(pve_host, action, "ok", summary, actor)
        log.info("Proxmox %s on %s: %s", action, pve_host["name"], summary)
        self._refresh(pve_host)
        return res

    # ------------------------------------------------------------------ writes
    def set_config(self, pve_host, node, kind, vmid, digest, changes, actor=""):
        g = self.guest(pve_host, node, kind, vmid)
        if not isinstance(changes, dict):
            raise ValueError("Settings must be an object.")
        if self.is_this_server(pve_host, g):
            if "net" in changes or "cdrom" in changes:
                raise ValueError(
                    "OpsDesk cannot change network or CD drive settings on the server it runs on."
                )
            if "memory" in changes:
                present = 0
                try:
                    detail = self.guest_detail(pve_host, node, kind, vmid) or {}
                    cfg = detail.get("config") or {}
                    present = memory_mb(cfg.get("memory"))
                except HelperError, ValueError, TypeError, AttributeError:
                    present = 0
                if present <= 0:
                    present = int(g.get("maxmem") or 0) >> 20
                self._own_memory(pve_host, node, present, memory_mb(changes.get("memory")))
        req = {
            "node": node,
            "kind": kind,
            "vmid": int(vmid),
            "digest": str(digest),
            "set": changes,
        }
        summary = "Changed %s on %s" % (", ".join(sorted(changes)), g["name"])
        res = self._run(pve_host, "set", "pve-set", req, summary, actor, timeout=120)
        self._refresh(pve_host)
        return res

    def resize(self, pve_host, node, kind, vmid, disk, add_gb, actor=""):
        g = self.guest(pve_host, node, kind, vmid)
        req = {"node": node, "kind": kind, "vmid": int(vmid), "disk": disk, "add_gb": int(add_gb)}
        summary = "Grew disk %s of %s by %d GB" % (disk, g["name"], int(add_gb))
        res = self._run(pve_host, "resize", "pve-resize", req, summary, actor, timeout=300)
        self._refresh(pve_host)
        return res

    def start_do(self, container, pve_host, do, req, summary, actor="", op="pve-do", after=None):
        """Start one detached Proxmox change, then watch its job until done or failed. `after` runs only
        once Proxmox has finished it, and returns a sentence for the job."""
        from opsdesk.core import jobs as core_jobs

        if not isinstance(req, dict):
            raise ValueError("Request must be an object.")
        node = str(req.get("node") or "")
        kind = str(req.get("kind") or "")
        vmid = req.get("vmid")
        this_guest = False
        if do == "delete" or (do == "restore" and req.get("overwrite")):
            this_guest = self.is_this_server(pve_host, self.guest(pve_host, node, kind, vmid))
        if do == "delete" and this_guest:
            raise ValueError("OpsDesk cannot delete the server it runs on.")
        if do == "restore" and req.get("overwrite") and this_guest:
            raise ValueError("OpsDesk cannot restore over the server it runs on.")
        if do == "clone" and req.get("newid") not in (None, ""):
            target = req.get("newid")
        elif vmid not in (None, ""):
            target = vmid
        else:
            target = do
            for key in ("filename", "template", "volid", "name"):
                if req.get(key) not in (None, ""):
                    target = req[key]
                    break
        job_kind = "pve:%s:%s" % (pve_host["id"], target)
        record = core_jobs.claim(container, job_kind, summary)
        try:
            try:
                started = checked(self._op(pve_host, op, req, timeout=60))
            except (HelperError, ValueError) as e:
                why = "" if op != "pve-do" or req.get("extra") else " — %s" % e
                self._record(pve_host, do, "failed", summary + why, actor)
                log.warning("Proxmox %s on %s failed: %s", do, pve_host["name"], summary + why[:300])
                raise
            job = str((started or {}).get("job") or "")
            if not job:
                self._record(pve_host, do, "failed", "%s — no job id was returned" % summary, actor)
                raise HelperError("Proxmox did not start the change.")
        except BaseException as e:
            core_jobs.fail_claimed(container, job_kind, str(e) or type(e).__name__)
            raise

        def poll(_container):
            deadline = time.monotonic() + DO_MAX_SECONDS
            failures = 0
            while True:
                out = None
                try:
                    out = self._op(pve_host, "pve-job", {"job": job}, timeout=60)
                    failures = 0
                except (HelperError, ValueError) as e:
                    failures += 1
                    if failures > DO_MAX_FAILED_POLLS:
                        msg = "Lost contact with %s while waiting for the change: %s" % (
                            pve_host["name"],
                            e,
                        )
                        self._record(pve_host, do, "failed", "%s — %s" % (summary, msg), actor)
                        self._refresh(pve_host)
                        raise HelperError(msg) from e
                    if time.monotonic() > deadline:
                        msg = "Proxmox is still running this change after 6 hours; look at its tasks"
                        self._record(pve_host, do, "failed", "%s — %s" % (summary, msg), actor)
                        self._refresh(pve_host)
                        raise HelperError(msg) from e
                    time.sleep(DO_POLL_SECONDS)
                    continue
                state = str((out or {}).get("state") or "")
                detail = str((out or {}).get("detail") or "").strip()
                if state == "running":
                    core_jobs.tell(job_kind, (detail or "Running")[:300])
                    if time.monotonic() > deadline:
                        msg = "Proxmox is still running this change after 6 hours; look at its tasks"
                        self._record(pve_host, do, "failed", "%s — %s" % (summary, msg), actor)
                        self._refresh(pve_host)
                        raise HelperError(msg)
                    time.sleep(DO_POLL_SECONDS)
                    continue
                if state == "done":
                    self._record(pve_host, do, "ok", summary, actor)
                    self._refresh(pve_host)
                    said = after() if after else ""
                    return "%s. %s" % (detail or summary, said) if said else detail or summary
                msg = DO_GONE if state == "gone" else detail or "The Proxmox task failed; look at its tasks"
                self._record(pve_host, do, "failed", "%s — %s" % (summary, msg), actor)
                self._refresh(pve_host)
                raise HelperError(msg)

        try:
            core_jobs.run_claimed(container, job_kind, summary, poll)
        except BaseException as e:
            core_jobs.fail_claimed(container, job_kind, str(e) or type(e).__name__)
            raise
        return {"job": job, "kind": job_kind, "label": summary, "started": record}

    def view(self, pve_host):
        """Template data for the Proxmox page (from the last listing; live numbers via JS)."""
        inv = self.inventory(pve_host) or {}
        backups = inv.get("backups") or {}
        by_vmid = backups.get("by_vmid") or {}
        covered = backups.get("covered") or {}
        now = self._now()
        guests = []
        for g in inv.get("guests") or []:
            b = by_vmid.get(str(g["vmid"])) or {}
            notes = str(b.get("notes") or "")
            guests.append(
                dict(
                    g,
                    host=self.linked_host(pve_host, g),
                    this_server=self.is_this_server(pve_host, g),
                    backup=b,
                    backup_age_days=(now - int(b["last"])) // 86400 if b.get("last") else None,
                    backup_other_guest=bool(
                        notes and g.get("name") and g["name"].lower() not in notes.lower()
                    ),
                    job=covered.get(str(g["vmid"])),
                )
            )
        return {
            "inventory": inv,
            "guests": guests,
            "jobs": backups.get("jobs") or [],
            "backup_storages": inv.get("backup_storages") or [],
            "stats": inv.get("stats") or {},
        }

    # ------------------------------------------------------------------ actions
    def _record(self, pve_host, action, result, summary, actor):
        self.store.record_run(
            pve_host["id"], "pve", action, result, summary=summary[:500], actor=actor, now=self._now()
        )
        if result == "ok":
            self.svc._emit("pve_" + action, "%s: %s" % (pve_host["name"], summary[:300]))

    def _refresh(self, pve_host):
        with self._lock:
            self._stats_cache.pop(pve_host["id"], None)
        snap = self.store.latest_snapshot(pve_host["id"])
        payload = dict((snap or {}).get("payload") or {})
        payload.setdefault("host", {})["proxmox"] = True
        try:
            self.svc.pve.refresh_inventory(pve_host, payload)
        except Exception as e:  # noqa: BLE001 - the action itself is done
            log.warning("Proxmox listing of %s after an action failed: %s", pve_host["name"], e)

    def _run(self, pve_host, action, op, req, summary, actor, timeout=300):
        try:
            res = self._op(pve_host, op, req, timeout=timeout)
        except (HelperError, ValueError) as e:
            self._record(pve_host, action, "failed", "%s — %s" % (summary, e), actor)
            log.warning("Proxmox %s on %s failed: %s", action, pve_host["name"], str(e)[:300])
            raise
        self._record(pve_host, action, "ok", summary, actor)
        log.info("Proxmox %s on %s: %s", action, pve_host["name"], summary)
        return res

    def power(self, pve_host, node, kind, vmid, action, actor="", confirm=""):
        g = self.guest(pve_host, node, kind, vmid)
        if action not in ("start", "shutdown", "reboot", "stop", "suspend", "resume", "reset"):
            raise ValueError("Unknown power action.")
        if action in ("suspend", "resume", "reset") and kind != "qemu":
            raise ValueError("Suspend, resume and reset are only available for virtual machines.")
        this = self.is_this_server(pve_host, g)
        if this and action in ("suspend", "reset"):
            raise ValueError(
                "OpsDesk cannot suspend or reset the server it runs on; shut it down or restart it."
            )
        if this and action in ("shutdown", "stop", "reboot", "resume") and confirm != g["name"]:
            raise ValueError("%s is the server running OpsDesk: type its name to confirm." % g["name"])
        label = {
            "start": "Started",
            "shutdown": "Shut down",
            "reboot": "Rebooted",
            "stop": "Stopped (forced)",
            "suspend": "Suspended",
            "resume": "Resumed",
            "reset": "Reset",
        }[action]
        req = {"node": node, "kind": kind, "vmid": int(vmid), "action": action, "detach": this}
        res = self._run(
            pve_host, "power", "pve-power", req, "%s %s (%s %d)" % (label, g["name"], kind, int(vmid)), actor
        )
        if not this:
            self._refresh(pve_host)
        return g, res

    def snapshot(self, pve_host, node, kind, vmid, note="", vmstate=False, actor=""):
        g = self.guest(pve_host, node, kind, vmid)
        if g.get("blockers"):
            raise ValueError("Proxmox cannot snapshot %s: %s." % (g["name"], "; ".join(g["blockers"])))
        name = time.strftime("opsdesk-manual-%Y%m%d-%H%M", time.gmtime(self._now()))
        if name in {s["name"] for s in g.get("all_snapshots") or []}:
            raise ValueError("A snapshot named %s already exists; try again in a minute." % name)
        note = str(note or "").strip()[:NOTE_MAX]
        req = {
            "node": node,
            "kind": kind,
            "vmid": int(vmid),
            "name": name,
            "vmstate": bool(vmstate) and kind == "qemu",
            "note": note,
        }
        self._run(
            pve_host,
            "snapshot",
            "pve-snapshot",
            req,
            "Snapshot %s of %s%s" % (name, g["name"], (": " + note) if note else ""),
            actor,
            timeout=960,
        )
        self._refresh(pve_host)
        return name

    def _ours(self, g, name):
        snap = next((s for s in g.get("all_snapshots") or [] if s["name"] == name), None)
        if not snap or not snap.get("ours"):
            raise ValueError(
                "OpsDesk only rolls back or deletes snapshots it made; manage %s in Proxmox." % name
            )
        return snap

    def rollback(self, pve_host, node, kind, vmid, name, confirm="", actor=""):
        g = self.guest(pve_host, node, kind, vmid)
        self._ours(g, name)
        if confirm != g["name"]:
            raise ValueError("Type the guest name to confirm the rollback.")
        req = {"node": node, "kind": kind, "vmid": int(vmid), "name": name}
        self._run(
            pve_host,
            "rollback",
            "pve-rollback",
            req,
            "Rolled %s back to %s; it restarts" % (g["name"], name),
            actor,
            timeout=120,
        )
        self._mark_patch_snap(pve_host, g, name, "rolled_back")
        self._refresh(pve_host)
        return g

    def delete_snapshot(self, pve_host, node, kind, vmid, name, actor=""):
        g = self.guest(pve_host, node, kind, vmid)
        self._ours(g, name)
        req = {"node": node, "kind": kind, "vmid": int(vmid), "name": name}
        self._run(
            pve_host,
            "snapshot_delete",
            "pve-snapshot-delete",
            req,
            "Deleted snapshot %s of %s" % (name, g["name"]),
            actor,
            timeout=960,
        )
        self._mark_patch_snap(pve_host, g, name, "deleted")
        self._refresh(pve_host)
        return g

    def _mark_patch_snap(self, pve_host, g, name, state):
        """Keep the patching records (§15) in step when the same snapshot is handled here."""
        for s in self.store.vm_snaps(live_only=True, limit=500):
            if (s["pve_host_id"], s["vmid"], s["name"]) == (pve_host["id"], int(g["vmid"]), name):
                self.store.set_vm_snap(s["id"], state, detail="from the Proxmox page", now=self._now())

    def backup(self, pve_host, node, kind, vmid, storage, mode="snapshot", actor=""):
        g = self.guest(pve_host, node, kind, vmid)
        if storage not in (self.inventory(pve_host) or {}).get("backup_storages", []):
            raise ValueError("Choose a storage that takes backups.")
        if mode not in ("snapshot", "suspend", "stop"):
            raise ValueError("Backup mode must be snapshot, suspend or stop.")
        req = {"node": node, "kind": kind, "vmid": int(vmid), "storage": storage, "mode": mode}
        self._run(
            pve_host,
            "backup",
            "pve-backup",
            req,
            "Backup of %s to %s started (%s mode)" % (g["name"], storage, mode),
            actor,
            timeout=120,
        )
        with self._lock:
            self._stats_cache.pop(pve_host["id"], None)
        return g

    # ------------------------------------------------------------------ alerts
    def alert_conditions(self, now):
        """{key: (active, label)} for alerts: a storage over 90% full, guests without a
        backup in BACKUP_STALE_DAYS days (only on Proxmox hosts that have backup storage)."""
        out = {}
        hosts = {
            h["id"]: h for h in self.store.hosts() if not h.get("detached") and h.get("transport") != "app"
        }
        for hid, inv in self.store.inventories().items():
            host = hosts.get(hid)
            if not host:
                continue
            full = [
                "%s %d%%" % (s["storage"], round(100 * s["used"] / s["total"]))
                for s in (inv.get("stats") or {}).get("storages") or []
                if s.get("total") and s["used"] / s["total"] >= STORAGE_FULL
            ]
            out["pve_storage_full:%s" % hid] = (
                bool(full),
                "%s (%s)" % (host["name"], ", ".join(full)) if full else host["name"],
            )
            if inv.get("backup_storages"):
                by_vmid = (inv.get("backups") or {}).get("by_vmid") or {}
                stale = []
                for g in inv.get("guests") or []:
                    last = int((by_vmid.get(str(g["vmid"])) or {}).get("last") or 0)
                    if now - last > BACKUP_STALE_DAYS * 86400:
                        stale.append(g.get("name") or str(g["vmid"]))
                label = "%s (%s)" % (host["name"], ", ".join(stale)) if stale else host["name"]
                out["pve_backup_stale:%s" % hid] = (bool(stale), label)
        return out
