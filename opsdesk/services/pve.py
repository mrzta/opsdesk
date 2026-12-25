"""Proxmox snapshots around patching (docs/PATCHING.md §10).

A Proxmox VE host enrolled in Patching reports its guests (`pve-guests`). Each enrolled
host that is one of those guests (matched by MAC address, else by name, then confirmed by
the admin) gets a snapshot `opsdesk-pre-YYYYMMDD-HHMM` on the Proxmox host before an OS
update starts; if the snapshot fails, the update does not start. After a clean run the
snapshot is kept for a soak period and then deleted; after a failed run it is held until
the admin rolls back or deletes it. Only snapshots OpsDesk made are ever touched (checked
here by our own records and again on the Proxmox host by name and description).
"""

import logging
import time

from opsdesk.errors import HelperError

log = logging.getLogger(__name__)

KEEP_PER_GUEST = 3  # opsdesk-pre-* snapshots kept per guest; older soaking ones go first
SOAK_DAYS_MAX = 30
SNAP_TIMEOUT = 960
NOT_OURS = "was not made by OpsDesk"

GONE_GRACE = 120  # seconds: a guest being deleted may still answer just after it left the listing


def _upper_macs(values):
    return {str(m).upper() for m in values or [] if m}


class ProxmoxSnapshots:
    def __init__(self, svc):
        self.svc = svc  # PatchingService: store, clock, backend, remote ops, events
        self.store = svc.store

    # ------------------------------------------------------------------ inventory
    def _now(self):
        return self.svc._now()

    def _pve_op(self, pve_host, op, input_obj=None, timeout=180):
        if self.svc.is_app(pve_host):
            raise ValueError("%s is a Windows PC, not a Proxmox host." % pve_host.get("name"))
        if self.svc.backend == "fake":
            return self.svc.demo_pve.call(op, input_obj or {}, self._now())
        if self.svc._is_remote(pve_host):
            return self.svc._remote_op(pve_host, op, input_obj=input_obj or {}, timeout=timeout)
        import json

        return self.svc.helper.json(op, input=json.dumps(input_obj or {}).encode(), timeout=timeout)

    def refresh_inventory(self, host, payload):
        """After a status collection: a Proxmox host lists its guests; links are re-matched."""
        if self.svc.is_app(host):
            return None
        if not (payload.get("host") or {}).get("proxmox"):
            if host["id"] in self.store.inventories():
                self.store.drop_inventory(host["id"])
                self.auto_link()
            return None
        try:
            inv = self._pve_op(host, "pve-guests", timeout=180)
        except (HelperError, ValueError) as e:
            log.warning("Proxmox guest list from %s failed: %s", host.get("name"), str(e)[:200])
            return None
        try:  # storage use and node load for the page and the storage-full alert
            inv["stats"] = self.svc.pve_manage.stats(host, fresh=True)
        except (HelperError, ValueError) as e:
            log.warning("Proxmox status from %s failed: %s", host.get("name"), str(e)[:200])
        self.store.save_inventory(host["id"], inv, now=self._now())
        self.auto_link()
        return inv

    def guests(self):
        """Every guest of every Proxmox host: [(pve_host, guest)]."""
        hosts = {h["id"]: h for h in self.store.hosts()}
        out = []
        for pve_id, inv in self.store.inventories().items():
            pve_host = hosts.get(pve_id)
            if pve_host is None or pve_host.get("detached"):
                continue
            for g in inv.get("guests") or []:
                out.append((pve_host, g))
        return out

    def _host_macs(self, host):
        snap = self.store.latest_snapshot(host["id"])
        return _upper_macs((((snap or {}).get("payload") or {}).get("host") or {}).get("macs"))

    def auto_link(self):
        """Suggest a guest for each enrolled host without a confirmed link (MAC, then name)."""
        guests = self.guests()
        taken = {
            (lk["pve_host_id"], lk["node"], lk["kind"], int(lk["vmid"]))
            for lk in self.store.guest_links()
            if lk["confirmed"] and lk["kind"] != "none"
        }
        guests = [
            (ph, g) for ph, g in guests if (ph["id"], g["node"], g["kind"], int(g["vmid"])) not in taken
        ]
        for host in self.store.hosts():
            if host.get("detached") or self.svc.is_app(host):
                continue
            link = self.store.guest_link(host["id"])
            if link and link["confirmed"]:
                continue
            macs = self._host_macs(host)
            match, how = None, ""
            for pve_host, g in guests:
                if pve_host["id"] == host["id"]:
                    continue
                if macs & _upper_macs(g.get("macs")):
                    match, how = (pve_host, g), "mac"
                    break
            if match is None:
                for pve_host, g in guests:
                    if (
                        pve_host["id"] != host["id"]
                        and str(g.get("name") or "").lower() == host["name"].lower()
                    ):
                        match, how = (pve_host, g), "name"
                        break
            if match is None:
                if link and not self._deleted(link, self.store.latest_snapshot(host["id"])):
                    self.store.drop_guest_link(host["id"])
                continue
            pve_host, g = match
            self.store.save_guest_link(
                host["id"],
                pve_host["id"],
                g["node"],
                g["kind"],
                g["vmid"],
                g.get("name") or "",
                how,
                False,
                now=self._now(),
            )

    def _deleted(self, link, snap):
        """Whether the linked guest has left its Proxmox host's listing, and the machine has not answered
        since: then it was deleted. The match is kept, so the screens can say so and offer to remove it."""
        if link["kind"] == "none" or not link["pve_host_id"]:
            return False
        pve_host = self.store.get_host(link["pve_host_id"]) or {}
        inv = self.store.inventories().get(link["pve_host_id"])
        if not inv or not pve_host or pve_host.get("detached"):
            return False
        ids = {(g.get("kind"), int(g.get("vmid") or 0)) for g in inv.get("guests") or []}
        if (link["kind"], int(link["vmid"])) in ids:
            return False  # still there, perhaps on another node
        # An answer from after the listing: it runs somewhere else now.
        return not (snap and snap.get("ok", True) and int(snap["ts"]) > int(inv.get("ts") or 0) + GONE_GRACE)

    def gone(self, host, snap):
        """Why a machine that no longer answers is gone for good, in one sentence; empty when it is not."""
        if not snap or snap.get("ok", True):
            return ""
        link = self.store.guest_link(host["id"])
        if not link or not self._deleted(link, snap):
            return ""
        what = "Virtual machine" if link["kind"] == "qemu" else "Container"
        return "%s %d is no longer on %s." % (
            what,
            int(link["vmid"]),
            (self.store.get_host(link["pve_host_id"]) or {}).get("name") or "its Proxmox host",
        )

    def find_guest(self, link):
        if not link or link.get("kind") == "none":
            return None
        inv = self.store.inventories().get(link["pve_host_id"]) or {}
        for g in inv.get("guests") or []:
            if (
                g.get("node") == link["node"]
                and g.get("kind") == link["kind"]
                and int(g.get("vmid") or 0) == link["vmid"]
            ):
                return g
        return None

    # ------------------------------------------------------------------ view
    def view(self, host):
        """What the host page shows: guest link, why a snapshot is (not) possible, snapshots."""
        link = self.store.guest_link(host["id"])
        guest = self.find_guest(link)
        hosts = {h["id"]: h for h in self.store.hosts()}
        pve_host = hosts.get(link["pve_host_id"]) if link and link.get("kind") != "none" else None
        inv = self.store.inventories().get(host["id"])
        choices = [
            {
                "value": "%s/%s/%s/%d" % (ph["id"], g["node"], g["kind"], int(g["vmid"])),
                "label": "%s on %s (%s %d)"
                % (g.get("name") or "?", ph["name"], "VM" if g["kind"] == "qemu" else "CT", int(g["vmid"])),
            }
            for ph, g in self.guests()
            if ph["id"] != host["id"]
        ]
        reason = ""
        if not link or link.get("kind") == "none":
            reason = "Not a Proxmox guest that OpsDesk knows about."
        elif not link["confirmed"]:
            reason = "Confirm the Proxmox guest first."
        elif guest is None:
            reason = "%s no longer lists this guest." % (pve_host or {}).get("name", "The Proxmox host")
        elif guest.get("blockers"):
            reason = "Proxmox cannot snapshot it: %s." % "; ".join(guest["blockers"])
        elif not link["snapshot_on"]:
            reason = "Snapshots before patching are switched off for this host."
        listing = None
        if inv is not None:
            linked = {
                (lk["node"], lk["kind"], lk["vmid"]): hosts.get(lk["host_id"])
                for lk in self.store.guest_links()
            }
            listing = {
                "version": inv.get("version") or "",
                "ts": inv.get("ts") or 0,
                "guests": [
                    dict(g, host=linked.get((g["node"], g["kind"], int(g["vmid"]))))
                    for g in inv.get("guests") or []
                ],
            }
        return {
            "link": link,
            "guest": guest,
            "pve_host": pve_host,
            "will_snapshot": bool(
                link and link["confirmed"] and guest and not guest.get("blockers") and link["snapshot_on"]
            ),
            "reason": reason,
            "choices": choices,
            "snaps": self.store.vm_snaps(host["id"], limit=10),
            "inventory": listing,
        }

    # ------------------------------------------------------------------ admin choices
    def confirm(self, host, choice):
        """choice: 'pve_host_id/node/kind/vmid' from the list, or 'none' (not a guest)."""
        now = self._now()
        if choice == "none":
            self.store.save_guest_link(host["id"], "", "", "none", 0, "", "manual", True, now=now)
            return None
        for ph, g in self.guests():
            value = "%s/%s/%s/%d" % (ph["id"], g["node"], g["kind"], int(g["vmid"]))
            if value == choice and ph["id"] != host["id"]:
                for other in self.store.guest_links():
                    same_guest = (other["pve_host_id"], other["node"], other["kind"], int(other["vmid"])) == (
                        ph["id"],
                        g["node"],
                        g["kind"],
                        int(g["vmid"]),
                    )
                    if same_guest and other["confirmed"] and other["host_id"] != host["id"]:
                        taken_by = self.store.get_host(other["host_id"]) or {}
                        raise ValueError(
                            "That guest is already %s." % (taken_by.get("name") or "another host")
                        )
                link = self.store.guest_link(host["id"])
                same = link and (link["pve_host_id"], link["node"], link["kind"], link["vmid"]) == (
                    ph["id"],
                    g["node"],
                    g["kind"],
                    int(g["vmid"]),
                )
                how = link["how"] if same else "manual"
                self.store.save_guest_link(
                    host["id"],
                    ph["id"],
                    g["node"],
                    g["kind"],
                    g["vmid"],
                    g.get("name") or "",
                    how,
                    True,
                    now=now,
                )
                return g
        raise ValueError("Choose a guest from the list.")

    def set_options(self, host, snapshot_on, vmstate, soak_days):
        if not self.store.guest_link(host["id"]):
            raise ValueError("This host is not linked to a Proxmox guest.")
        try:
            soak = int(soak_days)
        except TypeError, ValueError:
            raise ValueError("Keep for must be a number of days.") from None
        if not 1 <= soak <= SOAK_DAYS_MAX:
            raise ValueError("Keep for must be between 1 and %d days." % SOAK_DAYS_MAX)
        self.store.set_link_options(host["id"], snapshot_on, vmstate, soak, now=self._now())

    # ------------------------------------------------------------------ around a run
    def before_run(self, host, run_id):
        """Take the snapshot (or say why not). Returns the snapshot row id, or None when no
        snapshot applies. Raises HelperError when it applies but fails: no update then."""
        v = self.view(host)
        if not v["will_snapshot"]:
            return None
        link, guest, pve_host = v["link"], v["guest"], v["pve_host"]
        name = time.strftime("opsdesk-pre-%Y%m%d-%H%M", time.gmtime(self._now()))
        if name in {s["name"] for s in guest.get("snapshots") or []} or name in {
            s["name"] for s in self.store.vm_snaps(host["id"], live_only=True)
        }:
            raise HelperError("a snapshot named %s already exists; try again in a minute" % name)
        vmstate = bool(link["vmstate"]) and link["kind"] == "qemu"
        snap_id = self.store.add_vm_snap(link, name, vmstate, run_id, "pending", now=self._now())
        req = {
            "node": link["node"],
            "kind": link["kind"],
            "vmid": link["vmid"],
            "name": name,
            "vmstate": vmstate,
        }
        started = time.monotonic()
        try:
            self._pve_op(pve_host, "pve-snapshot", req, timeout=SNAP_TIMEOUT)
        except (HelperError, ValueError) as e:
            self.store.set_vm_snap(snap_id, "failed", detail=str(e), now=self._now())
            log.warning(
                "snapshot %s of %s on %s failed: %s", name, host["name"], pve_host["name"], str(e)[:300]
            )
            self.svc._emit(
                "patch_snapshot_failed",
                "%s: snapshot before patching failed — %s" % (host["name"], str(e)[:200]),
            )
            raise HelperError(
                "Snapshot on %s failed, so the update did not start: %s" % (pve_host["name"], e)
            ) from e
        self.store.set_vm_snap(snap_id, "kept", now=self._now())
        log.info(
            "snapshot %s of %s taken on %s in %.0f s",
            name,
            host["name"],
            pve_host["name"],
            time.monotonic() - started,
        )
        self._cap(host)
        return snap_id

    def after_run(self, host, snap_id, ok, why=""):
        """Clean run: soak, then delete. Failed run (or regressions): hold for the admin."""
        if not snap_id:
            return
        link = self.store.guest_link(host["id"]) or {}
        now = self._now()
        if ok:
            soak = int(link.get("soak_days") or 3)
            self.store.set_vm_snap(snap_id, "kept", expires=now + soak * 86400, now=now)
        else:
            self.store.set_vm_snap(snap_id, "held", expires=0, detail=why, now=now)
            self.svc._emit(
                "patch_snapshot_held",
                "%s: update failed; snapshot kept for a rollback — %s" % (host["name"], why[:200]),
            )

    def hold_latest(self, host, why):
        """A reboot after patching did not come back: hold the run's snapshot."""
        for s in self.store.vm_snaps(host["id"], live_only=True, limit=1):
            if s["state"] == "kept" and self._now() - s["created"] < 2 * 86400:
                self.store.set_vm_snap(s["id"], "held", expires=0, detail=why, now=self._now())

    # ------------------------------------------------------------------ admin actions
    def _live_snap(self, host, snap_id):
        s = self.store.vm_snap(int(snap_id))
        if not s or s["host_id"] != host["id"] or s["state"] not in ("kept", "held", "rolled_back"):
            raise ValueError("That snapshot is not available.")
        pve_host = self.store.get_host(s["pve_host_id"])
        if not pve_host or pve_host.get("detached"):
            raise ValueError("The Proxmox host of that snapshot is no longer enrolled.")
        return s, pve_host

    def rollback(self, host, snap_id, actor=""):
        s, pve_host = self._live_snap(host, snap_id)
        req = {"node": s["node"], "kind": s["kind"], "vmid": s["vmid"], "name": s["name"]}
        try:
            self._pve_op(pve_host, "pve-rollback", req, timeout=120)
        except (HelperError, ValueError) as e:
            self.store.record_run(
                host["id"],
                "snapshot",
                "rollback",
                "failed",
                summary=str(e)[:500],
                actor=actor,
                now=self._now(),
            )
            raise
        now = self._now()
        soak = int((self.store.guest_link(host["id"]) or {}).get("soak_days") or 3)
        self.store.set_vm_snap(s["id"], "rolled_back", expires=now + soak * 86400, now=now)
        self.store.record_run(
            host["id"],
            "snapshot",
            "rollback",
            "ok",
            summary="Rolled back to %s on %s; the guest restarts" % (s["name"], pve_host["name"]),
            actor=actor,
            now=now,
        )
        self.svc._emit("patch_rollback", "%s: rolled back to %s" % (host["name"], s["name"]))
        return s

    def delete(self, host, snap_id, actor="", reason="deleted by the admin"):
        s, pve_host = self._live_snap(host, snap_id)
        self._delete(s, pve_host, reason)
        self.store.record_run(
            host["id"],
            "snapshot",
            "delete",
            "ok",
            summary="Deleted %s (%s)" % (s["name"], reason),
            actor=actor,
            now=self._now(),
        )
        return s

    def _delete(self, s, pve_host, reason):
        req = {"node": s["node"], "kind": s["kind"], "vmid": s["vmid"], "name": s["name"]}
        try:
            self._pve_op(pve_host, "pve-snapshot-delete", req, timeout=SNAP_TIMEOUT)
        except (HelperError, ValueError) as e:
            if NOT_OURS in str(e):  # gone on the host (or not ours): never retry, never touch
                self.store.set_vm_snap(s["id"], "gone", detail=str(e), now=self._now())
                return
            raise
        self.store.set_vm_snap(s["id"], "deleted", detail=reason, now=self._now())
        log.info("snapshot %s (vm %s on %s) deleted: %s", s["name"], s["vmid"], pve_host["name"], reason)

    def _cap(self, host):
        """At most KEEP_PER_GUEST of our snapshots per guest: drop the oldest that are not held."""
        live = self.store.vm_snaps(host["id"], live_only=True, limit=100)
        extra = len(live) - KEEP_PER_GUEST
        for s in reversed(live):
            if extra <= 0:
                break
            if s["state"] == "held":
                continue
            pve_host = self.store.get_host(s["pve_host_id"])
            if not pve_host:
                continue
            try:
                self._delete(s, pve_host, "more than %d kept" % KEEP_PER_GUEST)
                extra -= 1
            except (HelperError, ValueError) as e:
                log.warning("pruning snapshot %s of %s failed: %s", s["name"], host["name"], str(e)[:200])

    def prune_due(self):
        """Collector pass: delete soaked snapshots (never held ones)."""
        now = self._now()
        hosts = {h["id"]: h for h in self.store.hosts()}
        for s in self.store.vm_snaps(live_only=True, limit=500):
            if s["state"] == "held" or not s["expires"] or s["expires"] > now:
                continue
            pve_host = hosts.get(s["pve_host_id"])
            if not pve_host:
                continue
            try:
                self._delete(s, pve_host, "soak period over")
            except (HelperError, ValueError) as e:
                log.warning("deleting soaked snapshot %s failed: %s", s["name"], str(e)[:200])
