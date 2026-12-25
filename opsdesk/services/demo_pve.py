"""Fake Proxmox backend for the demo (fake backend): believable guests, storage, tasks and
changes kept in memory. Every new Proxmox operation answers from here, so the Proxmox page
works end to end without a real Proxmox host."""

import copy
import hashlib
import json
import time

from opsdesk.errors import HelperError
from opsdesk.helper import (
    pve_edit_net,
    pve_list_snapshots,
    pve_parse_disks,
    pve_parse_nets,
    pve_snapshot_blockers,
)
from opsdesk.services import demo_pve_settings

GIB = 1 << 30
JOB_SECONDS = 4.0


def _initial_state():
    now = int(time.time())
    return {
        "storages": [
            {
                "storage": "local",
                "type": "dir",
                "content": "iso,vztmpl,backup,snippets",
                "used": 16 * GIB,
                "total": 94 * GIB,
                "avail": 78 * GIB,
                "active": 1,
            },
            {
                "storage": "backup",
                "type": "dir",
                "content": "backup,iso",
                "used": 487 * GIB,
                "total": 7392 * GIB,
                "avail": 6905 * GIB,
                "active": 1,
            },
            {
                "storage": "local-lvm",
                "type": "lvmthin",
                "content": "images,rootdir",
                "used": 760 * GIB,
                "total": 816 * GIB,
                "avail": 56 * GIB,
                "active": 1,
            },
        ],
        "content": {
            "local": [
                {
                    "content": "vztmpl",
                    "volid": "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
                    "name": "debian-12-standard_12.7-1_amd64.tar.zst",
                    "size": 128 << 20,
                    "ctime": now - 20 * 86400,
                    "vmid": 0,
                    "notes": "",
                    "protected": False,
                },
                {
                    "content": "vztmpl",
                    "volid": "local:vztmpl/ubuntu-24.04-standard_24.04-1_amd64.tar.zst",
                    "name": "ubuntu-24.04-standard_24.04-1_amd64.tar.zst",
                    "size": 190 << 20,
                    "ctime": now - 15 * 86400,
                    "vmid": 0,
                    "notes": "",
                    "protected": False,
                },
                {
                    "content": "iso",
                    "volid": "local:iso/debian-13.8.0-amd64-netinst.iso",
                    "name": "debian-13.8.0-amd64-netinst.iso",
                    "size": 758 << 20,
                    "ctime": now - 12 * 86400,
                    "vmid": 0,
                    "notes": "",
                    "protected": False,
                },
                {
                    "content": "backup",
                    "volid": "local:backup/vzdump-lxc-101-2026_12_20-00_00_01.tar.zst",
                    "name": "vzdump-lxc-101-2026_12_20-00_00_01.tar.zst",
                    "size": 2 * GIB,
                    "ctime": now - 2 * 86400,
                    "vmid": 101,
                    "notes": "nas",
                    "protected": False,
                },
            ],
            "backup": [
                {
                    "content": "backup",
                    "volid": "backup:backup/vzdump-lxc-101-2026_12_21-00_00_01.tar.zst",
                    "name": "vzdump-lxc-101-2026_12_21-00_00_01.tar.zst",
                    "size": 6 * GIB,
                    "ctime": now - 3600,
                    "vmid": 101,
                    "notes": "nas",
                    "protected": False,
                },
                {
                    "content": "backup",
                    "volid": "backup:backup/vzdump-qemu-102-2026_12_10-00_15_02.vma.zst",
                    "name": "vzdump-qemu-102-2026_12_10-00_15_02.vma.zst",
                    "size": 22 * GIB,
                    "ctime": now - 11 * 86400,
                    "vmid": 102,
                    "notes": "media",
                    "protected": False,
                },
                {
                    "content": "iso",
                    "volid": "backup:iso/ubuntu-24.04.3-live-server-amd64.iso",
                    "name": "ubuntu-24.04.3-live-server-amd64.iso",
                    "size": 3 * GIB,
                    "ctime": now - 9 * 86400,
                    "vmid": 0,
                    "notes": "",
                    "protected": False,
                },
            ],
            "local-lvm": [],
        },
        "guests": {
            101: {
                "node": "pve",
                "kind": "lxc",
                "vmid": 101,
                "name": "nas",
                "status": "running",
                "config": {
                    "hostname": "nas",
                    "cores": "2",
                    "memory": "2048",
                    "swap": "512",
                    "onboot": "1",
                    "ostype": "debian",
                    "arch": "amd64",
                    "unprivileged": "1",
                    "features": "nesting=1",
                    "description": "Demo NAS container",
                    "tags": "demo;nas",
                    "protection": "0",
                    "rootfs": "local-lvm:vm-101-disk-0,size=32G",
                    "net0": ("name=eth0,bridge=vmbr0,ip=dhcp,hwaddr=BC:24:11:00:00:0A,type=veth,firewall=1"),
                    "cipassword": "demo-secret-not-shown",
                    "digest": "1111111111111111111111111111111111111111",
                },
                "pending": ["cores"],
                "pending_next": {"cores": "4"},  # one change that waits for a restart
                "ips": ["10.8.0.21"],
                "macs": ["BC:24:11:00:00:0A"],
                "blockers": [],
                "snapshots": [
                    {
                        "name": "before-upgrade",
                        "snaptime": now - 9 * 86400,
                        "vmstate": False,
                        "description": "made in Proxmox",
                        "ours": False,
                    }
                ],
            },
            102: {
                "node": "pve",
                "kind": "qemu",
                "vmid": 102,
                "name": "media",
                "status": "stopped",
                "config": {
                    "name": "media",
                    "cores": "4",
                    "sockets": "1",
                    "cpu": "host",
                    "memory": "4096",
                    "ostype": "l26",
                    "scsihw": "virtio-scsi-single",
                    "onboot": "1",
                    "agent": "1",
                    "description": "Demo media VM",
                    "tags": "demo;media",
                    "protection": "0",
                    "boot": "order=scsi0;ide2;net0",
                    "scsi0": "local-lvm:vm-102-disk-0,iothread=1,size=70G",
                    "scsi1": "/dev/disk/by-id/usb-demo_disk,backup=0,size=2000398933504",
                    "ide2": "local:iso/debian-13.8.0-amd64-netinst.iso,media=cdrom,size=758M",
                    "net0": "virtio=BC:24:11:00:00:0B,bridge=vmbr0,firewall=1",
                    "digest": "2222222222222222222222222222222222222222",
                },
                "pending": [],
                "ips": [],
                "macs": ["BC:24:11:00:00:0B"],
                "blockers": ["scsi1 is a passed-through disk"],
                "snapshots": [],
            },
        },
        "tasks": [
            {
                "upid": "UPID:pve:0002BCC2:003FF375:6B286C01:vzdump:101:root@pam:",
                "type": "vzdump",
                "id": "101",
                "user": "root@pam",
                "starttime": now - 3600,
                "endtime": now - 3540,
                "status": "OK",
            },
            {
                "upid": "UPID:pve:0000080B:000004A8:6B27C856:qmstart:102:root@pam:",
                "type": "qmstart",
                "id": "102",
                "user": "root@pam",
                "starttime": now - 7200,
                "endtime": now - 7196,
                "status": "OK",
            },
            {
                "upid": "UPID:pve:00000614:0000037A:6B27C853:startall::root@pam:",
                "type": "startall",
                "id": "",
                "user": "root@pam",
                "starttime": now - 9000,
                "endtime": now - 8990,
                "status": "OK",
            },
        ],
        "appliances": [
            {
                "template": "debian-12-standard_12.7-1_amd64.tar.zst",
                "os": "debian",
                "version": "12",
                "headline": "Debian 12 Bookworm",
                "section": "system",
                "type": "lxc",
            },
            {
                "template": "ubuntu-24.04-standard_24.04-1_amd64.tar.zst",
                "os": "ubuntu",
                "version": "24.04",
                "headline": "Ubuntu 24.04 LTS",
                "section": "system",
                "type": "lxc",
            },
            {
                "template": "alpine-3.20-default_20240908_amd64.tar.xz",
                "os": "alpine",
                "version": "3.20",
                "headline": "Alpine Linux 3.20",
                "section": "system",
                "type": "lxc",
            },
            {
                "template": "turnkey-file-server-18.0_bookworm_amd64.tar.gz",
                "os": "turnkey",
                "version": "18.0",
                "headline": "TurnKey File Server",
                "section": "fileserver",
                "type": "lxc",
            },
        ],
        "jobs": {},
    }


class DemoPve:
    """In-memory Proxmox state for the fake backend (one instance per PatchingService)."""

    def __init__(self):
        self.state = _initial_state()

    def _nextid(self):
        return max(self.state["guests"].keys() or [99]) + 1

    def _used_ids(self):
        return sorted(self.state["guests"].keys())

    def _bridges(self):
        return ["vmbr0"]

    def _storage(self, name):
        for s in self.state["storages"]:
            if s["storage"] == name:
                return s
        return None

    def _storage_map(self):
        return {s["storage"]: s["type"] for s in self.state["storages"]}

    def _guest(self, node, kind, vmid):
        g = self.state["guests"].get(int(vmid))
        if not g or g["node"] != node or g["kind"] != kind:
            raise HelperError("That guest is not on this Proxmox host.")
        return g

    def _digest(self, config):
        raw = json.dumps(config, sort_keys=True, default=str).encode()
        return hashlib.sha256(raw).hexdigest()[:40]

    def _detail(self, g):
        config = dict(g["config"])
        for secret in ("cipassword", "sshkeys", "env", "ssh-public-keys"):
            config.pop(secret, None)
        blockers = pve_snapshot_blockers(g["kind"], config, self._storage_map())
        return {
            "config": config,
            "pending": list(g.get("pending") or []),
            "ips": list(g.get("ips") or []) if g["status"] == "running" else [],
            "agent": str(config.get("agent") or "") in ("1", "enabled=1")
            or "enabled=1" in str(config.get("agent") or ""),
            "disks": pve_parse_disks(g["kind"], config),
            "nets": pve_parse_nets(g["kind"], config),
            "blockers": blockers or list(g.get("blockers") or []),
            "snapshots": pve_list_snapshots(g.get("snapshots") or []),
            "protection": str(config.get("protection") or "0") in ("1", "true"),
            "lock": str(config.get("lock") or ""),
            "digest": str(config.get("digest") or self._digest(config)),
        }

    def stats(self, now):
        storages = []
        for s in self.state["storages"]:
            storages.append(
                {
                    "node": "pve",
                    "storage": s["storage"],
                    "type": s["type"],
                    "content": s["content"],
                    "status": "available",
                    "shared": False,
                    "used": s["used"],
                    "total": s["total"],
                }
            )
        guests = []
        for g in sorted(self.state["guests"].values(), key=lambda x: x["vmid"]):
            cfg = g["config"]
            running = g["status"] == "running"
            maxmem = int(cfg.get("memory") or 512) << 20
            maxcpu = int(cfg.get("cores") or 1)
            maxdisk = self._maxdisk(g)
            mem = int(maxmem * 0.3) if running else 0
            guests.append(
                {
                    "node": g["node"],
                    "kind": g["kind"],
                    "vmid": g["vmid"],
                    "name": g["name"],
                    "status": g["status"],
                    "cpu": 0.03 if running else 0,
                    "maxcpu": maxcpu,
                    "mem": mem,
                    "maxmem": maxmem,
                    "disk": 0,
                    "maxdisk": maxdisk,
                    "netin": 0,
                    "netout": 0,
                    "uptime": 80000 if running else 0,
                    "tags": str(cfg.get("tags") or ""),
                    "lock": str(cfg.get("lock") or ""),
                }
            )
        return {
            "proxmox": True,
            "collected_at": now,
            "nodes": [
                {
                    "node": "pve",
                    "status": "online",
                    "cpu": 0.07,
                    "maxcpu": 20,
                    "mem": 7 * GIB,
                    "maxmem": 32 * GIB,
                    "disk": 15 * GIB,
                    "maxdisk": 94 * GIB,
                    "uptime": 81704,
                    "loadavg": ["0.24", "0.31", "0.40"],
                    "pveversion": "pve-manager/9.3.1",
                    "cpu_model": "13th Gen Intel(R) Core(TM) i9-13900H",
                }
            ],
            "storages": storages,
            "guests": guests,
            "running": [],
        }

    def _maxdisk(self, g):
        for d in pve_parse_disks(g["kind"], g["config"]):
            if d["resizable"]:
                return d["size"]
        return 0

    def inventory(self, now):
        guests = []
        for g in sorted(self.state["guests"].values(), key=lambda x: x["vmid"]):
            ours = []
            others = 0
            all_snaps = []
            for snap in pve_list_snapshots(g.get("snapshots") or []):
                all_snaps.append(snap)
                if snap.get("ours"):
                    ours.append(snap)
                else:
                    others += 1
            guests.append(
                {
                    "node": g["node"],
                    "kind": g["kind"],
                    "vmid": g["vmid"],
                    "name": g["name"],
                    "status": g["status"],
                    "macs": list(g.get("macs") or []),
                    "blockers": pve_snapshot_blockers(g["kind"], g["config"], self._storage_map()),
                    "snapshots": ours,
                    "other_snapshots": others,
                    "all_snapshots": all_snaps,
                }
            )
        return {
            "proxmox": True,
            "version": "9.3.1",
            "guests": guests,
            "backups": {
                "by_vmid": {
                    "101": {
                        "last": now - 86400,
                        "size": 6 * GIB,
                        "count": 2,
                        "storage": "backup",
                        "notes": "nas",
                    }
                },
                "jobs": [
                    {
                        "schedule": "mon..fri 00:00",
                        "storage": "backup",
                        "next_run": now + 43200,
                        "all": False,
                        "vmids": ["101"],
                        "keep": "2",
                    }
                ],
                "covered": {
                    "101": {
                        "schedule": "mon..fri 00:00",
                        "storage": "backup",
                        "vmids": ["101"],
                        "keep": "2",
                    }
                },
            },
            "backup_storages": ["backup", "local"],
        }

    def _content_items(self, storage, content):
        out = []
        for row in self.state["content"].get(storage, []):
            if row.get("content") != content:
                continue
            out.append(
                {
                    "volid": row["volid"],
                    "name": row.get("name") or row["volid"].split("/")[-1],
                    "size": int(row.get("size") or 0),
                    "ctime": int(row.get("ctime") or 0),
                    "vmid": int(row.get("vmid") or 0),
                    "notes": str(row.get("notes") or ""),
                    "protected": bool(row.get("protected")),
                }
            )
        return out

    def _new_job(self, detail="Finished"):
        job = hashlib.sha256(("%s:%s" % (time.time(), len(self.state["jobs"]))).encode()).hexdigest()[:16]
        self.state["jobs"][job] = {
            "ready": time.time() + JOB_SECONDS,
            "detail": detail,
            "lines": ["Starting on pve", detail],
        }
        return job

    def _apply_do(self, req):
        do = str(req.get("do") or "")
        node = str(req.get("node") or "pve")
        if do == "create_ct":
            vmid = int(req["vmid"])
            cfg = {
                "hostname": str(req["hostname"]),
                "cores": str(req.get("cores", 1)),
                "memory": str(req.get("memory", 512)),
                "swap": str(req.get("swap", 512)),
                "onboot": "1" if req.get("onboot") else "0",
                "ostype": "debian",
                "arch": "amd64",
                "unprivileged": "1" if req.get("unprivileged") else "0",
                "rootfs": "%s:vm-%d-disk-0,size=%dG" % (req["storage"], vmid, int(req["disk_gb"])),
                "net0": "name=eth0,bridge=%s,ip=%s,hwaddr=BC:24:11:00:00:%02X,type=veth,firewall=1"
                % (req.get("bridge", "vmbr0"), req.get("ip") or "dhcp", vmid % 256),
                "description": "",
                "tags": "",
                "protection": "0",
            }
            if req.get("nesting"):
                cfg["features"] = "nesting=1"
            cfg["digest"] = self._digest(cfg)
            self.state["guests"][vmid] = {
                "node": node,
                "kind": "lxc",
                "vmid": vmid,
                "name": str(req["hostname"]),
                "status": "running" if req.get("start") else "stopped",
                "config": cfg,
                "pending": [],
                "ips": [],
                "macs": [cfg["net0"].split("hwaddr=", 1)[1].split(",", 1)[0]],
                "blockers": [],
                "snapshots": [],
            }
            return "Created container %s (%d)" % (req["hostname"], vmid)
        if do == "create_vm":
            vmid = int(req["vmid"])
            cfg = {
                "name": str(req["name"]),
                "cores": str(req.get("cores", 1)),
                "sockets": "1",
                "cpu": str(req.get("cpu") or "x86-64-v2-AES"),
                "memory": str(req.get("memory", 1024)),
                "ostype": str(req.get("ostype") or "l26"),
                "scsihw": "virtio-scsi-single",
                "onboot": "1" if req.get("onboot") else "0",
                "agent": "1",
                "boot": "order=scsi0;net0",
                "scsi0": "%s:vm-%d-disk-0,discard=on,iothread=1,size=%dG"
                % (req["storage"], vmid, int(req["disk_gb"])),
                "net0": "virtio=BC:24:11:00:00:%02X,bridge=%s,firewall=1"
                % (vmid % 256, req.get("bridge", "vmbr0")),
                "description": "",
                "tags": "",
                "protection": "0",
            }
            if req.get("vlan"):
                cfg["net0"] = cfg["net0"].replace(",firewall=1", ",tag=%d,firewall=1" % req["vlan"])
            iso = req.get("iso") or req.get("iso_volid")
            if iso:
                cfg["ide2"] = iso + ",media=cdrom"
                cfg["boot"] = "order=scsi0;ide2;net0"
            if req.get("uefi"):
                cfg["bios"] = "ovmf"
                cfg["machine"] = "q35"
                cfg["efidisk0"] = "%s:1,efitype=4m,pre-enrolled-keys=1" % req["storage"]
            if req.get("tpm"):
                cfg["tpmstate0"] = "%s:1,version=v2.0" % req["storage"]
            cfg["digest"] = self._digest(cfg)
            self.state["guests"][vmid] = {
                "node": node,
                "kind": "qemu",
                "vmid": vmid,
                "name": str(req["name"]),
                "status": "running" if req.get("start") else "stopped",
                "config": cfg,
                "pending": [],
                "ips": [],
                "macs": [cfg["net0"].split("=", 1)[1].split(",", 1)[0]],
                "blockers": [],
                "snapshots": [],
            }
            return "Created VM %s (%d)" % (req["name"], vmid)
        if do == "clone":
            src = self._guest(node, str(req.get("kind")), int(req["vmid"]))
            newid = int(req["newid"])
            cfg = copy.deepcopy(src["config"])
            name = str(req.get("name") or req.get("hostname") or src["name"])
            if src["kind"] == "lxc":
                cfg["hostname"] = name
            else:
                cfg["name"] = name
            cfg["digest"] = self._digest(cfg)
            self.state["guests"][newid] = {
                "node": node,
                "kind": src["kind"],
                "vmid": newid,
                "name": name,
                "status": "stopped",
                "config": cfg,
                "pending": [],
                "ips": [],
                "macs": list(src.get("macs") or []),
                "blockers": [],
                "snapshots": [],
            }
            return "Cloned %s %d to %d" % (src["kind"], src["vmid"], newid)
        if do == "restore":
            kind = str(req.get("kind"))
            vmid = int(req["vmid"])
            name = str(req.get("name") or ("restored-%d" % vmid))
            if vmid in self.state["guests"] and req.get("overwrite"):
                g = self.state["guests"][vmid]
                g["name"] = name
                if kind == "lxc":
                    g["config"]["hostname"] = name
                else:
                    g["config"]["name"] = name
                g["status"] = "stopped"
                g["config"]["digest"] = self._digest(g["config"])
            else:
                cfg = (
                    {
                        ("hostname" if kind == "lxc" else "name"): name,
                        "cores": "2",
                        "memory": "2048",
                        "rootfs": "%s:vm-%d-disk-0,size=16G" % (req["storage"], vmid),
                        "net0": "name=eth0,bridge=vmbr0,ip=dhcp,type=veth",
                        "protection": "0",
                    }
                    if kind == "lxc"
                    else {
                        "name": name,
                        "cores": "2",
                        "memory": "2048",
                        "scsi0": "%s:vm-%d-disk-0,size=16G" % (req["storage"], vmid),
                        "net0": "virtio=BC:24:11:00:00:%02X,bridge=vmbr0,firewall=1" % (vmid % 256),
                        "protection": "0",
                    }
                )
                cfg["digest"] = self._digest(cfg)
                self.state["guests"][vmid] = {
                    "node": node,
                    "kind": kind,
                    "vmid": vmid,
                    "name": name,
                    "status": "stopped",
                    "config": cfg,
                    "pending": [],
                    "ips": [],
                    "macs": [],
                    "blockers": [],
                    "snapshots": [],
                }
            return "Restored %s %d" % (kind, vmid)
        if do == "delete":
            vmid = int(req["vmid"])
            g = self._guest(node, str(req.get("kind")), vmid)
            name = g["name"]
            del self.state["guests"][vmid]
            return "Deleted %s (%d)" % (name, vmid)
        if do == "appliance":
            storage = str(req["storage"])
            template = str(req["template"])
            volid = "%s:vztmpl/%s" % (storage, template)
            row = {
                "content": "vztmpl",
                "volid": volid,
                "name": template,
                "size": 128 << 20,
                "ctime": int(time.time()),
                "vmid": 0,
                "notes": "",
                "protected": False,
            }
            if not any(r["volid"] == volid for r in self.state["content"].setdefault(storage, [])):
                self.state["content"][storage].append(row)
            return "Downloaded template %s" % template
        if do == "iso":
            storage = str(req["storage"])
            filename = str(req["filename"])
            volid = "%s:iso/%s" % (storage, filename)
            row = {
                "content": "iso",
                "volid": volid,
                "name": filename,
                "size": 700 << 20,
                "ctime": int(time.time()),
                "vmid": 0,
                "notes": "",
                "protected": False,
            }
            if not any(r["volid"] == volid for r in self.state["content"].setdefault(storage, [])):
                self.state["content"][storage].append(row)
            return "Downloaded ISO %s" % filename
        if do == "backup_delete":
            storage = str(req["storage"])
            volid = str(req["volid"])
            self.state["content"][storage] = [
                r for r in self.state["content"].get(storage, []) if r["volid"] != volid
            ]
            return "Deleted backup %s" % volid
        raise HelperError("Unknown Proxmox action.")

    def _set(self, req):
        node = str(req.get("node"))
        kind = str(req.get("kind"))
        vmid = int(req.get("vmid"))
        g = self._guest(node, kind, vmid)
        changes = req.get("set") or {}
        cfg = g["config"]
        if "name" in changes:
            cfg["hostname" if kind == "lxc" else "name"] = str(changes["name"])
            g["name"] = str(changes["name"])
        for key in ("cores", "memory", "balloon", "swap"):
            if key in changes:
                cfg[key] = str(changes[key])
        for key in ("onboot", "protection"):
            if key in changes:
                cfg[key] = "1" if changes[key] else "0"
        if "agent" in changes:
            cfg["agent"] = "1" if changes["agent"] else "0"
        if "description" in changes:
            if str(changes.get("description") or "").strip():
                cfg["description"] = str(changes["description"])
            else:
                cfg.pop("description", None)
        if "tags" in changes:
            tags = changes.get("tags")
            if isinstance(tags, (list, tuple)):
                tags = ";".join(str(x) for x in tags)
            if str(tags or "").strip():
                cfg["tags"] = str(tags).replace(" ", "")
            else:
                cfg.pop("tags", None)
        if "net" in changes:
            change = dict(changes["net"] or {})
            key = str(change.get("key") or "net0")
            cfg[key] = pve_edit_net(kind, str(cfg.get(key) or ""), change)
        if "cdrom" in changes:
            cdrom = str(changes.get("cdrom") or "")
            target = "ide2"
            for key in sorted(cfg):
                if key.startswith(("ide", "sata", "scsi")) and "media=cdrom" in str(cfg.get(key)):
                    target = key
                    break
            cfg[target] = ("none" if cdrom == "none" else cdrom) + ",media=cdrom"
        cfg["digest"] = self._digest(cfg)
        return {"ok": True, "node": node, "kind": kind, "vmid": vmid}

    def _resize(self, req):
        node = str(req.get("node"))
        kind = str(req.get("kind"))
        vmid = int(req.get("vmid"))
        g = self._guest(node, kind, vmid)
        disk = str(req.get("disk"))
        add_gb = int(req.get("add_gb"))
        cfg = g["config"]
        if disk not in cfg:
            raise HelperError("That disk is not on the guest.")
        parts = [p.strip() for p in str(cfg[disk]).split(",")]
        volid = parts[0]
        opts = parts[1:]
        size_gb = add_gb
        for i, part in enumerate(opts):
            if part.startswith("size="):
                raw = part[5:]
                if raw.upper().endswith("G"):
                    size_gb = int(float(raw[:-1])) + add_gb
                elif raw.upper().endswith("M"):
                    size_gb = int(float(raw[:-1]) / 1024) + add_gb
                else:
                    size_gb = int(int(raw) / GIB) + add_gb
                opts[i] = "size=%dG" % size_gb
                break
        else:
            opts.append("size=%dG" % add_gb)
        cfg[disk] = ",".join([volid] + opts)
        cfg["digest"] = self._digest(cfg)
        return {"ok": True, "node": node, "kind": kind, "vmid": vmid, "disk": disk}

    def call(self, op, req, now):
        req = dict(req or {})
        if op in demo_pve_settings.SETTINGS_OPS:
            return demo_pve_settings.settings_call(self, op, req)
        if op == "pve-stats":
            return self.stats(now)
        if op == "pve-guests":
            return self.inventory(now)
        if op == "pve-guest":
            g = self._guest(str(req.get("node")), str(req.get("kind")), int(req.get("vmid")))
            return self._detail(g)
        if op == "pve-options":
            templates: list[dict] = []
            isos: list[dict] = []
            for st in self.state["storages"]:
                contents = [c.strip() for c in st["content"].split(",")]
                for content, bucket in (("vztmpl", templates), ("iso", isos)):
                    if content in contents:
                        for row in self._content_items(st["storage"], content):
                            bucket.append(
                                {
                                    "volid": row["volid"],
                                    "name": row["name"],
                                    "size": row["size"],
                                }
                            )
            return {
                "nextid": self._nextid(),
                "used_ids": self._used_ids(),
                "bridges": self._bridges(),
                "storages": [
                    {
                        "storage": s["storage"],
                        "type": s["type"],
                        "content": [c.strip() for c in s["content"].split(",")],
                        "used": s["used"],
                        "total": s["total"],
                        "avail": s["avail"],
                    }
                    for s in self.state["storages"]
                    if s.get("active", 1)
                ],
                "templates": templates,
                "isos": isos,
                "cores": 20,
                "memory": 32 * GIB,
            }
        if op == "pve-content":
            storage = str(req.get("storage"))
            content = str(req.get("content"))
            return {"items": self._content_items(storage, content)}
        if op == "pve-appliances":
            items = [
                {k: str(row.get(k) or "")[:120] for k in ("template", "os", "version", "headline", "section")}
                for row in self.state["appliances"]
                if row.get("type") == "lxc"
            ]
            return {"items": items[:400]}
        if op == "pve-tasks":
            vmid = req.get("vmid")
            rows = self.state["tasks"]
            if vmid:
                rows = [t for t in rows if str(t.get("id")) == str(vmid)]
            rows = sorted(rows, key=lambda t: -int(t.get("starttime") or 0))[:50]
            return {
                "tasks": [
                    {
                        "upid": t["upid"],
                        "type": t["type"],
                        "id": t["id"],
                        "user": t["user"],
                        "starttime": int(t["starttime"]),
                        "endtime": int(t.get("endtime") or 0),
                        "status": "" if not t.get("endtime") else str(t.get("status") or ""),
                    }
                    for t in rows
                ]
            }
        if op == "pve-task-log":
            upid = str(req.get("upid"))
            task = next((t for t in self.state["tasks"] if t["upid"] == upid), None)
            running = bool(task and not task.get("endtime"))
            status = "running" if running else (str(task.get("status") or "OK") if task else "OK")
            lines = [
                "INFO: starting %s" % (task.get("type") if task else "task"),
                "INFO: working on guest %s" % (task.get("id") if task else ""),
                "TASK OK" if not running else "INFO: still running",
            ]
            return {"lines": lines[-400:], "running": running, "status": status}
        if op == "pve-do":
            return demo_pve_settings.create(self, req)
        if op == "pve-job":
            job = str(req.get("job"))
            row = self.state["jobs"].get(job)
            if not row:
                return {"state": "gone", "lines": [], "detail": ""}
            if time.time() < row["ready"]:
                return {
                    "state": "running",
                    "lines": row["lines"][-40:],
                    "detail": "Still running on pve",
                }
            return {"state": "done", "lines": row["lines"][-40:], "detail": row["detail"]}
        if op == "pve-power":
            node = str(req.get("node"))
            kind = str(req.get("kind"))
            vmid = int(req.get("vmid"))
            g = self._guest(node, kind, vmid)
            action = str(req.get("action"))
            if action in ("start", "resume", "reboot", "reset"):
                g["status"] = "running"
            elif action in ("shutdown", "stop"):
                g["status"] = "stopped"
            elif action == "suspend":
                g["status"] = "suspended"
            return {"ok": True, "action": action, "detached": bool(req.get("detach"))}
        if op == "pve-set":
            return self._set(req)
        if op == "pve-resize":
            return self._resize(req)
        return {"ok": True}
