"""Proxmox snapshots around patching (docs/PATCHING.md §10).

Fixtures in tests/fixtures/pve/ are real `pvesh ... --output-format json` output from a
Proxmox VE 9.3 host (VM 100 has a passed-through USB disk, VM 102 is on qcow2)."""

import copy
import json
import os
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from opsdesk.errors import HelperError
from opsdesk.patching_store import PatchStore
from opsdesk.services import insights
from opsdesk.services import patching as pm

FIX = Path(__file__).parent / "fixtures" / "pve"
T0 = 1_800_000_000
GIB = 1 << 30
UPID = "UPID:pve:0002BCC2:003FF375:6B286C01:vzdump:101:root@pam:"


def _fx(name):
    return json.loads((FIX / ("%s.json" % name)).read_text())


def _opt(argv, flag):
    return argv[argv.index(flag) + 1]


# ---------------------------------------------------------------- host side (helper)


@pytest.fixture
def pvesh(helper_mod, tmp_path, monkeypatch):
    """A fake pvesh answering from the fixtures; every call is recorded."""
    calls = []
    snaps = {"100": _fx("qemu-100-snapshot"), "102": _fx("qemu-102-snapshot")}
    snaps["102"].append({"name": "opsdesk-pre-20261220-0300", "description": "hand-made lookalike"})

    configs = {
        ("qemu", 100): _fx("qemu-100-config"),
        ("qemu", 102): dict(
            _fx("qemu-102-config"),
            cipassword="hunter2-secret",
            sshkeys="ssh-rsa%20SECRET",
            env="TOKEN=secret",
            **{"ssh-public-keys": "ssh-ed25519 AAAA secret"},
        ),
        ("lxc", 101): {
            "arch": "amd64",
            "cores": "2",
            "digest": "3333333333333333333333333333333333333333",
            "hostname": "nas",
            "memory": "1024",
            "net0": "name=eth0,bridge=vmbr0,ip=dhcp,hwaddr=BC:24:11:00:00:0A,type=veth,firewall=1",
            "protection": "0",
            "rootfs": "local-lvm:vm-101-disk-0,size=8G",
        },
        ("qemu", 103): {
            "digest": "4444444444444444444444444444444444444444",
            "memory": "2048",
            "name": "protected",
            "protection": "1",
            "scsi0": "local-lvm:vm-103-disk-0,size=10G",
        },
        ("qemu", 104): {
            "digest": "5555555555555555555555555555555555555555",
            "lock": "backup",
            "memory": "2048",
            "name": "locked",
            "protection": "0",
            "scsi0": "local-lvm:vm-104-disk-0,size=10G",
        },
        ("qemu", 105): {
            "digest": "6666666666666666666666666666666666666666",
            "memory": "2048",
            "name": "ready",
            "protection": "0",
            "scsi0": "local-lvm:vm-105-disk-0,size=10G",
        },
    }
    resources = _fx("cluster-resources-vm") + [
        {"type": "lxc", "vmid": 101, "name": "nas", "node": "pve", "status": "stopped", "template": 0},
        {"type": "qemu", "vmid": 103, "name": "protected", "node": "pve", "status": "stopped", "template": 0},
        {"type": "qemu", "vmid": 104, "name": "locked", "node": "pve", "status": "stopped", "template": 0},
        {"type": "qemu", "vmid": 105, "name": "ready", "node": "pve", "status": "stopped", "template": 0},
    ]
    statuses = {(r["type"], int(r["vmid"])): r["status"] for r in resources}
    backup_content = [dict(r) for r in _fx("storage-backup-content")] + [
        {
            "content": "backup",
            "ctime": 1797200000,
            "format": "vma.zst",
            "notes": "protected",
            "protected": 1,
            "size": GIB,
            "subtype": "qemu",
            "vmid": 102,
            "volid": "backup:backup/vzdump-qemu-102-2026_12_12-00_00_00.vma.zst",
        }
    ]
    local_content = [
        {
            "content": "vztmpl",
            "ctime": 1797000000,
            "size": 128 << 20,
            "vmid": 0,
            "notes": "",
            "volid": "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
        },
        {
            "content": "iso",
            "ctime": 1797000100,
            "size": 758 << 20,
            "vmid": 0,
            "notes": "",
            "volid": "local:iso/debian-13.8.0-amd64-netinst.iso",
        },
        {
            "content": "backup",
            "ctime": 1797000200,
            "size": 2 * GIB,
            "vmid": 101,
            "notes": "nas",
            "protected": 0,
            "volid": "local:backup/vzdump-lxc-101-2026_12_20-00_00_01.tar.zst",
        },
    ]
    content_rows = {"backup": backup_content, "local": local_content, "local-lvm": []}
    pending = {
        ("qemu", 102): [
            {"key": "memory", "pending": "4096"},
            {"key": "cores", "value": 10},
            {"key": "lock", "delete": 1},
        ]
    }
    task_rows = [
        {
            "upid": UPID,
            "type": "vzdump",
            "id": "101",
            "user": "root@pam",
            "starttime": 100,
            "endtime": 120,
            "status": "OK",
        },
        {
            "upid": UPID.replace("vzdump:101", "qmstart:102"),
            "type": "qmstart",
            "id": "102",
            "user": "root@pam",
            "starttime": 200,
            "endtime": 0,
            "status": "running",
        },
    ]
    appliances = [
        {
            "template": "debian-12-standard_12.7-1_amd64.tar.zst",
            "os": "debian",
            "version": "12",
            "headline": "Debian 12",
            "section": "system",
            "type": "lxc",
        },
        {
            "template": "ubuntu-24.04-standard_24.04-1_amd64.tar.zst",
            "os": "ubuntu",
            "version": "24.04",
            "headline": "x" * 200,
            "section": "system",
            "type": "lxc",
        },
        {
            "template": "win11",
            "os": "windows",
            "version": "11",
            "headline": "not lxc",
            "section": "system",
            "type": "qemu",
        },
    ]

    def fake_run(argv, timeout=60):
        calls.append(argv)
        if argv[0] != helper_mod.PVESH:
            if "systemctl" in str(argv[0]):
                job = str(argv[-1]).removeprefix("opsdesk-pve-")
                active = "inactive" if job == "deadbeefdeadbeef" else "active"
                return types.SimpleNamespace(returncode=0, stdout=active + "\n", stderr="")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")
        verb, path = argv[1], argv[2]
        opts = argv[3:]
        out = None
        if verb == "get":
            if path == "/version":
                out = _fx("version")
            elif path == "/cluster/nextid":
                out = {"nextid": 106}
            elif path == "/cluster/resources":
                out = resources
            elif path == "/cluster/backup":
                out = []
            elif path == "/nodes/pve/status":
                out = _fx("node-status")
            elif path == "/nodes/pve/network":
                out = [{"iface": "vmbr0", "type": "bridge"}, {"iface": "vlan1", "type": "vlan"}]
            elif path == "/nodes/pve/aplinfo":
                out = appliances
            elif path == "/nodes/pve/tasks":
                out = task_rows
                if "--vmid" in opts:
                    wanted = _opt(opts, "--vmid")
                    out = [t for t in out if str(t["id"]) == wanted]
            elif "/tasks/" in path and path.endswith("/log"):
                out = [{"t": "line %d" % i} for i in range(402)]
            elif "/tasks/" in path and path.endswith("/status"):
                out = {"status": "stopped", "exitstatus": "OK"}
            elif path.endswith("/storage"):
                out = _fx("storage")
            elif "/storage/" in path and path.endswith("/content"):
                storage = path.split("/")[4]
                content = "backup"
                if "--content" in opts:
                    content = _opt(opts, "--content")
                out = [r for r in content_rows.get(storage, []) if r.get("content") == content]
            elif path.endswith("/pending"):
                parts = path.split("/")
                out = pending.get((parts[3], int(parts[4])), [])
            elif path.endswith("/status/current"):
                parts = path.split("/")
                out = {"status": statuses.get((parts[3], int(parts[4])), "stopped")}
            elif path.endswith("/config"):
                parts = path.split("/")
                out = copy.deepcopy(configs[(parts[3], int(parts[4]))])
            elif path.endswith("/snapshot"):
                parts = path.split("/")
                out = snaps.get(str(parts[4]), [{"name": "current"}])
            elif path.endswith("/interfaces"):
                out = [
                    {"name": "lo", "inet": "127.0.0.1/8", "inet6": "::1/128"},
                    {"name": "eth0", "inet": "10.8.0.21/24", "inet6": "fe80::1/64"},
                ]
            elif path.endswith("/agent/network-get-interfaces"):
                if path.split("/")[4] == "102":
                    out = {
                        "result": [
                            {
                                "name": "lo",
                                "ip-addresses": [
                                    {"ip-address": "127.0.0.1", "ip-address-type": "ipv4"},
                                    {"ip-address": "::1", "ip-address-type": "ipv6"},
                                ],
                            },
                            {
                                "name": "eth0",
                                "ip-addresses": [
                                    {"ip-address": "fe80::1", "ip-address-type": "ipv6"},
                                    {"ip-address": "169.254.1.2", "ip-address-type": "ipv4"},
                                    {"ip-address": "10.8.0.42", "ip-address-type": "ipv4"},
                                ],
                            },
                        ]
                    }
                else:
                    out = {"result": []}
        elif verb == "create":
            out = "UPID:pve:0001:0002:6B286C01:qmsnapshot:102:root@pam:"
        elif verb == "delete":
            out = "UPID:pve:0001:0002:6B286C01:qmdestroy:102:root@pam:"
        return types.SimpleNamespace(returncode=0, stdout=json.dumps(out), stderr="")

    monkeypatch.setattr(helper_mod, "run", fake_run)
    monkeypatch.setattr(helper_mod, "PVESH", sys.executable)  # exists: "this is Proxmox"
    monkeypatch.setattr(helper_mod, "PATCH_LOCK_FILE", str(tmp_path / "patch.lock"))
    monkeypatch.setattr(helper_mod, "PVE_JOB_DIR", str(tmp_path / "pve-jobs"))
    return helper_mod, calls


def _call(mod, op, req=None):
    return json.loads(mod.call([op], stdin=json.dumps(req or {}).encode()))


def test_pve_guests_reads_real_host(pvesh):
    mod, calls = pvesh
    inv = _call(mod, "pve-guests")
    assert inv["proxmox"] and inv["version"] == "9.3.1"
    by_id = {g["vmid"]: g for g in inv["guests"]}
    assert by_id[100]["name"] == "homeserver" and by_id[100]["blockers"]
    assert by_id[102]["macs"] == ["BC:24:11:A0:6A:48"] and by_id[102]["blockers"] == []
    assert by_id[102]["snapshots"] == [] and by_id[102]["other_snapshots"] == 1

    # One guest in full: secrets never come back, pending and addresses are shaped.
    guest = _call(mod, "pve-guest", {"node": "pve", "kind": "qemu", "vmid": 102})
    for secret in ("cipassword", "sshkeys", "env", "ssh-public-keys"):
        assert secret not in guest["config"]
    assert "hunter2-secret" not in json.dumps(guest)
    assert guest["pending"] == ["memory", "lock"]
    assert guest["ips"] == ["10.8.0.42"]
    assert guest["agent"] is True and guest["protection"] is False and guest["lock"] == ""
    assert len(guest["digest"]) == 40
    disks = {d["key"]: d for d in guest["disks"]}
    assert (
        disks["scsi0"]["size"] == 70 * GIB
        and disks["scsi0"]["resizable"]
        and disks["scsi0"]["storage"] == "local"
    )
    assert not disks["efidisk0"]["resizable"]
    net = guest["nets"][0]
    assert net == {
        "key": "net0",
        "model": "virtio",
        "mac": "BC:24:11:A0:6A:48",
        "bridge": "vmbr0",
        "vlan": 0,
        "ip": "",
        "gw": "",
        "firewall": True,
    }

    # A passed-through disk is not resizable; a cdrom neither. lxc addresses come from interfaces.
    g100 = _call(mod, "pve-guest", {"node": "pve", "kind": "qemu", "vmid": 100})
    d100 = {d["key"]: d for d in g100["disks"]}
    assert d100["scsi1"]["passthrough"] and not d100["scsi1"]["resizable"]
    assert d100["ide2"]["cdrom"] and not d100["ide2"]["resizable"]
    g101 = _call(mod, "pve-guest", {"node": "pve", "kind": "lxc", "vmid": 101})
    assert g101["ips"] == [] and g101["nets"][0]["model"] == "veth"
    assert g101["nets"][0]["mac"] == "BC:24:11:00:00:0A"

    # Create-form choices, content, appliances, tasks and task logs.
    opt = _call(mod, "pve-options", {"node": "pve"})
    assert opt["nextid"] == 106 and {100, 102, 105} <= set(opt["used_ids"])
    assert opt["bridges"] == ["vmbr0"]
    assert [s["storage"] for s in opt["storages"]] == ["backup", "local", "local-lvm"]
    assert any(t["volid"].startswith("local:vztmpl/") for t in opt["templates"])
    assert any(i["volid"] == "local:iso/debian-13.8.0-amd64-netinst.iso" for i in opt["isos"])
    assert opt["cores"] == 20 and opt["memory"] == 33219018752
    items = _call(mod, "pve-content", {"node": "pve", "storage": "local", "content": "iso"})["items"]
    assert [i["volid"] for i in items] == ["local:iso/debian-13.8.0-amd64-netinst.iso"]
    assert items[0]["name"] == "debian-13.8.0-amd64-netinst.iso"
    aps = _call(mod, "pve-appliances", {"node": "pve"})["items"]
    assert [a["template"] for a in aps] == [
        "debian-12-standard_12.7-1_amd64.tar.zst",
        "ubuntu-24.04-standard_24.04-1_amd64.tar.zst",
    ]
    assert len(aps[1]["headline"]) == 120
    tasks = _call(mod, "pve-tasks", {"node": "pve"})["tasks"]
    assert tasks[0]["upid"].startswith("UPID:pve:0002BCC2:003FF375:6B286C01:qmstart:102:")
    assert tasks[0]["status"] == "" and tasks[0]["endtime"] == 0
    assert tasks[1]["upid"] == UPID and tasks[1]["status"] == "OK"
    _call(mod, "pve-tasks", {"node": "pve", "vmid": 102})
    assert "any" and any(
        c[1] == "get" and c[2] == "/nodes/pve/tasks" and "--source" in c and "--limit" in c and "--vmid" in c
        for c in calls
    )
    log = _call(mod, "pve-task-log", {"node": "pve", "upid": UPID})
    assert len(log["lines"]) == 400 and log["lines"][0] == "line 2" and log["lines"][-1] == "line 401"
    assert log["running"] is False and log["status"] == "OK"
    with pytest.raises(mod.HelperFailed, match="invalid Proxmox task id"):
        _call(mod, "pve-task-log", {"node": "other", "upid": UPID})

    # Pure parsers keep their safety rules.
    assert mod.pve_parse_ips(
        "qemu",
        {
            "result": [
                {
                    "ip-addresses": [
                        {"ip-address": "127.0.0.1", "ip-address-type": "ipv4"},
                        {"ip-address": "fe80::1", "ip-address-type": "ipv6"},
                        {"ip-address": "169.254.5.6", "ip-address-type": "ipv4"},
                        {"ip-address": "192.0.2.10", "ip-address-type": "ipv4"},
                    ]
                }
            ]
        },
    ) == ["192.0.2.10"]


def test_never_deletes_or_rolls_back_a_snapshot_it_did_not_make(pvesh):
    mod, calls = pvesh
    req = {"node": "pve", "kind": "qemu", "vmid": 102, "name": "opsdesk-pre-20261220-0300"}
    for op in ("pve-snapshot-delete", "pve-rollback"):
        with pytest.raises(mod.HelperFailed, match="not made by OpsDesk"):
            _call(mod, op, req)
    assert not [c for c in calls if c[1] in ("create", "delete") or "systemd-run" in c[0]]
    with pytest.raises(mod.HelperFailed, match="snapshot name"):
        _call(mod, "pve-snapshot", dict(req, name="before-upgrade"))

    # pve_edit_net keeps the MAC, model and every option it was not asked to change.
    line = "virtio=BC:24:11:A0:6A:48,bridge=vmbr0,firewall=1"
    assert "tag=" not in mod.pve_edit_net("qemu", line + ",tag=5", {"key": "net0", "vlan": 0})
    assert mod.PVE_NAME_RE.fullmatch("web.lan") and not mod.PVE_NAME_RE.fullmatch("web..lan")
    edited = mod.pve_edit_net("qemu", line, {"key": "net0", "bridge": "vmbr1", "vlan": 20})
    assert "virtio=BC:24:11:A0:6A:48" in edited and "bridge=vmbr1" in edited and "tag=20" in edited
    assert "firewall=1" in edited
    lxc_line = "name=eth0,bridge=vmbr0,ip=dhcp,hwaddr=BC:24:11:00:00:0A,type=veth,firewall=1"
    lxc_new = mod.pve_edit_net("lxc", lxc_line, {"key": "net0", "ip": "10.8.0.50/24", "gw": "10.8.0.1"})
    assert "hwaddr=BC:24:11:00:00:0A" in lxc_new and "type=veth" in lxc_new
    assert "ip=10.8.0.50/24" in lxc_new and "gw=10.8.0.1" in lxc_new

    backup_volid = "backup:backup/vzdump-qemu-102-2026_12_10-00_15_02.vma.zst"
    template = "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst"
    iso_volid = "local:iso/debian-13.8.0-amd64-netinst.iso"
    do_requests: list[tuple[dict[str, Any], list[str]]] = [
        (
            {
                "node": "pve",
                "do": "create_ct",
                "vmid": 106,
                "hostname": "ct-one",
                "ostemplate": template,
                "storage": "local-lvm",
                "disk_gb": 8,
                "cores": 2,
                "memory": 1024,
                "swap": 512,
                "bridge": "vmbr0",
                "vlan": 10,
                "unprivileged": True,
                "nesting": True,
                "start": True,
                "ssh_keys": "ssh-ed25519 AAAA test",
                "nameserver": "1.1.1.1",
            },
            ["create", "/nodes/pve/lxc", "--vmid", "106", "--ostemplate", template],
        ),
        (
            {
                "node": "pve",
                "do": "create_vm",
                "vmid": 107,
                "name": "vm-one",
                "ostype": "l26",
                "storage": "local-lvm",
                "disk_gb": 20,
                "cores": 4,
                "memory": 2048,
                "cpu": "host",
                "bridge": "vmbr0",
                "vlan": 20,
                "iso": iso_volid,
                "uefi": True,
                "tpm": True,
                "start": True,
            },
            ["create", "/nodes/pve/qemu", "--vmid", "107", "--name", "vm-one"],
        ),
        (
            {
                "node": "pve",
                "do": "clone",
                "kind": "qemu",
                "vmid": 102,
                "newid": 108,
                "name": "clone-one",
                "storage": "local-lvm",
            },
            ["create", "/nodes/pve/qemu/102/clone", "--newid", "108", "--full", "1"],
        ),
        (
            {
                "node": "pve",
                "do": "restore",
                "kind": "lxc",
                "vmid": 108,
                "volid": backup_volid,
                "storage": "local-lvm",
                "unique": True,
            },
            ["create", "/nodes/pve/lxc", "--vmid", "108", "--ostemplate", backup_volid],
        ),
        (
            {
                "node": "pve",
                "do": "restore",
                "kind": "qemu",
                "vmid": 108,
                "volid": backup_volid,
                "storage": "local-lvm",
                "overwrite": True,
                "name": "ready",
            },
            ["create", "/nodes/pve/qemu", "--vmid", "108", "--archive", backup_volid],
        ),
        (
            {"node": "pve", "do": "delete", "kind": "qemu", "vmid": 105, "name": "ready"},
            ["delete", "/nodes/pve/qemu/105", "--purge", "1", "--destroy-unreferenced-disks", "0"],
        ),
        (
            {
                "node": "pve",
                "do": "appliance",
                "storage": "local",
                "template": "debian-12-standard_12.7-1_amd64.tar.zst",
            },
            [
                "create",
                "/nodes/pve/aplinfo",
                "--storage",
                "local",
                "--template",
                "debian-12-standard_12.7-1_amd64.tar.zst",
            ],
        ),
        (
            {
                "node": "pve",
                "do": "iso",
                "storage": "local",
                "url": "https://example.com/tools.iso",
                "filename": "tools.iso",
            },
            [
                "create",
                "/nodes/pve/storage/local/download-url",
                "--url",
                "https://example.com/tools.iso",
                "--filename",
                "tools.iso",
                "--content",
                "iso",
            ],
        ),
        (
            {"node": "pve", "do": "backup_delete", "storage": "backup", "volid": backup_volid},
            ["delete", "/nodes/pve/storage/backup/content/" + backup_volid],
        ),
    ]
    for req, expected in do_requests:
        argv, label = mod.pve_do_argv(req)
        assert argv[0] == mod.PVESH
        assert argv[1 : 1 + len(expected)] == expected and label
        assert "--password" not in argv and "--skiplock" not in argv
    ct_argv, _ = mod.pve_do_argv(do_requests[0][0])
    assert _opt(ct_argv, "--rootfs") == "local-lvm:8"
    assert _opt(ct_argv, "--features") == "nesting=1"
    assert _opt(ct_argv, "--ssh-public-keys") == "ssh-ed25519 AAAA test"
    vm_argv, _ = mod.pve_do_argv(do_requests[1][0])
    assert _opt(vm_argv, "--scsi0") == "local-lvm:20,discard=on,iothread=1"
    assert _opt(vm_argv, "--net0") == "virtio,bridge=vmbr0,tag=20,firewall=1"
    assert _opt(vm_argv, "--ide2") == iso_volid + ",media=cdrom"
    assert _opt(vm_argv, "--boot") == "order=scsi0;ide2;net0"
    assert _opt(vm_argv, "--bios") == "ovmf" and _opt(vm_argv, "--machine") == "q35"
    assert _opt(vm_argv, "--efidisk0") == "local-lvm:1,efitype=4m,pre-enrolled-keys=1"
    assert _opt(vm_argv, "--tpmstate0") == "local-lvm:1,version=v2.0"
    del_argv, _ = mod.pve_do_argv(do_requests[5][0])
    assert "--force" not in del_argv

    # Guard refusals: id in use, unlisted volid, wrong name, running, protected, locked, http,
    # unknown keys and values starting with '-'.
    ct_base = do_requests[0][0]
    cases = [
        (dict(ct_base, vmid=102), "already in use"),
        (dict(ct_base, ostemplate="local:vztmpl/missing.tar.zst"), "not in storage"),
        ({"node": "pve", "do": "delete", "kind": "lxc", "vmid": 101, "name": "wrong"}, "name does not match"),
        ({"node": "pve", "do": "delete", "kind": "qemu", "vmid": 102, "name": "worker"}, "must be stopped"),
        ({"node": "pve", "do": "delete", "kind": "qemu", "vmid": 103, "name": "protected"}, "is protected"),
        ({"node": "pve", "do": "delete", "kind": "qemu", "vmid": 104, "name": "locked"}, "is locked"),
        (
            {
                "node": "pve",
                "do": "restore",
                "kind": "qemu",
                "vmid": 102,
                "volid": backup_volid,
                "storage": "local-lvm",
                "overwrite": True,
                "name": "worker",
            },
            "must be stopped",
        ),
        (
            {
                "node": "pve",
                "do": "backup_delete",
                "storage": "backup",
                "volid": "backup:backup/vzdump-qemu-102-2026_12_12-00_00_00.vma.zst",
            },
            "is protected",
        ),
        (
            {
                "node": "pve",
                "do": "iso",
                "storage": "local",
                "url": "http://example.com/tools.iso",
                "filename": "tools.iso",
            },
            "https",
        ),
        (dict(ct_base, hostname="-bad"), "start with '-'"),
        (dict(ct_base, password="secret"), "unknown key"),
        (dict(ct_base, cores=True), "whole number"),
    ]
    for bad, message in cases:
        with pytest.raises(mod.HelperFailed, match=message):
            _call(mod, "pve-do", bad)

    # pve-do starts detached and pve-job reads its log/exit file.
    before = calls[:]
    started = _call(mod, "pve-do", do_requests[5][0] | {"kind": "lxc", "vmid": 101, "name": "nas"})
    assert started["ok"] and len(started["job"]) == 16
    runner = [
        c
        for c in calls
        if c not in before and "systemd-run" in str(c[0]) or (c not in before and "--unit=" in " ".join(c))
    ]
    assert runner and any("--unit=opsdesk-pve-" + started["job"] in c for c in runner)
    assert any("umask 077" in " ".join(c) for c in runner)
    jobs_dir = Path(mod.PVE_JOB_DIR)
    assert jobs_dir.is_dir() and (jobs_dir.stat().st_mode & 0o777) == 0o700

    def job_result(job, lines, exit_code=None):
        (jobs_dir / (job + ".log")).write_text("\n".join(lines) + "\n")
        if exit_code is not None:
            (jobs_dir / (job + ".exit")).write_text(str(exit_code))
        out = _call(mod, "pve-job", {"job": job})
        (jobs_dir / (job + ".log")).unlink(missing_ok=True)
        (jobs_dir / (job + ".exit")).unlink(missing_ok=True)
        return out

    done = job_result("0123456789abcdef", ["INFO: start", "finished well"], 0)
    assert (
        done["state"] == "done" and done["detail"] == "finished well" and done["lines"][-1] == "finished well"
    )
    failed = job_result("1111111111111111", ["INFO: start", "TASK ERROR: disk full"], 0)
    assert failed["state"] == "failed" and failed["detail"] == "TASK ERROR: disk full"
    bad_exit = job_result("2222222222222222", ["INFO: start", "last line"], 2)
    assert bad_exit["state"] == "failed" and bad_exit["detail"] == "last line"
    running = job_result("3333333333333333", ["INFO: working"])
    assert running["state"] == "running"
    gone = job_result("deadbeefdeadbeef", [])
    assert gone["state"] == "gone"
    with pytest.raises(mod.HelperFailed, match="invalid job id"):
        _call(mod, "pve-job", {"job": "not-a-job"})

    # Quick settings changes always pass the digest; empty fields are deleted; net keeps the MAC.
    digest = _fx("qemu-102-config")["digest"]
    before = len(calls)
    _call(
        mod,
        "pve-set",
        {
            "node": "pve",
            "kind": "qemu",
            "vmid": 102,
            "digest": digest,
            "set": {
                "cores": 4,
                "description": "",
                "tags": "prod;web",
                "net": {"key": "net0", "bridge": "vmbr1", "vlan": 20},
            },
        },
    )
    set_call = next(c for c in calls[before:] if c[1] == "set" and c[2] == "/nodes/pve/qemu/102/config")
    assert _opt(set_call, "--digest") == digest
    assert _opt(set_call, "--cores") == "4"
    assert _opt(set_call, "--delete") == "description"
    assert _opt(set_call, "--tags") == "prod;web"
    net_line = _opt(set_call, "--net0")
    assert "virtio=BC:24:11:A0:6A:48" in net_line and "bridge=vmbr1" in net_line and "tag=20" in net_line
    for req, message in [
        ({"node": "pve", "kind": "qemu", "vmid": 102, "digest": digest, "set": {"bogus": 1}}, "unknown key"),
        (
            {"node": "pve", "kind": "qemu", "vmid": 102, "digest": digest, "set": {"description": "-x"}},
            "start with '-'",
        ),
        (
            {"node": "pve", "kind": "qemu", "vmid": 102, "digest": digest, "set": {"balloon": 4096}},
            "balloon memory",
        ),
    ]:
        with pytest.raises(mod.HelperFailed, match=message):
            _call(mod, "pve-set", req)

    # Grow only resizable disks; a passed-through disk cannot be resized.
    before = len(calls)
    _call(mod, "pve-resize", {"node": "pve", "kind": "qemu", "vmid": 102, "disk": "scsi0", "add_gb": 5})
    resize_call = next(c for c in calls[before:] if c[1] == "set" and c[2] == "/nodes/pve/qemu/102/resize")
    assert _opt(resize_call, "--disk") == "scsi0" and _opt(resize_call, "--size") == "+5G"
    for req, message in [
        ({"node": "pve", "kind": "qemu", "vmid": 100, "disk": "scsi1", "add_gb": 5}, "cannot be resized"),
        (
            {"node": "pve", "kind": "qemu", "vmid": 102, "disk": "sata9", "add_gb": 5},
            "not in the guest's configuration",
        ),
        ({"node": "pve", "kind": "qemu", "vmid": 102, "disk": "scsi0", "add_gb": 0}, "between 1 and 16384"),
    ]:
        with pytest.raises(mod.HelperFailed, match=message):
            _call(mod, "pve-resize", req)

    # Stats carry tags and lock; suspend/resume/reset are VMs only.
    stats = _call(mod, "pve-stats")
    assert all("tags" in g and "lock" in g for g in stats["guests"])
    for action in ("suspend", "resume", "reset"):
        with pytest.raises(mod.HelperFailed, match="only available for virtual machines"):
            _call(mod, "pve-power", {"node": "pve", "kind": "lxc", "vmid": 101, "action": action})
        _call(mod, "pve-power", {"node": "pve", "kind": "qemu", "vmid": 102, "action": action})
    # Old job files are removed when a new one starts.
    old = jobs_dir / "old.log"
    old.write_text("old")
    os.utime(old, (1, 1))
    _call(mod, "pve-do", do_requests[5][0] | {"kind": "lxc", "vmid": 101, "name": "nas"})
    assert not old.exists()


# ---------------------------------------------------------------- server side (service)
class Clock:
    def __init__(self):
        self.t = T0

    def time(self):
        return self.t


class Remote:
    """Transport double: a Proxmox host (pve) and its guest (worker = VM 102)."""

    def __init__(self):
        self.calls = []
        self.fail = set()

    def run(self, host, op, mode="", input_obj=None, timeout=180):
        self.calls.append((host["name"], op, input_obj or {}))
        if op in self.fail:
            raise HelperError("%s refused" % op)
        if op == "patch-status":
            pve = host["name"] == "pve"
            return {
                "host": {"proxmox": pve, "macs": ["BC:24:11:00:00:01" if pve else "BC:24:11:A0:6A:48"]},
                "pending": {"total": 0, "security": 0, "packages": [], "removals": []},
                "reboot": {},
            }
        if op == "pve-guests":
            return {
                "proxmox": True,
                "version": "9.3.1",
                "guests": [
                    {
                        "node": "pve",
                        "kind": "qemu",
                        "vmid": 102,
                        "name": "vm-worker",
                        "macs": ["BC:24:11:A0:6A:48"],
                    },
                ],
            }
        if op == "patch-run":
            return {"ok": True, "changed": ["openssl"], "pre_post": {"regressions": self.regressions}}
        return {"ok": True}

    regressions: dict = {}


@pytest.fixture
def svc(tmp_path):
    store = PatchStore(tmp_path / "history.db")
    clock = Clock()
    s = pm.PatchingService(store, helper_client=None, clock=clock, state_dir=str(tmp_path), remote=Remote())
    pve = store.add_remote_host("pve", "10.8.0.7", "root", "SHA256:a", "ssh-ed25519", "", now=T0)
    worker = store.add_remote_host("worker", "10.8.0.8", "root", "SHA256:b", "ssh-ed25519", "", now=T0)
    s.collect(worker)
    s.collect(pve)
    s.clock_ = clock  # type: ignore[attr-defined]
    s.ids = pve["id"], worker["id"]  # type: ignore[attr-defined]
    return s


def _ops(svc, op):
    return [c for c in svc.remote.calls if c[1] == op]


def test_mac_match_is_only_a_suggestion_until_confirmed(svc):
    pve_id, worker_id = svc.ids
    worker = svc.store.get_host(worker_id)
    v = svc.pve.view(worker)
    assert v["link"]["how"] == "mac" and not v["link"]["confirmed"] and not v["will_snapshot"]

    # Deleted in Proxmox, confirmed or not: said once it stops answering, and unsaid when it is back.
    def told():
        return svc.pve.gone(worker, svc.latest(worker_id))

    listed = svc.store.inventories()[pve_id]
    svc.clock_.t += 60
    svc.store.record_snapshot(
        worker_id, svc.latest(worker_id)["payload"], ok=False, error="timed out", now=svc.clock_.t
    )
    assert told() == ""  # it only does not answer: Proxmox still lists it
    svc.store.save_inventory(pve_id, listed | {"guests": []}, now=svc.clock_.t)
    svc.pve.auto_link()
    assert told() == "Virtual machine 102 is no longer on pve."
    fact = {"id": worker_id, "name": "worker", "gone": told()}
    said = insights.check_patching({"patch_hosts": [fact]}, svc.clock_.t)
    assert [f["title"] for f in said] == ["worker was deleted in Proxmox"]
    svc.store.save_inventory(pve_id, listed, now=svc.clock_.t)  # restored from a backup
    svc.pve.auto_link()
    assert told() == "" and svc.store.guest_link(worker_id)
    svc.store.save_inventory(pve_id, listed | {"guests": []}, now=svc.clock_.t)
    svc.store.record_snapshot(worker_id, {}, ok=True, now=svc.clock_.t + 600)  # it runs somewhere else
    svc.pve.auto_link()
    assert not svc.store.guest_link(worker_id)
    svc.store.save_inventory(pve_id, listed, now=svc.clock_.t)
    svc.collect(worker)
    svc.pve.auto_link()
    svc.pve.confirm(worker, "%s/pve/qemu/102" % pve_id)
    assert svc.pve.view(worker)["will_snapshot"]


def test_snapshot_failure_stops_the_update(svc):
    pve_id, worker_id = svc.ids
    worker = svc.store.get_host(worker_id)
    svc.pve.confirm(worker, "%s/pve/qemu/102" % pve_id)
    svc.remote.fail.add("pve-snapshot")
    with pytest.raises(HelperError, match="did not start"):
        svc.run(worker, "security", "d")
    assert not _ops(svc, "patch-run")
    assert svc.store.last_run(worker_id)["result"] == "failed"
    assert svc.store.vm_snaps(worker_id)[0]["state"] == "failed"


def test_clean_run_soaks_then_prunes_failed_run_holds(svc):
    pve_id, worker_id = svc.ids
    worker = svc.store.get_host(worker_id)
    svc.pve.confirm(worker, "%s/pve/qemu/102" % pve_id)
    svc.run(worker, "security", "d")
    snap = svc.store.vm_snaps(worker_id)[0]
    assert snap["state"] == "kept" and snap["expires"] == T0 + 3 * 86400
    assert _ops(svc, "pve-snapshot")[0][2]["name"] == snap["name"]

    svc.clock_.t += 120
    svc.remote.regressions = {"units": ["nginx.service"], "containers": []}
    svc.run(worker, "security", "d")
    held = svc.store.vm_snaps(worker_id)[0]
    assert held["state"] == "held" and "nginx.service" in held["detail"]

    svc.clock_.t += 4 * 86400
    svc.pve.prune_due()
    deleted = [c[2]["name"] for c in _ops(svc, "pve-snapshot-delete")]
    assert deleted == [snap["name"]]  # the soaked one only; the held one stays
    assert svc.store.vm_snap(held["id"])["state"] == "held"


def test_rollback_needs_the_typed_name_and_records_it(app_mod, svc, monkeypatch):
    from opsdesk.core import CoreError, OpContext, execute
    from opsdesk.core import patching as cp

    pve_id, worker_id = svc.ids
    worker = svc.store.get_host(worker_id)
    svc.pve.confirm(worker, "%s/pve/qemu/102" % pve_id)
    svc.remote.regressions = {"units": ["x.service"], "containers": []}
    svc.run(worker, "security", "d")
    held = svc.store.vm_snaps(worker_id)[0]
    monkeypatch.setattr(app_mod.container, "patching", svc)
    ctx = OpContext(container=app_mod.container)
    with pytest.raises(CoreError, match="Type the host name"):
        execute(
            "patching.snapshot_rollback",
            ctx,
            cp.PatchSnapshotActionInput(host_id=worker_id, snap_id=held["id"]),
        )
    assert not _ops(svc, "pve-rollback")
    execute(
        "patching.snapshot_rollback",
        ctx,
        cp.PatchSnapshotActionInput(host_id=worker_id, snap_id=held["id"], confirm="worker"),
    )
    assert _ops(svc, "pve-rollback")[0][2]["name"] == held["name"]
    assert svc.store.vm_snap(held["id"])["state"] == "rolled_back"
    assert svc.store.last_run(worker_id, "snapshot")["action"] == "rollback"
