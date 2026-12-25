"""Proxmox management: live resources, power, manual snapshots, backups (docs/PROXMOX.md).

Fixtures in tests/fixtures/pve/ are real pvesh output from a Proxmox VE 9.3 host."""

import json
from pathlib import Path
from typing import Any

import pytest

from opsdesk import helper as hp
from opsdesk.patching_store import PatchStore
from opsdesk.services import patching as pm

FIX = Path(__file__).parent / "fixtures" / "pve"
NOW = 1_797_900_000


def _fx(name):
    return json.loads((FIX / ("%s.json" % name)).read_text())


def test_stats_and_backups_from_real_host():
    st = hp.pve_parse_stats(_fx("cluster-resources-all"), {"pve": _fx("node-status")}, _fx("cluster-tasks"))
    node = st["nodes"][0]
    assert node["node"] == "pve" and node["maxcpu"] == 20 and node["loadavg"] == ["0.22", "0.30", "0.40"]
    assert node["cpu_model"].startswith("13th Gen Intel")
    assert {s["storage"]: s["type"] for s in st["storages"]} == {
        "local": "dir",
        "backup": "dir",
        "local-lvm": "lvmthin",
    }
    assert [(g["vmid"], g["name"]) for g in st["guests"]] == [(100, "homeserver"), (102, "worker")]
    assert st["running"] == []
    b = hp.pve_parse_backups({"backup": _fx("storage-backup-content")}, _fx("cluster-backup"))
    assert b["by_vmid"]["102"]["count"] == 2 and b["by_vmid"]["102"]["notes"] == "windows-server"
    assert list(b["covered"]) == ["100"] and b["jobs"][0]["schedule"] == "mon..fri 00:00"


class Clock:
    def time(self):
        return NOW


class Remote:
    def __init__(self):
        self.calls = []

    def run(self, host, op, mode="", input_obj=None, timeout=180):
        self.calls.append((op, input_obj or {}))
        if op == "pve-stats":
            return {
                "storages": [{"storage": "local-lvm", "used": 95, "total": 100}],
                "nodes": [],
                "guests": [],
            }
        return {"ok": True, "detached": bool((input_obj or {}).get("detach"))}


@pytest.fixture
def svc(tmp_path):
    s = pm.PatchingService(
        PatchStore(tmp_path / "h.db"), None, Clock(), state_dir=str(tmp_path), remote=Remote()
    )
    local = s.store.ensure_local("vpn", now=NOW)
    pve = s.store.add_remote_host("pve", "10.8.0.7", "root", "SHA256:p", "ssh-ed25519", "", now=NOW)
    guests = [
        {"node": "pve", "kind": "qemu", "vmid": 100, "name": "vpn", "status": "running", "blockers": [],
         "all_snapshots": [{"name": "keep-me", "snaptime": 1, "ours": False}]},
        {"node": "pve", "kind": "qemu", "vmid": 102, "name": "worker", "status": "running", "blockers": [],
         "all_snapshots": []},
    ]  # fmt: skip
    inv = {
        "guests": guests,
        "backup_storages": ["backup"],
        "backups": {"by_vmid": {"100": {"last": NOW - 86400}}},
        "stats": {"storages": [{"storage": "local-lvm", "used": 95, "total": 100}]},
    }
    s.store.save_inventory(pve["id"], inv, now=NOW)
    s.store.save_guest_link(local["id"], pve["id"], "pve", "qemu", 100, "vpn", "mac", True, now=NOW)
    s.pve_host = pve  # type: ignore[attr-defined]
    return s


def _ops(svc, op):
    return [c[1] for c in svc.remote.calls if c[0] == op]


def test_power_on_the_server_running_opsdesk_needs_its_name_and_detaches(svc):
    m, pve = svc.pve_manage, svc.pve_host
    with pytest.raises(ValueError, match="type its name"):
        m.power(pve, "pve", "qemu", 100, "reboot")
    assert not _ops(svc, "pve-power")
    m.power(pve, "pve", "qemu", 100, "reboot", confirm="vpn")
    m.power(pve, "pve", "qemu", 102, "shutdown")
    assert [c["detach"] for c in _ops(svc, "pve-power")] == [True, False]
    with pytest.raises(ValueError, match="not in pve's last listing"):
        m.power(pve, "pve", "qemu", 999, "start")
    assert svc.store.runs(pve["id"], 5)[0]["summary"].startswith("Shut down worker")


def test_snapshot_rollback_refuses_snapshots_opsdesk_did_not_make(svc):
    with pytest.raises(ValueError, match="only rolls back or deletes snapshots it made"):
        svc.pve_manage.rollback(svc.pve_host, "pve", "qemu", 100, "keep-me", confirm="vpn")
    assert not _ops(svc, "pve-rollback")
    name = svc.pve_manage.snapshot(svc.pve_host, "pve", "qemu", 102, note="before upgrade")
    assert name.startswith("opsdesk-manual-") and _ops(svc, "pve-snapshot")[0]["note"] == "before upgrade"


def test_manager_reads_do_demo_and_this_server_guards(svc, app_mod, tmp_path, monkeypatch):
    import time as real_time
    from types import SimpleNamespace

    from opsdesk.core import CoreError, OpContext, execute, insights
    from opsdesk.core import jobs as core_jobs
    from opsdesk.core import proxmox as cp
    from opsdesk.errors import HelperError
    from opsdesk.services import demo_pve as demo_mod

    real_sleep = real_time.sleep
    monkeypatch.setattr(real_time, "sleep", lambda _s: None)
    m, pve = svc.pve_manage, svc.pve_host
    calls = []
    job_states: list[Any] = []
    orig_run = svc.remote.run

    def run(host, op, mode="", input_obj=None, timeout=180):
        body = dict(input_obj or {})
        calls.append((op, body))
        if op == "pve-guest":
            return {
                "config": {"memory": "2048", "name": "vpn"},
                "pending": [],
                "ips": [],
                "agent": False,
                "disks": [],
                "nets": [],
                "blockers": [],
                "snapshots": [],
                "protection": False,
                "lock": "",
                "digest": "d" * 40,
            }
        if op == "pve-guests":
            return {
                "proxmox": True,
                "version": "9.3.1",
                "guests": [
                    {
                        "node": "pve",
                        "kind": "qemu",
                        "vmid": 100,
                        "name": "vpn",
                        "macs": ["BC:24:11:00:00:01"],
                    },
                    {
                        "node": "pve",
                        "kind": "qemu",
                        "vmid": 102,
                        "name": "worker",
                        "macs": ["BC:24:11:A0:6A:48"],
                    },
                ],
            }
        if op == "pve-options":
            return {
                "nextid": 103,
                "used_ids": [100, 102],
                "bridges": ["vmbr0"],
                "storages": [],
                "templates": [],
                "isos": [],
                "cores": 8,
                "memory": 8 << 30,
            }
        if op == "pve-content":
            return {"items": [{"volid": "local:iso/x.iso"}]}
        if op == "pve-appliances":
            return {"items": [{"template": "debian"}]}
        if op == "pve-tasks":
            return {
                "tasks": [
                    {
                        "upid": "UPID:pve:00000001:00000001:6B286C01:qmstart:102:root@pam:",
                        "type": "qmstart",
                        "id": "102",
                    }
                ]
            }
        if op == "pve-task-log":
            return {"lines": ["a"], "running": False, "status": "OK"}
        if op == "pve-do":
            return {"ok": True, "job": "0123456789abcdef"}
        if op == "pve-job":
            if job_states:
                item = job_states.pop(0)
                if isinstance(item, Exception):
                    raise item
                return item
            return {"state": "done", "lines": ["TASK OK"], "detail": "Finished"}
        if op in ("pve-set", "pve-resize"):
            return {"ok": True}
        return orig_run(host, op, mode=mode, input_obj=input_obj, timeout=timeout)

    monkeypatch.setattr(svc.remote, "run", run)
    monkeypatch.setattr(app_mod.container, "patching", svc)
    ctx = OpContext(container=app_mod.container)

    # THIS SERVER guest (100 = local link): typed name, no suspend/reset, no risky settings or delete.
    for action in ("suspend", "reset"):
        with pytest.raises(ValueError, match="cannot suspend or reset the server it runs on"):
            m.power(pve, "pve", "qemu", 100, action)
    with pytest.raises(ValueError, match="type its name"):
        m.power(pve, "pve", "qemu", 100, "resume")
    for changes in (
        {"net": {"key": "net0", "bridge": "vmbr1"}},
        {"cdrom": "none"},
    ):
        with pytest.raises(ValueError, match="cannot change network or CD"):
            m.set_config(pve, "pve", "qemu", 100, "d" * 40, changes)
    with pytest.raises(ValueError, match="cannot lower memory"):
        m.set_config(pve, "pve", "qemu", 100, "d" * 40, {"memory": 1024})
    delete_req = {"node": "pve", "do": "delete", "kind": "qemu", "vmid": 100, "name": "vpn"}
    with pytest.raises(ValueError, match="cannot delete the server it runs on"):
        m.start_do(app_mod.container, pve, "delete", delete_req, "Delete vpn")
    here = str(m.store.get_host("local")["name"])
    with monkeypatch.context() as mp:  # without its link it is still known by its name
        mp.setattr(m, "linked_host", lambda *_a: None)
        assert m.is_this_server(pve, {"name": here.upper() + ".lan"})
        assert not m.is_this_server(pve, {"name": here + "2"})
    restore_req = {
        "node": "pve",
        "do": "restore",
        "kind": "qemu",
        "vmid": 100,
        "overwrite": True,
        "name": "vpn",
        "volid": "backup:backup/vzdump-qemu-100.tar.zst",
        "storage": "backup",
    }
    with pytest.raises(ValueError, match="cannot restore over the server it runs on"):
        m.start_do(app_mod.container, pve, "restore", restore_req, "Restore vpn")
    assert not any(op == "pve-do" for op, _ in calls)
    with pytest.raises(CoreError, match="Type the guest name"):
        execute(
            "proxmox.delete",
            ctx,
            cp.PveDeleteInput(host_id=pve["id"], node="pve", kind="qemu", vmid=100, confirm="wrong"),
        )
    with pytest.raises(CoreError, match="cannot delete the server it runs on"):
        execute(
            "proxmox.delete",
            ctx,
            cp.PveDeleteInput(host_id=pve["id"], node="pve", kind="qemu", vmid=100, confirm="vpn"),
        )

    # Read operations and service reads: hosts and page data come from the listing, no SSH.
    hosts = execute("proxmox.hosts", ctx, cp.PveHostsInput()).hosts
    assert hosts == [
        {
            "host_id": pve["id"],
            "name": "pve",
            "version": "",
            "ts": NOW,
            "guests": 2,
            "running": 2,
        }
    ]
    view = execute("proxmox.view", ctx, cp.HostIdInput(host_id=pve["id"]))
    assert view.host_id == pve["id"] and view.ts > 0
    assert any(g["vmid"] == 100 and g["this_server"] for g in view.guests)
    assert m.guest_detail(pve, "pve", "qemu", 102)["config"]["memory"] == "2048"
    assert m.options(pve, "pve")["bridges"] == ["vmbr0"]
    assert m.content(pve, "pve", "local", "iso")["items"][0]["volid"] == "local:iso/x.iso"
    assert m.appliances(pve, "pve")["items"][0]["template"] == "debian"
    task = m.tasks(pve, "pve", vmid=102)["tasks"][0]["upid"]
    assert m.tasks(pve, "pve")["tasks"][0]["upid"].startswith("UPID:")
    assert m.task_log(pve, "pve", task) == {"lines": ["a"], "running": False, "status": "OK"}
    assert any(op == "pve-tasks" and body.get("vmid") == 102 for op, body in calls)
    with pytest.raises(ValueError, match="not in pve's last listing"):
        m.guest_detail(pve, "pve", "qemu", 999)

    # THIS SERVER: resume with its typed name detaches; raising memory is allowed.
    m.power(pve, "pve", "qemu", 100, "resume", confirm="vpn")
    assert next(body for op, body in reversed(calls) if op == "pve-power")["detach"] is True
    m.set_config(pve, "pve", "qemu", 100, "d" * 40, {"memory": 4096})
    assert calls[-1][0] == "pve-set" or any(
        op == "pve-set" and body["set"]["memory"] == 4096 for op, body in calls
    )

    # A linked device's guest may be deleted, with a message that the device stays in OpsDesk.
    worker = svc.store.add_remote_host("worker", "10.8.0.8", "root", "SHA256:w", "ssh-ed25519", "", now=NOW)
    svc.store.save_guest_link(worker["id"], pve["id"], "pve", "qemu", 102, "worker", "mac", True, now=NOW)

    def wait_job(kind):
        deadline = real_time.monotonic() + 5
        while core_jobs.last(kind).get("state") == "running" and real_time.monotonic() < deadline:
            real_sleep(0.01)
        return core_jobs.last(kind)

    job_states[:] = [HelperError("ssh drop")] * 5 + [
        {"state": "done", "lines": ["TASK OK"], "detail": "Deleted worker (102)"}
    ]
    res = execute(
        "proxmox.delete",
        ctx,
        cp.PveDeleteInput(host_id=pve["id"], node="pve", kind="qemu", vmid=102, confirm="worker"),
    )
    assert "stays listed in OpsDesk" in res.message and "worker" in res.message
    done = wait_job(res.kind)
    assert done["state"] == "done" and done["detail"] == "Deleted worker (102)"

    # Ticked, it also leaves OpsDesk and the VPN, but only once Proxmox has really deleted it.
    vpn = app_mod.container.status.snapshot()["clients"][0]
    svc.store.db.execute("UPDATE patch_hosts SET address=? WHERE id=?", (vpn["ip"], worker["id"]))
    helper_calls: list[tuple[str, ...]] = []
    real_helper = app_mod.container.helper

    def noted_helper(*args, **kw):
        helper_calls.append(args)
        return real_helper(*args, **kw)

    monkeypatch.setattr(app_mod.container, "helper", noted_helper)

    def delete_too(name):
        ask = cp.PveDeleteInput(pve["id"], "pve", "qemu", 102, "worker", also_remove=name)
        return wait_job(execute("proxmox.delete", ctx, ask).kind)

    with pytest.raises(CoreError, match="no longer belongs"):
        delete_too("someone-else")
    job_states[:] = [{"state": "failed", "lines": [], "detail": "TASK ERROR: busy"}]
    assert delete_too("worker")["state"] == "failed"
    assert svc.store.host_by_address(vpn["ip"]) and not helper_calls
    job_states[:] = [{"state": "done", "lines": [], "detail": "Deleted worker (102)"}]
    insights.cached(insights.CACHE_KEY + ":old", lambda: "a report that still names it", ttl=60)
    done = delete_too("worker")
    assert insights.CACHE_KEY + ":old" not in insights._cache
    assert done["state"] == "done" and "removed from OpsDesk too" in done["detail"]
    assert ("remove", vpn["name"]) in helper_calls and not svc.store.host_by_address(vpn["ip"])

    # The job slot is claimed before Proxmox is asked: a busy target launches nothing, a failed
    # start frees the slot, and other files on the same host have their own job kind.
    busy_kind = "pve:%s:busy.iso" % pve["id"]
    core_jobs.claim(app_mod.container, busy_kind, "Busy ISO")
    do_before = sum(1 for op, _ in calls if op == "pve-do")
    with pytest.raises(CoreError, match="already running"):
        m.start_do(
            app_mod.container,
            pve,
            "iso",
            {
                "node": "pve",
                "do": "iso",
                "storage": "local",
                "url": "https://x/busy.iso",
                "filename": "busy.iso",
            },
            "Busy ISO",
        )
    assert sum(1 for op, _ in calls if op == "pve-do") == do_before
    core_jobs.fail_claimed(app_mod.container, busy_kind, "test done")
    other = m.start_do(
        app_mod.container,
        pve,
        "iso",
        {
            "node": "pve",
            "do": "iso",
            "storage": "local",
            "url": "https://x/other.iso",
            "filename": "other.iso",
        },
        "Other ISO",
    )
    assert other["kind"] == "pve:%s:other.iso" % pve["id"]
    assert wait_job(other["kind"])["state"] == "done"
    real_op = m._op

    def fail_iso(pve_host, op, input_obj=None, timeout=180):
        if op == "pve-do" and (input_obj or {}).get("filename") == "fail.iso":
            raise HelperError("no space")
        return real_op(pve_host, op, input_obj, timeout)

    with monkeypatch.context() as mp:
        mp.setattr(m, "_op", fail_iso)
        with pytest.raises(HelperError, match="no space"):
            m.start_do(
                app_mod.container,
                pve,
                "iso",
                {
                    "node": "pve",
                    "do": "iso",
                    "storage": "local",
                    "url": "https://x/fail.iso",
                    "filename": "fail.iso",
                },
                "Fail ISO",
            )
    assert core_jobs.last("pve:%s:fail.iso" % pve["id"])["state"] == "failed"

    # A gone job and six failed polls both fail the job and record the failure.
    job_states[:] = [{"state": "gone", "lines": [], "detail": ""}]
    m.start_do(app_mod.container, pve, "delete", delete_req | {"vmid": 102, "name": "worker"}, "Gone test")
    gone = wait_job("pve:%s:102" % pve["id"])
    assert gone["state"] == "failed" and "lost track of it" in gone["detail"]
    assert svc.store.runs(pve["id"], 1)[0]["result"] == "failed"
    job_states[:] = [HelperError("ssh down")] * 6
    m.start_do(app_mod.container, pve, "delete", delete_req | {"vmid": 102, "name": "worker"}, "Drop test")
    dropped = wait_job("pve:%s:102" % pve["id"])
    assert dropped["state"] == "failed" and "Lost contact with pve" in dropped["detail"]
    job_states[:] = [
        {"state": "failed", "lines": ["TASK ERROR: disk full"], "detail": "TASK ERROR: disk full"}
    ]
    m.start_do(app_mod.container, pve, "delete", delete_req | {"vmid": 102, "name": "worker"}, "Task test")
    failed = wait_job("pve:%s:102" % pve["id"])
    assert failed["state"] == "failed" and "disk full" in failed["detail"]

    # Demo backend: believable reads and changes kept in memory.
    demo = demo_mod.DemoPve()
    assert 3.0 <= demo_mod.JOB_SECONDS <= 5.0
    inv = demo.call("pve-guests", {}, NOW)
    assert [(g["vmid"], g["name"]) for g in inv["guests"]] == [(101, "nas"), (102, "media")]
    stats = demo.call("pve-stats", {}, NOW)
    by = {g["vmid"]: g for g in stats["guests"]}
    assert by[101]["status"] == "running" and by[101]["tags"] == "demo;nas"
    detail = demo.call("pve-guest", {"node": "pve", "kind": "lxc", "vmid": 101}, NOW)
    assert "cipassword" not in detail["config"] and "demo-secret" not in json.dumps(detail)
    assert detail["ips"] == ["10.8.0.21"]
    assert detail["disks"][0]["key"] == "rootfs" and detail["disks"][0]["resizable"]
    assert detail["nets"][0]["mac"] == "BC:24:11:00:00:0A"
    q = demo.call("pve-guest", {"node": "pve", "kind": "qemu", "vmid": 102}, NOW)
    disks = {d["key"]: d for d in q["disks"]}
    assert disks["scsi1"]["passthrough"] and not disks["scsi1"]["resizable"]
    assert disks["ide2"]["cdrom"] and not disks["ide2"]["resizable"]
    opt = demo.call("pve-options", {"node": "pve"}, NOW)
    assert opt["nextid"] == 103 and opt["used_ids"] == [101, 102]
    assert [s["storage"] for s in opt["storages"]] == ["local", "backup", "local-lvm"]
    assert any(t["volid"].endswith(".tar.zst") for t in opt["templates"])
    assert any(i["volid"].endswith(".iso") for i in opt["isos"])
    contents = demo.call("pve-content", {"node": "pve", "storage": "backup", "content": "backup"}, NOW)
    assert len(contents["items"]) == 2 and contents["items"][0]["name"].startswith("vzdump-")
    aps = demo.call("pve-appliances", {"node": "pve"}, NOW)["items"]
    assert aps and all(a["section"] for a in aps)
    tasks = demo.call("pve-tasks", {"node": "pve"}, NOW)["tasks"]
    assert len(tasks) == 3 and tasks[0]["starttime"] >= tasks[1]["starttime"]
    tlog = demo.call("pve-task-log", {"node": "pve", "upid": tasks[0]["upid"]}, NOW)
    assert tlog["lines"] and tlog["running"] is False and tlog["status"] == "OK"

    def do(req, expect):
        started = demo.call("pve-do", req, NOW)
        assert len(started["job"]) == 16
        job = started["job"]
        assert demo.call("pve-job", {"job": job}, NOW)["state"] == "running"
        demo.state["jobs"][job]["ready"] = 0
        out = demo.call("pve-job", {"job": job}, NOW)
        assert out["state"] == "done" and expect in out["detail"]
        return out

    def guest_row(vmid):
        rows = demo.call("pve-guests", {}, NOW)["guests"]
        return next((g for g in rows if g["vmid"] == vmid), None)

    for action, status in (
        ("start", "running"),
        ("suspend", "suspended"),
        ("resume", "running"),
        ("shutdown", "stopped"),
    ):
        demo.call("pve-power", {"node": "pve", "kind": "qemu", "vmid": 102, "action": action}, NOW)
        assert guest_row(102)["status"] == status
    digest = q["digest"]
    demo.call(
        "pve-set",
        {
            "node": "pve",
            "kind": "qemu",
            "vmid": 102,
            "digest": digest,
            "set": {
                "name": "media2",
                "cores": 6,
                "description": "",
                "tags": "prod;web",
                "net": {"key": "net0", "bridge": "vmbr1", "vlan": 30},
            },
        },
        NOW,
    )
    g = demo.call("pve-guest", {"node": "pve", "kind": "qemu", "vmid": 102}, NOW)
    assert g["config"]["name"] == "media2" and g["config"]["cores"] == "6"
    assert "description" not in g["config"] and g["config"]["tags"] == "prod;web"
    assert "virtio=BC:24:11:00:00:0B" in g["config"]["net0"]
    assert "bridge=vmbr1" in g["config"]["net0"] and "tag=30" in g["config"]["net0"]
    assert g["digest"] != digest and guest_row(102)["name"] == "media2"
    demo.call("pve-resize", {"node": "pve", "kind": "qemu", "vmid": 102, "disk": "scsi0", "add_gb": 10}, NOW)
    resized = {
        d["key"]: d
        for d in demo.call("pve-guest", {"node": "pve", "kind": "qemu", "vmid": 102}, NOW)["disks"]
    }
    assert resized["scsi0"]["size"] == 80 * (1 << 30)

    do(
        {
            "node": "pve",
            "do": "create_ct",
            "vmid": 103,
            "hostname": "ct-demo",
            "ostemplate": "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
            "storage": "local-lvm",
            "disk_gb": 8,
            "cores": 2,
            "memory": 1024,
            "bridge": "vmbr0",
            "ip": "dhcp",
            "start": True,
        },
        "Created container ct-demo (103)",
    )
    ct = demo.call("pve-guest", {"node": "pve", "kind": "lxc", "vmid": 103}, NOW)
    assert ct["config"]["hostname"] == "ct-demo" and ct["disks"][0]["size"] == 8 * (1 << 30)
    assert demo.call("pve-options", {"node": "pve"}, NOW)["nextid"] == 104
    do(
        {
            "node": "pve",
            "do": "create_vm",
            "vmid": 104,
            "name": "vm-demo",
            "ostype": "l26",
            "storage": "local-lvm",
            "disk_gb": 20,
            "cores": 2,
            "memory": 2048,
            "bridge": "vmbr0",
            "vlan": 20,
            "iso": "local:iso/debian-13.8.0-amd64-netinst.iso",
            "uefi": True,
            "tpm": True,
            "start": False,
        },
        "Created VM vm-demo (104)",
    )
    vm = demo.call("pve-guest", {"node": "pve", "kind": "qemu", "vmid": 104}, NOW)
    assert {d["key"] for d in vm["disks"]} >= {"scsi0", "ide2", "efidisk0", "tpmstate0"}
    assert vm["nets"][0]["vlan"] == 20
    do(
        {
            "node": "pve",
            "do": "clone",
            "kind": "qemu",
            "vmid": 102,
            "newid": 105,
            "name": "clone-demo",
            "storage": "local-lvm",
        },
        "Cloned qemu 102 to 105",
    )
    assert (
        demo.call("pve-guest", {"node": "pve", "kind": "qemu", "vmid": 105}, NOW)["config"]["name"]
        == "clone-demo"
    )
    do(
        {
            "node": "pve",
            "do": "restore",
            "kind": "lxc",
            "vmid": 106,
            "volid": "backup:backup/vzdump-lxc-101-2026_12_21-00_00_01.tar.zst",
            "storage": "local-lvm",
            "name": "restored",
        },
        "Restored lxc 106",
    )
    assert (
        demo.call("pve-guest", {"node": "pve", "kind": "lxc", "vmid": 106}, NOW)["config"]["hostname"]
        == "restored"
    )
    do(
        {"node": "pve", "do": "delete", "kind": "qemu", "vmid": 105, "name": "clone-demo"},
        "Deleted clone-demo (105)",
    )
    with pytest.raises(HelperError, match="not on this Proxmox host"):
        demo.call("pve-guest", {"node": "pve", "kind": "qemu", "vmid": 105}, NOW)
    do(
        {
            "node": "pve",
            "do": "appliance",
            "storage": "local",
            "template": "alpine-3.20-default_20240908_amd64.tar.xz",
        },
        "Downloaded template",
    )
    vz = demo.call("pve-content", {"node": "pve", "storage": "local", "content": "vztmpl"}, NOW)["items"]
    assert any(i["volid"].endswith("alpine-3.20-default_20240908_amd64.tar.xz") for i in vz)
    do(
        {
            "node": "pve",
            "do": "iso",
            "storage": "local",
            "url": "https://example.com/tools.iso",
            "filename": "tools.iso",
        },
        "Downloaded ISO tools.iso",
    )
    isos = demo.call("pve-content", {"node": "pve", "storage": "local", "content": "iso"}, NOW)["items"]
    assert any(i["name"] == "tools.iso" for i in isos)
    volid = "backup:backup/vzdump-lxc-101-2026_12_21-00_00_01.tar.zst"
    do({"node": "pve", "do": "backup_delete", "storage": "backup", "volid": volid}, "Deleted backup")
    left = demo.call("pve-content", {"node": "pve", "storage": "backup", "content": "backup"}, NOW)["items"]
    assert all(i["volid"] != volid for i in left)

    # Settings forms: the helper's own checks, run by the demo against its state.
    forms = demo_mod.DemoPve()
    vm = {"node": "pve", "kind": "qemu", "vmid": 102}
    fields = {f["key"]: f for f in forms.call("pve-schema", {"kind": "qemu"}, NOW)["config"]}
    assert fields["net"]["indexed"] and fields["net"]["default_part"] == "model"
    assert fields["demo-new-setting"]["group"] == "other" and fields["hookscript"]["locked"]
    read = forms.call("pve-config", vm, NOW)
    assert read["parts"]["net0"]["macaddr"] == "BC:24:11:00:00:0B" and "demo-secret" not in json.dumps(read)

    def put(**kw):
        return forms.call("pve-config-set", dict(vm, digest=read["digest"], **kw), NOW)

    refusals: list[tuple[dict[str, object], str]] = [
        ({"hookscript": "local:snippets/x.sh"}, "locked"),
        ({"cores": 4096}, "invalid_input"),
        ({"net0": {"model": "virtio", "bridge": "vmbr0,link_down=1"}}, "invalid_input"),
        ({"scsi2": "local-lvm:vm-101-disk-0"}, "invalid_input"),  # another guest's disk
        ({"scsi2": "local-lvm:1,import-from=/etc/shadow"}, "invalid_input"),
        ({"scsi2": "/etc"}, "risks_not_accepted"),
        ({"hostpci0": "0000:00:02.0"}, "risks_not_accepted"),
    ]
    for asked, code in refusals:
        refused = put(set=asked)
        assert refused["code"] == code, (asked, refused)
    assert forms.call("pve-config-set", dict(vm, digest="0" * 40, set={"cores": 2}), NOW)["code"] == "changed"
    assert forms.call("pve-config", vm, NOW) == read  # nothing refused was written
    assert put(set={"hostpci0": "0000:00:02.0"}, accept=refused["risks"])["ok"]
    with pytest.raises(hp.DieExit) as dash:
        hp._pve_reject_dash({"description": "--delete"})
    assert "start with" in dash.value.msg
    for tail in ("monitor", "agent/exec"):
        path = "/nodes/pve/qemu/102/" + tail
        assert hp.pve_answer(lambda p=path: hp.pve_allowed("create", p))["code"] == "not_allowed"
    removal = dict(vm, action="firewall_rule_remove", params={"pos": 0}, confirm="wrong")
    assert forms.call("pve-action", removal, NOW)["code"] == "confirmation_mismatch"
    assert forms.call("pve-action", removal | {"confirm": "media"}, NOW)["ok"]
    assert len(forms.call("pve-firewall", vm, NOW)["rules"]) == 2
    own: list[tuple[dict[str, object], list[str]]] = [
        ({"net0": "virtio,bridge=vmbr1"}, []),
        ({}, ["scsi0"]),
        ({"memory": 16}, []),
    ]
    for edits, remove in own:
        with pytest.raises(ValueError, match="server it runs on"):
            m.config_set(pve, "pve", "qemu", 100, "d" * 40, edits, remove, [])
    # More memory is fine, also in the form's own notation, but not all that the Proxmox host has.
    with monkeypatch.context() as mp:
        sent: list[dict[str, object]] = []
        mp.setattr(m, "guest_read", lambda *_a: {"values": {"memory": "8192"}})
        mp.setattr(m, "stats", lambda *_a: {"nodes": [{"node": "pve", "maxmem": 31680 << 20}]})
        mp.setattr(m, "_quiet", lambda _host, _what, _op, req, *_a: sent.append(req["set"]))
        for more in ("current=16384", {"current": 16384}, "16384", 29632):
            m.config_set(pve, "pve", "qemu", 100, "d" * 40, {"memory": more}, [], [])
        assert len(sent) == 4
        for bad, why in (
            ("current=4096", "cannot lower"),
            ("current=30720", "29632 or less"),
            ("x", "lower"),
        ):
            with pytest.raises(ValueError, match=why):
                m.config_set(pve, "pve", "qemu", 100, "d" * 40, {"memory": bad}, [], [])
        assert len(sent) == 4
    for action in ("migrate", "template", "volume_remove"):
        with pytest.raises(ValueError, match="server it runs on"):
            m.action(app_mod.container, pve, "pve", "qemu", 100, action, {}, "vpn")

    # Service start_do on the fake backend runs the demo job and refreshes the listing.
    monkeypatch.setattr(demo_mod, "JOB_SECONDS", 0)
    fake_svc = pm.PatchingService(
        PatchStore(tmp_path / "fake-pve.db"),
        None,
        Clock(),
        backend="fake",
        state_dir=str(tmp_path),
        remote=None,
    )
    fake_svc.ensure_local()
    fake_pve = next(h for h in fake_svc.store.hosts() if h["name"] == "pve")
    fake_svc.collect(fake_pve)
    assert fake_pve["id"] in fake_svc.store.inventories()
    fake_m = fake_svc.pve_manage
    assert fake_m.guest_detail(fake_pve, "pve", "qemu", 102)["config"]["name"] == "media"
    started = fake_m.start_do(
        SimpleNamespace(clock=Clock()),
        fake_pve,
        "delete",
        {"node": "pve", "do": "delete", "kind": "qemu", "vmid": 102, "name": "media"},
        "Delete qemu media (102)",
    )
    finished = wait_job(started["kind"])
    assert finished["state"] == "done" and "Deleted media (102)" in finished["detail"]
    guests = fake_svc.store.inventories()[fake_pve["id"]]["guests"]
    assert [g["vmid"] for g in guests] == [101]
