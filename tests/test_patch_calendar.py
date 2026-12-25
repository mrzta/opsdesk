"""Maintenance calendar, freezes and the reboot Postpone link (docs/PATCHING.md §12)."""

import datetime

import pytest

from opsdesk.patching_store import PatchStore
from opsdesk.services import patching as pm

T0 = int(datetime.datetime(2026, 12, 21, 12, 0).timestamp())


class Clock:
    t = T0

    def time(self):
        return self.t


class Remote:
    def __init__(self):
        self.calls = []

    def run(self, host, op, mode="", input_obj=None, timeout=180):
        self.calls.append((host["name"], op, input_obj or {}))
        if op == "patch-status":
            return {"host": {}, "pending": {}, "reboot": {"required": True}}
        return {"ok": True}

    def hello(self, host, timeout=60):
        return {"boot_id": "b1"}


@pytest.fixture
def svc(tmp_path):
    s = pm.PatchingService(
        PatchStore(tmp_path / "h.db"), None, Clock(), state_dir=str(tmp_path), remote=Remote()
    )
    h = s.store.add_remote_host("web", "10.8.0.5", "root", "SHA256:w", "ssh-ed25519", "", now=T0)
    s.store.set_updates_owner(h["id"], "opsdesk", now=T0)
    s.host_ = s.store.get_host(h["id"])  # type: ignore[attr-defined]
    return s


def _applied(svc):
    return [c[2] for c in svc.remote.calls if c[1] == "patch-policy-apply"]


def test_freeze_pauses_host_updates_and_restores_them(svc):
    svc.freezes.add("2026-12-21", "2026-12-22", "launch week")
    assert svc.freezes.not_paused() == ["web"]  # not written yet: named until it is
    svc.freezes.enforce()
    assert svc.freezes.not_paused() == []
    svc.freezes.enforce()  # idempotent: written once
    assert [p["os_updates"] for p in _applied(svc)] == ["off"]
    assert svc.store.get_host(svc.host_["id"])["frozen"] == 1
    # Saving the policy during the freeze writes the frozen copy and stores the real body.
    host = svc.store.get_host(svc.host_["id"])
    svc.apply_policy(host, {**svc.policy_of(host), "name": "Changed", "auto_reboot": "window"})
    assert [p["os_updates"] for p in _applied(svc)] == ["off", "off"]
    assert _applied(svc)[-1]["auto_reboot"] == "never"
    host = svc.store.get_host(host["id"])
    assert host["frozen"] == 1 and svc.policy_of(host)["auto_reboot"] == "window"
    # A failed policy write leaves the stored policy and assignment alone.
    old_pid, old_name = host["policy_id"], svc.policy_of(host)["name"]
    original_run = svc.remote.run

    def fail_policy(*_a, **_k):
        raise pm.HelperError("helper down")

    svc.remote.run = fail_policy
    with pytest.raises(pm.HelperError):
        svc.apply_policy(host, {**svc.policy_of(host), "name": "Never stored"})
    svc.remote.run = original_run
    assert svc.policy_of(host)["name"] == old_name and svc.store.get_host(host["id"])["policy_id"] == old_pid
    svc.clock.t += 2 * 86400  # 23rd: the freeze is over
    svc.freezes.enforce()
    assert [p["os_updates"] for p in _applied(svc)] == ["off", "off", "all"]
    assert _applied(svc)[-1]["auto_reboot"] == "window"
    assert svc.store.get_host(svc.host_["id"])["frozen"] == 0
    svc.cancel_reboot(svc.host_)  # no restart planned: nothing goes into history
    assert not [r for r in svc.store.runs(svc.host_["id"], 30) if r["action"] == "cancel"]


def test_reboot_notice_once_and_postpone_works_once(svc):
    host = svc.host_
    at = T0 + 20 * 60
    svc.schedule_reboot(host, at, any_time=True)
    due = svc.reboot_notices_due()
    assert [h["name"] for h, _ in due] == ["web"]
    svc.mark_reboot_notified(due[0][1])
    assert svc.reboot_notices_due() == []
    run_id = due[0][1]["id"]
    _h, new_at = svc.postpone_reboot(run_id, at)
    assert new_at == at + 3600
    with pytest.raises(ValueError, match="no longer scheduled"):
        svc.postpone_reboot(run_id, at)
    ops = [c[1] for c in svc.remote.calls]
    assert ops.count("patch-schedule-reboot") == 2 and "patch-cancel-reboot" in ops
    cal = svc.freezes.calendar()
    assert any("web reboots" in i["text"] for d in cal for i in d["entries"])

    # Overview (patching.overview): all from stored data, waiting since, failures put right, unknowns.
    from types import SimpleNamespace
    from typing import Any

    from opsdesk.core.patch_overview import build_overview
    from opsdesk.services.pc_updates import support_info, validate_updates

    waiter = svc.store.add_remote_host("waiter", "10.8.0.20", "root", "SHA256:w2", "ssh-ed25519", "")
    blank = svc.store.add_remote_host("blank", "10.8.0.21", "root", "SHA256:b", "ssh-ed25519", "")
    pkg = {"name": "openssl", "current": "1", "new": "2", "security": True, "origin": "Debian-Security"}
    old = {
        "host": {"os": "debian", "os_version": "13"},
        "pending": {"total": 1, "security": 1, "packages": [pkg]},
        "reboot": {},
    }
    svc.store.record_snapshot(waiter["id"], old, now=T0 - 6 * 86400)
    svc.store.record_snapshot(waiter["id"], old, now=T0)
    pc = svc.store.add_app_host("pc-win", "10.8.0.22", "", now=T0)
    raw = {
        "checked": T0,
        "ok": True,
        "edition": "Windows 10 Pro",
        "build": "22H2",
        "restart": True,
        "waiting": [
            {
                "id": "x",
                "title": "T" * 500 + "\x00\x07",
                "kb": "KB123",
                "kind": "bad",
                "size": 5,
                "restart": True,
                "since": T0 - 86400,
            },
            *[
                {"id": "i%d" % i, "title": "t", "kb": "KB9", "kind": "security", "since": T0}
                for i in range(120)
            ],
        ],
        "recent": [{"title": "r", "kb": "KB1", "at": T0, "ok": True, "code": "0"}] * 60,
        "app": "1.1.0",
    }
    rec = validate_updates(raw, T0)
    assert len(rec["waiting"]) == 100 and len(rec["recent"]) == 50
    assert len(rec["waiting"][0]["title"]) == 200 and "\x00" not in rec["waiting"][0]["title"]
    assert rec["waiting"][0]["kind"] == "other" and support_info("Windows 10 Pro", "22H2", T0)["ended"]
    svc.store.save_pc_updates(pc["id"], rec, now=T0)
    container: Any = SimpleNamespace(
        patching=svc,
        updates=SimpleNamespace(load_settings=lambda: {"last_check": {"tray": {"version": "1.3.0"}}}),
    )
    calls = len(svc.remote.calls)
    ov = build_overview(container, T0)
    assert len(svc.remote.calls) == calls  # no server is called
    rows = {r["host_id"]: r for r in ov.servers}
    assert rows[waiter["id"]]["packages"][0]["waiting_since"] == T0 - 6 * 86400
    assert rows[waiter["id"]]["last_runs"] == []
    assert rows[blank["id"]]["pending"]["security"] is None and rows[blank["id"]]["system"] == ""
    assert rows[pc["id"]]["system"] == "Windows 10 Pro 22H2" and not rows[pc["id"]]["supported"]
    assert any(w.get("app_update") for w in rows[pc["id"]]["updates"])
    assert any(p["kb"] == "KB123" and p["servers"][0]["host_id"] == pc["id"] for p in ov.packages)
    # A failed run stays in Needs attention while updates wait; a clean check afterwards puts it right.
    svc.store.record_run(waiter["id"], "os", "security", "failed", summary="dpkg failed", now=T0)
    svc.store.record_snapshot(waiter["id"], old, now=T0 + 1)
    assert svc.store.last_failed_run()["summary"] == "dpkg failed"
    attn = build_overview(container, T0 + 1).attention
    joined = [a for a in attn if a["kind"] == "failed_run" and a["host_id"] == waiter["id"]]
    assert joined and joined[0]["action"]["label"] == "Install…"
    assert "security updates have waited" in joined[0]["text"] and "last run failed" in joined[0]["text"]
    clean = {
        "host": {"os": "debian", "os_version": "13"},
        "pending": {"total": 0, "security": 0, "packages": []},
        "reboot": {},
    }
    svc.store.record_snapshot(waiter["id"], clean, now=T0 + 2)
    ov2 = build_overview(container, T0 + 2)
    assert not any(a["kind"] == "failed_run" and a["host_id"] == waiter["id"] for a in ov2.attention)
    assert next(r for r in ov2.servers if r["host_id"] == waiter["id"])["unresolved_failure"] is None
    assert next(r for r in ov2.servers if r["host_id"] == waiter["id"])["last_runs"][0]["result"] == "failed"
    # Once the same kind of run worked, it is no longer the "Last failure" either.
    svc.store.record_run(waiter["id"], "os", "security", "ok", summary="done", now=T0 + 3)
    assert (svc.store.last_failed_run() or {}).get("host_id") != waiter["id"]
    assert any(e["server"] == "All servers" and e["days"] == "Every day" for e in ov.coming_up)
    assert ov.history["weeks"][-1]["current"] is True and ov.history["weeks"][-1]["label"] == "this week"
    # A later hello refreshes the PC's Windows build; a Windows update survives OpsDesk restarting.
    svc.hello_from_app(
        "pc-win",
        "10.8.0.22",
        {"computer": "PC-WIN", "edition": "Windows 11 Pro", "version": "10.0.26100"},
        now=T0,
    )
    svc.hello_from_app(
        "pc-win",
        "10.8.0.22",
        {
            "computer": "PC-WIN",
            "edition": "Windows 11 Pro",
            "version": "10.0.26100",
            "app_version": "1.2.1",
            "restart_pending": True,
        },
        now=T0 + 5,
    )
    wp = svc.latest(pc["id"])["payload"]
    assert (
        wp["windows"]["version"] == "10.0.26100"
        and wp["host"]["os_version"] == "Windows 11 Pro 10.0.26100"
        and wp["windows"]["app_version"] == "1.2.1"
        and wp["windows"]["restart_pending"] is True
        and "pending" in wp
    )
    run_id = svc.store.record_run(pc["id"], "os", "security", "running", checks={"windows": True}, now=T0)
    svc.close_interrupted()
    assert next(r for r in svc.store.runs(pc["id"], 5) if r["id"] == run_id)["result"] == "running"
