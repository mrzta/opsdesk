"""Update all in dependency order, with canary waves (docs/PATCHING.md §11)."""

import pytest

from opsdesk.patching_store import PatchStore
from opsdesk.services import patching as pm
from opsdesk.services.patch_batch import BatchBusy, PatchBatch

T0 = 1_800_000_000
PKG = {"name": "openssl", "current": "1", "new": "2", "security": True, "origin": "Debian-Security"}


class Clock:
    t = T0

    def time(self):
        return self.t


class Remote:
    def __init__(self):
        self.calls = []
        self.fail_run = set()
        self.restart = set()  # hosts that say they need one

    def run(self, host, op, mode="", input_obj=None, timeout=180):
        self.calls.append((host["name"], op))
        if op == "patch-status":
            done = any(c == (host["name"], "patch-run") for c in self.calls)
            pkgs = [] if done else [PKG]
            return {
                "host": {"macs": []},
                "pending": {"total": len(pkgs), "security": len(pkgs), "packages": pkgs, "removals": []},
                "reboot": {"required": host["name"] in self.restart},
            }
        if op == "patch-dryrun":
            return {"packages": [PKG], "removals": [], "total": 1, "security_count": 1, "digest": "d"}
        if op == "patch-run":
            if host["name"] in self.fail_run:
                raise pm.HelperError("dpkg error")
            return {"ok": True, "changed": ["openssl"], "pre_post": {"regressions": {}}}
        return {}

    def hello(self, host, timeout=60):
        return {"boot_id": "b%d" % self.calls.count((host["name"], "patch-reboot"))}


@pytest.fixture
def svc(tmp_path):
    store = PatchStore(tmp_path / "history.db")
    clock = Clock()
    s = pm.PatchingService(
        store, helper_client=None, clock=clock, server_name="vpn", state_dir=str(tmp_path), remote=Remote()
    )
    s.clock_ = clock  # type: ignore[attr-defined]
    store.ensure_local("vpn", now=T0)
    return s


def _add(svc, name, n):
    h = svc.store.add_remote_host(
        name, "10.8.0.%d" % n, "root", "SHA256:%s" % name, "ssh-ed25519", "", now=T0
    )
    svc.collect(h)
    return svc.store.get_host(h["id"])


def _batch(svc, tmp_path):
    return PatchBatch(svc, tmp_path / "batch.json", sleep=lambda s: None, clock=svc.clock_.time)


def test_canary_failure_stops_the_main_wave(svc, tmp_path, monkeypatch):
    svc.remote.restart.update({"canary1", "main1"})
    canary, _main = _add(svc, "canary1", 2), _add(svc, "main1", 3)
    svc.set_wave(canary, "canary")
    svc.remote.fail_run.add("canary1")
    own_web = _add(svc, "own-web", 4)
    svc.store.set_updates_owner(own_web["id"], "host")
    sent: list[str] = []
    monkeypatch.setattr(svc, "alert_wave_stopped", sent.append)
    b = _batch(svc, tmp_path)
    assert "own-web" not in [h["name"] for h in b.candidates("security")]
    b.start("security", True)
    b._thread.join(10)
    st = b.state()
    assert st["status"] == "failed" and "canary1" in st["error"] and sent
    assert ("main1", "patch-run") not in svc.remote.calls
    assert ("own-web", "patch-run") not in svc.remote.calls
    assert ("own-web", "patch-reboot") not in svc.remote.calls
    assert not [c for c in svc.remote.calls if c[1] == "patch-reboot"]  # nothing is restarted
    assert next(h for h in st["hosts"] if h["name"] == "main1")["step"] == "skipped"


def test_healthy_canary_soaks_then_main_wave_runs_in_its_window(svc, tmp_path, monkeypatch):
    svc.remote.restart.add("main1")
    canary, _main = _add(svc, "canary1", 2), _add(svc, "main1", 3)
    svc.set_wave(canary, "canary")
    with pytest.raises(ValueError, match="cannot be a canary"):
        svc.set_wave(svc.store.get_host("local"), "canary")
    b = _batch(svc, tmp_path)
    b.start("security", True)
    b._thread.join(10)
    assert b.state()["status"] == "soaking"
    with pytest.raises(BatchBusy):  # a second run would throw the soak away
        b.start("security", False)
    assert ("main1", "patch-run") not in svc.remote.calls

    svc.clock_.t += 25 * 3600  # soak over, but outside main1's window
    monkeypatch.setattr(svc, "in_window_now", lambda host: False)
    assert b.tick() == "waiting"
    # The window closes while main1 updates: its restart waits for the next one.
    monkeypatch.setattr(svc, "in_window_now", lambda host: ("main1", "patch-run") not in svc.remote.calls)
    b.tick()
    b._thread.join(10)
    assert ("main1", "patch-run") in svc.remote.calls
    assert b.state()["status"] == "waiting" and ("main1", "patch-reboot") not in svc.remote.calls
    assert b.tick() == "waiting"
    monkeypatch.setattr(svc, "in_window_now", lambda host: True)
    b.tick()
    b._thread.join(10)
    assert svc.remote.calls.count(("main1", "patch-reboot")) == 1
    assert b.state() is None  # done: recorded in Activity, no lingering card
