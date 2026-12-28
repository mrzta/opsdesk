"""Remote hosts & onboarding scenarios: opsdesk-remote script & agentless transport,
enrolment/pinning/dispatch/reboots/batch/daily summary, and one-command onboarding."""

import base64
import datetime
import json
import subprocess
import time
from typing import Any

import pytest
from conftest import open_helper

from opsdesk import remote_hosts
from opsdesk.errors import HelperError
from opsdesk.services import patching as pm

NOW = int(time.time())
KEY_B64 = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519 onboard-test-key").decode()
REPORT = "ssh-ed25519 %s root@box\nssh-rsa AAAAB3NzaC1yc2E= root@box\nhostname=box\nos=debian:13\n" % KEY_B64


# ------------------------------------------------ 1. opsdesk-remote drift/protocol & agentless SSH streaming


# ---------------------------------------- 2. Remote host enrolment, dispatch, reboots, batch & daily summary


# ------------------------------------------------------------------ 3. One-command onboarding


# ---- carried over from main's tests/test_patching_remote.py: coverage the consolidation had dropped
class FakeRemote:
    """Transport double: canned hello/status/dry-run/run per op."""

    def __init__(self):
        self.calls = []
        self.sha = "hash-abc-123"
        _pkgs = [
            {
                "name": "openssl",
                "current": "3.0-1",
                "new": "3.0-2",
                "security": True,
                "origin": "Ubuntu:26.04/resolute-security",
                "changelog": "",
            }
        ]
        self.status: dict[str, Any] = {
            "schema": 1,
            "host": {
                "hostname": "uk-vps",
                "os": "ubuntu",
                "os_version": "26.04",
                "kernel_running": "6.8.0-45",
                "kernel_installed_newest": "6.8.0-90",
                "kernel_reboot_needed": True,
            },
            "collected_at": NOW,
            "supported": True,
            "unsupported_reason": "",
            "pending": {
                "total": 1,
                "security": 1,
                "packages": [
                    {
                        "name": "openssl",
                        "current": "3.0-1",
                        "new": "3.0-2",
                        "security": True,
                        "origin": "Ubuntu:26.04/resolute-security",
                        "changelog": "",
                    }
                ],
                "removals": [],
            },
            "holds": [],
            "reboot": {"required": True, "since": NOW - 86400, "packages": ["libc6"]},
            "last_auto_run": {},
            "space": {
                "root_free_mb": 9000,
                "boot_free_mb": 500,
                "root_total_mb": 60000,
                "boot_total_mb": 960,
            },
            "next_scheduled": {},
            "handmade": {"present": False, "files": []},
            "stacks": [
                {
                    "path": "/srv/stacks/nextcloud",
                    "protected": True,
                    "protection_reason": "Nextcloud AIO mastercontainer detected",
                    "no_auto_update_marker": False,
                    "mode": "off",
                    "images": [
                        {
                            "name": "ghcr.io/nextcloud-releases/aio-mastercontainer:latest",
                            "local_digest": "sha256:a",
                            "registry_digest": "sha256:b",
                            "update_available": True,
                            "checked_at": NOW,
                        }
                    ],
                    "last_run": {},
                },
                {
                    "path": "/srv/stacks/media",
                    "protected": False,
                    "protection_reason": "",
                    "no_auto_update_marker": False,
                    "mode": "auto",
                    "images": [
                        {
                            "name": "jellyfin/jellyfin:latest",
                            "local_digest": "sha256:c",
                            "registry_digest": "sha256:d",
                            "update_available": True,
                            "checked_at": NOW,
                        }
                    ],
                    "last_run": {},
                },
            ],
        }
        self.dryrun = {
            "mode": "security",
            "packages": _pkgs,
            "removals": [],
            "total": 1,
            "security_count": 1,
            "digest": "remotedigest",
            "free_root_mb": 9000,
            "free_boot_mb": 500,
            "checked_at": NOW,
        }

    def fetch_key(self, address, timeout=8):
        if str(address) == "10.8.0.2":
            raise HelperError("no SSH host key")
        return {
            "host": address,
            "type": "ssh-ed25519",
            "key_b64": "AAAAC3NzaC1lZDI1NTE5",
            "fingerprint": "SHA256:TestFingerprint123",
        }

    def ensure_keypair(self):
        return ("/unused/key", "ssh-ed25519 AAAAOPS opsdesk-vpn-managed-hosts")

    def authorized_line(self, pub):
        return remote_hosts.authorized_keys_line(pub)

    def pin(self, address, entry):
        self.pinned = (address, entry)

    boot_id = "boot-1"

    def hello(self, host, timeout=60):
        return {
            "version": "1",
            "sha256": self.sha,
            "supported": True,
            "os": "ubuntu",
            "boot_id": self.boot_id,
        }

    def run(self, host, op, mode="", input_obj=None, timeout=180):
        self.calls.append((op, mode, input_obj))
        if op == "hello":
            return self.hello(host)
        if op == "patch-status":
            # emulate the hash check run_remote performs
            if host.get("remote_script_sha256") and host["remote_script_sha256"] != self.sha:
                raise HelperError("opsdesk-remote on %s has changed" % host["address"])
            return dict(self.status)
        if op == "patch-dryrun":
            return dict(self.dryrun)
        if op == "patch-run":
            if (input_obj or {}).get("digest") != "remotedigest":
                raise HelperError("dryrun_changed: plan changed")
            return {
                "ok": True,
                "mode": mode,
                "changed": ["openssl"],
                "removals": [],
                "duration_secs": 9,
                "excerpt": "done",
                "pre_post": {"before": {}, "after": {}, "regressions": {"units": [], "containers": []}},
            }
        if op == "patch-policy-apply":
            return {"ok": True, "written": ["51opsdesk-patching"], "removed": [], "notes": []}
        if op == "patch-detect":
            files = {
                pm.HANDMADE_20AUTO: (
                    "Unattended-Upgrade::Allowed-Origins {\n"
                    '\t"${distro_id}:${distro_codename}-security";\n};\n'
                )
            }
            return {"files": files, "markers": []}
        if op == "patch-adopt":
            return {"ok": True, "written": [], "removed": [pm.HANDMADE_20AUTO], "backup_dir": "/b"}
        if op == "stacks-update":
            return {
                "ok": True,
                "stacks": [
                    {"path": p, "result": "updated"}
                    for p in (input_obj or {}).get("targets") or ["/srv/stacks/media"]
                ],
            }
        if op == "patch-reboot":
            return {"ok": True}
        if op == "patch-schedule-reboot":
            return {"ok": True, "scheduled": True, "at": (input_obj or {}).get("at")}
        if op == "patch-cancel-reboot":
            return {"ok": True}
        if op == "patch-refresh":
            return {"ok": True}
        if op == "holds-release":
            return {"ok": True, "released": [h["name"] for h in self.status.pop("holds")]}
        raise HelperError("unexpected op %s" % op)


@pytest.fixture
def remote_svc(app_mod, monkeypatch):
    svc = app_mod.container.patching
    fake = FakeRemote()
    monkeypatch.setattr(svc, "remote", fake)
    return svc, fake


def _enrol(svc, fake, address="10.8.0.5"):
    return svc.enrol(address, "uk-vps", "root", "SHA256:TestFingerprint123")


def test_reboot_now_schedule_window_and_watcher(remote_svc):
    svc, fake = remote_svc
    host = _enrol(svc, fake)
    # inside the default window 03:00-05:00 UTC: next 03:30 UTC
    dt = datetime.datetime.now(datetime.UTC).replace(hour=3, minute=30, second=0, microsecond=0)
    if dt.timestamp() <= time.time():
        dt += datetime.timedelta(days=1)
    svc.schedule_reboot(host, int(dt.timestamp()))
    with pytest.raises(ValueError, match="outside"):
        svc.schedule_reboot(host, int(dt.timestamp()) + 6 * 3600)
    assert not svc.restarting(host["id"])  # a planned one is not a restart under way
    svc.reboot_now(host)
    assert svc.restarting(host["id"])
    pending = svc.store.pending_reboots(host["id"])
    assert [r["action"] for r in pending] == ["now"]  # the planned restart is gone, on the host too
    assert any(c[0] == "patch-cancel-reboot" for c in fake.calls)
    svc._watch_pending(host)  # still answering from the old boot: not back yet
    assert not any(r["result"] == "ok" and r["kind"] == "reboot" for r in svc.store.runs(host["id"], 10))
    fake.boot_id = "boot-2"
    svc.follow_restart(host, every=0.01).join(5)  # the press itself is followed, not the next pass
    assert not svc.restarting(host["id"])
    runs = svc.store.runs(host["id"], 10)
    assert any(
        r["kind"] == "reboot" and r["result"] == "ok" and "Back after reboot" in r["summary"] for r in runs
    )


def _with_boot(fake, boot_id, booted_at=NOW - 600):
    host = dict(fake.status["host"], boot_id=boot_id, booted_at=booted_at)
    fake.status = dict(fake.status, host=host)
    fake.boot_id = boot_id


def test_reboot_outside_opsdesk_is_noticed_and_logged(remote_svc):
    svc, fake = remote_svc
    _with_boot(fake, "boot-1")
    host = _enrol(svc, fake)
    calls_before = len([c for c in fake.calls if c[0] == "patch-status"])
    svc.collect_all()  # fresh snapshot and same boot: only the cheap probe, no full check
    assert len([c for c in fake.calls if c[0] == "patch-status"]) == calls_before
    _with_boot(fake, "boot-2")  # someone rebooted it from its own console
    svc.collect_all()
    assert len([c for c in fake.calls if c[0] == "patch-status"]) == calls_before + 1
    runs = svc.store.runs(host["id"], 10)
    assert any(r["action"] == "detected" and "Rebooted outside OpsDesk" in r["summary"] for r in runs)
    # nothing stays held back from updates on a managed server
    fake.status["holds"] = [{"name": "rclone", "permanent": True}]
    svc.collect(host)
    assert svc.store.latest_snapshot(host["id"])["payload"]["holds"] == []
    released = [r["summary"] for r in svc.store.runs(host["id"], 10) if r["action"] == "release"]
    assert released == ["Can update again: rclone"]

    # OpsDesk's own server added over SSH is the same machine as "local": one row, not two
    me = svc.server_vpn_ip()
    own = svc.enrol(me, "This server", "root", "SHA256:TestFingerprint123")
    assert own["own"] and own["transport"] == "stream"
    ids = [h["id"] for h in svc.store.hosts()]
    assert own["id"] in ids and "local" not in ids
    # its key line is accepted only from where OpsDesk really connects from
    assert 'from="%s",no-port-forwarding' % me in svc.self_setup()["command"]

    # an update that outlives the connection is completed from what the host kept, and only once
    kept: dict[str, Any] = {"running": True, "result": None}
    real = fake.run

    def lost(host, op, mode="", input_obj=None, timeout=180):
        if op == "patch-run":
            raise HelperError("Connection closed by remote host")
        return dict(kept) if op == "patch-result" else real(host, op, mode, input_obj, timeout)

    fake.run = lost
    with pytest.raises(HelperError, match="carries on"):
        svc.run(own, "all", "remotedigest")
    assert svc.settle_run(own) is False
    kept.update(running=False, result={"ok": True, "result": {"ok": True, "changed": ["docker-ce"]}})
    assert svc.settle_run(own) is True
    assert svc.settle_run(own) is False
    done = [r for r in svc.store.runs(own["id"], 10) if r["kind"] == "os"]
    assert [(r["result"], r["summary"]) for r in done] == [("ok", "1 package(s) updated")]

    svc.remove_host(own, "This server")
    assert "local" in [h["id"] for h in svc.store.hosts()]


# ------------------------------------------------ LAN access on a managed server
WG_CONF = """[Interface]
PrivateKey = SECRET
Address = 10.8.0.9/24

[Peer]
PublicKey = OTHER
AllowedIPs = 10.99.0.0/24

[Peer]
PublicKey = VPNPEER
AllowedIPs = 10.8.0.0/24
"""


def test_vpn_route_changes_one_route_and_restores_on_failure(tmp_path, monkeypatch):
    with open_helper(tmp_path, "helper") as (mod, _, _mp):
        h: Any = mod
        conf = tmp_path / "opsdesk-patch.conf"
        conf.write_text(WG_CONF)
        conf.chmod(0o600)
        calls: list[list[str]] = []
        fail = {"route": False}
        addrs = [
            {"ifname": "opsdesk-patch", "addr_info": [{"local": "10.8.0.9", "prefixlen": 24}]},
            {"ifname": "eth0", "addr_info": [{"local": "172.16.5.4", "prefixlen": 24}]},
        ]

        def run(argv, timeout=60):
            calls.append(argv)
            bad = fail["route"] and "route" in argv
            out = json.dumps(addrs) if "addr" in argv else ""
            return subprocess.CompletedProcess(argv, 1 if bad else 0, out, "no such device" if bad else "")

        monkeypatch.setattr(h, "WG_CONF_DIR", str(tmp_path))
        monkeypatch.setattr(h, "run", run)

        def call(subnet, on):
            req = {"subnet": subnet, "vpn_ip": "10.8.0.9", "on": on}
            monkeypatch.setattr(h, "_patch_input_json", lambda: req)
            h.cmd_vpn_route([])

        call("192.168.0.0/24", True)
        assert conf.read_text() == WG_CONF.replace("10.8.0.0/24", "10.8.0.0/24, 192.168.0.0/24")
        assert conf.stat().st_mode & 0o777 == 0o600
        assert calls[-2:] == [
            ["wg", "set", "opsdesk-patch", "peer", "VPNPEER", "allowed-ips", "10.8.0.0/24,192.168.0.0/24"],
            ["ip", "-4", "route", "replace", "192.168.0.0/24", "dev", "opsdesk-patch"],
        ]
        call("192.168.0.0/24", False)
        assert conf.read_text() == WG_CONF
        for bad in ("172.16.5.0/24", "8.8.8.0/24"):  # its own network; not a private one
            with pytest.raises(SystemExit):
                call(bad, True)
        fail["route"] = True
        with pytest.raises(SystemExit):
            call("192.168.0.0/24", True)
        assert conf.read_text() == WG_CONF

        # The same script makes stacks: private files, secrets on no command line, nothing overwritten.
        root = tmp_path / "stacks"
        fail["up"] = False
        service = {
            "image": "nginx",
            "privileged": True,
            "environment": {"DB_PASSWORD": "hunter2hunter"},
            "volumes": [{"type": "bind", "source": str(root / "shop" / "data")}],
            "ports": [{"target": 80, "published": "443", "protocol": "tcp"}],
        }

        def docker(argv, timeout=60):
            calls.append(argv)
            out, err, code = "", "", 0
            if "config" in argv:
                out = json.dumps({"name": "shop", "services": {"web": service}})
            elif "ps" in argv and fail.get("loop"):
                out = json.dumps([{"Name": "shop-web-1", "Service": "web", "State": "restarting"}])
            elif "up" in argv and fail["up"]:
                err, code = "bad password hunter2hunter", 1
            return subprocess.CompletedProcess(argv, code, out, err)

        monkeypatch.setattr(h, "run", docker)
        monkeypatch.setattr(h, "STACK_ROOTS", (str(root),))
        monkeypatch.setattr(h, "PATCH_LOCK_FILE", str(tmp_path / "patch.lock"))
        monkeypatch.setattr(h, "_stack_port_busy", lambda port, proto: False)
        monkeypatch.setattr(h.time, "sleep", lambda s: None)
        req = {"name": "shop", "compose": "services: {}\n", "env": "DB_PASSWORD=hunter2hunter\n"}
        refused = h.stack_do({**req, "do": "create"})
        assert refused["refused"] == "risks" and len(refused["risks"]) == 1  # ./data is its own folder
        assert not (root / "shop").exists() and not list(root.iterdir())
        fail["up"] = True
        made = h.stack_do({**req, "do": "create", "accepted": refused["risks"]})
        assert not made["started"] and made["reason"] == "bad password ***"
        for leaf in ("compose.yaml", ".env", ".opsdesk-stack"):
            assert (root / "shop" / leaf).stat().st_mode & 0o777 == 0o600
        assert not any("hunter2" in " ".join(a) for a in calls)
        fail["loop"] = True  # a crash loop counts as running: saving starts the new file, or puts it back
        assert h.stack_do({**req, "do": "change", "accepted": refused["risks"]})["restored"]
        fail["loop"] = False
        # One setting at a time: the other lines stay as they were, and awkward values come back unchanged.
        awkward = "a'b\"c$d\\"
        before = "# note\nKEEP='two\nlines'\nDB_PASSWORD=old\nGONE=1\n"
        after = h.stack_env_merge(before, {"DB_PASSWORD": awkward, "NEW": "x #y"}, {"GONE"})
        assert after.startswith("# note\nKEEP='two\nlines'\nDB_PASSWORD=") and "GONE" not in after
        read = {k: v for k, _, v in h._stack_env_entries(after) if k}
        assert read == {"KEEP": "two\nlines", "DB_PASSWORD": awkward, "NEW": "x #y"}
        for no in ({"A": "secret\nB=2"}, {"A B": "secret"}, {"COMPOSE_FILE": "secret"}, {"A": "s" * 5000}):
            with pytest.raises(ValueError) as refusal:
                h.stack_env_asked(no, [])
            assert "secret" not in str(refusal.value)
        with pytest.raises(SystemExit):  # never over one that exists
            h.stack_do({**req, "do": "create", "accepted": refused["risks"]})
        monkeypatch.setattr(h, "_stack_port_busy", lambda port, proto: True)
        assert h.stack_do({**req, "do": "start"})["refused"] == "ports"
        (root / "other").mkdir()
        with pytest.raises(SystemExit):  # not one OpsDesk made
            h.stack_do({"do": "remove", "name": "other"})
        (root / "shop" / "data").mkdir()
        assert h.stack_do({"do": "remove", "name": "shop"})["kept_folder"] == str(root / "shop")
        assert [p.name for p in (root / "shop").iterdir()] == ["data"]
        assert not any("--volumes" in a for a in calls)
