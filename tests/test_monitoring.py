"""Live host monitoring: helper op shape, storage, collector, stream, pages and alerts."""

import json
import re
import subprocess
import time

import pytest


def sample(name="uk", now=None, cpu=12.0, mem=30.0, disk=40.0, load=0.5, services=None):
    now = int(time.time() if now is None else now)
    return {
        "schema": 1,
        "ts": now,
        "host": {"name": name, "os": "Debian", "vcpus": 4, "ram_total": 8_000_000_000, "uptime": 1000},
        "cpu": cpu,
        "mem": {"used": int(8_000_000_000 * mem / 100), "total": 8_000_000_000, "pct": mem},
        "disk": {
            "root": {
                "mount": "/",
                "used": int(100_000_000_000 * disk / 100),
                "total": 100_000_000_000,
                "pct": disk,
            },
            "worst": {
                "mount": "/",
                "used": int(100_000_000_000 * disk / 100),
                "total": 100_000_000_000,
                "pct": disk,
            },
            "mounts": [],
        },
        "load": {"one": load, "five": load, "fifteen": load},
        "processes": [
            {"name": "reindex.php", "cpu": 72.0, "mem": 420_000_000},
            {"name": "php-fpm", "cpu": 11.0, "mem": 180_000_000},
        ],
        "services": services or [{"name": "nginx", "state": "active"}],
    }


# ------------------------------------------------------------- helper / transport
def test_helper_metrics_shape_and_size(helper_mod):
    # What is busy now comes first, not what used the most since the machine started.
    with subprocess.Popen(["sh", "-c", "while :; do :; done"]) as busy:
        try:
            payload = helper_mod.metrics_payload(["myapp"])
        finally:
            busy.kill()
    now = next(p for p in payload["processes"] if p["name"] == "sh")
    assert now["cpu"] > 25 / payload["host"]["vcpus"]
    assert payload["cpu"] >= 0 and payload["mem"]["pct"] >= 0
    assert payload["host"]["vcpus"] >= 1 and {"one", "five", "fifteen"} <= set(payload["load"])
    assert payload["disk"]["root"]["mount"] == "/"
    assert all(set(p) - {"app"} == {"name", "cpu", "mem"} for p in payload["processes"])
    assert len(payload["processes"]) <= 8
    assert any(s["name"] == "myapp" for s in payload["services"])
    assert len(json.dumps(payload).encode()) < 32 * 1024


def test_ssh_transport_uses_connection_sharing_and_keeps_host_key_pinning(monkeypatch):
    from opsdesk import remote_hosts

    for bad in ("-oProxyCommand=id", "a b", "x;id", "root@h"):
        with pytest.raises(remote_hosts.RemoteError):
            remote_hosts._ssh_argv("/var/lib/opsdesk-vpn", bad, "10.8.0.9")
    # A server that never stops printing is stopped; a normal answer comes back whole.
    monkeypatch.setattr(remote_hosts, "MAX_ANSWER", 200_000)
    assert remote_hosts._run_limited(["cat"], b"x" * 150_000, 10).stdout == b"x" * 150_000
    with pytest.raises(remote_hosts.RemoteError, match="more than"):
        remote_hosts._run_limited(["yes"], b"", 10)
    with pytest.raises(subprocess.TimeoutExpired):
        remote_hosts._run_limited(["sleep", "5"], b"", 0.2)
    argv = remote_hosts._ssh_argv("/var/lib/opsdesk-vpn", "root", "10.8.0.9")
    joined = " ".join(argv)
    assert "BatchMode=yes" in argv
    assert "StrictHostKeyChecking=yes" in argv
    assert "UserKnownHostsFile=/var/lib/opsdesk-vpn/patch-known-hosts" in argv
    assert "ControlMaster=auto" in argv
    assert "ControlPersist=5m" in argv
    assert "ControlPath=/var/lib/opsdesk-vpn/ssh-%C" in argv
    assert "ConnectTimeout=10" in joined


# ------------------------------------------------------------- storage


# ------------------------------------------------------------- collector timing


# ------------------------------------------------------------- pages


# ------------------------------------------------------------- live stream


# ------------------------------------------------------------- alerts


# ------------------------------------------------------------- migrations / retention / a11y
def test_schema_migrations_record_versions_and_upgrade_old_patch_db(tmp_path):
    import sqlite3

    from opsdesk.db import applied_versions
    from opsdesk.patching_store import PatchStore

    db_path = tmp_path / "old.db"
    db = sqlite3.connect(db_path)
    db.executescript(
        """
        CREATE TABLE patch_hosts (
          id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL,
          address TEXT NOT NULL DEFAULT '', ssh_user TEXT NOT NULL DEFAULT 'root',
          host_key_sha256 TEXT NOT NULL DEFAULT '', host_key_type TEXT NOT NULL DEFAULT '',
          remote_script_sha256 TEXT NOT NULL DEFAULT '', remote_script_version TEXT NOT NULL DEFAULT '',
          policy_id TEXT NOT NULL DEFAULT '', supported INTEGER NOT NULL DEFAULT 1,
          unsupported_reason TEXT NOT NULL DEFAULT '', detached INTEGER NOT NULL DEFAULT 0,
          created INTEGER NOT NULL, updated INTEGER NOT NULL);
        """
    )
    db.commit()
    db.close()
    store = PatchStore(db_path)
    assert applied_versions(store.db, "patching") == {1, 2, 3, 4, 5, 6, 7, 8}
    cols = {r[1] for r in store.db.execute("PRAGMA table_info(patch_hosts)")}
    assert {"transport", "ssh_port", "updates_owner"} <= cols
    tables = {r[0] for r in store.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"patch_pc_updates", "patch_package_seen", "patch_installed"} <= tables
    store.close()
    again = PatchStore(db_path)
    assert applied_versions(again.db, "patching") == {1, 2, 3, 4, 5, 6, 7, 8}
    again.close()


def test_notification_overrides_silent_and_topic(app_mod, monkeypatch):
    mon = app_mod.container.monitoring
    host = {"id": "notifybox", "name": "quiet", "address": "10.8.0.70", "kind": "remote"}
    sent: list[tuple[dict, dict]] = []

    def capture(settings, msg):
        sent.append((settings, msg))
        return []

    monkeypatch.setattr("opsdesk.services.monitoring.alertmod.send_to_destinations", capture)
    monkeypatch.setattr(mon, "record_event", lambda *a, **k: None)
    base = {
        "cpu": "90",
        "cpu_for": "3",
        "mem": "90",
        "mem_for": "5",
        "disk_warn": "85",
        "disk_critical": "95",
        "load_mult": "2",
        "load_for": "5",
        "unreachable_for": "3",
        "services": "",
    }
    mon.save_rules(host["id"], {**base, "notify_mode": "silent"})
    mon.evaluate_alerts(host, sample("quiet", 1_800_000_000, disk=90), ok=True, now=1_800_000_000)
    assert sent == []
    # Clear the active disk condition, then test the ntfy topic override.
    mon.evaluate_alerts(host, sample("quiet", 1_800_000_060, disk=10), ok=True, now=1_800_000_060)
    mon.save_rules(host["id"], {**base, "notify_mode": "topic", "notify_topic": "ops-custom"})
    fake_settings = {
        "webhook": {"enabled": False, "url": ""},
        "ntfy": {"enabled": True, "server": "https://ntfy.example", "topic": "global"},
        "smtp": {"enabled": False},
    }
    monkeypatch.setattr("opsdesk.services.monitoring.alertmod.load_settings", lambda path: fake_settings)
    mon.evaluate_alerts(host, sample("quiet", 1_800_000_120, disk=90), ok=True, now=1_800_000_120)
    assert len(sent) == 1
    settings, msg = sent[0]
    assert settings["ntfy"]["topic"] == "ops-custom" and "Disk filling" in msg["title"]
    # An unreachable host keeps its other active alerts: not resolved and not sent again.
    assert mon.store.alert_state(host["id"])["disk"]["active"]
    mon.evaluate_alerts(host, {}, ok=False, error="connection refused", now=1_800_000_180)
    state = mon.store.alert_state(host["id"])
    assert state["disk"]["active"] and not any(m.get("kind") == "resolved" for _, m in sent[1:])
    assert len(sent) == 1


def test_rate_limit_public_alert_links(app_mod, client):
    from opsdesk.core import OpContext, execute
    from opsdesk.core import activity as core_activity

    res = execute("activity.collect", OpContext(app_mod.container), core_activity.CollectInput())
    assert isinstance(res.events, list) and res.expired == []  # the collector runs without Flask
    last = None
    for _ in range(31):
        last = client.get("/act/not-a-real-token")
    assert last is not None and last.status_code == 429
    assert last.headers["Retry-After"] == "600"
    assert "Too many requests" in last.get_data(as_text=True)


def test_pages_have_no_inline_styles_or_scripts():
    from pathlib import Path

    for path in (Path(__file__).resolve().parent.parent / "templates").glob("*.html"):
        # a script file of our own is fine, a script written in the page is not
        assert not re.search(r"\sstyle=|<script(?![^>]*\ssrc=)", path.read_text()), path.name
