"""Regression tests covering concurrency, security, reliability, and performance fixes."""

import io
import json
import sys
import threading
import time
import urllib.request
from typing import Any, cast

import pytest

from opsdesk.errors import HelperError


@pytest.mark.skipif(sys.platform == "win32", reason="requires POSIX fcntl via alerts/jsonstate")
def test_hub_version_handles_arm_only_manifest_index(monkeypatch):
    from opsdesk.services.updates import hub_version

    responses = {
        "token": {"token": "tok"},
        "manifests/latest": {
            "manifests": [
                {"digest": "sha256:att", "platform": {"architecture": "unknown"}},
                {"digest": "sha256:arm64", "platform": {"architecture": "arm64"}},
            ]
        },
        "manifests/sha256:arm64": {"config": {"digest": "sha256:cfg"}},
        "blobs/sha256:cfg": {"config": {"Labels": {"org.opencontainers.image.version": "3.2.108"}}},
    }

    class FakeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=0):
        url = req.full_url
        for key, body in responses.items():
            if key in url:
                return FakeResp(json.dumps(body).encode())
        raise AssertionError("unexpected URL: " + url)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    assert hub_version("example/opsdesk") == "3.2.108"


@pytest.mark.skipif(sys.platform == "win32", reason="requires POSIX fcntl via logging_setup")
def test_helper_client_per_command_invalidation():
    from opsdesk.services.helper_client import HelperClient

    started = threading.Event()
    release = threading.Event()

    def helper(*args, input=None, timeout=150, binary=False):
        cmd = args[0]
        if cmd == "dns-status":
            started.set()
            assert release.wait(5.0)
            return '{"fresh": true}'
        return '{"ok": true}'

    hc = HelperClient(helper)
    hc._reads["dns-status"] = (time.monotonic() - 25.0, '{"fresh": false}')
    assert hc.json("dns-status") == {"fresh": False}
    assert started.wait(5.0)
    # Invalidating an unrelated command must not discard the in-flight dns-status refresh.
    hc.invalidate("cert-status")
    release.set()
    deadline = time.monotonic() + 5.0
    while hc.json("dns-status") != {"fresh": True} and time.monotonic() < deadline:
        time.sleep(0.01)
    assert hc.json("dns-status") == {"fresh": True}


@pytest.mark.skipif(sys.platform == "win32", reason="requires POSIX fcntl via logging_setup")
def test_status_service_lock_prevents_concurrent_status_stampede():
    from opsdesk.services.status import StatusService

    calls = 0
    started = threading.Event()
    release = threading.Event()

    class FakeHelper:
        def json(self, cmd):
            nonlocal calls
            assert cmd == "status"
            calls += 1
            started.set()
            release.wait(2.0)
            return {"since": 12345}

    class FakeClock:
        def monotonic(self):
            return time.monotonic()

        def time(self):
            return time.time()

        def sleep(self, secs):
            time.sleep(secs)

    svc = StatusService(cast(Any, FakeHelper()), FakeClock(), status_ttl=60.0)
    results = []

    def worker():
        results.append(svc.status())

    t1 = threading.Thread(target=worker)
    t2 = threading.Thread(target=worker)
    t1.start()
    assert started.wait(2.0)
    t2.start()
    time.sleep(0.05)
    release.set()
    t1.join()
    t2.join()
    assert calls == 1
    assert results == [{"since": 12345}, {"since": 12345}]


@pytest.mark.skipif(sys.platform == "win32", reason="requires POSIX fcntl")
def test_degraded_is_thread_safe_under_eviction():
    import logging

    from opsdesk.logging_setup import degraded

    log = logging.getLogger("opsdesk.test.degraded")
    errors = []

    def worker(idx):
        try:
            for j in range(60):
                degraded(log, f"op-{idx}-{j}", HelperError("boom"))
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []


@pytest.mark.skipif(sys.platform == "win32", reason="requires POSIX fcntl")
def test_logs_store_after_pagination_does_not_drop_burst(tmp_path):
    from opsdesk.logs_store import LogsStore

    store = LogsStore(tmp_path / "logs.db")
    try:
        start = time.time() - 60  # older than two weeks would not be kept
        items = [
            {"at": start + i, "app": "server", "device": "", "level": "warn", "part": "t", "text": f"m{i}"}
            for i in range(10)
        ]
        store.add(items, prune=False)
        first = store.list_lines(after=1, limit=3)
        # Must return oldest-unread IDs (2, 3, 4) reversed to newest-first so cursor advances without gaps.
        assert [row["id"] for row in first["lines"]] == [4, 3, 2]
        assert first["more"] is True
        second = store.list_lines(after=4, limit=3)
        assert [row["id"] for row in second["lines"]] == [7, 6, 5]
        # Verify indexes created by migration 2.
        idx = {
            r[0]
            for r in store.db.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='logs'"
            ).fetchall()
        }
        assert {"idx_logs_at", "idx_logs_app", "idx_logs_device"} <= idx
    finally:
        store.close()


@pytest.mark.skipif(sys.platform == "win32", reason="requires POSIX fcntl via auth/jsonstate")
def test_session_check_and_touch_updates_without_extra_write(tmp_path):
    from opsdesk.services.auth import SessionStore

    now = [1000.0]

    class FakeClock:
        def monotonic(self):
            return now[0]

        def time(self):
            return now[0]

        def sleep(self, secs):
            now[0] += secs

    path = str(tmp_path / "sessions.json")
    store = SessionStore(lambda: path, FakeClock(), lifetime=3600)
    sid = store.create("test-agent", "10.8.0.2")
    assert store.check_and_touch(sid, "10.8.0.2") is True
    assert store.check_and_touch("bogus", "10.8.0.2") is False
    now[0] += 400
    assert store.check_and_touch(sid, "10.8.0.3") is True
    data = store._read()
    entry = data[store._key(sid)]
    assert entry["ip"] == "10.8.0.3"
    assert entry["seen"] == int(now[0])
