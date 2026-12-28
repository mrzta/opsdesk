"""Regression tests covering concurrency, security, reliability, and performance fixes."""

import io
import json
import os
import posixpath
import queue
import socket
import stat
import sys
import threading
import time
import urllib.request
from types import SimpleNamespace
from typing import Any, cast

import pytest

from opsdesk.errors import HelperError
from opsdesk.s3client import S3Client, S3Error
from opsdesk.services.agents import AgentError, AgentHub
from opsdesk.sftpclient import SFTPClient, SFTPError


def test_s3_invalid_xml_raises_s3error(monkeypatch):
    client = S3Client("https://s3.example.test", "k", "s")
    monkeypatch.setattr(client, "request", lambda *a, **k: (200, {}, b"<!doctype html><br>proxy error"))
    with pytest.raises(S3Error, match="invalid XML"):
        client.list_buckets()
    with pytest.raises(S3Error, match="invalid XML"):
        client.create_multipart_upload("bucket", "key")


def test_s3_list_object_versions_paginates(monkeypatch):
    client = S3Client("https://s3.example.test", "k", "s")
    pages = [
        b"""<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
            <IsTruncated>true</IsTruncated>
            <NextKeyMarker>a.txt</NextKeyMarker>
            <NextVersionIdMarker>v1</NextVersionIdMarker>
            <Version><Key>a.txt</Key><VersionId>v1</VersionId><Size>10</Size><ETag>"e1"</ETag><IsLatest>false</IsLatest></Version>
        </ListVersionsResult>""",
        b"""<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
            <IsTruncated>false</IsTruncated>
            <Version><Key>b.txt</Key><VersionId>v2</VersionId><Size>20</Size><ETag>"e2"</ETag><IsLatest>true</IsLatest></Version>
        </ListVersionsResult>""",
    ]
    seen_queries = []

    def fake_request(method, path, query=None, body=b"", headers=None, stream=False):
        seen_queries.append(dict(query or {}))
        return 200, {}, pages[len(seen_queries) - 1]

    monkeypatch.setattr(client, "request", fake_request)
    versions = client.list_object_versions("bucket", "pre/")
    assert [v["key"] for v in versions] == ["a.txt", "b.txt"]
    assert seen_queries[1]["key-marker"] == "a.txt"
    assert seen_queries[1]["version-id-marker"] == "v1"


def test_sftp_pkey_skips_missing_dsskey_and_enforces_root_confinement(monkeypatch):
    client = SFTPClient("127.0.0.1", private_key="not-a-valid-key", root="/srv/data")
    with pytest.raises(SFTPError, match="Could not read the private key"):
        client._pkey()

    # size(), true_path(), and target_kind() must enforce _inside() root confinement.
    class FakeSFTP:
        def normalize(self, p):
            if p == "/srv/data":
                return "/srv/data"
            if p == "/srv/data/escape":
                return "/etc/passwd"
            return posixpath.normpath(p)

        def lstat(self, _p):
            return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_size=0, st_mtime=0, st_uid=0, st_gid=0)

        def stat(self, _p):
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=42, st_mtime=0, st_uid=0, st_gid=0)

    client.sftp = FakeSFTP()
    with pytest.raises(SFTPError, match="outside"):
        client.size("/srv/data/escape")
    with pytest.raises(SFTPError, match="outside"):
        client.true_path("/srv/data/escape")
    with pytest.raises(SFTPError, match="outside"):
        client.target_kind("/srv/data/escape")


def test_sftp_connect_uses_socket_timeout(monkeypatch):
    seen_timeout = []

    def fake_create_connection(addr, timeout=None):
        seen_timeout.append((addr, timeout))
        raise TimeoutError("timed out")

    monkeypatch.setattr(socket, "create_connection", fake_create_connection)
    client = SFTPClient("192.0.2.1", port=2222, timeout=3.5)
    with pytest.raises(SFTPError, match="Could not connect"):
        client.connect(allow_unknown=True)
    assert seen_timeout == [(("192.0.2.1", 2222), 3.5)]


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


def test_agent_connection_events_queue_bounded_and_nonblocking_close():
    hub = AgentHub(SimpleNamespace(backend="fake"), SimpleNamespace(time=lambda: 1000))
    conn = hub.connect("office-pc", "10.8.0.5", "a" * 64)
    job: Any = SimpleNamespace(state="pending", _conn=conn)
    for i in range(conn.MAX_EVENTS):
        hub.send_event(job, "input", {"i": i})
    with pytest.raises(AgentError) as exc:
        hub.send_event(job, "input", {"i": 9999})
    assert exc.value.code == "busy"
    assert exc.value.status == 503
    # Closing a backed-up connection must not block on the full queue.
    conn.signal_close()
    items = []
    while True:
        try:
            items.append(conn.events.get_nowait())
        except queue.Empty:
            break
    assert items[-1] is None


@pytest.mark.skipif(sys.platform == "win32", reason="requires POSIX fcntl/symlinks")
def test_send_ntfy_only_sets_unredirected_authorization(monkeypatch):
    from opsdesk import alerts

    captured = []

    class FakeResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=5):
        captured.append(req)
        return FakeResp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    alerts.send_ntfy(
        {"server": "https://ntfy.example.test", "topic": "ops", "token": "secret-tok"},
        {"title": "Alert", "message": "Body"},
    )
    assert len(captured) == 1
    req = captured[0]
    assert "Authorization" not in req.headers
    assert req.unredirected_hdrs.get("Authorization") == "Bearer secret-tok"


@pytest.mark.skipif(sys.platform == "win32", reason="requires POSIX fcntl")
def test_healing_quiet_checks_ts_column(tmp_path):
    from opsdesk.services.healing import HealingService

    fake_patching = SimpleNamespace(
        store=SimpleNamespace(runs=lambda _hid, _n: [{"result": "running", "ts": 950}])
    )
    fake_monitoring = SimpleNamespace(maintenance_until=lambda _hid: 0)
    svc = HealingService(
        config=SimpleNamespace(history_db=str(tmp_path / "history.db")),
        clock=SimpleNamespace(time=lambda: 1000),
        patching=fake_patching,
        monitoring=fake_monitoring,
        checks=SimpleNamespace(),
        ask=lambda *_a, **_k: {},
    )
    assert svc._quiet({"stopped": 0}, {"id": "h1", "detached": False}) is True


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


@pytest.mark.skipif(sys.platform == "win32", reason="requires POSIX fcntl")
def test_local_files_delete_and_rename_do_not_follow_symlinks(tmp_path, monkeypatch):
    from opsdesk.core.context import OpContext
    from opsdesk.core.local_files import DeleteInput, RenameInput, delete, rename

    monkeypatch.setenv("OPSDESK_VPN_FILES", str(tmp_path))
    target_dir = tmp_path / "important"
    target_dir.mkdir()
    (target_dir / "keep.txt").write_text("safe")
    link = tmp_path / "alias"
    os.symlink(target_dir, link)

    logged = []
    container = SimpleNamespace(
        config=SimpleNamespace(path=lambda p: str(tmp_path / p)),
        actionlog=SimpleNamespace(record=lambda action, **kw: logged.append(action)),
    )
    ctx = OpContext(container=cast(Any, container), actor="test")
    rename(ctx, RenameInput(path="alias", new_path="alias2"))
    assert target_dir.is_dir() and (target_dir / "keep.txt").read_text() == "safe"
    assert (tmp_path / "alias2").is_symlink()

    delete(ctx, DeleteInput(path="alias2", confirm="alias2"))
    assert not (tmp_path / "alias2").exists()
    assert target_dir.is_dir() and (target_dir / "keep.txt").read_text() == "safe"
    assert logged == ["local_rename", "local_delete"]


@pytest.mark.skipif(sys.platform == "win32", reason="requires POSIX fcntl via logging_setup")
def test_history_and_patching_time_indexes_and_uptime_one(tmp_path):
    from opsdesk.history import History
    from opsdesk.patching_store import PatchStore
    from opsdesk.service_checks_store import ServiceCheckStore

    db_path = tmp_path / "history.db"
    hist = History(db_path)
    try:
        idx = {r[0] for r in hist.db.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()}
        assert {
            "idx_hourly_hour",
            "idx_daily_day",
            "idx_machine_samples_ts",
            "idx_machine_hourly_hour",
            "idx_service_hourly_only_hour",
        } <= idx
    finally:
        hist.close()

    pstore = PatchStore(db_path)
    try:
        pidx = {
            r[0] for r in pstore.db.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
        }
        assert {
            "idx_patch_snapshots_ts",
            "idx_patch_runs_ts",
            "idx_patch_package_seen_last_ts",
        } <= pidx
    finally:
        pstore.close()

    cstore = ServiceCheckStore(db_path)
    try:
        now = 2_000_000_000
        cstore.record_result(
            "chk-a",
            {"ok": True, "status": 200, "ms": 12, "detail": ""},
            now=now - 10,
        )
        cstore.record_result(
            "chk-a",
            {"ok": False, "status": 500, "ms": 20, "detail": "fail"},
            now=now - 5,
        )
        cstore.record_result(
            "chk-b",
            {"ok": True, "status": 200, "ms": 8, "detail": ""},
            now=now - 2,
        )
        one = cstore.uptime_one("chk-a", now=now, hours=24)
        all_map = cstore.uptime_all(now=now, hours=24)
        assert one == all_map["chk-a"] == 50.0
        assert cstore.uptime_one("missing", now=now, hours=24) is None
    finally:
        cstore.close()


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


@pytest.mark.skipif(sys.platform == "win32", reason="requires POSIX fcntl")
def test_the_explorer_never_leaves_the_files_folder(tmp_path, monkeypatch):
    from opsdesk.core.errors import CoreError
    from opsdesk.core.files_explorer import LocalStore

    base = tmp_path / "files"
    (base / "a").mkdir(parents=True)
    (tmp_path / "secret").write_text("no")
    monkeypatch.setenv("OPSDESK_VPN_FILES", str(base))
    store = LocalStore(cast(Any, SimpleNamespace(container=SimpleNamespace())))
    for path in ("..", "/..", "../", "a/..", "a/../..", ".", "../secret", "a/../../secret"):
        with pytest.raises(CoreError):
            store.path(path)
    assert store.path("a") == str(base / "a") and store.path("") == store.path("/") == str(base)
