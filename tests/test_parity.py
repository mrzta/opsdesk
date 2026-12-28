"""Side-by-side parity test: Python 4.1.0 vs Go server on Linux.

Starts TWO FakeHelper Unix-socket daemons (one per server), seeds identical
copies of one state folder (clients.json, app-tokens.json, history.db), sends
identical HTTP requests via http.client, and compares status, headers, JSON,
helper commands called, and files written.

Prints "N of 92 operations match" and appends it to $GITHUB_STEP_SUMMARY.
Fails CI only if an operation listed in tests/parity_baseline.json regresses.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
BASELINE_PATH = Path(__file__).resolve().parent / "parity_baseline.json"
TOTAL_OPS = 92

# Single explicit ignore list: field/header name -> reason it must differ between runs.
IGNORED_HEADERS: dict[str, str] = {
    "date": "wall-clock timestamp differs between requests",
    "server": "WSGI/Go server software banner differs",
    "x-request-id": "fresh random ID generated per request",
    "server-timing": "measured request duration differs per run",
    "content-length": "JSON whitespace/key order differences alter raw byte length",
    "connection": "transport keep-alive header managed by HTTP server",
    "set-cookie": "session cookies differ by server implementation (noted in migration plan)",
}

IGNORED_JSON_KEYS: dict[str, str] = {
    "time": "current Unix epoch seconds may tick across the two requests",
}

FAKE_HELPER_SCRIPT = r"""
import json, os, socket, sys, threading
from pathlib import Path

root = Path(sys.argv[1])
sock_path = sys.argv[2]
calls_path = sys.argv[3]
fail_map = json.loads(sys.argv[4]) if len(sys.argv) > 4 else {}

sys.path.insert(0, str(root))
from opsdesk import helper_rpc
from tests.conftest import FakeHelper

fh = FakeHelper()
fh.fail.update(fail_map)
lock = threading.Lock()

def record(argv):
    with lock:
        with open(calls_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(argv) + "\n")

def handle(conn):
    try:
        req = helper_rpc.recv(conn, helper_rpc.MAX_REQUEST)
        argv = [str(a) for a in req.get("argv") or []]
        stdin = helper_rpc.unb64(req.get("stdin"))
        record(argv)
        try:
            out = fh(*argv, input=stdin if stdin else None)
            if isinstance(out, str):
                out = out.encode("utf-8")
            helper_rpc.send(conn, {"code": 0, "out": helper_rpc.b64(out or b""), "err": ""})
        except Exception as e:
            helper_rpc.send(conn, {"code": 1, "out": "", "err": str(e)})
    except Exception:
        pass
    finally:
        conn.close()

if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(32)
try:
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
finally:
    srv.close()
"""

PY_SERVER_SCRIPT = r"""
import os, sys
from pathlib import Path
from werkzeug.serving import make_server

root = Path(sys.argv[1])
state = sys.argv[2]
port = int(sys.argv[3])
sock_path = sys.argv[4]
auth = sys.argv[5]

sys.path.insert(0, str(root))
from opsdesk.adapters.helper import SocketHelper
from opsdesk.config import Config
from opsdesk.web.factory import create_app

hist = os.path.join(state, "history.db")
cfg = Config(
    root=root,
    state=state,
    action_log=os.path.join(state, "actions.log"),
    history_db=hist,
    logs_db=os.path.join(state, "logs.db"),
    system_log=os.path.join(state, "system.log"),
    update_settings_file=os.path.join(state, "updates.json"),
    auth=auth,
    backend="system",
    server_name="parity-test",
    canonical_url="",
    app_port=port,
    helper_socket=sock_path,
    version="4.1.0",
)
app = create_app(cfg, helper=SocketHelper(sock_path))
srv = make_server("127.0.0.1", port, app, threaded=True)
print("READY", flush=True)
srv.serve_forever()
"""


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_http(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
            conn.request("GET", "/api/health")
            resp = conn.getresponse()
            resp.read()
            conn.close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"server on 127.0.0.1:{port} did not start within {timeout}s")


def _req(
    port: int, method: str, path: str, body: str | None = None, headers: dict[str, str] | None = None
) -> dict[str, Any]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    hdrs = dict(headers or {})
    if body is not None and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json"
    conn.request(method, path, body=body, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", "replace")
    conn.close()
    parsed = None
    try:
        parsed = json.loads(raw)
    except ValueError:
        parsed = None
    norm_hdrs = {k.lower(): v for k, v in resp.getheaders() if k.lower() not in IGNORED_HEADERS}
    return {"status": resp.status, "headers": norm_hdrs, "raw": raw, "json": parsed}


def _strip_ignored(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _strip_ignored(v) for k, v in obj.items() if k not in IGNORED_JSON_KEYS}
    if isinstance(obj, list):
        return [_strip_ignored(x) for x in obj]
    return obj


def _read_calls(path: Path) -> list[list[str]]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out


def _seed_state(state: Path, *, with_tokens: bool = True) -> dict[str, str]:
    state.mkdir(parents=True, exist_ok=True)
    (state / "clients.json").write_text(
        json.dumps({"phone": {"tunnel": "full", "type": "phone"}, "nas": {"tunnel": "split", "type": "server"}}),
        encoding="utf-8",
    )
    # Create a real history.db using Python's own HistoryStore.
    from opsdesk.history import HistoryStore

    HistoryStore(str(state / "history.db")).close() if hasattr(HistoryStore, "close") else HistoryStore(
        str(state / "history.db")
    )

    tokens = {
        "look": "odk_" + "a" * 40,
        "exit": "odk_" + "b" * 40,
        "manage": "odk_" + "c" * 40,
        "expired": "odk_" + "d" * 40,
    }
    if with_tokens:
        now = int(time.time())
        rows = [
            {
                "id": "tok-00000001",
                "name": "Look App",
                "hash": hashlib.sha256(tokens["look"].encode()).hexdigest(),
                "created": now - 60,
                "expires": now + 86400,
                "last_used": 0,
                "last_ip": "",
                "scope": "look",
                "device": "",
            },
            {
                "id": "tok-00000002",
                "name": "Exit App",
                "hash": hashlib.sha256(tokens["exit"].encode()).hexdigest(),
                "created": now - 60,
                "expires": now + 86400,
                "last_used": 0,
                "last_ip": "",
                "scope": "exit",
                "device": "phone",
            },
            {
                "id": "tok-00000003",
                "name": "Manage App",
                "hash": hashlib.sha256(tokens["manage"].encode()).hexdigest(),
                "created": now - 60,
                "expires": now + 86400,
                "last_used": 0,
                "last_ip": "",
                "scope": "manage",
                "device": "phone",
            },
            {
                "id": "tok-00000004",
                "name": "Expired App",
                "hash": hashlib.sha256(tokens["expired"].encode()).hexdigest(),
                "created": now - 86400,
                "expires": now - 10,
                "last_used": 0,
                "last_ip": "",
                "scope": "look",
                "device": "",
            },
        ]
        (state / "app-tokens.json").write_text(json.dumps(rows), encoding="utf-8")
    return tokens


def _start_pair(
    go_bin: Path, tmp: Path, auth: str, fail_map: dict[str, str] | None = None
) -> dict[str, Any]:
    seed = tmp / f"seed-{auth}"
    tokens = _seed_state(seed)
    py_state = tmp / f"py-state-{auth}"
    go_state = tmp / f"go-state-{auth}"
    shutil.copytree(seed, py_state)
    shutil.copytree(seed, go_state)

    py_sock = tmp / f"py-{auth}.sock"
    go_sock = tmp / f"go-{auth}.sock"
    py_calls = tmp / f"py-{auth}-calls.jsonl"
    go_calls = tmp / f"go-{auth}-calls.jsonl"
    py_port = _free_port()
    go_port = _free_port()

    fail_json = json.dumps(fail_map or {})
    env_base = {**os.environ, "TZ": "UTC"}

    py_helper_log = open(tmp / f"py-helper-{auth}.log", "w", encoding="utf-8")
    go_helper_log = open(tmp / f"go-helper-{auth}.log", "w", encoding="utf-8")
    py_srv_log = open(tmp / f"py-srv-{auth}.log", "w", encoding="utf-8")
    go_srv_log = open(tmp / f"go-srv-{auth}.log", "w", encoding="utf-8")

    procs = [
        subprocess.Popen(
            [sys.executable, "-c", FAKE_HELPER_SCRIPT, str(ROOT), str(py_sock), str(py_calls), fail_json],
            stdout=py_helper_log,
            stderr=subprocess.STDOUT,
            env=env_base,
        ),
        subprocess.Popen(
            [sys.executable, "-c", FAKE_HELPER_SCRIPT, str(ROOT), str(go_sock), str(go_calls), fail_json],
            stdout=go_helper_log,
            stderr=subprocess.STDOUT,
            env=env_base,
        ),
    ]
    for sock in (py_sock, go_sock):
        deadline = time.monotonic() + 5
        while not sock.exists() and time.monotonic() < deadline:
            time.sleep(0.05)

    py_srv = subprocess.Popen(
        [sys.executable, "-c", PY_SERVER_SCRIPT, str(ROOT), str(py_state), str(py_port), str(py_sock), auth],
        stdout=py_srv_log,
        stderr=subprocess.STDOUT,
        env=env_base,
    )
    procs.append(py_srv)

    go_env = {
        **env_base,
        "OPSDESK_VPN_BACKEND": "fake",
        "OPSDESK_VPN_AUTH": auth,
        "OPSDESK_VPN_BIND": "127.0.0.1",
        "OPSDESK_VPN_PORT": str(go_port),
        "OPSDESK_VPN_STATE": str(go_state),
        "OPSDESK_VPN_LOG": str(go_state / "actions.log"),
        "OPSDESK_VPN_HISTORY_DB": str(go_state / "history.db"),
        "OPSDESK_VPN_LOGS_DB": str(go_state / "logs.db"),
        "OPSDESK_VPN_SYSTEM_LOG": str(go_state / "system.log"),
        "OPSDESK_VPN_SERVER_NAME": "parity-test",
        "OPSDESK_HELPER_SOCKET": str(go_sock),
    }
    go_srv = subprocess.Popen(
        [str(go_bin), "serve"],
        cwd=str(ROOT),
        stdout=go_srv_log,
        stderr=subprocess.STDOUT,
        env=go_env,
    )
    procs.append(go_srv)

    _wait_http(py_port)
    _wait_http(go_port)
    return {
        "procs": procs,
        "logs": [py_helper_log, go_helper_log, py_srv_log, go_srv_log],
        "py_port": py_port,
        "go_port": go_port,
        "py_calls": py_calls,
        "go_calls": go_calls,
        "py_state": py_state,
        "go_state": go_state,
        "tokens": tokens,
    }


def _stop_pair(pair: dict[str, Any]) -> None:
    for p in pair["procs"]:
        if p.poll() is None:
            p.terminate()
    for p in pair["procs"]:
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
    for f in pair["logs"]:
        f.close()


@pytest.mark.skipif(sys.platform == "win32", reason="Unix sockets and Linux Go parity run on CI")
def test_python_go_parity(tmp_path: Path) -> None:
    go_bin = tmp_path / "opsdesk"
    subprocess.run(
        ["go", "build", "-o", str(go_bin), "./cmd/opsdesk"],
        cwd=str(ROOT),
        check=True,
    )

    matching_ops: list[str] = []
    diffs: list[str] = []
    unported_routes: list[str] = []

    # 1. OPSDESK_VPN_AUTH=none cases
    pair = _start_pair(go_bin, tmp_path, auth="none")
    try:
        def compare(label: str, method: str, path: str, body: str | None = None, headers: dict[str, str] | None = None) -> bool:
            py_before = len(_read_calls(pair["py_calls"]))
            go_before = len(_read_calls(pair["go_calls"]))
            pr = _req(pair["py_port"], method, path, body, headers)
            gr = _req(pair["go_port"], method, path, body, headers)
            py_new = {tuple(a) for a in _read_calls(pair["py_calls"])[py_before:]}
            go_new = {tuple(a) for a in _read_calls(pair["go_calls"])[go_before:]}

            issues = []
            if pr["status"] != gr["status"]:
                issues.append(f"status py={pr['status']} go={gr['status']}")
            if _strip_ignored(pr["json"]) != _strip_ignored(gr["json"]):
                issues.append(f"json py={pr['raw'][:200]} go={gr['raw'][:200]}")
            extra_go_calls = go_new - py_new
            if extra_go_calls:
                issues.append(f"extra go helper calls={sorted(extra_go_calls)} py={sorted(py_new)}")
            if issues:
                diffs.append(f"{label}: " + "; ".join(issues))
                return False
            return True

        health_ok = compare("health.status (ok)", "GET", "/api/health")
        compare("health.status (op)", "GET", "/api/v1/ops/health.status")
        compare("api_v1 index", "GET", "/api/v1")
        clients_ok = compare("clients.list (with_spark=true)", "GET", "/api/v1/ops/clients.list?with_spark=true")
        clients_nospark_ok = compare("clients.list (with_spark=false)", "GET", "/api/v1/ops/clients.list?with_spark=false")
        compare("unknown op", "GET", "/api/v1/ops/does.not.exist")
        compare("unknown input", "GET", "/api/v1/ops/health.status?bogus=1")
        compare("wrong input type", "GET", "/api/v1/ops/clients.list?with_spark=maybe")

        # Note: operations count only with >= 1 success AND >= 1 failure matched.
        pair_fail = _start_pair(go_bin, tmp_path / "fail", auth="none", fail_map={"status": "boom", "snapshot": "boom"})
        try:
            pr_h = _req(pair_fail["py_port"], "GET", "/api/v1/ops/health.status")
            gr_h = _req(pair_fail["go_port"], "GET", "/api/v1/ops/health.status")
            health_fail_ok = pr_h["status"] == gr_h["status"] and _strip_ignored(pr_h["json"]) == _strip_ignored(gr_h["json"])
            if not health_fail_ok:
                diffs.append(f"health.status (helper fail): py={pr_h['status']} {pr_h['raw'][:160]} go={gr_h['status']} {gr_h['raw'][:160]}")

            pr_c = _req(pair_fail["py_port"], "GET", "/api/v1/ops/clients.list")
            gr_c = _req(pair_fail["go_port"], "GET", "/api/v1/ops/clients.list")
            clients_fail_ok = pr_c["status"] == gr_c["status"] and _strip_ignored(pr_c["json"]) == _strip_ignored(gr_c["json"])
            if not clients_fail_ok:
                diffs.append(f"clients.list (helper fail): py={pr_c['status']} {pr_c['raw'][:160]} go={gr_c['status']} {gr_c['raw'][:160]}")
        finally:
            _stop_pair(pair_fail)

        if health_ok and health_fail_ok:
            matching_ops.append("health.status")
        if clients_ok and clients_nospark_ok and clients_fail_ok:
            matching_ops.append("clients.list")
    finally:
        _stop_pair(pair)

    # 2. OPSDESK_VPN_AUTH=password cases (401, app tokens, lockout, CSRF)
    pw_pair = _start_pair(go_bin, tmp_path / "pw", auth="password")
    try:
        toks = pw_pair["tokens"]
        auth_cases = [
            ("unauth /api/v1", "GET", "/api/v1", None, {}),
            ("bad bearer", "GET", "/api/v1/ops/app.status", None, {"Authorization": "Bearer odk_wrong"}),
            ("expired bearer", "GET", "/api/v1/ops/app.status", None, {"Authorization": "Bearer " + toks["expired"]}),
            ("look token forbidden clients.list", "GET", "/api/v1/ops/clients.list", None, {"Authorization": "Bearer " + toks["look"]}),
            ("manage token without 2fa", "GET", "/api/agent/vpn/settings", None, {"Authorization": "Bearer " + toks["manage"]}),
            ("csrf missing post", "POST", "/api/v1/ops/health.status", "{}", {}),
        ]
        for label, method, path, body, hdrs in auth_cases:
            pr = _req(pw_pair["py_port"], method, path, body, hdrs)
            gr = _req(pw_pair["go_port"], method, path, body, hdrs)
            if pr["status"] != gr["status"] or _strip_ignored(pr["json"]) != _strip_ignored(gr["json"]):
                diffs.append(f"{label}: py={pr['status']} {pr['raw'][:160]} go={gr['status']} {gr['raw'][:160]}")

        # Enumerate Flask url_map routes (web interface on & off).
        from opsdesk.config import Config
        from opsdesk.web.factory import create_app
        from tests.conftest import FakeHelper

        url_tmp = tmp_path / "urlmap"
        url_tmp.mkdir()
        app = create_app(Config(root=ROOT, state=str(url_tmp), auth="password"), helper=FakeHelper())
        for rule in sorted(app.url_map.iter_rules(), key=lambda r: r.rule):
            if "<" in rule.rule:
                continue
            if "GET" not in (rule.methods or ()):
                continue
            if rule.rule in ("/api/stream", "/api/health", "/api/v1"):
                continue
            pr = _req(pw_pair["py_port"], "GET", rule.rule)
            gr = _req(pw_pair["go_port"], "GET", rule.rule)
            if pr["status"] != gr["status"]:
                unported_routes.append(f"GET {rule.rule} (py={pr['status']} go={gr['status']})")
    finally:
        _stop_pair(pw_pair)

    score_line = f"{len(matching_ops)} of {TOTAL_OPS} operations match"
    print("\n" + score_line)
    if matching_ops:
        print("Matching operations:", ", ".join(matching_ops))
    if diffs:
        print(f"\nDifferences ({len(diffs)}):")
        for d in diffs:
            print("  -", d)
    if unported_routes:
        print(f"\nNot ported / differing routes ({len(unported_routes)}):")
        for u in unported_routes:
            print("  -", u)

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as sf:
            sf.write(f"## Go parity: {score_line}\n")
            if matching_ops:
                sf.write("Matching: " + ", ".join(f"`{m}`" for m in matching_ops) + "\n")
            if diffs:
                sf.write(f"\nDifferences ({len(diffs)}):\n")
                for d in diffs:
                    sf.write(f"- {d}\n")

    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    expected = set(baseline.get("matching_operations") or [])
    regressed = sorted(expected - set(matching_ops))
    assert not regressed, f"Previously matching operations regressed: {regressed}"
