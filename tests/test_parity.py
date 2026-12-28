"""Side-by-side parity test: Python 4.1.0 vs Go server on Linux.

Starts TWO FakeHelper Unix-socket daemons (one per server), seeds identical
copies of one state folder (clients.json, app-tokens.json, populated history.db),
sends identical HTTP requests via http.client, and compares status, headers,
parsed JSON (or raw text when non-JSON), helper commands called (both extra and
missing), and files written to each state directory.

Writes its report to $PARITY_REPORT so scripts/ci.sh always prints it after
pytest -n 2 (even when pytest fails) and appends it to $GITHUB_STEP_SUMMARY.
Fails CI only if an operation listed in tests/parity_baseline.json regresses.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
BASELINE_PATH = Path(__file__).resolve().parent / "parity_baseline.json"
APP_VERSION = (ROOT / ".github" / "version").read_text(encoding="utf-8").strip()
TOTAL_OPS = 92
PORTED_OPS = ("clients.list", "health.status")

# Single explicit ignore list: header/key -> reason it must differ between runs.
IGNORED_HEADERS: dict[str, str] = {
    "date": "wall-clock timestamp differs between requests",
    "server": "WSGI/Go server software banner differs",
    "x-request-id": "fresh random ID generated per request",
    "server-timing": "measured request duration differs per run",
    "content-length": "JSON whitespace/key order differences alter raw byte length",
    "connection": "transport keep-alive header managed by HTTP server",
    "set-cookie": "session cookies differ by server implementation (noted in migration plan)",
}

# Only ignore top-level "time" on /api/health (current epoch seconds).
IGNORED_TOP_LEVEL_KEYS_BY_PATH: dict[str, dict[str, str]] = {
    "/api/health": {"time": "current Unix epoch seconds may tick across the two requests"},
}

# Files that are expected to differ solely due to binary SQLite timestamps or lock files.
IGNORED_STATE_FILES: dict[str, str] = {
    "history.db-wal": "SQLite WAL transient file created independently per connection",
    "history.db-shm": "SQLite shared-memory transient file created independently per connection",
    "logs.db-wal": "SQLite WAL transient file created independently per connection",
    "logs.db-shm": "SQLite shared-memory transient file created independently per connection",
    "app-tokens.json.lock": "cross-process flock file created on demand",
    "secret_key": "Flask secret key generated only by Python",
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
version = (root / ".github" / "version").read_text(encoding="utf-8").strip()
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
    version=version,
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


def _dump_logs(log_paths: dict[str, Path]) -> str:
    parts: list[str] = []
    for name, path in log_paths.items():
        if path.exists():
            text = path.read_text(encoding="utf-8", errors="replace").strip()
            if text:
                parts.append(f"--- {name} ---\n{text[-1500:]}")
    return "\n".join(parts)


def _wait_http(port: int, log_paths: dict[str, Path], label: str, timeout: float = 10.0) -> None:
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
    dump = _dump_logs(log_paths)
    raise RuntimeError(f"{label} on 127.0.0.1:{port} did not start within {timeout}s\n{dump}")


def _req(
    port: int,
    method: str,
    path: str,
    body: str | None = None,
    headers: dict[str, str] | None = None,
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


def _strip_ignored_for_path(path: str, obj: Any) -> Any:
    base = path.split("?", 1)[0]
    drop = IGNORED_TOP_LEVEL_KEYS_BY_PATH.get(base, {})
    if drop and isinstance(obj, dict):
        return {k: v for k, v in obj.items() if k not in drop}
    return obj


def _read_calls(path: Path) -> list[list[str]]:
    if not path.exists():
        return []
    out: list[list[str]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out


def _seed_state(
    state: Path,
    *,
    with_tokens: bool = True,
    with_admin: bool = False,
    with_2fa: bool = False,
    legacy_clients_meta: bool = False,
    web_off: bool = False,
) -> dict[str, str]:
    state.mkdir(parents=True, exist_ok=True)
    if legacy_clients_meta:
        meta: dict[str, Any] = {
            "phone": {"tunnel": "full", "type": "phone"},
            "nas": {"tunnel": "split", "type": "server"},
        }
    else:
        meta = {
            "version": 1,
            "clients": {
                "phone": {"tunnel": "full", "type": "phone"},
                "nas": {"tunnel": "split", "type": "server"},
            },
            "places": {},
        }
    (state / "clients.json").write_text(json.dumps(meta), encoding="utf-8")

    if with_admin:
        from opsdesk.services.auth import AccountStore, new_totp_secret

        store = AccountStore(str(state / "admin.json"))
        store.create_account("admin", "correct horse battery staple")
        if with_2fa:
            admin = store.load(unseal=False) or {}
            admin["totp_secret"] = new_totp_secret()
            admin["totp_enabled"] = True
            store._write(admin)

    # Populate history.db with real traffic, hourly roll-ups, and online/offline events.
    from opsdesk.history import History

    now = int(time.time())
    hist = History(str(state / "history.db"))
    hist.seed_demo(["phone", "nas"], now=now)
    hist.add_event(now - 3600, "client_offline", "phone", "idle")
    hist.add_event(now - 120, "client_online", "phone", "handshake")
    hist.close()

    if web_off:
        (state / "web-interface-off").write_bytes(b"")

    tokens = {
        "look": "odk_" + "a" * 40,
        "exit": "odk_" + "b" * 40,
        "manage": "odk_" + "c" * 40,
        "expired": "odk_" + "d" * 40,
    }
    if with_tokens:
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
    go_bin: Path,
    tmp: Path,
    auth: str,
    *,
    tag_suffix: str = "",
    fail_map: dict[str, str] | None = None,
    with_admin: bool = False,
    with_2fa: bool = False,
    legacy_clients_meta: bool = False,
    web_off: bool = False,
) -> dict[str, Any]:
    tag = f"{auth}-{'off' if web_off else 'on'}{tag_suffix}"
    seed = tmp / f"seed-{tag}"
    tokens = _seed_state(
        seed,
        with_admin=with_admin,
        with_2fa=with_2fa,
        legacy_clients_meta=legacy_clients_meta,
        web_off=web_off,
    )
    py_state = tmp / f"py-state-{tag}"
    go_state = tmp / f"go-state-{tag}"
    shutil.copytree(seed, py_state)
    shutil.copytree(seed, go_state)

    py_sock = tmp / f"py-{tag}.sock"
    go_sock = tmp / f"go-{tag}.sock"
    py_calls = tmp / f"py-{tag}-calls.jsonl"
    go_calls = tmp / f"go-{tag}-calls.jsonl"
    py_port = _free_port()
    go_port = _free_port()

    fail_json = json.dumps(fail_map or {})
    env_base = {**os.environ, "TZ": "UTC"}

    log_paths = {
        "py-helper": tmp / f"py-helper-{tag}.log",
        "go-helper": tmp / f"go-helper-{tag}.log",
        "py-srv": tmp / f"py-srv-{tag}.log",
        "go-srv": tmp / f"go-srv-{tag}.log",
    }
    stack = contextlib.ExitStack()
    py_helper_log = stack.enter_context(log_paths["py-helper"].open("w", encoding="utf-8"))
    go_helper_log = stack.enter_context(log_paths["go-helper"].open("w", encoding="utf-8"))
    py_srv_log = stack.enter_context(log_paths["py-srv"].open("w", encoding="utf-8"))
    go_srv_log = stack.enter_context(log_paths["go-srv"].open("w", encoding="utf-8"))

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

    py_cmd = [
        sys.executable,
        "-c",
        PY_SERVER_SCRIPT,
        str(ROOT),
        str(py_state),
        str(py_port),
        str(py_sock),
        auth,
    ]
    procs.append(subprocess.Popen(py_cmd, stdout=py_srv_log, stderr=subprocess.STDOUT, env=env_base))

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
    procs.append(
        subprocess.Popen(
            [str(go_bin), "serve"],
            cwd=str(ROOT),
            stdout=go_srv_log,
            stderr=subprocess.STDOUT,
            env=go_env,
        )
    )

    pair = {
        "procs": procs,
        "stack": stack,
        "log_paths": log_paths,
        "py_port": py_port,
        "go_port": go_port,
        "py_calls": py_calls,
        "go_calls": go_calls,
        "py_state": py_state,
        "go_state": go_state,
        "tokens": tokens,
    }
    try:
        _wait_http(py_port, log_paths, "python")
        _wait_http(go_port, log_paths, "go")
    except Exception:
        _stop_pair(pair)
        raise
    return pair


def _stop_pair(pair: dict[str, Any]) -> None:
    for p in pair["procs"]:
        if p.poll() is None:
            p.terminate()
    for p in pair["procs"]:
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
    pair["stack"].close()


def _diff_json(py_val: Any, go_val: Any, path: str = "$") -> list[str]:
    if type(py_val) is not type(go_val):
        return [f"{path}: py={py_val!r} go={go_val!r}"]
    if isinstance(py_val, dict):
        out: list[str] = []
        for k in sorted(set(py_val) | set(go_val)):
            if k not in py_val:
                out.append(f"{path}.{k}: missing in py (go={go_val[k]!r})")
            elif k not in go_val:
                out.append(f"{path}.{k}: missing in go (py={py_val[k]!r})")
            else:
                out.extend(_diff_json(py_val[k], go_val[k], f"{path}.{k}"))
        return out
    if isinstance(py_val, list):
        if len(py_val) != len(go_val):
            return [f"{path}: len py={len(py_val)} go={len(go_val)}"]
        out = []
        for i, (pv, gv) in enumerate(zip(py_val, go_val, strict=True)):
            out.extend(_diff_json(pv, gv, f"{path}[{i}]"))
        return out
    if py_val != go_val:
        return [f"{path}: py={py_val!r} go={go_val!r}"]
    return []


def _compare_pair(
    pair: dict[str, Any],
    diffs: list[str],
    label: str,
    method: str,
    path: str,
    body: str | None = None,
    headers: dict[str, str] | None = None,
) -> bool:
    py_before = len(_read_calls(pair["py_calls"]))
    go_before = len(_read_calls(pair["go_calls"]))
    pr = _req(pair["py_port"], method, path, body, headers)
    gr = _req(pair["go_port"], method, path, body, headers)
    py_new = {tuple(a) for a in _read_calls(pair["py_calls"])[py_before:]}
    go_new = {tuple(a) for a in _read_calls(pair["go_calls"])[go_before:]}

    issues: list[str] = []
    if pr["status"] != gr["status"]:
        issues.append(f"status py={pr['status']} go={gr['status']}")
    if pr["headers"] != gr["headers"]:
        only_py = {k: v for k, v in pr["headers"].items() if gr["headers"].get(k) != v}
        only_go = {k: v for k, v in gr["headers"].items() if pr["headers"].get(k) != v}
        issues.append(f"headers py={only_py} go={only_go}")
    if pr["json"] is not None or gr["json"] is not None:
        pj = _strip_ignored_for_path(path, pr["json"])
        gj = _strip_ignored_for_path(path, gr["json"])
        jdiffs = _diff_json(pj, gj)
        if jdiffs:
            issues.append("json diffs: " + "; ".join(jdiffs))
    elif pr["raw"] != gr["raw"]:
        issues.append(f"body py={pr['raw']!r} go={gr['raw']!r}")

    extra_go = go_new - py_new
    missing_go = py_new - go_new
    if extra_go:
        issues.append(f"extra go helper calls={sorted(extra_go)}")
    if missing_go:
        issues.append(f"missing go helper calls={sorted(missing_go)}")

    if issues:
        diffs.append(f"{label}: " + "; ".join(issues))
        return False
    return True


def _compare_v1_ported_entries(pair: dict[str, Any], diffs: list[str]) -> bool:
    pr = _req(pair["py_port"], "GET", "/api/v1")
    gr = _req(pair["go_port"], "GET", "/api/v1")
    issues: list[str] = []
    if pr["status"] != gr["status"]:
        issues.append(f"status py={pr['status']} go={gr['status']}")
    if pr["headers"] != gr["headers"]:
        only_py = {k: v for k, v in pr["headers"].items() if gr["headers"].get(k) != v}
        only_go = {k: v for k, v in gr["headers"].items() if pr["headers"].get(k) != v}
        issues.append(f"headers py={only_py} go={only_go}")
    py_ops = {
        op["id"]: op
        for op in ((pr["json"] or {}).get("result") or {}).get("operations") or []
        if isinstance(op, dict) and op.get("id") in PORTED_OPS
    }
    go_ops = {
        op["id"]: op
        for op in ((gr["json"] or {}).get("result") or {}).get("operations") or []
        if isinstance(op, dict) and op.get("id") in PORTED_OPS
    }
    if py_ops != go_ops:
        jdiffs = _diff_json(py_ops, go_ops)
        issues.append("ported ops mismatch: " + "; ".join(jdiffs))
    if issues:
        diffs.append("api_v1 (ported entries): " + "; ".join(issues))
        return False
    return True


def _compare_state_files(pair: dict[str, Any], diffs: list[str], label: str) -> None:
    def snapshot_dir(root: Path) -> dict[str, str]:
        out: dict[str, str] = {}
        for p in sorted(root.rglob("*")):
            if not p.is_file():
                continue
            rel = str(p.relative_to(root))
            if rel in IGNORED_STATE_FILES or p.name in IGNORED_STATE_FILES:
                continue
            raw = p.read_bytes()
            try:
                out[rel] = json.dumps(json.loads(raw.decode("utf-8")), sort_keys=True)
            except UnicodeDecodeError, ValueError:
                if rel == "actions.log":
                    lines = [
                        ln.split(" ", 1)[1] if " " in ln else ln for ln in raw.decode("utf-8").splitlines()
                    ]
                    out[rel] = "\n".join(lines)
                else:
                    out[rel] = hashlib.sha256(raw).hexdigest()
        return out

    py_files = snapshot_dir(pair["py_state"])
    go_files = snapshot_dir(pair["go_state"])
    if py_files != go_files:
        changed = sorted(k for k in set(py_files) | set(go_files) if py_files.get(k) != go_files.get(k))
        diffs.append(f"state files ({label}): differ={changed}")


def _materialize_rule(rule: str) -> str:
    return re.sub(r"<[^>]+>", "phone", rule)


def _check_all_routes(pair: dict[str, Any], tmp: Path, mode_label: str, unported: list[str]) -> None:
    from conftest import FakeHelper

    from opsdesk.config import Config
    from opsdesk.web.factory import create_app

    url_tmp = tmp / f"urlmap-{mode_label}"
    url_tmp.mkdir(parents=True, exist_ok=True)
    app = create_app(Config(root=ROOT, state=str(url_tmp), auth="password"), helper=FakeHelper())
    for rule in sorted(app.url_map.iter_rules(), key=lambda r: r.rule):
        if rule.rule == "/api/stream":
            continue
        concrete = _materialize_rule(rule.rule)
        for method in sorted(m for m in (rule.methods or set()) if m in ("GET", "POST")):
            body = "{}" if method == "POST" else None
            pr = _req(pair["py_port"], method, concrete, body)
            gr = _req(pair["go_port"], method, concrete, body)
            issues: list[str] = []
            if pr["status"] != gr["status"]:
                issues.append(f"status py={pr['status']} go={gr['status']}")
            if pr["headers"] != gr["headers"]:
                issues.append("headers differ")
            if pr["json"] is not None or gr["json"] is not None:
                if _strip_ignored_for_path(concrete, pr["json"]) != _strip_ignored_for_path(
                    concrete, gr["json"]
                ):
                    issues.append("json differs")
            elif pr["raw"] != gr["raw"]:
                issues.append("body differs")
            if issues:
                unported.append(f"[{mode_label}] {method} {rule.rule}: " + ", ".join(issues))


def _emit_report(lines: list[str]) -> None:
    text = "\n".join(lines) + "\n"
    report_path = os.environ.get("PARITY_REPORT")
    if report_path:
        Path(report_path).write_text(text, encoding="utf-8")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as sf:
            sf.write(text)


def _extract_cookie(headers: dict[str, str], name: str = "opsdeskvpn") -> str:
    raw = headers.get("set-cookie", "")
    for part in raw.split(","):
        if part.strip().startswith(name + "="):
            return part.strip().split(";", 1)[0]
    return ""


def _check_random_shape(field: str, val: Any) -> bool:
    if not isinstance(val, str):
        return False
    if field == "csrf":
        return bool(re.fullmatch(r"[A-Za-z0-9_-]{43}", val))
    if field == "token":
        return bool(re.fullmatch(r"odk_[A-Za-z0-9_-]{43}", val))
    if field == "id":
        return bool(re.fullmatch(r"tok-[0-9a-f]{8}", val))
    if field == "key":
        return bool(re.fullmatch(r"[A-Z2-7]{4}( [A-Z2-7]{4}){7}", val))
    return True


def _run_round3a_auth_parity(
    go_bin: Path,
    tmp_path: Path,
    diffs: list[str],
    matching_ops: list[str],
    server_logs: list[str],
) -> None:
    """Exercise real sign-in, 2FA, recovery codes, /logout, /api/v1/session,
    the 14 security/app_tokens/web_interface operations, and scan logs for leaks."""
    from opsdesk.services.auth import TOTP_STEP, AccountStore, totp_code

    pair = _start_pair(go_bin, tmp_path / "r3a", auth="password", with_admin=True, web_off=False)
    py_pw = "correct horse battery staple"
    secrets_to_scan: list[str] = [py_pw, "parity-new-pass-2"]
    try:
        pr = _req(pair["py_port"], "GET", "/login", None, {"Accept": "application/json"})
        gr = _req(pair["go_port"], "GET", "/login", None, {"Accept": "application/json"})
        py_j = json.loads(pr["body"]) if pr["status"] == 200 else {}
        go_j = json.loads(gr["body"]) if gr["status"] == 200 else {}
        if pr["status"] != gr["status"]:
            diffs.append(f"GET /login status: py={pr['status']} go={gr['status']}")
        for side, j in (("py", py_j), ("go", go_j)):
            if not _check_random_shape("csrf", j.get("csrf")):
                diffs.append(f"GET /login {side} csrf invalid shape: len={len(str(j.get('csrf') or ''))}")
        py_ck = _extract_cookie(pr["headers"])
        go_ck = _extract_cookie(gr["headers"])
        py_csrf = str(py_j.get("csrf") or "")
        go_csrf = str(go_j.get("csrf") or "")

        hdr_form = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
        pw_bad_py = urllib.parse.urlencode({"csrf": py_csrf, "username": "admin", "password": "wrong"})
        pw_bad_go = urllib.parse.urlencode({"csrf": go_csrf, "username": "admin", "password": "wrong"})
        pr_bad = _req(pair["py_port"], "POST", "/login", pw_bad_py, {**hdr_form, "Cookie": py_ck})
        gr_bad = _req(pair["go_port"], "POST", "/login", pw_bad_go, {**hdr_form, "Cookie": go_ck})
        if pr_bad["status"] != gr_bad["status"]:
            diffs.append(f"POST /login wrong pw status: py={pr_bad['status']} go={gr_bad['status']}")

        pw_ok_py = urllib.parse.urlencode({"csrf": py_csrf, "username": "admin", "password": py_pw})
        pw_ok_go = urllib.parse.urlencode({"csrf": go_csrf, "username": "admin", "password": py_pw})
        pr_ok = _req(pair["py_port"], "POST", "/login", pw_ok_py, {**hdr_form, "Cookie": py_ck})
        gr_ok = _req(pair["go_port"], "POST", "/login", pw_ok_go, {**hdr_form, "Cookie": go_ck})
        if pr_ok["status"] != gr_ok["status"]:
            diffs.append(f"POST /login ok status: py={pr_ok['status']} go={gr_ok['status']}")
            return
        py_ck = _extract_cookie(pr_ok["headers"]) or py_ck
        go_ck = _extract_cookie(gr_ok["headers"]) or go_ck

        pr_s = _req(pair["py_port"], "GET", "/api/v1/session", None, {"Cookie": py_ck})
        gr_s = _req(pair["go_port"], "GET", "/api/v1/session", None, {"Cookie": go_ck})
        if pr_s["status"] == 200 and gr_s["status"] == 200:
            py_sess = json.loads(pr_s["body"])["result"]
            go_sess = json.loads(gr_s["body"])["result"]
            py_csrf = py_sess["csrf"]
            go_csrf = go_sess["csrf"]
            if py_sess.get("user") != go_sess.get("user"):
                diffs.append(f"/api/v1/session user: py={py_sess.get('user')} go={go_sess.get('user')}")
        else:
            diffs.append(f"GET /api/v1/session status: py={pr_s['status']} go={gr_s['status']}")
            return

        def post_op(op_id: str, payload: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
            body = json.dumps(payload)
            ph = {"Content-Type": "application/json", "Cookie": py_ck, "X-CSRF-Token": py_csrf}
            gh = {"Content-Type": "application/json", "Cookie": go_ck, "X-CSRF-Token": go_csrf}
            return (
                _req(pair["py_port"], "POST", f"/api/v1/ops/{op_id}", body, ph),
                _req(pair["go_port"], "POST", f"/api/v1/ops/{op_id}", body, gh),
            )

        def get_op(op_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
            return (
                _req(pair["py_port"], "GET", f"/api/v1/ops/{op_id}", None, {"Cookie": py_ck}),
                _req(pair["go_port"], "GET", f"/api/v1/ops/{op_id}", None, {"Cookie": go_ck}),
            )

        op_ok: dict[str, bool] = {}
        pr_wg, gr_wg = get_op("web_interface.get")
        pr_we, gr_we = post_op("web_interface.set", {"on": False, "password": "wrong"})
        pr_wo, gr_wo = post_op("web_interface.set", {"on": False, "password": py_pw})
        pr_wn, gr_wn = post_op("web_interface.set", {"on": True})
        op_ok["web_interface.get"] = pr_wg["status"] == gr_wg["status"] == 200
        op_ok["web_interface.set"] = (
            pr_we["status"] == gr_we["status"] == 403
            and pr_wo["status"] == gr_wo["status"] == 200
            and pr_wn["status"] == gr_wn["status"] == 200
        )

        pr_al, gr_al = get_op("app_tokens.list")
        op_ok["app_tokens.list"] = pr_al["status"] == gr_al["status"] == 200
        pr_ac_err, gr_ac_err = post_op(
            "app_tokens.create", {"name": "App1", "password": "wrong", "expires_days": 90}
        )
        pr_ac, gr_ac = post_op(
            "app_tokens.create", {"name": "App1", "password": py_pw, "expires_days": 90}
        )
        py_tok = json.loads(pr_ac["body"])["result"]["token"] if pr_ac["status"] == 200 else ""
        go_tok = json.loads(gr_ac["body"])["result"]["token"] if gr_ac["status"] == 200 else ""
        secrets_to_scan.extend([t for t in (py_tok, go_tok) if t])
        py_id = json.loads(pr_ac["body"])["result"]["app"]["id"] if pr_ac["status"] == 200 else ""
        go_id = json.loads(gr_ac["body"])["result"]["app"]["id"] if gr_ac["status"] == 200 else ""
        op_ok["app_tokens.create"] = (
            pr_ac_err["status"] == gr_ac_err["status"] == 403
            and pr_ac["status"] == gr_ac["status"] == 200
            and _check_random_shape("token", py_tok)
            and _check_random_shape("token", go_tok)
            and _check_random_shape("id", py_id)
            and _check_random_shape("id", go_id)
        )
        pr_ar_err, gr_ar_err = post_op("app_tokens.revoke", {"id": "tok-00000000"})
        pr_ar = _req(
            pair["py_port"],
            "POST",
            "/api/v1/ops/app_tokens.revoke",
            json.dumps({"id": py_id}),
            {"Content-Type": "application/json", "Cookie": py_ck, "X-CSRF-Token": py_csrf},
        )
        gr_ar = _req(
            pair["go_port"],
            "POST",
            "/api/v1/ops/app_tokens.revoke",
            json.dumps({"id": go_id}),
            {"Content-Type": "application/json", "Cookie": go_ck, "X-CSRF-Token": go_csrf},
        )
        op_ok["app_tokens.revoke"] = (
            pr_ar_err["status"] == gr_ar_err["status"] == 404 and pr_ar["status"] == gr_ar["status"] == 200
        )
        pr_aa, gr_aa = post_op("app_tokens.revoke_all", {})
        op_ok["app_tokens.revoke_all"] = pr_aa["status"] == gr_aa["status"] == 200

        pr_sv, gr_sv = get_op("security.view")
        op_ok["security.view"] = pr_sv["status"] == gr_sv["status"] == 200
        pr_s2_err, gr_s2_err = post_op("security.start_2fa", {"password": "wrong"})
        pr_s2, gr_s2 = post_op("security.start_2fa", {"password": py_pw})
        py_key = json.loads(pr_s2["body"])["result"]["key"] if pr_s2["status"] == 200 else ""
        go_key = json.loads(gr_s2["body"])["result"]["key"] if gr_s2["status"] == 200 else ""
        op_ok["security.start_2fa"] = (
            pr_s2_err["status"] == gr_s2_err["status"] == 403
            and pr_s2["status"] == gr_s2["status"] == 200
            and _check_random_shape("key", py_key)
            and _check_random_shape("key", go_key)
        )
        pr_can, gr_can = post_op("security.cancel_2fa", {})
        op_ok["security.cancel_2fa"] = pr_can["status"] == gr_can["status"] == 200

        post_op("security.start_2fa", {"password": py_pw})
        py_sec = AccountStore(str(pair["py_state"] / "admin.json")).pending_totp(time.time()) or ""
        go_sec = AccountStore(str(pair["go_state"] / "admin.json")).pending_totp(time.time()) or ""
        step = int(time.time()) // TOTP_STEP
        py_c0 = totp_code(py_sec, step) if py_sec else "000000"
        go_c0 = totp_code(go_sec, step) if go_sec else "000000"
        pr_cf_err, gr_cf_err = post_op("security.confirm_2fa", {"code": "000000"})
        pr_cf = _req(
            pair["py_port"],
            "POST",
            "/api/v1/ops/security.confirm_2fa",
            json.dumps({"code": py_c0}),
            {"Content-Type": "application/json", "Cookie": py_ck, "X-CSRF-Token": py_csrf},
        )
        gr_cf = _req(
            pair["go_port"],
            "POST",
            "/api/v1/ops/security.confirm_2fa",
            json.dumps({"code": go_c0}),
            {"Content-Type": "application/json", "Cookie": go_ck, "X-CSRF-Token": go_csrf},
        )
        py_codes = json.loads(pr_cf["body"])["result"]["codes"] if pr_cf["status"] == 200 else []
        go_codes = json.loads(gr_cf["body"])["result"]["codes"] if gr_cf["status"] == 200 else []
        secrets_to_scan.extend(py_codes + go_codes)
        op_ok["security.confirm_2fa"] = (
            pr_cf_err["status"] == gr_cf_err["status"] == 400
            and pr_cf["status"] == gr_cf["status"] == 200
            and len(py_codes) == 8
            and len(go_codes) == 8
        )

        pr_rc_err, gr_rc_err = post_op(
            "security.new_recovery_codes", {"password": py_pw, "code": "bad-code"}
        )
        pr_rc = _req(
            pair["py_port"],
            "POST",
            "/api/v1/ops/security.new_recovery_codes",
            json.dumps({"password": py_pw, "code": py_codes[0] if py_codes else ""}),
            {"Content-Type": "application/json", "Cookie": py_ck, "X-CSRF-Token": py_csrf},
        )
        gr_rc = _req(
            pair["go_port"],
            "POST",
            "/api/v1/ops/security.new_recovery_codes",
            json.dumps({"password": py_pw, "code": go_codes[0] if go_codes else ""}),
            {"Content-Type": "application/json", "Cookie": go_ck, "X-CSRF-Token": go_csrf},
        )
        py_codes2 = json.loads(pr_rc["body"])["result"]["codes"] if pr_rc["status"] == 200 else []
        go_codes2 = json.loads(gr_rc["body"])["result"]["codes"] if gr_rc["status"] == 200 else []
        op_ok["security.new_recovery_codes"] = (
            pr_rc_err["status"] == gr_rc_err["status"] == 403
            and pr_rc["status"] == gr_rc["status"] == 200
            and len(py_codes2) == 8
            and len(go_codes2) == 8
        )

        pr_d2 = _req(
            pair["py_port"],
            "POST",
            "/api/v1/ops/security.disable_2fa",
            json.dumps({"password": py_pw, "code": py_codes2[0] if py_codes2 else ""}),
            {"Content-Type": "application/json", "Cookie": py_ck, "X-CSRF-Token": py_csrf},
        )
        gr_d2 = _req(
            pair["go_port"],
            "POST",
            "/api/v1/ops/security.disable_2fa",
            json.dumps({"password": py_pw, "code": go_codes2[0] if go_codes2 else ""}),
            {"Content-Type": "application/json", "Cookie": go_ck, "X-CSRF-Token": go_csrf},
        )
        op_ok["security.disable_2fa"] = pr_d2["status"] == gr_d2["status"] == 200

        pr_ea, gr_ea = post_op("security.end_all_sessions", {})
        op_ok["security.end_all_sessions"] = pr_ea["status"] == gr_ea["status"] == 200

        # Sign in again to test change_password
        pr_g2 = _req(pair["py_port"], "GET", "/login", None, {"Accept": "application/json"})
        gr_g2 = _req(pair["go_port"], "GET", "/login", None, {"Accept": "application/json"})
        py_ck = _extract_cookie(pr_g2["headers"])
        go_ck = _extract_cookie(gr_g2["headers"])
        py_csrf = str(json.loads(pr_g2["body"]).get("csrf") or "")
        go_csrf = str(json.loads(gr_g2["body"]).get("csrf") or "")
        pr_ok2 = _req(
            pair["py_port"],
            "POST",
            "/login",
            urllib.parse.urlencode({"csrf": py_csrf, "username": "admin", "password": py_pw}),
            {**hdr_form, "Cookie": py_ck},
        )
        gr_ok2 = _req(
            pair["go_port"],
            "POST",
            "/login",
            urllib.parse.urlencode({"csrf": go_csrf, "username": "admin", "password": py_pw}),
            {**hdr_form, "Cookie": go_ck},
        )
        py_ck = _extract_cookie(pr_ok2["headers"]) or py_ck
        go_ck = _extract_cookie(gr_ok2["headers"]) or go_ck
        py_csrf = json.loads(_req(pair["py_port"], "GET", "/api/v1/session", None, {"Cookie": py_ck})["body"])[
            "result"
        ]["csrf"]
        go_csrf = json.loads(_req(pair["go_port"], "GET", "/api/v1/session", None, {"Cookie": go_ck})["body"])[
            "result"
        ]["csrf"]

        pr_cp_err, gr_cp_err = post_op(
            "security.change_password",
            {"current_password": "wrong", "new_password": "new-pass-val-2", "confirm_password": "x"},
        )
        pr_cp, gr_cp = post_op(
            "security.change_password",
            {
                "current_password": py_pw,
                "new_password": "parity-new-pass-2",
                "confirm_password": "parity-new-pass-2",
            },
        )
        op_ok["security.change_password"] = (
            pr_cp_err["status"] == gr_cp_err["status"] == 400 and pr_cp["status"] == gr_cp["status"] == 200
        )

        for op_name, ok in op_ok.items():
            if ok and op_name not in matching_ops:
                matching_ops.append(op_name)
            elif not ok:
                diffs.append(f"round3a op mismatch: {op_name}")

        for side in ("py_state", "go_state"):
            p = pair[side] / "actions.log"
            if p.exists():
                text = p.read_text(encoding="utf-8", errors="replace")
                for sec in secrets_to_scan:
                    if sec and sec in text:
                        diffs.append(f"SECRET LEAK in {side}/actions.log")
    except Exception as exc:  # noqa: BLE001
        diffs.append(f"round3a auth parity exception: {exc}")
        server_logs.append(str(exc))
    finally:
        _stop_pair(pair)


@pytest.mark.skipif(sys.platform == "win32", reason="Unix sockets and Linux Go parity run on CI")
def test_python_go_parity(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    go_bin = tmp_path / "opsdesk"
    subprocess.run(
        ["go", "build", "-o", str(go_bin), "./cmd/opsdesk"],
        cwd=str(ROOT),
        check=True,
    )

    matching_ops: list[str] = []
    diffs: list[str] = []
    unported_routes: list[str] = []
    server_logs: list[str] = []

    # 1. OPSDESK_VPN_AUTH=none cases
    pair = _start_pair(go_bin, tmp_path, auth="none")
    try:
        _compare_pair(pair, diffs, "/api/health", "GET", "/api/health")
        _compare_v1_ported_entries(pair, diffs)

        health_ok = _compare_pair(pair, diffs, "health.status (ok)", "GET", "/api/v1/ops/health.status")
        health_unk = _compare_pair(
            pair, diffs, "health.status (unknown input)", "GET", "/api/v1/ops/health.status?bogus=1"
        )
        clients_ok = _compare_pair(
            pair, diffs, "clients.list (with_spark=true)", "GET", "/api/v1/ops/clients.list?with_spark=true"
        )
        clients_nospark = _compare_pair(
            pair, diffs, "clients.list (with_spark=false)", "GET", "/api/v1/ops/clients.list?with_spark=false"
        )
        clients_unk = _compare_pair(
            pair, diffs, "clients.list (unknown input)", "GET", "/api/v1/ops/clients.list?bogus=1"
        )
        clients_bad_type = _compare_pair(
            pair, diffs, "clients.list (wrong type)", "GET", "/api/v1/ops/clients.list?with_spark=maybe"
        )
        _compare_pair(pair, diffs, "unknown op", "GET", "/api/v1/ops/does.not.exist")
        _compare_state_files(pair, diffs, "auth=none")

        fail_map = {"status": "boom", "snapshot": "boom"}
        pair_fail = _start_pair(go_bin, tmp_path / "fail", auth="none", fail_map=fail_map)
        try:
            health_fail = _compare_pair(
                pair_fail, diffs, "health.status (helper fail)", "GET", "/api/v1/ops/health.status"
            )
            clients_fail = _compare_pair(
                pair_fail, diffs, "clients.list (helper fail)", "GET", "/api/v1/ops/clients.list"
            )
        finally:
            if not (health_fail and clients_fail):
                server_logs.append(_dump_logs(pair_fail["log_paths"]))
            _stop_pair(pair_fail)

        if health_ok and health_unk and health_fail:
            matching_ops.append("health.status")
        if clients_ok and clients_nospark and clients_unk and clients_bad_type and clients_fail:
            matching_ops.append("clients.list")
    finally:
        if diffs:
            server_logs.append(_dump_logs(pair["log_paths"]))
        _stop_pair(pair)

    # 2. OPSDESK_VPN_AUTH=password, NO admin account (first-run refusal)
    no_admin = _start_pair(go_bin, tmp_path / "no-admin", auth="password", with_admin=False)
    try:
        toks = no_admin["tokens"]
        _compare_pair(no_admin, diffs, "no-admin /api/v1", "GET", "/api/v1")
        _compare_pair(
            no_admin,
            diffs,
            "no-admin look token refused",
            "GET",
            "/api/v1/ops/app.status",
            None,
            {"Authorization": "Bearer " + toks["look"]},
        )
    finally:
        _stop_pair(no_admin)

    # 3. OPSDESK_VPN_AUTH=password with admin (2FA off, web ON)
    pw_on = _start_pair(go_bin, tmp_path / "pw-on", auth="password", with_admin=True, web_off=False)
    try:
        toks = pw_on["tokens"]
        auth_cases = [
            ("unauth /api/v1", "GET", "/api/v1", None, {}),
            ("bad bearer", "GET", "/api/v1/ops/app.status", None, {"Authorization": "Bearer odk_wrong"}),
            (
                "expired bearer",
                "GET",
                "/api/v1/ops/app.status",
                None,
                {"Authorization": "Bearer " + toks["expired"]},
            ),
            (
                "look token forbidden clients.list",
                "GET",
                "/api/v1/ops/clients.list",
                None,
                {"Authorization": "Bearer " + toks["look"]},
            ),
            (
                "exit token forbidden clients.list",
                "GET",
                "/api/v1/ops/clients.list",
                None,
                {"Authorization": "Bearer " + toks["exit"]},
            ),
            (
                "manage token without 2fa",
                "GET",
                "/api/agent/vpn/settings",
                None,
                {"Authorization": "Bearer " + toks["manage"]},
            ),
            ("csrf missing post", "POST", "/api/v1/ops/health.status", "{}", {}),
        ]
        for label, method, path, body, hdrs in auth_cases:
            _compare_pair(pw_on, diffs, label, method, path, body, hdrs)

        _check_all_routes(pw_on, tmp_path, "web-on", unported_routes)
        _compare_state_files(pw_on, diffs, "auth=password web-on")
    finally:
        _stop_pair(pw_on)

    # 4. OPSDESK_VPN_AUTH=password with admin + 2FA ON (web ON)
    pw_2fa = _start_pair(
        go_bin, tmp_path / "pw-2fa", auth="password", with_admin=True, with_2fa=True, web_off=False
    )
    try:
        toks = pw_2fa["tokens"]
        _compare_pair(
            pw_2fa,
            diffs,
            "manage token with 2fa wrong IP",
            "GET",
            "/api/agent/vpn/settings",
            None,
            {"Authorization": "Bearer " + toks["manage"]},
        )
    finally:
        _stop_pair(pw_2fa)

    # 5. Fresh pair solely for Bearer lockout (attempt 1 -> 429 + Retry-After)
    lock_pair = _start_pair(go_bin, tmp_path / "lockout", auth="password", with_admin=True)
    try:
        for i in range(6):
            pr = _req(
                lock_pair["py_port"],
                "GET",
                "/api/v1/ops/app.status",
                None,
                {"Authorization": "Bearer odk_badlockout"},
            )
            gr = _req(
                lock_pair["go_port"],
                "GET",
                "/api/v1/ops/app.status",
                None,
                {"Authorization": "Bearer odk_badlockout"},
            )
            if pr["status"] != gr["status"] or pr["headers"].get("retry-after") != gr["headers"].get(
                "retry-after"
            ):
                diffs.append(
                    f"lockout attempt {i + 1}: py={pr['status']} ra={pr['headers'].get('retry-after')} "
                    f"go={gr['status']} ra={gr['headers'].get('retry-after')}"
                )
    finally:
        _stop_pair(lock_pair)

    # 6. OPSDESK_VPN_AUTH=password with admin (web OFF)
    pw_off = _start_pair(go_bin, tmp_path / "pw-off", auth="password", with_admin=True, web_off=True)
    try:
        _check_all_routes(pw_off, tmp_path, "web-off", unported_routes)
        _compare_state_files(pw_off, diffs, "auth=password web-off")
    finally:
        _stop_pair(pw_off)

    # 7. Legacy flat clients.json case
    leg_pair = _start_pair(go_bin, tmp_path / "legacy", auth="none", legacy_clients_meta=True)
    try:
        _compare_pair(leg_pair, diffs, "legacy clients.json", "GET", "/api/v1/ops/clients.list")
    finally:
        _stop_pair(leg_pair)

    # 8. Real sign-in, 2FA, recovery code, session, /logout, 14 new ops, and secret-leak scan
    _run_round3a_auth_parity(go_bin, tmp_path, diffs, matching_ops, server_logs)

    score_line = f"{len(matching_ops)} of {TOTAL_OPS} operations match"
    report = [score_line]
    if matching_ops:
        report.append("Matching operations: " + ", ".join(matching_ops))
    report.append(f"Differences ({len(diffs)}):")
    for d in diffs:
        report.append(f"  - {d}")
    report.append(f"Not ported / differing routes ({len(unported_routes)}):")
    for u in unported_routes[:80]:
        report.append(f"  - {u}")
    if len(unported_routes) > 80:
        report.append(f"  - ... ({len(unported_routes) - 80} more)")
    if server_logs:
        report.append("\nServer logs on mismatch:")
        report.extend(server_logs)

    _emit_report(report)
    with capsys.disabled():
        print("\n" + "\n".join(report), flush=True)

    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    expected = set(baseline.get("matching_operations") or [])
    regressed = sorted(expected - set(matching_ops))
    assert not regressed, f"Previously matching operations regressed: {regressed}"
