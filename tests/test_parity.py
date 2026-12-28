"""Side-by-side parity test: Python 4.1.0 vs Go server on Linux.

Starts TWO FakeHelper Unix-socket daemons (one per server), seeds identical
copies of one state folder (clients.json, app-tokens.json, populated history.db),
sends identical HTTP requests via http.client, and compares status, headers,
parsed JSON (or raw text when non-JSON), helper commands called (both extra and
missing), and files written to each state directory.

Writes its report to $PARITY_REPORT so scripts/ci.sh always prints it after
pytest -n 2 (even when pytest fails) and appends it to $GITHUB_STEP_SUMMARY.
Fails when anything ported differs, or when an operation listed in tests/parity_baseline.json is gone.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import itertools
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from parity_cases import AREAS
from parity_tools import QRENCODE, Both, diff, page, totp

ROOT = Path(__file__).resolve().parent.parent
BASELINE_PATH = Path(__file__).resolve().parent / "parity_baseline.json"
APP_VERSION = (ROOT / ".github" / "version").read_text(encoding="utf-8").strip()
TOTAL_OPS = 93

# Single explicit ignore list: header/key -> reason it must differ between runs.
IGNORED_HEADERS: dict[str, str] = {
    "date": "wall-clock timestamp differs between requests",
    "server": "WSGI/Go server software banner differs",
    "x-request-id": "fresh random ID generated per request",
    "server-timing": "measured request duration differs per run",
    "content-length": "JSON whitespace/key order differences alter raw byte length",
    "connection": "transport keep-alive header managed by HTTP server",
    "etag": "each server marks a version of a static file in its own way",
    "accept-ranges": "Go also offers a part of a static file",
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

sys.path[:0] = [str(root), str(root / "tests")]
from opsdesk import helper_rpc
from parity_helper import ParityHelper, shown

fh = ParityHelper()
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
        record(shown(argv, stdin))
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
    backend=os.environ["PARITY_BACKEND"],
    server_name="parity-test",
    canonical_url=os.environ.get("OPSDESK_VPN_CANONICAL_URL", ""),
    qrencode="qrencode",
    app_port=port,
    helper_socket=sock_path,
    version=version,
)
app = create_app(cfg, helper=SocketHelper(sock_path))
srv = make_server("127.0.0.1", port, app, threaded=True)
print("READY", flush=True)
srv.serve_forever()
"""

# `python app.py collect-history`, but asking the stand-in helper even when the tests run as root.
PY_JOB_SCRIPT = r"""
import json, os
from opsdesk.adapters.helper import SocketHelper
from opsdesk.core import OpContext
from opsdesk.core.collect import collect
from opsdesk.web.factory import create_app

app = create_app(helper=SocketHelper(os.environ["OPSDESK_HELPER_SOCKET"]))
with app.app_context():
    print(json.dumps(collect(OpContext(container=app.extensions["opsdesk"]))))
"""


PORTS = itertools.count(21000)  # below those that Linux gives to outgoing connections


def _free_port() -> int:
    """Never the same twice: two pairs of servers start at the same time."""
    for port in PORTS:
        with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", port))
            return port
    raise AssertionError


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
    all_hdrs = resp.getheaders()
    set_cookie = ", ".join(v for k, v in all_hdrs if k.lower() == "set-cookie")
    norm_hdrs = {k.lower(): v for k, v in all_hdrs if k.lower() not in IGNORED_HEADERS}
    return {
        "status": resp.status,
        "headers": norm_hdrs,
        "set_cookie": set_cookie,
        "raw": raw,
        "json": parsed,
    }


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
            admin["totp"] = {"secret": new_totp_secret(), "last_step": 0, "recovery": []}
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
    proxy: str = "",
    canonical: str = "",
    backend: str = "system",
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
    tools = tmp / "tools"
    tools.mkdir(exist_ok=True)
    (tools / "qrencode").write_text(QRENCODE, encoding="utf-8")
    (tools / "qrencode").chmod(0o755)
    env_base = {
        **os.environ,
        "OPSDESK_TRUSTED_PROXY": proxy,
        "OPSDESK_VPN_CANONICAL_URL": canonical,
        "PARITY_BACKEND": backend,
        "TZ": "UTC",
        "PATH": f"{tools}{os.pathsep}{os.environ.get('PATH', '')}",
    }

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
        "root": ROOT,
        "job": {
            "go": ([str(go_bin), "collect-history"], {**go_env, "OPSDESK_VPN_BACKEND": "system"}),
            "py": (
                [sys.executable, "-c", PY_JOB_SCRIPT],
                {
                    k: v.replace(str(go_state), str(py_state)).replace(str(go_sock), str(py_sock))
                    for k, v in {**go_env, "OPSDESK_VPN_BACKEND": "system"}.items()
                },
            ),
        },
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
    clock = path.endswith((".time", ".handshake_secs"))  # asked one after the other
    if py_val != go_val and not (clock and abs(py_val - go_val) <= 2):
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

    def described(answer: dict[str, Any]) -> dict[str, Any]:
        return {op["id"]: op for op in ((answer["json"] or {}).get("result") or {}).get("operations") or []}

    go_ops = described(gr)
    py_ops = {k: v for k, v in described(pr).items() if k in go_ops}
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
                text = json.dumps(json.loads(raw.decode("utf-8")), sort_keys=True)
                # The two are asked one after the other, maybe not in the same second.
                out[rel] = re.sub(r'("last_used": )1[78]\d{8}', r"\1<now>", text)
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
                issues.append("headers " + "; ".join(diff(pr["headers"], gr["headers"])))
            if pr["json"] is not None or gr["json"] is not None:
                if _strip_ignored_for_path(concrete, pr["json"]) != _strip_ignored_for_path(
                    concrete, gr["json"]
                ):
                    issues.append("json differs")
            elif page(pr["raw"]) != page(gr["raw"]):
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


PASSWORD = "correct horse battery staple"
FORM = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}


def _form(**fields: str) -> Any:
    """The fields of a sign-in form with each side's own CSRF token."""
    return lambda side: urllib.parse.urlencode({"csrf": side.csrf, **fields})


def _sign_in(both: Both, password: str, code_next: bool = False) -> None:
    for side in (both.py, both.go):
        side.cookie = side.csrf = ""
    csrf = {"csrf": ("csrf", "csrf")}
    both.ask("sign-in form", "GET", "/login", None, FORM, learn=csrf, status=200)
    both.ask("sign-in", "POST", "/login", _form(username="admin", password=password), FORM)
    if code_next:
        return
    both.ask("session", "GET", "/api/v1/session", learn={"result.csrf": ("csrf", "csrf")}, status=200)


def _run_security_parity(go_bin: Path, tmp_path: Path, diffs: list[str], matching_ops: list[str]) -> None:
    """Sign-in, two-factor codes, the connected apps and the web interface switch, right and wrong."""
    pair = _start_pair(go_bin, tmp_path / "security", auth="password", with_admin=True)
    both = Both(pair, _req, diffs)
    op = both.op
    codes = {"result.codes": ("recovery code", "recovery code")}
    key = {"result.key": ("2fa key", "2fa key")}
    try:
        both.ask("signed out", "GET", "/api/v1/session")
        csrf = {"csrf": ("csrf", "csrf")}
        both.ask("sign-in form", "GET", "/login", None, FORM, learn=csrf, status=200)
        both.ask("wrong password", "POST", "/login", _form(username="admin", password="wrong"), FORM)
        both.ask("wrong name", "POST", "/login", _form(username="nobody", password=PASSWORD), FORM)
        _sign_in(both, PASSWORD)
        no_csrf = {"X-CSRF-Token": "wrong"}
        op("app_tokens.revoke_all", {}, case="wrong csrf", status=400, headers=no_csrf)

        op("web_interface.get")
        op("web_interface.set", {"on": False, "password": "wrong"}, case="wrong password", status=403)
        op("web_interface.set", {"on": "x"}, case="wrong type", status=400)
        op("web_interface.set", {"on": False, "password": PASSWORD})
        op("web_interface.get", case="off")
        op("web_interface.set", {"on": True})

        op("app_tokens.list")
        new = {"name": "App1", "password": PASSWORD, "expires_days": 90}
        op("app_tokens.create", {**new, "password": "wrong"}, case="wrong password", status=403)
        op("app_tokens.create", {**new, "name": ""}, case="no name", status=400)
        op("app_tokens.create", {**new, "expires_days": 100000}, case="too long", status=400)
        op("app_tokens.create", {**new, "scope": "all"}, case="unknown scope", status=400)
        op("app_tokens.create", {**new, "scope": "exit"}, case="no device", status=400)
        op("app_tokens.create", {**new, "scope": "manage", "device": "phone"}, case="no 2fa", status=400)
        op("app_tokens.create", {"name": "App1"}, case="field missing", status=400)
        op("app_tokens.create", {**new, "more": 1}, case="unknown field", status=400)
        token = {"result.token": ("app token", "token"), "result.app.id": ("app id", "token id")}
        op("app_tokens.create", new, learn=token)
        exit_token = {"result.token": ("exit token", "token"), "result.app.id": ("exit id", "token id")}
        time.sleep(1.1)  # the list is sorted by the second they were made
        op("app_tokens.create", {**new, "scope": "exit", "device": "phone"}, case="exit", learn=exit_token)
        op("app_tokens.list", case="two more")
        op("app_tokens.revoke", {"id": "tok-00000000"}, case="unknown", status=404)
        op("app_tokens.revoke", lambda side: {"id": side.values["app id"]})
        op("app_tokens.revoke_all", {})
        op("app_tokens.list", case="none left")

        op("security.view")
        op("security.disable_2fa", {"password": PASSWORD, "code": ""}, case="is off", status=200)
        op("security.new_recovery_codes", {"password": PASSWORD}, case="is off", status=400)
        op("security.cancel_2fa", {}, case="nothing to cancel")
        op("security.start_2fa", {"password": "wrong"}, case="wrong password", status=403)
        op("security.start_2fa", {"password": PASSWORD}, learn=key)
        op("security.view", case="2fa started")
        op("security.cancel_2fa", {})
        op("security.start_2fa", {"password": PASSWORD}, case="again", learn=key)
        op("security.confirm_2fa", {"code": "12345"}, case="wrong code", status=400)
        op("security.confirm_2fa", lambda side: {"code": totp(side, -1)}, learn=codes)
        op("security.view", case="2fa on")
        op("security.start_2fa", {"password": PASSWORD}, case="is on", status=400)
        op("security.cancel_2fa", {}, case="is on", status=400)

        both.ask("sign out", "POST", "/logout", _form(), FORM)
        both.ask("signed out again", "GET", "/api/v1/session")
        _sign_in(both, PASSWORD, code_next=True)
        both.ask("2fa form", "GET", "/login/2fa", None, FORM, learn=csrf, status=200)
        both.ask("wrong 2fa code", "POST", "/login/2fa", _form(code="12345"), FORM)
        both.ask("2fa code", "POST", "/login/2fa", lambda side: _form(code=totp(side))(side), FORM)
        both.ask("session", "GET", "/api/v1/session", learn={"result.csrf": ("csrf", "csrf")}, status=200)

        used = {"password": PASSWORD, "code": "12345"}
        op("security.new_recovery_codes", used, case="wrong code", status=403)

        def recovery(n: int) -> Any:
            return lambda side: {"password": PASSWORD, "code": side.values["recovery code"][n]}

        op("security.new_recovery_codes", recovery(0), learn=codes)
        op("security.disable_2fa", {"password": PASSWORD, "code": "no"}, case="wrong code", status=403)
        op("security.disable_2fa", recovery(1))
        op("security.view", case="2fa off again")
        op("security.end_all_sessions", {})
        both.ask("session ended", "GET", "/api/v1/session")

        _sign_in(both, PASSWORD)
        change = {"current_password": PASSWORD, "new_password": NEW, "confirm_password": NEW}
        op("security.change_password", {**change, "confirm_password": "x"}, case="differ", status=400)
        short = {"new_password": "x", "confirm_password": "x"}
        op("security.change_password", {**change, **short}, case="too short", status=400)
        op("security.change_password", {**change, "current_password": "wrong"}, case="wrong", status=403)
        op("security.change_password", change)
        both.ask("session after a new password", "GET", "/api/v1/session")
        _sign_in(both, NEW)

        for side in (both.py, both.go):
            log = side.state / "actions.log"
            text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
            for secret in (PASSWORD, NEW, *side.known):
                if len(secret) > 12 and secret in text:
                    diffs.append(f"a secret is in the actions.log of {side.name}: {side.known.get(secret)}")
    finally:
        _stop_pair(pair)
    matching_ops += both.matching()


NEW = "parity-new-pass-2"


@pytest.mark.skipif(sys.platform == "win32", reason="Unix sockets and Linux Go parity run on CI")
def test_python_go_parity(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    go_bin = tmp_path / "opsdesk"
    subprocess.run(
        [
            "go",
            "build",
            "-ldflags",
            f"-X main.buildVersion={APP_VERSION}",
            "-o",
            str(go_bin),
            "./cmd/opsdesk",
        ],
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

    # 8. Sign-in, two-factor codes, connected apps and the web interface switch, compared in full
    _run_security_parity(go_bin, tmp_path, diffs, matching_ops)

    # 9. Every other area, each on two servers of its own, a few at the same time
    def area(name: str) -> tuple[list[str], list[str]]:
        cases, more = AREAS[name]
        found: list[str] = []
        settings: Any = {"auth": "password", "with_admin": True, "proxy": "127.0.0.1", **more}
        pair = _start_pair(go_bin, tmp_path / name, **settings)
        try:
            both = Both(pair, _req, found)
            if canonical := more.get("canonical"):
                both.headers["Host"] = canonical.split("//")[1]
            learn = {"csrf": ("csrf", "csrf")}
            both.ask("sign-in form", "GET", "/login", None, FORM, learn=learn, status=200)
            _sign_in(both, PASSWORD)
            cases(both)
            if found:
                found.append(_dump_logs(pair["log_paths"])[-3000:])
        finally:
            _stop_pair(pair)
        return found, both.matching()

    with ThreadPoolExecutor(2) as pool:
        areas = list(pool.map(area, AREAS))
    differing = {d.split(" (")[0] for found, _ in areas for d in found}
    for found, same in areas:
        diffs += found
        matching_ops += [op for op in same if op not in differing and op not in matching_ops]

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

    assert not diffs, f"{len(diffs)} differences between Python and Go, listed above"
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    expected = set(baseline.get("matching_operations") or [])
    regressed = sorted(expected - set(matching_ops))
    assert not regressed, f"Previously matching operations regressed: {regressed}"
