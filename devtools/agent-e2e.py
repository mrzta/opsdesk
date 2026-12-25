"""End-to-end check of a real Windows-app agent against OpsDesk's HTTP API on loopback.

Run through devtools/agent-e2e.sh, which builds desktop/cmd/agent-e2e with the e2e tag.
"""

import base64
import contextlib
import hashlib
import hmac
import http.client
import json
import logging
import os
import re
import secrets
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PASSWORD = "correct horse battery staple"  # noqa: S105 - the test server's admin password
CLIENT_NAME = "e2e-pc"
CLIENT_IP = "127.0.0.1"
CPU_VALUE = 42.5
RX_BYTES = 12_345
TX_BYTES = 6_789


class TestHelper:
    """The small part of the root helper OpsDesk asks during this test."""

    def __init__(self) -> None:
        self.clients = [
            {
                "name": CLIENT_NAME,
                "pubkey": "PUBE2E",
                "created": 1_700_000_000,
                "ip": CLIENT_IP,
                "enabled": True,
            }
        ]
        self.peers: list[dict[str, Any]] = []
        self.interface = {"name": "wg0", "up": True, "listen_port": 51820, "error": ""}
        self.status = {
            "active": "active",
            "unit": "wg-quick@wg0",
            "SubState": "exited",
            "interface": "up",
            "port": 51820,
            "configured_port": 51820,
            "peer_count": 0,
            "expected_peers": 0,
            "latest_handshake": 0,
            "traffic_rx": 0,
            "traffic_tx": 0,
            "Result": "success",
            "since": 1_699_000_000,
        }

    def __call__(
        self, *args: str, binary: bool = False, timeout: int = 150, input: bytes | None = None
    ) -> str | bytes:
        command = args[0] if args else ""
        if command == "snapshot":
            data: Any = {"clients": self.clients, "peers": self.peers, "interface": self.interface}
        elif command == "status":
            data = self.status
        elif command == "list":
            data = self.clients
        elif command == "dump":
            data = self.peers
        elif command == "info":
            data = {"iface": "wg0", "vpn_subnet": "10.8.0.0/24", "install_home": "/root"}
        elif command == "conf":
            data = ""
        elif command == "server-ready":
            data = {"configured": True}
        else:
            data = {"ok": True}
        text = json.dumps(data)
        return text.encode() if binary else text


def make_server(tmp: Path) -> tuple[Any, int]:
    state = tmp / "server-state"
    state.mkdir(parents=True, exist_ok=True)
    os.environ["OPSDESK_VPN_STATE"] = str(state)
    os.environ["OPSDESK_VPN_LOG"] = str(tmp / "actions.log")
    os.environ["OPSDESK_VPN_HISTORY_DB"] = str(state / "history.db")
    os.environ["OPSDESK_VPN_UPDATE_SETTINGS"] = str(state / "updates.json")
    os.environ["OPSDESK_VPN_BACKEND"] = "system"
    os.environ["OPSDESK_VPN_AUTH"] = "password"
    os.environ["OPSDESK_VPN_NEWS"] = "0"
    os.environ["OPSDESK_VPN_CANONICAL_URL"] = ""
    os.environ.pop("OPSDESK_VPN_DEVTOOLS", None)

    import argon2
    from werkzeug.serving import make_server as wsgi_server

    from opsdesk.config import Config
    from opsdesk.web.factory import create_app

    fast = argon2.PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
    (state / "admin.json").write_text(json.dumps({"user": "admin", "hash": fast.hash(PASSWORD)}))
    from dataclasses import replace

    config = replace(Config.from_env(root=ROOT), snapshot_ttl=0)
    app = create_app(config, helper=TestHelper())
    app.config["TESTING"] = True
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    server = wsgi_server("127.0.0.1", 0, app, threaded=True)
    port = int(server.server_port)
    thread = threading.Thread(target=server.serve_forever, name="agent-e2e-server", daemon=True)
    thread.start()
    return server, port


class Api:
    def __init__(self, port: int) -> None:
        self.port = port
        self.cookie = ""
        self.csrf = ""

    def raw(
        self,
        method: str,
        path: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float = 30,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        hdr = dict(headers or {})
        if self.cookie:
            hdr["Cookie"] = self.cookie
        if body is not None and not isinstance(body, (bytes, bytearray)):
            body = body.encode()
        conn.request(method, path, body=body, headers=hdr)
        resp = conn.getresponse()
        data = resp.read()
        for name, value in resp.getheaders():
            if name.lower() == "set-cookie":
                part = value.split(";", 1)[0].strip()
                if part.startswith("opsdeskvpn="):
                    self.cookie = "" if part.endswith("=") else part
        status = resp.status
        out_headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return status, out_headers, data

    def login(self) -> None:
        status, _, page = self.raw("GET", "/login")
        assert status == 200, status
        match = re.search(r'name="csrf" value="([^"]+)"', page.decode())
        assert match, "login page has no CSRF token"
        form = urllib.parse.urlencode({"csrf": match.group(1), "username": "admin", "password": PASSWORD})
        status, _, _ = self.raw("POST", "/login", form, {"Content-Type": "application/x-www-form-urlencoded"})
        assert status == 302, status
        status, _, data = self.raw("GET", "/api/v1/session")
        assert status == 200, (status, data[:200])
        self.csrf = json.loads(data)["result"]["csrf"]

    def op(self, op_id: str, inp: dict[str, Any] | None = None) -> Any:
        status, _, data = self.raw(
            "POST",
            "/api/v1/ops/" + op_id,
            json.dumps(inp or {}),
            {"Content-Type": "application/json", "X-CSRF-Token": self.csrf},
        )
        assert status == 200, (op_id, status, data[:500])
        body = json.loads(data)
        assert body.get("ok") is True, (op_id, body)
        return body["result"]

    def op_raw(self, op_id: str, inp: dict[str, Any] | None = None) -> tuple[int, Any]:
        status, _, data = self.raw(
            "POST",
            "/api/v1/ops/" + op_id,
            json.dumps(inp or {}),
            {"Content-Type": "application/json", "X-CSRF-Token": self.csrf},
        )
        try:
            return status, json.loads(data)
        except ValueError:
            return status, {"raw": data.decode("utf-8", "replace")[:500]}


def totp_code(secret: str) -> str:
    key = base64.b32decode(secret)
    step = int(time.time() // 30)
    mac = hmac.new(key, struct.pack(">Q", step), "sha1").digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return "%06d" % (value % 1_000_000)


def wait_until(what: str, fn: Any, timeout: float = 10.0, interval: float = 0.02) -> Any:
    deadline = time.monotonic() + timeout
    last: Any = None
    while time.monotonic() < deadline:
        try:
            got = fn()
            if got:
                return got
        except Exception as e:  # noqa: BLE001
            last = e
        time.sleep(interval)
    raise AssertionError("timed out waiting for %s: %r" % (what, last))


def read_line(resp: http.client.HTTPResponse) -> bytes:
    out = bytearray()
    while True:
        byte = resp.read(1)
        if not byte:
            return bytes(out)
        out += byte
        if byte == b"\n":
            return bytes(out)


def read_sse_event(resp: http.client.HTTPResponse) -> tuple[str, Any]:
    event = ""
    data: list[str] = []
    while True:
        raw = read_line(resp)
        if not raw:
            raise EOFError("stream ended")
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        if line == "":
            if data:
                return event, json.loads("".join(data))
            continue
        if line.startswith("event: "):
            event = line[7:]
        elif line.startswith("data: "):
            data.append(line[6:])


def agent_post(port: int, token: str, path: str, body: Any) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    raw = json.dumps(body)
    conn.request(
        "POST",
        path,
        body=raw,
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
        },
    )
    resp = conn.getresponse()
    data = resp.read()
    status = resp.status
    conn.close()
    return status, data


def multipart_upload(api: Api, cid: str, folder: str, name: str, data: bytes) -> None:
    boundary = "----opsdesk-e2e-" + secrets.token_hex(8)
    body = bytearray()
    body += ("--%s\r\n" % boundary).encode()
    body += b'Content-Disposition: form-data; name="path"\r\n\r\n'
    body += folder.encode() + b"\r\n"
    body += ("--%s\r\n" % boundary).encode()
    body += ('Content-Disposition: form-data; name="files"; filename="%s"\r\n' % name).encode()
    body += b"Content-Type: application/octet-stream\r\n\r\n"
    body += data + b"\r\n"
    body += ("--%s--\r\n" % boundary).encode()
    status, _, out = api.raw(
        "POST",
        "/api/v1/files/app/%s/upload" % urllib.parse.quote(cid, safe=""),
        bytes(body),
        {
            "Content-Type": "multipart/form-data; boundary=" + boundary,
            "X-CSRF-Token": api.csrf,
        },
        timeout=30,
    )
    assert status == 200, (status, out[:500])
    assert json.loads(out)["result"]["uploaded"] == 1


class Runner:
    def __init__(self, binary: Path, tmp: Path) -> None:
        self.binary = binary
        self.tmp = tmp
        self.procs: list[subprocess.Popen[bytes]] = []
        self.proc_roots: dict[subprocess.Popen[bytes], str] = {}

    def start_agent(
        self, port: int, token: str, root: Path, log: Path, actions: Path
    ) -> subprocess.Popen[bytes]:
        proc = subprocess.Popen(
            [
                str(self.binary),
                "--server",
                "http://127.0.0.1:%d" % port,
                "--token",
                token,
                "--root",
                str(root),
                "--log",
                str(log),
                "--actions",
                str(actions),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            preexec_fn=os.setsid,
        )
        self.procs.append(proc)
        self.proc_roots[proc] = str(root)
        return proc

    def stop(self, proc: subprocess.Popen[bytes], *, force: bool = False) -> None:
        if proc.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL if force else signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)
        if proc in self.procs:
            self.procs.remove(proc)

    def cleanup(self) -> None:
        for proc in list(self.procs):
            self.stop(proc, force=True)
        for proc in list(self.proc_roots):
            with contextlib.suppress(OSError):
                proc.wait(timeout=1)


def wait_connected(log: Path, timeout: float = 8.0) -> None:
    def ok() -> bool:
        if not log.exists():
            return False
        return any(line.endswith(" connected") for line in log.read_text().splitlines())

    wait_until("agent connected", ok, timeout)


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: agent-e2e.py <agent-e2e binary>", file=sys.stderr)
        return 2
    binary = Path(sys.argv[1])
    started_at = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="opsdesk-agent-e2e-") as tmp_name:
        tmp = Path(tmp_name)
        runner = Runner(binary, tmp)
        server = None
        try:
            server, port = make_server(tmp)
            api = Api(port)
            api.login()
            key = str(api.op("security.start_2fa", {"password": PASSWORD})["key"]).replace(" ", "")
            codes = list(api.op("security.confirm_2fa", {"code": totp_code(key)})["codes"])
            assert api.op("security.view")["totp_enabled"] is True
            created = api.op(
                "app_tokens.create",
                {
                    "name": "e2e agent",
                    "password": PASSWORD,
                    "expires_days": 90,
                    "scope": "manage",
                    "device": CLIENT_NAME,
                    "code": codes.pop(0),
                },
            )
            token = str(created["token"])
            token_id = str(created["app"]["id"])

            root = tmp / "C"
            root.mkdir()
            actions = tmp / "actions.log"
            log = tmp / "agent.log"
            proc = runner.start_agent(port, token, root, log, actions)
            wait_connected(log)

            def app_host() -> dict[str, Any] | None:
                fleet = api.op("machines.fleet")["fleet"]
                for row in fleet:
                    host = row["host"]
                    if host.get("transport") == "app" and host.get("address") == CLIENT_IP:
                        return dict(host)
                return None

            host = wait_until("host from hello", app_host)
            host_id = str(host["id"])
            assert host["name"] == CLIENT_NAME and host["kind"] == "windows"

            def app_op(op_id: str, **inp: Any) -> Any:
                return api.op(op_id, {"kind": "app", "cid": host_id, **inp})

            drives = app_op("files.list", path="")["entries"]
            by_name = {entry["name"]: entry for entry in drives}
            assert "C:" in by_name and by_name["C:"]["kind"] == "dir", drives

            assert app_op("files.list", path="C:/")["entries"] == []
            made = app_op("files.mkdir", path="C:/", name="folder")
            assert made["item"] == "C:/folder/", made

            payload = bytes(range(256)) * (5 * 1024 * 1024 // 256)
            assert len(payload) == 5 * 1024 * 1024
            multipart_upload(api, host_id, "C:/folder/", "big.bin", payload)
            listed = app_op("files.list", path="C:/folder/")["entries"]
            big = next(entry for entry in listed if entry["name"] == "big.bin")
            assert big["kind"] == "file" and big["size"] == len(payload), big

            status, headers, downloaded = api.raw(
                "GET",
                "/api/v1/files/app/%s/download?%s"
                % (
                    urllib.parse.quote(host_id, safe=""),
                    urllib.parse.urlencode({"path": "C:/folder/big.bin"}),
                ),
                timeout=30,
            )
            assert status == 200, (status, downloaded[:300])
            assert headers.get("content-length") == str(len(payload))
            assert (
                downloaded == payload
                and hashlib.sha256(downloaded).digest() == hashlib.sha256(payload).digest()
            )

            renamed = app_op("files.rename", item="C:/folder/big.bin", name="renamed.bin")
            assert renamed["item"] == "C:/folder/renamed.bin", renamed
            deleted = app_op("files.delete", items=["C:/folder/renamed.bin"])
            assert deleted["files"] == 1, deleted
            assert app_op("files.list", path="C:/folder/")["entries"] == []
            app_op("files.delete", items=["C:/folder/"])

            opened = api.op("terminal.open", {"host_id": host_id, "cols": 80, "rows": 24})
            sid = str(opened["id"])
            assert opened["name"] == CLIENT_NAME
            api.op("terminal.type", {"id": sid, "data": "echo E2E_TERMINAL_OK\n"})
            api.op("terminal.resize", {"id": sid, "cols": 100, "rows": 30})
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "GET",
                "/api/terminal/%s" % urllib.parse.quote(sid, safe=""),
                headers={"Cookie": api.cookie},
            )
            term_resp = conn.getresponse()
            assert term_resp.status == 200, term_resp.status
            term_out = bytearray()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and b"E2E_TERMINAL_OK" not in term_out:
                line = read_line(term_resp)
                if not line:
                    break
                text = line.decode("utf-8", "replace").strip()
                if text.startswith("data: ") and not text[6:].startswith("{"):
                    with contextlib.suppress(ValueError):
                        term_out += base64.b64decode(text[6:])
            conn.close()
            assert b"E2E_TERMINAL_OK" in term_out, bytes(term_out)
            assert api.op("terminal.close", {"id": sid})["ok"] is True

            restarted = api.op("agent.restart", {"host_id": host_id, "confirm": host["name"], "delay": 30})
            assert restarted["host_id"] == host_id
            wait_until(
                "restart recorded",
                lambda: actions.exists() and "restart 30" in actions.read_text().splitlines(),
            )

            def metrics_ready() -> Any:
                view = api.op("machines.host", {"host_id": host_id, "range_key": "1h", "metric": "cpu"})
                if view["payload"].get("cpu") == CPU_VALUE:
                    return view
                return None

            host_view = wait_until("agent metrics", metrics_ready, timeout=8)
            assert host_view["payload"]["network"] == [{"name": "Total", "rx": RX_BYTES, "tx": TX_BYTES}], (
                host_view["payload"].get("network")
            )
            assert host_view["payload"]["host"]["name"] == CLIENT_NAME
            chart = api.op("machines.chart", {"host_id": host_id, "range_key": "1h", "metric": "cpu"})[
                "chart"
            ]
            assert chart["has_data"] and chart["dots"], chart

            pending_term = api.op("terminal.open", {"host_id": host_id, "cols": 80, "rows": 24})
            pending_sid = str(pending_term["id"])
            api.op("terminal.type", {"id": pending_sid, "data": "echo before-revoke\n"})
            revoked_at = time.monotonic()
            assert api.op("app_tokens.revoke", {"id": token_id})["revoked"] is True
            wait_until("agent stopped after revoke", lambda: proc.poll() is not None, timeout=10)
            assert time.monotonic() - revoked_at < 10, "agent did not stop within 10 s"
            with contextlib.suppress(Exception):
                proc.communicate(timeout=1)

            def not_connected() -> str | None:
                status, body = api.op_raw("files.list", {"kind": "app", "cid": host_id, "path": "C:/"})
                if status != 200:
                    error = body.get("error") or {}
                    message = str(error.get("message") or "")
                    if "not connected" in message or "disconnected" in message:
                        assert "502" not in message and "\n" not in message, message
                        return message
                return None

            wait_until("plain not-connected error", not_connected, timeout=10)
            status, body = api.op_raw("terminal.type", {"id": pending_sid, "data": "x"})
            assert status == 409 and "ended" in str((body.get("error") or {}).get("message", "")), body

            second = api.op(
                "app_tokens.create",
                {
                    "name": "e2e agent two",
                    "password": PASSWORD,
                    "expires_days": 90,
                    "scope": "manage",
                    "device": CLIENT_NAME,
                    "code": codes.pop(0),
                },
            )
            token2 = str(second["token"])

            stream = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            stream.request(
                "GET",
                "/api/agent/stream",
                headers={"Authorization": "Bearer " + token2, "Accept": "text/event-stream"},
            )
            reply = stream.getresponse()
            assert reply.status == 200, reply.status
            event, hello_job = read_sse_event(reply)
            assert event == "job" and hello_job["op"] == "hello", hello_job
            hello_body = {
                "ok": True,
                "result": {
                    "computer": CLIENT_NAME,
                    "edition": "Linux e2e",
                    "version": "1.0",
                    "app_version": "dev",
                    "user": "e2e",
                    "is_admin": False,
                    "restart_pending": False,
                },
            }
            first = agent_post(port, token2, "/api/agent/result/" + hello_job["id"], hello_body)
            assert first[0] == 200, first
            replay = agent_post(port, token2, "/api/agent/result/" + hello_job["id"], hello_body)
            assert replay[0] == 409, replay
            stream.close()

            log1, log2 = tmp / "agent-1.log", tmp / "agent-2.log"
            root2 = tmp / "C2"
            root2.mkdir()
            proc1 = runner.start_agent(port, token2, root2, log1, actions)
            wait_connected(log1)
            proc2 = runner.start_agent(port, token2, root2, log2, actions)
            wait_until(
                "first agent replaced",
                lambda: log1.exists() and "disconnected" in log1.read_text().lower(),
                timeout=5,
            )
            runner.stop(proc1, force=True)
            wait_connected(log2)
            assert app_op("files.list", path="C:/")["entries"] == []

            mid = root2 / "mid.bin"
            block = bytes(range(256)) * 512
            with open(mid, "wb") as f:
                for _ in range(256):
                    f.write(block)
            total_mid = mid.stat().st_size
            dl = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
            dl.request(
                "GET",
                "/api/v1/files/app/%s/download?%s"
                % (
                    urllib.parse.quote(host_id, safe=""),
                    urllib.parse.urlencode({"path": "C:/mid.bin"}),
                ),
                headers={"Cookie": api.cookie},
            )
            dl_resp = dl.getresponse()
            assert dl_resp.status == 200, dl_resp.status
            got = bytearray(dl_resp.read(4096))
            assert got, "download gave no bytes"
            runner.stop(proc2, force=True)
            failed = False
            try:
                while True:
                    chunk = dl_resp.read(65536)
                    if not chunk:
                        break
                    got += chunk
            except http.client.HTTPException, OSError:
                failed = True
            dl.close()
            assert failed or len(got) < total_mid, "download finished after the agent was killed"

            def after_kill() -> bool:
                code, body = api.op_raw("files.list", {"kind": "app", "cid": host_id, "path": "C:/"})
                if code != 200:
                    message = str((body.get("error") or {}).get("message") or "")
                    return "not connected" in message or "disconnected" in message
                return False

            wait_until("not connected after kill", after_kill, timeout=25)
            elapsed = time.monotonic() - started_at
            print("agent-e2e: all checks passed in %.1f s" % elapsed)
            return 0
        finally:
            runner.cleanup()
            if server is not None:
                with contextlib.suppress(Exception):
                    server.shutdown()
                with contextlib.suppress(Exception):
                    server.server_close()


if __name__ == "__main__":
    sys.exit(main())
