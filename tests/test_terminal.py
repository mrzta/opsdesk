"""Terminals: who may open one, whose session it is, and that the plumbing carries a real shell."""

import base64
import json
import socket
import threading
import time
from pathlib import Path

import paramiko
import pytest
from conftest import PASSWORD

from opsdesk import remote_hosts
from opsdesk.core import sftp as core_sftp
from opsdesk.services.terminal import TerminalError, TerminalHub
from opsdesk.sftpclient import MemorySFTP, SFTPClient, SFTPError


def _hub(signed_in=lambda owner: True):
    ends: list[tuple[str, int]] = []
    return TerminalHub(signed_in), ends


def _open(hub, ends, argv=("/bin/sh", "-i"), owner="me"):
    return hub.open(
        list(argv), owner=owner, host_id="h1", name="nas", cols=90, rows=30,
        on_end=lambda s, code: ends.append((s.reason, code)),
    )  # fmt: skip


def _until(check, secs=5.0):
    end = time.monotonic() + secs
    while not check():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.02)


def test_shell_runs_resizes_replays_and_ends():
    hub, ends = _hub()
    s = _open(hub, ends)
    s.type(b"stty size; echo one-$((40+2))\n")
    _until(lambda: b"one-42" in bytes(s._buf))
    assert b"30 90" in bytes(s._buf)
    s.resize(120, 40)
    s.type(b"stty size\n")
    _until(lambda: b"40 120" in bytes(s._buf))
    at, data = next(iter(s.watch(0)))  # a page that comes back gets the earlier output again
    assert b"one-42" in data and at == len(data)
    s.type(b"exit 3\n")
    _until(lambda: ends)
    assert ends == [("", 3)] and s.ended
    with pytest.raises(TerminalError):
        s.type(b"x")


def test_only_the_owner_reaches_a_session_and_sign_out_ends_it():
    signed = {"me"}
    hub, ends = _hub(lambda owner: owner in signed)
    hub.SWEEP = 0.05
    s = _open(hub, ends)
    assert hub.get(s.id, "me") is s and hub.get(s.id, "other") is None and hub.get(s.id, "") is None
    signed.clear()
    _until(lambda: ends)
    assert ends[0][0] == "signed out"


def test_needs_two_factor_and_the_right_key(app_mod, authed, monkeypatch):
    # The real client asks a server only for the pinned type of host key.
    for pinned, asked in (
        ("ssh-ed25519", {"ssh-ed25519"}),
        ("ssh-rsa", {"ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"}),
        ("", None),
        ("no-such-type", None),
    ):
        here, there = socket.socketpair()
        with here, there:
            transport = paramiko.Transport(here)
            before = set(transport.get_security_options().key_types)
            SFTPClient("h", key_type=pinned)._ask_for_pinned_type(transport)
            assert set(transport.get_security_options().key_types) == (asked & before if asked else before)
            transport.close()

    c = app_mod.app.extensions["opsdesk"]
    c.patching.ensure_local()
    add = c.patching.store.add_remote_host
    new = add("nas", "10.8.0.10", "root", "SHA256:x", "ssh-ed25519", "", transport="stream", now=1)
    old = add("old", "10.8.0.11", "root", "SHA256:y", "ssh-ed25519", "", now=1)
    monkeypatch.setattr(remote_hosts, "terminal_argv", lambda state, host: ["/bin/sh", "-i"])

    def post(op, **data):
        return authed.post("/api/v1/ops/" + op, json=data, headers={"X-CSRF-Token": authed.csrf})

    guests = {
        "guests": [
            {"node": "pve", "kind": "lxc", "vmid": 101, "name": "ct101", "status": "running"},
            {"node": "pve", "kind": "qemu", "vmid": 102, "name": "vm102", "status": "running"},
            {"node": "pve", "kind": "lxc", "vmid": 103, "name": "off103", "status": "stopped"},
        ]
    }
    c.patching.store.save_inventory(new["id"], guests, now=1)

    r = post("terminal.open", host_id=new["id"])
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "two_factor_required"
    assert post("terminal.open", host_id=new["id"], guest=101).status_code == 403
    assert authed.get("/api/v1/ops/terminal.targets").get_json()["result"]["locked"]

    monkeypatch.setattr(c.accounts, "totp_enabled", lambda: True)
    assert post("terminal.open", host_id=old["id"]).status_code == 409
    assert post("terminal.open", host_id="local").status_code == 409
    sid = post("terminal.open", host_id=new["id"]).get_json()["result"]["id"]
    assert post("terminal.type", id=sid, data="echo hi\n").status_code == 200
    assert app_mod.app.test_client().get("/api/terminal/" + sid).status_code == 401  # not signed in
    assert authed.get("/api/terminal/" + "x" * 22).status_code == 404
    log = Path(c.config.action_log).read_text()
    assert "action=terminal_open" in log and "echo hi" not in log
    assert post("terminal.close", id=sid).status_code == 200
    _until(lambda: "action=terminal_close" in Path(c.config.action_log).read_text())

    # The same rules for a managed server's files, by its host id, with the managed key.
    key_file = Path(c.config.state) / "managed-key-for-test"
    key_file.write_text("PRIVATE-KEY-MARKER")
    monkeypatch.setattr(remote_hosts, "usable_key", lambda state: str(key_file))
    dialled = []

    class Server(MemorySFTP):
        def __init__(self, host, port, user, **kw):
            super().__init__(seed=True)
            dialled.append((host, user, kw["private_key"], kw["key_type"]))

        def connect(self, expected_fingerprint="", allow_unknown=False):
            assert expected_fingerprint == "SHA256:x" and not allow_unknown

    monkeypatch.setattr(core_sftp, "SFTPClient", Server)

    def get(op, **query):
        return authed.get("/api/v1/ops/" + op, query_string=query)

    monkeypatch.setattr(c.accounts, "totp_enabled", lambda: False)
    r = get("sftp.browse", cid=new["id"])
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "two_factor_required" and not dialled
    monkeypatch.setattr(c.accounts, "totp_enabled", lambda: True)
    answers = [
        get("sftp.browse", cid=new["id"]),
        get("sftp.connection", cid=new["id"]),
        get("files.list", kind="sftp", cid=new["id"], path="/"),
        get("sftp.connections"),
    ]
    assert [a.status_code for a in answers] == [200] * 4, [a.get_data(as_text=True) for a in answers]
    assert answers[1].get_json()["result"]["conn"]["managed"] is True  # not one to forget
    assert dialled[0] == ("10.8.0.10", "root", "PRIVATE-KEY-MARKER", "ssh-ed25519")
    assert get("sftp.browse", cid=old["id"]).status_code == 409
    assert get("sftp.browse", cid="local").status_code == 404
    links = type("Links", (), {"normalize": lambda _, p: {"/srv/files/out": "/etc/shadow"}.get(p, p)})
    for reads in ("open_read", "open_file", "listdir"):  # a link out of the root folder is refused
        linked = SFTPClient("h", root="/srv/files")
        linked.sftp = links()
        linked._inside("/srv/files/report.txt")
        with pytest.raises(SFTPError, match="outside"):
            getattr(linked, reads)("/srv/files/out")
    refused = [post("sftp.forget", cid=new["id"]), post("sftp.connect", cid=new["id"])]
    assert [a.status_code for a in refused] == [404, 404]
    assert not any("PRIVATE-KEY-MARKER" in a.get_data(as_text=True) for a in answers + refused)
    assert not core_sftp.load_sftp_connections(c)  # nothing is saved
    assert "PRIVATE-KEY-MARKER" not in Path(c.config.action_log).read_text()

    # A container console on a Proxmox host: only a running LXC, and pct enter as one fixed command.
    opened = []
    orig_open = c.terminals.open

    def spy(argv, **kw):
        opened.append((list(argv), kw.get("name")))
        return orig_open(argv, **kw)

    monkeypatch.setattr(c.terminals, "open", spy)
    monkeypatch.setattr(remote_hosts, "terminal_argv", lambda state, host: ["/bin/sh", "-c", "sleep 5", "sh"])
    assert post("terminal.open", host_id=new["id"], guest=102).status_code == 409  # a VM
    assert post("terminal.open", host_id=new["id"], guest=999).status_code == 404  # unknown
    assert post("terminal.open", host_id=new["id"], guest=103).status_code == 409  # stopped
    r = post("terminal.open", host_id=new["id"], guest=101)
    assert r.status_code == 200 and r.get_json()["result"]["name"] == "ct101 on nas"
    assert opened[-1][0][-1] == "pct enter 101" and opened[-1][1] == "ct101 on nas"
    assert post("terminal.close", id=r.get_json()["result"]["id"]).status_code == 200
    ops = add("ops", "10.8.0.13", "ops", "SHA256:z", "ssh-ed25519", "", transport="stream", now=1)
    c.patching.store.save_inventory(ops["id"], guests, now=1)
    r = post("terminal.open", host_id=ops["id"], guest=101)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert opened[-1][0][-1] == "sudo -n pct enter 101"
    assert post("terminal.close", id=r.get_json()["result"]["id"]).status_code == 200

    # A Windows PC's terminal travels as a term.open job over the agent stream, through the same Session.
    mg_raw, mg_row = c.app_tokens.create("PC Terminal", 90)
    tok_file = c.config.path("app-tokens.json")
    with open(tok_file) as f:
        rows = json.load(f)
    for row in rows:
        if row["id"] == mg_row["id"]:
            row["scope"], row["device"] = "manage", "phone"
    with open(tok_file, "w") as f:
        json.dump(rows, f)
    mg_hdr = {"Authorization": f"Bearer {mg_raw}"}
    pc_env = {"REMOTE_ADDR": "10.8.0.2"}
    pc = app_mod.app.test_client()
    tok_hash = c.app_tokens.verify(mg_raw)["hash"]
    conn = c.agents.connect("phone", "10.8.0.2", tok_hash)
    pause = threading.Event()

    def wait_for(check):
        deadline = time.monotonic() + 3
        while not check() and time.monotonic() < deadline:
            pause.wait(0.01)
        assert check()

    def event(name: str):
        item = conn.events.get(timeout=5)
        assert item["event"] == name, item
        return item["data"]

    hello = event("job")
    assert hello["op"] == "hello"
    hello_ok = {
        "ok": True,
        "result": {
            "computer": "PC",
            "edition": "Windows 11 Pro",
            "version": "1",
            "app_version": "1.1.0",
            "user": "me",
            "is_admin": False,
        },
    }
    assert pc.post(f"/api/agent/result/{hello['id']}", json=hello_ok, headers=mg_hdr,
                   environ_overrides=pc_env).status_code == 200  # fmt: skip
    from flask import g

    g.pop("app_token", None)  # the test's outer app context keeps `g` between requests
    wait_for(lambda: c.patching.store.app_host_by_address("10.8.0.2") is not None)
    pc_host = c.patching.store.app_host_by_address("10.8.0.2")
    r = post("terminal.open", host_id=pc_host["id"], cols=90, rows=30)
    assert r.status_code == 200, r.get_data(as_text=True)
    sid = r.get_json()["result"]["id"]
    job = event("job")
    assert job["op"] == "term.open" and job["input"] == {"cols": 90, "rows": 30}
    sent = pc.post(
        f"/api/agent/data/{job['id']}?seq=0", data=b"hello from PC\r\n",
        headers=mg_hdr, environ_overrides=pc_env,
    )  # fmt: skip
    assert sent.status_code == 200, sent.get_json()
    g.pop("app_token", None)
    with authed.session_transaction() as sess:
        owner = sess["sid"]
    session = c.terminals.get(sid, owner)
    assert session is not None
    wait_for(lambda: b"hello from PC" in bytes(session._buf))
    assert post("terminal.type", id=sid, data="whoami\n").status_code == 200
    typed = event("input")
    assert typed["id"] == job["id"] and base64.b64decode(typed["data"]) == b"whoami\n"
    assert post("terminal.resize", id=sid, cols=120, rows=40).status_code == 200
    assert event("resize") == {"id": job["id"], "cols": 120, "rows": 40}
    end_job = {"ok": False, "error": "closed"}
    assert pc.post(f"/api/agent/result/{job['id']}", json=end_job, headers=mg_hdr,
                   environ_overrides=pc_env).status_code == 200  # fmt: skip
    wait_for(lambda: session.ended)
    assert session.reason == "closed"
    wait_for(lambda: "action=terminal_close" in Path(c.config.action_log).read_text())
    c.agents.disconnect(conn)
    assert not c.agents.reachable("phone")

    # The app's own VPN: settings and a new key for its own device only, the confirmation only from the
    # new tunnel, and one-time codes that work once.
    key = "A" * 43 + "="
    look_raw, _ = c.app_tokens.create("Look", 30)

    def vpn(path, raw=mg_raw, ip="10.8.0.2", **body):
        g.pop("app_token", None)
        send = pc.post if body else pc.get
        r = send("/api/agent/vpn/" + path, headers={"Authorization": "Bearer " + raw},
                 environ_overrides={"REMOTE_ADDR": ip}, **({"json": body} if body else {}))  # fmt: skip
        g.pop("app_token", None)
        return r

    assert vpn("settings", raw=look_raw).status_code == vpn("settings", ip="10.8.0.3").status_code == 403
    assert vpn("prepare", raw=look_raw, public_key=key).status_code == 403
    assert post("server.announce_move", endpoint="new.example.com").status_code == 400
    where = {"endpoint": "new.example.com:51820"}
    assert post("server.announce_move", **where).status_code == 403  # every PC may follow it
    assert post("server.announce_move", **where, password=PASSWORD).status_code == 403
    monkeypatch.setattr(
        c.accounts, "check_second_factor", lambda code, now: "totp" if code == "123456" else None
    )
    assert post("server.announce_move", **where, password=PASSWORD, code="123456").status_code == 200
    got = vpn("settings").get_json()["settings"]
    assert (
        got["next"] == {"endpoint": "new.example.com:51820", "public_key": "SERVER"} and ":" in got["check"]
    )
    assert vpn("prepare", public_key=key, name="nas").status_code == 200
    prepared = [call for call in c.helper.calls if call[0] == "client-key-prepare"]
    assert prepared == [("client-key-prepare", "phone", key)]  # never the device it names itself
    assert vpn("confirm", public_key=key).status_code == 409  # through the old tunnel
    assert vpn("confirm", raw=look_raw, ip="10.8.0.9", public_key=key).status_code == 403
    assert vpn("confirm", ip="10.8.0.9", public_key=key).status_code == 200

    def join(code):
        return pc.post("/pc/join", json={"code": code, "public_key": key})

    code, _ = c.pc_vpn.new_code("phone")
    assert code.replace("-", "") not in Path(c.config.path("pc-vpn.json")).read_text()
    assert join("AAAA-BBBB-CCCC-DDDD").status_code == 403
    first = join(code)
    assert first.status_code == 200 and join(code).status_code == 403
    raw = first.get_json()["token"]

    def left():
        return c.app_tokens.verify(raw)["expires"] - c.clock.time()

    assert left() <= 600  # ends by itself unless the new key is confirmed
    assert vpn("confirm", raw=raw, ip="10.8.0.9", public_key=key).status_code == 200 and left() > 300 * 86400
    assert post("clients.pc_code", name="phone", password="wrong").status_code == 403
    log = Path(c.config.action_log).read_text()
    assert all("action=pc_" + a in log for a in ("key_prepare", "key_confirm", "join")) and code not in log
