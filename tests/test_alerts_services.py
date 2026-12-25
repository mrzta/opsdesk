"""SSE stream hub, alerts engine & destinations, service checks & Services page, and Registry tab."""

import io
import json
import os
import socket
import stat
import threading
import time
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest
from conftest import open_app

from opsdesk import alerts, dockerhub, push
from opsdesk.core.rates import RateTracker
from opsdesk.core.stream import build_hub
from opsdesk.db import migrate
from opsdesk.history import SERVICE_MIGRATIONS, connect
from opsdesk.service_checks_store import ServiceCheckStore
from opsdesk.services import service_checks as sc
from opsdesk.services.stream import StreamHub, sse


# ------------------------------------------------------------------ 1. SSE stream hub & /api/stream endpoint
def test_stream_sse_hub_and_endpoint(tmp_path, caplog):
    clients = [
        {"name": "phone", "pubkey": "K1", "enabled": True},
        {"name": "nas", "pubkey": "K2", "enabled": False},
    ]

    class Rig:
        def __init__(self, **kw):
            self.t = 1000.0
            self.peers = [{"pubkey": "K1", "handshake": 0, "rx": 0, "tx": 0}]
            self.calls = 0
            kw.setdefault("interval", 60.0)
            self.hub = StreamHub(
                self.fetch, RateTracker(min_dt=0.9), wall=lambda: self.t, mono=lambda: self.t, **kw
            )

        def fetch(self):
            self.calls += 1
            return clients, [dict(p) for p in self.peers]

        def step(self, dt=1.0, **peer):
            self.t += dt
            self.peers[0].update(peer)
            self.hub.sample_once()

    def parse(msg):
        lines = dict(line.split(": ", 1) for line in msg.strip().split("\n"))
        return lines["id"], lines["event"], json.loads(lines["data"])

    def drain(sub):
        out = []
        while not sub.q.empty():
            out.append(parse(sub.q.get_nowait()))
        return out

    assert sse("a-1", "rates", {"x": [1, 2]}) == 'id: a-1\nevent: rates\ndata: {"x":[1,2]}\n\n'

    # Rates, state/handshake events, reconnect resume, tunnel failure/recovery & slow subscriber drop
    rig = Rig()
    rig.step(handshake=0)
    sub = rig.hub.subscribe()
    assert sub and [parse(m)[1] for m in sub.backlog] == ["hello"]
    last_id = parse(sub.backlog[-1])[0]
    rig.step(handshake=int(rig.t) - 5, rx=1000, tx=4000)
    events = {e[1]: e[2] for e in drain(sub)}
    assert events["state"]["online"] is True and events["handshake"]["name"] == "phone"
    rig.step(rx=3000, tx=9000)
    _, kind, data = drain(sub)[-1]
    assert kind == "rates" and data["d"] == {"phone": [2000.0, 5000.0]}

    again = rig.hub.subscribe(last_id)
    assert again and [parse(m)[1] for m in again.backlog][:2] == ["state", "handshake"]
    assert [parse(m)[1] for m in rig.hub.subscribe("zzzz-1").backlog] == ["hello"]

    # Tunnel down/up reported once per transition & logging once per transition
    caplog.set_level("WARNING", logger="opsdesk.services.stream")
    r2 = Rig()
    r2.step()
    sub2 = r2.hub.subscribe()
    drain(sub2)
    for _ in range(4):
        r2.hub.sample_failed(RuntimeError("wg show failed"))
    r2.step()
    assert [e for e in [(x[1], x[2]) for x in drain(sub2)] if e[0] == "tunnel"] == [
        ("tunnel", {"up": False}),
        ("tunnel", {"up": True}),
    ]
    msgs = [rec.getMessage() for rec in caplog.records]
    assert sum("reading WireGuard counters failed" in m for m in msgs) == 1
    assert sum("readable again" in m for m in msgs) == 1

    # Event poll failure logged once per streak
    fstate = {"fail": True}
    r_ev = Rig(
        events_since=lambda c: (_ for _ in ()).throw(OSError("db locked")) if fstate["fail"] else ([], c)
    )
    for _ in range(3):
        r_ev.hub.poll_events_safely()
    fstate["fail"] = False
    r_ev.hub.poll_events_safely()
    fstate["fail"] = True
    r_ev.hub.poll_events_safely()
    assert sum("reading activity events failed" in rec.getMessage() for rec in caplog.records) == 2

    # Slow subscriber dropped; owner reconnect replaces stale streams; full hub refuses
    r_slow = Rig()
    sslow = r_slow.hub.subscribe()
    for _ in range(260):
        r_slow.step()
    assert sslow.closed and r_slow.hub.subscribers == 0

    r_own = Rig()
    r_own.hub.max_subscribers = 3
    stale = [r_own.hub.subscribe(owner="laptop") for _ in range(3)]
    fresh = r_own.hub.subscribe(owner="laptop")
    assert fresh is not None and stale[0].closed and r_own.hub.subscribers == 3
    for s in list(r_own.hub._subs):
        r_own.hub.unsubscribe(s)

    r_full = Rig()
    r_full.hub.max_subscribers = 2
    a, b = r_full.hub.subscribe(owner="a"), r_full.hub.subscribe(owner="b")
    assert r_full.hub.subscribe(owner="c") is None and not a.closed and not b.closed
    r_full.hub.unsubscribe(a)
    r_full.hub.unsubscribe(b)

    # Single shared sampler for many viewers & idle when none connected
    r_many = Rig(interval=0.05)
    subs = [r_many.hub.subscribe() for _ in range(5)]
    time.sleep(0.35)
    assert r_many.calls <= 12 and all(s and not s.q.empty() for s in subs)
    for s in subs:
        r_many.hub.unsubscribe(s)
    time.sleep(0.15)
    idle = r_many.calls
    time.sleep(0.25)
    assert r_many.calls <= idle + 1

    # /api/stream endpoint streams SSE & cleans up, and returns 503 when overloaded
    with open_app(tmp_path, "sse") as (am, _, _, authed):
        r = authed.get("/api/stream", buffered=False)
        try:
            assert r.status_code == 200 and r.mimetype == "text/event-stream"
            assert r.headers["Cache-Control"] == "no-store" and r.headers["X-Accel-Buffering"] == "no"
            it = iter(r.response)
            assert next(it) == b"retry: 3000\n\n" and parse(next(it).decode())[1] == "hello"
            assert parse(next(it).decode())[1] == "rates"
        finally:
            r.close()
        hub = am.app.extensions["opsdesk_stream"]
        for _ in range(40):
            if not hub.subscribers:
                break
            time.sleep(0.05)
        assert hub.subscribers == 0

        ov_hub = build_hub(am.container)
        ov_hub.max_subscribers = 0
        am.app.extensions["opsdesk_stream"] = ov_hub
        r503 = authed.get("/api/stream")
        assert r503.status_code == 503 and r503.headers["Retry-After"] == "30"


# -------------------------------------------- 2. Alerts engine, validation, secrets & HTTP/SMTP destinations
def test_alerts_engine_secrets_and_destinations(tmp_path, monkeypatch):
    # Cooldown, resolve, instant events & client offline wording
    msgs, st = alerts.evaluate({"tunnel_down": (True, "")}, {}, now=1000, cooldown=3600, server_name="h")
    assert [m["kind"] for m in msgs] == ["alert"]
    msgs, st = alerts.evaluate({"tunnel_down": (True, "")}, st, now=2000, cooldown=3600, server_name="h")
    assert msgs == []
    msgs, st = alerts.evaluate({"tunnel_down": (True, "")}, st, now=5000, cooldown=3600, server_name="h")
    assert [m["kind"] for m in msgs] == ["alert"]
    msgs, st = alerts.evaluate({"tunnel_down": (False, "")}, st, now=5100, cooldown=3600, server_name="h")
    assert [m["kind"] for m in msgs] == ["resolved"] and "Resolved" in msgs[0]["title"]
    assert (
        alerts.evaluate({"tunnel_down": (False, "")}, st, now=5200, cooldown=3600, server_name="h")[0] == []
    )

    # A saved alert ends when its thing is gone or it was switched off; a check that only failed keeps it.
    from opsdesk.core.activity import _over

    on = {"link_down": True, "dns_down": True, "service_down": True, "disk_low": {"enabled": False}}
    assert _over("link_down:gone", on, {}, set(), {}) and _over("disk_low", on, {}, set(), {})
    assert not _over("link_down:x", on, {}, {"link_down"}, {})
    assert not _over("dns_down", on, {}, {"dns_down"}, {})
    assert _over("service_down:svc-1", on, {}, set(), {})
    assert not _over("service_down:svc-1", on, {}, set(), {"svc-1": None})
    assert not _over("patch_run_failed:h1", on, {}, set(), {})

    msgs, st2 = alerts.evaluate({"tunnel_up": (True, "")}, {}, now=1000, cooldown=60, server_name="h")
    assert len(msgs) == 1
    assert alerts.evaluate({"tunnel_up": (False, "")}, st2, now=1030, cooldown=60, server_name="h")[0] == []
    assert alerts.evaluate({"tunnel_up": (True, "")}, st2, now=1030, cooldown=60, server_name="h")[0] == []
    assert (
        len(alerts.evaluate({"tunnel_up": (True, "")}, st2, now=1200, cooldown=60, server_name="h")[0]) == 1
    )
    assert (
        "phone"
        in alerts.evaluate({"client_offline_long": (True, "phone")}, {}, now=100, server_name="h")[0][0][
            "title"
        ]
    )

    # Validation, secret redaction/merge & 0600 permissions
    s = alerts.default_settings()
    alerts.validate_settings(s)
    s["webhook"] = {"enabled": True, "url": "notaurl"}
    with pytest.raises(ValueError, match="Webhook URL"):
        alerts.validate_settings(s)
    s2 = alerts.default_settings()
    s2["smtp"] = {
        "enabled": True,
        "host": "mx.example",
        "port": "587",
        "security": "bogus",
        "user": "",
        "password": "",
        "from_addr": "",
        "to": "a@b.example",
    }
    with pytest.raises(ValueError, match="security"):
        alerts.validate_settings(s2)

    sec = alerts.default_settings()
    sec["ntfy"]["token"], sec["smtp"]["password"] = "tk-secret-123", "pw-secret-456"
    pub = alerts.public_settings(sec)
    assert "tk-secret-123" not in json.dumps(pub) and "pw-secret-456" not in json.dumps(pub)
    assert pub["ntfy"]["has_token"] is True and pub["smtp"]["has_password"] is True
    assert (
        alerts.merge_submitted(sec, {"ntfy": {"token": ""}, "smtp": {"password": ""}})["ntfy"]["token"]
        == "tk-secret-123"
    )
    merged = alerts.merge_submitted(sec, {"ntfy": {"token": "new"}, "smtp": {"password": "__clear__"}})
    assert merged["ntfy"]["token"] == "new" and merged["smtp"]["password"] == ""
    # A saved secret is not sent to a changed server, and an ntfy token does not follow a redirect.
    alerts.secrets_stay_home(sec, {"ntfy": {"server": sec["ntfy"]["server"] + "/", "token": ""}})
    alerts.secrets_stay_home(sec, {"ntfy": {"server": "https://other.example", "token": "new"}})
    for moved in (
        {"ntfy": {"server": "https://other.example", "token": ""}},
        {"smtp": {"host": "mail.other"}},
    ):
        with pytest.raises(ValueError, match="again"):
            alerts.secrets_stay_home(sec, moved)
    # A registry may only ask for the login on its own site, never without encryption.
    reg = dockerhub.Registry("https://registry.example.com", "me", "tok")
    for realm in ("https://evil.example.net/token", "http://registry.example.com/token"):
        with pytest.raises(dockerhub.HubError):
            reg._token_for('Bearer realm="%s"' % realm, "")
    assert dockerhub._same_site("registry.example.com", "auth.example.com")
    assert not dockerhub._same_site("10.0.0.5", "10.0.0.6") and not dockerhub._same_site("a.com", "b.com")

    p = tmp_path / "alerts.json"
    alerts.save_json(str(p), {"x": 1})
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600

    # Local HTTP (webhook + ntfy), delivery failure, and local SMTP sink
    seen: list[dict] = []

    class CaptureHandler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), CaptureHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        m = alerts.make_message("tunnel_down", "alert", "homeserver", "")
        sw = alerts.default_settings()
        sw["webhook"] = {"enabled": True, "url": url + "/hook"}
        assert alerts.send_to_destinations(sw, m) == [
            {"destination": "webhook", "ok": True, "detail": "sent"}
        ]
        assert json.loads(seen[-1]["body"])["event"] == "tunnel_down" and seen[-1]["path"] == "/hook"

        sn = alerts.default_settings()
        sn["ntfy"] = {"enabled": True, "server": url, "topic": "vpn-alerts", "token": "tk123"}
        assert alerts.send_to_destinations(sn, m)[0]["ok"] is True and seen[-1]["auth"] == "Bearer tk123"
    finally:
        srv.shutdown()

    # Notifications: the standard's own example (RFC 8291), known services only, and a phone that is gone
    ua = (
        "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        "BTBZMqHH6r4Tts7J_aSIgg",
    )
    got = push.encrypt(
        b"When I grow up, I want to be a watermelon",
        *ua,
        salt=push.unb64("DGv6ra1nlYgDCS1FRnbzlw"),
        sender=push._private("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"),
    )
    assert push.b64(got).endswith(
        "yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
    )
    for bad in (
        "http://fcm.googleapis.com/x",
        "https://10.0.0.1/x",
        "https://fcm.googleapis.com.evil.test/x",
    ):
        with pytest.raises(ValueError, match="push service"):
            push.device(bad, *ua, "x", 1)
    path = str(tmp_path / "push-alerts.json")
    new = [push.device("https://fcm.googleapis.com/%s" % n, *ua, n, 1) for n in ("phone", "old")]
    alerts.set_push_devices(path, lambda _: new)
    raw = (tmp_path / "push-alerts.json").read_text()
    assert "fcm.googleapis.com" not in raw, "addresses are sealed"
    shown = alerts.public_settings(alerts.load_settings(path))["push"]
    assert shown["enabled"] and [set(d) for d in shown["devices"]] == [{"id", "name", "added"}] * 2

    def post(dev, *_a):
        if dev["name"] == "old":
            raise urllib.error.HTTPError(dev["endpoint"], 410, "Gone", {}, io.BytesIO())  # type: ignore[arg-type]

    monkeypatch.setattr(push, "_post", post)
    assert alerts.send_to_destinations(alerts.load_settings(path), m)[0]["ok"]
    assert [d["name"] for d in alerts.push_devices(alerts.load_settings(path))] == ["phone"]
    alerts.set_push_devices(path, lambda ds: [{**d, "name": "old"} for d in ds])
    none_left = alerts.send_to_destinations(alerts.load_settings(path), m)[0]
    assert not none_left["ok"] and "Turn them on again" in none_left["detail"]

    sfail = alerts.default_settings()
    sfail["webhook"] = {"enabled": True, "url": "http://127.0.0.1:1/hook"}
    assert (
        alerts.send_to_destinations(sfail, alerts.make_message("tunnel_down", "alert", "h", ""))[0]["ok"]
        is False
    )

    # SMTP sink
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    port = sock.getsockname()[1]
    smtp_data: dict[str, Any] = {"data": b"", "rcpts": []}

    def serve_smtp():
        conn, _ = sock.accept()
        f = conn.makefile("rb")
        conn.sendall(b"220 sink ESMTP\r\n")
        state, auth_stage = "cmd", None
        while line := f.readline():
            text = line.decode("utf-8", "replace").strip()
            cmd = text.split(" ", 1)[0].upper()
            if auth_stage == "user":
                auth_stage = "pass"
                conn.sendall(b"334 UGFzc3dvcmQ6\r\n")
            elif auth_stage == "pass":
                auth_stage = None
                conn.sendall(b"235 OK\r\n")
            elif state == "data":
                if text == ".":
                    state = "cmd"
                    conn.sendall(b"250 queued\r\n")
                else:
                    smtp_data["data"] += line
            elif cmd in ("EHLO", "HELO"):
                conn.sendall(b"250-sink\r\n250-AUTH LOGIN PLAIN\r\n250 OK\r\n")
            elif cmd == "AUTH":
                parts = text.split()
                if len(parts) >= 3 and parts[1].upper() == "LOGIN" and parts[2] != "*":
                    auth_stage = "pass"
                    conn.sendall(b"334 UGFzc3dvcmQ6\r\n")
                else:
                    auth_stage = "user"
                    conn.sendall(b"334 VXNlcm5hbWU6\r\n")
            elif cmd == "MAIL":
                conn.sendall(b"250 OK\r\n")
            elif cmd == "RCPT":
                smtp_data["rcpts"].append(text)
                conn.sendall(b"250 OK\r\n")
            elif cmd == "DATA":
                state = "data"
                conn.sendall(b"354 go\r\n")
            elif cmd == "QUIT":
                conn.sendall(b"221 bye\r\n")
                break
            else:
                conn.sendall(b"250 OK\r\n")
        conn.close()
        sock.close()

    threading.Thread(target=serve_smtp, daemon=True).start()
    ssmtp = alerts.default_settings()
    ssmtp["smtp"] = {
        "enabled": True,
        "host": "127.0.0.1",
        "port": port,
        "security": "none",
        "user": "opsdesk",
        "password": "secretpw",
        "from_addr": "vpn@example.invalid",
        "to": "admin@example.invalid",
    }
    res = alerts.send_to_destinations(ssmtp, alerts.make_message("tunnel_down", "alert", "homeserver", ""))
    assert res[0]["ok"] is True and b"WireGuard tunnel down" in smtp_data["data"]


# ------------------------------------------------------ 3. Service checks helper, store, alerts, page & demo


# ------------------------------------------------------------ 4. Registry tab & DockerHub/Registry interface


# ---- carried over from main's tests/test_services.py: coverage the consolidation had dropped


# ---- carried over from main's tests/test_service_checks.py: coverage the consolidation had dropped
def test_service_checks_forms_outages_and_uptime(helper_mod, tmp_path, monkeypatch):
    for bad in [
        {"type": "tcp", "host": "bad host", "port": 80},
        {"type": "tcp", "host": "10.8.0.5", "port": 0},
        {"type": "udp", "host": "10.8.0.5", "port": 80},
        {"type": "http", "host": "10.8.0.5", "port": 80, "expect": 99},
        {"type": "http", "host": "10.8.0.5", "port": 80, "path": "/a b"},
        {"type": "http", "host": "10.8.0.5", "port": 80, "path": "/\r\nX: y"},
        {"type": "dns", "host": "a.example", "server": "dns.example"},
        {"type": "tcp", "host": "10.8.0.5", "port": 80, "bogus": 1},
        {"type": "tcp", "host": "10.8.0.5", "port": "80"},
    ]:
        with pytest.raises(SystemExit):
            helper_mod.parse_service_check(json.dumps(bad))

    # A real answer (example.com MX, with name compression) is read, and a cut one is no crash
    raw = bytes.fromhex(
        "000181800001000100000000076578616d706c6503636f6d00000f0001c00c000f00010000012c0009000a046d61696cc00c"
    )
    assert helper_mod.dns_records(raw) == [{"type": "MX", "value": "10 mail.example.com", "ttl": 300}]
    assert [helper_mod.dns_records(raw[:n]) for n in (13, 30, 40, 45)] == [[], [], [], []]

    form = sc.parse_form({"kind": "web", "address": "https://Photos.int:8443/x?y=1", "name": ""})
    assert [form[k] for k in ("kind", "target", "port", "path", "name")] == [
        "https", "photos.int", 8443, "/x?y=1", "photos.int"]  # fmt: skip
    for wrong in ("ftp://a", "http://user:pw@a", "http://a:99999", ""):
        with pytest.raises(ValueError):
            sc.parse_form({"kind": "web", "address": wrong})

    # A database from before websites had paths keeps its checks, also when two programs open it at once
    db = connect(tmp_path / "h.db")
    migrate(db, "services", SERVICE_MIGRATIONS[:1])
    old = "INSERT INTO service_checks (id,name,target,port,kind,created) VALUES (?,?,?,?,?,1)"
    db.execute(old, ("svc-0", "NAS", "nas", 443, "https"))
    db.commit()
    SERVICE_MIGRATIONS[1][1](db)
    db.close()
    store = ServiceCheckStore(tmp_path / "h.db")
    kept = store.get("svc-0")
    assert (kept["name"], kept["path"], kept["paused"], kept["record"]) == ("NAS", "/", False, "A")
    now = 1_800_000_000 // 3600 * 3600
    store.save({"id": "svc-1", "created": now, **form})
    up, down = {"ok": True, "ms": 20, "cert_end": now + 5 * 86400}, {"ok": False, "detail": "HTTP 502"}
    assert "began" not in store.record_result("svc-1", up, now)
    assert store.record_result("svc-1", down, now + 60)["began"] == now + 60
    again = store.record_result("svc-1", down, now + 120)
    assert "began" not in again and again["cert_end"] == up["cert_end"]
    back = store.record_result("svc-1", up, now + 780)
    assert back["ended"] == 720 and store.outages("svc-1")[0]["detail"] == "HTTP 502"
    assert (
        store.uptime_all(now + 780)["svc-1"] == 50.0 and store.hours_all(now + 780)["svc-1"] == "-" * 23 + "p"
    )

    svc = sc.ServiceChecksService.__new__(sc.ServiceChecksService)
    store.set_paused("svc-1", True, now=now + 780)
    svc.store = store
    before = store.open_outage("svc-1")
    with monkeypatch.context() as m:
        m.setattr(svc, "try_form", lambda form: (sc.parse_form(form), down))
        m.setattr(svc, "_now", lambda when=None: now + 780 if when is None else when)
        svc.save({"kind": "web", "address": "http://changed.int:8080", "name": "Photos"}, "svc-1")
    assert store.open_outage("svc-1") == before
    assert store.latest("svc-1")["state"] == "up"

    page = {"https": {"status": 0, "detail": "certificate problem"}, "http": {"ok": True, "status": 308}}
    signin = {"ok": False, "status": 401}
    monkeypatch.setattr(svc, "fetch_result", lambda c: signin if c["insecure"] else page[c["kind"]])
    found = svc.find_page("10.8.0.9", 8006, "Proxmox", "/ui")
    assert found == {"name": "Proxmox", "address": "https://10.8.0.9:8006/ui", "insecure": True,
                     "expected": "401"}  # fmt: skip
    svc.store = store
    row = {"id": "svc-1", "name": "Photos", "target": "photos.int", "state": "up", "latest": back}
    assert svc.events([row]) == [("service_up", "Photos, after 12 minutes")]
    conds = svc.alert_conditions([row], now)
    assert conds["service_down:svc-1"][::2] == (False, "Photos answers again. It was away for 12 minutes.")
    assert conds["service_cert:svc-1"][0] and "ends in 5 days" in conds["service_cert:svc-1"][2]
    said = alerts.evaluate(conds, {"service_down:svc-1": {"active": True, "last_sent": now}}, now)[0]
    assert "away for 12 minutes" in next(m["message"] for m in said if m["kind"] == "resolved")


def test_online_sites_dns_rollback_and_refusals(helper_mod, tmp_path, monkeypatch):
    from ipaddress import ip_network
    from types import SimpleNamespace

    from opsdesk.core import online
    from opsdesk.core.context import OpContext
    from opsdesk.core.errors import CoreError
    from opsdesk.services.online import OnlineStore, longest_zone, suggest_name

    assert longest_zone("a.int.example.org", ["example.org", "int.example.org", "org"]) == "int.example.org"
    assert suggest_name("Photos_App-1") == "photos-app-1"

    # The root side checks everything again, whatever the web process asks for.
    from opsdesk import helper_online as root

    good = {"id": "a", "host": "photos.example.org", "scheme": "http", "address": "10.9.0.3", "port": 2283,
            "insecure": False, "access": "signin"}  # fmt: skip
    for change in ({"address": "127.0.0.1"}, {"address": "8.8.8.8"}, {"address": "169.254.169.254"},
                   {"port": True}, {"host": "x\n}.example.org"}, {"host": "a.example.org {"},
                   {"host": "example.org"}, {"scheme": "ftp"},
                   {"access": "none"}, {"id": "../x"}, {"address": "10.9.0.1", "port": 8090}):  # fmt: skip
        with pytest.raises(root.OnlineError):
            root.parse(json.dumps({"enabled": True, "sites": [{**good, **change}]}), {"10.9.0.1"}, 8090)
    text = root.render([good, {**good, "host": "open.example.org", "access": "everyone"}], ["example.org"])
    assert text.count("forward_auth") == 1 and text.index("forward_auth") < text.index(
        "https://open.example.org"
    )

    calls: list[tuple[str, Any]] = []
    records: list[dict[str, Any]] = []
    fail = {"apply": False}
    public = {"host": "vpn.example.org"}

    def helper(command, *args, input=None, timeout=0):
        body: Any = json.loads(input) if input else None
        calls.append((command, body))
        out: dict[str, Any] = {"ok": True}
        if command == "online-status":
            out |= {"public_host": public["host"], "port": 45000, "zones": ["int.example.org"]}
            out["problems"] = []
        elif command == "online-apply" and fail["apply"]:
            out = {"ok": False, "error": {"code": "x", "message": "Caddy refused the settings."}}
        elif command == "online-apply":
            out["running"] = True
        elif command == "net-status":
            out |= {"lan_ip": "192.168.1.10", "wg_subnet": "10.8.0.0/24"}
        elif command == "cf-zones":
            out |= {"zones": [{"name": "example.org", "can_edit": True}], "problems": []}
        elif command == "cf-records":
            out |= {"zone": {}, "records": list(records)}
        elif command == "cf-change":
            for ch in body["changes"]:
                if ch["do"] == "create":
                    records.append({**ch["record"], "id": "r%d" % len(calls)})
                    rows = [{"do": "create", "id": records[-1]["id"]}]
                else:
                    records[:] = [r for r in records if r["id"] != ch["id"]]
                    rows = [{"do": "delete", "id": ch["id"]}]
                out |= {"id": "c", "zone": {}, "records": [], "changes": rows}
        return json.dumps(out).encode()

    def try_form(form):
        up = ":3000" in form["address"]
        return {}, ({"ok": True, "status": 200} if up else {"ok": False, "detail": "refused"})

    hosts = [{"id": "local", "name": "hq", "address": ""}, {"id": "h1", "name": "nas", "address": "10.8.0.5"}]
    patching = SimpleNamespace(
        ensure_local=lambda: hosts[0],
        host=lambda i: next((h for h in hosts if h["id"] == i), None),
        store=SimpleNamespace(hosts=lambda: hosts, own_host=lambda: None),
        vpn_subnet=lambda: ip_network("10.8.0.0/24"),
        latest=lambda i: {"ok": 1},
    )
    container = SimpleNamespace(
        helper=helper,
        patching=patching,
        service_checks=SimpleNamespace(try_form=try_form),
        online=OnlineStore(str(tmp_path / "online.json")),
        config=SimpleNamespace(state=tmp_path, app_port=8090, server_name="hq"),
        accounts=SimpleNamespace(totp_enabled=lambda: False),
        actionlog=SimpleNamespace(record=lambda *a, **k: None),
    )
    ctx = OpContext(container, actor="t")  # type: ignore[arg-type]

    def save(**over):
        form = {"id": "", "name": "photos", "zone": "example.org", "host_id": "h1", "app": "photos",
                "port": 3000, "scheme": "http", "insecure": False, "access": "signin",
                "on": True}  # fmt: skip
        return online.save(ctx, online.SaveInput(**{**form, **over}))

    def refused(code, **over):
        with pytest.raises(CoreError) as e:
            save(**over)
        assert e.value.code == code

    refused("invalid_input", port=22)
    refused("invalid_input", host_id="local", port=8090)
    refused("invalid_input", zone="evil.test")
    refused("invalid_input", name="a.b")
    refused("not_reachable", port=3999)
    for bad in ("", "8.8.8.8", "127.0.0.1", "169.254.169.254", "a b"):
        refused("invalid_input", host_id="other", address=bad)
    refused("invalid_input", host_id="other", address="10.8.0.1", port=8090)  # OpsDesk by its address
    refused("invalid_input", host_id="other", address="192.168.1.10", port=8090)  # its LAN address too
    refused("invalid_input", host_id="other", address="192.168.1.10", port=45000)
    with monkeypatch.context() as mp:
        mp.setattr(
            "opsdesk.core.online.socket.getaddrinfo",
            lambda *a, **k: [(2, 1, 6, "", ("192.168.1.10", 0))],
        )
        refused("invalid_input", host_id="other", address="hq.lan", port=8090)
    with pytest.raises(CoreError) as e:
        online.test(ctx, online.ProbeInput(host_id="other", address="192.168.1.10", port=8090))
    assert e.value.code == "invalid_input"
    refused("invalid_input", address="192.168.1.9")  # a managed server's address is never the caller's
    assert not os.path.exists(container.online.path) and not records

    made = save()
    assert made.url == "https://photos.example.org:45000" and not records  # public access is still off
    online.switch(ctx, online.SwitchInput(on=True))
    assert [(r["type"], r["name"], r["content"], r["proxied"]) for r in records] == [
        ("CNAME", "photos.example.org", "vpn.example.org", False)]  # fmt: skip
    assert stat.S_IMODE(os.stat(container.online.path).st_mode) == 0o600
    sent = [b for c, b in calls if c == "online-apply"][-1]
    assert sent["sites"][0]["address"] == "10.8.0.5" and sent["sites"][0]["host"] == "photos.example.org"

    refused("taken", name="photos", host_id="h1", id="")
    records.append({"id": "other", "type": "A", "name": "blog.example.org", "content": "1.2.3.4"})
    refused("taken", name="blog")
    fail["apply"] = True
    refused("helper_failed", name="gallery")
    assert [s["name"] for s in container.online.load()["sites"]] == ["photos"]
    assert [r["name"] for r in records] == ["photos.example.org", "blog.example.org"]
    # A new public address: a failed edit keeps the old record, and saving the address moves it.
    public["host"] = "new.example.org"
    refused("helper_failed", id=made.id)
    mine = {r["name"]: r for r in records}["photos.example.org"]
    assert mine["content"] == "vpn.example.org"
    assert container.online.load()["sites"][0]["dns"]["id"] == mine["id"]
    fail["apply"] = False
    assert online.follow_public_address(ctx) == []
    moved = {r["name"]: r.get("content") for r in records}
    assert moved == {"photos.example.org": "new.example.org", "blog.example.org": "1.2.3.4"}
    nas = save(name="nas", host_id="other", address="192.168.1.9")
    assert [b for c, b in calls if c == "online-apply"][-1]["sites"][1]["address"] == "192.168.1.9"
    online.remove(ctx, online.RemoveInput(id=nas.id))
    hosts.append({"id": "h2", "name": "box", "address": "10.8.0.6"})
    old_row, new_row = {"host_id": "h1", "port": 3000}, {"host_id": "h2", "port": 3001}
    assert "goes there now" in online.app_moved(ctx, old_row, new_row)  # an app that moves keeps its address
    got = [b for c, b in calls if c == "online-apply"][-1]["sites"][0]
    assert (got["address"], got["port"]) == ("10.8.0.6", 3001)
    assert any("two-factor" in p for p in online.view(ctx, online.ViewInput()).problems)

    # A removed server: its site goes off at once, the forwarding is retried until it took it, and the
    # server's old address is never forwarded to again.
    box = hosts.pop()
    fail["apply"] = True
    assert "tries again" in online.switch_off_removed(ctx)[-1]
    assert not container.online.load()["sites"][0]["on"]
    fail["apply"] = False
    online.switch_off_removed(ctx)  # what the minute collector does
    assert [b for c, b in calls if c == "online-apply"][-1]["sites"] == []
    assert [r["name"] for r in records] == ["blog.example.org"]
    hosts.append(box)

    # One site without a certificate is left out, and the others are still served.
    for attr, path in (("RUN", "run"), ("CADDYFILE", "run/Caddyfile"), ("LOG", "log/access.log")):
        monkeypatch.setattr(helper_mod.online, attr, str(tmp_path / path))
    for ext in ("crt", "key"):
        (tmp_path / ("site." + ext)).write_text(ext)
    pair = (str(tmp_path / "site.crt"), str(tmp_path / "site.key"))
    monkeypatch.setattr(helper_mod, "_online_cert_paths", lambda zone: pair)
    monkeypatch.setattr(helper_mod, "_online_zones", lambda: ["example.org"])
    monkeypatch.setattr(helper_mod, "_online_owner", lambda: (os.getuid(), os.getgid()))
    monkeypatch.setattr(helper_mod, "_online_caddy", lambda *a: SimpleNamespace(returncode=0))
    monkeypatch.setattr(helper_mod, "_online_running", lambda: True)
    two = [good, {**good, "id": "b", "host": "a.nocert.test"}]
    assert helper_mod._online_write({"enabled": True, "sites": two}) == ["a.nocert.test"]
    served = (tmp_path / "run" / "Caddyfile").read_text()
    assert "photos.example.org" in served and "nocert" not in served

    online.switch(ctx, online.SwitchInput(on=False))
    assert [r["name"] for r in records] == ["blog.example.org"]  # only the record OpsDesk made is removed
    view = online.view(ctx, online.ViewInput())
    assert view.sites[0]["state"] == "off"
    assert {"zone": "int.example.org", "certificate": True} in view.domains
    online.remove(ctx, online.RemoveInput(id=made.id))
    assert container.online.load()["sites"] == []

    # Shell jobs see a failed online-start / online-renew as a non-zero exit, while RPC keeps JSON.
    def refuse(*_a, **_k):
        raise helper_mod.online.OnlineError("refused", "Caddy refused")

    def fail_issue(_zone):
        raise helper_mod._CFError("failed", "no certificate")

    with monkeypatch.context() as mp2:
        mp2.setattr(helper_mod, "_online_saved", lambda: {"enabled": True, "sites": []})
        mp2.setattr(helper_mod, "_online_own_addresses", lambda: set())
        mp2.setattr(helper_mod, "_online_write", refuse)
        with pytest.raises(SystemExit) as left:
            helper_mod.cmd_online_start([])
        assert left.value.code == 1
        assert json.loads(helper_mod.call(["online-start"], b""))["ok"] is False
        mp2.setattr(
            helper_mod,
            "_online_saved",
            lambda: {"enabled": False, "sites": [{"host": "www.online.test"}]},
        )
        mp2.setattr(helper_mod, "_online_issue", fail_issue)
        with pytest.raises(SystemExit) as left:
            helper_mod.cmd_online_renew([])
        assert left.value.code == 1
