"""Every feature once through /api/v1, as the interface uses it: the answer, what reached the root
helper, and the refusals."""

import importlib.util
import io
import runpy
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from conftest import PASSWORD, csrf_of, op, open_app, session_csrf

FAKE = {"OPSDESK_VPN_BACKEND": "fake"}


def names(fake, *skip):
    return [c[0] for c in fake.calls if c[0] not in skip]


def post_file(c, path, field, files, **data):
    return c.post(
        "/api/v1/files/" + path,
        data={field: [(io.BytesIO(b), n) for n, b in files], **data},
        headers={"X-CSRF-Token": session_csrf(c)},
        content_type="multipart/form-data",
    )


def test_clients_life_cycle(authed, fake):
    clients = op(authed, "clients.list")["clients"]
    name = clients[0]["name"]
    fake.calls.clear()
    op(authed, "clients.disable", name=name)
    op(authed, "clients.enable", name=name)
    assert {"off", "on"} <= {str(c[0]) for c in fake.calls} or len(fake.calls) >= 2
    assert op(authed, "clients.add", 400, name="bad name!", profile="full")
    assert op(authed, "clients.add", 400, name="ok", profile="sideways")
    op(authed, "clients.set_details", name=name, note="kitchen", owner="sam")
    op(authed, "clients.set_expiry", name=name, expiry="never")
    assert name in op(authed, "clients.export_csv")["csv_text"]
    res = op(authed, "clients.bulk", action="disable", names=[name])["results"]
    assert res == [{"name": name, "ok": True, "error": ""}]
    assert "Type the number" in op(authed, "clients.bulk", 400, action="remove", names=[name])
    assert op(authed, "clients.bulk", action="remove", names=[name], confirm="1")["results"][0]["ok"]


def test_client_files_and_invites(app_mod, authed):
    client = app_mod.app.test_client()
    name = op(authed, "clients.list")["clients"][0]["name"]
    r = authed.get("/api/v1/files/clients/%s/config" % name)
    assert r.status_code == 200 and "%s.conf" % name in r.headers["Content-Disposition"]
    r = authed.get("/api/v1/files/clients/bad%20name!/config")
    assert r.status_code == 404 and r.get_json()["error"]["code"]
    assert client.get("/api/v1/files/clients/%s/config" % name).status_code == 401

    token = op(authed, "invites.create", name=name)["token"]
    page = client.get("/i/" + token)
    assert name in page.get_data(as_text=True) and page.headers["Cache-Control"] == "no-store"
    assert client.get("/i/%s/download" % token).status_code == 403  # opening the page grants nothing
    opened = client.post("/i/%s/open" % token, data={"csrf": csrf_of(page)})
    assert "Scan it" in opened.get_data(as_text=True)
    assert client.get("/i/%s/download" % token).status_code == 200
    other = app_mod.app.test_client()
    assert "already been used" in other.get("/i/" + token).get_data(as_text=True)
    assert other.get("/i/%s/download" % token).status_code == 403


def test_backup_download_upload_and_restore(authed, fake):
    r = authed.get("/api/v1/files/backup")
    assert (
        r.status_code == 200
        and r.mimetype == "application/gzip"
        and ".tar.gz" in r.headers["Content-Disposition"]
    )
    r = post_file(authed, "backup", "archive", [("b.tar.gz", r.data or b"x")])
    assert r.status_code == 200
    bid = r.get_json()["result"]["backup_id"]
    op(authed, "backups.preview", backup_id=bid)
    assert op(authed, "backups.restore", 400, backup_id=bid)  # needs the confirmation
    op(authed, "backups.discard", backup_id=bid)
    r = authed.post("/api/v1/files/backup", headers={"X-CSRF-Token": session_csrf(authed)})
    assert r.status_code == 400 and "Choose a backup" in r.get_json()["error"]["message"]
    fake.fail["backup-create"] = "tar failed"
    r = authed.get("/api/v1/files/backup")
    assert r.status_code == 502 and "tar failed" in r.get_json()["error"]["message"]

    # The first start's restore link: never from https down to http, and http only with a checksum.
    fetch = runpy.run_path(str(Path(__file__).parents[1] / "docker" / "fetch.py"))
    assert fetch["main"]("http://backup.example/b.tgz", "/dev/null") == 1
    follow = fetch["_WebOnly"]().redirect_request
    with pytest.raises(urllib.error.URLError):
        follow(urllib.request.Request("https://a.example/"), None, 302, "", {}, "http://a.example/")
    assert follow(urllib.request.Request("https://a.example/"), None, 302, "", {}, "https://b.example/")


def test_upload_limits_and_csrf(app_mod, authed):
    from dataclasses import replace

    app_mod.container.config = replace(app_mod.config, backup_max_upload=1000)
    r = post_file(authed, "backup", "archive", [("b.tar.gz", b"x" * 200_000)])
    assert r.status_code == 413 and r.get_json()["error"]["code"] == "too_large"
    r = authed.post("/api/v1/files/backup", data={"archive": (io.BytesIO(b"x"), "b.tar.gz")})
    assert r.status_code == 400  # no CSRF token

    # The sign-in in front of sites online: its own app, reached only on its socket.
    from opsdesk.helper_online import COOKIE
    from opsdesk.services.auth import totp_code
    from opsdesk.web.gate import create_gate, local_path

    assert [local_path(p) for p in ("//evil", "/\\evil", "https://evil")] == ["/"] * 3
    assert local_path("/a?b=1") == "/a?b=1"
    c = app_mod.container
    gate = create_gate(app_mod.app).test_client()
    at = {"X-Forwarded-Host": "photos.example.org:45000", "X-Forwarded-For": "203.0.113.9"}
    form = {"username": "admin", "password": PASSWORD, "code": "000000", "next": "//evil"}
    here = {**at, "Origin": "https://photos.example.org:45000"}
    where = "/.opsdesk-gate/sign-in"
    assert authed.get("/.opsdesk-gate/check").status_code in (302, 404)  # not part of the main app
    assert gate.get("/app", headers=at).status_code == 404  # and none of the main app here
    assert gate.post(where, data=form, headers=here).status_code == 403  # no two-factor: no way in
    secret = c.accounts.begin_totp(c.clock.time())
    assert c.accounts.confirm_totp(totp_code(secret, int(c.clock.time()) // 30), c.clock.time())
    code = totp_code(secret, int(c.clock.time()) // 30 + 1)
    assert gate.post(where, data={**form, "code": code}, headers=at).status_code == 400  # not from its page
    assert gate.post(where, data=form, headers=here).status_code == 401
    r = gate.post(where, data={**form, "code": code}, headers=here)
    assert r.status_code == 303 and r.headers["Location"] == "/"
    cookie = r.headers["Set-Cookie"]
    assert cookie.startswith(COOKIE) and "Domain" not in cookie
    assert "Secure" in cookie and "HttpOnly" in cookie
    value = {"Cookie": cookie.split(";")[0]}
    check = "/.opsdesk-gate/check"
    bare = create_gate(app_mod.app).test_client(use_cookies=False)
    assert bare.get(check, headers={**at, **value}).status_code == 204
    other = {**at, **value, "X-Forwarded-Host": "nas.example.org:45000"}
    assert bare.get(check, headers=other).status_code == 401  # good for one site only
    c.auth.sessions.end_all()
    assert bare.get(check, headers={**at, **value}).status_code == 401  # signed out in OpsDesk: out here too


def test_server_updates_rollout_and_freezes(tmp_path):
    with open_app(tmp_path, "roll", env=FAKE) as (am, _, _, c):
        d = op(c, "patching.rollout", mode="security", reboot=True)
        assert len(d["days"]) == 14 and "waves" in d["plan"] and d["active_freeze"] is None
        assert op(c, "patching.rollout", 400, mode="some")
        op(c, "patching.freeze_add", start=d["today"], end=d["today"], reason="launch")
        d = op(c, "patching.rollout")
        assert d["active_freeze"]["reason"] == "launch"
        op(c, "patching.freeze_delete", freeze_id=d["freezes"][0]["id"])
        assert op(c, "patching.rollout")["active_freeze"] is None
        op(c, "devices.list")
        ov = op(c, "patching.overview")
        assert len([s for s in ov["servers"] if not s["is_windows"]]) == 6
        assert len([s for s in ov["servers"] if s["is_windows"]]) == 2
        assert ov["facts"]["security"]["count"] and ov["attention"] and ov["packages"] and ov["containers"]
        assert ov["coming_up"] and ov["lately"] and ov["history"]["available"]
        chk = op(c, "patching.enrol_check", address="10.8.0.4")
        assert chk["check"]["key"]["fingerprint"].startswith("SHA256:")
        assert op(
            c, "patching.enrol", 400, address="10.8.0.4", fingerprint=chk["check"]["key"]["fingerprint"]
        )
        # Container updates without targets touch only automatic stacks with a newer image.
        from opsdesk.services.patching import patch_validate_policy

        svc = am.container.patching
        nas = next(h for h in svc.store.hosts() if h["name"] == "nas")
        res = op(c, "patching.stacks_run", host_id=nas["id"])
        assert [s["path"] for s in res["result"]["stacks"]] == ["/srv/stacks/media"]
        for mode in ("manual", "notify", "off"):
            host = svc.store.get_host(nas["id"])
            base = svc.policy_of(host)
            body = {**base, "stacks": {**base["stacks"], "mode": mode}}
            pid = svc.store.save_policy(patch_validate_policy(body), svc._now())
            svc.store.set_host_policy(nas["id"], pid, svc._now())
            assert op(c, "patching.stacks_run", host_id=nas["id"])["result"]["stacks"] == []
            with pytest.MonkeyPatch.context() as mp:  # nothing due: the server is not asked at all
                mp.setattr(svc, "backend", "real")
                mp.setattr(svc, "_remote_op", lambda *a, **k: pytest.fail("asked for every stack"))
                assert svc.stacks_update(svc.store.get_host(nas["id"]))["stacks"] == []
        host = svc.store.get_host(nas["id"])
        base = svc.policy_of(host)
        body = {
            **base,
            "stacks": {**base["stacks"], "mode": "auto", "per_stack": {"/srv/stacks/media": "manual"}},
        }
        pid = svc.store.save_policy(patch_validate_policy(body), svc._now())
        svc.store.set_host_policy(nas["id"], pid, svc._now())
        assert op(c, "patching.stacks_run", host_id=nas["id"])["result"]["stacks"] == []
        res = op(c, "patching.stacks_run", host_id=nas["id"], targets=["/srv/stacks/media"])
        assert [s["path"] for s in res["result"]["stacks"]] == ["/srv/stacks/media"]


def test_machines_alert_links_and_rules(tmp_path):
    with open_app(tmp_path, "mach", env=FAKE) as (am, _, anon, c):
        am.container.patching.ensure_local()
        hid = am.container.patching.store.hosts()[0]["id"]
        op(c, "machines.snooze", host_id=hid, minutes="60", reason="work")
        op(c, "machines.snooze", host_id=hid, clear=True)
        assert op(c, "machines.save_retention", 400, raw_hours="0", hourly_days="90")
        assert op(c, "machines.chart", host_id=hid, range_key="1h", metric="cpu")
        r = anon.get("/act/not-a-token")
        assert r.status_code >= 400 and "Not done" in r.get_data(as_text=True)


def test_every_read_operation_answers_on_the_demo_backend(tmp_path, monkeypatch):
    """No page of the interface opens on an error: each read without required input works."""
    import dataclasses

    from opsdesk import geo
    from opsdesk.core import REGISTRY
    from opsdesk.web.blueprints.api_v1 import exposed
    from opsdesk.world_news import parse_feed

    with open_app(tmp_path, "reads", env=FAKE) as (_, _, _, c):
        bad = {}
        for spec in REGISTRY.values():
            need = [
                f
                for f in dataclasses.fields(spec.input_type)
                if f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING
            ]
            if spec.mode != "read" or need or not exposed(spec):
                continue
            r = c.get("/api/v1/ops/" + spec.id)
            # Reads that need an id, a token or a host say so; none may fail inside.
            if r.status_code >= 500 or (r.status_code != 200 and not r.get_json().get("error")):
                bad[spec.id] = (r.status_code, r.get_json())
        assert not bad
        demo_logs = c.get("/api/v1/ops/logs.list").get_json()["result"]
        assert demo_logs["total"] == 60 and demo_logs["kept_days"] == 30
        assert {x["app"] for x in demo_logs["lines"]} == {"server", "web", "windows", "android"}
        assert demo_logs["apps"] == ["android", "server", "web", "windows"]
        news = c.get("/api/v1/ops/news.world").get_json()["result"]
        assert len(news["items"]) == 6 and news["source"] == "BBC News"
        assert all(i["title"].startswith("Example:") for i in news["items"])
        assert all(i["url"].startswith("https://www.bbc.co.uk/news") for i in news["items"])

    # Hostile feed: DOCTYPE/ENTITY refused, foreign and non-https links dropped, script removed.
    hostile = b"""<?xml version="1.0"?><rss version="2.0"><channel>
    <item><title><![CDATA[<script>alert(1)</script>Peace &amp; talks]]></title>
    <description>&lt;p&gt;Good &amp;amp; bad&lt;/p&gt;</description>
    <link>https://www.bbc.co.uk/news/world-1?utm=1</link>
    <pubDate>Mon, 21 Dec 2026 10:00:00 GMT</pubDate></item>
    <item><title>Foreign</title><link>https://evil.example/news</link></item>
    <item><title>Not secure</title><link>http://www.bbc.co.uk/news/x</link></item>
    <item><title>Still here</title><link>https://www.bbc.com/news/world-2?a=1</link></item>
    </channel></rss>"""
    items = parse_feed(hostile)
    assert [i["title"] for i in items] == ["Peace & talks", "Still here"]
    assert items[0]["summary"] == "Good & bad"
    assert items[0]["url"] == "https://www.bbc.co.uk/news/world-1"
    assert items[1]["url"] == "https://www.bbc.com/news/world-2"
    assert "<script" not in items[0]["title"]
    for refuse in (b"<!DOCTYPE rss><rss/>", b'<rss><!ENTITY x "y"></rss>'):
        with pytest.raises(ValueError):
            parse_feed(refuse)

    # The searchable table made by packaging/make-countries.py, with a gap and IPv6.
    path = Path(__file__).resolve().parents[1] / "packaging" / "make-countries.py"
    country_spec = importlib.util.spec_from_file_location("make_countries", path)
    assert country_spec is not None and country_spec.loader is not None
    maker = importlib.util.module_from_spec(country_spec)
    country_spec.loader.exec_module(maker)

    v6_start = 0x2001486048600000 << 64
    countries = tmp_path / "countries.bin"
    maker.write_countries(
        str(countries),
        [(0x01020300, 0x010203FF, "GB"), (0x08080800, 0x080808FF, "US")],
        [(v6_start, v6_start | ((1 << 64) - 1), "US")],
    )
    monkeypatch.setenv("OPSDESK_VPN_COUNTRIES", str(countries))
    assert geo.country("1.2.3.4") == "GB"
    assert geo.country("8.8.8.8") == "US"
    assert geo.country("1.2.4.4") == ""  # gap between ranges
    assert geo.country("2001:4860:4860::8888") == "US"
    for blocked in ("10.0.0.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "::1", "fe80::1"):
        assert geo.country(blocked) == ""
    assert geo.country("not an address") == ""
    assert geo.country_name("GB") == "United Kingdom"
    assert geo.country_name("RU") == "Russia"
    assert geo.country_name("KR") == "South Korea"
    assert geo.country_name("ZZ") == "ZZ"
