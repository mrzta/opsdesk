"""Core app scenarios: validation/formatting, route auth & CSRF, sign-in & 2FA,
VPN/server routes, health & shell, first-run & canonical host, logging & SQLite lifecycle."""

import io
import json
import logging
import os
import pathlib
import re
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import types
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import argon2
import pytest
from conftest import PASSWORD, ROOT, csrf_of, login, op, open_app, session_csrf, signed_in

from opsdesk.container import Container
from opsdesk.core import vpn_providers
from opsdesk.core.errors import CoreError
from opsdesk.core.links import exit_address
from opsdesk.errors import HelperError
from opsdesk.logging_setup import configure_logging, resolve_level
from opsdesk.services import canonical
from opsdesk.services.auth import (
    AccountStore,
    RateLimiter,
    new_recovery_codes,
    recovery_hash,
    totp_code,
    totp_match,
)
from opsdesk.services.cache import _cache

JSON = {"Accept": "application/json"}
CANON = "https://homeserver.int.demo.example:8090"


# ------------------------------------------------------------------ 1. Pure helpers & SQLite lifecycle


# ------------------------------------------------ 2. Auth gates, CSRF, headers, modes, first-run & canonical
def _public_vpn(app_mod):
    """The account is kept sealed, a lost connection is made again, and a refused account is left alone."""
    conf = "[Interface]\nPrivateKey = %s\nAddress = fd00::2/128, 10.64.1.2/32\nDNS = 10.64.0.1\nPostUp = id\n"
    peer = "[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0,::/0\nEndpoint = vpn.example.test:51820\n"
    private, public = vpn_providers.new_key()
    text = conf % private + peer % public
    got = vpn_providers.read_file(text)
    assert got == {"key": private, "psk": "", "pub": public, "address": "10.64.1.2", "ask": "10.64.0.1",
                   "host": "vpn.example.test", "port": "51820"}  # fmt: skip
    for bad in (conf % private, text + peer % public, text.replace("0.0.0.0/0", "10.0.0.0/8"), "x" * 9000):
        with pytest.raises(CoreError, match="not a WireGuard file"):
            vpn_providers.read_file(bad)

    sent: list[tuple[str, dict]] = []
    status: dict = {"nodes": []}

    def helper(command, *args, input=None):
        if command == "provider-set":
            sent.append((args[0], json.loads(input)))
            status["nodes"] = [{"name": args[0], "provider": "pia", "lost": 0}]
        return status

    state = Path(app_mod.container.config.state)
    c = types.SimpleNamespace(
        config=types.SimpleNamespace(state=str(state), backend="helper", path=lambda n: str(state / n)),
        helper_client=types.SimpleNamespace(json=helper),
        status=types.SimpleNamespace(snapshot=lambda: {"clients": [{"name": "phone"}]}),
    )
    logged: list = []
    ctx = types.SimpleNamespace(
        container=c, drop_state=lambda *a: None, log_action=lambda *a, **k: logged.append((a, k))
    )
    tries: list[str] = []

    def connect(user, password, place, pub):
        tries.append(password)
        if password == "changed":
            raise vpn_providers.pia.PiaError("refused", True)
        return {
            "pub": pub,
            "endpoint": "203.0.113.9:1",
            "address": "10.1.1.1",
            "ask": "10.0.0.1",
            "place": "UK A",
        }

    add = vpn_providers.ProviderAddInput(kind="pia", place="uk", username="p1", password="s3cret-word")
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(vpn_providers.pia, "connect", connect)
        assert vpn_providers.provider_add(cast("Any", ctx), add).name == "PIA-UK-A"
        file = state / "vpn-providers.json"
        assert "s3cret-word" not in file.read_text() + repr(logged) and file.stat().st_mode & 0o777 == 0o600
        assert vpn_providers.renew_lost(cast("Any", c), 1000) == [], "it answers"
        status["nodes"][0]["lost"] = 500
        assert vpn_providers.renew_lost(cast("Any", c), 1000) == ["PIA-UK-A"] and len(sent) == 2
        assert sent[0][1]["key"] != sent[1][1]["key"], "a new key each time"
        status["nodes"][0]["lost"] = 500
        assert vpn_providers.renew_lost(cast("Any", c), 1060) == [], "not again within five minutes"
        mp.setattr(vpn_providers, "_account", lambda *a: ("p1", "changed"))
        for now in (2000, 3000):
            assert vpn_providers.renew_lost(cast("Any", c), now) == []
        assert tries.count("changed") == 1 and vpn_providers.notes(cast("Any", c)) == {"PIA-UK-A": "refused"}
        vpn_providers.provider_remove(cast("Any", ctx), vpn_providers.ProviderRemoveInput("PIA-UK-A"))
        assert json.loads(file.read_text()) == {"links": {}}, "the account goes with the last one"


def test_route_auth_csrf_headers_first_run_and_canonical(
    app_mod, authed, fake, tmp_path, monkeypatch, caplog
):
    from opsdesk.web.blueprints.auth import PUBLIC_ENDPOINTS

    anon = app_mod.app.test_client()
    # Every non-public route requires login
    tok = csrf_of(anon.get("/login"))
    checked = 0
    for rule in app_mod.app.url_map.iter_rules():
        if rule.endpoint in PUBLIC_ENDPOINTS:
            continue
        url = rule.build({a: "1" for a in rule.arguments}, append_unknown=False)[1]
        for method in sorted({"GET", "POST"} & set(rule.methods or ())):
            r = anon.open(url, method=method, data={"csrf": tok} if method == "POST" else None)
            where = f"{method} {url}"
            if url.startswith("/api/"):
                assert r.status_code == 401 and r.get_json() == {"error": "login required"}, where
            else:
                assert r.status_code == 302 and r.headers["Location"].endswith("/login"), where
            checked += 1
    assert checked > 10
    # Every POST requires CSRF before helper runs
    fake.calls.clear()
    exempt = ("enrol.enrol_report", "enrol.join_peer", "enrol.pc_join", "actions.action_page")
    post_checked = 0
    for rule in app_mod.app.url_map.iter_rules():
        if "POST" not in (rule.methods or ()) or rule.endpoint in exempt:
            continue
        url = rule.build({a: "1" for a in rule.arguments}, append_unknown=False)[1]
        for headers in ({}, {**JSON, "X-CSRF-Token": "wrong"}):
            assert authed.post(url, data={"csrf": "wrong"}, headers=headers).status_code == 400, url
            post_checked += 1
    assert post_checked > 8 and fake.calls == []
    assert authed.post("/logout", data={"csrf": "é€"}).status_code == 400
    assert authed.post("/logout", data={}, headers={"X-CSRF-Token": "é€"}).status_code == 400
    # A sign-in screen left open longer than its cookie gets a new token, in the page and in the app
    late = app_mod.app.test_client()
    page = late.post("/login", data={"csrf": tok, "username": "admin", "password": PASSWORD})
    assert page.status_code == 400 and "open for too long" in page.get_data(as_text=True) and csrf_of(page)
    late = app_mod.app.test_client()
    told = late.post("/login", headers={"Accept": "application/json", "X-CSRF-Token": tok}).get_json()
    assert told["stale"] and not told["ok"]
    again = {"csrf": told["csrf"], "username": "admin", "password": PASSWORD}
    assert late.post("/login", data=again).status_code == 302
    assert (
        authed.open(
            "/api/v1/ops/security.end_all_sessions",
            method="HEAD",
        ).status_code
        == 405
    )

    # The interface answers with and without a trailing slash; / redirects there. A computer gets the
    # Windows app's screens, a phone its own layout, and no cache mixes the two up.
    static = tmp_path / "static"
    (static / "app" / "desk").mkdir(parents=True)
    (static / "app" / "index.html").write_text("<html>phone")
    (static / "app" / "desk" / "site.html").write_text("<html>computer")
    with monkeypatch.context() as built:
        built.setattr(app_mod.app, "static_folder", str(static))
        agents = {"Windows NT 10.0": b"computer", "Android 16; Mobile": b"phone", "iPhone": b"phone"}
        for agent, kind in agents.items():
            r = authed.get("/app/apps", headers={"User-Agent": agent})
            assert kind in r.data and "User-Agent" in r.headers["Vary"], agent
    assert authed.get("/app").status_code == 200 and authed.get("/app/").status_code == 200
    home = authed.get("/", follow_redirects=False)
    assert home.status_code == 302 and home.headers["Location"] in ("/app", "/app/")

    # "Web interface" switched off: of all routes the hook takes away the /app pages only.
    from opsdesk.web.blueprints.auth import web_interface_switch

    marker = pathlib.Path(app_mod.container.config.path("web-interface-off"))
    for off in (False, True):
        if off:
            marker.touch()
        left_out = set()
        for rule in app_mod.app.url_map.iter_rules():
            url = rule.build({a: "1" for a in rule.arguments}, append_unknown=False)[1]
            method = "GET" if "GET" in (rule.methods or ()) else "POST"
            with app_mod.app.test_request_context(url, method=method):
                if web_interface_switch() is not None:
                    left_out.add(rule.endpoint)
        assert left_out == ({"webapp.app_page"} if off else set())
    for url in ("/app", "/app/", "/app/settings"):
        r = authed.get(url)
        assert r.status_code == 403 and b"opsdesk-vpn-passwd --web-on" in r.data, url
        # The sign-in gate answers first, as before.
        assert anon.get(url).headers["Location"].endswith("/login"), url
    for url in ("/login", "/api/health", "/manifest.webmanifest"):
        assert anon.get(url).status_code == 200, url
    assert authed.get("/api/v1/session").status_code == 200
    assert anon.get("/api/v1/session").status_code == 401
    marker.unlink()

    # Security headers, cookie flags, public endpoints, CSP template check, static caching
    h = anon.get("/login").headers
    assert "default-src 'self'" in h["Content-Security-Policy"]
    assert "object-src 'none'" in h["Content-Security-Policy"]
    assert h["Strict-Transport-Security"].startswith("max-age=")
    assert "Strict-Transport-Security" not in anon.get("/login", base_url="https://203.0.113.5:8090").headers
    assert h["Cross-Origin-Opener-Policy"] == "same-origin"
    assert "camera=()" in h["Permissions-Policy"]
    assert h["X-Frame-Options"] == "DENY"
    assert app_mod.app.config["SESSION_COOKIE_SECURE"] is True

    r = anon.get("/manifest.webmanifest")
    assert r.status_code == 200 and r.mimetype == "application/manifest+json"
    assert r.get_json()["display"] == "standalone"
    html = anon.get("/login").get_data(as_text=True)
    # The Windows app knows OpsDesk by these words: without them it only shows its VPN page.
    probe = (pathlib.Path(__file__).parents[1] / "desktop/internal/desk/probe/probe.go").read_text()
    assert any(words in html for words in re.findall(r'strings\.Contains\(text, "([^"]+)"\)', probe))
    assert not re.search(r"\sstyle=|<script(?![^>]*\bsrc=)", html)
    assert "scheme.js" in html and 'name="theme-color"' in html
    m = re.search(r'href="(/static/site\.css\?v=[0-9]+-[0-9]+)"', html)
    assert m
    r = anon.get(m.group(1))
    assert r.headers["Cache-Control"] == "public, max-age=31536000, immutable"
    assert "Content-Security-Policy" in r.headers
    assert anon.get("/static/site.css").headers["Cache-Control"] == "no-store"
    assert authed.get("/api/v1/session").headers["Cache-Control"] == "no-store"

    # auth=none mode & server name override
    with open_app(
        tmp_path, "auth_none", env={"OPSDESK_VPN_AUTH": "none", "OPSDESK_VPN_SERVER_NAME": "homeserver"}
    ) as (
        am,
        _,
        c,
        _,
    ):
        assert am.app.jinja_env.globals["hostname"] == "homeserver"
        assert signed_in(c)
        assert c.get("/login").status_code == 302
        assert c.post("/api/v1/ops/clients.disable", json={"name": "phone"}).status_code == 400  # CSRF

    # First-run setup flow
    with open_app(tmp_path, "first_run", with_admin=False) as (_, _, c, _):
        state = tmp_path / "first_run"
        (state / "setup-token").write_text("tok-123456\n")
        r = c.get("/app")
        assert r.status_code == 302 and r.headers["Location"].endswith("/setup")
        assert not signed_in(c)
        page = c.get("/setup").get_data(as_text=True)
        assert "link printed by the setup command" in page and 'name="password"' not in page
        csrf = csrf_of(c.get("/setup?token=tok-123456"))
        bad_tok = c.post(
            "/setup",
            data={
                "csrf": csrf,
                "token": "guess",
                "username": "me",
                "password": "x" * 12,
                "confirm": "x" * 12,
            },
        )
        assert bad_tok.status_code == 403 and not (state / "admin.json").exists()
        page_resp = c.get("/setup?token=tok-123456")
        assert 'name="password"' in page_resp.get_data(as_text=True)
        csrf = csrf_of(page_resp)
        mismatch = c.post(
            "/setup",
            data={
                "csrf": csrf,
                "token": "tok-123456",
                "username": "me",
                "password": "a" * 12,
                "confirm": "b" * 12,
            },
        )
        assert mismatch.status_code == 400 and "match" in mismatch.get_data(as_text=True)
        ok = c.post(
            "/setup",
            data={
                "csrf": csrf,
                "token": "tok-123456",
                "username": "me",
                "password": "correct horse",
                "confirm": "correct horse",
            },
        )
        assert ok.status_code == 302 and ok.headers["Location"].endswith("/")
        assert AccountStore(str(state / "admin.json")).load()["user"] == "me"
        assert not (state / "setup-token").exists()
        assert signed_in(c)
        assert c.get("/setup").status_code == 302
        try:
            AccountStore(str(state / "admin.json")).create_account("other", "another password")
        except ValueError:
            pass
        else:
            raise AssertionError("first-run account creation must reject an existing account")

    # Canonical address rules, derived zone cert & redirects
    assert canonical.redirect_target("192.168.0.131:8090", "/clients", "x=1", CANON) == CANON + "/clients?x=1"
    assert canonical.redirect_target("[2001:db8::1]:8090", "/", "", CANON) == CANON + "/"
    assert canonical.redirect_target("192.168.0.131:8090", "/api/health", "", CANON) is None
    assert canonical.redirect_target("homeserver.int.demo.example:8090", "/clients", "", CANON) is None
    assert canonical.redirect_target("192.168.0.131:8090", "/clients", "", "") is None
    assert (
        canonical.redirect_target("192.168.0.131:8090", "/clients", "", "https://192.168.0.131:8090") is None
    )

    now = int(time.time())
    cert = {"present": True, "not_after_epoch": now + 86400, "sans": "DNS:*.int.demo.example"}
    zone = "int.demo.example"
    assert (
        canonical.default_canonical("homeserver", 8090, cert, now, resolver=lambda h: "10.77.0.1", zone=zone)
        == CANON
    )
    assert canonical.default_canonical("homeserver", 8090, cert, now, lambda h: "10.77.0.1") == ""
    other_zone = {**cert, "sans": "DNS:*.lab.example.org"}
    assert (
        canonical.default_canonical(
            "homeserver", 8090, other_zone, now, lambda h: "10.0.0.1", zone="lab.example.org"
        )
        == "https://homeserver.lab.example.org:8090"
    )
    assert canonical.default_canonical("homeserver", 8090, cert, now, lambda h: "", zone=zone) == ""
    assert (
        canonical.default_canonical(
            "homeserver", 8090, {"present": False}, now, lambda h: "1.2.3.4", zone=zone
        )
        == ""
    )
    assert (
        canonical.default_canonical(
            "homeserver", 8090, {**cert, "not_after_epoch": now - 1}, now, lambda h: "1.2.3.4", zone=zone
        )
        == ""
    )
    assert (
        canonical.default_canonical(
            "homeserver", 8090, {**cert, "sans": "DNS:example.com"}, now, lambda h: "1.2.3.4", zone=zone
        )
        == ""
    )

    def get_ip(c, path, host="192.168.0.131:8090", headers=None):
        return c.get(
            path,
            headers=headers,
            environ_overrides={"HTTP_HOST": host},
            base_url="https://%s" % host,
        )

    _cache.clear()
    assert get_ip(authed, "/api/health").status_code == 200
    assert (
        get_ip(
            authed,
            "/api/v1/ops/app.status",
            host="10.77.0.1:8090",
            headers={"Authorization": "Bearer bad-token"},
        ).status_code
        != 308
    )
    orig_cfg = app_mod.container.config
    try:
        app_mod.container.config = replace(orig_cfg, canonical_url=CANON)
        _cache.clear()
        r = get_ip(authed, "/clients?tab=all")
        assert r.status_code == 308 and r.headers["Location"] == CANON + "/clients?tab=all"
        assert get_ip(authed, "/api/health").status_code == 200
        assert (
            authed.get(
                "/api/health",
                environ_overrides={"HTTP_HOST": "homeserver.int.demo.example:8090"},
                base_url="https://homeserver.int.demo.example:8090",
            ).status_code
            == 200
        )

        app_mod.container.config = replace(orig_cfg, server_name="homeserver", canonical_url="")
        fake.cert_status = {
            **fake.cert_status,
            "present": True,
            "not_after_epoch": now + 86400,
            "sans": "DNS:*.int.demo.example",
        }
        with monkeypatch.context() as mp:
            mp.setattr(canonical, "_system_resolver", lambda h: "10.77.0.1")
            _cache.clear()
            r = get_ip(authed, "/server")
            assert r.status_code == 308 and r.headers["Location"] == CANON + "/server"
    finally:
        app_mod.container.config = orig_cfg
        _cache.clear()

    # Connected app tokens: explicit allowlist walk over every route and method, lifecycle,
    # filtered SSE stream closing after revoke, token+cookie isolation, gate refusal, secret hygiene.
    tok_raw, tok_row = app_mod.container.app_tokens.create("Tray Test", 90)
    assert tok_raw.startswith("odk_") and len(tok_raw) >= 40
    tok_hdr = {"Authorization": f"Bearer {tok_raw}"}
    anon = app_mod.app.test_client()

    # File permissions 0600 and raw token never stored on disk or in logs.
    tok_file = app_mod.container.config.path("app-tokens.json")
    assert (os.stat(tok_file).st_mode & 0o777) == 0o600
    with open(tok_file) as f:
        assert tok_raw not in f.read()

    # Walk every registered route with a valid token across all methods.
    for rule in app_mod.app.url_map.iter_rules():
        url = rule.rule
        url = (
            url.replace("<op_id>", "clients.get_config")
            .replace("<name>", "alice")
            .replace("<id>", "x")
            .replace("<vid>", "v-00000000")
            .replace("<ts>", "20260101T000000Z")
            .replace("<cid>", "demo")
            .replace("<bucket>", "b")
            .replace("<sid>", "s")
            .replace("<path:rest>", "x")
            .replace("<path:p>", "x")
        )
        if "<" in url:
            url = "/".join("x" if seg.startswith("<") else seg for seg in url.split("/"))
        for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
            if (method, rule.endpoint) == ("GET", "stream.api_stream"):
                continue  # verified separately below (streaming response)
            resp = anon.open(url, method=method, headers=tok_hdr)
            assert resp.status_code == 403, f"token reached {method} {rule.rule} ({resp.status_code})"
            assert "Set-Cookie" not in resp.headers

    # Allowlisted read op works, returns only filtered fields, and never sets a cookie.
    ok_st = anon.get("/api/v1/ops/app.status", headers=tok_hdr)
    assert ok_st.status_code == 200 and "Set-Cookie" not in ok_st.headers
    assert anon.get("/api/v1/ops/app.status?newest_app=true", headers=tok_hdr).get_json()["result"][
        "tray_error"
    ]
    res_body = ok_st.get_json()["result"]
    assert set(res_body) == {
        "version",
        "server_name",
        "health",
        "alerts",
        "devices",
        "exits",
        "missing",
        "me",
    }
    assert res_body["me"] == {"device": "", "exit": "", "choices": [], "can_set_exit": False, "scope": "look"}
    exit_raw, exit_row = app_mod.container.app_tokens.create("Phone Exit", 90, "exit", "phone")
    manage_raw, manage_row = app_mod.container.app_tokens.create("Phone Manage", 90, "manage", "phone")
    listed = {r["id"]: r for r in app_mod.container.app_tokens.listing()}
    assert listed[exit_row["id"]]["scope"] == "exit"
    assert listed[exit_row["id"]]["device"] == "phone"
    assert listed[manage_row["id"]]["scope"] == "manage"
    assert listed[manage_row["id"]]["device"] == "phone"
    exit_hdr = {"Authorization": f"Bearer {exit_raw}"}
    manage_hdr = {"Authorization": f"Bearer {manage_raw}"}
    assert (
        anon.post(
            "/api/v1/ops/app.set_exit",
            json={"exit": "", "device": "phone"},
            headers=tok_hdr,
        ).status_code
        == 403
    )
    assert (
        anon.post(
            "/api/v1/ops/app.set_exit",
            json={"exit": ""},
            headers=exit_hdr,
            environ_overrides={"REMOTE_ADDR": "10.8.0.3"},
        ).status_code
        == 403
    )
    app_mod.helper.links_status = {
        "nodes": [{"name": "gate", "exit": True, "lost": 0}],
        "exits": {},
        "fallback": [],
        "home": [],
        "lans": [],
        "own": [],
    }
    assert (
        anon.post(
            "/api/v1/ops/app.set_exit",
            json={"exit": "missing"},
            headers=exit_hdr,
            environ_overrides={"REMOTE_ADDR": "10.8.0.2"},
        ).status_code
        == 404
    )
    assert (
        anon.post(
            "/api/v1/ops/app.set_exit",
            json={"exit": ""},
            headers=exit_hdr,
            environ_overrides={"REMOTE_ADDR": "10.8.0.2"},
        ).status_code
        == 200
    )
    # The exit's public address is the one its own VPN connection comes from; a home address is not told.
    for endpoint, told in (("9.9.9.9:51000", "9.9.9.9"), ("192.168.1.5:51000", ""), ("", "")):
        seen = {"clients": [], "peers": [{"pubkey": "G", "endpoint": endpoint}]}
        st = types.SimpleNamespace(snapshot=lambda seen=seen: seen, find_client=lambda _n: {"pubkey": "G"})
        gate = cast("Container", types.SimpleNamespace(status=st))
        assert exit_address(gate, "gate") == told and exit_address(gate, "") == ""
    me_resp = anon.get(
        "/api/v1/ops/app.status",
        headers=exit_hdr,
        environ_overrides={"REMOTE_ADDR": "10.8.0.2"},
    )
    assert me_resp.status_code == 200
    assert me_resp.get_json()["result"]["me"]["scope"] == "exit"
    assert me_resp.get_json()["result"]["me"]["device"] == "phone"
    assert me_resp.get_json()["result"]["me"]["choices"] == ["gate"]
    assert me_resp.get_json()["result"]["me"]["can_set_exit"] is True

    _public_vpn(app_mod)

    # Central log: a look token cannot send, exit/manage can, and the token's device wins.
    log_body = {
        "app": "android",
        "device": "sent-other-device",
        "version": "3.7.1",
        "lines": [
            {
                "ref": "tok:1",
                "at": time.time(),
                "level": "error",
                "part": "vpn",
                "text": "tunnel broke on the phone",
            }
        ],
    }
    assert anon.post("/api/v1/ops/logs.send", json=log_body, headers=tok_hdr).status_code == 403
    assert anon.get("/api/v1/ops/logs.list", headers=exit_hdr).status_code == 403
    sent = anon.post("/api/v1/ops/logs.send", json=log_body, headers=exit_hdr)
    assert sent.status_code == 200 and sent.get_json()["result"] == {"accepted": 1, "repeated": 0}
    again = anon.post("/api/v1/ops/logs.send", json=log_body, headers=exit_hdr)
    assert again.status_code == 200 and again.get_json()["result"] == {"accepted": 0, "repeated": 1}
    from flask import g

    g.pop("app_token", None)  # the test's outer app context keeps `g` between requests
    list_resp = authed.get("/api/v1/ops/logs.list", query_string={"app": "android", "q": "tunnel broke"})
    assert list_resp.status_code == 200, list_resp.get_json()
    listed = list_resp.get_json()["result"]
    assert listed["total"] == 1 and listed["kept_days"] == 30
    assert listed["lines"][0]["device"] == "phone" and listed["lines"][0]["app"] == "android"

    for _ in range(9):
        r = anon.post(
            "/api/v1/ops/app.set_exit",
            json={"exit": ""},
            headers=exit_hdr,
            environ_overrides={"REMOTE_ADDR": "10.8.0.2"},
        )
        assert r.status_code == 200
    too_fast = anon.post(
        "/api/v1/ops/app.set_exit",
        json={"exit": ""},
        headers=exit_hdr,
        environ_overrides={"REMOTE_ADDR": "10.8.0.2"},
    )
    assert too_fast.status_code == 429
    app_mod.container.app_tokens._exit_changes.pop(exit_row["id"], None)
    assert (
        anon.get(
            "/api/v1/ops/app.status",
            headers=manage_hdr,
            environ_overrides={"REMOTE_ADDR": "10.8.0.2"},
        ).status_code
        == 401
    )
    # What cannot be read is named: an app must not take an empty list for good news.
    from opsdesk.core import app_status

    real = app_status.execute

    def alerts_fail(op_id, *a):
        if op_id == "attention.list":
            raise ValueError("secret detail")
        return real(op_id, *a)

    monkeypatch.setattr(app_status, "execute", alerts_fail)
    broken = app_status.build_app_status(app_mod.container)
    assert "alerts" in broken["missing"] and "secret detail" not in json.dumps(broken)
    monkeypatch.setattr(app_status, "execute", real)
    assert anon.post("/api/v1/ops/app.status", json={}, headers=tok_hdr).status_code == 403
    assert anon.get("/api/v1/ops/app_tokens.list", headers=tok_hdr).status_code == 403

    # Token + valid session cookie is judged by the token alone (no fallback to cookie).
    assert authed.get("/app", headers=tok_hdr).status_code == 403
    assert (
        authed.get(
            "/api/v1/ops/clients.list", headers={"Authorization": "Bearer odk_" + "x" * 44}
        ).status_code
        == 401
    )
    app_mod.container.limiter.reset("app:127.0.0.1")

    # Online gate never accepts app tokens.
    from opsdesk.helper_online import GATE_PATH
    from opsdesk.web.gate import create_gate

    gate_client = create_gate(app_mod.app).test_client()
    gate_resp = gate_client.get(
        GATE_PATH + "/check",
        headers={**tok_hdr, "X-Forwarded-Host": "app.example.com", "X-Forwarded-Method": "GET"},
    )
    assert gate_resp.status_code == 401

    # Filtered SSE stream emits `status` (never raw events) and closes after revoke.
    sse_resp = anon.get("/api/stream", headers=tok_hdr, buffered=False)
    assert sse_resp.status_code == 200 and sse_resp.mimetype == "text/event-stream"
    chunks = iter(sse_resp.response)
    first = b"".join([next(chunks), next(chunks)]).decode("utf-8", "replace")
    assert "event: status" in first and "event: rates" not in first and "event: alerts" not in first
    # An app keeps two streams, the newest; all apps together leave most of the server's threads free.
    from opsdesk.web.blueprints import stream as stream_bp

    more = [anon.get("/api/stream", headers=tok_hdr, buffered=False) for _ in range(3)]
    assert len(stream_bp._app_streams) == 2
    for r in more:
        r.close()
    assert not stream_bp._app_streams
    full = [stream_bp._open_app_stream("app%d" % n) for n in range(stream_bp.APP_STREAMS)]
    assert anon.get("/api/stream", headers=tok_hdr).status_code == 503
    for slot in full:
        assert slot
        stream_bp._close_app_stream(slot)
    sse_resp = anon.get("/api/stream", headers=tok_hdr, buffered=False)
    chunks = iter(sse_resp.response)
    next(chunks)
    # Revoke while open -> generator exits after the 5 s re-check.
    assert app_mod.container.app_tokens.revoke(tok_row["id"]) == "Tray Test"
    rest = b"".join(chunks).decode("utf-8", "replace")
    assert "event: rates" not in rest and "event: activity" not in rest
    sse_resp.close()

    # Unknown, revoked, and malformed tokens all give the exact same 401 response.
    bad_answers = [
        anon.get("/api/v1/ops/app.status", headers={"Authorization": f"Bearer {tok_raw}"}),
        anon.get("/api/v1/ops/app.status", headers={"Authorization": "Bearer odk_" + "z" * 44}),
        anon.get("/api/v1/ops/app.status", headers={"Authorization": "Bearer not-a-token"}),
    ]
    assert [r.status_code for r in bad_answers] == [401, 401, 401]
    assert len({r.get_json()["error"] for r in bad_answers}) == 1
    # Too many bad tokens stop the app, and never the owner's own sign-in from the same computer.
    for _ in range(3):
        last = anon.get("/api/v1/ops/app.status", headers={"Authorization": "Bearer not-a-token"})
    assert last.status_code == 429 and not app_mod.container.limiter.too_many("127.0.0.1")
    app_mod.container.limiter.reset("app:127.0.0.1")

    # Expired token returns the same 401.
    exp_raw, exp_row = app_mod.container.app_tokens.create("Expired App", 30)
    with open(tok_file) as f:
        rows = json.load(f)
    for r in rows:
        if r["id"] == exp_row["id"]:
            r["expires"] = int(time.time()) - 10
    with open(tok_file, "w") as f:
        json.dump(rows, f)
    exp_resp = anon.get("/api/v1/ops/app.status", headers={"Authorization": f"Bearer {exp_raw}"})
    assert exp_resp.status_code == 401 and exp_resp.get_json()["error"] == bad_answers[0].get_json()["error"]
    app_mod.container.limiter.reset("app:127.0.0.1")

    # Token must never appear in logs.
    log_path = app_mod.container.config.action_log
    if os.path.exists(log_path):
        with open(log_path) as f:
            log_text = f.read()
        assert tok_raw not in log_text and exp_raw not in log_text

    # The Windows PC agent API: only a manage token from its own PC's VPN address reaches it.
    c = app_mod.container
    real_totp_enabled = c.accounts.totp_enabled
    monkeypatch.setattr(c.accounts, "totp_enabled", lambda: True)
    mg_raw, mg_row = c.app_tokens.create("PC Agent", 90)
    nas_raw, nas_row = c.app_tokens.create("Other PC", 90)
    look_raw, _look_row = c.app_tokens.create("Look Only", 30)
    with open(tok_file) as f:
        rows = json.load(f)
    for row in rows:
        if row["id"] == mg_row["id"]:
            row["scope"], row["device"] = "manage", "phone"
        elif row["id"] == nas_row["id"]:
            row["scope"], row["device"] = "manage", "nas"
    with open(tok_file, "w") as f:
        json.dump(rows, f)
    mg_hdr = {"Authorization": f"Bearer {mg_raw}"}
    nas_hdr = {"Authorization": f"Bearer {nas_raw}"}
    look_hdr = {"Authorization": f"Bearer {look_raw}"}
    pc_env, other_env = {"REMOTE_ADDR": "10.8.0.2"}, {"REMOTE_ADDR": "10.8.0.3"}
    pc = app_mod.app.test_client()
    assert pc.get("/api/agent/stream", environ_overrides=pc_env).status_code == 401
    assert pc.get("/api/agent/stream", headers=look_hdr, environ_overrides=pc_env).status_code == 403
    wrong_ip = {"REMOTE_ADDR": "127.0.0.1"}
    assert pc.get("/api/agent/stream", headers=mg_hdr, environ_overrides=wrong_ip).status_code == 403
    stream = pc.get("/api/agent/stream", headers=mg_hdr, buffered=False, environ_overrides=pc_env)
    assert stream.status_code == 200 and stream.mimetype == "text/event-stream"
    chunks = iter(stream.response)
    pending: list[bytes] = []

    def next_line() -> bytes:
        while not pending:
            pending.extend(next(chunks).splitlines(keepends=True))
        return pending.pop(0)

    def next_event(name: str | None = None):
        ev, data = "", None
        while True:
            line = next_line().decode("utf-8")
            if line.startswith("event: "):
                ev = line[7:].strip()
            elif line.startswith("data: "):
                data = json.loads(line[6:])
                if name is None or ev == name:
                    return ev, data

    ev, hello = next_event("job")
    assert hello["op"] == "hello" and hello["input"] == {}
    assert type(hello["timeout"]) is int and hello["timeout"] > 0
    hello_body = {
        "ok": True,
        "result": {
            "computer": "OFFICE-PC", "edition": "Windows 11 Pro", "version": "10.0.26100",
            "app_version": "1.1.0", "user": "Reception", "is_admin": False, "restart_pending": False,
        },
    }  # fmt: skip
    r = pc.post(f"/api/agent/result/{hello['id']}", json=hello_body, headers=mg_hdr, environ_overrides=pc_env)
    assert r.status_code == 200
    # Replayed result id is refused.
    r = pc.post(f"/api/agent/result/{hello['id']}", json=hello_body, headers=mg_hdr, environ_overrides=pc_env)
    assert r.status_code == 409
    host = None
    deadline = time.monotonic() + 3
    pause = threading.Event()
    while host is None and time.monotonic() < deadline:
        pause.wait(0.01)
        host = c.patching.store.app_host_by_address("10.8.0.2")
    assert host is not None and host["kind"] == "windows" and host["transport"] == "app"
    # Another PC's token cannot answer this PC's job id.
    other_job = c.agents.start("phone", "files.list", {"path": "C:/"}, timeout=5)
    r = pc.post(f"/api/agent/result/{other_job.id}", json={"ok": True, "result": {}}, headers=nas_hdr,
                environ_overrides=other_env)  # fmt: skip
    assert r.status_code == 404
    c.agents.cancel(other_job, "done in test")
    # Wrong order, too big, result replay, and data server -> PC.
    job_w = c.agents.start(
        "phone", "files.write", {"path": "C:/x.txt"}, timeout=5, outgoing=io.BytesIO(b"abc")
    )
    assert pc.post(f"/api/agent/data/{job_w.id}?seq=1", data=b"x", headers=mg_hdr,
                   environ_overrides=pc_env).status_code == 409  # fmt: skip
    assert pc.post(f"/api/agent/data/{job_w.id}?seq=0", data=b"x" * (1024 * 1024 + 1),
                   headers=mg_hdr, environ_overrides=pc_env).status_code == 413  # fmt: skip
    assert pc.post(f"/api/agent/data/{job_w.id}?seq=0", data=b"abc", headers=mg_hdr,
                   environ_overrides=pc_env).status_code == 200  # fmt: skip
    payload_ok = {"ok": True, "result": {"size": 3}}
    assert pc.post(f"/api/agent/result/{job_w.id}", json=payload_ok, headers=mg_hdr,
                   environ_overrides=pc_env).status_code == 200  # fmt: skip
    assert pc.post(f"/api/agent/result/{job_w.id}", json=payload_ok, headers=mg_hdr,
                   environ_overrides=pc_env).status_code == 409  # fmt: skip
    job_g = c.agents.start(
        "phone", "files.write", {"path": "C:/y.txt"}, timeout=5, outgoing=io.BytesIO(b"hello")
    )
    got = pc.get(f"/api/agent/data/{job_g.id}?seq=0", headers=mg_hdr, environ_overrides=pc_env)
    assert got.status_code == 200 and got.data == b"hello"
    assert pc.get(f"/api/agent/data/{job_g.id}?seq=1", headers=mg_hdr,
                  environ_overrides=pc_env).status_code == 204  # fmt: skip
    assert pc.post(f"/api/agent/result/{job_g.id}", json={"ok": True, "result": {}}, headers=mg_hdr,
                   environ_overrides=pc_env).status_code == 200  # fmt: skip
    # Good metrics are stored like Linux ones and drive machines.host_view / charts / history.
    good = {
        "schema": 1, "ts": int(time.time()),
        "host": {"name": "OFFICE-PC", "os": "Windows 11 Pro", "vcpus": 8,
                 "ram_total": 16_000_000_000, "uptime": 3600},
        "cpu": 22.5, "mem": {"used": 4_000_000_000, "total": 16_000_000_000, "pct": 25.0},
        "disk": {"root": {"mount": "C:\\", "device": "C:", "total": 1000, "used": 250,
                          "free": 750, "pct": 25.0}},
        "processes": [{"name": "explorer", "cpu": 1.5, "mem": 1000}],
        "network": {"rx_bytes": 10, "tx_bytes": 5},
        "temperature": [{"name": "CPU", "celsius": 44.0}],
        "vpn": {"dns": True, "kill": False},
    }  # fmt: skip
    r = pc.post("/api/agent/metrics", json=good, headers=mg_hdr, environ_overrides=pc_env)
    assert r.status_code == 200
    from flask import g

    g.pop("app_token", None)  # the test's outer app context keeps `g` between requests
    latest = c.monitoring.store.latest(host["id"])
    assert latest and latest["ok"] and latest["payload"]["cpu"] == 22.5
    assert latest["payload"]["network"] == [{"name": "Total", "rx": 10, "tx": 5}]
    assert latest["payload"]["vpn"] == {"dns": True, "kill": False}
    hv = authed.get("/api/v1/ops/machines.host?host_id=" + host["id"]).get_json()["result"]
    assert hv["payload"]["cpu"] == 22.5 and hv["chart"]["has_data"] and hv["tiles"]
    # One bad or unknown part is left out and logged once; the rest of the sample is kept.
    caplog.set_level(logging.WARNING, logger="opsdesk.agents")
    caplog.clear()
    mixed = {
        "cpu": 12.5,
        "network": {"rx_bytes": 7, "tx_bytes": 8},
        "bogus": 1,
        "vpn": {"dns": "yes"},
        "processes": [{"name": "ok", "cpu": 1, "mem": 2}, {"name": "bad", "cpu": "x", "mem": 2}],
    }
    r = pc.post("/api/agent/metrics", json=mixed, headers=mg_hdr, environ_overrides=pc_env)
    assert r.status_code == 200
    g.pop("app_token", None)
    latest = c.monitoring.store.latest(host["id"])
    assert latest["payload"]["cpu"] == 12.5
    assert latest["payload"]["network"] == [{"name": "Total", "rx": 7, "tx": 8}]
    assert latest["payload"]["processes"] == [{"name": "ok", "cpu": 1.0, "mem": 2}]
    assert "bogus" not in latest["payload"] and "vpn" not in latest["payload"]
    dropped = [m for m in caplog.messages if "left out" in m]
    assert len(dropped) == 3 and sum("field bogus" in m for m in dropped) == 1
    # Bad metrics are refused field by field.
    good_txt = json.dumps(good)
    assert len(good_txt) < 128 * 1024
    bad_metrics = [
        {}, {"cpu": 150}, {"cpu": "fast"}, {"host": {"name": "x" * 200}},
        {"mem": {"used": 10, "total": 5, "pct": 50}},
        {"disk": {"root": {"mount": "C:", "total": 10, "used": 10, "free": 0, "pct": 100, "x": 1}}},
        {"processes": [{"name": "x", "cpu": "high", "mem": 1}]},
        {"processes": [{"name": "x", "cpu": 1, "mem": 1, "extra": 1}]},
        {"network": "nope"}, {"temperature": [{"name": "CPU", "celsius": 999}]},
        {"schema": 2}, {"unknown": 1},
    ]  # fmt: skip
    for bad in bad_metrics:
        r = pc.post("/api/agent/metrics", json=bad, headers=mg_hdr, environ_overrides=pc_env)
        assert r.status_code == 400, bad
    # A look token cannot post metrics either.
    assert pc.post("/api/agent/metrics", json=good, headers=look_hdr,
                   environ_overrides=pc_env).status_code == 403  # fmt: skip
    # The updates part a PC sends is validated, cut to its limits and stored beside the PC.
    up: dict[str, Any] = {
        "checked": int(time.time()), "ok": True, "edition": "Windows 11 Pro", "build": "24H2",
        "restart": True, "waiting": [{"id": "1", "title": "A" * 300 + "\x00", "kb": "KB1",
                                      "kind": "security", "size": 10, "restart": True,
                                      "downloaded": True, "since": int(time.time())}],
        "recent": [{"title": "r", "kb": "KB0", "at": int(time.time()), "ok": True, "code": "0"}] * 60,
        "app": "1.1.0",
    }  # fmt: skip
    # Hostile text, install progress and the missing-service flag are bounded too; a Windows run's
    # history row follows the PC's progress and result.
    now = int(time.time())
    run_id = c.patching.store.record_run(
        host["id"],
        "os",
        "security",
        "running",
        summary="Installing 1 Windows update",
        actor="admin",
        finished=False,
        now=now - 10,
        checks={"windows": True, "ids": ["1"], "total": 1},
    )
    up["waiting"].append(
        {
            "id": "2",
            "title": "<script>alert(1)</script>\x1b[31m" + "B" * 300,
            "kb": "KB2",
            "kind": "driver",
            "size": 1,
            "restart": False,
            "downloaded": False,
            "since": now,
        }
    )
    up["can_install"] = False
    up["install"] = {
        "state": "downloading",
        "done": 1,
        "total": 2,
        "error": "bad\x00" * 100,
        "reboot": False,
        "started": now - 5,
        "finished": 0,
        "ids": ["1", "x" * 300],
    }
    r = pc.post("/api/agent/updates", json={"updates": up}, headers=mg_hdr, environ_overrides=pc_env)
    assert r.status_code == 200
    g.pop("app_token", None)
    saved = c.patching.store.pc_updates(host["id"])
    assert saved and len(saved["record"]["waiting"][0]["title"]) == 200
    assert "\x00" not in saved["record"]["waiting"][0]["title"] and len(saved["record"]["recent"]) == 50
    second = saved["record"]["waiting"][1]["title"]
    assert second.startswith("<script>") and len(second) == 200
    assert saved["record"]["can_install"] is False
    inst = saved["record"]["install"]
    assert inst["state"] == "downloading" and len(inst["error"]) == 200
    running = next(r for r in c.patching.store.runs(host["id"], 10) if r["id"] == run_id)
    assert running["result"] == "running" and "Downloading 1 of 2" in running["summary"]
    up["install"] = {
        "state": "done",
        "done": 1,
        "total": 1,
        "error": "",
        "reboot": True,
        "started": now - 10,
        "finished": now,
        "ids": ["1"],
    }
    r = pc.post("/api/agent/updates", json={"updates": up}, headers=mg_hdr, environ_overrides=pc_env)
    assert r.status_code == 200
    g.pop("app_token", None)
    done_run = next(r for r in c.patching.store.runs(host["id"], 5) if r["id"] == run_id)
    assert done_run["result"] == "ok" and done_run["duration_secs"] >= 9
    assert "Installed 1 Windows update" in done_run["summary"] and done_run["actor"] == "admin"
    fleet = authed.get("/api/v1/ops/patching.runs_fleet?limit=100").get_json()["result"]["runs"]
    assert any(
        r["host_id"] == host["id"] and r["action"] == "security" and r["result"] == "ok" for r in fleet
    )
    # The same rule as the other PC management actions: two-factor sign-in must be on.
    monkeypatch.setattr(c.accounts, "totp_enabled", lambda: False)
    r = authed.post(
        "/api/v1/ops/agent.updates_install",
        json={"host_id": host["id"], "mode": "security"},
        headers={"X-CSRF-Token": authed.csrf},
    )
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "two_factor_required"
    r = authed.post(
        "/api/v1/ops/agent.updates_check", json={"host_id": host["id"]}, headers={"X-CSRF-Token": authed.csrf}
    )
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "two_factor_required"
    for op_name, body in (
        ("agent.restart", {"host_id": host["id"], "confirm": host["name"]}),
        ("agent.shutdown", {"host_id": host["id"], "confirm": host["name"]}),
        ("agent.cancel_power", {"host_id": host["id"]}),
        ("agent.lock", {"host_id": host["id"]}),
        ("files.list", {"kind": "app", "cid": host["name"], "path": ""}),
    ):
        r = authed.post("/api/v1/ops/" + op_name, json=body, headers={"X-CSRF-Token": authed.csrf})
        assert r.status_code == 403 and r.get_json()["error"]["code"] == "two_factor_required", op_name
    monkeypatch.setattr(c.accounts, "totp_enabled", lambda: True)
    assert pc.post("/api/agent/updates", json=up, headers=look_hdr,
                   environ_overrides=pc_env).status_code == 403  # fmt: skip
    g.pop("app_token", None)
    # Four jobs include terminals, on both sides; a bad timeout is refused.
    from opsdesk.services.agents import AgentError

    held = [c.agents.start("phone", "files.list", {"path": "C:/"}, timeout=5) for _ in range(3)]
    held.append(
        c.agents.start("phone", "term.open", {"cols": 80, "rows": 24}, timeout=8 * 3600, terminal=True)
    )
    try:
        c.agents.start("phone", "files.list", {"path": "C:/"}, timeout=5)
        raise AssertionError("a fifth job was accepted")
    except AgentError as e:
        assert e.code == "too_many" and "busy" in e.message
    try:
        c.agents.start("phone", "files.list", {"path": "C:/"}, timeout=5.5)
        raise AssertionError("a fractional timeout was accepted")
    except AgentError as e:
        assert e.code == "invalid_input"
    for job in held:
        c.agents.cancel(job, "done in test")
    # A new stream replaces the old one; its waiting job fails and nothing is sent twice.
    cut_job = c.agents.start("phone", "files.list", {"path": "C:/"}, timeout=5)
    stream2 = pc.get("/api/agent/stream", headers=mg_hdr, buffered=False, environ_overrides=pc_env)
    assert stream2.status_code == 200
    deadline = time.monotonic() + 2
    while not cut_job.done.is_set() and time.monotonic() < deadline:
        pause.wait(0.01)
    assert cut_job.state == "failed" and "connected again" in cut_job.error
    stream2.close()
    stream.close()
    deadline = time.monotonic() + 2
    while c.agents.reachable("phone") and time.monotonic() < deadline:
        pause.wait(0.01)
    assert not c.agents.reachable("phone")
    latest = c.monitoring.store.latest(host["id"])
    assert latest and not latest["ok"] and latest["error"] == "not connected"
    devs = authed.get("/api/v1/ops/devices.list").get_json()["result"]["devices"]
    phone = next(d for d in devs if d["id"] == "phone")
    assert phone["state"]["key"] == "not_connected"
    assert not any(st.get("active") for st in c.monitoring.store.alert_state(host["id"]).values())
    monkeypatch.setattr(c.accounts, "totp_enabled", real_totp_enabled)

    # Changing the admin password with default revoke_apps=True revokes all connected apps.
    _, keep_row = app_mod.container.app_tokens.create("Revoke Me", 30)
    assert app_mod.container.app_tokens.listing()
    assert (
        op(
            authed,
            "security.change_password",
            current_password=PASSWORD,
            new_password="NewAdminPassword!9",
            confirm_password="NewAdminPassword!9",
        )["revoked_apps"]
        >= 1
    )
    assert app_mod.container.app_tokens.listing() == []
    app_mod.accounts.set_password(app_mod.accounts.load()["user"], PASSWORD)
    assert keep_row["id"]


# ------------------------------------------------------------------ 3. Sign-in, sessions, lockout & TOTP 2FA
def _now_code(app_mod, offset=0):
    secret = app_mod.accounts.load()["totp"]["secret"]
    return totp_code(secret, int(time.time() // 30) + offset)


def test_reverse_proxy(tmp_path):
    """The headers of a named proxy count; the same headers from anyone else do not."""
    from flask import request

    def seen(env, sender, **headers):
        with open_app(tmp_path, "proxy", env=env) as (am, _, _, _):
            # In place of a page it has: the app has answered requests, so takes no new ones.
            am.app.view_functions["health.api_health"] = lambda: [request.remote_addr, request.host]
            am.app.before_request_funcs = {}  # no sign-in: only the address matters here
            got = am.app.test_client().get(
                "/api/health", headers=headers, environ_overrides={"REMOTE_ADDR": sender}
            )
            return tuple(got.get_json())

    env = {"OPSDESK_TRUSTED_PROXY": "192.168.1.5, 10.1.0.0/24 nonsense"}
    says = {"X-Forwarded-For": "10.8.0.2, 203.0.113.9", "X-Forwarded-Host": "opsdesk.example.org"}
    assert seen(env, "192.168.1.5", **says) == ("203.0.113.9", "opsdesk.example.org")
    # Two proxies in a row; what a visitor wrote before them is not believed
    two = {"X-Forwarded-For": "10.8.0.2, 203.0.113.9, 10.1.0.7"}
    assert seen(env, "192.168.1.5", **two)[0] == "203.0.113.9"
    junk = {"X-Forwarded-For": "junk", "X-Forwarded-Host": "a b"}
    assert seen(env, "192.168.1.5", **junk) == ("192.168.1.5", "localhost")
    assert seen(env, "203.0.113.50", **says) == ("203.0.113.50", "localhost")
    assert seen({"OPSDESK_TRUSTED_PROXY": ""}, "192.168.1.5", **says) == ("192.168.1.5", "localhost")


def _enrol_2fa(app_mod, c):
    assert login(c).status_code == 302
    assert op(c, "security.start_2fa", password=PASSWORD)
    secret = app_mod.accounts.pending_totp(time.time())
    codes = op(c, "security.confirm_2fa", code=totp_code(secret, int(time.time() // 30)))["codes"]
    assert len(codes) == 8
    return codes


def _login_pw_only(c):
    r = login(c)
    assert r.status_code == 302 and r.headers["Location"].endswith("/login/2fa")
    return csrf_of(c.get("/login/2fa"))


def test_signin_sessions_lockout_and_2fa_lifecycle(tmp_path, capsys):
    # Pure TOTP RFC 6238 vectors, window/single-use, recovery code uniqueness, limiter backoff
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert totp_code(secret, 59 // 30) == "287082"
    assert totp_code(secret, 1111111109 // 30) == "081804"
    now = 1_000_000.0
    step = int(now // 30)
    assert totp_match(secret, totp_code(secret, step), now) == step
    assert totp_match(secret, totp_code(secret, step - 1), now) == step - 1
    assert totp_match(secret, totp_code(secret, step + 1), now) == step + 1
    assert totp_match(secret, totp_code(secret, step + 2), now) is None
    assert totp_match(secret, totp_code(secret, step - 2), now) is None
    assert totp_match(secret, totp_code(secret, step), now, after_step=step) is None
    assert totp_match(secret, "12345", now) is None and totp_match(secret, "abcdef", now) is None
    a, b = new_recovery_codes(), new_recovery_codes()
    assert len(set(a)) == 8 and not set(a) & set(b)

    # Password auth, cookie flags, timing-safe dummy argon2, sessions, sign-out everywhere, lockout
    with open_app(tmp_path, "pw") as (am, _, c, _):
        assert not signed_in(c)
        assert login(c, password="nope").status_code == 401
        assert login(c, user="root").status_code == 401
        assert login(c).status_code == 302
        cookie = c.get_cookie("opsdeskvpn")
        assert cookie and cookie.secure and cookie.http_only and cookie.same_site == "Lax"
        assert signed_in(c)

        # Second browser listed; logout ends only that session; end-all signs out both
        ua = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"
        other = am.app.test_client()
        other.post(
            "/login",
            data={"csrf": csrf_of(other.get("/login")), "username": "admin", "password": PASSWORD},
            headers={"User-Agent": ua},
            environ_overrides={"REMOTE_ADDR": "192.0.2.7"},
        )
        sec_html = json.dumps(op(c, "security.view"))
        assert "Firefox on Linux" in sec_html and "192.0.2.7" in sec_html
        stored = pathlib.Path(am.config.path("sessions.json")).read_text()
        with c.session_transaction() as s:
            assert s["sid"] not in stored

        c.post("/logout", data={"csrf": session_csrf(c)})
        assert not signed_in(c) and signed_in(other)
        assert login(c).status_code == 302
        op(c, "security.end_all_sessions")
        assert not signed_in(c) and not signed_in(other)

        # Missing session entry or password change signs user out
        assert login(c).status_code == 302
        am.auth.sessions.end_all()
        assert not signed_in(c)
        assert login(c).status_code == 302
        fast = argon2.PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
        (tmp_path / "pw" / "admin.json").write_text(
            json.dumps({"user": "admin", "hash": fast.hash("other pw!!")})
        )
        assert not signed_in(c)

    # Argon2 timing protection & rate limiter pruning / exponential backoff
    with open_app(tmp_path, "timing") as (am, _, c, _):
        seen = []

        class Spy:
            def __init__(self, inner):
                self.inner = inner

            def verify(self, h, p):
                seen.append(h)
                return self.inner.verify(h, p)

            def hash(self, p):
                return self.inner.hash(p)

        am.patch(am.accounts, "hasher", Spy(am.accounts.hasher))
        admin_hash = am.accounts.load()["hash"]
        login(c, user="root", password="x")
        assert seen == [admin_hash]
        (tmp_path / "timing" / "admin.json").unlink()
        login(c, user="admin", password="x")
        assert seen[-1] == am.auth._dummy_hash

        t = {"now": 10_000.0}
        am.patch(time, "time", lambda: t["now"])
        am.limiter.fails.clear()
        am.limiter.fails["198.51.100.1"] = [t["now"] - am.limiter.window - 1]
        am.limiter.fails["198.51.100.2"] = [t["now"] - 1]
        assert am.limiter.too_many("198.51.100.3") is False
        assert set(am.limiter.fails) == {"198.51.100.2"}

        lim = RateLimiter(am.clock, 3, 300)
        for _ in range(3):
            lim.record_fail("ip")
        assert lim.retry_after("ip") == 300 and lim.too_many("ip")
        t["now"] += 301
        assert not lim.too_many("ip")
        for _ in range(3):
            lim.record_fail("ip")
        assert lim.retry_after("ip") == 600
        lim.reset("ip")
        assert not lim.too_many("ip")

    # Lockout window expiry on login
    with open_app(tmp_path, "lockout") as (am, _, c, _):
        for _ in range(am.limiter.max_fails):
            assert login(c, password="bad").status_code == 401
        assert login(c).status_code == 429
        real = time.time
        am.patch(time, "time", lambda: real() + 301)
        assert login(c).status_code == 302

    # Full 2FA enrolment, replay, wrong code, recovery codes, regeneration, password gates, file perms & log
    # hygiene
    with open_app(tmp_path, "totp1") as (am, _, c, _):
        assert c.get("/login/2fa").status_code == 302
        tok0 = csrf_of(c.get("/login"))
        r0 = c.post("/login/2fa", data={"csrf": tok0, "code": "123456"})
        assert r0.status_code == 302 and r0.headers["Location"].endswith("/login")

        assert login(c).status_code == 302
        op(c, "security.start_2fa", 403, password="nope")
        assert am.accounts.pending_totp(time.time()) is None
        op(c, "security.start_2fa", password=PASSWORD)
        op(c, "security.confirm_2fa", 400, code="000000")
        assert not am.accounts.totp_enabled()
        c.post("/logout", data={"csrf": session_csrf(c)})

        codes = _enrol_2fa(am, c)
        assert os.stat(am.config.admin_file).st_mode & 0o777 == 0o600
        assert os.stat(am.config.path("sessions.json")).st_mode & 0o777 == 0o600
        admin = am.accounts.load()
        assert all(code not in json.dumps(admin) for code in codes)
        assert admin["totp"]["recovery"] == [recovery_hash(code) for code in codes]
        totp_secret = admin["totp"]["secret"]

        # Regenerate recovery codes replaces old ones
        new_codes = op(c, "security.new_recovery_codes", password=PASSWORD, code=codes[1])["codes"]
        assert len(new_codes) == 8 and not set(new_codes) & set(codes)
        assert am.accounts.check_second_factor(codes[0], time.time()) is None

        # Logout -> password only does not sign in; wrong code & burned code refused; next step accepted &
        # cannot replay
        c.post("/logout", data={"csrf": session_csrf(c)})
        c.get("/app/terminal?host=h1")  # the page asked for is where the sign-in ends
        tok = _login_pw_only(c)
        assert not signed_in(c)
        wrong = "000000" if _now_code(am) != "000000" else "111111"
        r = c.post("/login/2fa", data={"csrf": tok, "code": wrong})
        assert r.status_code == 401 and b"not right" in r.data
        # The code used last, by its step: "the code of now" may be a new one by this time.
        burned = totp_code(totp_secret, am.accounts.load()["totp"]["last_step"])
        assert c.post("/login/2fa", data={"csrf": tok, "code": burned}).status_code == 401
        nxt = _now_code(am, 1)
        r = c.post("/login/2fa", data={"csrf": tok, "code": nxt})
        assert r.status_code == 302 and r.headers["Location"] == "/app/terminal?host=h1"
        assert signed_in(c)
        c.post("/logout", data={"csrf": session_csrf(c)})
        tok = _login_pw_only(c)
        assert c.post("/login/2fa", data={"csrf": tok, "code": nxt}).status_code == 401
        assert c.post("/login/2fa", data={"csrf": tok, "code": _now_code(am, 0)}).status_code == 401

        # Recovery code works once (case-insensitive)
        assert c.post("/login/2fa", data={"csrf": tok, "code": new_codes[0].upper()}).status_code == 302
        assert am.accounts.recovery_left() == 7
        c.post("/logout", data={"csrf": session_csrf(c)})
        tok = _login_pw_only(c)
        assert c.post("/login/2fa", data={"csrf": tok, "code": new_codes[0]}).status_code == 401
        assert c.post("/login/2fa", data={"csrf": tok, "code": new_codes[1]}).status_code == 302

        # Password reset keeps 2FA; disable needs password; secrets never reach log
        am.accounts.set_password("admin", PASSWORD)
        assert am.accounts.totp_enabled()
        log = (tmp_path / "totp1" / "actions.log").read_text()
        assert totp_secret not in log and totp_secret[:6] not in log and tok not in log
        assert not any(code in log or code[:4] in log for code in new_codes)
        assert "2fa_enable" in log

        assert login(c).status_code == 302
        tok2 = csrf_of(c.get("/login/2fa"))
        assert c.post("/login/2fa", data={"csrf": tok2, "code": new_codes[2]}).status_code == 302
        op(c, "security.disable_2fa", 403, password="nope")
        assert am.accounts.totp_enabled()
        op(c, "security.disable_2fa", 403, password=PASSWORD)
        op(c, "security.disable_2fa", password=PASSWORD, code=new_codes[3])
        assert not am.accounts.totp_enabled()

    # Pending login expiry, 2FA IP & account-wide rate limits, CLI --disable-2fa recovery
    with open_app(tmp_path, "totp_limits") as (am, _, c, _):
        from opsdesk.web.factory import set_password_cli

        _enrol_2fa(am, c)
        c.post("/logout", data={"csrf": session_csrf(c)})
        tok = _login_pw_only(c)
        real = time.time
        am.patch(time, "time", lambda: real() + 400)
        r = c.post("/login/2fa", data={"csrf": tok, "code": _now_code(am, 1)})
        assert r.status_code == 302 and r.headers["Location"].endswith("/login")
        am.patch(time, "time", real)

        tok = _login_pw_only(c)
        for _ in range(am.limiter.max_fails):
            assert c.post("/login/2fa", data={"csrf": tok, "code": "999999"}).status_code == 401
        r = c.post("/login/2fa", data={"csrf": tok, "code": _now_code(am, 1)})
        assert r.status_code == 429 and b"Try again in" in r.data

    with open_app(tmp_path, "totp_acct") as (am, _, c, _):
        from opsdesk.web.factory import set_password_cli

        _enrol_2fa(am, c)
        c.post("/logout", data={"csrf": session_csrf(c)})
        tok = _login_pw_only(c)
        for i in range(10):
            r = c.post(
                "/login/2fa",
                data={"csrf": tok, "code": "999999"},
                environ_overrides={"REMOTE_ADDR": "198.51.100.%d" % (i + 1)},
            )
            assert r.status_code == 401
        r = c.post(
            "/login/2fa",
            data={"csrf": tok, "code": _now_code(am, 1)},
            environ_overrides={"REMOTE_ADDR": "203.0.113.9"},
        )
        assert r.status_code == 429

        # CLI --disable-2fa turns off 2FA and signs everyone out
        set_password_cli(["--disable-2fa"], am.config)
        assert "turned off" in capsys.readouterr().out
        assert not am.accounts.totp_enabled()
        assert login(c).status_code == 302 and signed_in(c)
        set_password_cli(["--disable-2fa"], am.config)
        assert not signed_in(c)
        assert "--disable-2fa" in pathlib.Path("opsdesk-vpn-passwd").read_text()

    # The Windows app's screen asks the same routes for data: same rules, limits, answers and log
    want = {"Accept": "application/json"}
    with open_app(tmp_path, "app_setup", with_admin=False) as (am, _, c, _):
        pathlib.Path(am.config.path("setup-token")).write_text("s3tup-code")
        first = c.get("/login", headers=want).get_json()
        assert first["no_admin"] is True
        head = {**want, "X-CSRF-Token": first["csrf"]}
        new = {"username": "admin", "password": PASSWORD, "confirm": PASSWORD}
        r = c.post("/setup", data={**new, "token": "s3tup-code"}, headers=want)
        assert r.status_code == 400  # no CSRF token
        r = c.post("/setup", data={**new, "token": "guess"}, headers=head)
        assert r.status_code == 403 and r.get_json()["valid"] is False
        assert "s3tup" not in r.get_data(as_text=True)
        r = c.post("/setup", data={**new, "token": "s3tup-code", "confirm": "x"}, headers=head)
        assert r.status_code == 400 and r.get_json()["error"] == "The passwords don't match."
        # The device the installer made, known by its VPN address, needs no link; any other still does
        mark = pathlib.Path(am.config.path("first-device"))
        mark.write_text("10.9.0.2\n")
        assert first["setup_ready"] is False
        assert c.post("/setup", data=new, headers=head).status_code == 403
        mark.write_text("127.0.0.1\n")
        assert c.get("/login", headers=want).get_json()["setup_ready"] is True
        r = c.post("/setup", data=new, headers=head)
        assert r.get_json()["next"] == "/" and signed_in(c) and not mark.exists()
        assert c.post("/setup", data=new, headers={**want, "X-CSRF-Token": session_csrf(c)}).get_json() == {
            "ok": True,
            "next": "/login",
        }

    with open_app(tmp_path, "app_signin") as (am, _, c, _):
        _enrol_2fa(am, c)
        c.post("/logout", data={"csrf": session_csrf(c)})

        def send(path, **form):
            token = c.get("/login", headers=want).get_json()["csrf"] if path == "/login" else tok
            return c.post(path, data=form, headers={**want, "X-CSRF-Token": token})

        tok = ""
        wrong_name, wrong_password = send("/login", username="root"), send("/login", username="admin")
        for r in (wrong_name, wrong_password):
            body = r.get_json()
            assert r.status_code == 401 and body.pop("csrf")
            assert body == {
                "ok": False,
                "error": "Invalid username or password.",
                "no_admin": False,
                "setup_ready": False,
                "passkeys": False,
                "passkeys_at": "",
            }
        assert send("/login", username="admin", password=PASSWORD).get_json()["next"] == "/login/2fa"
        assert not signed_in(c)
        tok = c.get("/login/2fa", headers=want).get_json()["csrf"]
        assert send("/login/2fa", code="abc").get_json()["error"] == "That code is not right."
        assert send("/login/2fa", code=_now_code(am, 1)).get_json()["next"] == "/" and signed_in(c)
        c.post("/logout", data={"csrf": session_csrf(c)})
        assert c.get("/login/2fa", headers=want).get_json() == {"ok": True, "next": "/login"}

        # Failures from the app and the page count together
        for _ in range(am.limiter.max_fails - 2):
            assert login(c, password="bad").status_code == 401
        for _ in range(2):
            send("/login", username="admin", password="bad")
        r = send("/login", username="admin", password=PASSWORD)
        assert r.status_code == 429 and "Try again in" in r.get_json()["error"]
        assert login(c).status_code == 429


# ------------------------------------------------------------------ 4. Core VPN client & JSON routes
# ---------------------------------------------------------- 5. Server panel, health states, shell & showcase
# --------------------------------------------------------- 6. Logging backbone, error handlers & degradation
def test_logging_error_handlers_and_degradation(app_mod, tmp_path, monkeypatch, caplog, capsys):
    from opsdesk import logging_setup
    from opsdesk.services import cache as cachemod
    from opsdesk.services.insights import InsightsStore
    from opsdesk.web import ctx
    from opsdesk.web.factory import create_app

    # Custom error routes registered before first request on an isolated app
    with open_app(tmp_path, "boom", login_authed=False) as (am, _, c, _):

        def boom():
            raise RuntimeError("boom-secret")

        def helper_fails():
            raise HelperError("helper said no")

        am.app.add_url_rule("/api/test-boom", "test_boom_api", boom)
        am.app.add_url_rule("/test-boom", "test_boom_page", boom)
        am.app.add_url_rule("/api/test-helper", "test_helper_api", helper_fails)

        def busy():
            raise sqlite3.OperationalError("database is locked")

        am.app.add_url_rule("/api/v1/test-boom", "test_boom_v1", boom)
        am.app.add_url_rule("/api/v1/test-busy", "test_busy_v1", busy)
        assert login(c).status_code == 302

        caplog.set_level(logging.WARNING, logger="opsdesk")
        r = c.get("/api/test-boom")
        assert r.status_code == 500
        body = r.get_json()
        rid = body["request_id"]
        assert (
            body["error"] == "Internal server error" and len(rid) == 16 and r.headers["X-Request-Id"] == rid
        )
        assert "boom-secret" not in r.get_data(as_text=True)
        recs = [rec for rec in caplog.records if "unhandled RuntimeError" in rec.getMessage()]
        assert (
            len(recs) == 1
            and recs[0].exc_info
            and recs[0].exc_info[0] is RuntimeError
            and recs[0].request_id == rid
        )
        assert "Content-Security-Policy" in r.headers

        # What the interface reads: a plain sentence with a reference, never the exception
        v1 = c.get("/api/v1/test-boom")
        err = v1.get_json()["error"]
        assert v1.status_code == 500 and err["request_id"] in err["message"]
        assert "boom-secret" not in v1.get_data(as_text=True)
        slow = c.get("/api/v1/test-busy")
        assert slow.status_code == 503 and "sqlite" not in slow.get_data(as_text=True).lower()

        # The interface reports its own crashes: one line each, bounded, codes masked, always ok
        hdr = {"X-CSRF-Token": session_csrf(c)}
        url, report = (
            "/api/v1/ops/client.report_error",
            {"where": "page", "message": "one\ntwo /act/abcdefghijkl password=hunter2xyz"},
        )
        assert c.post(url, json=report).status_code in (400, 403)
        assert all(c.post(url, json=report, headers=hdr).get_json()["ok"] for _ in range(22))
        lines = [x.getMessage() for x in caplog.records if x.name == "opsdesk.client"]
        assert len(lines) == 20 and "\n" not in lines[0]
        assert "abcdefghijkl" not in lines[0] and "hunter2xyz" not in lines[0]

        logs = c.get("/api/v1/ops/logs.list").get_json()["result"]
        assert logs["total"] == 20 and logs["lines"]
        assert all(x["app"] == "web" and x["part"] == "page" and x["level"] == "error" for x in logs["lines"])
        assert "abcdefghijkl" not in "".join(x["text"] for x in logs["lines"])
        from opsdesk.core import client_log
        from opsdesk.logs_store import MAX_LINES, LogsStore
        from opsdesk.web import security

        assert "/api/v1/ops/logs.send" in security.CHANGES_NOTHING
        client_log._sent.clear()
        assert c.post(
            url,
            json={"where": "page", "message": "/i/invite123", "stack": "trace\nline", "app": "app"},
            headers=hdr,
        ).get_json()["ok"]
        win = c.get("/api/v1/ops/logs.list", query_string={"app": "windows", "q": "trace"}).get_json()[
            "result"
        ]
        assert win["total"] == 1 and win["lines"][0]["part"] == "page"
        assert win["lines"][0]["level"] == "error" and "trace\nline" in win["lines"][0]["text"]
        assert "invite123" not in win["lines"][0]["text"]

        # logs.send: repeated refs, every masking rule, limits, old/future times, list filters
        now = time.time()
        send_url = "/api/v1/ops/logs.send"

        def send(body):
            return c.post(send_url, json=body, headers=hdr)

        one = {
            "app": "windows",
            "version": "3.2.70",
            "device": "LAPTOP",
            "lines": [{"ref": "a1:204", "at": now, "level": "error", "part": "vpn", "text": "first"}],
        }
        assert send(one).get_json()["result"] == {"accepted": 1, "repeated": 0}
        assert send(one).get_json()["result"] == {"accepted": 0, "repeated": 1}
        secret_key = "A" * 43 + "="
        masked_text = (
            f"wg {secret_key} odk_abcdefghijklmnop Bearer topsecret "
            "password=hunter2 token=tok123 key=k123 /i/invite123 /act/act123 "
            "https://example.com/p?x=secret\nstack line"
        )
        body = {
            "app": "android",
            "version": "3.2.70",
            "device": "PHONE",
            "lines": [
                {"ref": "m:1", "at": now, "level": "warn", "part": "page", "text": masked_text},
                {"ref": "m:2", "at": now, "level": "info", "part": "app", "text": "100% done"},
                {"ref": "m:3", "at": now, "level": "info", "part": "app", "text": "1000 done"},
            ],
        }
        assert send(body).get_json()["result"] == {"accepted": 3, "repeated": 0}
        found = c.get("/api/v1/ops/logs.list", query_string={"q": "wg "}).get_json()["result"]
        text = found["lines"][0]["text"]
        for secret in (
            secret_key,
            "abcdefghijklmnop",
            "topsecret",
            "hunter2",
            "tok123",
            "k123",
            "invite123",
            "act123",
            "x=secret",
        ):
            assert secret not in text, secret
        assert "***" in text and "\nstack line" in text
        refs = [
            {"ref": "bad%d" % n, "at": now, "level": "info", "part": "app", "text": "x"} for n in range(201)
        ]
        assert send({**one, "lines": refs}).status_code == 400
        too_big = {
            **one,
            "lines": [{"ref": "big", "at": now, "level": "info", "part": "app", "text": "x" * 270000}],
        }
        bad_size = send(too_big)
        assert bad_size.status_code == 400 and bad_size.get_json()["error"]["code"] == "invalid_input"
        huge = c.post(send_url, data="{" + " " * 400_000 + "}", headers=hdr, content_type="application/json")
        assert huge.status_code == 413
        old = send(
            {
                **one,
                "lines": [
                    {
                        "ref": "old:1",
                        "at": now - 31 * 86400,
                        "level": "info",
                        "part": "app",
                        "text": "too old to keep",
                    }
                ],
            }
        )
        assert old.get_json()["result"]["accepted"] == 1
        old_list = c.get("/api/v1/ops/logs.list", query_string={"q": "too old"}).get_json()["result"]
        assert old_list["total"] == 0
        future = now + 7200
        fut_line = {"ref": "fut:1", "at": future, "level": "info", "part": "app", "text": "future line"}
        assert send({**one, "lines": [fut_line]}).status_code == 200
        fut = c.get("/api/v1/ops/logs.list", query_string={"q": "future line"}).get_json()["result"]
        assert fut["lines"][0]["at"] <= time.time() + 60
        flt = c.get(
            "/api/v1/ops/logs.list",
            query_string={"app": "android", "device": "PHONE", "level": "warn"},
        ).get_json()["result"]
        assert flt["total"] == 1 and flt["lines"][0]["level"] == "warn"
        assert {"web", "windows", "android"} <= set(flt["apps"])
        assert "PHONE" in flt["devices"] and "LAPTOP" in flt["devices"]
        q = c.get("/api/v1/ops/logs.list", query_string={"level": "error", "q": "first"}).get_json()["result"]
        assert q["total"] == 1 and q["lines"][0]["text"] == "first"
        pct = c.get("/api/v1/ops/logs.list", query_string={"q": "100%"}).get_json()["result"]
        assert pct["total"] == 1 and pct["lines"][0]["text"] == "100% done"
        page1 = c.get("/api/v1/ops/logs.list", query_string={"limit": 1}).get_json()["result"]
        assert page1["more"] is True and len(page1["lines"]) == 1
        older = c.get(
            "/api/v1/ops/logs.list", query_string={"limit": 200, "before": page1["lines"][0]["id"]}
        ).get_json()["result"]
        assert older["lines"] and older["lines"][0]["id"] < page1["lines"][0]["id"]
        newer = c.get(
            "/api/v1/ops/logs.list", query_string={"limit": 200, "after": older["lines"][-1]["id"]}
        ).get_json()["result"]
        assert newer["lines"][0]["id"] == page1["lines"][0]["id"]
        assert c.get("/api/v1/ops/logs.list", query_string={"limit": 999}).status_code == 200

        # 30 day and 100,000 line limits (pruned in batches), plus system.log ingestion and rotation
        big = LogsStore(tmp_path / "big.db")
        try:
            base = time.time()
            with big.db:
                big.db.executemany(
                    "INSERT INTO logs (at,app,device,version,level,part,text,ref) VALUES (?,?,?,?,?,?,?,?)",
                    (
                        (base - (MAX_LINES + 5 - i), "server", "", "", "info", "app", "line", None)
                        for i in range(MAX_LINES + 5)
                    ),
                )
                big.db.execute(
                    "INSERT INTO logs (at,app,device,version,level,part,text,ref) VALUES (?,?,?,?,?,?,?,?)",
                    (base - 40 * 86400, "server", "", "", "info", "app", "very old", None),
                )
            big.prune(base)
            assert big.count() == MAX_LINES == 100000
            assert big.list_lines(q="very old")["total"] == 0
            # A line sent late has a newer id but an older time: Load older still reaches it.
            big.add([{"at": base - 500.5, "text": "sent late"}], now=base)
            top = big.list_lines(limit=200)["lines"]
            seen = []
            for _ in range(3):
                top = big.list_lines(before=top[-1]["id"], limit=200)["lines"]
                seen += [x["text"] for x in top]
            assert "sent late" in seen
            big.db.execute("DROP TABLE logs")
            with pytest.raises(sqlite3.Error):  # a sender must hear that nothing was kept
                big.add([{"text": "x"}], now=base, strict=True)
            assert big.add([{"text": "x"}], now=base) == (1, 0)
        finally:
            big.close()
        syslog = tmp_path / "system.log"
        old_cfg = am.container.config
        from opsdesk.core import logs as core_logs
        from opsdesk.logging_setup import LogStoreHandler, append_system_log, important_info

        hidden = core_logs.mask("Cookie: a=b; c=d\npassword = 'two words' https://x.example/p?q=1")
        assert hidden == "Cookie: ***\npassword = *** https://x.example/p?***"
        am.container.config = replace(old_cfg, system_log=str(syslog))
        try:
            syslog.write_text(
                "2026-12-25 10:00:00,123 WARNING opsdesk.helper [abc] helper was slow\n"
                "job collect failed (exit code 1), 1 time(s) in a row\n"
            )
            assert core_logs.ingest_system_log(am.container, now) == 2
            assert core_logs.ingest_system_log(am.container, now) == 0
            imported = c.get("/api/v1/ops/logs.list", query_string={"q": "helper was slow"}).get_json()[
                "result"
            ]
            assert imported["total"] == 1 and imported["lines"][0]["part"] == "helper"
            assert imported["lines"][0]["level"] == "warn" and imported["lines"][0]["app"] == "server"
            syslog.write_text("2026-12-25 10:01:00,000 ERROR opsdesk.helper [def] after rotate\n")
            assert core_logs.ingest_system_log(am.container, now) == 1
            rotated = c.get("/api/v1/ops/logs.list", query_string={"q": "after rotate"}).get_json()["result"]
            assert rotated["total"] == 1 and rotated["lines"][0]["level"] == "error"
            # Lines written between the last look and a rotation are read from the older copy first.
            with syslog.open("a") as f:
                f.write("job last-before failed\n")
            syslog.rename(tmp_path / "system.log.1")
            syslog.write_text("job first-after failed\n")
            assert core_logs.ingest_system_log(am.container, now) == 2
            assert core_logs.ingest_system_log(am.container, now) == 0
            # A pipe in the file's place must not hold up whoever reads or writes it.
            syslog.unlink()
            os.mkfifo(syslog)
            assert core_logs.ingest_system_log(am.container, now) == 0
            assert not append_system_log("into a pipe", str(syslog))
        finally:
            am.container.config = old_cfg
        handler_path = tmp_path / "handler.db"
        store_handler = LogStoreHandler(str(handler_path), "9.9.9")
        hlog = logging.getLogger("opsdesk.test_store_handler")
        hlog.setLevel(logging.INFO)
        ops_log = logging.getLogger("opsdesk")
        ops_log.addHandler(store_handler)
        try:
            hlog.info("not important")
            hlog.warning("stored warning")
            important_info("update found: OpsDesk VPN 9.9.9")
        finally:
            ops_log.removeHandler(store_handler)
            store_handler.close()
        hstore = LogsStore(str(handler_path))
        try:
            rows = hstore.list_lines()["lines"]
            texts = [x["text"] for x in rows]
            assert any("stored warning" in t for t in texts) and any("update found" in t for t in texts)
            assert not any("not important" in t for t in texts)
            assert all(x["app"] == "server" and x["version"] == "9.9.9" for x in rows)
        finally:
            hstore.close()
        logfile = tmp_path / "small-system.log"
        assert append_system_log("one", str(logfile), max_bytes=5)
        assert append_system_log("two", str(logfile), max_bytes=5)
        assert (
            logfile.read_text().strip() == "two"
            and (tmp_path / "small-system.log.1").read_text().strip() == "one"
        )
        target = tmp_path / "target"
        target.write_text("keep")
        link = tmp_path / "link.log"
        link.symlink_to(target)
        assert not append_system_log("through link", str(link))
        assert target.read_text() == "keep"

        rp = c.get("/test-boom")
        assert rp.status_code == 500
        phtml = rp.get_data(as_text=True)
        assert (
            "Internal server error" in phtml
            and rp.headers["X-Request-Id"] in phtml
            and "boom-secret" not in phtml
        )

        assert c.get("/api/test-helper").status_code == 502
        assert c.get("/api/test-helper").get_json() == {"error": "helper said no"}
        assert (
            c.get("/api/no-such-thing").status_code == 404
            and "error" in c.get("/api/no-such-thing").get_json()
        )
        rh = c.get("/api/health")
        assert rh.status_code == 200 and len(rh.headers["X-Request-Id"]) == 16

        # A fallback logs a warning instead of failing silently
        am.patch(logging_setup, "_degraded_last", {})

        def locked():
            raise RuntimeError("history.db is locked")

        am.patch(am.container.status, "snapshot", locked)
        caplog.set_level(logging.WARNING, logger="opsdesk")
        assert c.get("/api/v1/ops/alerts.view").status_code == 200
        assert any(
            "failed, using fallback: RuntimeError: history.db is locked" in x.getMessage()
            for x in caplog.records
        )

    # configure_logging idempotency, env level parsing, outside-request dash id
    log = logging.getLogger("opsdesk")
    before = len(log.handlers)
    create_app(app_mod.app.extensions["opsdesk"].config, helper=app_mod.helper)
    configure_logging()
    assert len(log.handlers) == before

    monkeypatch.setenv("OPSDESK_VPN_LOG_LEVEL", "debug")
    assert resolve_level() == logging.DEBUG
    monkeypatch.setenv("OPSDESK_VPN_LOG_LEVEL", "chatty")
    assert resolve_level() == logging.WARNING
    assert "invalid OPSDESK_VPN_LOG_LEVEL" in capsys.readouterr().err
    monkeypatch.delenv("OPSDESK_VPN_LOG_LEVEL")
    assert resolve_level() == logging.WARNING

    caplog.set_level(logging.WARNING, logger="opsdesk")
    logging.getLogger("opsdesk.test").warning("hello")
    assert caplog.records[-1].request_id == "-"

    # degraded() rate limiting, cached() short retry on failure, corrupt store logged once
    t = {"now": 1000.0}
    monkeypatch.setattr(logging_setup.time, "monotonic", lambda: t["now"])
    monkeypatch.setattr(logging_setup, "_degraded_last", {})
    dlog = logging.getLogger("opsdesk.test.degraded")
    caplog.clear()
    caplog.set_level(logging.WARNING, logger="opsdesk.test.degraded")
    for _ in range(5):
        logging_setup.degraded(dlog, "status", OSError("down"))
    logging_setup.degraded(dlog, "status", ValueError("bad json"))
    t["now"] += 61
    logging_setup.degraded(dlog, "status", OSError("down"))
    msgs = [rec.getMessage() for rec in caplog.records]
    assert len(msgs) == 3 and msgs[0] == "status failed, using fallback: OSError: down"
    assert "(4 more since the last report)" in msgs[2]

    tc = {"now": 5000.0}
    monkeypatch.setattr(cachemod.time, "monotonic", lambda: tc["now"])
    calls = {"n": 0, "fail": True}

    def fetch():
        calls["n"] += 1
        if calls["fail"]:
            raise HelperError("helper busy")
        return {"ok": 1}

    ctx._cache.pop("test-key", None)
    assert ctx.cached("test-key", fetch) == {}
    assert ctx.cached("test-key", fetch) == {} and calls["n"] == 1
    calls["fail"] = False
    tc["now"] += ctx.FAIL_RETRY_SECS + 0.1
    assert ctx.cached("test-key", fetch) == {"ok": 1} and calls["n"] == 2
    tc["now"] += 30
    assert ctx.cached("test-key", fetch) == {"ok": 1} and calls["n"] == 2
    ctx._cache.pop("test-key", None)

    caplog.clear()
    caplog.set_level(logging.WARNING)
    assert InsightsStore(lambda: str(tmp_path / "missing.json")).load() is not None
    bad = tmp_path / "insights-bad.json"
    bad.write_text("{not json")
    store = InsightsStore(lambda: str(bad))
    for _ in range(3):
        store.load()
    lines = [rec.getMessage() for rec in caplog.records if "unreadable" in rec.getMessage()]
    assert len(lines) == 1 and str(bad) in lines[0]
    assert not any("missing.json" in rec.getMessage() for rec in caplog.records)

    # collect-history CLI failure keeps stdout clean & exits 1
    env = dict(
        os.environ, OPSDESK_VPN_STATE=str(tmp_path / "no" / "such" / "dir"), OPSDESK_VPN_BACKEND="fake"
    )
    r_cli = subprocess.run(
        [sys.executable, str(Path(ROOT) / "app.py"), "collect-history"],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    assert r_cli.returncode == 1 and r_cli.stdout == ""
    assert "collect-history failed" in r_cli.stderr and "Traceback" in r_cli.stderr

    # Client disconnect filter suppresses expected SSL disconnect traceback
    logging_setup.quiet_client_disconnects()
    logging_setup.quiet_client_disconnects()
    glog = logging.getLogger("gunicorn.error")
    assert sum(type(f).__name__ == "ClientGoneFilter" for f in glog.filters) == 1
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    glog.addHandler(handler)
    try:
        try:
            raise ssl.SSLError(1, "[SSL: APPLICATION_DATA_AFTER_CLOSE_NOTIFY] gone")
        except OSError:
            glog.exception("Socket error processing request.")
        try:
            raise ValueError("real bug")
        except ValueError:
            glog.exception("Error handling request")
    finally:
        glog.removeHandler(handler)
    out = buf.getvalue()
    assert "client closed the connection" in out and "SSLError" in out
    assert out.count("Traceback") == 1 and "real bug" in out
