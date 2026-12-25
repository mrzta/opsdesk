"""Settings (Security + Integrations): read shapes, secret redaction, writes and the settings stream."""

import json
import pathlib
import time

import pytest
from conftest import PASSWORD, open_app

from opsdesk.ai.providers import ProviderError
from opsdesk.core.stream import build_hub
from opsdesk.services.auth import totp_code
from opsdesk.web.factory import set_password_cli

FAKE_ENV = {"OPSDESK_VPN_BACKEND": "fake"}


def _api(authed):
    csrf = authed.get("/api/v1/session").get_json()["result"]["csrf"]
    hdr = {"X-CSRF-Token": csrf}

    def get(op, **query):
        return authed.get(f"/api/v1/ops/{op}", query_string=query)

    def post(op, body=None):
        return authed.post(f"/api/v1/ops/{op}", json=body or {}, headers=hdr)

    return get, post


def _result(resp, status=200):
    assert resp.status_code == status, resp.get_data(as_text=True)
    body = resp.get_json()
    assert body["ok"] is True, body
    return body["result"]


def _read_texts(get, ops):
    out = {}
    for op, query in ops:
        r = get(op, **query)
        assert r.status_code == 200, (op, r.get_data(as_text=True))
        out[op] = r.get_data(as_text=True)
    return out


def test_settings_reads_are_safe_and_stream_settings(tmp_path):
    with open_app(tmp_path, "settings_reads", env=FAKE_ENV) as (am, fake, _, authed):
        get, post = _api(authed)

        summary = _result(get("settings.summary"))
        assert set(summary) == {"settings", "time"}
        record = summary["settings"]
        assert record["id"] == "settings"
        parts = {p["id"]: p for p in record["parts"]}
        assert {"security", "integrations"} <= set(parts)

        # Colour scheme preference: warm by default, only a known scheme id is accepted.
        assert _result(get("settings.scheme")) == {"scheme": "warm"}
        bad_scheme = post("settings.set_scheme", {"scheme": "neon"})
        assert bad_scheme.status_code == 400 and bad_scheme.get_json()["error"]["code"] == "invalid_scheme"
        assert _result(post("settings.set_scheme", {"scheme": "slate"})) == {"scheme": "slate"}
        assert _result(get("settings.scheme")) == {"scheme": "slate"}
        for pid in ("security", "integrations"):
            part = parts[pid]
            assert set(part) == {"id", "label", "path", "state"}
            assert part["path"] == f"/settings/{pid}"
            st = part["state"]
            assert set(st) == {"key", "label", "tone", "since", "detail"}
            assert st["tone"] in ("ok", "warn", "bad", "wait", "idle")
            assert isinstance(st["detail"], str) and st["label"]

        # The stream hub is wired to the one settings record.
        assert any(p.label == "settings" for p in build_hub(am.container)._pollers)
        # Told to stop, a live stream ends by itself instead of holding the server up.
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr("opsdesk.web.stopping._stopping", True)
            assert authed.get("/api/stream").get_data(as_text=True).startswith("retry:")

        # S3 reads: connection list, connection page, bucket files/rules/settings.
        s3_conns = _result(get("s3.connections"))["connections"]
        assert s3_conns and s3_conns[0]["id"] == "demo"
        assert set(s3_conns[0]) == {"id", "name", "endpoint", "demo"}
        conn = _result(get("s3.conn", cid="demo"))
        assert isinstance(conn["conn"]["has_credentials"], bool)
        assert "secret_key" not in conn["conn"] and "access_key" not in conn["conn"]
        assert {b["name"] for b in conn["buckets"]} >= {"backups", "estate-terraform"}
        assert any(k["name"] == "terraform" for k in conn["keys"])
        files = _result(get("s3.bucket", cid="demo", bucket="backups", tab="files", prefix="nextcloud/"))
        assert files["listing"]["objects"][0]["key"].startswith("nextcloud/")
        assert files["crumbs"] == [{"name": "nextcloud", "prefix": "nextcloud/"}]
        rules = _result(get("s3.bucket", cid="demo", bucket="backups", tab="rules"))
        assert rules["rules"][0]["id"] == "expire-old"
        settings = _result(
            get("s3.bucket", cid="demo", bucket="backups", tab="settings", include_usage="true")
        )
        assert settings["versioning"] == "Enabled" and settings["usage"][0] >= 1

        # Registry reads: connection list, connection totals, repository tags and cleanup preview.
        reg_conns = _result(get("registry.connections"))["connections"]
        assert any(c["id"] == "demo" for c in reg_conns)
        assert all("token" not in c for c in reg_conns)
        reg = _result(get("registry.conn", cid="demo"))
        assert reg["conn"]["kind"] == "hub" and reg["conn"]["has_token"] is True
        assert reg["totals"]["repos"] >= 2 and reg["totals"]["tags"] >= 6
        repo = _result(get("registry.repo", cid="demo", repo="opsdesk", keep="2"))
        assert repo["repo"] == "opsdesk" and len(repo["tags"]) >= 3
        assert repo["plan"] is not None and repo["shared_deletes"] is False

        # AI settings and security view.
        ai = _result(get("ai.settings"))
        assert ai["settings"]["key_set"] is False and "key" not in ai["settings"]
        assert ai["providers"]
        sec = _result(get("security.view"))
        assert sec["totp_enabled"] is False and sec["setup_pending"] is False
        assert any(s["current"] for s in sec["sessions"])
        assert _result(get("security.hardening")) == {"applicable": False, "state": "info", "checks": []}

        # Writes that store secrets, then every read must not echo them.
        ai_secret = "sk-secret-ai-4321"
        r = post("ai.connect", {"provider": "anthropic", "base_url": "", "api_key": ai_secret})
        assert ai_secret not in r.get_data(as_text=True)
        assert _result(r)["ok"] is True

        reg_token = "registry-secret-token-9876"
        r = post("registry.connect", {"url": "", "username": "writer", "token": reg_token})
        assert reg_token not in r.get_data(as_text=True)
        writer_cid = _result(r)["cid"]

        s3_secret = "s3-secret-value-5555"
        r = post(
            "s3.connect",
            {
                "link": "https://s3.example.com",
                "access_key": "AKIATESTKEY",
                "secret_key": s3_secret,
                "name": "test store",
            },
        )
        assert s3_secret not in r.get_data(as_text=True)
        new_cid = _result(r)["cid"]
        assert (
            _result(post("s3.bucket_create", {"cid": new_cid, "name": "test-bucket"}))["bucket"]
            == "test-bucket"
        )
        key_creds = _result(
            post("s3.key_create", {"cid": new_cid, "name": "app", "buckets": ["test-bucket"]})
        )["creds"]
        generated_secret = key_creds["secret_key"]
        assert generated_secret and key_creds["access_key"].startswith("OPS")

        # Pending 2FA read must not include the setup key; confirm returns codes once.
        r = post("security.start_2fa", {"password": PASSWORD})
        setup = _result(r)
        totp_secret = setup["key"].replace(" ", "")
        assert len(totp_secret) >= 16 and "qr" in setup
        pending_read = get("security.view")
        assert totp_secret not in pending_read.get_data(as_text=True)
        assert _result(pending_read)["setup_pending"] is True

        code = totp_code(totp_secret, int(time.time() // 30))
        codes = _result(post("security.confirm_2fa", {"code": code}))["codes"]
        assert len(codes) == 8 and all(c not in json.dumps(pending_read.get_json()) for c in codes)

        # Summary reflects the new state.
        summary = _result(get("settings.summary"))["settings"]
        parts = {p["id"]: p["state"] for p in summary["parts"]}
        assert parts["security"]["label"] == "Two-factor on"
        assert parts["integrations"]["label"] == "Configured"

        reads = _read_texts(
            get,
            [
                ("settings.summary", {}),
                ("security.view", {}),
                ("s3.connections", {}),
                ("s3.conn", {"cid": "demo"}),
                ("s3.conn", {"cid": new_cid}),
                ("s3.bucket", {"cid": "demo", "bucket": "backups", "tab": "files"}),
                ("s3.bucket", {"cid": new_cid, "bucket": "test-bucket"}),
                ("registry.connections", {}),
                ("registry.conn", {"cid": "demo"}),
                ("registry.conn", {"cid": writer_cid}),
                ("registry.repo", {"cid": "demo", "repo": "opsdesk"}),
                ("ai.settings", {}),
            ],
        )
        all_reads = "\n".join(reads.values())
        for secret in [ai_secret, reg_token, s3_secret, generated_secret, totp_secret, *codes]:
            assert secret not in all_reads
        # The AI settings expose only the last four characters, never the key itself.
        ai_after = _result(get("ai.settings"))["settings"]
        assert ai_after["key_set"] is True and ai_after["key_last4"] == "4321"
        assert fake.ai_key == ai_secret


def test_settings_writes_through_api_and_end_sessions(tmp_path):
    with open_app(tmp_path, "settings_writes", env=FAKE_ENV) as (am, fake, _, authed):
        get, post = _api(authed)

        # --- Security: start, cancel, start again, confirm, new codes, disable, end sessions
        _result(post("security.start_2fa", {"password": PASSWORD}))
        assert _result(post("security.cancel_2fa"))["cancelled"] is True
        setup = _result(post("security.start_2fa", {"password": PASSWORD}))
        secret = setup["key"].replace(" ", "")
        codes = _result(post("security.confirm_2fa", {"code": totp_code(secret, int(time.time() // 30))}))[
            "codes"
        ]
        assert len(codes) == 8
        assert post("security.cancel_2fa").status_code == 400
        assert post("security.new_recovery_codes", {"password": PASSWORD}).status_code == 403  # and a code
        new_codes = _result(post("security.new_recovery_codes", {"password": PASSWORD, "code": codes[0]}))[
            "codes"
        ]
        assert len(new_codes) == 8 and new_codes != codes
        assert _result(get("security.view"))["recovery_left"] == 8

        # --- Web interface: off needs the password (and a two-factor code); the command line undoes it.
        for body, why in (({}, "invalid_password"), ({"password": PASSWORD}, "invalid_code")):
            r = post("web_interface.set", {"on": False, **body})
            assert r.status_code == 403 and r.get_json()["error"]["code"] == why
        assert _result(get("web_interface.get"))["part"]["on"] is True
        _result(post("web_interface.set", {"on": False, "password": PASSWORD, "code": new_codes[0]}))
        assert _result(get("web_interface.get"))["part"]["on"] is False
        assert authed.get("/app").status_code == 403
        _result(post("web_interface.set", {"on": True}))
        _result(post("web_interface.set", {"on": False, "password": PASSWORD, "code": new_codes[1]}))
        set_password_cli(["--web-on"], am.config)
        assert _result(get("web_interface.get"))["part"]["on"] is True  # and still signed in
        log = pathlib.Path(am.config.action_log).read_text()
        assert "action=web_interface_off " in log and "action=web_interface_on " in log

        assert post("security.disable_2fa", {"password": PASSWORD}).status_code == 403
        off = post("security.disable_2fa", {"password": PASSWORD, "code": new_codes[2]})
        assert _result(off)["was_enabled"] is True
        assert _result(get("security.view"))["totp_enabled"] is False
        # Wrong password is refused and adds nothing to the state.
        bad = post("security.start_2fa", {"password": "wrong"})
        assert bad.status_code == 403 and bad.get_json()["error"]["code"] == "invalid_password"

        # --- S3: connect, bucket create, folder, versioning, rule save/delete,
        #     key create/revoke, bucket delete, forget
        s3 = _result(
            post(
                "s3.connect",
                {
                    "link": "https://s3.example.com",
                    "access_key": "ADMINKEY",
                    "secret_key": "admin-secret",
                    "name": "writes",
                },
            )
        )
        cid = s3["cid"]
        _result(post("s3.bucket_create", {"cid": cid, "name": "empty-one"}))
        _result(post("s3.bucket_create", {"cid": cid, "name": "work-bucket", "versioning": True}))
        folder = _result(
            post("s3.folder_create", {"cid": cid, "bucket": "work-bucket", "prefix": "", "name": "logs"})
        )
        assert folder["prefix"] == "logs/"
        _result(
            post("s3.rule_save", {"cid": cid, "bucket": "work-bucket", "rule_id": "old", "expire_days": "30"})
        )
        assert [
            r["id"] for r in _result(get("s3.bucket", cid=cid, bucket="work-bucket", tab="rules"))["rules"]
        ] == ["old"]
        _result(post("s3.rule_delete", {"cid": cid, "bucket": "work-bucket", "rule_id": "old"}))
        assert _result(get("s3.bucket", cid=cid, bucket="work-bucket", tab="rules"))["rules"] == []
        _result(post("s3.versioning_set", {"cid": cid, "bucket": "work-bucket", "enabled": False}))
        assert (
            _result(get("s3.bucket", cid=cid, bucket="work-bucket", tab="settings"))["versioning"]
            == "Suspended"
        )
        creds = _result(
            post(
                "s3.key_create",
                {"cid": cid, "name": "test-app", "buckets": ["work-bucket"], "read_only": True},
            )
        )["creds"]
        assert any(k["access_key"] == creds["access_key"] for k in _result(get("s3.conn", cid=cid))["keys"])
        _result(post("s3.key_revoke", {"cid": cid, "access_key": creds["access_key"], "confirm": "revoke"}))
        assert not any(
            k["access_key"] == creds["access_key"] for k in _result(get("s3.conn", cid=cid))["keys"]
        )
        # Deleting a bucket holding the logs/ marker is refused; delete the empty one succeeds.
        assert (
            post(
                "s3.bucket_delete", {"cid": cid, "bucket": "work-bucket", "confirm": "work-bucket"}
            ).status_code
            == 409
        )
        _result(post("s3.bucket_delete", {"cid": cid, "bucket": "empty-one", "confirm": "empty-one"}))
        assert "empty-one" not in [b["name"] for b in _result(get("s3.conn", cid=cid))["buckets"]]
        _result(post("s3.forget", {"cid": cid}))
        assert cid not in [c["id"] for c in _result(get("s3.connections"))["connections"]]

        # --- Registry: connect, create repo, update, delete tag, cleanup preview/run, delete repo, forget
        reg = _result(
            post(
                "registry.connect",
                {"url": "", "username": "writeuser", "token": "write-token-1234"},
            )
        )
        rcid = reg["cid"]
        created = _result(post("registry.repo_create", {"cid": rcid, "name": "new-repo", "private": True}))
        assert created["created"] is True
        _result(
            post(
                "registry.repo_update",
                {"cid": rcid, "repo": "new-repo", "description": "desc", "private": False},
            )
        )
        repo = _result(get("registry.repo", cid=rcid, repo="opsdesk", keep="2"))
        doomed = [t["name"] for t in repo["plan"]]
        assert doomed
        _result(post("registry.cleanup", {"cid": rcid, "repo": "opsdesk", "keep": "2"}))
        after = _result(get("registry.repo", cid=rcid, repo="opsdesk"))
        assert not {t["name"] for t in after["tags"]} & set(doomed)
        _result(post("registry.tag_delete", {"cid": rcid, "repo": "dashboard", "tag": "latest"}))
        assert _result(get("registry.repo", cid=rcid, repo="dashboard"))["tags"] == []
        _result(post("registry.repo_delete", {"cid": rcid, "repo": "new-repo", "confirm": "new-repo"}))
        assert "new-repo" not in [r["name"] for r in _result(get("registry.conn", cid=rcid))["repos"]]
        _result(post("registry.forget", {"cid": rcid}))
        assert rcid not in [c["id"] for c in _result(get("registry.connections"))["connections"]]

        # --- AI: connect, save, test, clear key
        key = "sk-test-ai-key-2468"
        connected = _result(post("ai.connect", {"provider": "anthropic", "base_url": "", "api_key": key}))
        assert connected["ok"] is True and connected["models"]
        assert fake.ai_key == key
        _result(
            post(
                "ai.save_settings",
                {
                    "provider": "anthropic",
                    "base_url": "",
                    "audit_model": connected["models"][0],
                    "nightly_model": connected["models"][-1],
                    "token_budget": "123456",
                    "nightly": True,
                },
            )
        )
        state = _result(get("ai.settings"))["settings"]
        assert state["token_budget"] == 123456 and state["nightly"] is True and state["key_set"] is True
        tested = _result(post("ai.test", {}))
        assert tested["ok"] is True and "Test succeeded" in tested["message"]
        elsewhere = _result(post("ai.test", {"base_url": "https://other.example/v1"}))
        assert elsewhere["ok"] is False and "Enter the API key" in elsewhere["message"]  # never sent there
        _result(
            post(
                "ai.save_settings",
                {
                    "provider": "anthropic",
                    "base_url": "",
                    "audit_model": connected["models"][0],
                    "nightly_model": connected["models"][-1],
                    "token_budget": "123456",
                    "nightly": False,
                    "clear_key": True,
                },
            )
        )
        assert fake.ai_key == ""
        assert _result(get("ai.settings"))["settings"]["key_set"] is False
        refused = _result(post("ai.connect", {"provider": "anthropic", "base_url": "", "api_key": ""}))
        assert refused["ok"] is False and refused["models"] and "API key" in refused["error"]
        # Another provider never gets the old key; a local model needs an address, not a key.
        post("ai.connect", {"provider": "anthropic", "base_url": "", "api_key": key})
        post("ai.connect", {"provider": "gemini", "base_url": "", "api_key": ""})
        assert fake.ai_key == ""
        assert post("ai.connect", {"provider": "ollama", "base_url": "", "api_key": ""}).status_code >= 400
        post("ai.connect", {"provider": "ollama", "base_url": "http://192.168.1.20:11434", "api_key": ""})
        assert _result(get("ai.settings"))["settings"]["base_url"] == "http://192.168.1.20:11434/v1"
        # Switched off, or over the monthly limit: nothing is asked.
        ai = am.container.ai
        _result(post("ai.save_use", {"limit": 100, "off": ["ask"]}))
        assert "switched off" in ai.why_not(ai.load_settings(), "ask")
        _result(post("ai.save_use", {"limit": 100, "off": []}))
        assert ai.why_not(ai.load_settings(), "ask") == ""
        ai.usage().add("ask", {"input_tokens": 90, "cache_read_input_tokens": 5, "output_tokens": 10})
        assert _result(get("ai.settings"))["use"]["used"] == 105
        with pytest.raises(ProviderError, match="limit is used up"):
            ai.metered("ask", ai.load_settings()).chat("m", "", [], [])

        # Sign out everywhere: every session is gone, including this one.
        ended = _result(post("security.end_all_sessions"))
        assert ended["count"] >= 1
        assert authed.get("/api/v1/session").status_code == 401


def test_hardening_checks_name_what_is_weak():
    from opsdesk.core.hardening import build_checks

    web = {"Uid": "10001 10001 10001 10001", "CapEff": "0000000000000000", "NoNewPrivs": "1"}
    root = {"capabilities": 10, "privileged": False, "read_only_root": True, "seccomp": True}
    good = {c["id"]: c["state"] for c in build_checks(root, web, "password", True)}
    assert set(good.values()) == {"ok"}

    weak_root = {"capabilities": 41, "privileged": True, "read_only_root": False, "seccomp": False}
    weak_web = {"Uid": "0 0 0 0", "CapEff": "000001ffffffffff", "NoNewPrivs": "0"}
    weak = {c["id"]: c["state"] for c in build_checks(weak_root, weak_web, "none", False)}
    assert weak == {
        "web-process": "warn",
        "no-new-privileges": "warn",
        "capabilities": "warn",
        "read-only-root": "warn",
        "seccomp": "warn",
        "sign-in": "warn",
        "master-key": "info",
    }
