"""Settings (Security + Integrations): read shapes, secret redaction, writes and the settings stream."""

import pathlib
import time

from conftest import PASSWORD, open_app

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

        # Sign out everywhere: every session is gone, including this one.
        ended = _result(post("security.end_all_sessions"))
        assert ended["count"] >= 1
        assert authed.get("/api/v1/session").status_code == 401
