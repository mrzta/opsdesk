"""The Settings index record, Certificate, OpsDesk version, jobs."""

import json

from conftest import open_app


def _hdr(authed):
    return {"X-CSRF-Token": authed.get("/api/v1/session").get_json()["result"]["csrf"]}


def test_settings_parts_states_and_no_secrets(tmp_path):
    with open_app(tmp_path, "s5b") as (am, fake, _, authed):
        hdr = _hdr(authed)
        s = authed.get("/api/v1/ops/settings.summary").get_json()["result"]["settings"]
        ids = [p["id"] for p in s["parts"]]
        assert {"certificate", "version"} <= set(ids) and "backup" not in ids
        assert all({"key", "label", "tone", "since", "detail"} <= set(p["state"]) for p in s["parts"])

        # one write per part, then the read shows the server's new state
        r = authed.post(
            "/api/v1/ops/server.cert_settings_save",
            json={"email": "ops@example.com", "token": "SECRET-T0KEN-xyz"},
            headers=hdr,
        )
        assert r.status_code in (200, 502)  # the fake helper may refuse the token; never echoes it
        c = authed.get("/api/v1/ops/settings.certificate").get_json()["result"]["part"]
        assert "has_token" in c and "token" not in c
        # the helper gives the end date as openssl's text and as a time; the page needs the time
        end = int(am.container.clock.time()) + 5 * 86400
        fake.cert_status |= {"present": True, "not_after": "Mar 12 20:40:00 2027 GMT", "not_after_epoch": end}
        c = authed.get("/api/v1/ops/settings.certificate").get_json()["result"]["part"]
        assert c["not_after"] == end and c["state"]["key"] == "expiring"
        assert authed.post("/api/v1/ops/updates.check", json={}, headers=hdr).status_code == 200
        assert authed.post(
            "/api/v1/ops/updates.save_settings",
            json={"token": "SECRET-GITEA-abc", "save_anyway": True},
            headers=hdr,
        ).status_code in (200, 400, 502)

        # no read operation sends a secret back
        for op in (
            "settings.summary",
            "settings.certificate",
            "updates.overview",
            "jobs.list",
        ):
            body = json.dumps(authed.get("/api/v1/ops/" + op).get_json())
            assert "SECRET-T0KEN-xyz" not in body and "SECRET-GITEA-abc" not in body, op

        # inputs only tests set are refused from clients
        r = authed.post("/api/v1/ops/s3.forget", json={"cid": "x", "client_factory": 1}, headers=hdr)
        assert r.status_code == 400 and r.get_json()["error"]["code"] == "invalid_input"
