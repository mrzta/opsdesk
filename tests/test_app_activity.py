"""Activity timeline, reports and Alerts settings in the interface (/api/v1)."""

import json

from conftest import open_app

NTFY_TOKEN = "tk_secret_ntfy_0123456789"
SMTP_PASSWORD = "smtp-secret-password-xyz"


def _post(authed, op, body):
    csrf = authed.get("/api/v1/session").get_json()["result"]["csrf"]
    return authed.post(f"/api/v1/ops/{op}", json=body, headers={"X-CSRF-Token": csrf})


def test_alerts_record_and_writes_keep_secrets_server_side(tmp_path):
    with open_app(tmp_path, "al") as (_, _, _, authed):
        rec = authed.get("/api/v1/ops/alerts.view").get_json()["result"]["alerts"]
        assert rec["id"] == "alerts" and rec["state"]["key"] == "off" and rec["event_catalog"]
        assert rec["hosts"] and all(h["device"] for h in rec["hosts"])

        saved = _post(
            authed,
            "alerts.save",
            {
                "submitted": {
                    "ntfy": {
                        "enabled": True,
                        "server": "https://ntfy.example.invalid",
                        "topic": "ops",
                        "token": NTFY_TOKEN,
                    },
                    "smtp": {"password": SMTP_PASSWORD},
                    "cooldown_secs": "600",
                }
            },
        )
        assert saved.status_code == 200
        rec = authed.get("/api/v1/ops/alerts.view").get_json()["result"]["alerts"]
        assert rec["state"]["key"] in ("ok", "failing")
        assert (
            rec["destinations"]["ntfy"]["has_token"] is True
            and rec["destinations"]["smtp"]["has_password"] is True
        )
        assert rec["cooldown_secs"] == 600

        everything = json.dumps(
            [
                rec,
                authed.get("/api/v1/ops/timeline.feed").get_json(),
                authed.get("/api/v1/ops/timeline.audit_job").get_json(),
            ]
        )
        assert NTFY_TOKEN not in everything and SMTP_PASSWORD not in everything
