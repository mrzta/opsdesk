"""One-tap signed alert actions: token signing/expiry, confirm page, ack, snooze, the fix, decoration."""

import json
from pathlib import Path

import pytest
from conftest import op, open_app

from opsdesk import alerts as alertmod
from opsdesk import push
from opsdesk.core import actions as core_actions
from opsdesk.logging_setup import mask_codes


def test_action_tokens_are_signed_and_expire(tmp_path):
    with open_app(tmp_path, "acttok") as (am, fake, anon, authed):
        c = am.container
        tok = core_actions.issue(c, "restart_wg", None, 1000, 60)
        got = core_actions.verify(c, tok, 1030)
        assert got is not None and got["a"] == "restart_wg"
        assert core_actions.verify(c, tok, 2000) is None  # expired
        bad = tok[:-1] + ("0" if tok[-1] != "0" else "1")
        assert core_actions.verify(c, bad, 1030) is None  # tampered signature
        assert core_actions.verify(c, "not-a-token", 1030) is None
        assert core_actions.verify(c, core_actions.issue(c, "bogus", None, 1000), 1030) is None


def test_action_link_acknowledges_and_silences_until_resolved(tmp_path):
    with open_app(tmp_path, "actack") as (am, fake, anon, authed):
        c = am.container
        now = int(c.clock.time())
        state_file = Path(am.config.state) / "alerts-state.json"
        state_file.write_text(
            json.dumps({"conditions": {"patch_run_failed": {"active": True, "last_sent": 0}}})
        )
        tok = core_actions.issue(c, "ack", {"key": "patch_run_failed"}, now)
        # Public: no session or CSRF needed (the signed token is the capability).
        r = anon.get("/act/" + tok)
        html = r.get_data(as_text=True)
        assert r.status_code == 200 and "Acknowledge alert" in html
        r = anon.post("/act/" + tok)
        html = r.get_data(as_text=True)
        assert r.status_code == 200 and "Alert acknowledged" in html
        state = json.loads(state_file.read_text())
        assert now <= state["conditions"]["patch_run_failed"]["acked"] <= now + 60
        # A link works once, and its token never reaches the access log.
        r = anon.post("/act/" + tok)
        assert r.status_code == 400 and "already been used" in r.get_data(as_text=True)
        # With that record damaged no older link works again; one made later does.
        (Path(am.config.state) / "actions-used.json").write_text("{broken")
        assert anon.post("/act/" + tok).status_code == 400
        assert anon.post("/act/" + tok).status_code == 400
        used = json.loads((Path(am.config.state) / "actions-used.json").read_text())
        assert used[core_actions.ALL_BEFORE] >= now + core_actions.ACTION_SECS
        assert mask_codes('"POST /act/%s HTTP/1.1" "https://h/setup?token=abc"' % tok) == (
            '"POST /act/*** HTTP/1.1" "https://h/setup?token=***"'
        )

        # While acknowledged the alert stays quiet; when it clears it resolves and forgets the ack.
        msgs, new = alertmod.evaluate(
            {"patch_run_failed": (True, "boom")}, state["conditions"], now + 3600, server_name="homeserver"
        )
        assert msgs == [] and new["patch_run_failed"]["active"] is True
        msgs, new = alertmod.evaluate(
            {"patch_run_failed": (False, "")}, new, now + 86400, server_name="homeserver"
        )
        assert [m["kind"] for m in msgs] == ["resolved"] and "acked" not in new["patch_run_failed"]

        # Expired/unknown tokens are refused without running anything.
        assert anon.get("/act/garbage").status_code == 400
        assert anon.post("/act/garbage").status_code == 400


def test_alert_buttons_snooze_and_fix(tmp_path, monkeypatch):
    """What a phone gets: the fix (asks first), Snooze (done from the notification), and the alert's page."""
    with open_app(tmp_path, "actfix") as (am, _, anon, authed):
        c, now = am.container, int(am.container.clock.time())
        host = c.patching.store.add_remote_host("nas", "10.8.0.10", "root", "sha", "ed25519", "p-default")
        refused = {"ok": False, "detail": "refused"}
        monkeypatch.setattr(c.service_checks, "fetch_result", lambda check: refused)
        check = c.service_checks.save({"kind": "web", "address": "http://10.8.0.10:2283", "name": "Photos"})
        key, done = "service_down:" + check["id"], []

        def ask(h, what, req, timeout):
            done.append((h["name"], what, req.get("name")))
            row = {"name": "immich", "word": "running", "status": "Up", "open": [2283], "own": False}
            return {"docker": True, "containers": [row]}

        c.healing.ask, c.healing.sleep = ask, None
        path, down = c.config.alerts_state_file, {key: (True, "Photos", "Photos does not answer.")}
        (msg,), state = alertmod.evaluate(down, {}, now)
        core_actions.decorate(c, msg, now)
        alertmod.save_json(path, {"conditions": state})
        links = json.loads(push.payload(msg))["links"]
        assert [(x["label"], x["quick"]) for x in links] == [
            ("Restart immich", False), ("Snooze 1 hour", True), ("Acknowledge", True)]  # fmt: skip
        assert json.loads(push.payload(msg))["url"].startswith("/app/alerts/service_down%3Asvc-")
        fix, snooze = ("/act/" + x["url"].rpartition("/")[2] for x in links[:2])

        with alertmod.locked(path):
            saved = alertmod.load_state(path)
            alertmod.queue_messages(saved, "activity", [msg])
            alertmod.save_json(path, saved)

        def stopped(_msg):
            raise KeyboardInterrupt  # the job ran out of time while sending

        with pytest.raises(KeyboardInterrupt):
            alertmod.send_queued(path, "activity", stopped, now)

        def slow(_msg):  # Snooze answers the notification itself, while it is still being sent
            r = anon.post(snooze, headers={"Accept": "application/json"})
            assert r.get_json()["ok"] and "an hour" in r.get_json()["message"]
            return [{"destination": "ntfy", "ok": True, "detail": "sent"}]

        # The next run sends what was left, once, and what was tapped meanwhile stays.
        assert len(alertmod.send_queued(path, "activity", slow, now)) == 1
        assert alertmod.send_queued(path, "activity", slow, now) == []

        # Only the destination that failed is tried again, after a wait, and not for ever.
        asked: list = []

        def half(m):
            asked.append(m.get("retry_to"))
            to = m.get("retry_to") or ["ntfy", "smtp"]
            return [{"destination": d, "ok": d == "smtp", "detail": ""} for d in to]

        with alertmod.locked(path):
            saved = alertmod.load_state(path)
            alertmod.queue_messages(saved, "retry", [msg])
            alertmod.save_json(path, saved)
        for at in (now, now + 1, now + 60, now + 90000, now + 99000):
            alertmod.send_queued(path, "retry", half, at)
        assert asked == [None, ["ntfy"], ["ntfy"]] and not alertmod.load_state(path)["outbox"]
        kept = json.loads(Path(path).read_text())["conditions"]
        assert op(authed, "alerts.open", id=key)["alert"]["snoozed"] == kept[key]["snoozed"] > now
        assert alertmod.evaluate(down, kept, now + 3500, cooldown=60)[0] == []
        again, after = alertmod.evaluate(down, kept, now + 3700, cooldown=86400)
        assert len(again) == 1 and "snoozed" not in after[key]

        # The fix shows what it will do and runs after a second tap, in the app too.
        done.clear()
        assert "Restart immich on nas" in anon.get(fix).get_data(as_text=True) and not done
        monkeypatch.setattr(c.service_checks, "run_now", lambda _id: {"state": "up"})
        assert "it was back at once" in anon.post(fix).get_data(as_text=True)
        assert ("nas", "container-act", "immich") in done
        page = op(authed, "alerts.open", id=key)
        assert page["fix"]["label"] == "Restart immich" and page["log"]["name"] == "immich"
        assert "back at once" in op(authed, "alerts.act", id=key, do="fix")["message"]

        # A server's own alert: snoozed, said again after that, and nothing to snooze once it cleared.
        mon, full = (
            c.monitoring,
            {"disk": {"worst": {"mount": "/", "pct": 92}, "root": {"pct": 92}, "mounts": []}},
        )
        sent: list = []
        monkeypatch.setattr(mon, "_send", lambda h, rules, m: sent.append(m))
        host = c.patching.store.get_host(host["id"])
        mon.evaluate_alerts(host, full, now=now)
        aid = sent[0]["tag"]
        assert aid == "machine:%s:disk" % host["id"] and sent[0]["links"][0]["label"] == "Snooze 1 hour"
        op(authed, "alerts.act", id=aid, do="snooze", hours=8)
        until = op(authed, "alerts.open", id=aid)["alert"]["snoozed"]
        mon.evaluate_alerts(host, full, now=until - 60)
        assert len(sent) == 1
        mon.evaluate_alerts(host, full, now=until + 60)
        assert len(sent) == 2
        mon.evaluate_alerts(host, {"disk": {}}, now=until + 120)
        assert sent[2]["kind"] == "resolved" and sent[2]["tag"] == aid
        op(authed, "alerts.act", 404, id=aid, do="ack")
