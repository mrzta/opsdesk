"""Self-healing rules: a fix is tried once per outage, alerts wait for it, and say when it did not help."""

import ast
import json
from pathlib import Path

from conftest import op

from opsdesk import alerts as alertmod
from opsdesk.errors import HelperError


def test_rules_fix_verify_and_only_then_alert(app_mod, authed, helper_mod, tmp_path, monkeypatch):
    c = app_mod.app.extensions["opsdesk"]
    svc, checks, now = c.healing, c.service_checks, [1_800_000_000]

    class Clock:
        time = staticmethod(lambda: now[0])

    host = c.patching.store.add_remote_host("nas", "10.8.0.7", "root", "sha", "ed25519", "p-default")
    works, asked = {"plex": True, "sonarr": True}, []

    def ask(host, what, req, timeout):
        asked.append((what, req.get("name") or ""))
        if what == "container-act" and broken:
            raise HelperError(broken[0])
        if what == "container-act":
            works[req["name"]] = req["name"] not in stuck
        if what == "docker-clean":
            return {"mount": "/", "before": 93.0, "pct": cleaned[0], "images": 3, "bytes": 5 << 30}
        words = [
            ("running", "Up 2 hours") if ok else ("running", "Up 2 hours (unhealthy)")
            for ok in works.values()
        ]
        rows = zip(works, words, strict=True)
        return {"docker": True, "containers": [
            {"name": n, "state": s, "status": t, "word": "running", "open": [32400] if n == "plex" else []}
            for n, (s, t) in rows]}  # fmt: skip

    broken: list[str] = []
    stuck: set[str] = set()
    cleaned = [71.0]
    for one in (svc, checks, c.monitoring, c.patching):
        monkeypatch.setattr(one, "clock", Clock)
    monkeypatch.setattr(svc, "ask", ask)
    monkeypatch.setattr(svc, "sleep", None)
    monkeypatch.setattr(
        checks,
        "fetch_result",
        lambda check: {"ok": works["plex"], "detail": "" if works["plex"] else "refused"},
    )
    check = checks.save({"kind": "web", "address": "http://10.8.0.7:32400", "name": "Plex"})

    # Suggested from what runs there; a rule needs something real to watch and to restart.
    offers = op(authed, "healing.suggest")["suggestions"]
    assert [(s["kind"], s["name"], s["subject"]) for s in offers] == [
        ("service", "plex", "Plex"), ("disk", "", "The disk of nas")]  # fmt: skip
    base = {"host_id": host["id"], "minutes": 2}
    op(authed, "healing.save", 400, kind="disk", fix="container", **base)
    op(authed, "healing.save", 400, kind="container", fix="container", name="", **base)
    rule = op(
        authed, "healing.save", kind="service", fix="container", target=check["id"], name="plex", **base
    )["id"]
    op(authed, "healing.save", 400, kind="service", fix="container", target=check["id"], name="plex", **base)

    def minute(n=1):
        """The two jobs, once a minute: the checks with their alerts, then the rules."""
        said = []
        for _ in range(n):
            now[0] += 60
            told = checks.alert_conditions(checks.collect_all(), healing=svc)
            messages, state[0] = alertmod.evaluate({**told, **svc.alert_conditions()}, state[0], now[0])
            said += [(m["kind"], m["message"]) for m in messages]
            svc.run()
        return said

    state: list[dict] = [{}]
    acts = lambda: [n for what, n in asked if what == "container-act"]  # noqa: E731

    # It stops, is restarted after two minutes and works: nobody is told, and Activity has it.
    works["plex"] = False
    assert minute(2) == [] and acts() == []
    assert minute(3) == [] and acts() == ["plex"]
    last = op(authed, "healing.list")["rules"][0]["last"]
    assert last["ok"] and "restarted plex on nas, and it was back" in last["text"]

    # A restart that does not help: one try, then the alert says what was tried.
    stuck.add("plex")
    works["plex"] = False
    kind, text = minute(6)[0]
    assert kind == "alert" and "refused. OpsDesk restarted plex on nas, but it still does not answer" in text
    assert acts() == ["plex"] * 2
    works["plex"] = True
    assert minute()[0][0] == "resolved"

    # Stopped on purpose, or a server that is being worked on: left alone, and the alert is the usual one.
    svc.container_stopped(host["id"], "plex", True)
    works["plex"] = False
    assert "OpsDesk" not in minute(6)[0][1] and len(acts()) == 2
    svc.container_stopped(host["id"], "plex", False)
    works["plex"] = True
    minute()
    # Three fixes in six hours are enough: after that it only alerts.
    stuck.clear()
    works["plex"] = False
    assert minute(5) == [] and len(acts()) == 3
    works["plex"] = False
    assert "3 times in the last six hours" in minute(5)[0][1] and len(acts()) == 3
    works["plex"] = True
    minute()

    # A job that hangs or never runs does not hide an outage.
    now[0] += 7 * 3600
    minute()
    works["plex"] = False
    with monkeypatch.context() as mp:
        mp.setattr(svc, "run", lambda: [])
        assert minute(10) == [] and minute(6)[0][0] == "alert"
    works["plex"] = True
    minute(2)

    # A container Docker calls unhealthy has no check of its own: the rule sends the alert.
    op(authed, "healing.save", kind="container", fix="container", name="sonarr", **base)
    stuck.add("sonarr")
    works["sonarr"] = False
    kind, text = minute(6)[0]
    assert kind == "alert" and "restarted sonarr on nas, but it still is unhealthy" in text
    works["sonarr"] = True
    assert minute(2) == [("resolved", "sonarr on nas is fine again.")]

    # A disk: cleared at the chosen level; the server's own alert waits meanwhile.
    op(authed, "healing.save", kind="disk", fix="clean", target="/", host_id=host["id"], pct=90)
    full = lambda pct: {"disk": {"root": {"mount": "/", "pct": pct}, "worst": {"mount": "/", "pct": pct}, "mounts": [{"mount": "/", "pct": pct}]}}  # fmt: skip # noqa: E501, E731
    sent: list[str] = []
    monkeypatch.setattr(c.monitoring, "_send", lambda host, rules, msg: sent.append(msg["message"]))
    c.monitoring.store.record(host["id"], full(96), now=now[0])
    c.monitoring.evaluate_alerts(host, full(96))
    assert sent == [] and "cleared 3 old Docker images (5.0 GiB) on nas" in svc.run()[0]["text"]
    c.monitoring.store.record(host["id"], full(71), now=now[0] + 1)
    c.monitoring.evaluate_alerts(host, full(71))
    assert sent == [] and svc.run() == []

    # A server that can't be reached is said in so many words.
    broken.append("nas did not answer")
    assert "could not restart plex on nas: nas did not answer" in svc.fix(svc.store.get(rule))["text"]
    # A check that is removed takes its rule along.
    checks.remove(check["id"])
    svc.run()
    assert [r["kind"] for r in op(authed, "healing.list")["rules"]] == ["container", "disk"]

    # A removed server is refused with a plain sentence, and no unfinished try is left behind.
    rule_id = op(authed, "healing.list")["rules"][0]["id"]
    c.patching.store.detach_host(host["id"])
    before = len(svc.store.tries(rule_id, 100))
    op(authed, "healing.try", 404, rule_id=rule_id)
    refused = svc.fix(svc.store.get(rule_id))
    assert not refused["ok"] and "no longer managed" in refused["text"]
    assert len(svc.store.tries(rule_id, 100)) == before

    # What the server clears: only images no container uses, that can be downloaded again, and not new ones.
    fake = tmp_path / "docker"
    old, new = "2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z"
    images = [("used", ["x"], ["a@1"], old), ("old", ["x"], ["b@1"], old), ("built", ["mine:1"], [], old),
              ("left", [], [], old), ("new", ["x"], ["c@1"], new)]  # fmt: skip
    lines = "\n".join(
        json.dumps(
            {"Id": i, "RepoTags": t, "RepoDigests": d, "Size": 1 << 30, "Metadata": {"LastTagTime": at}}
        )
        for i, t, d, at in images
    )
    fake.write_text(
        """#!/bin/sh
case "$*" in
  "ps "*) echo c1 ;;
  "inspect "*) echo used ;;
  "image ls"*) echo "used old built left new" ;;
  "image inspect"*) cat <<'X'
%s
X
  ;;
  "image rm"*) echo "$4" >> "%s/gone" ;;
  info*) echo / ;;
esac
"""
        % (lines, tmp_path)
    )
    fake.chmod(0o755)
    monkeypatch.setattr(helper_mod, "DOCKER", str(fake))
    look = json.loads(helper_mod.call(["docker-clean"], b'{"look": true}'))
    assert (look["images"], look["bytes"], look["mount"]) == (2, 2 << 30, "/") and not (
        tmp_path / "gone"
    ).exists()
    assert json.loads(helper_mod.call(["docker-clean"], b"{}"))["images"] == 2
    assert sorted((tmp_path / "gone").read_text().split()) == ["left", "old"]

    # Encrypted backup plans: key gate, same-disk guard, retry-once alert, stop flag and unprotected stacks.
    agent = (Path(__file__).resolve().parent.parent / "opsdesk" / "backup_agent.py").read_text()
    ast.parse(agent, feature_version=(3, 9))  # it runs with the python3 of the managed servers
    from opsdesk import backup_agent
    from opsdesk.services.backup_plans import BackupError

    # Folders to suggest: what is really there, without a backup place, caches or a running app's database.
    top = tmp_path / "top"
    files = {"etc/hosts": 10, "home/me/a": 100, "home/me/node_modules/x": 5000, "home/me/build/x": 5000,
             "home/me/build/CACHEDIR.TAG": 1, "srv/own": 7, "srv/copies/x": 5000, "srv/wiki/compose.yaml": 20,
             "srv/db/PG_VERSION": 3, "usb/x": 50}  # fmt: skip
    for name, size in files.items():
        (top / name).parent.mkdir(parents=True, exist_ok=True)
        (top / name).write_text("x" * size)
    (top / "opt").mkdir()
    at = lambda name: str(top / name)  # noqa: E731
    parts = [{"path": at(p), "kind": k, "name": p} for p, k in (("srv/wiki", "compose"), ("srv/db", "bind"))]
    parts.append({"path": at("srv/copies"), "kind": "bind", "name": "copies"})
    with monkeypatch.context() as m:
        m.setattr(backup_agent, "SPOTS", [(at(p), p) for p in ("etc", "home", "opt", "srv")])
        m.setattr(backup_agent, "REMADE_ROOTS", ())
        m.setattr(backup_agent, "_docker_data", lambda: (
            [{"stack": "wiki", "name": "wiki", "running": True, "paths": parts}], []))  # fmt: skip
        m.setattr(backup_agent, "_list_disks", lambda: [{"mount": at("usb"), "fstype": "ext4"}])
        said = backup_agent.op_suggest({"places": [at("srv/copies")]})
    assert [(i["path"], i["bytes"], i["pick"], i["db"]) for i in said["items"]] == [
        (at("etc"), 10, True, ""), (at("home"), 100, True, ""), (at("srv"), 7, True, ""),
        (at("srv/db"), 3, False, "PostgreSQL"), (at("srv/wiki"), 20, True, ""),
        (at("usb"), 50, False, "")]  # fmt: skip
    assert said["items"][2]["leave"] == [at("srv/copies"), at("srv/db"), at("srv/wiki")]
    assert said["remade"] == ["node_modules", at("home/me/build")] and at("srv/copies") in said["places"]

    bp = c.backup_plans
    monkeypatch.setattr(bp, "clock", Clock)
    bk_host = c.patching.store.add_remote_host("bkbox", "10.8.0.20", "root", "sha", "ed25519", "p-default")
    bk_dst = c.patching.store.add_remote_host("bkstore", "10.8.0.21", "root", "sha", "ed25519", "p-default")
    c.patching.store.record_snapshot(
        bk_host["id"],
        {"stacks": [{"name": "wiki", "path": "/srv/wiki"}, {"name": "opsdesk", "own": True}]},
        now=now[0],
    )
    bp_fail = [False]
    bp_calls: list[tuple[str, str]] = []

    class FakeRunner:
        def call(self, h, what, req, timeout=60):
            bp_calls.append((h["name"], what))
            if what == "suggest":
                return {"items": [{"path": p, "pick": True} for p in ("/etc", "/srv/wiki")],
                        "places": {p: ["sda"] for p in req["places"]}}  # fmt: skip
            if what == "look":
                return {
                    "tools": True,
                    "disks": [
                        {
                            "mount": "/",
                            "fstype": "ext4",
                            "size": 200 << 30,
                            "free": 120 << 30,
                            "disk": ["sda"],
                        }
                    ],
                    "stacks": [
                        {
                            "name": "wiki",
                            "dir": "/srv/wiki",
                            "files": ["/srv/wiki/compose.yaml"],
                            "running": 1,
                            "total": 1,
                            "own": False,
                            "paths": [{"path": "/srv/wiki", "kind": "bind", "name": "wiki"}],
                        },
                        {
                            "name": "opsdesk",
                            "dir": "/opt/opsdesk",
                            "files": [],
                            "running": 1,
                            "total": 1,
                            "own": True,
                            "paths": [],
                        },
                    ],
                }
            if what == "disks":
                return {
                    "disks": ["sda"],
                    "free": 120 << 30,
                    "exists": {p: True for p in req.get("paths") or []},
                }
            if what == "tools":
                return {"restic": "0.20.0", "rclone": "v1.76.1"}
            if what == "prepare":
                return {"new": True}
            if what == "copies":
                return {
                    "copies": [
                        {"id": "abcd1234", "time": now[0], "files": 5, "bytes": 1024, "paths": ["/srv/wiki"]}
                    ],
                    "used": 1024,
                }
            if what == "keep":
                return {"left": 1, "freed": 0}
            if what == "check":
                return {"ok": True, "message": "ok"}
            if what == "forget_all":
                return {"ok": True}
            return {}

        def relay(self, sh, sop, req, ph, pp, on_event, should_stop, timeout=60):
            if bp_fail[0]:
                raise RuntimeError("link lost")
            on_event({"ev": "phase", "phase": "stopping"})
            assert c.monitoring.maintenance_until(sh["id"], now=now[0]) is not None
            on_event({"ev": "phase", "phase": "starting"})
            assert c.monitoring.maintenance_until(sh["id"], now=now[0]) is None
            return {
                "ev": "done",
                "copy": "abcd1234",
                "files": 5,
                "bytes": 1024,
                "added": 512,
                "secs": 1,
                "stopped_secs": 1,
                "unread": [],
            }

        def feed(self, ph, what, req, f, timeout=60):
            return {
                "ev": "done",
                "copy": "feed1234",
                "files": 1,
                "bytes": 100,
                "added": 100,
                "secs": 1,
                "stopped_secs": 0,
                "unread": [],
            }

        def stream(self, ph, what, req):
            yield b"demo"

    monkeypatch.setattr(bp, "_runner", FakeRunner())
    pl_same = op(authed, "backup_plans.place_add", host_id=bk_host["id"], path="/srv/backups")["id"]
    pl_other = op(authed, "backup_plans.place_add", host_id=bk_dst["id"], path="/srv/backups")["id"]
    assert op(authed, "backup_plans.view")["key"]["saved"] is False
    # Same physical disk on the same host is refused, and OpsDesk's own stack cannot be stopped.
    same_res = op(
        authed,
        "backup_plans.save",
        409,
        name="Same",
        kind="folders",
        host_id=bk_host["id"],
        paths=["/srv/wiki"],
        place_id=pl_same,
    )
    assert "different physical disk" in same_res
    op(
        authed,
        "backup_plans.save",
        400,
        name="Own",
        kind="stack",
        host_id=bk_host["id"],
        stack="opsdesk",
        stop=True,
        place_id=pl_other,
    )
    # A folder the server would refuse later is refused when saving.
    for bad in ("/", "/proc/1", "//"):
        refused = {"name": "All", "kind": "folders", "host_id": bk_host["id"], "place_id": pl_other}
        assert "hoose" in op(authed, "backup_plans.save", 400, paths=[bad], **refused)
    # Suggestions know the disk of a place on the same server, and what another backup copies already.
    ask_for = {"host_id": bk_host["id"]}
    offer = op(authed, "backup_plans.suggest", **ask_for)
    assert [i["pick"] for i in offer["items"]] == [True, True] and offer["place_disks"] == {pl_same: ["sda"]}
    # First plan saves before the key is saved, but cannot run until key_saved.
    plan_id = op(
        authed,
        "backup_plans.save",
        name="Wiki",
        kind="stack",
        host_id=bk_host["id"],
        stack="wiki",
        stop=True,
        place_id=pl_other,
    )["id"]
    offer = op(authed, "backup_plans.suggest", **ask_for)["items"]
    assert [(i["plan"], i["pick"]) for i in offer] == [("", True), ("Wiki", False)]
    assert op(authed, "backup_plans.suggest", plan_id=plan_id, **ask_for)["items"][1]["pick"]
    assert "recovery key" in op(authed, "backup_plans.run", 409, id=plan_id)
    key_text = op(authed, "backup_plans.key")["key"]
    assert len(key_text.split("-")) == 8 and all(ch not in key_text for ch in "0O1Il")
    op(authed, "backup_plans.key_saved")
    # Before the first copy a place without the tools simply has no copies yet.
    with monkeypatch.context() as first:

        def bare(*_a, **_k):
            raise BackupError("agent_error", "Backup tools are not installed on this server yet.", status=502)

        first.setattr(bp, "_call", bare)
        assert op(authed, "backup_plans.copies", id=plan_id)["copies"] == []
        bp.store.update_plan(plan_id, last_ok=now[0])
        assert "not installed" in op(authed, "backup_plans.copies", 502, id=plan_id)
        bp.store.update_plan(plan_id, last_ok=0)
    # Unprotected hides covered and OpsDesk's own stacks.
    assert [
        u["stack"] for u in op(authed, "backup_plans.view")["unprotected"] if u["host_id"] == bk_host["id"]
    ] == []
    # Run succeeds and restores maintenance even when stopped mid-way.
    op(authed, "backup_plans.run", id=plan_id)
    bp.run_job()
    assert c.monitoring.maintenance_until(bk_host["id"], now=now[0]) is None
    assert op(authed, "backup_plans.history", plan_id=plan_id)["runs"][0]["result"] == "ok"
    # Failure retries once before alerting.
    now[0] += 60
    bp_fail[0] = True
    op(authed, "backup_plans.run", id=plan_id)
    bp.run_job()
    assert not bp.alert_conditions(now[0])["backup_failed:" + plan_id][0]
    bp.run_job()
    assert bp.alert_conditions(now[0])["backup_failed:" + plan_id][0]
    # Remove with delete_copies checks confirmation name; place_remove refuses while in use.
    op(authed, "backup_plans.place_remove", 409, place_id=pl_other)
    op(authed, "backup_plans.remove", 400, id=plan_id, delete_copies=True, confirm="wrong")
    op(authed, "backup_plans.remove", id=plan_id, delete_copies=True, confirm="Wiki")
    op(authed, "backup_plans.place_remove", place_id=pl_other)
