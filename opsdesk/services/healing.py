"""Self-healing rules: when something stops, try the fix the user chose, see whether it worked, and only
alert when it did not.

`run` is the work, called every half minute by its own job (docker/jobs.sh), because a fix can take minutes.
The collector that sends alerts asks `verdict` first: it holds an alert back while a fix is being tried, and
says in the alert what was tried when it did not help. An alert is never held back for long, so a job that
hangs can't hide an outage.
"""

import concurrent.futures
import contextlib
import logging
import secrets
import sqlite3
import threading
import time

from opsdesk.db import migrate
from opsdesk.errors import HelperError
from opsdesk.formatting import human_bytes
from opsdesk.history import connect
from opsdesk.patching_store import is_own_host

log = logging.getLogger("opsdesk.healing")

SCHEMA = """
CREATE TABLE IF NOT EXISTS heal_rules (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', host_id TEXT NOT NULL,
  fix TEXT NOT NULL, name TEXT NOT NULL DEFAULT '', minutes INTEGER NOT NULL DEFAULT 2,
  pct INTEGER NOT NULL DEFAULT 90, enabled INTEGER NOT NULL DEFAULT 1, stopped INTEGER NOT NULL DEFAULT 0,
  since INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS heal_tries (
  id INTEGER PRIMARY KEY, rule_id TEXT NOT NULL, since INTEGER NOT NULL, started INTEGER NOT NULL,
  ended INTEGER NOT NULL DEFAULT 0, result TEXT NOT NULL DEFAULT '', text TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS heal_tries_rule ON heal_tries (rule_id, started);
"""
FIELDS = ("kind", "target", "host_id", "fix", "name", "minutes", "pct", "enabled", "stopped", "since",
          "created")  # fmt: skip
# kind -> the fixes it can have
FIXES = {"service": ("container", "unit"), "container": ("container",), "unit": ("unit",), "disk": ("clean",)}
WAIT = object()  # hold the alert back: a fix is being tried
HOLD_SECS = 600  # but never longer than this
VERIFY_SECS = 120  # how long something may take to come back after a restart
MOST, SPAN = 3, 6 * 3600  # after this many fixes in this time it is not a hiccup: stop, and alert
KEEP_SECS = 90 * 86400
CLEAN_WORTH = 200 * 1024 * 1024  # clearing less than this does not help a full disk
NO_NAME = "is not a name DNS knows"  # the check can't find it: restarting the app would not help


OFF_LIMITS = "OpsDesk runs on that server, so it never restarts Docker, SSH or WireGuard there."


def off_limits(host, unit):
    """A service neither a rule nor the AI may restart on OpsDesk's own server."""
    name = str(unit).removesuffix(".service").removesuffix(".socket")
    return is_own_host(host) and (name in ("docker", "containerd", "ssh", "sshd") or name.startswith("wg"))


class HealError(ValueError):
    """The text is for people."""


class HealStore:
    def __init__(self, path):
        self._lock = threading.RLock()
        self.db = connect(str(path))
        self.db.row_factory = sqlite3.Row
        with self._lock, self.db:
            migrate(self.db, "healing", ((1, SCHEMA),))

    def close(self):
        db = getattr(self, "db", None)
        if db is not None:
            with contextlib.suppress(Exception):
                db.close()
            self.db = None

    def __del__(self):
        self.close()

    def rules(self):
        with self._lock:
            rows = self.db.execute("SELECT * FROM heal_rules ORDER BY created, id").fetchall()
        return [{**dict(r), "enabled": bool(r["enabled"]), "stopped": bool(r["stopped"])} for r in rows]

    def get(self, rule_id):
        return next((r for r in self.rules() if r["id"] == rule_id), None)

    def save(self, rule):
        with self._lock, self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO heal_rules (id,%s) VALUES (?%s)"  # noqa: S608
                % (",".join(FIELDS), ",?" * len(FIELDS)),
                (rule["id"], *(rule[k] for k in FIELDS)),
            )

    def set(self, rule_id, **changes):
        with self._lock, self.db:
            for k, v in changes.items():
                assert k in FIELDS  # noqa: S101 - names come from this file, never from a request
                self.db.execute("UPDATE heal_rules SET %s=? WHERE id=?" % k, (v, rule_id))  # noqa: S608

    def remove(self, rule_id):
        with self._lock, self.db:
            self.db.execute("DELETE FROM heal_rules WHERE id=?", (rule_id,))
            self.db.execute("DELETE FROM heal_tries WHERE rule_id=?", (rule_id,))

    def tries(self, rule_id, limit=10):
        with self._lock:
            rows = self.db.execute(
                "SELECT * FROM heal_tries WHERE rule_id=? ORDER BY id DESC LIMIT ?", (rule_id, limit)
            ).fetchall()
        return [dict(r) for r in rows]

    def begin(self, rule_id, since, now):
        with self._lock, self.db:
            self.db.execute("DELETE FROM heal_tries WHERE started < ?", (now - KEEP_SECS,))
            return self.db.execute(
                "INSERT INTO heal_tries (rule_id, since, started) VALUES (?,?,?)", (rule_id, since, now)
            ).lastrowid

    def end(self, try_id, result, text, now):
        with self._lock, self.db:
            self.db.execute(
                "UPDATE heal_tries SET ended=?, result=?, text=? WHERE id=?", (now, result, text, try_id)
            )


def _word(container):
    """What is wrong with a container, or ""."""
    if not container:
        return "is gone"
    if "unhealthy" in str(container.get("status")):
        return "is unhealthy"
    if container.get("state") != "running":
        return (
            "has stopped" if container.get("state") in ("exited", "dead", "created") else "keeps restarting"
        )
    return ""


class HealingService:
    def __init__(self, config, clock, patching, monitoring, checks, ask, record_event=None):
        """ask(host, op, req, timeout) calls one operation on a managed server."""
        self.config, self.clock, self.ask = config, clock, ask
        self.patching, self.monitoring, self.checks = patching, monitoring, checks
        self.record_event = record_event
        self.store = HealStore(config.history_db)
        self.sleep = time.sleep

    def _now(self):
        return int(self.clock.time())

    # ------------------------------------------------------------ rules
    def save(self, form):
        kind, fix = str(form.get("kind") or ""), str(form.get("fix") or "")
        if fix not in FIXES.get(kind, ()):
            raise HealError("Choose what to watch and what to do about it.")
        host = self.patching.store.get_host(str(form.get("host_id") or ""))
        if not host or host.get("detached") or host["id"] == "local" or host.get("transport") == "app":
            raise HealError("Choose one of your managed Linux servers.")
        name, target = str(form.get("name") or "").strip(), str(form.get("target") or "").strip()
        if kind == "service" and not self.checks.store.get(target):
            raise HealError("Choose one of the checks on the Services page.")
        if fix != "clean" and not name:
            raise HealError("Choose what to restart.")
        if fix == "unit" and name.startswith("wg-quick@"):
            raise HealError("Restarting the VPN there would cut the connection OpsDesk uses.")
        if fix == "unit" and off_limits(host, name):
            raise HealError(OFF_LIMITS)
        if kind in ("container", "unit"):
            target = name
        minutes, pct = int(form.get("minutes") or 2), int(form.get("pct") or 90)
        if not 1 <= minutes <= 60 or not 50 <= pct <= 99:
            raise HealError("Wait 1 to 60 minutes, or act at 50 to 99 percent.")
        old = self.store.get(str(form.get("id") or ""))
        twin = next((r for r in self.store.rules() if (r["kind"], r["target"], r["host_id"]) == (
            kind, target, host["id"]) and (kind != "service" or r["name"] == name)), None)  # fmt: skip
        if twin and (not old or twin["id"] != old["id"]):
            raise HealError("There is a rule for this already.")
        rule = {
            "id": old["id"] if old else "heal-" + secrets.token_hex(4), "kind": kind, "target": target,
            "host_id": host["id"], "fix": fix, "name": name if fix != "clean" else "", "minutes": minutes,
            "pct": pct, "enabled": 1, "stopped": 0, "since": 0,
            "created": old["created"] if old else self._now(),
        }  # fmt: skip
        self.store.save(rule)
        return rule

    def host_name(self, rule):
        host = self.patching.store.get_host(rule["host_id"])
        return host["name"] if host else "a server that is gone"

    def subject(self, rule):
        """What the rule watches, as it is named in a sentence."""
        if rule["kind"] == "service":
            return (self.checks.store.get(rule["target"]) or {}).get("name") or "a check that is gone"
        if rule["kind"] == "disk":
            return "The disk of %s" % self.host_name(rule)
        return "%s on %s" % (rule["target"], self.host_name(rule))

    def container_stopped(self, host_id, name, stopped):
        """Someone stopped (or started) a container in OpsDesk: that is what they want, so leave it."""
        for r in self.store.rules():
            if r["fix"] == "container" and r["host_id"] == host_id and r["name"] == name:
                self.store.set(r["id"], stopped=int(stopped), since=0)

    # ------------------------------------------------------------ what is wrong now
    def _quiet(self, rule, host):
        """Someone is working on it: leave it alone."""
        if rule["stopped"] or not host or host.get("detached"):
            return True
        if self.monitoring.maintenance_until(host["id"]):
            return True
        run = next(iter(self.patching.store.runs(host["id"], 1)), None)
        return bool(run and run.get("result") == "running" and self._now() - int(run.get("ts") or 0) < 3600)

    def _trouble(self, rule, host):
        """(since, what is wrong) or (0, "")."""
        if rule["kind"] == "service":
            check = self.checks.store.get(rule["target"])
            out = self.checks.store.open_outage(rule["target"]) if check and not check["paused"] else None
            if not out or NO_NAME in str(out["detail"]):
                return 0, ""
            return int(out["started"]), str(out["detail"] or "no answer")
        wrong = ""
        if rule["kind"] == "container":
            rows = self.ask(host, "containers", {}, 45).get("containers") or []
            wrong = _word(next((c for c in rows if c["name"] == rule["name"]), None))
            wrong = "" if wrong == "is gone" else wrong
        else:
            last = self.monitoring.store.latest(host["id"]) or {}
            seen = (last.get("payload") or {}) if last.get("ok") else {}
            if rule["kind"] == "unit":
                states = {s["name"]: s["state"] for s in seen.get("services") or []}
                wrong = "has failed" if states.get(rule["name"]) == "failed" else ""
            elif self.disk_pct(rule, seen) >= rule["pct"]:
                wrong = "is %d%% full" % self.disk_pct(rule, seen)
        since = (rule["since"] or self._now()) if wrong else 0
        if since != rule["since"]:
            self.store.set(rule["id"], since=since)
        return since, wrong

    @staticmethod
    def disk_pct(rule, payload):
        disk = payload.get("disk") or {}
        mounts = {m["mount"]: m for m in disk.get("mounts") or []}
        return float((mounts.get(rule["target"] or "/") or disk.get("root") or {}).get("pct") or 0)

    # ------------------------------------------------------------ the work
    def run(self):
        """Look at every rule once and fix what has been wrong long enough. Returns what was tried."""
        by_host: dict[str, list] = {}
        for rule in self.store.rules():
            if rule["kind"] == "service" and not self.checks.store.get(rule["target"]):
                log.info("rule %s: its check is gone, so the rule is too", rule["id"])
                self.store.remove(rule["id"])
            elif rule["enabled"]:
                by_host.setdefault(rule["host_id"], []).append(rule)
        if not by_host:
            return []
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(by_host))) as pool:
            return [t for done in pool.map(self._run_host, by_host.values()) for t in done]

    def _run_host(self, rules):
        out = []
        for rule in rules:
            host = self.patching.store.get_host(rule["host_id"])
            try:
                if self._quiet(rule, host):
                    continue
                since, wrong = self._trouble(rule, host)
                wait = 0 if rule["kind"] == "disk" else rule["minutes"] * 60
                if since and self._now() - since >= wait and self._may_try(rule, since):
                    out.append(self.fix(rule, since, wrong))
            except Exception as e:  # noqa: BLE001 - one rule never stops the others
                log.warning(
                    "rule %s on %s: %s: %s", rule["id"], (host or {}).get("name"), type(e).__name__, e
                )
        return out

    def _may_try(self, rule, since):
        """One try per outage, and not again and again for something that keeps failing."""
        now, tries = self._now(), self.store.tries(rule["id"])
        if any(t["since"] == since or (not t["ended"] and now - t["started"] < HOLD_SECS) for t in tries):
            return False
        lately = [
            t for t in tries if now - t["started"] < SPAN and t["since"] and t["result"] in ("ok", "failed")
        ]
        most = 1 if rule["kind"] == "disk" else MOST
        if len(lately) < most:
            return True
        text = "OpsDesk tried to fix this %s in the last six hours, so it has stopped trying." % (
            "once already" if most == 1 else "%d times" % len(lately)
        )
        self.store.end(self.store.begin(rule["id"], since, now), "gave_up", text, now)
        log.warning("rule %s (%s): %s", rule["id"], self.subject(rule), text)
        self._event("heal_failed", "%s: %s" % (self.subject(rule), text))
        return False

    def fix(self, rule, since=0, wrong="", say=lambda text: None):
        """Do what the rule says and see whether it helped. Never raises: the answer is the try's record."""
        host = self.patching.store.get_host(rule["host_id"])
        if host is None or host.get("detached"):
            text = "That server is no longer managed by OpsDesk, so its fix was not tried."
            log.warning("rule %s: %s", rule["id"], text)
            self._event("heal_failed", "%s: %s" % (self.subject(rule), text))
            return {"rule": rule["id"], "ok": False, "text": text}
        started = self._now()
        try_id = self.store.begin(rule["id"], since, started)
        log.info("rule %s: %s %s; trying the fix on %s", rule["id"], self.subject(rule), wrong, host["name"])
        clean = rule["fix"] == "clean"
        did = "cleared old Docker images on %s" % host["name"]
        if not clean:
            did = "restarted %s on %s" % (rule["name"], host["name"])
        try:
            say("Clearing old images" if clean else "Restarting %s" % rule["name"])
            got = self._do(rule, host)
        except (HelperError, ValueError, OSError) as e:
            could = did.replace("cleared", "could not clear").replace("restarted", "could not restart", 1)
            ok, text = False, "OpsDesk %s: %s" % (could, str(e)[:300])
        else:
            say("Checking that it worked")
            if clean:
                ok = got["pct"] < rule["pct"]
                many = "%d old Docker image%s" % (got["images"], "" if got["images"] == 1 else "s")
                did = "cleared %s (%s) on %s" % (many, human_bytes(got["bytes"]), host["name"])
                after = "and its disk is %d%% full now" if ok else "but its disk is still %d%% full"
                text = "OpsDesk %s, %s." % (did, after % got["pct"])
            else:
                left = self._verify(rule, host)
                ok, secs = not left, self._now() - started
                back = "at once" if secs < 2 else "after %d seconds" % secs
                after = "and it was back %s" % back if ok else "but it still %s" % left
                text = "OpsDesk %s, %s." % (did, after)
        self.store.end(try_id, "ok" if ok else "failed", text, self._now())
        if ok:
            self.store.set(rule["id"], since=0)
        (log.info if ok else log.warning)("rule %s: %s", rule["id"], text)
        self._event("heal_ok" if ok else "heal_failed", "%s: %s" % (self.subject(rule), text))
        return {"rule": rule["id"], "ok": ok, "text": text}

    def _event(self, etype, text):
        if self.record_event is not None:
            self.record_event(self._now(), etype, text)

    def _do(self, rule, host):
        if rule["fix"] == "clean":
            return self.ask(host, "docker-clean", {}, 600)
        if rule["fix"] == "unit":
            if off_limits(host, rule["name"]):  # a rule from before the server was OpsDesk's own
                raise HealError(OFF_LIMITS)
            return self.ask(host, "unit-restart", {"name": rule["name"]}, 180)
        return self.ask(host, "container-act", {"name": rule["name"], "act": "restart"}, 180)

    def _verify(self, rule, host):
        """ "" once it works, else what it still does wrong."""
        left, end = "", time.monotonic() + VERIFY_SECS
        while True:
            try:
                left = self._still(rule, host)
            except (HelperError, ValueError, OSError) as e:
                left = "can't be checked (%s)" % str(e)[:200]
            if not left or time.monotonic() > end or self.sleep is None:
                return left
            self.sleep(5)

    def _still(self, rule, host):
        if rule["kind"] == "service":
            last = self.checks.run_now(rule["target"]) or {}
            return "" if last.get("state") in ("up", "slow") else "does not answer: %s" % last.get("detail")
        if rule["fix"] == "unit":
            got = self.ask(host, "metrics", {"services": [rule["name"]]}, 45).get("services") or []
            state = next((s["state"] for s in got if s["name"] == rule["name"]), "unknown")
            return "" if state == "active" else "is not running (%s)" % state
        rows = self.ask(host, "containers", {}, 45).get("containers") or []
        row = next((c for c in rows if c["name"] == rule["name"]), None)
        return "is starting" if row and "health: starting" in str(row.get("status")) else _word(row)

    # ------------------------------------------------------------ alerts
    def verdict(self, kind, target, host_id="", since=0, pct=100):
        """What the alert about this, active since `since`, should do: WAIT, "" (no rule has a say) or a
        text to add to it. A disk's failed fix has an alert of its own, so there it is only WAIT or ""."""
        said = ""
        for rule in self.store.rules():
            same = rule["kind"] == kind and (rule["target"] == target or kind == "disk")
            if not same or not rule["enabled"] or rule["stopped"] or (host_id and rule["host_id"] != host_id):
                continue
            if kind == "disk" and pct < rule["pct"]:
                continue
            began, now = since if kind == "service" else rule["since"] or since, self._now()
            last = next((t for t in self.store.tries(rule["id"]) if t["since"] == began), None)
            if last and last["ended"] and kind == "disk":
                if since <= last["ended"]:
                    return WAIT
            elif last and last["ended"]:
                said = last["text"]
            elif now - (last["started"] if last else began + rule["minutes"] * 60) < HOLD_SECS:
                if not last and NO_NAME in str((self.checks.store.latest(target) or {}).get("detail")):
                    continue
                return WAIT
        return said

    def alert_conditions(self):
        """Fixes that did not help, for what has no other alert that says so: containers and disks."""
        out = {}
        for rule in self.store.rules():
            if rule["kind"] not in ("container", "disk"):
                continue
            host = self.patching.store.get_host(rule["host_id"])
            last = next(iter(self.store.tries(rule["id"], 1)), None)
            bad = bool(rule["enabled"] and host and rule["since"] and last and last["since"] == rule["since"]
                       and last["result"] in ("failed", "gave_up"))  # fmt: skip
            text = last["text"] if bad and last else "%s is fine again." % self.subject(rule)
            out["heal_failed:%s" % rule["id"]] = (bad, self.subject(rule), text)
        return out

    def view(self):
        rows, now = [], self._now()
        for r in self.store.rules():
            last = next(iter(self.store.tries(r["id"], 1)), None)
            busy = bool(last and not last["ended"] and now - last["started"] < HOLD_SECS)
            rows.append({
                **{k: r[k] for k in ("id", "kind", "target", "host_id", "fix", "name", "minutes", "pct",
                                     "enabled", "stopped")},
                "server": self.host_name(r), "subject": self.subject(r),
                "last": last and {"at": last["started"], "running": busy,
                                  "ok": last["result"] == "ok", "text": last["text"]},
            })  # fmt: skip
        return rows
