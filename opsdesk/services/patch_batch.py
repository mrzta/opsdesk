""" "Update all": one background job that updates every host that needs it, one at a
time, then (optionally) reboots the ones that need a reboot, one at a time, waiting
for each to come back before the next. The order follows the dependency graph
(patch_order.py): consumers first, providers after, the VPN server itself last
(updating or rebooting it can restart OpsDesk).

Waves (docs/PATCHING.md §11): hosts tagged "canary" are updated (and rebooted) first.
The job then soaks (default 24 h) while the collector checks that the canaries stay
healthy; a failed canary stops the rollout and alerts. After the soak the main wave runs
host by host, each one inside its own policy window ("waiting" until it opens), unless
the admin starts it now.

Progress lives in a small JSON file so the page can show it and it survives an
OpsDesk restart (a job interrupted by a restart is shown as such, never resumed).
"""

from __future__ import annotations

import json
import logging
import threading
import time

from opsdesk.errors import HelperError
from opsdesk.jsonstate import read_json, write_json
from opsdesk.patching_store import is_own_host

log = logging.getLogger(__name__)

REBOOT_WAIT_SECS = 16 * 60
KEEP_SECS = 24 * 3600
IDLE_STATES = ("soaking", "waiting")  # a rollout between steps: no thread, the collector moves it on


class BatchBusy(Exception):
    pass


class PatchBatch:
    def __init__(self, svc, path, sleep=time.sleep, clock=time.time):
        self.svc = svc
        self.path = str(path)
        self.sleep = sleep
        self.clock = clock
        self._lock = threading.Lock()
        self._thread = None
        self._cancel_event = threading.Event()

    # ------------------------------------------------------------ state file
    def state(self):
        st = read_json(self.path, None, log, "update-all state", dict)
        if st is None:
            return None
        if st.get("status") == "running" and not (self._thread and self._thread.is_alive()):
            st["status"] = "interrupted"  # OpsDesk restarted mid-job (e.g. it updated itself)
        if st.get("status") in ("done", "cancelled"):
            return None  # a finished or stopped run lives in Activity history, never as a lingering card
        if st.get("status") in IDLE_STATES:
            return st
        if (
            self.clock() - float(st.get("finished") or st.get("started") or 0) > KEEP_SECS
            and st["status"] != "running"
        ):
            return None
        return st

    def cancel(self):
        """Ask a running job to stop after the host it is working on now (no reboot phase).
        A rollout that is soaking or waiting for a window stops at once."""
        with self._lock:
            st = self.state()
            if not st:
                return None
            if st.get("status") in IDLE_STATES:
                self._skip_rest(st, "stopped on request")
                self._finish(st, "cancelled", "Stopped on request.")
                return st
            if st.get("status") != "running":
                return None
            self._cancel_event.set()
            return st

    def start_main_now(self):
        """Skip the rest of the soak and the windows: run the main wave now."""
        with self._lock:
            st = self.state()
            if not st or st.get("status") not in IDLE_STATES:
                return None
            st["main_now"] = True
            st["soak_until"] = 0
            self._advance(st)
            return st

    def _save(self, st):
        write_json(self.path, st)

    # ------------------------------------------------------------ planning
    def candidates(self, mode):
        """Hosts with something to install in `mode`, VPN server last."""
        out = []
        for host in self.svc.store.hosts():
            if host.get("detached") or self.svc.is_app(host) or host.get("updates_owner") == "host":
                continue
            snap = self.svc.store.latest_snapshot(host["id"])
            p = (snap or {}).get("payload") or {}
            pend = p.get("pending") or {}
            n = pend.get("security") if mode == "security" else pend.get("total")
            if snap and snap.get("ok", True) and p.get("supported", True) and n:
                out.append(host)
        return sorted(out, key=lambda h: (is_own_host(h), h["name"]))

    def reboot_candidates(self):
        out = []
        for host in self.svc.store.hosts():
            # OpsDesk's own server added over SSH restarts only by hand, with its name typed.
            if self.svc.is_app(host) or host.get("own") or host.get("updates_owner") == "host":
                continue
            snap = self.svc.store.latest_snapshot(host["id"])
            p = (snap or {}).get("payload") or {}
            if (
                not host.get("detached")
                and snap
                and snap.get("ok", True)
                and (p.get("reboot") or {}).get("required")
            ):
                out.append(host)
        return sorted(out, key=lambda h: (is_own_host(h), h["name"]))

    # ------------------------------------------------------------ run
    def start(self, mode, reboot, actor=""):
        if mode not in ("security", "all"):
            raise ValueError("mode must be security or all")
        with self._lock:
            cur = self.state()
            if cur and cur.get("status") == "running":
                raise BatchBusy("An update-all job is already running.")
            if cur and cur.get("status") in IDLE_STATES:
                raise BatchBusy("An earlier Update all has not finished. Stop it on Updates first.")
            hosts = self.candidates(mode)
            if not hosts and not reboot:
                raise ValueError(
                    "No host has %s updates pending." % ("security" if mode == "security" else "any")
                )
            from opsdesk.services import patch_order

            rollout = patch_order.plan(self.svc, hosts, self.reboot_candidates() if reboot else [])
            if rollout["error"]:
                raise ValueError(rollout["error"])
            wave_of = {e["id"]: e["wave"] for w in rollout["waves"] for e in w["hosts"]}
            rank = {e["id"]: i for i, e in enumerate(e for w in rollout["waves"] for e in w["hosts"])}
            hosts = sorted(hosts, key=lambda h: rank.get(h["id"], 0))
            waves = [w["name"] for w in rollout["waves"]] or ["main"]
            st = {
                "started": int(self.clock()),
                "finished": 0,
                "mode": mode,
                "reboot": bool(reboot),
                "actor": actor,
                "status": "running",
                "hosts": [
                    {
                        "id": h["id"],
                        "name": h["name"],
                        "step": "waiting",
                        "detail": "",
                        "wave": wave_of.get(h["id"], "main"),
                    }
                    for h in hosts
                ],
                "reboots": [],
                "by_hand": rollout["by_hand"],
                "rank": rank,
                "waves": waves,
                "phase": waves[0],
                "soak_hours": int(rollout["soak_hours"] or 0),
                "soak_until": 0,
                "main_now": False,
            }
            self._cancel_event.clear()
            self._spawn(st)
            return st

    def _spawn(self, st):
        if self._thread is not None and self._thread.is_alive():
            return
        st["status"] = "running"
        self._save(st)
        self._thread = threading.Thread(target=self._run, args=(st,), name="patch-batch", daemon=True)
        self._thread.start()

    # ------------------------------------------------------------ waves
    def _skip_rest(self, st, why):
        for h in st.get("hosts") or []:
            if h.get("step") == "waiting":
                h.update(step="skipped", detail=why)
        for r in st.get("reboots") or []:
            if r.get("step") == "waiting":
                r.update(step="skipped", detail=why)

    def _windowed(self, st):
        """True when each server waits for its own window and for update pauses."""
        return st.get("phase") == "main" and "canary" in st.get("waves", []) and not st.get("main_now")

    def _hold(self, host):
        """Why this server must wait now, or ''."""
        freeze = self.svc.freezes.active()
        if freeze is not None:
            return "until the pause ends (%s)" % freeze["end"]
        if not self.svc.in_window_now(host):
            return "until its update window opens"
        return ""

    def _canaries_healthy(self, st):
        """'' when every canary still looks fine, else what is wrong."""
        for h in st.get("hosts") or []:
            if h.get("wave") != "canary":
                continue
            if h.get("step") == "failed":
                return "%s: %s" % (h["name"], h.get("detail") or "update failed")
            snap = self.svc.store.latest_snapshot(h["id"])
            if snap is not None and not snap.get("ok", True):
                return "%s: not answering (%s)" % (h["name"], snap.get("error") or "status check failed")
            for r in self.svc.store.runs(h["id"], 5):
                if r["ts"] < st["started"]:
                    break
                if r["kind"] not in ("os", "stacks", "reboot"):
                    continue  # a failed Python install, say, is not a failed update
                checks = r.get("checks") or {}
                if isinstance(checks, str):
                    try:
                        checks = json.loads(checks)
                    except ValueError:
                        checks = {}
                regs = checks.get("regressions") if isinstance(checks, dict) else None
                if r["result"] == "failed" or (regs and (regs.get("units") or regs.get("containers"))):
                    return "%s: %s" % (h["name"], r.get("summary") or "a check failed after its update")
        return ""

    def _stop_wave(self, st, why):
        self._skip_rest(st, "rollout stopped: a canary failed")
        self._finish(st, "failed", "Canary failed, main wave not started — %s" % why)
        try:
            self.svc.alert_wave_stopped(why)
        except Exception as e:  # noqa: BLE001 - the stop itself is what matters
            log.warning("update-all: wave-stopped alert failed: %s: %s", type(e).__name__, e)

    def tick(self):
        """Collector pass: move a soaking or waiting rollout on."""
        with self._lock:
            st = self.state()
            if not st or st.get("status") not in IDLE_STATES:
                return None
            self._advance(st)
            return st.get("status")

    def _advance(self, st):
        if st["status"] == "soaking":
            why = self._canaries_healthy(st)
            if why:
                self._stop_wave(st, why)
                return
            if st.get("soak_until") and self.clock() < st["soak_until"] and not st.get("main_now"):
                return
            st["phase"] = "main"
        nxt = next((h for h in st["hosts"] if h["wave"] == st["phase"] and h["step"] == "waiting"), None)
        if nxt is None:  # every update is done, a restart may still be waiting
            nxt = next((r for r in st.get("reboots") or [] if r.get("step") == "waiting"), None)
        if nxt is not None and self._windowed(st):
            host = self.svc.store.get_host(nxt["id"])
            note = self._hold(host) if host else ""
            if note:
                if st["status"] != "waiting" or nxt.get("detail") != note:
                    nxt["detail"] = note
                    st["status"] = "waiting"
                    self._save(st)
                return
        self._spawn(st)

    def _set(self, st, i, step, detail=""):
        with self._lock:
            st["hosts"][i].update(step=step, detail=detail)
            self._save(st)

    def _finish(self, st, status=None, error=None):
        with self._lock:
            if status is not None:
                st["status"] = status
            if error is not None:
                st["error"] = error
            st["finished"] = int(self.clock())
            should_record = not st.get("recorded")
            if should_record:
                st["recorded"] = True
            self._save(st)
        if should_record:
            self._record(st)

    def _record(self, st):
        """One Activity line for the whole run (the per-host detail is already in history.db runs)."""
        parts = []
        for h in st.get("hosts") or []:
            detail = " (%s)" % h["detail"] if h.get("detail") else ""
            parts.append("%s: %s%s" % (h.get("name"), h.get("step"), detail))
        for r in st.get("reboots") or []:
            detail = " (%s)" % r["detail"] if r.get("detail") else ""
            parts.append("%s: reboot %s%s" % (r.get("name"), r.get("step"), detail))
        detail = "; ".join(parts)[:400]
        status = st.get("status")
        if status == "cancelled":
            self.svc._emit("patch_batch_cancelled", ("Update all stopped on request — %s" % detail)[:400])
        elif status == "failed":
            head = "Update all failed: %s" % (st.get("error") or "")
            self.svc._emit("patch_batch_failed", ("%s — %s" % (head, detail))[:400])
        else:
            self.svc._emit("patch_batch_completed", ("Update all finished — %s" % detail)[:400])

    def _run(self, st):
        try:
            phase = st.get("phase") or "main"
            paused = self._updates(st)
            if paused:
                return
            if st["reboot"] and not self._cancel_event.is_set():
                if phase == "canary":  # a failed canary stops the rollout before any restart
                    why = self._canaries_healthy(st)
                    if why:
                        self._stop_wave(st, why)
                        return
                if self._reboots(st):
                    return  # this server is rebooting, or a restart has to wait
            if self._cancel_event.is_set():
                self._skip_rest(st, "stopped on request")
                self._finish(st, "cancelled", st.get("error") or "Stopped on request.")
                return
            if phase == "canary" and "main" in st.get("waves", []):
                why = self._canaries_healthy(st)
                if why:
                    self._stop_wave(st, why)
                    return
                with self._lock:
                    st["status"] = "soaking"
                    st["soak_until"] = int(self.clock()) + int(st.get("soak_hours") or 0) * 3600
                    self._save(st)
                self.svc._emit(
                    "patch_batch_soaking",
                    "Update all: canaries updated (%s); main wave after a %d h soak"
                    % (
                        ", ".join(h["name"] for h in st["hosts"] if h["wave"] == "canary"),
                        st.get("soak_hours") or 0,
                    ),
                )
                return
            self._finish(st, "done")
        except Exception as e:  # noqa: BLE001 - the job reports, never crashes the app
            log.warning(
                "update-all job failed: %s: %s", type(e).__name__, e, exc_info=not isinstance(e, HelperError)
            )
            if st.get("phase") == "canary" and "main" in st.get("waves", []):
                self._stop_wave(st, str(e)[:300])
            else:
                self._finish(st, "failed", str(e)[:300])

    def _updates(self, st):
        from opsdesk.services.patching import PATCH_ENGINE_PACKAGES, SELF_RESTARTERS

        phase = st.get("phase") or "main"
        windows = self._windowed(st)
        for i, h in enumerate(st["hosts"]):
            if h.get("wave", "main") != phase or h.get("step") != "waiting":
                continue
            if self._cancel_event.is_set():
                for j in range(i, len(st["hosts"])):
                    if st["hosts"][j].get("step") == "waiting":
                        self._set(st, j, "skipped", "stopped on request")
                return False
            host = self.svc.store.get_host(h["id"])
            note = self._hold(host) if host and windows else ""
            if note:
                with self._lock:
                    h["detail"] = note
                    st["status"] = "waiting"
                    self._save(st)
                return True
            if not host:
                self._set(st, i, "skipped", "removed from Patching")
                continue
            self._set(st, i, "checking", "dry run")
            try:
                plan = self.svc.dryrun(host, st["mode"])
                by_hand = PATCH_ENGINE_PACKAGES | (SELF_RESTARTERS if is_own_host(host) else frozenset())
                engine = sorted({p["name"] for p in plan.get("packages") or []} & by_hand)
                if engine:
                    self._set(
                        st,
                        i,
                        "skipped",
                        "Docker engine update (%s) needs your OK on its page" % ", ".join(engine),
                    )
                    continue
                if not plan.get("total"):
                    self._set(st, i, "done", "nothing to install any more")
                    continue
                self._set(st, i, "updating", "%d package(s)" % plan["total"])
                result = self.svc.run(host, st["mode"], plan["digest"], actor=st["actor"] or "update-all")
                with_errors = not result.get("ok", True)
                try:
                    self.svc.collect(host)
                except (HelperError, ValueError) as e:
                    log.warning(
                        "update-all: status of %s after its update failed: %s: %s",
                        host.get("name"),
                        type(e).__name__,
                        str(e)[:200],
                    )
                else:
                    self.svc.rematch_cves()
                self._set(
                    st,
                    i,
                    "failed" if with_errors else "done",
                    "%d package(s) updated" % len(result.get("changed") or []),
                )
            except (HelperError, ValueError) as e:
                log.warning("update-all: %s failed: %s: %s", host.get("name"), type(e).__name__, str(e)[:200])
                self._set(st, i, "failed", str(e)[:200])
                if phase == "canary":
                    return False  # the rest of the canaries can wait: the rollout stops here
        return False

    def _reboots(self, st):
        """Reboot this wave's hosts that need it, in rollout order. True when the job ends
        here: this server itself was rebooted, or a restart waits for a window or a pause."""
        phase = st.get("phase") or "main"
        wave = {h["id"]: h.get("wave", "main") for h in st["hosts"]}
        rank = st.get("rank") or {}
        todo = [
            h
            for h in self.reboot_candidates()
            if wave.get(h["id"], "main" if h.get("wave") != "canary" else "canary") == phase
        ]
        todo.sort(key=lambda h: (is_own_host(h), rank.get(h["id"], 10**6), h["name"]))
        st["reboots"] = [r for r in st["reboots"] if r.get("step") != "waiting"]
        seen = {r["id"] for r in st["reboots"]}  # never twice, also after waiting
        failed = {h["id"] for h in st["hosts"] if h.get("step") == "failed"}
        by_hand = set(st.get("by_hand") or [])
        for host in todo:
            if self._cancel_event.is_set():
                return False
            if host["id"] in seen:
                continue
            entry = {"id": host["id"], "name": host["name"], "step": "rebooting", "detail": ""}
            st["reboots"].append(entry)
            why = ""
            if host["id"] in by_hand:
                why = "restart it by hand: this server runs on it"
            elif host["id"] in failed:
                why = "its update failed"
            if why:
                entry.update(step="skipped", detail=why)
                self._save(st)
                continue
            note = self._hold(host) if self._windowed(st) else ""
            if note:
                entry.update(step="waiting", detail=note)
                st["status"] = "waiting"
                self._save(st)
                return True
            if host.get("kind") == "local":
                entry.update(step="rebooting", detail="OpsDesk restarts with it; reload in a few minutes")
                self._finish(st, "done")
                self.svc.reboot_now(host, actor=st["actor"] or "update-all")
                return True
            self._save(st)
            try:
                self.svc.reboot_now(host, actor=st["actor"] or "update-all")
            except (HelperError, ValueError) as e:
                log.warning(
                    "update-all: reboot of %s failed: %s: %s", host["name"], type(e).__name__, str(e)[:200]
                )
                entry.update(step="failed", detail=str(e)[:200])
                self._save(st)
                raise RuntimeError("stopped: %s could not be rebooted" % host["name"]) from None
            deadline = self.clock() + REBOOT_WAIT_SECS
            while True:
                self.sleep(10)
                self.svc._watch_pending(host)
                if self._cancel_event.is_set():
                    entry.update(step="stopped", detail="stop requested; no longer waiting")
                    self._save(st)
                    return False
                if not self.svc.store.pending_reboots(host["id"]):
                    last: dict = next(
                        (r for r in self.svc.store.runs(host["id"], 5) if r["kind"] == "reboot"), {}
                    )
                    ok = last.get("result") == "ok"
                    entry.update(step="done" if ok else "failed", detail=last.get("summary") or "")
                    self._save(st)
                    if not ok:
                        raise RuntimeError("stopped: %s did not come back" % host["name"])
                    break
                if self.clock() > deadline:
                    entry.update(step="failed", detail="did not come back within 16 minutes")
                    self._save(st)
                    raise RuntimeError("stopped: %s did not come back" % host["name"])
        return False
