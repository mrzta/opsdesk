"""Maintenance calendar and freeze periods (docs/PATCHING.md §12).

A freeze is a range of calendar days (this server's local time, inclusive) with a reason.
While one is active:
- OpsDesk starts no automatic patching or reboots (rollout waves wait, weekday reboots are
  skipped);
- hosts whose updates OpsDesk manages have their own automatic updates paused: a frozen
  copy of their policy (OS updates off, container stacks notify-only, no auto reboot) is
  written to them, and their real policy is written back when the freeze ends;
- manual runs and reboots still work, but only with an override reason, which is logged.

The calendar is the next 14 days as a plain list grouped by day.
"""

import copy
import datetime
import logging

from opsdesk.errors import HelperError

log = logging.getLogger(__name__)

DAYS = 14
REASON_MAX = 200


def _day(epoch):
    return datetime.datetime.fromtimestamp(int(epoch)).date()


def _parse_date(text, what):
    try:
        return datetime.date.fromisoformat(str(text or "").strip())
    except ValueError:
        raise ValueError("%s must be a date (YYYY-MM-DD)." % what) from None


def frozen_policy(policy):
    """The policy a host runs during a freeze: checks continue, nothing changes by itself."""
    p = copy.deepcopy(policy)
    p["os_updates"] = "off"
    p["auto_reboot"] = "never"
    stacks = p.get("stacks") or {}
    if stacks.get("mode") == "auto":
        stacks["mode"] = "notify"
    stacks["per_stack"] = {
        k: ("notify" if v == "auto" else v) for k, v in (stacks.get("per_stack") or {}).items()
    }
    p["stacks"] = stacks
    return p


class Freezes:
    def __init__(self, svc):
        self.svc = svc
        self.store = svc.store

    # ------------------------------------------------------------------ periods
    def add(self, start, end, reason):
        s, e = _parse_date(start, "Start"), _parse_date(end, "End")
        if e < s:
            raise ValueError("The pause must end on or after its start.")
        if (e - s).days > 90:
            raise ValueError("A pause can be at most 90 days long.")
        if e < _day(self.svc._now()):
            raise ValueError("That pause is already over.")
        reason = str(reason or "").strip()
        if not reason:
            raise ValueError("Say why (for example: launch week).")
        fid = self.store.add_freeze(s.isoformat(), e.isoformat(), reason[:REASON_MAX], now=self.svc._now())
        self.svc._emit("patch_freeze_added", "Freeze %s to %s: %s" % (s, e, reason[:REASON_MAX]))
        return fid

    def delete(self, freeze_id):
        if not self.store.delete_freeze(freeze_id):
            raise ValueError("No such pause.")
        self.svc._emit("patch_freeze_removed", "Freeze %s removed" % freeze_id)

    def active(self, epoch=None):
        """The freeze covering this moment (server local date), or None."""
        today = _day(self.svc._now() if epoch is None else epoch).isoformat()
        for f in self.store.freezes():
            if f["start"] <= today <= f["end"]:
                return f
        return None

    def upcoming(self):
        today = _day(self.svc._now()).isoformat()
        return [f for f in self.store.freezes() if f["end"] >= today]

    def check(self, override, at=None):
        """For a manual action during a freeze: the override reason, or ValueError."""
        f = self.active(at)
        if f is None:
            return ""
        reason = str(override or "").strip()
        if not reason:
            raise ValueError(
                "Updates are paused until %s (%s): give a reason to update anyway." % (f["end"], f["reason"])
            )
        return reason[:REASON_MAX]

    # ------------------------------------------------------------------ host side
    def pausable(self, host):
        """Is this a host whose own automatic updates a freeze pauses?"""
        return (
            not host.get("detached")
            and not self.svc.is_app(host)
            and host.get("updates_owner") != "host"
            and host.get("supported", 1)
        )

    def _pausable(self):
        """The hosts whose own automatic updates a freeze pauses."""
        return [h for h in self.store.hosts() if self.pausable(h)]

    def not_paused(self):
        """Names of the hosts not paused yet although a freeze is active (enforce() retries them)."""
        if self.active() is None:
            return []
        return sorted(h["name"] for h in self._pausable() if not h.get("frozen"))

    def enforce(self):
        """Collector pass: pause hosts' own automatic updates during a freeze, restore after."""
        active = self.active() is not None
        for host in self._pausable():
            if bool(host.get("frozen")) == active:
                continue
            policy = self.svc.policy_of(host)
            body = frozen_policy(policy) if active else policy
            try:
                self._write(host, body)
            except (HelperError, ValueError) as e:  # retried on the next pass
                log.warning(
                    "%s automatic updates on %s for a freeze failed: %s",
                    "pausing" if active else "restoring",
                    host["name"],
                    str(e)[:200],
                )
                continue
            self.store.set_host_frozen(host["id"], active, now=self.svc._now())
            what = "paused for the pause period" if active else "restored after the pause period"
            self.store.record_run(
                host["id"],
                "policy",
                "freeze" if active else "unfreeze",
                "ok",
                summary="Automatic updates %s" % what,
                actor="opsdesk",
                now=self.svc._now(),
            )
            log.info("automatic updates on %s %s", host["name"], what)

    def _write(self, host, policy):
        import json

        from opsdesk.services.patching import patch_validate_policy

        policy = self.svc._for_host(host, patch_validate_policy(policy))
        if self.svc.is_app(host):
            return {"ok": True}
        if self.svc.backend == "fake":
            return {"ok": True}
        if self.svc._is_remote(host):
            return self.svc._remote_op(host, "patch-policy-apply", input_obj=policy, timeout=300)
        return self.svc.helper.json("patch-policy-apply", input=json.dumps(policy).encode())

    # ------------------------------------------------------------------ calendar
    def calendar(self, batch_state=None):
        """[{date, label, items: [{time, text, kind, host_id}]}] for the next DAYS days."""
        now = self.svc._now()
        first = _day(now)
        days = [first + datetime.timedelta(days=i) for i in range(DAYS)]
        items: dict[datetime.date, list[dict]] = {d: [] for d in days}

        def add(epoch, text, kind, host=None):
            d = _day(epoch)
            if d in items:
                items[d].append(
                    {
                        "ts": int(epoch),
                        "time": datetime.datetime.fromtimestamp(int(epoch)).strftime("%H:%M"),
                        "text": text,
                        "kind": kind,
                        "host_id": (host or {}).get("id", ""),
                    }
                )

        freezes = self.upcoming()
        frozen_days = {}
        for f in freezes:
            for d in days:
                if f["start"] <= d.isoformat() <= f["end"]:
                    frozen_days[d] = f
        hosts = [h for h in self.store.hosts() if not h.get("detached") and not self.svc.is_app(h)]
        for d in days:
            windows: dict[tuple, list[str]] = {}
            for h in hosts:
                pol = self.svc.policy_of(h)
                if pol.get("os_updates") == "off" or h.get("updates_owner") == "host":
                    continue
                w = pol.get("window") or {}
                key = (w.get("start") or "03:00", w.get("end") or "05:00", pol.get("os_updates"))
                windows.setdefault(key, []).append(h["name"])
            for (start, end, what), names in sorted(windows.items()):
                hh, mm = (int(x) for x in start.split(":"))
                at = datetime.datetime.combine(d, datetime.time(hh, mm)).timestamp()
                if d in frozen_days:
                    text = "Paused, no automatic updates: %s" % ", ".join(sorted(names))
                    add(at, text, "frozen")
                else:
                    text = "Update window %s–%s, %s updates: %s" % (
                        start,
                        end,
                        what,
                        ", ".join(sorted(names)),
                    )
                    add(at, text, "window")
        for h in hosts:
            for run in self.store.pending_reboots(h["id"]):
                checks = run.get("checks") or {}
                if run.get("action") == "scheduled" and checks.get("expected_at"):
                    at = int(checks["expected_at"])
                    note = " — during a pause" if self.active(at) else ""
                    add(at, "%s reboots (scheduled)%s" % (h["name"], note), "reboot", h)
        for s in self.store.vm_snaps(live_only=True, limit=500):
            if s["state"] in ("kept", "rolled_back") and s["expires"]:
                host = self.store.get_host(s["host_id"]) or {}
                add(
                    s["expires"],
                    "Snapshot %s of %s is deleted" % (s["name"], host.get("name", "?")),
                    "snapshot",
                    host,
                )
        st = batch_state or {}
        if st.get("status") == "soaking" and st.get("soak_until"):
            add(st["soak_until"], "Update all: canary soak ends, main wave starts in its windows", "wave")
        out = []
        for d in days:
            label = (
                "Today"
                if d == first
                else ("Tomorrow" if d == first + datetime.timedelta(days=1) else d.strftime("%A"))
            )
            out.append(
                {
                    "date": d.isoformat(),
                    "label": "%s, %s" % (label, d.strftime("%d %b")),
                    "freeze": frozen_days.get(d),
                    "entries": sorted(items[d], key=lambda i: i["ts"]),
                }
            )
        return out
