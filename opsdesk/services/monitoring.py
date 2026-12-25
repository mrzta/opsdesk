"""Live host monitoring: collection, history views and explaining alerts.

Hosts are the machines the Patching tab already manages. The minute collector takes one
small `metrics` sample per host (local in-process, remote over the shared SSH layer) and
stores it in history.db. Pages read only the stored samples; the live stream can ask for
one fresh sample for the host being watched.
"""

import concurrent.futures
import logging
import re
import time
from typing import Any

from opsdesk import alerts as alertmod
from opsdesk import remote_hosts
from opsdesk.errors import HelperError
from opsdesk.formatting import human_bytes
from opsdesk.logging_setup import best_effort
from opsdesk.monitoring_store import FLEET_RULES_KEY, MonitoringStore
from opsdesk.services.healing import WAIT

log = logging.getLogger("opsdesk.monitoring")

DEFAULT_RULES = {
    "cpu": 90.0,
    "cpu_for": 180,
    "mem": 90.0,
    "mem_for": 300,
    "disk_warn": 85.0,
    "disk_critical": 95.0,
    "load_mult": 2.0,
    "load_for": 300,
    "unreachable_for": 180,
    "services": [],
    "notify_mode": "default",
    "notify_topic": "",
}
# an alert that is not (or no longer) there
CLEARED = {"acked": 0, "acked_by": "", "opened_at": 0, "last_sent": 0, "snoozed": 0, "text": ""}
SERVICE_RE = re.compile(r"^[a-z0-9][a-z0-9@_.-]{0,63}$")


NOT_CONNECTED = "not connected"


def _is_app(host) -> bool:
    return bool(host) and host.get("transport") == "app"


def _demo_metrics(host, now):
    name = (host.get("name") or "").lower()
    if "oldpi" in name:
        raise HelperError("connection timed out")
    from devtools import fakesys

    return fakesys.fake_host_metrics(host.get("name") or "local", now, app=_is_app(host))


def parse_rules_form(form):
    """Validate a rules form (host or fleet defaults). Raises ValueError with a plain message."""
    rules: dict[str, Any] = dict(DEFAULT_RULES)
    ranges = {
        "cpu": (1, 100, "CPU %"),
        "mem": (1, 100, "Memory %"),
        "disk_warn": (1, 99, "Disk warning %"),
        "disk_critical": (2, 100, "Disk critical %"),
        "load_mult": (0.1, 100, "Load multiplier"),
    }
    for key, (lo, hi, label) in ranges.items():
        raw = form.get(key, "")
        if raw == "":
            continue
        try:
            val = float(raw)
        except ValueError:
            raise ValueError("%s must be a number" % label) from None
        if not lo <= val <= hi:
            raise ValueError("%s must be between %s and %s" % (label, lo, hi))
        rules[key] = val
    for key, label in (
        ("cpu_for", "CPU minutes"),
        ("mem_for", "Memory minutes"),
        ("load_for", "Load minutes"),
        ("unreachable_for", "Unreachable minutes"),
    ):
        raw = form.get(key, "")
        if raw == "":
            continue
        try:
            minutes = float(raw)
        except ValueError:
            raise ValueError("%s must be a number" % label) from None
        if not 0 <= minutes <= 60:
            raise ValueError("%s must be between 0 and 60" % label)
        rules[key] = int(round(minutes * 60))
    if rules["disk_critical"] <= rules["disk_warn"]:
        raise ValueError("Disk critical must be higher than the disk warning")
    raw_services = str(form.get("services") or "").replace(",", "\n")
    services = []
    for line in raw_services.splitlines():
        unit = line.strip().removesuffix(".service")
        if not unit:
            continue
        if not SERVICE_RE.match(unit):
            raise ValueError("Service names may only contain letters, digits, @ . _ -")
        if unit not in services:
            services.append(unit)
    if len(services) > 12:
        raise ValueError("At most 12 extra services per host")
    rules["services"] = services
    mode = str(form.get("notify_mode") or "default").strip()
    if mode not in ("default", "silent", "topic"):
        raise ValueError("Notification mode must be default, silent or topic")
    topic = str(form.get("notify_topic") or "").strip()
    if topic and not re.match(r"^[A-Za-z0-9_-]{1,64}$", topic):
        raise ValueError("ntfy topic may only contain letters, digits, _ and -")
    if mode == "topic" and not topic:
        raise ValueError("Enter an ntfy topic when using the topic override")
    rules["notify_mode"] = mode
    rules["notify_topic"] = topic if mode == "topic" else ""
    return rules


class MonitoringService:
    def __init__(self, config, helper, clock, patching, record_event=None):
        self.config = config
        self.helper = helper
        self.clock = clock
        self.patching = patching
        self.store = MonitoringStore(config.history_db)
        self._storage_stats: tuple[float, dict] = (0.0, {})
        self.record_event = record_event
        self.buttons: Any = None  # (message, now): adds what can be done about an alert to it
        self.healing: Any = None  # the self-healing rules, which may hold an alert back while they try a fix
        self._timings: dict[str, float] = {}
        self._seeded = False
        self._failing: set[str] = set()  # hosts whose last collection failed (logged once per streak)

    def _now(self):
        return int(self.clock.time())

    def _emit(self, etype, detail, client=None):
        if self.record_event is not None:
            try:
                self.record_event(self._now(), etype, detail, client)
            except Exception as e:  # noqa: BLE001
                log.warning("event %s was not recorded: %s: %s", etype, type(e).__name__, str(e)[:200])

    def hosts(self):
        self.patching.ensure_local()
        self._seed_demo()
        return self.patching.store.hosts()

    def _seed_demo(self):
        if self.config.backend != "fake" or self._seeded:
            return
        self._seeded = True
        from devtools import fakesys

        now = self._now()
        for h in self.patching.store.hosts():
            if self.store.latest(h["id"]) is not None:
                continue
            for hours in range(24, 0, -1):
                ts = now - hours * 3600
                self.store.record(
                    h["id"], fakesys.fake_host_metrics(h.get("name") or "local", ts), now=ts, fetch_secs=0.2
                )
            for minutes in (10, 5, 2, 1):
                ts = now - minutes * 60
                self.store.record(
                    h["id"],
                    fakesys.fake_host_metrics(h.get("name") or "local", ts),
                    now=ts,
                    fetch_secs=0.2,
                )
            try:
                payload = _demo_metrics(h, now)
                self.store.record(h["id"], payload, ok=True, now=now, fetch_secs=0.2)
            except Exception as e:  # noqa: BLE001
                log.warning("demo metrics for %s failed: %s: %s", h.get("name"), type(e).__name__, e)
                self.store.record(h["id"], {}, ok=False, error=str(e), now=now, fetch_secs=0.2)

    def host(self, host_id):
        hosts = self.hosts()
        for h in hosts:
            if h["id"] == host_id or h["name"] == host_id or h.get("address") == host_id:
                return h
        return None

    # ---------------------------------------------------------- collection
    def fetch(self, host, timeout=20):
        if self.config.backend == "fake":
            return _demo_metrics(host, self._now())
        if _is_app(host):
            raise HelperError("%s sends its own metrics." % (host.get("name") or "The PC"))
        services = list(self.rules_for(host).get("services") or [])
        if host.get("kind") == "local":
            if services:
                return self.helper.json("metrics", "services=" + ",".join(services))
            return self.helper.json("metrics")
        return remote_hosts.run_remote(
            self.config.state,
            host,
            "metrics",
            input_obj={"services": services} if services else {},
            timeout=timeout,
        )

    def collect_host(self, host, timeout=20):
        if _is_app(host):
            # Windows metrics arrive from POST /api/agent/metrics, never over SSH.
            return None
        started = time.monotonic()
        now = self._now()
        try:
            payload = dict(self.fetch(host, timeout=timeout) or {})
            secs = round(time.monotonic() - started, 2)
            payload["fetch_secs"] = secs
            self.store.record(host["id"], payload, ok=True, now=now, fetch_secs=secs)
            self._timings[host["id"]] = secs
            if host["id"] in self._failing:
                self._failing.discard(host["id"])
                log.warning("metrics for %s are back (%.1f s)", host.get("name"), secs)
            elif secs > 5:
                log.info("metrics for %s were slow: %.1f s", host.get("name"), secs)
        except Exception as e:  # noqa: BLE001 - one unreachable host never stops the fleet
            msg = str(e)[:300]
            secs = round(time.monotonic() - started, 2)
            if host["id"] not in self._failing:
                self._failing.add(host["id"])
                log.warning(
                    "metrics for %s (%s) failed after %.1f s (repeats are silent until it recovers): %s: %s",
                    host.get("name"),
                    host.get("kind"),
                    secs,
                    type(e).__name__,
                    msg,
                )
            prev = self.store.latest(host["id"])
            payload = (prev or {}).get("payload") or {}
            self.store.record(host["id"], {}, ok=False, error=msg, now=now, fetch_secs=secs)
            self._timings[host["id"]] = secs
            with best_effort(log, "alerts for an unreachable server"):
                self.evaluate_alerts(host, payload, ok=False, error=msg, now=now)
            return None
        try:
            self.evaluate_alerts(host, payload, ok=True, error="", now=now)
        except Exception as e:  # noqa: BLE001 - alerting must not turn a good sample into an outage
            log.warning("metrics alert evaluation for %s failed: %s", host.get("name"), e)
        return payload

    def collect_all(self, timeout=20):
        hosts = self.hosts()
        results: dict[str, dict | None] = {}
        if not hosts:
            return results
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(hosts)) as pool:
            fut = {pool.submit(self.collect_host, h, timeout): h for h in hosts}
            for f in concurrent.futures.as_completed(fut):
                h = fut[f]
                try:
                    results[h["id"]] = f.result()
                except Exception as e:  # noqa: BLE001
                    results[h["id"]] = None
                    log.warning("metrics for %s failed: %s", h.get("name"), e)
        return results

    def live(self, host_id):
        host = self.host(host_id)
        if not host:
            return None
        if _is_app(host):
            latest = self.store.latest(host["id"]) or {}
            return dict(latest.get("payload") or {})
        started = time.monotonic()
        payload = dict(self.fetch(host) or {})
        secs = round(time.monotonic() - started, 2)
        payload["fetch_secs"] = secs
        self.store.record(host["id"], payload, ok=True, now=self._now(), fetch_secs=secs)
        return payload

    def record_agent_metrics(self, host, payload, now=None):
        """A PC posted a checked metrics sample: store it like any other host sample."""
        now = int(self._now() if now is None else now)
        payload = dict(payload or {})
        payload["fetch_secs"] = 0.0
        self.store.record(host["id"], payload, ok=True, now=now, fetch_secs=0.0)
        self._timings[host["id"]] = 0.0
        self._failing.discard(host["id"])
        try:
            self.evaluate_alerts(host, payload, ok=True, error="", now=now)
        except Exception as e:  # noqa: BLE001
            log.warning("metrics alert evaluation for %s failed: %s", host.get("name"), e)

    def mark_not_connected(self, host, now=None):
        """A PC closed its connection: it is off or signed out, not failing."""
        if not _is_app(host):
            return
        now = int(self._now() if now is None else now)
        self.store.record(host["id"], {}, ok=False, error=NOT_CONNECTED, now=now, fetch_secs=0.0)
        try:
            self.evaluate_alerts(host, {}, ok=False, error=NOT_CONNECTED, now=now)
        except Exception as e:  # noqa: BLE001
            log.warning("not-connected alert evaluation for %s failed: %s", host.get("name"), e)

    # ---------------------------------------------------------- rules
    def rules_for(self, host):
        rules: dict[str, Any] = dict(DEFAULT_RULES)
        rules.update(self.store.rules(FLEET_RULES_KEY) or {})
        rules.update(self.store.rules(host["id"]) or {})
        rules["services"] = list(rules.get("services") or [])
        return rules

    def fleet_rules(self):
        rules: dict[str, Any] = dict(DEFAULT_RULES)
        rules.update(self.store.rules(FLEET_RULES_KEY) or {})
        rules["services"] = list(rules.get("services") or [])
        return rules

    def save_rules(self, host_id, form, now=None):
        rules = parse_rules_form(form)
        self.store.save_rules(host_id, rules, now=now)
        return rules

    # ---------------------------------------------------------- views
    def state_of(self, host, latest):
        if latest is None:
            return "unknown"
        if not latest.get("ok", True):
            if _is_app(host) and str(latest.get("error") or "") == NOT_CONNECTED:
                return "not_connected"
            return "down"
        payload = latest.get("payload") or {}
        rules = self.rules_for(host)
        cpu = float(payload.get("cpu") or 0)
        mem = float((payload.get("mem") or {}).get("pct") or 0)
        disk = payload.get("disk") or {}
        worst = disk.get("worst") or disk.get("root") or {}
        disk_pct = float(worst.get("pct") or 0)
        if cpu >= rules["cpu"] or mem >= rules["mem"] or disk_pct >= rules["disk_warn"]:
            return "warning"
        failed = any(s.get("state") == "failed" for s in payload.get("services") or [])
        return "warning" if failed else "ok"

    def fleet(self):
        hosts = self.hosts()
        now = self._now()
        rows = []
        for h in hosts:
            latest = self.store.latest(h["id"])
            payload = (latest or {}).get("payload") or {}
            age = now - int(latest["ts"]) if latest else None
            ok = bool(latest and latest.get("ok", True))
            down_for = None
            if latest and not ok:
                down_since = int(latest.get("down_since") or latest["ts"])
                down_for = max(0, now - down_since)
            worst = (payload.get("disk") or {}).get("worst") or (payload.get("disk") or {}).get("root") or {}
            rows.append(
                {
                    "host": h,
                    "latest": latest,
                    "payload": payload,
                    "ok": ok,
                    "error": (latest or {}).get("error") or "",
                    "state": self.state_of(h, latest),
                    "age": age,
                    "age_label": _age(age),
                    "down_for": down_for,
                    "down_label": _duration(down_for),
                    "fetch_secs": (latest or {}).get("fetch_secs"),
                    "cpu": payload.get("cpu") or 0,
                    "mem": (payload.get("mem") or {}).get("pct") or 0,
                    "disk": worst.get("pct") or 0,
                    "disk_mount": worst.get("mount") or "/",
                    "spark": self.spark(h["id"]),
                }
            )
        order = {"down": 0, "warning": 1, "unknown": 2, "not_connected": 3, "ok": 4}
        rows.sort(
            key=lambda r: (
                order.get(r["state"], 9),
                -float(r["cpu"]) if r["ok"] else 0,
                -float(r["mem"]),
                r["host"]["name"],
            )
        )
        return rows

    def spark(self, host_id):
        now = self._now()
        h0 = now - (now % 3600)
        rows = self.store.samples(host_id, now - 24 * 3600)
        buckets: dict[int, list[float]] = {}
        for r in rows:
            b = (int(r["ts"]) // 3600) * 3600
            buckets.setdefault(b, []).append(float(r["cpu"] or 0))
        return [round(max(buckets.get(h0 - (23 - i) * 3600, [0.0])), 1) for i in range(24)]

    def host_view(self, host, range_key="1h"):
        if range_key not in ("1h", "24h", "7d"):
            range_key = "1h"
        latest = self.store.latest(host["id"])
        payload = (latest or {}).get("payload") or {}
        now = self._now()
        ok = bool(latest and latest.get("ok", True))
        age = now - int(latest["ts"]) if latest else None
        last_good_ts = int((latest or {}).get("last_good_ts") or 0)
        stale_age = now - last_good_ts if last_good_ts else None
        down_since = int((latest or {}).get("down_since") or 0)
        return {
            "host": host,
            "latest": latest,
            "payload": payload,
            "ok": ok,
            "error": (latest or {}).get("error") or "",
            "state": self.state_of(host, latest),
            "age": age,
            "age_label": _age(age),
            "stale_age": stale_age,
            "stale_age_label": _age(stale_age),
            "down_for": max(0, now - down_since) if (latest and not ok and down_since) else None,
            "down_label": _duration(max(0, now - down_since)) if (latest and not ok and down_since) else "",
            "fetch_secs": (latest or {}).get("fetch_secs"),
            "rules": self.rules_for(host),
            "range_key": range_key,
            "series": self.store.series(host["id"], range_key, now),
            "spark": self.spark(host["id"]),
            "maintenance": self.maintenance_until(host["id"], now),
            "retention": self.store.retention(),
        }

    # ---------------------------------------------------------- alerts
    def _conditions(self, host, payload, rules, ok, error, now):
        name = host.get("name") or host["id"]
        conditions: dict[str, tuple[str, str]] = {}
        if not ok:
            # A PC that is off or signed out is "not connected"; only a rule asking for it alerts.
            if _is_app(host) and error == NOT_CONNECTED and not rules.get("alert_not_connected"):
                return conditions
            minutes = max(1, round(rules["unreachable_for"] / 60))
            detail = "No answer from %s for %d minutes%s." % (
                name,
                minutes,
                (": " + error) if error else "",
            )
            conditions["unreachable"] = ("%s is unreachable" % name, detail)
            return conditions
        cpu = float(payload.get("cpu") or 0)
        mem = float((payload.get("mem") or {}).get("pct") or 0)
        disk = payload.get("disk") or {}
        worst = disk.get("worst") or disk.get("root") or {}
        disk_pct = float(worst.get("pct") or 0)
        load1 = float((payload.get("load") or {}).get("one") or 0)
        vcpus = int((payload.get("host") or {}).get("vcpus") or 1)
        procs = payload.get("processes") or []
        top_cpu = procs[0] if procs else {}
        top_mem = max(procs, key=lambda p: float(p.get("mem") or 0)) if procs else {}
        if cpu >= rules["cpu"]:
            detail = "CPU above %s%% on %s for %d minutes. Most is used by %s: %s%%." % (
                _trim(rules["cpu"]),
                name,
                round(rules["cpu_for"] / 60),
                _program(top_cpu),
                top_cpu.get("cpu", 0),
            )
            conditions["cpu"] = ("CPU high on %s" % name, detail)
        if mem >= rules["mem"]:
            detail = "Memory above %s%% on %s for %d minutes (%s of %s). Most is used by %s: %s." % (
                _trim(rules["mem"]),
                name,
                round(rules["mem_for"] / 60),
                human_bytes((payload.get("mem") or {}).get("used") or 0),
                human_bytes((payload.get("mem") or {}).get("total") or 0),
                _program(top_mem),
                human_bytes(top_mem.get("mem") or 0),
            )
            conditions["mem"] = ("Memory high on %s" % name, detail)
        if disk_pct >= rules["disk_critical"]:
            detail = "Disk %s on %s %s%% full (%s of %s). %s" % (
                worst.get("mount") or "/",
                name,
                _trim(disk_pct),
                human_bytes(worst.get("used") or 0),
                human_bytes(worst.get("total") or 0),
                self._disk_growth(host["id"], worst, now),
            )
            conditions["disk_critical"] = ("Disk critical on %s" % name, detail.strip())
        elif disk_pct >= rules["disk_warn"]:
            detail = "Disk %s on %s %s%% full (%s of %s). %s" % (
                worst.get("mount") or "/",
                name,
                _trim(disk_pct),
                human_bytes(worst.get("used") or 0),
                human_bytes(worst.get("total") or 0),
                self._disk_growth(host["id"], worst, now),
            )
            conditions["disk"] = ("Disk filling on %s" % name, detail.strip())
        if load1 >= rules["load_mult"] * vcpus:
            detail = "Load above %s x vCPUs (%s) on %s for %d minutes (now %s)." % (
                _trim(rules["load_mult"]),
                _trim(rules["load_mult"] * vcpus),
                name,
                round(rules["load_for"] / 60),
                load1,
            )
            conditions["load"] = ("Load high on %s" % name, detail)
        for svc in payload.get("services") or []:
            if svc.get("state") != "failed":
                continue
            detail = "Service %s failed on %s." % (svc.get("name"), name)
            conditions["service:" + str(svc.get("name"))] = (
                "Service %s failed on %s" % (svc.get("name"), name),
                detail,
            )
        return conditions

    def _disk_growth(self, host_id, worst, now):
        mount = worst.get("mount") or "/"
        if mount != "/":  # only the root filesystem is sampled over time
            return ""
        samples = self.store.samples(host_id, now - 86400)
        if len(samples) < 2:
            return ""
        total = float(worst.get("total") or 0)
        delta = float(samples[-1]["disk_root"]) - float(samples[0]["disk_root"])
        if total <= 0 or delta <= 0.2:
            return ""
        growth = human_bytes(int(total * delta / 100.0))
        return "Biggest growth in 24 h: %s on %s." % (growth, mount)

    def _send(self, host, rules, msg):
        """Send one alert using this host/fleet notification override when configured."""
        mode = rules.get("notify_mode") or "default"
        if mode == "silent":
            return []
        settings = alertmod.load_settings(self.config.alerts_file)
        if mode == "topic" and rules.get("notify_topic"):
            ntfy_cfg = dict(settings.get("ntfy") or {})
            if ntfy_cfg.get("enabled") and ntfy_cfg.get("server"):
                ntfy_cfg["topic"] = rules["notify_topic"]
                return alertmod.send_to_destinations({**settings, "ntfy": ntfy_cfg}, msg)
        return alertmod.send_to_destinations(settings, msg)

    def maintenance_until(self, host_id, now=None):
        now = self._now() if now is None else int(now)
        row = self.store.maintenance(host_id)
        if row and int(row.get("until") or 0) > now:
            return row
        return None

    def evaluate_alerts(self, host, payload, ok=True, error="", now=None):
        now = int(self._now() if now is None else now)
        rules = self.rules_for(host)
        name = host.get("name") or host["id"]
        conditions = self._conditions(host, payload, rules, ok, error, now)
        previous = self.store.alert_state(host["id"])
        maint = self.maintenance_until(host["id"], now)
        paused = bool(maint)
        # Conditions that cleared resolve first (only notify if they actually fired). A host that
        # did not answer has not shown that anything else is fine: leave its other alerts as they are.
        if ok:
            for key, st in previous.items():
                if key in conditions or not st.get("active"):
                    continue
                self.store.set_alert(host["id"], key, False, **CLEARED)
                if st.get("last_sent") and not paused:
                    title = self._title(host, key)
                    start = _clock_time(int(st.get("opened_at") or now))
                    end = _clock_time(now)
                    acked = (
                        ", acknowledged" + (" by " + st["acked_by"] if st.get("acked_by") else "")
                        if st.get("acked")
                        else ""
                    )
                    self._emit(
                        "machine_alert_resolved",
                        "%s, %s-%s%s" % (title, start, end, acked),
                        client=name,
                    )
                    normal = "%s on %s is back to normal." % (
                        key.replace("service:", "Service "),
                        name,
                    )
                    msg = {
                        "key": "machine_resolved:" + key,
                        "tag": "machine:%s:%s" % (host["id"], key),
                        "kind": "resolved",
                        "title": "Resolved: %s" % title,
                        "message": normal,
                    }
                    try:
                        self._send(host, rules, msg)
                    except Exception as e:  # noqa: BLE001
                        log.warning(
                            "resolved alert for %s (%s) was not sent: %s: %s",
                            name,
                            key,
                            type(e).__name__,
                            str(e)[:200],
                        )
        for key, (title, detail) in conditions.items():
            st = previous.get(key, {"active": 0, **CLEARED})
            if not st.get("active"):
                st = {**CLEARED, "active": 1, "opened_at": now}
                self.store.set_alert(host["id"], key, True, **{**CLEARED, "opened_at": now})
            wait = {
                "cpu": rules["cpu_for"],
                "mem": rules["mem_for"],
                "load": rules["load_for"],
                "unreachable": rules["unreachable_for"],
            }.get(key, 0)
            snoozed = int(st.get("snoozed") or 0)  # said again when that is over
            if st.get("acked") or paused or now < snoozed or (st.get("last_sent") and not snoozed):
                continue
            if now - int(st.get("opened_at") or now) < wait:
                continue
            said = self._healing_says(host, key, payload, int(st.get("opened_at") or now))
            if said is WAIT:
                continue
            detail = " ".join(x for x in (detail, said) if x)
            msg = {
                "key": "machine:" + key,
                "tag": "machine:%s:%s" % (host["id"], key),
                "kind": "alert",
                "title": title,
                "message": detail,
            }
            # Saved before it is sent: a tap on the message must find its alert, and is not overwritten.
            self.store.set_alert(host["id"], key, True, last_sent=now, snoozed=0, text=detail)
            try:
                if self.buttons is not None:
                    self.buttons(msg, now)
                self._send(host, rules, msg)
            except Exception as e:  # noqa: BLE001
                log.warning("machine alert delivery failed: %s", e)
            self._emit("machine_alert", "%s - %s" % (title, detail), client=name)

    def _healing_says(self, host, key, payload, since):
        if self.healing is None:
            return ""
        if key.startswith("service:"):
            return self.healing.verdict("unit", key.partition(":")[2], host["id"], since)
        if key in ("disk", "disk_critical"):
            pct = float(((payload.get("disk") or {}).get("worst") or {}).get("pct") or 0)
            return self.healing.verdict("disk", "", host["id"], since, pct)
        return ""

    def _title(self, host, key):
        name = host.get("name") or host["id"]
        return {
            "cpu": "CPU high on %s" % name,
            "mem": "Memory high on %s" % name,
            "disk": "Disk filling on %s" % name,
            "disk_critical": "Disk critical on %s" % name,
            "load": "Load high on %s" % name,
            "unreachable": "%s is unreachable" % name,
        }.get(
            key,
            ("Service %s failed on %s" % (key.split(":", 1)[1], name)) if key.startswith("service:") else key,
        )

    def ack(self, host_id, key, by="admin"):
        self.store.set_alert(host_id, key, True, acked=1, acked_by=str(by)[:80])
        host = self.host(host_id)
        name = (host or {}).get("name") or host_id
        self._emit(
            "machine_ack",
            "%s acknowledged by %s" % (self._title(host or {"name": name}, key), by),
            client=name,
        )

    # ---------------------------------------------------------- maintenance / storage
    def pause_alerts(self, host_id, minutes, reason="", now=None):
        now = self._now() if now is None else int(now)
        minutes = int(minutes)
        if minutes <= 0:
            return self.store.set_maintenance(host_id, 0, "")
        if minutes > 7 * 24 * 60:
            raise ValueError("Pause at most 7 days (10080 minutes)")
        return self.store.set_maintenance(host_id, now + minutes * 60, reason)

    def storage_stats(self):
        """Counting walks every row and the live view asks every few seconds: a minute old is fine."""
        at, stats = self._storage_stats
        if not stats or time.monotonic() - at > 60:
            stats = self.store.storage_stats()
            self._storage_stats = (time.monotonic(), stats)
        return dict(stats)

    def save_retention(self, raw_hours, hourly_days, prune=False, now=None):
        if not 1 <= int(raw_hours) <= 168:
            raise ValueError("Raw sample retention must be 1-168 hours")
        if not 1 <= int(hourly_days) <= 365:
            raise ValueError("Hourly retention must be 1-365 days")
        ret = self.store.set_retention(raw_hours, hourly_days)
        deleted = self.store.prune_now(now) if prune else None
        self._storage_stats = (0.0, {})
        return {"retention": ret, "deleted": deleted}


def _program(row):
    """A program for a message: "Plex Transcoder in plex", with its container when it runs in one."""
    return row.get("name", "?") + (" in %s" % row["app"] if row.get("app") else "")


def _trim(value):
    num = float(value)
    return str(int(num)) if num == int(num) else ("%.1f" % num)


def _clock_time(ts):
    return time.strftime("%H:%M", time.localtime(int(ts)))


def _duration(secs):
    if secs is None:
        return ""
    secs = max(0, int(secs))
    if secs < 60:
        return "%d s" % secs
    if secs < 3600:
        return "%d min" % (secs // 60)
    if secs < 86400:
        return "%d h" % (secs // 3600)
    return "%d d" % (secs // 86400)


def _age(secs):
    if secs is None:
        return "never"
    secs = max(0, int(secs))
    if secs < 60:
        return "%d s ago" % secs
    if secs < 3600:
        return "%d min ago" % (secs // 60)
    if secs < 86400:
        return "%d h ago" % (secs // 3600)
    return "%d d ago" % (secs // 86400)
