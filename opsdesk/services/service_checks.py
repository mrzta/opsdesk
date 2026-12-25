"""Service checks ("Services" page): definitions, checks through the helper, storage and
the demo data. Checks run from this server, through the helper, once a minute.
"""

import concurrent.futures
import ipaddress
import json
import logging
import re
import secrets
import time
import urllib.parse

from opsdesk import alerts as alertmod
from opsdesk.errors import HelperError
from opsdesk.logging_setup import degraded
from opsdesk.service_checks_store import ServiceCheckStore
from opsdesk.services.healing import WAIT

log = logging.getLogger("opsdesk.service_checks")

KIND_LABELS = {"tcp": "Port", "http": "Website", "https": "Website", "ping": "Ping", "dns": "DNS"}
RECORDS = ("A", "AAAA", "CNAME", "MX", "TXT", "NS", "PTR", "SRV", "SOA", "CAA")
CERT_WARN_DAYS = 14
RETRY_SECS = 2  # one lost packet is not an outage: a check that fails is asked once more
TARGET_RE = re.compile(
    r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$"
)
ICON_RE = re.compile(r"[a-z0-9-]{0,40}")
SAME_LINK = "same"  # an app that opens at the address that is checked


def valid_target(host):
    if not host or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(TARGET_RE.match(host))


def _line(form, key, most, what):
    text = " ".join(str(form.get(key) or "").split())
    if len(text) > most or any(ord(c) < 32 for c in text):
        raise ValueError("%s can be at most %d characters." % (what, most))
    return text


def _web_address(text, port_hint=""):
    """(kind, host, port, path) of a web address. Without http:// or https:// kind is "", to be found out."""
    kind, sep, rest = text.partition("://")
    if not sep:
        kind, rest = "", text
    if kind not in ("", "http", "https"):
        raise ValueError("A website's address starts with http:// or https://.")
    url = urllib.parse.urlsplit("//" + rest)
    try:
        host, port = (url.hostname or "").rstrip("."), url.port
    except ValueError:
        raise ValueError("The port in that address is not a number from 1 to 65535.") from None
    if url.username or url.password:
        raise ValueError("Leave the user name and password out of the address.")
    path = urllib.parse.quote(url.path or "/", safe="/%:@!$&'()*+,;=~-._") + (
        "?" + url.query if url.query else ""
    )
    return kind, host, port or 0, path


def parse_form(form):
    """The fields of a check from the page's form. Raises ValueError with a text for people."""
    kind = str(form.get("kind") or "").strip().lower()
    address = str(form.get("address") or "").strip()
    port_s = str(form.get("port") or "").strip()
    out = {
        "name": _line(form, "name", 60, "The name"), "port": 0, "expected": 0, "path": "/", "text": "",
        "insecure": False, "record": "A", "server": "", "answer": "", "external": False,
        "link": _line(form, "link", 500, "The link"), "section": _line(form, "section", 40, "The group"),
        "icon": str(form.get("icon") or "").strip().lower(),
    }  # fmt: skip
    if out["link"] == SAME_LINK and kind != "web":
        raise ValueError("Give the address this app opens at.")
    if out["link"] not in ("", SAME_LINK) and not re.match(r"https?://[^\s/]", out["link"]):
        raise ValueError("The link must start with http:// or https://.")
    if not ICON_RE.fullmatch(out["icon"]):
        raise ValueError("That is not one of the icons.")
    if kind == "web":
        kind, host, out["port"], out["path"] = _web_address(address)
        out["port"] = out["port"] or {"http": 80, "https": 443}.get(kind, 0)
        out["text"] = _line(form, "text", 200, "The text to look for")
        out["insecure"] = bool(form.get("insecure"))
        exp = str(form.get("expected") or "").strip()
        if exp and not (exp.isdigit() and 100 <= int(exp) <= 599):
            raise ValueError("The status must be a number from 100 to 599, or empty for any page that works.")
        out["expected"] = int(exp or 0)
    elif kind in ("tcp", "ping", "dns"):
        host = address.rstrip(".")
        if kind == "tcp":
            if not port_s and host.count(":") == 1:
                host, _, port_s = host.partition(":")
            if not port_s.isdigit() or not 1 <= int(port_s) <= 65535:
                raise ValueError("The port must be a number from 1 to 65535.")
            out["port"] = int(port_s)
        if kind == "dns":
            out["record"] = str(form.get("record") or "A").upper()
            if out["record"] not in RECORDS:
                raise ValueError("Choose a kind of DNS record.")
            out["server"] = str(form.get("server") or "").strip()
            out["answer"] = _line(form, "answer", 200, "The answer")
            if out["server"]:
                try:
                    ipaddress.ip_address(out["server"])
                except ValueError:
                    raise ValueError("The DNS server must be an IP address.") from None
    else:
        raise ValueError("Choose what to check: a website, a port, a ping or a DNS name.")
    host = host.lower()
    if not valid_target(host):
        raise ValueError("Give a name or an IP address to check.")
    return {**out, "kind": kind, "target": host, "name": out["name"] or host}


def web_address(check):
    host = "[%s]" % check["target"] if ":" in check["target"] else check["target"]
    usual = {"http": 80, "https": 443}[check["kind"]]
    port = "" if check["port"] == usual else ":%d" % check["port"]
    return "%s://%s%s%s" % (check["kind"], host, port, check["path"] if check["path"] != "/" else "")


def helper_spec(check):
    return {
        "type": check["kind"], "host": check["target"], "port": int(check["port"]), "path": check["path"],
        "expect": int(check["expected"]), "text": check["text"], "insecure": bool(check["insecure"]),
        "record": check["record"], "server": check["server"], "answer": check["answer"],
    }  # fmt: skip


def lasted(secs):
    """A length of time in words: 40 seconds, 12 minutes, 3 hours, 2 days."""
    for size, word in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if secs >= size * (1 if word == "minute" else 2):
            n = round(secs / size)
            return "%d %s%s" % (n, word, "" if n == 1 else "s")
    return "%d seconds" % max(1, secs)


class ServiceChecksService:
    def __init__(self, config, helper, clock):
        self.config = config
        self.helper = helper
        self.clock = clock
        self.store = ServiceCheckStore(config.history_db)
        self._demo_seeded = False

    def _now(self, now=None):
        return int(self.clock.time() if now is None else now)

    # ---------------------------------------------------------- checks
    def fetch_result(self, check):
        spec = json.dumps(helper_spec(check)).encode()
        return self.helper.json("service-check", input=spec, timeout=20)

    def _which_web(self, check):
        """An address without http:// or https://: use whichever answers, https first."""
        given = check["port"]
        tries = [{**check, "kind": k, "port": given or p} for k, p in (("https", 443), ("http", 80))]
        for one in tries:
            got = self.fetch_result(one)
            if got.get("status") or "certificate" in str(got.get("detail")):
                return one
        return tries[0] if given in (0, 443, 8443) else tries[1]

    def try_form(self, form):
        """(check, what it answers now) for a filled-in form; nothing is stored."""
        check = parse_form(form)
        if not check["kind"]:
            check = self._which_web(check)
        if check["link"] == SAME_LINK:
            check["link"] = web_address(check)
        return check, self.fetch_result(check)

    def find_page(self, address, port, name, path=""):
        """The web page at this address and port as a filled-in form, or None. One that asks for a sign-in
        counts: answering 401 or 403 is how it looks when it works. A certificate of its own is the last
        choice, because the browser warns about it."""
        at = "%s:%d%s" % (address, port, path)
        for more in ({"address": "https://" + at}, {"address": "http://" + at},
                     {"address": "https://" + at, "insecure": True}):  # fmt: skip
            check, got = self.try_form({"kind": "web", "name": name, **more})
            status = got.get("status") or 0
            # Plain http that only points elsewhere, for good, is a proxy or the way to https.
            if status in (401, 403) or (got.get("ok") and status not in (301, 308)):
                return {"name": name, "address": web_address(check), "insecure": check["insecure"],
                        "expected": str(status) if status in (401, 403) else ""}  # fmt: skip
        return None

    def save(self, form, service_id="", now=None):
        """Add a check, or change one, and run it at once. What it answers is no reason to refuse it."""
        check, result = self.try_form(form)
        now = self._now(now)
        old = self.store.get(service_id) if service_id else None
        check = {"id": service_id or "svc-" + secrets.token_hex(4), "created": now, **check}
        same = old and all(old[k] == check[k] for k in ("kind", "target", "port"))
        row = self.store.save({**check, "external": bool(result.get("outside"))})
        if not (row["paused"] and same):
            self.store.record_result(check["id"], result, now=now)
        return row

    def _run_check(self, check, now=None):
        try:
            result = self.fetch_result(check)
            if not result.get("ok"):
                time.sleep(0 if self.config.backend == "fake" else RETRY_SECS)
                result = self.fetch_result(check)
        except (HelperError, ValueError, OSError) as e:
            degraded(log, "service check %s" % (check.get("name") or check.get("id")), e)
            result = {"ok": False, "detail": "the check itself failed: %s" % str(e)[:250]}
        if result.get("ok") and bool(result.get("outside")) != check["external"]:
            self.store.set_external(check["id"], bool(result.get("outside")))
        return self.store.record_result(check["id"], result, now=now)

    def run_now(self, service_id, now=None):
        check = self.store.get(service_id)
        if check is None:
            return None
        return self._run_check(check, now=self._now(now))

    def collect_all(self, now=None):
        """Run every check that is not paused once (called by the minute collector). Returns the rows with
        their latest result and state, sorted like the page."""
        checks = [c for c in self.store.list_checks() if not c["paused"]]
        if not checks:
            return []
        now = self._now(now)

        def one(check):
            try:
                latest = self._run_check(check, now=now)
            except Exception as e:  # noqa: BLE001 - one bad check never stops the rest
                log.warning("service check %s failed: %s", check.get("name"), e)
                latest = None
            return {**check, "latest": latest, "state": latest["state"] if latest else "never"}

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(12, len(checks))) as pool:
            rows = list(pool.map(one, checks))
        self.store.prune(now)
        return rows

    def remove(self, service_id):
        self.store.remove(service_id)
        self.forget_alerts(service_id)

    def pause(self, service_id, paused):
        self.store.set_paused(service_id, paused, self._now())
        self.forget_alerts(service_id)
        if not paused:
            self.run_now(service_id)

    def forget_alerts(self, service_id):
        path = self.config.alerts_state_file
        try:
            with alertmod.locked(path):
                state = alertmod._load_json(path, {})
                conds = state.get("conditions")
                if not isinstance(conds, dict):
                    return
                gone = [k for k in ("service_down:" + service_id, "service_cert:" + service_id) if k in conds]
                for k in gone:
                    conds.pop(k)
                if gone:
                    alertmod.save_json(path, state)
        except OSError, ValueError:
            log.warning("could not clear alert state for service check %s", service_id)

    def list_view(self, now=None):
        now = self._now(now)
        latest, uptime, hours = self.store.latest_all(), self.store.uptime_all(now), self.store.hours_all(now)
        rows = []
        for check in self.store.list_checks():
            last = latest.get(check["id"])
            state = "paused" if check["paused"] else last["state"] if last else "never"
            rows.append(
                {
                    **check,
                    "latest": last,
                    "state": state,
                    "uptime_pct": uptime.get(check["id"]),
                    "hours": hours.get(check["id"], "-" * 24),
                }
            )
        return rows

    def history(self, service_id, now=None):
        """What the page of one check shows: uptime over four spans, each day, answer times and outages."""
        now = self._now(now)
        spans = {"24h": 24, "7d": 168, "30d": 720, "90d": 2160}
        beats = self.store.beats(service_id, now)
        slots: dict[int, list[int]] = {}
        for b in beats:
            slot = slots.setdefault(b["ts"] // 600 * 600, [0, 0, 0])  # sum of ms, answers, checks
            slot[0] += b["ms"] * (b["state"] != "down")
            slot[1] += b["state"] != "down"
            slot[2] += 1
        return {
            "uptime": {k: self.store.uptime_all(now, h).get(service_id) for k, h in spans.items()},
            "days": self.store.days(service_id, now),
            "times": [
                [ts, round(ms / n) if n else None, total - n] for ts, (ms, n, total) in sorted(slots.items())
            ],
            "outages": self.store.outages(service_id),
        }

    def events(self, results):
        """(type, text) for each outage that began or ended in this round: rows for Activity."""
        out = []
        for r in results:
            last = r.get("latest") or {}
            if last.get("began"):
                out.append(("service_down", "%s: %s" % (r["name"], last["detail"])))
            elif last.get("ended"):
                out.append(("service_up", "%s, after %s" % (r["name"], lasted(last["ended"]))))
        return out

    def alert_conditions(self, results, now=None, healing=None):
        """What is down, for the alerts. One that a self-healing rule is fixing now is left out."""
        now = self._now(now)
        out = {}
        for r in results:
            last = r.get("latest") or {}
            if not last:
                continue  # the check did not run: what was said about it stays
            if r["state"] == "down":
                text = "%s does not answer: %s." % (r["name"], last.get("detail") or "no reason given")
                since = int((self.store.open_outage(r["id"]) or {}).get("started") or now)
                said = healing.verdict("service", r["id"], since=since) if healing else ""
                if said is WAIT:
                    continue
                text = " ".join(x for x in (text, said) if x)
            else:
                gone = next(iter(self.store.outages(r["id"], 1)), None)
                away = " It was away for %s." % lasted(gone["ended"] - gone["started"]) if gone else ""
                text = "%s answers again.%s" % (r["name"], away)
            out["service_down:%s" % r["id"]] = (r["state"] == "down", r["name"], text)
            if last.get("cert_end"):
                days = (last["cert_end"] - now) // 86400
                text = "The certificate of %s ends in %d day%s." % (
                    r["target"],
                    days,
                    "" if days == 1 else "s",
                )
                out["service_cert:%s" % r["id"]] = (days < CERT_WARN_DAYS, r["name"], text)
        return out

    # ---------------------------------------------------------- demo data
    def ensure_demo(self, now=None):
        """Fake backend only: a few checks with some history, so every state shows in the demo."""
        if self.config.backend != "fake" or self._demo_seeded:
            return
        self._demo_seeded = True
        if self.store.list_checks():
            return
        log.info("demo: adding service checks with some history")
        now = self._now(now)
        hour = now - (now % 3600)
        demo = (
            ("svc-1a2b3c4d", {"name": "Photos", "kind": "web", "address": "https://photos.int.example.com",
                              "link": "https://photos.int.example.com", "section": "Media",
                              "icon": "image"}, 0),
            ("svc-2b3c4d5e", {"name": "NAS file share", "kind": "tcp", "address": "nas.int.example.com",
                              "port": "445"}, 6),
            ("svc-3c4d5e6f", {"name": "Backups dashboard", "kind": "web", "address": "http://10.8.0.9:8080",
                              "link": "http://10.8.0.9:8080", "section": "Storage", "icon": "database"}, 0),
            ("svc-4d5e6f70", {"name": "Home router", "kind": "ping", "address": "192.168.1.1"}, 0),
            ("svc-5e6f7081", {"name": "Internal names", "kind": "dns", "address": "nas.int.example.com"}, 0),
        )  # fmt: skip
        for i, (sid, form, flaky) in enumerate(demo):
            check = {"id": sid, "created": now - 40 * 86400 + i, **parse_form(form)}
            self.store.save(check)
            result = self.fetch_result(check)
            ms = int(result.get("ms") or 30)
            for back in range(30 * 24, 0, -1):
                off = 60 if not result["ok"] and back <= 3 else 4 if flaky and back % (flaky * 9) == 0 else 0
                late = 5 if i == 0 and back % 11 == 0 else 0
                self.store.seed_hourly(
                    sid, hour - back * 3600, 60 - off - late, late, off, (60 - off) * ms, ms + late * 300
                )
            for back in range(60, 0, -1):
                self.store.record_result(sid, result, now=now - back * 60)
            self.store.record_result(sid, result, now=now)
