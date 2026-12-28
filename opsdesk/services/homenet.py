"""The home network: what is on it, what is new there, and waking what sleeps.

Every two minutes (docker/jobs.sh) one server on the network looks who answers (`lan-scan` in helper.py; only
addresses, hardware addresses and names, never ports). What is there in the first day counts as yours. After
that a device nobody has seen before is new, and OpsDesk says so until you say it is yours.

Only the private network OpsDesk itself is on is looked at without asking. Another one, behind a managed
server, is looked at once you turn it on.
"""

import concurrent.futures
import contextlib
import json
import logging
import pathlib
import re
import sqlite3
import threading
import time

from opsdesk.db import migrate
from opsdesk.errors import HelperError
from opsdesk.history import connect
from opsdesk.patching_store import is_own_host
from opsdesk.services import demo_home

log = logging.getLogger("opsdesk.homenet")

SCHEMA = """
CREATE TABLE IF NOT EXISTS home_nets (
  id TEXT PRIMARY KEY, cidr TEXT NOT NULL, gateway TEXT NOT NULL, gw_mac TEXT NOT NULL DEFAULT '',
  hosts TEXT NOT NULL DEFAULT '{}', enabled INTEGER NOT NULL DEFAULT 0, started INTEGER NOT NULL DEFAULT 0,
  looked INTEGER NOT NULL DEFAULT 0, looker TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS home_devices (
  net TEXT NOT NULL, mac TEXT NOT NULL, ip TEXT NOT NULL, name TEXT NOT NULL DEFAULT '',
  label TEXT NOT NULL DEFAULT '', type TEXT NOT NULL DEFAULT '', vendor TEXT NOT NULL DEFAULT '',
  known INTEGER NOT NULL DEFAULT 0, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  PRIMARY KEY (net, mac)
);
CREATE TABLE IF NOT EXISTS home_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
"""
NET_KEYS = ("id", "cidr", "gateway", "gw_mac", "hosts", "enabled", "started", "looked", "looker", "error")
DEVICE_KEYS = ("net", "mac", "ip", "name", "label", "type", "vendor", "known", "first_seen", "last_seen")
LEARN_SECS = 86400  # what is there in the first day is yours
AWAY_SECS = 600  # a phone that sleeps misses a look or two
FIND_SECS = 3600  # how often every server is asked which network it is on
WAKE_SECS = 120  # how long a computer may take to start
KEEP_SECS = 90 * 86400  # a device not seen for so long is forgotten
MOST_ALERTS = 5  # more newcomers than this at once are one alert
TYPES = ("phone", "tablet", "laptop", "desktop", "server", "router", "tv", "printer", "camera", "speaker",
         "console", "smart", "other")  # fmt: skip
VENDORS = pathlib.Path(__file__).resolve().parents[2] / "vendors.txt"  # made by packaging/make-vendors.py
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
GUESS = [(re.compile(words, re.I), kind) for words, kind in (
    (r"iphone|pixel|galaxy|oneplus|android|phone", "phone"),
    (r"ipad|tablet|\btab\b", "tablet"),
    (r"macbook|laptop|notebook|thinkpad|lenovo", "laptop"),
    (r"playstation|\bps[45]\b|xbox|nintendo", "console"),
    (r"\btv\b|chromecast|roku|bravia|shield|webos|firestick", "tv"),
    (r"printer|epson|brother|canon|laserjet|officejet|deskjet", "printer"),
    (r"\bcam\b|camera|reolink|hikvision|dahua|doorbell|\bring\b", "camera"),
    (r"sonos|bose|homepod|\becho\b|amazon|speaker|nest-?mini|google-?home", "speaker"),
    (r"washer|dryer|dishwasher|fridge|oven\b|heating|\b(?:p1[01]\d|hs1\d\d)\b|philips lighting", "smart"),
    (r"alertme|meross|chime|espressif|tuya|shelly|tasmota|\bhue\b|signify|wled|sonoff|itead", "smart"),
    (r"thermostat|\bplug\b", "smart"),
    (r"router|gateway|ubiquiti|unifi|fritz|access.?point|mikrotik", "router"),
    (r"synology|qnap|truenas|proxmox|raspberry|\bnas\b|server", "server"),
    (r"imac|desktop|\bpc\b|workstation", "desktop"),
)]  # fmt: skip


class HomeError(ValueError):
    """The text is for people."""


def private_mac(mac):
    """Made up by the device for this network (phones and laptops do), so it says nothing about its maker."""
    return bool(int(mac[:2], 16) & 2)


def guess_type(name, vendor, mac=""):
    text = "%s %s" % (name.replace("-", " ").replace("_", " "), vendor)
    kind = next((k for words, k in GUESS if words.search(text)), "")
    return kind or ("phone" if mac and private_mac(mac) else "other")


def vendor_of(mac):
    """Who made it, by the first half of its hardware address; "" when unknown or made up."""
    if private_mac(mac):
        return ""
    want = mac.replace(":", "")[:6].upper() + " "
    try:
        with open(VENDORS, encoding="utf-8") as f:
            return next((line[7:].strip() for line in f if line.startswith(want)), "")
    except OSError:
        return ""


class HomeStore:
    def __init__(self, path):
        self._lock = threading.RLock()
        self.db = connect(str(path))
        self.db.row_factory = sqlite3.Row
        with self._lock, self.db:
            migrate(self.db, "homenet", ((1, SCHEMA),))

    def close(self):
        db = getattr(self, "db", None)
        if db is not None:
            with contextlib.suppress(Exception):
                db.close()
            self.db = None

    def __del__(self):
        self.close()

    def _rows(self, sql, *args):
        with self._lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def _put(self, sql, *args):
        with self._lock, self.db:
            self.db.execute(sql, args)

    def nets(self):
        rows = self._rows("SELECT * FROM home_nets ORDER BY enabled DESC, cidr")
        return [{**r, "hosts": json.loads(r["hosts"]), "enabled": bool(r["enabled"])} for r in rows]

    def net(self, net_id):
        return next((n for n in self.nets() if n["id"] == net_id), None)

    def _save(self, table, keys, row):
        """Table and column names come from this file, never from a request."""
        names, marks = ",".join(keys), ",".join("?" * len(keys))
        sql = "INSERT OR REPLACE INTO %s (%s) VALUES (%s)" % (table, names, marks)  # noqa: S608
        self._put(sql, *(row[k] for k in keys))

    def save_net(self, net):
        row = {**net, "hosts": json.dumps(net["hosts"], sort_keys=True), "enabled": int(net["enabled"])}
        self._save("home_nets", NET_KEYS, row)

    def devices(self, net_id=""):
        rows = self._rows("SELECT * FROM home_devices WHERE net=? OR ?=''", net_id, net_id)
        return [{**r, "id": r["net"] + "|" + r["mac"], "known": bool(r["known"])} for r in rows]

    def device(self, dev_id):
        net_id, _, mac = str(dev_id).rpartition("|")
        return next((d for d in self.devices(net_id) if net_id and d["mac"] == mac), None)

    def save_device(self, d):
        self._save("home_devices", DEVICE_KEYS, {**d, "known": int(d["known"])})

    def forget_device(self, d):
        self._put("DELETE FROM home_devices WHERE net=? AND mac=?", d["net"], d["mac"])

    def when(self, key):
        return next((r["value"] for r in self._rows("SELECT value FROM home_meta WHERE key=?", key)), 0)

    def mark(self, key, value):
        self._put("INSERT OR REPLACE INTO home_meta (key, value) VALUES (?,?)", key, int(value))


class HomeService:
    def __init__(self, config, clock, patching, helper, ask, record_event=None):
        """ask(host, op, req, timeout) calls one operation on a managed server."""
        self.config, self.clock, self.patching, self.helper = config, clock, patching, helper
        self.ask, self.record_event = ask, record_event
        self.store = HomeStore(config.history_db)
        self.sleep = time.sleep

    def _now(self):
        return int(self.clock.time())

    # ------------------------------------------------------------ which networks there are
    def _hosts(self):
        """OpsDesk's own server first: it needs no connection to look."""
        rest = [
            h for h in self.patching.store.hosts()
            if not is_own_host(h) and not h.get("detached") and h.get("transport") != "app"
        ]  # fmt: skip
        return [{"id": "local", "name": self.config.server_name or "OpsDesk"}, *rest]

    def _call(self, host, op, req, timeout):
        if (host or {}).get("transport") == "app":
            raise ValueError("Windows PCs do not run the Linux network scan.")
        if self.config.backend == "fake":
            return demo_home.answer(host, op, req)
        if host["id"] == "local":
            return dict(self.helper.json(op, input=json.dumps(req).encode(), timeout=timeout) or {})
        return self.ask(host, op, req, timeout)

    def find(self):
        """Ask every server which private network it is on."""
        now, hosts = self._now(), self._hosts()

        def one(host):
            try:
                return host, self._call(host, "lan-scan", {}, 25).get("net") or {}
            except (HelperError, ValueError, OSError) as e:
                log.info("home network of %s: %s", host["name"], str(e)[:200])
                return host, None  # not reachable now: it stays where it was

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(hosts))) as pool:
            answers = list(pool.map(one, hosts))
        nets, live = self.store.nets(), {h["id"] for h in hosts}
        for host, net in answers:
            if net is None:
                continue
            for n in nets:
                n["hosts"].pop(host["id"], None)
            if not net.get("cidr"):
                continue
            gw = str(net.get("gw_mac") or "")
            at = next((n for n in nets if n["cidr"] == net["cidr"]
                       and (not gw or not n["gw_mac"] or n["gw_mac"] == gw)), None)  # fmt: skip
            if at is None:
                at = {"id": net["cidr"].replace("/", "_") + ("-" + gw.replace(":", "") if gw else ""),
                      "cidr": net["cidr"], "gateway": "", "gw_mac": "", "hosts": {}, "looked": 0, "error": "",
                      "enabled": host["id"] == "local", "started": 0, "looker": ""}  # fmt: skip
                nets.append(at)
                log.info("found the network %s through %s", net["cidr"], host["name"])
            at["gateway"], at["gw_mac"] = str(net.get("gateway") or ""), gw or at["gw_mac"]
            at["hosts"][host["id"]] = {"ip": str(net.get("ip") or ""), "mac": str(net.get("mac") or "")}
        for n in nets:
            n["hosts"] = {k: v for k, v in n["hosts"].items() if k in live}
            self.store.save_net(n)
        self.store.mark("found", now)

    # ------------------------------------------------------------ what is there
    def run(self, now_too=False):
        """Look at every network that is on. Returns {network: devices that answered}."""
        if now_too or self._now() - self.store.when("found") >= FIND_SECS:
            self.find()
        return {n["cidr"]: self.look(n) for n in self.store.nets() if n["enabled"] and n["hosts"]}

    def _lookers(self, net):
        return [h for h in self._hosts() if h["id"] in net["hosts"]]

    def look(self, net):
        why = "none of its servers can be reached"
        for host in self._lookers(net):
            try:
                got = self._call(host, "lan-scan", {"look": True}, 60)
                if (got.get("net") or {}).get("cidr") != net["cidr"]:
                    why = "%s is no longer on it" % host["name"]
                    continue
            except (HelperError, ValueError, OSError) as e:
                why = "%s: %s" % (host["name"], str(e)[:200])
                log.warning("looking at %s through %s", net["cidr"], why)
                continue
            seen = self._merge(net, got)
            net.update(looked=self._now(), looker=host["id"], error="", started=net["started"] or self._now())
            self._save_look(net)
            return seen
        net["error"] = why
        self._save_look(net)
        return 0

    def _save_look(self, net):
        """Only what a look changes: the switch may have been turned meanwhile."""
        cur = self.store.net(net["id"])
        if cur:
            self.store.save_net({**cur, **{k: net[k] for k in ("looked", "looker", "error", "started")}})

    def ours(self):
        """{hardware address: {name, host_id or guest_of}} of managed servers and Proxmox guests."""
        out = {}
        for pve, g in self.patching.pve.guests():
            for mac in g.get("macs") or []:
                out[str(mac).lower()] = {
                    "name": str(g.get("name") or ""),
                    "guest_of": pve["name"],
                    "host_id": "",
                }
        for h in self._hosts():
            snap = self.patching.store.latest_snapshot(h["id"]) if h["id"] != "local" else None
            macs = (((snap or {}).get("payload") or {}).get("host") or {}).get("macs") or []
            macs = [*macs, *(n["hosts"][h["id"]]["mac"] for n in self.store.nets() if h["id"] in n["hosts"])]
            for mac in macs:
                if mac:
                    old = out.get(str(mac).lower()) or {"guest_of": ""}
                    out[str(mac).lower()] = {**old, "name": h["name"], "host_id": h["id"]}
        return out

    def _merge(self, net, got):
        now, me = self._now(), got["net"]
        learning = now - (net["started"] or now) < LEARN_SECS
        old = {d["mac"]: d for d in self.store.devices(net["id"])}
        rows: dict[str, dict] = {}
        for r in [{"ip": me["ip"], "mac": me["mac"]}, *(got.get("devices") or [])]:
            mac, ip = str(r.get("mac") or "").lower(), str(r.get("ip") or "")
            # Something with several addresses keeps the one it had.
            if MAC.fullmatch(mac) and (mac not in rows or (old.get(mac) or {}).get("ip") == ip):
                rows[mac] = {**r, "ip": ip}
        ours = self.ours()
        for mac, r in rows.items():
            name, seen = str(r.get("name") or "")[:40], now - int(r.get("ago") or 0)
            if name.lower().replace("-", "").replace("_", "") == mac.replace(":", ""):
                name = ""  # its hardware address is no name
            d = old.get(mac)
            if d:
                self.store.save_device({**d, "ip": r["ip"], "name": name or d["name"], "last_seen": seen,
                                        "known": d["known"] or mac in ours})  # fmt: skip
                continue
            # Phones change their made-up address now and then: the same name, and the old one gone, is
            # the same phone.
            again = next(
                (
                    x
                    for x in old.values()
                    if name and x["name"] == name and x["known"] and x["mac"] not in rows
                    and private_mac(mac) and private_mac(x["mac"])
                ),
                None,
            )  # fmt: skip
            known = (learning and not r.get("new")) or mac in ours or again
            d = {
                "net": net["id"],
                "mac": mac,
                "ip": r["ip"],
                "name": name,
                "label": again["label"] if again else "",
                "type": again["type"] if again else "",
                "vendor": str(r.get("vendor") or "") or vendor_of(mac),
                "first_seen": seen - int(r.get("since") or 0),
                "last_seen": seen,
                "known": bool(known),
            }
            if again:
                log.info("%s is back on %s with a new private address", name, net["cidr"])
                self.store.forget_device(again)
            self.store.save_device(d)
            if not d["known"]:
                text = "%s (%s, %s)" % (title(d), d["ip"], mac)
                log.warning("new device on %s: %s", net["cidr"], text)
                if self.record_event is not None:
                    self.record_event(now, "lan_new_host", text)
        for mac, d in old.items():
            if mac not in rows and now - d["last_seen"] > KEEP_SECS:
                self.store.forget_device(d)
        return len(rows)

    @staticmethod
    def online(net, d):
        """Seen in one of the last looks. When nobody has looked for a while, as it was then."""
        return bool(net["looked"]) and net["looked"] - d["last_seen"] < AWAY_SECS

    # ------------------------------------------------------------ alerts
    def alert_conditions(self):
        """{alert: (active, device, text)}: a device that is new here, until you say it is yours. A houseful
        of guests is one alert: what was new when it was sent stays part of it."""
        out, now, several = {}, self._now(), self.store.when("several")
        new = self.newcomers()
        here = [d for d in new if now - d["last_seen"] < 86400]
        if len([d for d in here if d["first_seen"] > several]) > MOST_ALERTS:
            several = now
            self.store.mark("several", now)
        group = [d for d in here if d["first_seen"] <= several]
        if group:
            some = ", ".join(title(d) for d in group[:3]) + (" and others" if group[3:] else "")
            text = "%d devices joined your home network that were not there before: %s." % (len(group), some)
            out["lan_unknown:several"] = (True, "%d devices" % len(group), text)
        elif several:
            text = "The new devices on your home network are yours or gone."
            out["lan_unknown:several"] = (False, "Several devices", text)
        for d in new:
            if d in group:
                continue
            text = "%s joined your home network at %s, with the address %s. It was not there before." % (
                title(d), time.strftime("%H:%M", time.localtime(d["first_seen"])), d["ip"])  # fmt: skip
            if d not in here:
                text = "%s has not been on your home network for a day." % title(d)
            out["lan_unknown:" + d["mac"].replace(":", "-")] = (d in here, title(d), text)
        return out

    def newcomers(self):
        """What is new and not said to be yours, on the networks that are looked at."""
        on = [n["id"] for n in self.store.nets() if n["enabled"]]
        return [d for d in self.store.devices() if d["net"] in on and not d["known"]]

    def by_alert(self, ident):
        mac = str(ident).replace("-", ":")
        return next((d for d in self.store.devices() if d["mac"] == mac), None)

    # ------------------------------------------------------------ waking
    def sleeper(self, host):
        """The home device that is this managed server, when a wake-up signal could reach it, or None."""
        macs = {mac for mac, o in self.ours().items() if o["host_id"] == host["id"] and not o["guest_of"]}
        return next((d for d in self.store.devices() if d["mac"] in macs and self.can_wake(d)), None)

    def can_wake(self, d):
        """Another server on its network must send the signal, and a made-up address is a phone's."""
        net = self.store.net(d["net"])
        own = {v["mac"] for v in net["hosts"].values()} if net else set()
        return bool(net and not private_mac(d["mac"]) and own - {d["mac"]})

    def wake(self, d, say=lambda text: None):
        """Send the signal and wait until it answers. Returns what happened, or raises HomeError."""
        net, name, began = self.store.net(d["net"]), title(d), time.monotonic()
        sent, why = None, "no other server on its network can be reached"
        for host in self._lookers(net) if net else []:
            if net["hosts"][host["id"]]["mac"] == d["mac"]:
                continue
            try:
                self._call(host, "lan-wake", {"mac": d["mac"]}, 25)
                sent = host
                break
            except (HelperError, ValueError, OSError) as e:
                why = "%s: %s" % (host["name"], str(e)[:200])
        if sent is None:
            raise HomeError("The signal could not be sent: %s." % why.rstrip("."))
        log.info("wake-up signal for %s (%s) sent by %s", name, d["mac"], sent["name"])
        say("Signal sent. Waiting for %s to answer" % name)
        while time.monotonic() - began < WAKE_SECS:
            try:
                got = self._call(sent, "lan-scan", {"only": [d["ip"]]}, 30).get("devices") or []
            except (HelperError, ValueError, OSError) as e:
                log.info("waiting for %s: %s", name, str(e)[:200])
                got = []
            if any(r.get("mac") == d["mac"] for r in got):
                self.store.save_device({**(self.store.device(d["id"]) or d), "last_seen": self._now()})
                secs = round(time.monotonic() - began)
                return "%s is awake%s." % (name, " after %d seconds" % secs if secs > 4 else "")
            if self.sleep is None:  # tests
                break
            self.sleep(3)
        raise HomeError(
            "%s did not answer within two minutes. Waking works over a network cable, with Wake-on-LAN "
            "turned on in its BIOS." % name
        )


def title(d):
    """What to call it: your name for it, its own, or who made it."""
    if d["label"] or d["name"]:
        return d["label"] or d["name"]
    if d["vendor"]:
        return "%s device" % d["vendor"]
    return "Phone or laptop" if private_mac(d["mac"]) else "Unknown device"
