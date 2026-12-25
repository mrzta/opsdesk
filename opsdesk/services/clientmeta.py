"""Client metadata: what the WireGuard files do not record, kept in the app's own state directory
(clients.json), never in the WireGuard files. Today: the tunnel type a client was made with."""

import json
import logging
import os
import threading
from collections.abc import Callable
from typing import Any

from opsdesk.errors import HelperError
from opsdesk.formatting import abs_time
from opsdesk.jsonstate import read_json
from opsdesk.ports import Clock

TUNNELS = ("full", "split")
DEVICE_TYPES = ("phone", "tablet", "laptop", "desktop", "server", "router", "tv", "other")
TYPE_LABELS = {
    "phone": "Phone",
    "tablet": "Tablet",
    "laptop": "Laptop",
    "desktop": "Desktop",
    "server": "Server",
    "router": "Router",
    "tv": "TV",
    "other": "Other",
}
# Longest/most specific patterns first so "ipad" does not match a phone rule and
# "macbook" still reads as a laptop.
_TYPE_HINTS = (
    ("tablet", ("ipad", "tablet", "galaxy-tab", "tab-")),
    ("phone", ("iphone", "samsung", "pixel", "android", "oneplus", "huawei", "phone")),
    ("router", ("router", "openwrt", "pfsense", "unifi", "gateway")),
    ("server", ("pve", "proxmox", "storage", "ubuntu", "nas", "server", "debian", "truenas")),
    ("laptop", ("lenovo", "mac", "macbook", "thinkpad", "laptop", "notebook")),
    ("desktop", ("desktop", "thinkcentre", "windows", "pc-", "-pc")),
    ("tv", ("tv", "television", "roku", "appletv", "chromecast")),
)
TEXT_MAX = 120
log = logging.getLogger(__name__)


def guess_type(name):
    """A device type guessed from the client name (never from the network)."""
    low = (name or "").lower()
    for kind, hints in _TYPE_HINTS:
        if any(h in low for h in hints):
            return kind
    return "other"


def clean_text(value):
    """A note or owner: trimmed, single-line and at most TEXT_MAX characters."""
    text = " ".join(str(value or "").split())
    return text[:TEXT_MAX]


def expiry_status(entry, now):
    """How a client's expiry reads: none, active ("Temporary · 3 days left") or expired
    ("Expired on …"). Pure, so the page, the list and the tests use one wording."""
    entry = entry or {}
    try:
        expires = int(entry.get("expires_at") or 0)
        expired_at = int(entry.get("expired_at") or 0)
    except TypeError, ValueError:
        expires = expired_at = 0
    if not expires and not expired_at:
        return {"state": "none", "expires_at": 0, "expired_at": 0, "label": "", "left_secs": 0}
    if expired_at or (expires and expires <= now):
        when = expires or expired_at
        return {
            "state": "expired",
            "expires_at": expires,
            "expired_at": expired_at or when,
            "label": "Expired on %s" % abs_time(when),
            "when": when,
            "left_secs": 0,
        }
    secs = expires - int(now)
    # Round a part unit up ("7 days left" right after choosing 7 days), capped so a value
    # just under the next unit never reads as that unit yet.
    if secs < 3600:
        unit = min(59, max(1, (secs + 59) // 60))
        label = "Temporary · %d minute%s left" % (unit, "" if unit == 1 else "s")
    elif secs < 86400:
        unit = min(23, (secs + 3599) // 3600)
        label = "Temporary · %d hour%s left" % (unit, "" if unit == 1 else "s")
    else:
        unit = (secs + 86399) // 86400
        label = "Temporary · %d day%s left" % (unit, "" if unit == 1 else "s")
    return {
        "state": "active",
        "expires_at": expires,
        "expired_at": 0,
        "label": label,
        "when": expires,
        "left_secs": secs,
    }


def routing_lines(conf):
    """The non-secret routing lines of a client profile."""
    keys = ("address", "dns", "endpoint", "allowedips", "persistentkeepalive")
    return [line for line in conf.splitlines() if line.split("=", 1)[0].strip().lower() in keys]


def guess_tunnel(summary, info):
    """Used to backfill clients made before 1.2: split if the profile's AllowedIPs line equals
    today's split-tunnel setting, else full."""
    want = "allowedips=" + info.get("split_allowed", "").replace(" ", "").lower()
    return "split" if any(line.replace(" ", "").lower() == want for line in summary) else "full"


class ClientMeta:
    def __init__(
        self,
        path: Callable[[], str],
        clock: Clock,
        *,
        read_conf: Callable[[str], str],
        server_info: Callable[[], dict[str, Any]],
    ):
        self._path = path
        self.clock = clock
        self.read_conf = read_conf
        self.server_info = server_info
        self._lock = threading.Lock()
        self._backfill_failed: set[str] = set()  # unreadable profiles: not retried every poll

    def _read_doc(self):
        data = read_json(self._path(), None, log, "client details (names, notes, places)", dict)
        if data is None:  # missing, or damaged (a copy is kept beside it and the log says so)
            return {"version": 1, "clients": {}, "places": {}}
        if not isinstance(data.get("clients"), dict):
            data["clients"] = {}
        if not isinstance(data.get("places"), dict):
            data["places"] = {}
        return data

    def _write_doc(self, doc):
        doc["version"] = 1
        path = self._path()
        tmp = path + ".tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(doc, f, indent=1, sort_keys=True)
            os.replace(tmp, path)
        except OSError as e:
            log.warning("cannot write %s: %s", path, e)
            raise

    def load(self):
        """{name: {"tunnel": "full"|"split", "source": "added"|"guessed"|"set", "pubkey", "updated"}}."""
        return self._read_doc()["clients"]

    def load_places(self):
        """{endpoint host: admin-given place name}; the raw IP is shown until one is set."""
        return {
            str(host): str(name).strip()
            for host, name in self._read_doc().get("places", {}).items()
            if isinstance(host, str) and isinstance(name, str) and name.strip()
        }

    def update(self, change, must_save=False):
        """Read, change and atomically rewrite the file (0600); returns the new mapping. Best
        effort, so pages still work when the state directory cannot be written, except with
        `must_save` (what somebody typed): then the OSError reaches them."""
        with self._lock:
            doc = self._read_doc()
            meta = doc["clients"]
            change(meta)
            try:
                self._write_doc(doc)
            except OSError:
                if must_save:
                    raise
            return meta

    def update_places(self, change):
        with self._lock:
            doc = self._read_doc()
            places = doc["places"]
            change(places)
            self._write_doc(doc)
            return places

    def set_place(self, host, place):
        """Name the public address a device connects from; an empty name removes it."""

        def apply(places):
            if place.strip():
                places[host] = clean_text(place)[:40]
            else:
                places.pop(host, None)

        return self.update_places(apply)

    def _entry(self, tunnel, source, pubkey=""):
        return {"tunnel": tunnel, "source": source, "pubkey": pubkey, "updated": int(self.clock.time())}

    def set_tunnel(self, name, tunnel, source, pubkey=""):
        stamp = int(self.clock.time())

        def apply(m):
            entry = dict(m.get(name) or {})
            entry.update(
                {
                    "tunnel": tunnel,
                    "source": source,
                    "pubkey": pubkey or entry.get("pubkey", ""),
                    "updated": stamp,
                }
            )
            m[name] = entry

        self.update(apply)

    def set_type(self, name, kind, now=None):
        if kind not in DEVICE_TYPES:
            raise ValueError("unknown device type")
        stamp = int(self.clock.time() if now is None else now)

        def apply(meta):
            entry = dict(meta.get(name) or {})
            entry["type"] = kind
            entry["type_source"] = "set"
            entry["updated"] = stamp
            meta[name] = entry

        return self.update(apply, must_save=True)

    def set_details(self, name, note=None, owner=None, display_name=None, now=None):
        """Save the one-line note, owner and display name (each at most TEXT_MAX characters)."""
        stamp = int(self.clock.time() if now is None else now)

        def apply(meta):
            entry = dict(meta.get(name) or {})
            if note is not None:
                entry["note"] = clean_text(note)
            if owner is not None:
                entry["owner"] = clean_text(owner)
            if display_name is not None:
                label = clean_text(display_name)
                if label and label != name:
                    entry["display_name"] = label
                else:
                    entry.pop("display_name", None)
            entry["updated"] = stamp
            meta[name] = entry

        return self.update(apply, must_save=True)

    def forget(self, name):
        self.update(lambda m: m.pop(name, None))

    def set_expiry(self, name, expires_at, now=None):
        """Set (or clear, with 0) a client's expiry; keeps the tunnel entry it already has.
        Clearing an expiry also clears the "expired" mark, so the client can be used again."""
        stamp = int(self.clock.time() if now is None else now)

        def apply(meta):
            entry = meta.setdefault(name, {})
            entry["expires_at"] = int(expires_at or 0)
            entry["expired_at"] = 0
            entry["updated"] = stamp

        return self.update(apply, must_save=True)

    def set_usage_cap(self, name, cap_bytes, now=None):
        """Set (or clear, with 0) a client's optional monthly data cap in bytes."""
        cap = int(cap_bytes or 0)
        if cap < 0:
            raise ValueError("monthly cap cannot be negative")
        stamp = int(self.clock.time() if now is None else now)

        def apply(meta):
            entry = meta.setdefault(name, {})
            entry["monthly_cap_bytes"] = cap
            entry["updated"] = stamp

        return self.update(apply, must_save=True)

    def mark_expired(self, name, now=None):
        """Record that the collector switched this client off at its expiry (once)."""
        stamp = int(self.clock.time() if now is None else now)

        def apply(meta):
            entry = meta.setdefault(name, {})
            entry["expired_at"] = stamp
            entry["updated"] = stamp

        return self.update(apply)

    def tunnels_for(self, clients, confs=None, complete=True, backfill_tunnels=True):
        """{name: metadata} for these clients (dicts with name and pubkey).

        A client with no entry (made before track metadata existed), or whose entry belongs
        to an earlier client of the same name (another public key), is backfilled once: its type
        is guessed from its profile and marked "guessed", so the client page can offer a
        correction. With complete=True `clients` is the whole list and entries for anyone
        else are dropped. backfill_tunnels=False only fills the cheap name-based type (the
        Clients list can show a large server without reading every profile first)."""
        confs = confs or {}
        meta = self.load()
        present = {c["name"]: c["pubkey"] for c in clients}
        missing = [
            n
            for n, pk in present.items()
            if n not in self._backfill_failed
            # An entry with no public key yet belongs to this client, not to an earlier one.
            and (n not in meta or not meta[n].get("tunnel") or meta[n].get("pubkey") not in ("", None, pk))
        ]
        guesses: dict[str, str] = {}
        info = self.server_info() if (missing and backfill_tunnels) else {}
        for n in missing if info else []:  # no settings to compare with: try again next time
            try:
                conf = confs.get(n) or self.read_conf(n)
            except HelperError as e:
                log.warning(
                    "tunnel guess for client %s skipped, its profile is unreadable: %s", n, str(e)[:200]
                )
                self._backfill_failed.add(n)
                continue
            guesses[n] = guess_tunnel(routing_lines(conf), info)
        stale = [n for n in meta if n not in present] if complete else []
        unkeyed = [n for n in present if n in meta and not meta[n].get("pubkey")]
        # Guess a device type once, from the name, for anyone who does not have one yet.
        types = {
            n: guess_type(n)
            for n in present
            if n not in meta or not meta[n].get("type") or meta[n].get("pubkey") not in ("", None, present[n])
        }
        if guesses or stale or unkeyed or types:
            meta = self.update(lambda m: self._apply(m, present, guesses, stale, unkeyed, types))
        return {n: meta[n] for n in present if n in meta}

    def _apply(self, meta, present, guesses, stale, unkeyed, types):
        stamp = int(self.clock.time())
        for n in stale:
            meta.pop(n, None)
        for n, tunnel in guesses.items():
            old = meta.get(n)
            if old is not None and old.get("pubkey") in ("", None, present[n]):
                entry = dict(old)
                entry.update({"tunnel": tunnel, "source": "guessed", "pubkey": present[n], "updated": stamp})
                meta[n] = entry
            else:
                meta[n] = self._entry(tunnel, "guessed", present[n])
        for n, kind in types.items():
            entry = meta.setdefault(n, {})
            if not entry.get("type"):
                entry["type"] = kind
                entry["type_source"] = "guessed"
                entry["updated"] = stamp
            if not entry.get("pubkey"):
                entry["pubkey"] = present[n]
        for n in unkeyed:
            if n in meta:
                meta[n]["pubkey"] = present[n]
