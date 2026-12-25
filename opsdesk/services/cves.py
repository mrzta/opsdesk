"""Free CVE lists: daily low-priority download, parsing, matching and stored results.

The lists are fetched here (never a server's name, address or package list is sent
anywhere), one at a time, with ETag/If-Modified-Since, size limits, 60 s timeouts
and a kept last-good copy when a list fails. Matching uses only stored server
status snapshots. Reads return the stored result and stay tiny and fast.

See docs/ARCHITECTURE.md, "Outstanding CVEs".
"""

import contextlib
import hashlib
import json
import logging
import os
import tempfile
import threading
import urllib.parse
from typing import Any

from opsdesk.jsonstate import SharedLock
from opsdesk.logging_setup import degraded
from opsdesk.services.cves_debian import parse_debian_json
from opsdesk.services.cves_demo import demo_result
from opsdesk.services.cves_feeds import (
    parse_cisa,
    parse_eol_product,
    parse_epss,
)
from opsdesk.services.cves_match import (
    installed_facts,
    match_one,
    row_sort_key,
    server_context,
)
from opsdesk.services.cves_store import FeedStore
from opsdesk.services.cves_ubuntu import parse_ubuntu_oval

log = logging.getLogger("opsdesk.cves")

DEBIAN_URL = "https://security-tracker.debian.org/tracker/data/json"
UBUNTU_CVE_URL = "https://security-metadata.canonical.com/oval/com.ubuntu.%s.cve.oval.xml.bz2"
UBUNTU_URL = "https://security-metadata.canonical.com/oval/com.ubuntu.%s.usn.oval.xml.bz2"
CISA_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EOL_URL = "https://endoflife.date/api/v1/products/%s"
MSRC_INDEX = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"

MAX_DEBIAN = 150 * 1024 * 1024
MAX_UBUNTU = 32 * 1024 * 1024
MAX_CISA = 8 * 1024 * 1024
MAX_EPSS = 16 * 1024 * 1024
MAX_EOL = 512 * 1024
MAX_MSRC_INDEX = 4 * 1024 * 1024
MAX_MSRC = 64 * 1024 * 1024
REFRESH_MIN_INTERVAL = 3600
REFRESH_DAILY = 86400
NOTES = [
    "Docker image updates are not covered here.",
    "A CVE is open when the installed version is older than the fixed one, or no fix exists.",
]


def _sorted_names(names):
    return sorted({str(n) for n in names or () if str(n)})


def _cves_digest(cves):
    unique = sorted({str(c) for c in cves or () if str(c)})
    return hashlib.sha256("\n".join(unique).encode("utf-8")).hexdigest()


def _feed_covers(feed, *, packages=None, releases=None, builds=None, cve_digest=None):
    """True only when the stored list recorded that it was filtered for all of these."""
    if not isinstance(feed, dict) or not feed.get("at"):
        return False
    coverage = feed.get("coverage")
    if not isinstance(coverage, dict):
        return False
    if packages is not None and not set(packages) <= set(coverage.get("packages") or []):
        return False
    if releases is not None and not set(releases) <= set(coverage.get("releases") or []):
        return False
    if builds is not None and not set(builds) <= set(coverage.get("builds") or []):
        return False
    return cve_digest is None or str(coverage.get("cves_sha256") or "") == cve_digest


class CvesService:
    def __init__(self, config, clock, backend="system", store=None):
        self.config = config
        self.clock = clock
        self.backend = backend
        self.store = store
        self.dir = config.path("cves")
        self.result_path = os.path.join(self.dir, "result.json")
        self.refresh_path = os.path.join(self.dir, "refresh.json")
        self.due_path = os.path.join(self.dir, "refresh-due.json")
        self.feeds = FeedStore(self.dir)
        self._store_lock = SharedLock(os.path.join(self.dir, "match.lock"))
        self._lock = threading.RLock()
        self._cache: tuple[tuple[int, int], dict[str, Any]] | None = None

    def _now(self):
        return int(self.clock.time())

    def _read_feed(self, key):
        return self.feeds.read(key)

    def _write_json(self, path, obj):
        self.feeds.write_json(path, obj)

    def _run_feed(self, key, url, max_bytes, parser, accept, now, *, coverage=None, covered=None):
        return self.feeds.run_feed(
            key, url, max_bytes, parser, accept, now, coverage=coverage, covered=covered
        )

    def _refresh_windows(self, now, builds):
        key = "windows"
        old = self._read_feed(key)
        wanted = _sorted_names(builds)
        coverage = {"builds": wanted}
        covered = _feed_covers(old, builds=wanted)
        return self.feeds.refresh_windows(
            now,
            builds,
            MSRC_INDEX,
            MAX_MSRC_INDEX,
            MAX_MSRC,
            coverage=coverage,
            covered=covered,
        )

    def _last_refresh_at(self):
        try:
            with open(self.refresh_path, encoding="utf-8") as f:
                data = json.load(f)
            return int(data.get("at") or 0) if isinstance(data, dict) else 0
        except OSError, ValueError:
            return 0

    def _mark_due(self, now):
        try:
            self.feeds.write_json(self.due_path, {"at": int(now)})
        except OSError as e:
            degraded(log, "CVE refresh due marker", e)

    def _clear_due(self):
        with contextlib.suppress(OSError):
            os.unlink(self.due_path)

    def _hosts(self):
        try:
            return self.store.hosts() if self.store else []
        except Exception as e:  # noqa: BLE001
            degraded(log, "CVE host list", e)
            return []

    def server_contexts(self, now=0):
        out = []
        for h in self._hosts():
            snap = None
            try:
                snap = self.store.latest_snapshot(h["id"])
            except Exception as e:  # noqa: BLE001
                degraded(log, "CVE snapshot %s" % h.get("id"), e)
            if isinstance(snap, dict):
                payload = dict(snap.get("payload") or {})
                row = None
                getter = getattr(self.store, "installed_row", None)
                if getter is not None:
                    try:
                        row = getter(h["id"])
                    except Exception as e:  # noqa: BLE001
                        degraded(log, "installed list %s" % h.get("id"), e)
                if isinstance(row, dict) and int(row.get("at") or 0) > 0:
                    payload["installed"] = {
                        "at": int(row.get("at") or 0),
                        "status_mtime": int(row.get("status_mtime") or 0),
                        "digest": str(row.get("digest") or ""),
                        "packages": row.get("packages") or [],
                        "earlier": row.get("earlier") or {},
                    }
                snap = {**snap, "payload": payload}
            out.append(server_context(h, snap, now))
        return out

    @staticmethod
    def _planned(servers):
        deb = [s for s in servers if s["os"] == "debian"]
        ubu = [s for s in servers if s["os"] == "ubuntu"]
        win = [s for s in servers if s["os"] == "windows"]
        ubu_codes = sorted({s["codename"] for s in ubu if s["codename"]})
        products = []
        if deb:
            products.append("debian")
        if ubu:
            products.append("ubuntu")
        if win:
            products.append("windows")
        if any(s.get("proxmox") for s in servers):
            products.append("proxmox-ve")
        needed: list[str] = []
        if any(s["codename"] for s in deb):
            needed.append("debian")
        needed.extend("ubuntu:%s" % c for c in ubu_codes)
        if any(s.get("windows_build") for s in win):
            needed.append("windows")
        if servers:
            needed.append("cisa")
        needed.extend("endoflife:%s" % p for p in products)
        if servers:
            needed.append("epss")
        return deb, ubu, win, ubu_codes, products, needed

    def refresh(self, now=None):
        """Fetch the needed lists one at a time, then match and store the result."""
        now = self._now() if now is None else int(now)
        try:
            servers = self.server_contexts(now)
            deb, ubu, win, ubu_codes, products, needed = self._planned(servers)
            deb_rels = {s["codename"] for s in deb if s["codename"]}
            deb_pkgs: set[str] = set()
            for s in deb:
                inst, _known, _pending = installed_facts(s["payload"])
                deb_pkgs.update(inst)
            if "debian" in needed:
                coverage = {
                    "packages": _sorted_names(deb_pkgs),
                    "releases": _sorted_names(deb_rels),
                }
                covered = _feed_covers(self._read_feed("debian"), packages=deb_pkgs, releases=deb_rels)
                self._run_feed(
                    "debian",
                    DEBIAN_URL,
                    MAX_DEBIAN,
                    lambda p: parse_debian_json(p, deb_pkgs, deb_rels),
                    "application/json",
                    now,
                    coverage=coverage,
                    covered=covered,
                )
            ubu_pkgs: dict[str, set[str]] = {c: set() for c in ubu_codes}
            for s in ubu:
                code = s["codename"]
                if code in ubu_pkgs:
                    inst, _known, _pending = installed_facts(s["payload"])
                    ubu_pkgs[code].update(inst)
            for code in ubu_codes:
                key = "ubuntu:%s" % code
                quoted = urllib.parse.quote(code, safe="")
                pkgs = ubu_pkgs.get(code, set())
                coverage = {"packages": _sorted_names(pkgs)}
                covered = _feed_covers(self._read_feed(key), packages=pkgs)

                def parse_cve(p, c=code, wanted=pkgs):
                    return parse_ubuntu_oval(p, c, wanted), {"source": "cve"}

                feed = self._run_feed(
                    key,
                    UBUNTU_CVE_URL % quoted,
                    MAX_UBUNTU,
                    parse_cve,
                    "application/x-bzip2",
                    now,
                    coverage=coverage,
                    covered=covered,
                )

                def parse_usn(p, c=code, wanted=pkgs):
                    return parse_ubuntu_oval(p, c, wanted), {"source": "usn"}

                if feed.get("error") and not feed.get("data"):
                    covered = _feed_covers(self._read_feed(key), packages=pkgs)
                    self._run_feed(
                        key,
                        UBUNTU_URL % quoted,
                        MAX_UBUNTU,
                        parse_usn,
                        "application/x-bzip2",
                        now,
                        coverage=coverage,
                        covered=covered,
                    )
            win_builds = {s["windows_build"] for s in win if s.get("windows_build")}
            if win_builds:
                self._refresh_windows(now, win_builds)
            if servers:
                self._run_feed("cisa", CISA_URL, MAX_CISA, parse_cisa, "application/json", now)
            for product in products:
                key = "endoflife:%s" % product
                self._run_feed(
                    key,
                    EOL_URL % urllib.parse.quote(product, safe=""),
                    MAX_EOL,
                    lambda p, prod=product: parse_eol_product(p, prod),
                    "application/json",
                    now,
                )
            # Wanted CVEs for EPSS: every CVE in the current distro/Windows lists.
            wanted: set[str] = set()
            for key in ["debian"] + ["ubuntu:%s" % c for c in ubu_codes] + ["windows"]:
                data = self._read_feed(key).get("data") or {}
                for by_cve in data.values():
                    wanted.update(by_cve)
            if servers:
                digest = _cves_digest(wanted)
                coverage = {"cves_sha256": digest, "count": len(wanted)}
                covered = _feed_covers(self._read_feed("epss"), cve_digest=digest)

                def epss_parse(p):
                    scores, score_date = parse_epss(p, wanted)
                    return scores, {"score_date": score_date}

                self._run_feed(
                    "epss",
                    EPSS_URL,
                    MAX_EPSS,
                    epss_parse,
                    "application/gzip, */*",
                    now,
                    coverage=coverage,
                    covered=covered,
                )
            return self._match_and_store(servers, ubu_codes, products, needed, now)
        finally:
            try:
                self.feeds.write_json(self.refresh_path, {"at": now})
            except OSError as e:
                degraded(log, "CVE refresh time", e)

    def refresh_due(self, now=None):
        """Background entry point: daily, or sooner when a server check found a gap (at most hourly)."""
        now = self._now() if now is None else int(now)
        due = os.path.exists(self.due_path)
        last = self._last_refresh_at()
        daily = last <= 0 or now - last >= REFRESH_DAILY
        if not daily and not due:
            return {"skipped": True, "reason": "not due", "last_refresh_at": last}
        if due and not daily and last > 0 and now - last < REFRESH_MIN_INTERVAL:
            return {"skipped": True, "reason": "waiting", "last_refresh_at": last}
        return self.refresh(now)

    def rematch(self, now=None):
        """Match stored lists again (no download), for example after an install finishes."""
        now = self._now() if now is None else int(now)
        if self.backend == "fake":
            return {"generated_at": now, "rematch": True}
        servers = self.server_contexts(now)
        _deb, _ubu, _win, ubu_codes, products, needed = self._planned(servers)
        feeds_present = any(int(self._read_feed(k).get("at") or 0) > 0 for k in needed)
        if not feeds_present:
            return {"generated_at": now, "servers": len(servers), "items": 0, "rematch": True}
        return self._match_and_store(servers, ubu_codes, products, needed, now)

    def _match_and_store(self, servers, ubu_codes, products, needed, now):
        with self._store_lock:
            return self._match_and_store_locked(servers, ubu_codes, products, needed, now)

    def _match_and_store_locked(self, servers, ubu_codes, products, needed, now):
        # Load only the list(s) one group of servers needs, match, and stream the items
        # to a temporary file so a large result never sits in memory all at once.
        eol_products = {p: self._read_feed("endoflife:%s" % p) for p in products}
        cisa_data = self._read_feed("cisa").get("data") or {}
        epss_data = self._read_feed("epss").get("data") or {}
        feeds_data = {"cisa": cisa_data, "epss": epss_data}
        lists_meta: dict[str, dict[str, Any]] = {}
        for key in needed:
            feed = self._read_feed(key)
            at = int(feed.get("at") or 0)
            lists_meta[key] = {
                "at": at,
                "failed_at": int(feed.get("failed_at") or 0),
                "error": str(feed.get("error") or ""),
                "ok": bool(at) and not feed.get("error"),
                "source": str(feed.get("source") or ""),
            }
        ats: list[int] = [int(m["at"]) for m in lists_meta.values() if m["at"]]
        lists_at = min(ats) if ats else 0
        entries: dict[str, dict[str, Any]] = {}
        os.makedirs(self.dir, exist_ok=True)
        fd, items_tmp = tempfile.mkstemp(dir=self.dir, prefix=".items-", suffix=".tmp")
        item_count = 0
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as itemf:

                def do_group(group_servers, lists):
                    nonlocal item_count
                    for srv in group_servers:
                        base, rows = match_one(srv, lists, feeds_data, eol_products, now)
                        entries[srv["host_id"]] = base
                        for row in rows:
                            itemf.write(json.dumps(row, separators=(",", ":")) + "\n")
                            item_count += 1

                handled: set[str] = set()
                deb_group = [x for x in servers if x["os"] == "debian" and x.get("ok")]
                if deb_group:
                    handled.update(x["host_id"] for x in deb_group)
                    deb_feed = self._read_feed("debian")
                    do_group(deb_group, {"debian": deb_feed, "ubuntu": {}, "windows": {}})
                    deb_feed = None
                for code in ubu_codes:
                    group = [
                        x for x in servers if x["os"] == "ubuntu" and x["codename"] == code and x.get("ok")
                    ]
                    if group:
                        handled.update(x["host_id"] for x in group)
                        ubu_feed = self._read_feed("ubuntu:%s" % code)
                        if not ubu_feed:
                            ubu_feed = {"key": "ubuntu:%s" % code, "data": {}, "coverage": {}}
                        do_group(group, {"debian": {}, "ubuntu": {code: ubu_feed}, "windows": {}})
                        ubu_feed = None
                win_group = [x for x in servers if x["os"] == "windows" and x.get("ok")]
                if win_group:
                    handled.update(x["host_id"] for x in win_group)
                    win_feed = self._read_feed("windows")
                    if not win_feed:
                        win_feed = {"key": "windows", "data": {}, "coverage": {}}
                    do_group(win_group, {"debian": {}, "ubuntu": {}, "windows": win_feed})
                    win_feed = None
                rest = [x for x in servers if x["host_id"] not in handled]
                if rest:
                    do_group(rest, {"debian": {}, "ubuntu": {}, "windows": {}})
            out_servers = [entries.get(s["host_id"]) for s in servers]
            out_servers = [s for s in out_servers if s is not None]
            self.feeds.write_result_streamed(
                self.result_path, lists_meta, list(NOTES), out_servers, items_tmp, now, lists_at
            )
            needs_refresh = any(
                bool(s.get("not_checked")) or int(s.get("not_checked_packages") or 0) > 0
                for s in out_servers
                if isinstance(s, dict)
            )
            if needs_refresh:
                self._mark_due(now)
            else:
                self._clear_due()
        finally:
            with contextlib.suppress(OSError):
                os.unlink(items_tmp)
        with self._lock:
            self._cache = None
        return {
            "generated_at": now,
            "lists": {k: {"at": v["at"], "error": v["error"]} for k, v in lists_meta.items()},
            "servers": len(out_servers),
            "items": item_count,
            "rematch": True,
        }

    def _load_result(self):
        if self.backend == "fake":
            return demo_result(self._hosts(), self._now())
        try:
            st = os.stat(self.result_path)
        except OSError:
            return None
        sig = (st.st_mtime_ns, st.st_size)
        with self._lock:
            if self._cache is not None and self._cache[0] == sig:
                return self._cache[1]
            try:
                with open(self.result_path, "rb") as f:
                    data = json.loads(f.read().decode("utf-8", "replace"))
            except (OSError, ValueError) as e:
                degraded(log, "stored CVE result", e)
                return None
            if not isinstance(data, dict):
                return None
            self._cache = (sig, data)
            return data

    def _empty(self):
        return {
            "schema": 1,
            "ready": False,
            "generated_at": 0,
            "lists_at": 0,
            "lists": {},
            "notes": ["CVE lists have not been checked yet."],
            "servers": [],
            "items": [],
        }

    def generated_at(self):
        return int((self._load_result() or {}).get("generated_at") or 0)

    def query(self, server="", state="", attacked=False):
        state = str(state or "").strip().lower()
        if state == "all":
            state = ""
        if state not in ("", "waiting", "no_fix", "restart"):
            raise ValueError("state must be waiting, no_fix or restart")
        full = self._load_result() or self._empty()
        servers = list(full.get("servers") or [])
        items = list(full.get("items") or [])
        host = str(server or "").strip()
        if host:
            selected = [s for s in servers if str(s.get("host_id")) == host or str(s.get("name")) == host]
            ids = {str(s.get("host_id")) for s in selected}
            servers = selected
            items = [r for r in items if str(r.get("server_id")) in ids]
        if state:
            items = [r for r in items if r.get("state") == state]
        if attacked:
            items = [r for r in items if r.get("attacked")]
        items.sort(key=row_sort_key)
        out = dict(full)
        out["servers"] = servers
        out["items"] = items
        out["ready"] = bool(full.get("ready", full.get("generated_at")))
        return out
