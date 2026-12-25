"""The latest stable Python for the servers OpsDesk manages (Flask-free).

`Pythons.latest()` asks python-build-standalone's newest release once a day and remembers it.
`Pythons.keep_current()` runs in the 5-minute job and brings one server at a time up to it:
the server downloads the build, checks it and puts it next to its system Python
(`python-latest` in opsdesk/helper.py). A server that failed is tried again after six hours.
"""

import json
import logging
import os
import re
import urllib.request

log = logging.getLogger(__name__)

SOURCE = "https://github.com/astral-sh/python-build-standalone/releases"
ASSET = re.compile(
    r"^([0-9a-f]{64})\s+(cpython-(\d+\.\d+\.\d+)\+(\d+)-(x86_64|aarch64)-unknown-linux-gnu-install_only_stripped\.tar\.gz)$"
)
CHECK_SECS = 24 * 3600
RETRY_SECS = 6 * 3600


def parse_sums(text):
    """{version, builds: {machine: {url, sha256}}} of the highest finished version in SHA256SUMS."""
    found: dict[str, dict[str, dict[str, str]]] = {}
    for ln in text.splitlines():
        m = ASSET.match(ln.strip())
        if m:
            sha, name, version, tag, machine = m.groups()
            url = "%s/download/%s/%s" % (SOURCE, tag, name.replace("+", "%2B"))
            found.setdefault(version, {})[machine] = {"url": url, "sha256": sha}
    if not found:
        raise ValueError("the release lists no finished Python for Linux")
    version = max(found, key=lambda v: tuple(int(x) for x in v.split(".")))
    return {"version": version, "builds": found[version]}


def fetch_latest():
    with urllib.request.urlopen(SOURCE + "/latest", timeout=15) as r:  # noqa: S310 - fixed https URL
        tag = r.geturl().rstrip("/").rpartition("/")[2]
    if not tag.isdigit():
        raise ValueError("the newest Python release could not be read")
    with urllib.request.urlopen("%s/download/%s/SHA256SUMS" % (SOURCE, tag), timeout=30) as r:  # noqa: S310
        return parse_sums(r.read(4 << 20).decode("utf-8", "replace"))


class Pythons:
    def __init__(self, state_dir, fetch=fetch_latest):
        self.path = os.path.join(state_dir, "python-latest.json")
        self.fetch = fetch

    def _load(self):
        try:
            with open(self.path) as f:
                data = json.load(f)
        except OSError, ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    def _save(self, data):
        tmp = self.path + ".new"
        with open(tmp, "w") as f:
            json.dump(data, f)
        os.replace(tmp, self.path)

    def latest(self, now):
        """The newest release; the last known one when it cannot be looked up."""
        data = self._load()
        if now - int(data.get("checked") or 0) >= CHECK_SECS:
            data["checked"] = now
            try:
                data["release"] = self.fetch()
            except Exception as e:  # noqa: BLE001 - no internet now: ask again tomorrow
                log.warning("latest Python not looked up: %s: %s", type(e).__name__, str(e)[:200])
            self._save(data)
        return data.get("release")

    def keep_current(self, hosts, installed, install, now):
        """Bring the first server that is behind up to date. `installed(host)` gives its version, or
        None when it cannot take one. Returns (host, version, error) or None when all are current."""
        able = [(host, have) for host in hosts if (have := installed(host)) is not None]
        release = self.latest(now) if able else None
        if not release:
            return None
        for host, have in able:
            if have == release["version"]:
                continue
            data = self._load()
            tried = data.setdefault("tried", {})
            if now - int(tried.get(host["id"]) or 0) < RETRY_SECS:
                continue
            tried[host["id"]] = now
            self._save(data)
            try:
                install(host, release)
            except Exception as e:  # noqa: BLE001 - told to the caller, tried again later
                return host, release["version"], str(e)[:300]
            return host, release["version"], ""
        return None
