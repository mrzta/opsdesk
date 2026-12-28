"""Release discovery for OpsDesk itself: the newest image on GitHub or Docker Hub (or a Gitea feed the owner
entered) and the cached check result.
Updates are applied by pulling the Docker image, never from inside the app.
No Flask; the network is handed in so tests can replace it."""

import base64
import json
import logging
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

from opsdesk import USER_AGENT, secretbox
from opsdesk import alerts as alertmod
from opsdesk.config import Config
from opsdesk.logging_setup import degraded, important_info
from opsdesk.ports import Clock

log = logging.getLogger(__name__)

VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
# Where new versions come from until the owner enters a Gitea feed of their own. No account is needed.
IMAGE = os.environ.get("OPSDESK_VPN_IMAGE") or "ghcr.io/mrzta/opsdesk"
# Where the Windows app's releases are (https://server/owner/name), set when the image is built.
APP_FEED = os.environ.get("OPSDESK_VPN_APP_FEED") or ""
UPDATE_COMMAND = "docker compose pull && docker compose up -d"


def version_key(v):
    m = VERSION_RE.match((v or "").lstrip("v"))
    return tuple(int(x) for x in m.groups()) if m else (-1, -1, -1)


def valid_version_str(v):
    return bool(VERSION_RE.match((v or "").lstrip("v")))


def opsdesk_release_tag(tag):
    """The Windows apps' tags live in the same Gitea feed but are not Docker releases."""
    tag = str(tag or "")
    return bool(tag) and not tag.startswith(("desktop-v", "app-v"))


GITHUB = "https://github.com"


def releases_url(server, repo, limit):
    """Where a server lists its releases. GitHub and Gitea answer with the same fields."""
    if server == GITHUB:
        return "https://api.github.com/repos/%s/releases?per_page=%d" % (repo, limit)
    return "%s/api/v1/repos/%s/releases?limit=%d" % (server, repo, limit)


def http_get_json(url, cfg, timeout=15):
    """GET JSON from the configured Gitea host. The token is sent only to that host, and
    stripped again if a redirect leaves it."""

    class StripHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002 - urllib signature
            new = super().redirect_request(req, fp, code, msg, headers, newurl)
            if (
                new is not None
                and urllib.parse.urlparse(newurl).netloc != urllib.parse.urlparse(req.full_url).netloc
            ):
                new.headers.pop("Authorization", None)
                new.unredirected_hdrs.pop("Authorization", None)
            return new

    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    if (
        cfg.get("token")
        and urllib.parse.urlparse(url).netloc == urllib.parse.urlparse(cfg["server_url"]).netloc
    ):
        headers["Authorization"] = "token " + cfg["token"]
    req = urllib.request.Request(url, headers=headers)  # noqa: S310 - configured Gitea host
    started = time.monotonic()
    try:
        with urllib.request.build_opener(StripHandler).open(req, timeout=timeout) as r:  # noqa: S310
            data = json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        log.warning(
            "release feed %s: HTTP %s after %.1f s",
            urllib.parse.urlparse(url).netloc,
            e.code,
            time.monotonic() - started,
        )
        raise
    took = time.monotonic() - started
    if took > 5:
        log.info("release feed %s was slow: %.1f s", urllib.parse.urlparse(url).netloc, took)
    return data


def hub_version(image=IMAGE, timeout=15):
    """The version label of an image's `latest` on GitHub or Docker Hub: no account, no download."""
    hub = not image.startswith("ghcr.io/")
    image = image.removeprefix("ghcr.io/").split(":")[0]
    if not re.fullmatch(r"[a-z0-9_-]{1,60}/[a-z0-9._-]{1,120}", image):
        raise ValueError("not an image on GitHub or Docker Hub: %r" % image[:80])

    def get(url, token="", accept="application/json"):
        req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": USER_AGENT})  # noqa: S310
        if token:  # not passed on when the registry redirects to its file store
            req.add_unredirected_header("Authorization", "Bearer " + token)
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - fixed https hosts
            return json.loads(r.read(2_000_000).decode("utf-8", "replace"))

    oci, docker = "application/vnd.oci.image.", "application/vnd.docker.distribution.manifest."
    kinds = ", ".join(
        (oci + "index.v1+json", oci + "manifest.v1+json", docker + "list.v2+json", docker + "v2+json")
    )
    door, base = (
        ("https://auth.docker.io/token?service=registry.docker.io&", "https://registry-1.docker.io")
        if hub
        else ("https://ghcr.io/token?", "https://ghcr.io")
    )
    token = get(door + "scope=repository:%s:pull" % image)["token"]
    base += "/v2/%s/" % image
    manifest = get(base + "manifests/latest", token, kinds)
    if manifest.get("manifests"):
        entries = manifest["manifests"]
        picked = [m for m in entries if (m.get("platform") or {}).get("architecture") == "amd64"]
        if not picked:
            picked = [
                m
                for m in entries
                if (m.get("platform") or {}).get("architecture") not in (None, "", "unknown")
            ] or entries
        manifest = get(base + "manifests/" + picked[0]["digest"], token, kinds)
    labels = (get(base + "blobs/" + manifest["config"]["digest"], token).get("config") or {}).get(
        "Labels"
    ) or {}
    version = str(labels.get("org.opencontainers.image.version") or "")
    if not valid_version_str(version):
        raise ValueError("the newest image does not say its version")
    return version


def changelog_section(text, version):
    m = re.search(
        r"^#{1,3}\s*\[?v?%s\]?(?![0-9A-Za-z.])[^\n]*\n(.*?)(?=^#{1,3}\s|\Z)" % re.escape(version),
        text,
        re.M | re.S,
    )
    return m.group(1).strip() if m else ""


def _clean_notes(body):
    """Release notes for display: real newlines, without old checksum blocks."""
    body = re.sub(r"<br\s*/?>", "\n", body, flags=re.I)
    body = re.sub(r"```.*?```", "", body, flags=re.S)
    body = re.sub(r"^Verify a package downloaded.*$", "", body, flags=re.M)
    return re.sub(r"\n{3,}", "\n\n", body).strip()


def release_view(rel):
    tag = str(rel.get("tag_name") or "")
    return {
        "version": tag.lstrip("v"),
        "tag": tag,
        "name": rel.get("name") or tag,
        "body": _clean_notes(rel.get("body") or ""),
        "published_at": rel.get("published_at") or rel.get("created_at") or "",
        "prerelease": bool(rel.get("prerelease")),
        "draft": bool(rel.get("draft")),
        "assets": rel.get("assets") or [],
    }


DESKTOP_TAG_RE = re.compile(r"^desktop-v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


class UpdateService:
    def __init__(
        self,
        config: Callable[[], Config],
        clock: Clock,
        *,
        fetch_json: Callable[..., Any] = http_get_json,
        fetch_hub: Callable[[], str] = hub_version,
        demo_feed: Callable[[], list] | None = None,
    ):
        self._config = config
        self.clock = clock
        self.fetch_json = fetch_json
        self.fetch_hub = fetch_hub
        self.demo_feed = demo_feed
        self._feed_wait = 0  # after a failure, no new question before this time

    # -- settings
    def load_settings(self):
        data = alertmod._load_json(self._config().update_settings_file, {})
        own = bool(data.get("own_source"))
        return {
            "server_url": str(data.get("server_url") or "").rstrip("/") if own else "",
            "repo": str(data.get("repo") or "") if own else "",
            "own_source": own,
            "token": secretbox.unseal_or_blank(
                str(data.get("token") or ""), "updates.token", self._config().state
            ),
            "include_prereleases": bool(data.get("include_prereleases", False)),
            "last_check": data.get("last_check") if isinstance(data.get("last_check"), dict) else None,
            "notified_version": str(data.get("notified_version") or ""),
        }

    def save_settings(self, data):
        sealed = secretbox.seal(data.get("token") or "", "updates.token", self._config().state)
        alertmod.save_json(self._config().update_settings_file, {**data, "token": sealed})

    # -- release feed
    def fetch_releases(self, cfg, include_desktop=False):
        if self.demo_feed is not None and self._config().backend == "fake" and not cfg["server_url"]:
            all_rows = [release_view(r) for r in self.demo_feed()]
        elif not cfg["server_url"] or not cfg["repo"]:
            return [release_view({"tag_name": "v" + self.fetch_hub()})]
        else:
            url = releases_url(cfg["server_url"], cfg["repo"], 100)
            all_rows = [release_view(r) for r in self.fetch_json(url, cfg)]
            # OpsDesk's own versions are plain tags since 2026-12-23; only the Windows app has release pages.
            known = {r["tag"] for r in all_rows}
            url = "%s/api/v1/repos/%s/tags?limit=50" % (cfg["server_url"], cfg["repo"])
            for t in [] if cfg["server_url"] == GITHUB else self.fetch_json(url, cfg):
                name = str(t.get("name") or "")
                if name not in known and opsdesk_release_tag(name):
                    made = str((t.get("commit") or {}).get("created") or "")
                    all_rows.append(release_view({"tag_name": name, "published_at": made}))
        if include_desktop:
            return all_rows
        return [r for r in all_rows if opsdesk_release_tag(r.get("tag"))]

    def desktop_tray(self, cfg, releases):
        """Newest signed tray release known from the same already-fetched release feed."""
        usable = []
        for rel in releases:
            tag = str(rel.get("tag") or "")
            m = DESKTOP_TAG_RE.match(tag)
            if not m or rel.get("draft") or rel.get("prerelease"):
                continue
            names = {str(a.get("name") or "") for a in (rel.get("assets") or []) if isinstance(a, dict)}
            version = ".".join(m.groups())
            # The installer is named after the brand it was built for: <Brand>-<version>-x64.msi.
            package = re.compile(r"[A-Za-z0-9._-]+-%s-x64\.msi" % re.escape(version))
            msi = next((n for n in sorted(names) if package.fullmatch(n)), "")
            if not msi or not {"SHA256SUMS", msi + ".sig"} <= names:
                continue
            url = ""
            for a in rel.get("assets") or []:
                if isinstance(a, dict) and str(a.get("name") or "") == msi:
                    browser = str(a.get("browser_download_url") or "")
                    if browser:
                        url = browser.rsplit("/", 1)[0] + "/"
            if not url and cfg.get("server_url") and cfg.get("repo"):
                url = "%s/%s/releases/download/%s/" % (
                    cfg["server_url"].rstrip("/"),
                    cfg["repo"],
                    tag,
                )
            if url:
                usable.append((version_key(version), version, url))
        if not usable:
            return None
        _, version, url = max(usable, key=lambda item: item[0])
        return {"version": version, "url": url}

    def refresh_app(self, max_age):
        """Ask for the newest Windows app when the last answer is older than max_age seconds.
        Returns it (None: not known) and what went wrong."""
        cfg = self.load_settings()
        last, now = cfg["last_check"] or {}, int(self.clock.time())
        if not (cfg["server_url"] and cfg["repo"]):
            m = re.fullmatch(r"(https://[A-Za-z0-9.:-]+)/([\w.-]+/[\w.-]+)", APP_FEED)
            if not m:
                return last.get("tray"), "This OpsDesk does not know where the app's releases are."
            cfg = {**cfg, "server_url": m[1], "repo": m[2], "token": ""}
        if self._config().backend == "fake" or now - int(last.get("tray_ts") or 0) < max_age:
            return last.get("tray"), ""
        if now < self._feed_wait:  # GitHub answers 60 questions an hour, for everything at this address
            return last.get("tray"), "Your server could not read the newest version. Try again later."
        try:
            rows = self.fetch_json(releases_url(cfg["server_url"], cfg["repo"], 30), cfg)
            tray = self.desktop_tray(cfg, [release_view(r) for r in rows])
        except Exception as e:  # noqa: BLE001 - offline is a reported state, not a crash
            degraded(log, "the newest Windows app from %s" % cfg["server_url"], e)
            self._feed_wait = now + 600
            return last.get("tray"), "Your server could not read the newest version. Try again later."
        if tray and tray != last.get("tray"):
            log.info("newest Windows app: %s", tray["version"])
        saved = self.load_settings()
        saved["last_check"] = {**(saved["last_check"] or {}), "tray": tray, "tray_ts": now}
        self.save_settings(saved)
        return tray, ""

    def _with_notes(self, cfg, releases):
        """Fill empty bodies from CHANGELOG.md in the release (same host/auth)."""
        for rel in releases[-10:]:  # the newest ones: each is a request of its own
            if rel["body"] or cfg["server_url"] in ("", GITHUB) or self._config().backend == "fake":
                continue
            try:  # notes are best-effort
                data = self.fetch_json(
                    "%s/api/v1/repos/%s/contents/CHANGELOG.md?ref=%s"
                    % (cfg["server_url"], cfg["repo"], rel["tag"]),
                    cfg,
                )
                text = base64.b64decode(data.get("content") or "").decode("utf-8", "replace")
                rel["body"] = changelog_section(text, rel["version"])
            except Exception as e:  # noqa: BLE001
                log.debug("release notes for %s unavailable: %s: %s", rel.get("tag"), type(e).__name__, e)
        return releases

    def current_view(self, prev):
        """A stored check result judged against the version running now: after an image
        update the cached "update available" must not outlive the update."""
        view = dict(prev or {})
        installed = self._config().version
        view["installed_version"] = installed
        latest = view.get("latest")
        view["newer"] = [
            r for r in view.get("newer") or [] if version_key(r["version"]) > version_key(installed)
        ]
        view["update_available"] = bool(latest and version_key(latest["version"]) > version_key(installed))
        return view

    def _failed(self, cfg, prev, now, error):
        result = {**prev, "ts": now, "error": error, "checked_at": now}
        cfg["last_check"] = result
        self.save_settings(cfg)
        return result

    def check(self, cfg=None, force=False):
        """Fetch releases, filter drafts/pre-releases, persist last_check (also on failure,
        keeping the previous latest). Returns the view dict for the page."""
        config = self._config()
        cfg = cfg or self.load_settings()
        now = int(self.clock.time())
        prev = cfg.get("last_check") or {}
        if (
            not force
            and prev.get("ts")
            and now - int(prev["ts"]) < config.update_check_interval
            and not prev.get("error")
            and prev.get("installed_version") == config.version
        ):
            return prev
        try:
            all_releases = self.fetch_releases(cfg, include_desktop=True)
        except Exception as e:  # noqa: BLE001 - offline is a reported state, not a crash
            source = cfg["server_url"] or IMAGE.split("/")[0]
            degraded(log, "update check against %s" % source, e)
            return self._failed(cfg, prev, now, "Could not read the newest version from %s: %s" % (source, e))
        usable = [
            r
            for r in all_releases
            if not r["draft"]
            and valid_version_str(r["version"])
            and (cfg["include_prereleases"] or not r["prerelease"])
        ]
        usable.sort(key=lambda r: version_key(r["version"]))
        latest = usable[-1] if usable else None
        installed = config.version
        newer = [r for r in usable if version_key(r["version"]) > version_key(installed)]
        update_available = bool(latest and version_key(latest["version"]) > version_key(installed))
        newest = str((latest or {}).get("version") or "")
        if update_available and newest and newest != str((prev.get("latest") or {}).get("version") or ""):
            important_info("update found: OpsDesk VPN %s (running %s)", newest, installed)
        if update_available:
            newer = self._with_notes(cfg, newer)
        result = {
            "ts": now,
            "checked_at": now,
            "error": "",
            "installed_version": installed,
            "latest": latest,
            "newer": newer,
            "update_available": update_available,
            "command": UPDATE_COMMAND,
        }
        if cfg["server_url"]:
            result["tray"], result["tray_ts"] = self.desktop_tray(cfg, all_releases), now
        else:  # the image says nothing of the app: refresh_app does
            result.update({k: prev[k] for k in ("tray", "tray_ts") if k in prev})
        cfg["last_check"] = result
        self.save_settings(cfg)
        return result

    def daily_check(self):
        cfg = self.load_settings()
        prev = cfg.get("last_check") or {}
        if (
            prev.get("ts")
            and int(self.clock.time()) - int(prev["ts"]) < self._config().update_check_interval
            and not prev.get("error")
            and prev.get("installed_version") == self._config().version
        ):
            return prev
        return self.check(cfg, force=True)

    def mark_notified(self, version):
        cfg = self.load_settings()
        cfg["notified_version"] = version
        self.save_settings(cfg)
