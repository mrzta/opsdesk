"""World news from the BBC world RSS feed, fetched in the background and kept as JSON.

The Overview never waits on the feed: it reads `world-news.json` in the state folder and, when
that is older than half an hour, a daemon thread fetches a new copy. One refresh runs at a time;
after a failure the old items stay and the next try waits five minutes. Stdlib only.
"""

import contextlib
import email.utils
import html
import json
import logging
import os
import re
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

log = logging.getLogger(__name__)

FEED_URL = "https://feeds.bbci.co.uk/news/world/rss.xml"
SOURCE = "BBC News"
FILE = "world-news.json"
REFRESH_SECS = 30 * 60
RETRY_SECS = 5 * 60
TIMEOUT = 10
MAX_BYTES = 1024 * 1024
MAX_ITEMS = 12
TITLE_CHARS = 200
SUMMARY_CHARS = 300
USER_AGENT = "opsdesk-vpn"
FEED_HOSTS = ("bbci.co.uk", "bbc.co.uk", "bbc.com")
LINK_HOSTS = ("bbc.co.uk", "bbc.com")
ERROR_TEXT = "The world news could not be loaded right now."

_TAG = re.compile(r"<[^>]*>")
_SCRIPT = re.compile(r"<(script|style)\b[^>]*>.*?</\1\s*>", re.I | re.S)

_FAKE = (
    (
        "Example: Countries agree on shared weather warnings",
        "Example summary: A made-up report for the demo, with no real event behind it.",
        "world-90000001",
    ),
    (
        "Example: New rail link opens between two cities",
        "Example summary: A made-up report for the demo, with no real event behind it.",
        "world-90000002",
    ),
    (
        "Example: Museum reopens after roof repairs",
        "Example summary: A made-up report for the demo, with no real event behind it.",
        "world-90000003",
    ),
    (
        "Example: Coastal towns prepare for high tides",
        "Example summary: A made-up report for the demo, with no real event behind it.",
        "world-90000004",
    ),
    (
        "Example: Farmers test a new watering method",
        "Example summary: A made-up report for the demo, with no real event behind it.",
        "world-90000005",
    ),
    (
        "Example: Volunteers plant trees along a river",
        "Example summary: A made-up report for the demo, with no real event behind it.",
        "world-90000006",
    ),
)


def _allowed_host(host: str | None, suffixes: tuple[str, ...]) -> bool:
    name = (host or "").strip().lower().rstrip(".")
    return bool(name) and any(name == s or name.endswith("." + s) for s in suffixes)


class AllowedRedirects(urllib.request.HTTPRedirectHandler):
    """Follow only https redirects that stay on a BBC host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parts = urllib.parse.urlsplit(newurl)
        if parts.scheme != "https" or not _allowed_host(parts.hostname, FEED_HOSTS):
            raise urllib.error.URLError("redirect to a host not allowed")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str = FEED_URL, *, opener: Any = None, timeout: float = TIMEOUT) -> bytes:
    """Download the feed over https, capped at 1 MB and with only our User-Agent header."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not _allowed_host(parts.hostname, FEED_HOSTS):
        raise ValueError("feed address must be https on a BBC host")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310 - https checked above
    opener = opener or urllib.request.build_opener(AllowedRedirects())
    with opener.open(request, timeout=timeout) as response:
        final = urllib.parse.urlsplit(response.geturl())
        if final.scheme != "https" or not _allowed_host(final.hostname, FEED_HOSTS):
            raise ValueError("feed redirected to another host")
        headers = getattr(response, "headers", None)
        length = headers.get("Content-Length") if headers is not None else None
        if length and str(length).strip().isdigit() and int(length) > MAX_BYTES:
            raise ValueError("feed is larger than 1 MB")
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("feed is larger than 1 MB")
    return data


def _clean_text(value: Any, limit: int) -> str:
    """Strip markup, unescape entities, collapse spaces and cap the length."""
    text = str(value or "")
    text = _SCRIPT.sub(" ", text)
    text = _TAG.sub(" ", text)
    text = html.unescape(text)
    text = _SCRIPT.sub(" ", text)
    text = _TAG.sub(" ", text)
    return " ".join(text.split())[:limit].strip()


def clean_link(value: Any) -> str:
    """An https link on bbc.co.uk or bbc.com, without its query string; '' otherwise."""
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        return ""
    if parts.scheme.lower() != "https" or not _allowed_host(parts.hostname, LINK_HOSTS):
        return ""
    if parts.username or parts.password:
        return ""
    return urllib.parse.urlunsplit(("https", parts.netloc, parts.path, "", parts.fragment))


def _when(value: Any) -> int:
    text = str(value or "").strip()
    if not text:
        return 0
    try:
        moment = email.utils.parsedate_to_datetime(text)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        return int(moment.timestamp())
    except TypeError, ValueError, IndexError, OverflowError:
        pass
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        return int(moment.timestamp())
    except ValueError, OverflowError:
        return 0


def parse_feed(data: bytes | str) -> list[dict[str, Any]]:
    """Read RSS/Atom items from feed bytes; refuse DOCTYPE/ENTITY and foreign links."""
    raw = data.encode("utf-8", "replace") if isinstance(data, str) else bytes(data)
    lower = raw.lower()
    if b"<!doctype" in lower or b"<!entity" in lower:
        raise ValueError("feed declares a DOCTYPE or entities")
    root = ET.fromstring(raw)  # noqa: S314 - DOCTYPE/ENTITY refused above, size capped by fetch
    items: list[dict[str, Any]] = []
    for node in root.iter():
        tag = str(node.tag)
        local = tag.rsplit("}", 1)[-1]
        if local == "item":
            title = _clean_text(node.findtext("title"), TITLE_CHARS)
            summary = _clean_text(node.findtext("description"), SUMMARY_CHARS)
            link = clean_link(node.findtext("link"))
            at = _when(node.findtext("pubDate") or node.findtext("published"))
        elif local == "entry":
            title = _clean_text(node.findtext("{*}title"), TITLE_CHARS)
            summary = _clean_text(node.findtext("{*}summary") or node.findtext("{*}content"), SUMMARY_CHARS)
            link = ""
            for child in node:
                if str(child.tag).rsplit("}", 1)[-1] != "link":
                    continue
                if child.get("rel", "alternate") == "alternate":
                    link = clean_link(child.get("href"))
                    break
            at = _when(node.findtext("{*}published") or node.findtext("{*}updated"))
        else:
            continue
        if not title or not link:
            continue
        items.append({"title": title, "summary": summary, "url": link, "at": at})
        if len(items) >= MAX_ITEMS:
            break
    return items


class WorldNews:
    """Saved world news and the background refresh of it."""

    def __init__(
        self,
        config: Any,
        clock: Any = None,
        *,
        fetcher: Callable[[str], bytes] | None = None,
    ) -> None:
        self._config = config
        self.clock = clock or time
        self._fetcher = fetcher
        self._lock = threading.Lock()
        self._refreshing = False

    def _cfg(self) -> Any:
        return self._config() if callable(self._config) else self._config

    def path(self) -> str:
        cfg = self._cfg()
        return os.path.join(str(getattr(cfg, "state", "") or "."), FILE)

    def _fake(self, now: int) -> dict[str, Any]:
        items = [
            {
                "title": title,
                "summary": summary,
                "url": "https://www.bbc.co.uk/news/" + slug,
                "at": now - index * 60,
            }
            for index, (title, summary, slug) in enumerate(_FAKE)
        ]
        return {"items": items, "source": SOURCE, "updated": now, "error": ""}

    def load(self) -> dict[str, Any]:
        try:
            with open(self.path(), encoding="utf-8") as f:
                raw = json.load(f)
        except OSError, ValueError:
            raw = {}
        if not isinstance(raw, dict):
            raw = {}
        items: list[dict[str, Any]] = []
        entries = raw.get("items")
        for entry in entries if isinstance(entries, list) else []:
            if not isinstance(entry, dict):
                continue
            title, url = entry.get("title"), entry.get("url")
            if not isinstance(title, str) or not title or not isinstance(url, str) or not url:
                continue
            try:
                at = int(entry.get("at") or 0)
            except TypeError, ValueError:
                at = 0
            items.append(
                {
                    "title": title[:TITLE_CHARS],
                    "summary": str(entry.get("summary") or "")[:SUMMARY_CHARS],
                    "url": url,
                    "at": at,
                }
            )
        try:
            updated = int(raw.get("updated") or 0)
        except TypeError, ValueError:
            updated = 0
        try:
            failed_at = int(raw.get("failed_at") or 0)
        except TypeError, ValueError:
            failed_at = 0
        items = items[:MAX_ITEMS]
        error = "" if items else str(raw.get("error") or "")
        return {"items": items, "updated": updated, "error": error, "failed_at": failed_at}

    def save(self, data: dict[str, Any]) -> None:
        path = self.path()
        directory = os.path.dirname(path) or "."
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".world-news-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                os.fchmod(f.fileno(), 0o600)
                json.dump(data, f, indent=1, sort_keys=True)
                f.write("\n")
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def _download(self) -> bytes:
        if self._fetcher is None:
            return fetch(FEED_URL)
        return self._fetcher(FEED_URL)

    def _do_refresh(self) -> bool:
        now = int(self.clock.time())
        try:
            items = parse_feed(self._download())
            if not items:
                raise ValueError("the feed had no usable items")
        except Exception as e:  # noqa: BLE001 - a failed refresh keeps the old items
            log.warning("world news refresh failed: %s: %s", type(e).__name__, e)
            old = self.load()
            if old["items"]:
                data = {
                    "items": old["items"],
                    "source": SOURCE,
                    "updated": old["updated"],
                    "error": "",
                    "failed_at": now,
                }
            else:
                data = {
                    "items": [],
                    "source": SOURCE,
                    "updated": 0,
                    "error": ERROR_TEXT,
                    "failed_at": now,
                }
            with contextlib.suppress(OSError):
                self.save(data)
            return False
        data = {
            "items": items[:MAX_ITEMS],
            "source": SOURCE,
            "updated": now,
            "error": "",
            "failed_at": 0,
        }
        try:
            self.save(data)
        except OSError as e:
            log.warning("world news could not be saved: %s", e)
            return False
        return True

    def refresh(self) -> bool:
        """Refresh now in this thread; False when another refresh already runs or it failed."""
        with self._lock:
            if self._refreshing:
                return False
            self._refreshing = True
        try:
            return self._do_refresh()
        finally:
            with self._lock:
                self._refreshing = False

    def _start_refresh(self) -> bool:
        with self._lock:
            if self._refreshing:
                return False
            self._refreshing = True

        def run() -> None:
            try:
                self._do_refresh()
            finally:
                with self._lock:
                    self._refreshing = False

        threading.Thread(target=run, name="opsdesk-world-news", daemon=True).start()
        return True

    def current(self) -> dict[str, Any]:
        now = int(self.clock.time())
        if getattr(self._cfg(), "backend", "system") == "fake":
            return self._fake(now)
        saved = self.load()
        stale = saved["updated"] == 0 or now - saved["updated"] >= REFRESH_SECS
        waiting = bool(saved["failed_at"]) and now - saved["failed_at"] < RETRY_SECS
        if stale and not waiting:
            self._start_refresh()
        items = saved["items"][:MAX_ITEMS]
        return {
            "items": items,
            "source": SOURCE,
            "updated": saved["updated"],
            "error": "" if items else saved["error"],
        }
