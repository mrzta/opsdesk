"""Fetching the free CVE lists: HTTPS only, allow-listed hosts, same-host
redirects only, per-list size limit, 60 s network timeout, ETag/If-Modified-Since
and a few bounded retries. Nothing about a managed server is ever sent."""

import contextlib
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from opsdesk import USER_AGENT

ALLOWED_HOSTS = frozenset(
    {
        "security-tracker.debian.org",
        "security-metadata.canonical.com",
        "www.cisa.gov",
        "epss.empiricalsecurity.com",
        "endoflife.date",
        "api.msrc.microsoft.com",
    }
)
TIMEOUT = 60
RETRY_DELAYS = (5, 20)
CHUNK = 65536
MAX_REDIRECTS = 5


class FeedError(Exception):
    """A list could not be fetched or parsed; the last good copy stays."""


def validate_url(url, host=None):
    p = urllib.parse.urlsplit(str(url or ""))
    if p.scheme != "https" or p.username or p.password:
        raise FeedError("only https is allowed")
    if p.hostname not in ALLOWED_HOSTS:
        raise FeedError("host is not on the list of allowed sources: %s" % (p.hostname or "?"))
    if host is not None and p.hostname != host:
        raise FeedError("unexpected host: %s" % p.hostname)
    if p.port not in (None, 443):
        raise FeedError("only the standard https port is allowed")
    return url


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(urllib.parse.urljoin(req.full_url, newurl))
        validate_url(new.geturl())
        if new.hostname != old.hostname:
            raise FeedError("redirect to another host refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def default_opener():
    return urllib.request.build_opener(_SameHostRedirect())


def download_to_file(
    url,
    dest,
    *,
    meta=None,
    max_bytes,
    accept="application/json",
    timeout=TIMEOUT,
    retries: int | None = None,
    opener=None,
    sleep=time.sleep,
):
    """GET url into dest. Returns a dict with status ok|not_modified and headers.
    Raises FeedError (never leaves a partial dest behind)."""
    validate_url(url)
    meta = meta or {}
    headers = {"Accept": accept, "User-Agent": USER_AGENT}
    if meta.get("etag"):
        headers["If-None-Match"] = str(meta["etag"])[:200]
    if meta.get("last_modified"):
        headers["If-Modified-Since"] = str(meta["last_modified"])[:200]
    op = opener or default_opener()
    os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
    last_error = "could not fetch the list"
    if retries is None:
        retries = len(RETRY_DELAYS)
    attempts = 1 + max(0, min(int(retries), len(RETRY_DELAYS)))
    for attempt in range(attempts):
        if attempt:
            delay = RETRY_DELAYS[min(attempt - 1, len(RETRY_DELAYS) - 1)]
            sleep(delay)
        try:
            req = urllib.request.Request(url, headers=headers, method="GET")  # noqa: S310 - validated https
            try:
                resp = op.open(req, timeout=timeout)  # noqa: S310 - url is validated https + allow-listed host
            except urllib.error.HTTPError as e:
                if e.code == 304:
                    return {
                        "status": "not_modified",
                        "etag": e.headers.get("ETag") or meta.get("etag", ""),
                        "last_modified": e.headers.get("Last-Modified") or meta.get("last_modified", ""),
                        "size": 0,
                    }
                retryable = e.code == 429 or 500 <= e.code < 600
                last_error = "HTTP %d" % e.code
                if retryable and attempt + 1 < attempts:
                    ra = (e.headers.get("Retry-After") or "").strip()
                    if ra.isdigit() and 0 < int(ra) <= 30:
                        with contextlib.suppress(OSError):
                            sleep(int(ra))
                    continue
                raise FeedError(last_error) from e
            with resp:
                size = 0
                tmp = dest + ".part"
                try:
                    with open(tmp, "wb") as f:
                        while True:
                            chunk = resp.read(CHUNK)
                            if not chunk:
                                break
                            size += len(chunk)
                            if size > max_bytes:
                                raise FeedError(
                                    "list is larger than the %d MB limit" % (max_bytes // (1024 * 1024))
                                )
                            f.write(chunk)
                    os.replace(tmp, dest)
                except BaseException:
                    with contextlib.suppress(OSError):
                        os.unlink(tmp)
                    raise
            return {
                "status": "ok",
                "etag": resp.headers.get("ETag") or "",
                "last_modified": resp.headers.get("Last-Modified") or "",
                "size": size,
            }
        except FeedError:
            _unlink(dest + ".part")
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_error = str(getattr(e, "reason", e))[:160] or type(e).__name__
            if attempt + 1 < attempts:
                continue
            raise FeedError(last_error) from e
    raise FeedError(last_error)


def _unlink(path):
    with contextlib.suppress(OSError):
        os.unlink(path)
