"""One-time invite links: a short-lived URL that lets a device fetch its own config.

Only the SHA-256 of each token is stored (invites.json, 0600, written atomically). The
token itself is shown to the admin once, when the link is created, and never kept. A link
can be used once; for ten minutes afterwards the browser that opened it may reload the
config, so a fumbled scan is not fatal.

Flask-free: the web layer decides who may create or open one, this module only stores and
checks records. Time comes from the injected Clock, so tests can move it.
"""

import contextlib
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import tempfile
import threading
from collections.abc import Callable

from opsdesk.jsonstate import read_json

log = logging.getLogger(__name__)

TTLS = {"1h": 3600, "24h": 86400, "7d": 7 * 86400}
DEFAULT_TTL = "24h"
TTL_LABELS = {"1h": "1 hour", "24h": "24 hours", "7d": "7 days"}
GRANT_SECS = 10 * 60  # how long the browser that opened an invite may fetch the config
PRUNE_SECS = 30 * 86400  # records are dropped this long after they end
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,256}$")
MAX_AGENT = 300


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def state(rec, now):
    """active | used | expired | revoked (used wins over expired: that is the plainer story)."""
    if not rec:
        return "unknown"
    if rec.get("revoked_at"):
        return "revoked"
    if rec.get("used_at"):
        return "used"
    if int(rec.get("expires") or 0) <= int(now):
        return "expired"
    return "active"


class RequestLimiter:
    """At most `max_requests` per key in `window` seconds. In memory (one gunicorn worker);
    a restart clears it. Keys are IP addresses, so the table stays small."""

    def __init__(self, clock: Callable[[], float], max_requests=30, window=600):
        self._clock = clock
        self.max_requests = max_requests
        self.window = window
        self.hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key):
        now = self._clock()
        with self._lock:
            if len(self.hits) > 4096:  # bounded: drop keys with nothing recent
                self.hits = {k: v for k, v in self.hits.items() if v and now - v[-1] < self.window}
            recent = [t for t in self.hits.get(key, ()) if now - t < self.window]
            allowed = len(recent) < self.max_requests
            if allowed:
                recent.append(now)
            self.hits[key] = recent
            return allowed


def _clean_agent(text):
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(text or ""))[:MAX_AGENT]


class InviteStore:
    def __init__(self, path: Callable[[], str], clock):
        self._path = path
        self.clock = clock
        self._lock = threading.Lock()

    # --------------------------------------------------------------- file
    def _load(self):
        data = read_json(self._path(), {}, log, "invites state")
        records = data.get("invites") if isinstance(data, dict) else None
        if not isinstance(records, dict):
            return {}
        return {str(k): v for k, v in records.items() if isinstance(v, dict)}

    def _save(self, records):
        """Atomic write, 0600. Prunes first so the file cannot grow without bound."""
        now = int(self.clock.time())

        def ends(rec):
            return max(
                int(rec.get("expires") or 0),
                int(rec.get("used_at") or 0),
                int(rec.get("revoked_at") or 0),
            )

        records = {rid: rec for rid, rec in records.items() if now <= ends(rec) + PRUNE_SECS}
        path = self._path()
        directory = os.path.dirname(path) or "."
        try:
            os.makedirs(directory, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=directory, prefix=".invites-")
            try:
                with os.fdopen(fd, "w") as f:
                    f.write(json.dumps({"version": 1, "invites": records}, indent=1, sort_keys=True) + "\n")
                    f.flush()
                    os.fsync(f.fileno())
                os.chmod(tmp, 0o600)
                os.replace(tmp, path)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)
                raise
        except OSError as e:
            log.warning("cannot write %s: %s", path, e)
            raise  # or a link would look revoked or used up while it still works

    # --------------------------------------------------------------- records
    def get(self, invite_id):
        return self._load().get(str(invite_id))

    def lookup(self, token):
        """The record whose stored hash matches this token, or None. The token itself is
        never stored, logged or compared as plain text."""
        token = token or ""
        if not TOKEN_RE.match(token):
            return None
        wanted = token_hash(token)
        for rec in self._load().values():
            stored = str(rec.get("token_hash") or "")
            if stored and hmac.compare_digest(stored, wanted):
                return rec
        return None

    def create(self, client, ttl=DEFAULT_TTL, created_by=""):
        """(record, token) for a fresh link; any earlier link for this client is revoked."""
        if ttl not in TTLS:
            ttl = DEFAULT_TTL
        token = secrets.token_urlsafe(32)
        now = int(self.clock.time())
        with self._lock:
            records = self._load()
            for rec in records.values():
                if rec.get("client") == client and not rec.get("revoked_at"):
                    rec["revoked_at"] = now
            invite_id = "inv-" + secrets.token_hex(8)
            rec = {
                "id": invite_id,
                "client": client,
                "token_hash": token_hash(token),
                "created": now,
                "expires": now + TTLS[ttl],
                "used_at": 0,
                "used_ip": "",
                "used_agent": "",
                "revoked_at": 0,
                "created_by": str(created_by or ""),
            }
            records[invite_id] = rec
            self._save(records)
        return rec, token

    def revoke(self, invite_id):
        now = int(self.clock.time())
        with self._lock:
            records = self._load()
            rec = records.get(str(invite_id))
            if not rec or rec.get("revoked_at"):
                return False
            rec["revoked_at"] = now
            self._save(records)
        return True

    def revoke_client(self, client):
        """Kill every link for this client (disabling or removing it does this)."""
        now = int(self.clock.time())
        changed = False
        with self._lock:
            records = self._load()
            for rec in records.values():
                if rec.get("client") == client and not rec.get("revoked_at"):
                    rec["revoked_at"] = now
                    changed = True
            if changed:
                self._save(records)
        return changed

    def mark_used(self, invite_id, ip="", agent=""):
        """The updated record when this call used the link up, None when it was already used or
        revoked (two browsers opening at once: only one wins)."""
        now = int(self.clock.time())
        with self._lock:
            records = self._load()
            rec = records.get(str(invite_id))
            if not rec or rec.get("used_at") or rec.get("revoked_at"):
                return None  # already used (or revoked): only the first opener gets the link
            rec["used_at"] = now
            rec["used_ip"] = str(ip or "")[:64]
            rec["used_agent"] = _clean_agent(agent)
            self._save(records)
            return rec

    def for_client(self, client):
        """The newest link for this client that was not revoked (active or used), or None."""
        rows = [r for r in self._load().values() if r.get("client") == client and not r.get("revoked_at")]
        return max(rows, key=lambda r: int(r.get("created") or 0), default=None)

    def prune(self):
        with self._lock:
            self._save(self._load())


# Command-style helper for tests and callers that only need the pass/fail answer.
