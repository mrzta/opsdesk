"""Personal read-only app tokens for companion apps (e.g. the Windows tray app).

Tokens carry 256 random bits with an `odk_` prefix. Only the SHA-256 hash is stored, in a
0600 JSON file written atomically under a lock. The raw token is returned once on creation
and must never be logged, put in a URL, or returned again."""

import contextlib
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
from typing import Any

from opsdesk.jsonstate import read_json
from opsdesk.ports import Clock

log = logging.getLogger(__name__)

PREFIX = "odk_"
ALLOWED_EXPIRY_DAYS = (30, 90, 365)
DEFAULT_EXPIRY_DAYS = 90
MAX_TOKENS = 10
TOUCH_EVERY = 60
NAME_RE = re.compile(r"^[\w .()/-]{1,60}\Z")
TOKEN_ID_RE = re.compile(r"^tok-[0-9a-f]{8}\Z")
SCOPES = frozenset({"look", "exit", "manage"})


class AppTokenStore:
    def __init__(self, path_fn, clock: Clock):
        self._path = path_fn
        self._clock = clock
        self._lock = threading.Lock()
        self._exit_changes: dict[str, list[float]] = {}

    @staticmethod
    def hash_token(raw: str) -> str:
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    @staticmethod
    def clean_name(name: str) -> str:
        clean = " ".join((name or "").split()).strip()
        if not clean or not NAME_RE.match(clean):
            raise ValueError("Enter a short name for this app (letters, numbers, spaces, . - _ /).")
        return clean

    def _read(self) -> list[dict[str, Any]]:
        return read_json(self._path(), [], log, "connected apps", list)

    def _write(self, rows: list[dict[str, Any]]) -> None:
        path = self._path()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w") as f:
                os.fchmod(f.fileno(), 0o600)
                json.dump(rows, f, indent=1)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    @staticmethod
    def _public_row(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": str(row.get("id") or ""),
            "name": str(row.get("name") or ""),
            "created": int(row.get("created") or 0),
            "expires": int(row.get("expires") or 0),
            "last_used": int(row.get("last_used") or 0),
            "last_ip": str(row.get("last_ip") or ""),
            "scope": str(row.get("scope") or "look"),
            "device": str(row.get("device") or ""),
        }

    def check(self, name: str, expires_days: int, scope: str = "look", device: str = "") -> str:
        """The name as it will be kept, or ValueError."""
        if expires_days not in ALLOWED_EXPIRY_DAYS:
            raise ValueError("Expiry must be 30, 90, or 365 days.")
        scope = str(scope or "look").strip().lower()
        if scope not in SCOPES:
            raise ValueError("Scope must be look, exit, or manage.")
        if scope != "look" and not str(device or "").strip():
            raise ValueError("Choose the device this app token belongs to.")
        return self.clean_name(name)

    def create(
        self,
        name: str,
        expires_days: int = DEFAULT_EXPIRY_DAYS,
        scope: str = "look",
        device: str = "",
        trial: int = 0,
    ) -> tuple[str, dict[str, Any]]:
        """With `trial` the token ends after that many seconds, unless keep() is called first."""
        clean = self.check(name, expires_days, scope, device)
        scope = str(scope or "look").strip().lower()
        device = str(device or "").strip()
        now = int(self._clock.time())
        raw = PREFIX + secrets.token_urlsafe(32)  # 256 bits of CSPRNG randomness
        row: dict[str, Any] = {
            "id": "tok-" + secrets.token_hex(4),
            "name": clean,
            "hash": self.hash_token(raw),
            "created": now,
            "expires": now + expires_days * 86400,
            "last_used": 0,
            "last_ip": "",
            "scope": scope,
            "device": device if scope != "look" else "",
        }
        if trial:
            row["full"], row["expires"] = row["expires"], now + trial
        with self._lock:
            rows = [r for r in self._read() if int(r.get("expires") or 0) > now]
            if len(rows) >= MAX_TOKENS:
                raise ValueError("At most %d connected apps are allowed. Revoke one first." % MAX_TOKENS)
            rows.append(row)
            self._write(rows)
        return raw, self._public_row(row)

    def keep(self, token_id: str) -> None:
        """A token made on trial gets its full time."""
        with self._lock:
            rows = self._read()
            for r in rows:
                if r.get("id") == token_id and "full" in r:
                    r["expires"] = r.pop("full")
                    self._write(rows)

    def listing(self) -> list[dict[str, Any]]:
        now = int(self._clock.time())
        with self._lock:
            rows = [r for r in self._read() if int(r.get("expires") or 0) > now]
        out = [self._public_row(r) for r in rows]
        out.sort(key=lambda r: r["created"], reverse=True)
        return out

    def verify(self, raw_token: str, ip: str = "-") -> dict[str, Any] | None:
        """Return `{id, name, hash, expires}` if valid and unexpired, else None.
        Compares against every stored hash in constant time (no early exit).
        Updates `last_used` / `last_ip` at most once a minute."""
        if not raw_token or not raw_token.startswith(PREFIX) or len(raw_token) < 40 or len(raw_token) > 128:
            return None
        given = self.hash_token(raw_token).encode("ascii")
        now = int(self._clock.time())
        hit: dict[str, Any] | None = None
        dirty = False
        with self._lock:
            rows = self._read()
            for r in rows:
                stored = str(r.get("hash") or "").encode("ascii")
                matched = len(stored) == 64 and hmac.compare_digest(stored, given)
                if matched and int(r.get("expires") or 0) > now:
                    hit = r
            if hit is not None:
                last_used = int(hit.get("last_used") or 0)
                clean_ip = str(ip or "-")[:64]
                if now - last_used >= TOUCH_EVERY:
                    hit["last_used"] = now
                    hit["last_ip"] = clean_ip
                    dirty = True
                if dirty:
                    try:
                        self._write(rows)
                    except OSError as e:  # only "last used": the app still gets in
                        log.warning("cannot note when a connected app was last used: %s", e)
                return {
                    "id": str(hit.get("id") or ""),
                    "name": str(hit.get("name") or ""),
                    "hash": str(hit.get("hash") or ""),
                    "expires": int(hit.get("expires") or 0),
                    "scope": str(hit.get("scope") or "look"),
                    "device": str(hit.get("device") or ""),
                }
        return None

    def take_exit_change(self, token_id: str) -> bool:
        """Allow at most ten exit changes per token in each rolling minute."""
        now = float(self._clock.time())
        with self._lock:
            hits = [t for t in self._exit_changes.get(token_id, []) if now - t < 60]
            if len(hits) >= 10:
                self._exit_changes[token_id] = hits
                return False
            hits.append(now)
            self._exit_changes[token_id] = hits
            return True

    def valid_hash(self, token_hash: str) -> bool:
        """Re-check an already-authenticated stream using its SHA-256 hash only (no raw token held)."""
        if not token_hash or len(token_hash) != 64:
            return False
        given = token_hash.encode("ascii")
        now = int(self._clock.time())
        found = False
        with self._lock:
            for r in self._read():
                stored = str(r.get("hash") or "").encode("ascii")
                if (
                    len(stored) == 64
                    and hmac.compare_digest(stored, given)
                    and int(r.get("expires") or 0) > now
                ):
                    found = True
        return found

    def revoke(self, token_id: str) -> str | None:
        tid = (token_id or "").strip()
        if not TOKEN_ID_RE.match(tid):
            return None
        with self._lock:
            rows = self._read()
            kept: list[dict[str, Any]] = []
            removed_name: str | None = None
            for r in rows:
                if str(r.get("id") or "") == tid:
                    removed_name = str(r.get("name") or tid)
                else:
                    kept.append(r)
            if removed_name is not None:
                self._write(kept)
            return removed_name

    def full(self) -> bool:
        return len(self.listing()) >= MAX_TOKENS

    def ensure_room(self) -> None:
        """Refuse before password or 2FA work when no live token slot remains."""
        with self._lock:
            now = int(self._clock.time())
            rows = [r for r in self._read() if int(r.get("expires") or 0) > now]
            if len(rows) >= MAX_TOKENS:
                raise ValueError("At most %d connected apps are allowed. Revoke one first." % MAX_TOKENS)

    def revoke_device(self, device: str, name: str = "", keep: str = "") -> int:
        """Revoke the device's tokens (only those called `name`, if given), but not `keep`."""
        with self._lock:
            rows = self._read()
            kept = [
                r
                for r in rows
                if r.get("device") != device or (name and r.get("name") != name) or r.get("id") == keep
            ]
            if len(kept) < len(rows):
                self._write(kept)
            return len(rows) - len(kept)

    def revoke_all(self) -> int:
        with self._lock:
            rows = self._read()
            n = len(rows)
            if n:
                self._write([])
            return n
