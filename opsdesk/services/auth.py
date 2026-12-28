"""The admin account, login checks and the failed-login limiter."""

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import struct
import threading

import argon2

from opsdesk import secretbox
from opsdesk.jsonstate import SharedLock, read_json, write_json
from opsdesk.ports import Clock

log = logging.getLogger(__name__)

InvalidHashError = getattr(argon2.exceptions, "InvalidHashError", None) or argon2.exceptions.InvalidHash
VerificationError = argon2.exceptions.VerificationError
VerifyMismatchError = argon2.exceptions.VerifyMismatchError

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,32}$")
MIN_PASSWORD = 10
MAX_PASSKEYS = 10
CONFIRM_SECS = 600  # how long "it is you" lasts for the things that ask again


class RateLimiter:
    """At most `max_fails` failures per key in `window` seconds, then a lockout. Each further lockout
    of the same key lasts twice as long as the one before (backoff, capped at MAX_LOCK), and the
    count is forgotten after a quiet day or a success. In memory: correct because gunicorn runs one
    worker, and a restart clears it."""

    MAX_LOCK = 6 * 3600
    STRIKE_MEMORY = 24 * 3600

    def __init__(self, clock: Clock, max_fails=5, window=300):
        self.clock = clock
        self.max_fails = max_fails
        self.window = window
        self.fails: dict[str, list[float]] = {}
        self.locked: dict[str, tuple[float, int]] = {}  # key -> (locked until, lockouts so far)
        self._lock = threading.Lock()

    def _prune(self, now):
        # Forget keys with no recent failures, so the tables cannot grow forever.
        for k in [k for k, v in self.fails.items() if not v or now - v[-1] >= self.window]:
            del self.fails[k]
        for k in [k for k, (until, _) in self.locked.items() if now - until >= self.STRIKE_MEMORY]:
            del self.locked[k]

    def retry_after(self, key):
        """Seconds until `key` may try again; 0 when it may try now."""
        now = self.clock.time()
        with self._lock:
            self._prune(now)
            until = self.locked.get(key, (0.0, 0))[0]
            return max(0, int(until - now + 0.999))

    def too_many(self, key):
        return self.retry_after(key) > 0

    def record_fail(self, key):
        now = self.clock.time()
        with self._lock:
            hits = [t for t in self.fails.get(key, []) if now - t < self.window]
            hits.append(now)
            if len(hits) >= self.max_fails:
                strikes = self.locked.get(key, (0.0, 0))[1]
                self.locked[key] = (now + min(self.window * 2**strikes, self.MAX_LOCK), strikes + 1)
                self.fails.pop(key, None)
            else:
                self.fails[key] = hits

    def reset(self, key):
        with self._lock:
            self.fails.pop(key, None)
            self.locked.pop(key, None)


def wait_text(seconds):
    """'Try again in 5 minutes.' for a lockout of `seconds`."""
    if seconds >= 3600:
        n = (seconds + 3599) // 3600
        return "%d hour%s" % (n, "" if n == 1 else "s")
    n = max(1, (seconds + 59) // 60)
    return "%d minute%s" % (n, "" if n == 1 else "s")


# --- TOTP (RFC 6238, SHA-1, 6 digits, 30 s steps) and recovery codes, stdlib only
TOTP_STEP = 30
RECOVERY_COUNT = 8
_RECOVERY_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"


def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()  # 160 bits, 32 chars, no padding


def totp_code(secret, step):
    """The 6-digit code of one time step (RFC 4226 dynamic truncation of HMAC-SHA1)."""
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), "sha1").digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return "%06d" % (value % 1_000_000)


def totp_match(secret, code, now, after_step=-1):
    """The time step `code` is valid for (this one, or one step either side), or None. A step at or
    before `after_step` (one already used) never matches, so a code works once. Every candidate is
    compared, in constant time, whatever the result."""
    code = re.sub(r"[\s-]", "", code or "")
    if not re.fullmatch(r"[0-9]{6}", code):
        return None
    step = int(now // TOTP_STEP)
    found = None
    for s in (step - 1, step, step + 1):
        if hmac.compare_digest(totp_code(secret, s).encode(), code.encode()) and s > after_step:
            found = s
    return found


def totp_uri(secret, account, issuer):
    from urllib.parse import quote

    return "otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=%d" % (
        quote(issuer),
        quote(account),
        secret,
        quote(issuer),
        TOTP_STEP,
    )


def new_recovery_codes():
    def one():
        raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(16))
        return "-".join(raw[i : i + 4] for i in range(0, 16, 4))

    return [one() for _ in range(RECOVERY_COUNT)]


def recovery_hash(code):
    """Codes are 80 random bits, so a plain SHA-256 of the normalised text is enough to store."""
    return hashlib.sha256(re.sub(r"[\s-]", "", code).lower().encode()).hexdigest()


def looks_like_totp(code):
    return bool(re.fullmatch(r"[0-9]{6}", re.sub(r"[\s-]", "", code or "")))


class AccountStore:
    """The single admin account, a JSON file (user + Argon2id hash) in the state directory."""

    def __init__(self, path, hasher=None):
        self.path = path
        self.hasher = hasher or argon2.PasswordHasher()
        self._lock = SharedLock(lambda: self.path + ".lock")  # read-modify-write of the file (2FA state)

    def _two_factor(self, admin, convert):
        """`admin` with the TOTP secrets converted (sealed for the file, opened for use)."""
        for key in ("totp", "totp_pending"):
            if isinstance(admin.get(key), dict) and admin[key].get("secret"):
                secret = convert(admin[key]["secret"], "admin.totp", os.path.dirname(self.path))
                admin = {**admin, key: {**admin[key], "secret": secret}}
        return admin

    def load(self, *, unseal: bool = True):
        try:
            with open(self.path) as f:
                admin = json.load(f)
        except FileNotFoundError:
            return None
        return self._two_factor(admin, secretbox.unseal_or_blank) if unseal else admin

    def seal(self):
        """Encrypt a two-factor secret saved in plain text (before 3.1.63, or by a restore)."""
        with self._lock:
            try:
                with open(self.path) as f:
                    raw = json.load(f)
            except FileNotFoundError:
                return False
            if self._two_factor(raw, secretbox.seal) == raw:
                return False
            self._write(raw)
            return True

    @staticmethod
    def fingerprint(admin):
        # Changes whenever the password changes, so a reset logs out old sessions.
        return hashlib.sha256(admin["hash"].encode()).hexdigest()[:16]

    def set_password(self, user, password):
        if not USERNAME_RE.match(user):
            raise ValueError("invalid username")
        if len(password) < MIN_PASSWORD:
            raise ValueError("password must be at least %d characters" % MIN_PASSWORD)
        with self._lock:
            admin = self.load() or {}
            data = {"user": user, "hash": self.hasher.hash(password)}
            # a password reset keeps two-factor on, and the passkeys
            for key in ("totp", "totp_pending", "passkeys", "passkey_user", "scheme"):
                if key in admin and admin.get("user") == user:
                    data[key] = admin[key]
            self._write(data)

    def create_account(self, user, password):
        """Create the first account once, under the account lock."""
        if not USERNAME_RE.match(user):
            raise ValueError("invalid username")
        if len(password) < MIN_PASSWORD:
            raise ValueError("password must be at least %d characters" % MIN_PASSWORD)
        with self._lock:
            if self.load() is not None:
                raise ValueError("The account has already been created.")
            self._write({"user": user, "hash": self.hasher.hash(password)})

    def _scheme_file(self):
        return os.path.join(os.path.dirname(self.path), "scheme.json")

    def scheme(self):
        """The admin's saved colour scheme id, or "" when none has been chosen yet."""
        admin = self.load(unseal=False)
        if admin is not None:
            value = admin.get("scheme", "")
            return value if isinstance(value, str) else ""
        try:
            with open(self._scheme_file()) as f:
                data = json.load(f)
        except OSError, ValueError:
            return ""
        value = data.get("scheme", "") if isinstance(data, dict) else ""
        return value if isinstance(value, str) else ""

    def set_scheme(self, scheme):
        """Save the admin's colour scheme. Without an account file, a small preferences file keeps it."""
        with self._lock:
            admin = self.load()
            if admin is None:
                write_json(self._scheme_file(), {"scheme": scheme})
                return
            admin["scheme"] = scheme
            self._write(admin)

    def _write(self, data):
        write_json(self.path, self._two_factor(data, secretbox.seal))

    # --- two-factor. State lives in the admin file (root-only, 0600): the TOTP secret has to be
    # usable to check a code, so it is encrypted (opsdesk.secretbox); recovery codes are kept only as hashes.
    def totp_enabled(self):
        admin = self.load(unseal=False)
        return bool(admin and admin.get("totp"))

    def recovery_left(self):
        admin = self.load(unseal=False)
        return len(((admin or {}).get("totp") or {}).get("recovery", []))

    def begin_totp(self, now):
        """Start enrolment: a new secret, kept (unconfirmed) for 15 minutes. Returns it for the QR."""
        with self._lock:
            admin = self.load()
            if not admin:
                raise ValueError("no admin account")
            if admin.get("totp"):
                raise ValueError("two-factor sign-in is already on")
            secret = new_totp_secret()
            admin["totp_pending"] = {"secret": secret, "at": now}
            self._write(admin)
            return secret

    def pending_totp(self, now):
        admin = self.load()
        p = (admin or {}).get("totp_pending")
        if p and now - p.get("at", 0) < 900:
            return p["secret"]
        return None

    def confirm_totp(self, code, now):
        """Check the first code of a pending enrolment; on success turn 2FA on and return the one-time
        recovery codes (plain, shown once). None when the code is wrong or nothing is pending."""
        with self._lock:
            admin = self.load()
            secret = self.pending_totp(now)
            if not admin or not secret:
                return None
            if admin.get("totp"):
                return None
            step = totp_match(secret, code, now)
            if step is None:
                return None
            codes = new_recovery_codes()
            admin.pop("totp_pending", None)
            admin["totp"] = {
                "secret": secret,
                "last_step": step,
                "recovery": [recovery_hash(c) for c in codes],
            }
            self._write(admin)
            return codes

    def regenerate_recovery(self):
        with self._lock:
            admin = self.load()
            if not admin or not admin.get("totp"):
                return None
            codes = new_recovery_codes()
            admin["totp"]["recovery"] = [recovery_hash(c) for c in codes]
            self._write(admin)
            return codes

    def disable_totp(self):
        with self._lock:
            admin = self.load()
            if not admin:
                return False
            had = bool(admin.pop("totp", None))
            admin.pop("totp_pending", None)
            self._write(admin)
            return had

    def cancel_pending_totp(self):
        """Cancel only a pending setup, atomically and never an active two-factor setup."""
        with self._lock:
            admin = self.load()
            if not admin:
                return False
            if admin.get("totp"):
                return None
            had = bool(admin.pop("totp_pending", None))
            if had:
                self._write(admin)
            return had

    def check_second_factor(self, code, now):
        """'totp' or 'recovery' when `code` is good (and burns it: a time step or a recovery code
        works once), else None."""
        with self._lock:
            admin = self.load()
            t = (admin or {}).get("totp")
            if not t:
                return None
            if looks_like_totp(code):
                if not t.get("secret"):
                    return None  # the key file is gone: recovery codes still work
                step = totp_match(t["secret"], code, now, after_step=t.get("last_step", -1))
                if step is None:
                    return None
                t["last_step"] = step
                self._write(admin)
                return "totp"
            given = recovery_hash(code or "")
            hit = None
            for h in t.get("recovery", []):  # compare them all: no early exit
                if hmac.compare_digest(h.encode(), given.encode()):
                    hit = h
            if hit is None:
                return None
            t["recovery"] = [h for h in t["recovery"] if h != hit]
            self._write(admin)
            return "recovery"

    # --- passkeys. Only public keys are kept. Each is bound to the address (rp id) it was made for.
    def passkeys(self, rp=None):
        """The saved passkeys, or only those made for `rp`."""
        rows = (self.load() or {}).get("passkeys") or []
        return [p for p in rows if rp is None or p.get("rp") == rp]

    def passkey_user(self):
        """The random id passkeys know the account by, made on first use."""
        with self._lock:
            admin = self.load()
            if not admin:
                raise ValueError("no admin account")
            if not admin.get("passkey_user"):
                admin["passkey_user"] = secrets.token_hex(16)
                self._write(admin)
            return bytes.fromhex(admin["passkey_user"])

    def add_passkey(self, entry):
        with self._lock:
            admin = self.load()
            if not admin:
                raise ValueError("no admin account")
            rows = admin.get("passkeys") or []
            if any(p["id"] == entry["id"] for p in rows):
                raise ValueError("That passkey is already added.")
            if sum(p.get("rp") == entry["rp"] for p in rows) >= MAX_PASSKEYS:
                raise ValueError("At most %d passkeys. Remove one first." % MAX_PASSKEYS)
            while len(rows) >= MAX_PASSKEYS:  # ones for an earlier address make room
                rows.remove(next(p for p in rows if p.get("rp") != entry["rp"]))
            admin["passkeys"] = [*rows, entry]
            self._write(admin)

    def use_passkey(self, cred_id, rp, check, now):
        """Run `check(entry)` (the new sign counter, or it raises) and save the use, in one step
        so a counter is accepted once. The entry, or None when there is no such passkey."""
        with self._lock:
            admin = self.load()
            for p in (admin or {}).get("passkeys") or []:
                if p["id"] == cred_id and p.get("rp") == rp:
                    p["count"] = check(p)
                    p["last_used"] = int(now)
                    self._write(admin)
                    return p
            return None

    def remove_passkey(self, cred_id):
        """The removed entry, or None."""
        with self._lock:
            admin = self.load()
            rows = (admin or {}).get("passkeys") or []
            hit = next((p for p in rows if p["id"] == cred_id), None)
            if hit is not None:
                admin["passkeys"] = [p for p in rows if p is not hit]
                self._write(admin)
            return hit

    def remove_all_passkeys(self):
        with self._lock:
            admin = self.load()
            rows = (admin or {}).pop("passkeys", None) or []
            if rows:
                self._write(admin)
            return len(rows)


class SessionStore:
    """Signed-in browsers: one entry per login (browser, IP, last seen), in a root-only JSON file.
    The cookie carries a random id; only its SHA-256 is stored. A login whose id is not here (signed
    out everywhere, expired) is no longer signed in."""

    MAX = 50
    TOUCH_EVERY = 60

    def __init__(self, path_fn, clock: Clock, lifetime=12 * 3600):
        self._path = path_fn
        self._clock = clock
        self.lifetime = lifetime
        self._lock = SharedLock(lambda: self._path() + ".lock")

    @staticmethod
    def _key(sid):
        return hashlib.sha256(sid.encode()).hexdigest()

    def _read(self):
        return read_json(self._path(), {}, log, "sign-in sessions", dict)

    def _write(self, data):
        write_json(self._path(), data)

    def _live(self, data, now):
        return {k: v for k, v in data.items() if now - v.get("created", 0) < self.lifetime}

    def create(self, agent, ip):
        now = self._clock.time()
        sid = secrets.token_urlsafe(32)
        with self._lock:
            data = self._live(self._read(), now)
            # "confirmed": signing in counts as showing it is you
            data[self._key(sid)] = {
                "agent": agent[:300],
                "ip": ip,
                "created": now,
                "seen": now,
                "confirmed": now,
            }
            for k in sorted(data, key=lambda k: data[k]["seen"])[: max(0, len(data) - self.MAX)]:
                del data[k]
            self._write(data)
        return sid

    def check_and_touch(self, sid, ip):
        """Return True when `sid` is a live session, updating `seen`/`ip` in the same locked read."""
        if not sid:
            return False
        now = self._clock.time()
        key = self._key(sid)
        with self._lock:
            data = self._read()
            e = data.get(key)
            if not e or now - e.get("created", 0) >= self.lifetime:
                return False
            if ip and (now - e["seen"] >= self.TOUCH_EVERY or e["ip"] != ip):
                e["seen"], e["ip"] = now, ip
                try:
                    self._write(data)
                except OSError as err:  # a full disk must not close the pages that can free space
                    log.warning("cannot note when a browser was last seen: %s", err)
            return True

    def valid(self, sid):
        if not sid:
            return False
        now = self._clock.time()
        with self._lock:
            e = self._read().get(self._key(sid))
        return bool(e) and now - e.get("created", 0) < self.lifetime

    def touch(self, sid, ip):
        """Note that the session was used (at most once a minute, or when its IP changed)."""
        now = self._clock.time()
        with self._lock:
            data = self._read()
            e = data.get(self._key(sid))
            if e and (now - e["seen"] >= self.TOUCH_EVERY or e["ip"] != ip):
                e["seen"], e["ip"] = now, ip
                try:
                    self._write(data)
                except OSError as err:  # a full disk must not close the pages that can free space
                    log.warning("cannot note when a browser was last seen: %s", err)

    def confirm(self, sid):
        """This browser's user has just shown it is them."""
        with self._lock:
            data = self._read()
            e = data.get(self._key(sid or ""))
            if e:
                e["confirmed"] = self._clock.time()
                self._write(data)

    def confirmed(self, sid):
        if not self.valid(sid):
            return False
        with self._lock:
            e = self._read().get(self._key(sid))
        return bool(e) and self._clock.time() - e.get("confirmed", 0) < CONFIRM_SECS

    def renew_confirmed(self, sid):
        """Keep a confirmation going while it is in use; an expired one stays expired."""
        if not self.confirmed(sid):
            return False
        self.confirm(sid)
        return True

    def end_others(self, sid):
        """Sign out every browser but this one."""
        with self._lock:
            data = self._read()
            keep = self._key(sid or "")
            self._write({k: v for k, v in data.items() if k == keep})

    def listing(self, current_sid=None):
        now = self._clock.time()
        cur = self._key(current_sid) if current_sid else None
        with self._lock:
            data = self._live(self._read(), now)
        rows = [{**v, "current": k == cur} for k, v in data.items()]
        return sorted(rows, key=lambda r: -r["seen"])

    def end(self, sid):
        with self._lock:
            data = self._read()
            if data.pop(self._key(sid), None) is not None:
                self._write(data)

    def end_all(self):
        with self._lock:
            n = len(self._read())
            self._write({})
        return n


class AuthService:
    def __init__(
        self, accounts: AccountStore, limiter: RateLimiter, enabled=True, sessions: SessionStore | None = None
    ):
        self.accounts = accounts
        self.limiter = limiter
        # Second-factor guesses are also counted for the account as a whole (any IP), because
        # 10^6 codes are few enough to try from many addresses.
        self.limiter_2fa = RateLimiter(limiter.clock, 10, limiter.window)
        self.sessions = sessions
        self.enabled = enabled
        # Verified against when the username is wrong or no admin exists, so a failed login
        # costs the same whichever part was wrong (no username enumeration by timing). Made on first
        # use: background jobs build this service too and never sign anyone in.
        self._dummy_hash = ""
        # A check takes 64 MB: two at a time, the rest wait, however many sign-ins arrive at once.
        self._checks = threading.BoundedSemaphore(2)

    def check_credentials(self, admin, user, password):
        user_ok = bool(admin) and hmac.compare_digest(user.encode(), admin["user"].encode())
        with self._checks:
            if not admin and not self._dummy_hash:
                self._dummy_hash = self.accounts.hasher.hash(secrets.token_urlsafe(16))
            try:
                pw_ok = self.accounts.hasher.verify(admin["hash"] if admin else self._dummy_hash, password)
            except VerifyMismatchError, VerificationError, InvalidHashError:
                pw_ok = False
        return user_ok and pw_ok

    def is_logged_in(self, session_user, session_fingerprint, sid=None, touch_ip=None):
        if not self.enabled:
            return True
        admin = self.accounts.load(unseal=False)
        if not (
            admin
            and session_user == admin["user"]
            and session_fingerprint == self.accounts.fingerprint(admin)
        ):
            return False
        if self.sessions is None:
            return True
        if touch_ip is not None:
            return self.sessions.check_and_touch(sid, touch_ip)
        return self.sessions.valid(sid)
