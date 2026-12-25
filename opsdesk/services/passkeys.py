"""Passkeys (WebAuthn): checking what a browser sends back, and the challenges it must answer
(Flask-free).

Only what this app needs: no attestation (the browser hands over the public key as SPKI), user
verification always required. Every input is bounded before it is decoded."""

import base64
import dataclasses
import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import urllib.parse
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from opsdesk.ports import Clock

log = logging.getLogger(__name__)

ES256, EDDSA, RS256 = -7, -8, -257
ALGORITHMS = (ES256, EDDSA, RS256)
TIMEOUT_MS = 60000

MAX_ID = 1023
MAX_CLIENT_DATA = 4096
MAX_AUTH_DATA = 4096
MAX_PUBLIC_KEY = 2048
MAX_SIGNATURE = 1024

FLAG_UP, FLAG_UV, FLAG_AT = 0x01, 0x04, 0x40

_B64_RE = re.compile(r"[A-Za-z0-9_-]+\Z")
_TRANSPORT_RE = re.compile(r"[a-z-]{1,16}\Z")


class PasskeyError(Exception):
    """Why a passkey was not accepted, in plain words for the person."""


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64url_decode(value: Any, max_bytes: int) -> bytes:
    """Strict base64url without padding, at most `max_bytes` once decoded."""
    bad = PasskeyError("The passkey answer was not readable.")
    if not isinstance(value, str) or len(value) > (max_bytes * 4 + 2) // 3:
        raise bad
    if not _B64_RE.match(value) or len(value) % 4 == 1:
        raise bad
    data = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if b64url(data) != value:  # stray bits in the last character
        raise bad
    return data


def relying_party(url: str) -> tuple[str, str] | None:
    """(rp id, origin) of a canonical https address with a host name, else None."""
    try:
        p = urllib.parse.urlsplit(url or "")
        port = p.port
    except ValueError:
        return None
    host = (p.hostname or "").lower()
    if p.scheme != "https" or not host or ":" in host or not host.isascii():
        return None
    # A browser leaves the default port out of an origin.
    return host, "https://%s%s" % (host, ":%d" % port if port and port != 443 else "")


@dataclasses.dataclass(frozen=True)
class Challenge:
    value: bytes
    expires: float
    data: dict[str, Any]


class ChallengeStore:
    """Challenges waiting for their answer, in memory (one gunicorn worker). Each works once."""

    MAX = 200
    LIFETIME = 300
    PUBLIC = "login"  # anyone may ask for one of these

    def __init__(self, clock: Clock):
        self.clock = clock
        self._items: dict[tuple[str, str], Challenge] = {}
        self._lock = threading.Lock()

    def new(self, purpose: str, key: str = "", data: dict[str, Any] | None = None) -> tuple[str, bytes]:
        """A fresh challenge under `key` (a random id when empty): (id, challenge)."""
        key = key or secrets.token_urlsafe(24)
        value = secrets.token_bytes(32)
        now = self.clock.time()
        with self._lock:
            for k in [k for k, v in self._items.items() if v.expires <= now]:
                del self._items[k]
            self._items.pop((purpose, key), None)
            while len(self._items) >= self.MAX:
                # A flood of public requests must not push out what a signed-in person is doing.
                oldest = next((k for k in self._items if k[0] == self.PUBLIC), next(iter(self._items)))
                del self._items[oldest]
            self._items[(purpose, key)] = Challenge(value, now + self.LIFETIME, data or {})
        return key, value

    def take(self, purpose: str, key: str) -> Challenge | None:
        """Remove and return it, whatever happens next; None when unknown, used or too old."""
        with self._lock:
            found = self._items.pop((purpose, key), None)
        if found is None or found.expires <= self.clock.time():
            return None
        return found


def _client_data(raw: bytes, kind: str, challenge: bytes, origin: str) -> None:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as e:
        raise PasskeyError("The passkey answer was not readable.") from e
    if not isinstance(data, dict) or data.get("type") != kind:
        raise PasskeyError("The passkey answer was for something else.")
    got = data.get("challenge")
    if not isinstance(got, str) or not hmac.compare_digest(
        got.encode("utf-8", "replace"), b64url(challenge).encode()
    ):
        raise PasskeyError("The passkey request is out of date. Try again.")
    if data.get("origin") != origin:
        raise PasskeyError("That passkey answer came from another address. Open %s." % origin)
    if data.get("crossOrigin") not in (None, False):
        raise PasskeyError("A passkey cannot be used from inside another site.")


def _auth_data(raw: bytes, rp_id: str) -> tuple[int, int]:
    """(flags, sign counter) of authenticator data made for `rp_id` with the person verified."""
    if len(raw) < 37:
        raise PasskeyError("The passkey answer was not readable.")
    if not hmac.compare_digest(raw[:32], hashlib.sha256(rp_id.encode()).digest()):
        raise PasskeyError("That passkey was made for another address.")
    flags = raw[32]
    if not flags & FLAG_UP or not flags & FLAG_UV:
        raise PasskeyError("Your device did not check it was you (fingerprint, face or PIN).")
    return flags, int.from_bytes(raw[33:37], "big")


def _public_key(der: bytes, alg: int) -> Any:
    try:
        key = serialization.load_der_public_key(der)
    except (ValueError, UnsupportedAlgorithm) as e:
        raise PasskeyError("That passkey's key was not readable.") from e
    fits = (
        (alg == ES256 and isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp256r1")
        or (alg == RS256 and isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048)
        or (alg == EDDSA and isinstance(key, ed25519.Ed25519PublicKey))
    )
    if not fits:
        raise PasskeyError("That kind of passkey is not supported.")
    return key


def _fields(credential: Any) -> dict[str, Any]:
    if not isinstance(credential, dict):
        raise PasskeyError("The passkey answer was not readable.")
    return credential


def credential_id(credential: Any) -> str:
    """The id a browser's answer names, checked for shape and size."""
    return b64url(b64url_decode(_fields(credential).get("id"), MAX_ID))


def verify_new(credential: Any, *, challenge: bytes, rp_id: str, origin: str) -> dict[str, Any]:
    """Check a newly made passkey; what to keep of it."""
    c = _fields(credential)
    cred_id = b64url_decode(c.get("id"), MAX_ID)
    _client_data(
        b64url_decode(c.get("clientDataJSON"), MAX_CLIENT_DATA), "webauthn.create", challenge, origin
    )
    auth = b64url_decode(c.get("authenticatorData"), MAX_AUTH_DATA)
    flags, count = _auth_data(auth, rp_id)
    # flags, counter, then: AAGUID (16), id length (2), id, COSE key
    if not flags & FLAG_AT or len(auth) < 55:
        raise PasskeyError("The passkey answer was not readable.")
    length = int.from_bytes(auth[53:55], "big")
    if length > MAX_ID or auth[55 : 55 + length] != cred_id:
        raise PasskeyError("The passkey answer does not match itself.")
    alg = c.get("publicKeyAlgorithm")
    if type(alg) is not int or alg not in ALGORITHMS:
        raise PasskeyError("That kind of passkey is not supported.")
    der = b64url_decode(c.get("publicKey"), MAX_PUBLIC_KEY)
    _public_key(der, alg)
    transports = c.get("transports")
    return {
        "id": b64url(cred_id),
        "public_key": b64url(der),
        "alg": alg,
        "count": count,
        "transports": [t for t in transports[:8] if isinstance(t, str) and _TRANSPORT_RE.match(t)]
        if isinstance(transports, list)
        else [],
    }


def verify_use(credential: Any, *, challenge: bytes, rp_id: str, origin: str, stored: dict[str, Any]) -> int:
    """Check a signature by the saved passkey `stored`; its new sign counter."""
    c = _fields(credential)
    client_data = b64url_decode(c.get("clientDataJSON"), MAX_CLIENT_DATA)
    _client_data(client_data, "webauthn.get", challenge, origin)
    auth = b64url_decode(c.get("authenticatorData"), MAX_AUTH_DATA)
    _flags, count = _auth_data(auth, rp_id)
    signature = b64url_decode(c.get("signature"), MAX_SIGNATURE)
    alg = int(stored["alg"])
    key = _public_key(b64url_decode(stored["public_key"], MAX_PUBLIC_KEY), alg)
    signed = auth + hashlib.sha256(client_data).digest()
    try:
        if alg == ES256:
            key.verify(signature, signed, ec.ECDSA(hashes.SHA256()))
        elif alg == RS256:
            key.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
        else:
            key.verify(signature, signed)
    except InvalidSignature as e:
        raise PasskeyError("That passkey did not work.") from e
    before = int(stored.get("count") or 0)
    if (before or count) and count <= before:
        log.warning(
            "passkey %r: sign counter did not go up (%d after %d); it may have been copied",
            stored.get("name"),
            count,
            before,
        )
        raise PasskeyError("That passkey may have been copied. Remove it and add a new one.")
    return count
