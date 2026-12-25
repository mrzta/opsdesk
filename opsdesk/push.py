"""Web Push: alerts straight to a phone or browser where someone turned them on in OpsDesk.

The browser gives us an address at its maker's push service (Google, Apple, Mozilla, Microsoft) and a
key only it can open. We encrypt each alert for that key (RFC 8291) and sign the request with this
server's own key (RFC 8292, "VAPID"), so the push service sees that something was sent, not what.
Addresses and keys are part of alerts.json, sealed like the other credentials there."""

import base64
import hashlib
import json
import logging
import os
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from opsdesk import USER_AGENT

log = logging.getLogger(__name__)

# The push services browsers use. The address comes from the browser, so only these are ever called.
SERVICES = ("fcm.googleapis.com", "push.services.mozilla.com", "push.apple.com", "notify.windows.com")
CONTACT = "https://hub.docker.com"  # the push services want a contact; nothing about this server
MAX_DEVICES = 20
KEEP_SECS = 86400  # a phone that is off gets it when it is back within a day


class PushError(Exception):
    """No device was reached; the text is for people."""


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(str(text) + "=" * (-len(str(text)) % 4))


def new_key():
    """This server's signing key, as text."""
    return b64(ec.generate_private_key(ec.SECP256R1()).private_numbers().private_value.to_bytes(32))


def _private(text):
    return ec.derive_private_key(int.from_bytes(unb64(text)), ec.SECP256R1())


def _point(key):
    return key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def public_key(text):
    """The public half, as browsers want it when they subscribe."""
    return b64(_point(_private(text)))


def valid_service(endpoint):
    try:
        u = urlparse(str(endpoint))
        host = (u.hostname or "").lower()
        plain = u.scheme == "https" and u.port in (None, 443) and not u.username
    except ValueError:
        return False
    return plain and any(host == s or host.endswith("." + s) for s in SERVICES)


def device(endpoint, p256dh, auth, name, now):
    """A checked subscription. ValueError says what is wrong with it."""
    if not valid_service(endpoint) or len(endpoint) > 1000:
        raise ValueError("This browser uses a push service OpsDesk doesn't know.")
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), unb64(p256dh))
        good = len(unb64(auth)) == 16
    except ValueError:
        good = False
    if not good:
        raise ValueError("The browser's key is not usable.")
    return {
        "id": hashlib.sha256(endpoint.encode()).hexdigest()[:16],
        "name": " ".join(str(name).split())[:60] or "A browser",
        "added": int(now),
        "endpoint": endpoint,
        "p256dh": str(p256dh),
        "auth": str(auth),
    }


def _hmac(key, data):
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def encrypt(data, p256dh, auth, *, salt=None, sender=None):
    """RFC 8291 / 8188: one aes128gcm record only the browser that made p256dh and auth can open."""
    salt, sender = salt or os.urandom(16), sender or ec.generate_private_key(ec.SECP256R1())
    theirs, ours = unb64(p256dh), _point(sender)
    shared = sender.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), theirs))
    ikm = _hmac(_hmac(unb64(auth), shared), b"WebPush: info\0" + theirs + ours + b"\x01")
    prk = _hmac(salt, ikm)
    key = _hmac(prk, b"Content-Encoding: aes128gcm\0\x01")[:16]
    nonce = _hmac(prk, b"Content-Encoding: nonce\0\x01")[:12]
    head = salt + (4096).to_bytes(4) + bytes([len(ours)]) + ours
    return head + AESGCM(key).encrypt(nonce, data + b"\x02", None)


def _token(endpoint, key, now):
    """A signed statement that this server sends to this push service, good for 12 hours."""
    u = urlparse(endpoint)
    claims = {"aud": "https://%s" % u.netloc, "exp": int(now) + 43200, "sub": CONTACT}
    text = ".".join(b64(json.dumps(x).encode()) for x in ({"typ": "JWT", "alg": "ES256"}, claims))
    r, s = decode_dss_signature(_private(key).sign(text.encode(), ec.ECDSA(hashes.SHA256())))
    return text + "." + b64(r.to_bytes(32) + s.to_bytes(32))


# Where a tap goes: the page about it. Longest match on the alert's key wins.
PAGES = {
    "link_down": "/app/network/vpn/exits",
    "lan_unknown": "/app/devices/map",
    "tunnel_": "/app/network/vpn",
    "dns_down": "/app/network/dns",
    "service_": "/app/apps/checks",
    "heal_": "/app/settings/healing",
    "client_": "/app/devices",
    "patch_": "/app/updates",
    "patch_drive": "/app/devices",
    "pve_": "/app/devices",
    "backup_": "/app/backups",
    "update_available": "/app/settings/version",
}


def page_for(key):
    """The page about an alert with this key."""
    page = next((PAGES[k] for k in sorted(PAGES, key=len, reverse=True) if key.startswith(k)), "/app")
    if key.startswith(("service_", "backup_")) and ":" in key:
        return page + "/" + key.partition(":")[2]
    return page


def payload(msg):
    key = str(msg.get("key") or "")
    links = [
        {"label": str(x["label"])[:30], "url": str(x["url"]), "quick": bool(x.get("quick"))}
        for x in msg.get("links") or []
    ]
    body = {
        "title": str(msg["title"])[:120],
        "body": str(msg["message"])[:900],
        "tag": str(msg.get("tag") or key)[:80],  # "Resolved: ..." replaces the alert it belongs to
        "url": msg.get("page") or page_for(key),
        "quiet": bool(msg.get("quiet")),  # takes the place of the last one without a sound
        "links": links[:3],  # a phone shows as many as it has room for
    }
    return json.dumps(body).encode()


def _post(dev, key, body, urgent, now):
    req = urllib.request.Request(  # noqa: S310 - https, checked by valid_service
        dev["endpoint"],
        data=encrypt(body, dev["p256dh"], dev["auth"]),
        headers={
            "Authorization": "vapid t=%s, k=%s" % (_token(dev["endpoint"], key, now), public_key(key)),
            "Content-Encoding": "aes128gcm",
            "Content-Type": "application/octet-stream",
            "TTL": str(KEEP_SECS),
            "Urgency": "high" if urgent else "normal",
            "User-Agent": USER_AGENT,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=8) as r:  # noqa: S310
        return r.status


def send(key, devices, msg):
    """Send to every device. Returns the ids that are gone (the app was removed, or notifications were
    turned off there). Raises when it reached none of the others."""
    body, gone, sent, failed = payload(msg), [], 0, ""
    for dev in devices:
        err = ""
        try:
            if not valid_service(dev["endpoint"]):
                raise ValueError("unknown push service")
            _post(dev, key, body, msg.get("kind") == "alert", time.time())
            sent += 1
        except urllib.error.HTTPError as e:
            if e.code in (404, 410):
                gone.append(dev["id"])
                log.info("push: %s no longer takes notifications, removed", dev["name"])
                continue
            said = e.read(200).decode("utf-8", "replace")
            err = "%s: the push service said %s %s" % (dev["name"], e.code, said)
        except (OSError, ValueError) as e:
            err = "%s: %s" % (dev["name"], e)
        if err:
            failed = err
            log.warning("push to %s", err)
    if failed and not sent:
        raise PushError(failed.strip()[:300])
    return gone
