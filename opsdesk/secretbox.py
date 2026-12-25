"""Encryption at rest for the credentials OpsDesk stores (mail password, API tokens, S3 keys...).

A sealed value is text, "enc:v1:<base64 of nonce + AES-256-GCM ciphertext>", so it fits in the JSON
and key=value files the plain value used to sit in. The key is one root-only file kept apart from
the state directory and left out of backups: a copied state directory, disk snapshot or support
bundle does not give the credentials away. It does not protect against root on this server, which
has to be able to use them.

Values without the prefix are read as they are (saved before 3.1.63) and sealed by `opsdesk.core.
sealing`, a step of the minute collector. The purpose ("alerts.smtp.password") is authenticated
with the value: a sealed value copied to another field does not open.
"""

import base64
import contextlib
import glob
import logging
import os
import secrets
import sys
import threading

PREFIX = "enc:v1:"
SYSTEM_STATE = "/var/lib/opsdesk-vpn"
SYSTEM_KEY = "/etc/opsdesk-vpn/master.key"
KEY_ENV = "OPSDESK_VPN_KEY_FILE"  # the Docker image keeps the key in a volume

log = logging.getLogger(__name__)
_lock = threading.Lock()


class SecretError(Exception):
    """A sealed value could not be opened, or the key file is missing or unusable."""


def key_path(state_dir=SYSTEM_STATE):
    override = os.environ.get(KEY_ENV)
    if override:
        return override
    if os.path.abspath(state_dir or SYSTEM_STATE) == SYSTEM_STATE:
        return SYSTEM_KEY
    return os.path.join(state_dir, "master.key")  # demo sandboxes and tests


def _read_key(path):
    try:
        with open(path, "rb") as f:
            st = os.fstat(f.fileno())
            key = f.read(64)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise SecretError("cannot read the key file %s: %s" % (path, e.strerror)) from e
    if st.st_mode & 0o077:
        with contextlib.suppress(OSError):  # a read-only mount (a Docker secret): the key is still usable
            os.chmod(path, 0o600)
    if len(key) != 32:
        raise SecretError("the key file %s is damaged" % path)
    return key


def _create_key(path):
    """Write a new key without ever replacing one: link() fails if another process was first."""
    d = os.path.dirname(path)
    os.makedirs(d, 0o755, exist_ok=True)
    tmp = os.path.join(d, ".master.key-%s" % secrets.token_hex(6))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(secrets.token_bytes(32))
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(tmp, path)
            log.info("created the key that encrypts saved credentials: %s", path)
        except FileExistsError:
            pass
    finally:
        os.unlink(tmp)


def _key(path, create=False):
    with _lock:
        key = _read_key(path)
        if key is None and create:
            _create_key(path)
            key = _read_key(path)
    if key is None:
        raise SecretError("the key file %s is missing" % path)
    return key


def _aesgcm(key):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        # The helper's command line runs on the bundled Python, outside the app's venv.
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sys.path += glob.glob(os.path.join(root, "venv", "lib", "python3*", "site-packages"))
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key)


def is_sealed(value):
    return isinstance(value, str) and value.startswith(PREFIX)


def seal(value, purpose, state_dir=SYSTEM_STATE):
    """Encrypt `value`; empty and already sealed values come back unchanged."""
    if not value or is_sealed(value):
        return value
    nonce = secrets.token_bytes(12)
    data = _aesgcm(_key(key_path(state_dir), create=True)).encrypt(nonce, value.encode(), purpose.encode())
    return PREFIX + base64.b64encode(nonce + data).decode()


def unseal(value, purpose, state_dir=SYSTEM_STATE):
    """The plain value. SecretError when it was sealed with another key or for another purpose."""
    if not is_sealed(value):
        return value
    key = _key(key_path(state_dir))
    try:
        raw = base64.b64decode(value[len(PREFIX) :], validate=True)
        return _aesgcm(key).decrypt(raw[:12], raw[12:], purpose.encode()).decode()
    except Exception as e:  # noqa: BLE001 - InvalidTag, bad base64, bad length: all mean the same
        raise SecretError("a saved credential (%s) cannot be decrypted; enter it again" % purpose) from e


def unseal_or_blank(value, purpose, state_dir=SYSTEM_STATE):
    """For settings that must still load: an unreadable credential counts as not set, and is logged."""
    try:
        return unseal(value, purpose, state_dir)
    except SecretError as e:
        log.warning("%s", e)
        return ""
