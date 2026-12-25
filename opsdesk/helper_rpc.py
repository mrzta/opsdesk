"""The wire format between the unprivileged web process and the root helper daemon.

One request and one reply per connection, each a 4-byte big-endian length and a JSON object.
Binary payloads (stdin, stdout) travel base64-encoded. Stdlib only: the helper's command line
runs on the bundled Python, outside the app's venv.
"""

import base64
import json
import struct

MAX_REQUEST = 96 * 1024 * 1024  # a backup upload is at most 32 MiB, base64 adds a third
MAX_REPLY = 256 * 1024 * 1024
DEFAULT_SOCKET = "/run/opsdesk/helper.sock"


class RpcError(Exception):
    """The peer sent something that is not a valid frame."""


def _read_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(1 << 20, n - len(buf)))
        if not chunk:
            raise RpcError("connection closed")
        buf += chunk
    return bytes(buf)


def send(sock, obj):
    data = json.dumps(obj).encode()
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv(sock, limit):
    (n,) = struct.unpack(">I", _read_exact(sock, 4))
    if n > limit:
        raise RpcError("frame too large")
    try:
        obj = json.loads(_read_exact(sock, n))
    except ValueError as e:
        raise RpcError("not JSON") from e
    if not isinstance(obj, dict):
        raise RpcError("not an object")
    return obj


def b64(data):
    return base64.b64encode(data).decode()


def unb64(text):
    try:
        return base64.b64decode(text or "", validate=True)
    except ValueError as e:
        raise RpcError("bad base64") from e
