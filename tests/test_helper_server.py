"""The root helper daemon and the socket client the unprivileged web process uses."""

import os
import shutil
import tempfile
import threading

import pytest

from opsdesk.adapters.helper import SocketHelper
from opsdesk.errors import HelperError
from opsdesk.helper_server import HelperServer


@pytest.fixture
def sock_dir():
    d = tempfile.mkdtemp(prefix="hs")  # a short path: Unix sockets are limited to about 100 characters
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def daemon(sock_dir):
    calls = []

    def run(*args, binary=False, timeout=150, input=None):
        calls.append((args, input))
        if args[0] == "boom":
            raise HelperError("it failed")
        return b"out:" + b",".join(a.encode() for a in args) + b"|" + (input or b"")

    path = os.path.join(sock_dir, "h.sock")
    server = HelperServer(path, {os.getuid()}, run=run)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield path, calls, server
    server.shutdown()
    server.server_close()


def test_round_trip_and_peer_with_another_uid_is_refused(daemon):
    path, calls, _ = daemon
    helper = SocketHelper(path)
    payload = bytes(range(256))
    assert helper("list", "a b", input=payload, binary=True) == b"out:list,a b|" + payload
    assert helper("list", binary=False) == "out:list|"
    assert calls[0][0] == ("list", "a b")

    other = os.path.join(os.path.dirname(path), "other.sock")
    server = HelperServer(other, {os.getuid() + 1}, run=lambda *a, **k: b"never")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with pytest.raises(HelperError):
            SocketHelper(other)("list")
    finally:
        server.shutdown()
        server.server_close()
