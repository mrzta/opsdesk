"""The root helper as a daemon: the unprivileged web process asks it to run a subcommand.

`opsdesk-vpn-helper serve` listens on a Unix socket that only root and the web user can reach,
and checks the connecting process's uid (SO_PEERCRED) again. Each request runs one fixed helper
subcommand in-process, exactly as the web app did when it ran as root, so the helper keeps
validating every argument itself and the web process holds no capabilities.
"""

import contextlib
import logging
import os
import pwd
import socket
import socketserver
import stat

from opsdesk import helper_rpc
from opsdesk.adapters.helper import InProcessHelper
from opsdesk.errors import HelperError

log = logging.getLogger("opsdesk.helperd")
READ_TIMEOUT = 30.0  # a client that connects and sends nothing must not hold a thread


def web_user_ids(name):
    """(uid, gid) of the unprivileged web user, or None when it does not exist."""
    try:
        pw = pwd.getpwnam(name)
    except KeyError:
        return None
    return pw.pw_uid, pw.pw_gid


class _Handler(socketserver.BaseRequestHandler):
    server: HelperServer

    def handle(self):
        sock = self.request
        sock.settimeout(READ_TIMEOUT)
        creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        uid = int.from_bytes(creds[4:8], "little")
        if uid not in self.server.allowed_uids:
            log.warning("refused a connection from uid %d", uid)
            return
        try:
            req = helper_rpc.recv(sock, helper_rpc.MAX_REQUEST)
            argv = req.get("argv")
            if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
                raise helper_rpc.RpcError("argv must be a list of strings")
            stdin = helper_rpc.unb64(req.get("stdin"))
        except (helper_rpc.RpcError, OSError) as e:
            self._reply(sock, {"code": 2, "out": "", "err": "bad request: %s" % e})
            return
        sock.settimeout(None)  # the helper bounds each command itself
        try:
            out = self.server.run(*argv, binary=True, input=stdin)
            reply = {"code": 0, "out": helper_rpc.b64(out), "err": ""}
        except HelperError as e:
            reply = {"code": 1, "out": "", "err": str(e)[-500:]}
        self._reply(sock, reply)

    @staticmethod
    def _reply(sock, obj):
        with contextlib.suppress(OSError):  # the client went away
            helper_rpc.send(sock, obj)


class HelperServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, path, allowed_uids, run=None):
        self.allowed_uids = set(allowed_uids)
        self.run = run or InProcessHelper()
        super().__init__(path, _Handler)


def bind_socket(path, web_ids):
    """Create the listening socket: its directory and the socket are root's, group = the web user's."""
    directory = os.path.dirname(path)
    os.makedirs(directory, mode=0o750, exist_ok=True)
    gid = web_ids[1] if web_ids else 0
    os.chown(directory, 0, gid)
    os.chmod(directory, 0o750)  # noqa: S103 - the web user's group must reach the socket
    with contextlib.suppress(FileNotFoundError):
        if stat.S_ISSOCK(os.lstat(path).st_mode):
            os.unlink(path)
    return gid


def serve(path=helper_rpc.DEFAULT_SOCKET, web_user="opsdesk-vpn"):
    from opsdesk.logging_setup import configure_logging

    configure_logging(system_log=True)
    if os.geteuid() != 0:
        raise SystemExit("the helper daemon must run as root")
    ids = web_user_ids(web_user)
    gid = bind_socket(path, ids)
    allowed = {0} | ({ids[0]} if ids else set())
    old_umask = os.umask(0o117)  # the socket is created 0660
    try:
        server = HelperServer(path, allowed)
    finally:
        os.umask(old_umask)
    os.chown(path, 0, gid)
    log.info("helper daemon listening on %s (web uid %s)", path, ids[0] if ids else "none")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        with contextlib.suppress(OSError):
            os.unlink(path)
