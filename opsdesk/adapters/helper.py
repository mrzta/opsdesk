"""Helper adapters: how a privileged subcommand actually runs."""

import logging
import socket
import subprocess
import sys
import time

from opsdesk import helper_rpc
from opsdesk.errors import HelperError
from opsdesk.logging_setup import degraded

log = logging.getLogger(__name__)
STDERR_LOG_CHARS = 4000  # how much of a failed fake-sandbox run's stderr goes to the journal
SLOW_SECONDS = 5.0  # a helper call slower than this gets an info line


def _slow(args, started):
    took = time.monotonic() - started
    if took > SLOW_SECONDS:
        log.info("helper %s was slow: %.1f s", _cmd(args), took)


class InProcessHelper:
    """A root process (tests, CLI, development) calls the helper as a library: no sudo, no subprocess.

    `timeout` is advisory: the helper bounds each external command itself (every subprocess
    it starts carries a timeout), and that is what limits how long a mutating command holds
    the lock. A command that times out surfaces here as HelperError."""

    def __call__(self, *args, binary=False, timeout=150, input=None):  # noqa: ARG002 - the helper's own commands carry timeouts
        try:
            from opsdesk import helper as root_helper  # lazy: it reads the server's settings at import
        except (OSError, SystemExit, ImportError) as e:  # import-time die() on bad settings
            raise HelperError(("helper unavailable: %s" % (e or type(e).__name__))[-500:]) from e
        started = time.monotonic()
        try:
            out = root_helper.call(args, input or b"")
        except root_helper.HelperFailed as e:
            degraded(log, "helper %s (exit %s)" % (_cmd(args), getattr(e, "code", "?")), e)
            raise HelperError(str(e)[-500:]) from e
        except (subprocess.TimeoutExpired, OSError) as e:  # a wg/systemctl/lego call hung or failed
            log.warning("helper %s: %s: %s", _cmd(args), type(e).__name__, str(e)[-500:])
            raise HelperError(("helper failed: %s" % e)[-500:]) from e
        except HelperError:
            raise
        except Exception as e:
            # A bug, not an expected refusal: full traceback to the journal, a generic message
            # to the user (the exception text could hold anything).
            log.exception("helper %s raised unexpectedly", _cmd(args))
            raise HelperError("helper failed while running %s (see the journal)" % _cmd(args)) from e
        _slow(args, started)
        return out if binary else out.decode("utf-8", "replace")


class SocketHelper:
    """The app runs without privileges: each subcommand goes to the root helper daemon
    (`opsdesk-vpn-helper serve`) over a Unix socket and runs there, as it would in-process."""

    def __init__(self, path):
        self.path = path

    def __call__(self, *args, binary=False, timeout=150, input=None):
        started = time.monotonic()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(timeout + 30)  # the daemon's own limits come first
                s.connect(self.path)
                helper_rpc.send(s, {"argv": [str(a) for a in args], "stdin": helper_rpc.b64(input or b"")})
                reply = helper_rpc.recv(s, helper_rpc.MAX_REPLY)
                out = helper_rpc.unb64(reply.get("out"))
        except (OSError, helper_rpc.RpcError) as e:
            log.warning("helper %s: %s: %s", _cmd(args), type(e).__name__, str(e)[-300:])
            raise HelperError(("helper unavailable: %s" % (e or type(e).__name__))[-500:]) from e
        if reply.get("code") != 0:
            raise HelperError(str(reply.get("err") or "helper failed")[-500:])
        _slow(args, started)
        return out if binary else out.decode("utf-8", "replace")


class FakeSandboxHelper:
    """Development and demo: the same helper code run in a child process against the
    simulated VPN server in devtools/ (see devtools/fakesys.py)."""

    def __init__(self, script):
        self.script = script

    def __call__(self, *args, binary=False, timeout=150, input=None):
        started = time.monotonic()
        try:
            r = subprocess.run(
                [sys.executable, "-I", self.script, *args],
                capture_output=True,
                timeout=timeout,
                **({"stdin": subprocess.DEVNULL} if input is None else {"input": input}),
            )
        except subprocess.TimeoutExpired as e:
            log.warning("helper %s timed out after %d s", _cmd(args), timeout)
            raise HelperError("helper timed out after %d s" % timeout) from e
        if r.returncode != 0:
            err = r.stderr.decode("utf-8", "replace").strip()
            log.error("helper %s exited %d: %s", _cmd(args), r.returncode, err[-STDERR_LOG_CHARS:])
            raise HelperError(err[-500:] or "helper failed")
        _slow(args, started)
        return r.stdout if binary else r.stdout.decode("utf-8", "replace")


def _cmd(args):
    """The helper subcommand name only: arguments can carry names, paths or secrets."""
    return str(args[0]) if args else "?"
