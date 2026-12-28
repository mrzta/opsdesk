"""The app factory: the single place where concrete classes are chosen and wired."""

import contextlib
import datetime
import os
import secrets
import sys
import time

from flask import Flask, Request, current_app

from opsdesk.adapters.helper import FakeSandboxHelper, InProcessHelper, SocketHelper
from opsdesk.config import Config
from opsdesk.container import Container, build_container
from opsdesk.core import web_interface as core_web_interface
from opsdesk.logging_setup import configure_logging
from opsdesk.ports import Clock, Helper, SystemClock
from opsdesk.web import gate, proxy, security
from opsdesk.web.blueprints import (
    actions,
    agent,
    api_v1,
    auth,
    enrol,
    files,
    health,
    invites,
    pwa,
    stream,
    terminal,
    webapp,
)

BLUEPRINTS = (
    auth, webapp, api_v1, files, stream, terminal, health, invites, enrol, actions, pwa, agent,
)  # fmt: skip


def secret_key(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        key = secrets.token_bytes(48)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key)
        return key


def default_helper(config: Config) -> Helper:
    if config.backend == "fake":
        return FakeSandboxHelper(config.fake_helper)
    # Root (a development run, tests, an older image) calls the helper in-process; the image's
    # web process is unprivileged and asks the root helper daemon over a socket.
    return InProcessHelper() if os.geteuid() == 0 else SocketHelper(config.helper_socket)


class _Request(Request):
    def _get_file_stream(self, total_content_length, content_type, filename=None, content_length=None):
        """An uploaded file waits in the state volume's spool folder, not in /tmp (small, in memory)."""
        from opsdesk.core import spool

        return spool.spooled(current_app.extensions["opsdesk"], total_content_length or 0, 500 * 1024)


def create_app(
    config: Config | None = None, *, helper: Helper | None = None, clock: Clock | None = None, secret=None
) -> Flask:
    config = config or Config.from_env()
    configure_logging(logs_db=config.logs_db, version=config.version)
    app = Flask("opsdesk", root_path=str(config.root), template_folder="templates", static_folder="static")
    app.request_class = _Request
    app.config.update(
        SECRET_KEY=secret or secret_key(config.secret_file),
        SESSION_COOKIE_NAME="opsdeskvpn",
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        # Not Strict: Android hands a link to the installed app as if another app had opened it, so a
        # Strict cookie is missing and the terminal asked for a sign-in every time. Every POST checks CSRF.
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=datetime.timedelta(hours=12),
        MAX_CONTENT_LENGTH=16 * 1024,
    )
    container: Container = build_container(config, helper or default_helper(config), clock or SystemClock())
    if config.backend == "fake":
        # Seed the demo data before the first request, so no page pays for it (and so the
        # first overview and CVE read are as fast as later ones).
        container.patching.ensure_local()
        container.monitoring.hosts()
    app.extensions["opsdesk"] = container
    security.install(app)
    for module in BLUEPRINTS:
        app.register_blueprint(module.bp)
    gate.install(app)  # the sign-in page of sites put online, on its own socket
    if trusted := proxy.networks(os.environ.get("OPSDESK_TRUSTED_PROXY", "")):
        app.wsgi_app = proxy.TrustedProxy(app.wsgi_app, trusted)  # type: ignore[method-assign]

    stamp = os.environ.get("OPSDESK_VPN_DEMO_STAMP", "")
    if config.backend == "fake" and stamp:
        # devtools/run-fake.sh stops the demo after an hour with no requests: mark each one
        # (at most every 30 s) so forgotten demo servers do not pile up on a shared machine.
        last = [0.0]

        @app.before_request
        def mark_demo_request():
            now = time.time()
            if now - last[0] > 30:
                last[0] = now
                with contextlib.suppress(OSError):
                    os.utime(stamp)

    return app


def set_password_cli(argv, config: Config | None = None):
    """python3 app.py set-password [username]  (run as root)."""
    import getpass

    config = config or Config.from_env()
    container = build_container(config, default_helper(config), SystemClock())
    if "--web-on" in argv:
        # The way back for someone without the Windows app. Nobody is signed out.
        if core_web_interface.turn_on(container):
            container.actionlog.record("web_interface_on", user="root", ip="-", result="ok (command line)")
            print("Web interface turned on.")
        else:
            print("The web interface was already on.")
        return
    if "--disable-2fa" in argv or "--remove-passkeys" in argv:
        # Lockout recovery from a root shell: turn two-factor off or forget every passkey, and
        # sign every browser out.
        if container.accounts.load() is None:
            sys.exit("there is no admin account yet")
        if "--disable-2fa" in argv:
            had = container.accounts.disable_totp()
            container.actionlog.record("2fa_disable", user="root", ip="-", result="ok (command line)")
            print("Two-factor sign-in turned off." if had else "Two-factor sign-in was not on.")
        if "--remove-passkeys" in argv:
            n = container.accounts.remove_all_passkeys()
            container.actionlog.record(
                "passkey_remove", user="root", ip="-", result="ok (command line)", count=n
            )
            print("Removed %d passkey%s." % (n, "" if n == 1 else "s"))
        if container.auth.sessions is not None:
            container.auth.sessions.end_all()
        print("All signed-in browsers were signed out.")
        return
    if any(a.startswith("-") for a in argv):
        sys.exit("unknown option. Use --disable-2fa, --remove-passkeys, --web-on or a username")
    admin = container.accounts.load() or {}
    user = argv[0] if argv else admin.get("user", "admin")
    if admin and user != admin.get("user") and (admin.get("totp") or admin.get("passkeys")):
        print("This renames '%s' to '%s' and removes its two-factor sign-in and passkeys."
              % (admin.get("user"), user))  # fmt: skip
    pw = getpass.getpass("New password for %s: " % user)
    if getpass.getpass("Repeat: ") != pw:
        sys.exit("passwords do not match")
    try:
        container.accounts.set_password(user, pw)
    except ValueError as e:
        sys.exit(str(e))
    print("Password set for '%s'. Existing sessions are now invalid." % user)
    if container.app_tokens.listing():
        ans = input("Revoke all connected apps too? [Y/n]: ").strip().lower()
        if ans not in ("n", "no"):
            n = container.app_tokens.revoke_all()
            print("Revoked %d connected app%s." % (n, "" if n == 1 else "s"))
