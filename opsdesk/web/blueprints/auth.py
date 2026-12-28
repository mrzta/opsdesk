import contextlib
import hmac
import logging
import os
import secrets
import time
from urllib.parse import urlsplit

from flask import Blueprint, flash, g, jsonify, redirect, render_template, request, session, url_for

from opsdesk.core import passkeys as core_passkeys
from opsdesk.core import web_interface as core_web_interface
from opsdesk.logging_setup import degraded
from opsdesk.services.auth import AccountStore, wait_text
from opsdesk.services.passkeys import PasskeyError
from opsdesk.web.app_token_auth import extract_bearer_token, route_allowed
from opsdesk.web.ctx import container, log_action
from opsdesk.web.security import csrf_token

bp = Blueprint("auth", __name__)
log = logging.getLogger(__name__)

# api_health is public: it reports only up/down + the app version, and the
# update health check polls it unauthenticated right after an install.
PUBLIC_ENDPOINTS = (
    "auth.login",
    "auth.login_2fa",
    "auth.passkey_options",
    "auth.passkey_login",
    "static",
    "pwa.manifest",
    "health.api_health",
    "enrol.pc_join",  # a PC not on the VPN yet, gated by a single-use code
    "device.device_status",  # a VPN device about itself, known by its address (see device.py)
    "device.device_exit",
    "auth.first_run",
    # one-time invite links: the device opens them without an account (token-gated, see invites.py)
    "invites.invite_page",
    "invites.invite_open",
    "invites.invite_qr",
    "invites.invite_download",
)

# What the "Web interface" setting takes away when it is off: every page made for a browser. The apps ask the
# sign-in routes for data instead of a page (_wants_data) and need none of these. The one-time links for a new
# device stay: someone made each of them on purpose, and it works once.
WEB_INTERFACE_ENDPOINTS = ("webapp.home", "webapp.app_page", "pwa.manifest")
SIGN_IN_ENDPOINTS = ("auth.login", "auth.login_2fa", "auth.first_run")


def _web_page():
    """Whether this request is for a page of the web interface."""
    if request.endpoint == "static":
        name = str((request.view_args or {}).get("filename") or "")
        return name.startswith("app/") or name == "login.js"
    if request.endpoint in SIGN_IN_ENDPOINTS:
        return not _wants_data()
    return request.endpoint in WEB_INTERFACE_ENDPOINTS


def setup_token_path():
    return container().config.path("setup-token")


def read_setup_token():
    """The one-time token the container entrypoint prints with the first-run link (root-only file)."""
    try:
        with open(setup_token_path()) as f:
            return f.read().strip()
    except OSError:
        return ""


def first_device_path():
    return container().config.path("first-device")


def from_first_device():
    """Whether this request comes through the VPN from the device the installer made (docker/first-device).
    WireGuard ties that address to its key, so it may create the account without the setup link."""
    try:
        with open(first_device_path()) as f:
            return f.read().strip() == (request.remote_addr or "-")
    except OSError:
        return False


PENDING_SECS = 300  # time allowed between the password and the second-factor code


def logged_in():
    c = container()
    return c.auth.is_logged_in(
        session.get("user"),
        session.get("pwfp"),
        session.get("sid"),
        touch_ip=request.remote_addr or "-",
    )


def start_session(admin):
    """Sign the browser in: a fresh session (cookie, CSRF token, entry in the signed-in list).
    Returns the page to go to: the one that asked for the sign-in, or the home page."""
    c = container()
    wanted = str(session.get("next") or "")
    session.clear()
    session.permanent = True
    session["user"] = admin["user"]
    session["pwfp"] = AccountStore.fingerprint(admin)
    session["csrf"] = secrets.token_urlsafe(32)
    if c.auth.sessions is not None:
        session["sid"] = c.auth.sessions.create(request.user_agent.string or "", request.remote_addr or "-")
    return wanted if wanted.startswith("/app/") else url_for("webapp.home")


@bp.before_app_request
def require_login():
    c = container()
    # Requests carrying `Authorization: Bearer ...` are judged by the token alone (never fall back
    # to a browser cookie, never create a session, and never accept tokens outside the allowlist).
    has_bearer, token = extract_bearer_token(request.headers.get("Authorization", ""))
    if has_bearer:
        ip = request.remote_addr or "-"
        # Counted apart from the sign-in page: an app left running with an old token must not lock
        # its owner out of signing in from the same computer.
        key = "app:" + ip
        if wait := c.limiter.retry_after(key):
            return jsonify(error="too many attempts"), 429, {"Retry-After": str(wait)}
        info = c.app_tokens.verify(token, ip) if c.accounts.load(unseal=False) is not None else None
        if info is None:
            c.limiter.record_fail(key)
            log_action("app_token", result="failed")
            return jsonify(error="invalid or expired token"), 401
        c.limiter.reset(key)
        g.app_token = info
        if request.path.startswith("/api/agent/"):
            from opsdesk.web.manage_access import manage_device

            if manage_device(request) is not None:
                return None
            return (
                jsonify(ok=False, error={"code": "forbidden", "message": "This token cannot manage a PC."}),
                403,
            )
        if not route_allowed(request.method, request.endpoint, request.view_args):
            return (
                jsonify(
                    ok=False, error={"code": "forbidden", "message": "This app token cannot access that."}
                ),
                403,
            )
        scope = str(info.get("scope") or "look")
        if scope == "manage" and not c.accounts.totp_enabled():
            log_action("app_token", result="manage disabled")
            return jsonify(error="invalid or expired token"), 401
        op_id = str((request.view_args or {}).get("op_id") or "")
        if request.method == "POST" and op_id == "logs.send":
            from opsdesk.web.app_token_auth import write_scope_allowed

            if not write_scope_allowed(info, op_id):
                return (
                    jsonify(
                        ok=False,
                        error={
                            "code": "forbidden",
                            "message": "This app token cannot send logs.",
                        },
                    ),
                    403,
                )
        if request.method == "POST" and op_id == "app.set_exit":
            from opsdesk.web.app_token_auth import write_scope_allowed

            if not write_scope_allowed(info, op_id):
                return (
                    jsonify(
                        ok=False,
                        error={
                            "code": "forbidden",
                            "message": "This app token cannot set an exit node.",
                        },
                    ),
                    403,
                )
            device = str(info.get("device") or "")
            try:
                client = c.status.find_client(device) if device else None
            except Exception as e:  # noqa: BLE001 - status failure is not an address match
                degraded(log, "exit-node token check (VPN status)", e)
                client = None
            if not client or str(client.get("ip") or "") != ip:
                return (
                    jsonify(
                        ok=False,
                        error={
                            "code": "forbidden",
                            "message": "This app token is not from its own device.",
                        },
                    ),
                    403,
                )
        return None
    if c.config.auth == "none" and request.endpoint == "auth.login":
        return redirect(url_for("webapp.home"))
    if request.endpoint in PUBLIC_ENDPOINTS:
        return None
    if c.config.auth != "none" and c.accounts.load() is None:
        # First run: nothing works until the admin account exists.
        if request.path.startswith("/api/"):
            return jsonify(error="no admin account yet"), 401
        return redirect(url_for("auth.first_run"))
    if not logged_in():
        # Embed fetches (the client sheet) must see a 401, not the login page: following the
        # redirect would drop a login form where the sheet content belongs.
        if request.path.startswith("/api/") or request.args.get("embed") == "sheet":
            return jsonify(error="login required"), 401
        if request.method == "GET" and request.path.startswith("/app/"):
            session["next"] = request.full_path.rstrip("?")[:500]
        return redirect(url_for("auth.login"))
    return None


# The Windows app's own sign-in screen uses the very routes of the pages below and only asks for the
# answer as data, so every check, limit and log line is the same for both.
APP_FIELDS = (
    "error",
    "stale",
    "valid",
    "no_admin",
    "setup_ready",
    "passkeys",
    "passkeys_at",
)  # never a token or a name


def _wants_data():
    return request.headers.get("Accept") == "application/json"


def _page(template, status=200, **values):
    """The page; for the app, what the page would show and the form's CSRF token."""
    if not _wants_data():
        return render_template(template, **values), status
    shown = {k: values[k] for k in APP_FIELDS if k in values}
    return jsonify(ok=status < 400, csrf=csrf_token(), **shown), status


def _go(url):
    return jsonify(ok=True, next=url) if _wants_data() else redirect(url)


@bp.before_app_request
def web_interface_switch():
    """The one place the "Web interface" setting is applied. Registered after require_login, so it only
    ever takes pages away from a request the sign-in gate (and, before it, CSRF) has let through."""
    if not _web_page() or core_web_interface.is_on(container()):
        return None
    message = (
        "The web interface is switched off. Use the OpsDesk app for Windows or Android. To turn it on again, "
        "open Settings in the app, or run this on the server: %s" % core_web_interface.TURN_ON_COMMAND
    )
    return render_template("notice.html", title="Web interface off", message=message), 403


@bp.route("/setup", methods=["GET", "POST"])
def first_run():
    """Create the admin account on a fresh install. Needs the one-time link from the
    server's console, so whoever finds the address first can't claim the server."""
    c = container()
    if c.accounts.load() is not None:
        return _go(url_for("auth.login"))
    expected = read_setup_token()
    given = request.values.get("token", "") or (expected if from_first_device() else "")
    valid = bool(expected) and hmac.compare_digest(given.encode(), expected.encode())
    if request.method == "GET":
        return _page("first_run.html", valid=valid, token=given if valid else "")
    ip = request.remote_addr or "-"
    if c.limiter.too_many(ip):
        err = "Too many attempts. Wait 5 minutes."
        return _page("first_run.html", 429, valid=False, token="", error=err)
    if not valid:
        c.limiter.record_fail(ip)
        log_action("first_run", result="bad token")
        return _page("first_run.html", 403, valid=False, token="")
    user = (request.form.get("username") or "").strip()
    pw = request.form.get("password") or ""

    def again(error):
        return _page("first_run.html", 400, valid=True, token=given, user=user, error=error)

    if pw != (request.form.get("confirm") or ""):
        return again("The passwords don't match.")
    try:
        c.accounts.create_account(user, pw)
    except ValueError as e:
        return again(str(e).capitalize() + ".")
    with contextlib.suppress(OSError):
        os.unlink(setup_token_path())
    with contextlib.suppress(OSError):
        os.unlink(first_device_path())
    admin = c.accounts.load()
    start_session(admin)
    log_action("first_run", admin=user)
    return _go(url_for("webapp.home"))


def login_page(status=200, **values):
    c = container()
    at = core_passkeys.sign_in_at(c)
    # A browser only uses a passkey at the address it was made for; elsewhere the page links there.
    here = bool(at) and urlsplit(at).netloc == request.host.lower()
    return _page(
        "login.html",
        status,
        no_admin=c.accounts.load() is None,
        setup_ready=c.accounts.load() is None and from_first_device(),
        passkeys=here,
        passkeys_at="" if here else at,
        **values,
    )


@bp.route("/login", methods=["GET", "POST"])
def login():
    c = container()
    admin = c.accounts.load()
    if request.method == "GET":
        return login_page()
    ip = request.remote_addr or "-"
    wait = c.limiter.retry_after(ip)
    if wait:
        log_action("login", result="rate-limited")
        return login_page(429, error="Too many attempts. Try again in %s." % wait_text(wait))
    if not c.auth.check_credentials(
        admin, request.form.get("username", ""), request.form.get("password", "")
    ):
        c.limiter.record_fail(ip)
        time.sleep(1)
        log_action("login", result="failed")
        return login_page(401, error="Invalid username or password.")
    if admin.get("totp"):
        # Password right, but the second factor is still owed: nothing is signed in yet.
        wanted = session.get("next")
        session.clear()
        session["next"] = wanted
        session["pending"] = {
            "user": admin["user"],
            "pwfp": AccountStore.fingerprint(admin),
            "at": c.clock.time(),
        }
        session["csrf"] = secrets.token_urlsafe(32)
        log_action("login", result="password ok, waiting for 2fa")
        return _go(url_for("auth.login_2fa"))
    c.limiter.reset(ip)
    target = start_session(admin)
    log_action("login")
    return _go(target)


def pending_login():
    """The password-checked login waiting for its code, if still valid and for the current account."""
    c = container()
    p = session.get("pending")
    admin = c.accounts.load()
    if (
        not isinstance(p, dict)
        or not admin
        or not admin.get("totp")
        or c.clock.time() - p.get("at", 0) > PENDING_SECS
        or p.get("user") != admin["user"]
        or p.get("pwfp") != AccountStore.fingerprint(admin)
    ):
        session.pop("pending", None)
        return None
    return admin


@bp.route("/login/2fa", methods=["GET", "POST"])
def login_2fa():
    c = container()
    admin = pending_login()
    if admin is None:
        return _go(url_for("auth.login"))
    if request.method == "GET":
        return _page("login_2fa.html")
    ip = request.remote_addr or "-"
    key = "2fa:" + ip
    wait = max(c.limiter.retry_after(key), c.auth.limiter_2fa.retry_after("account"))
    if wait:
        log_action("login", result="2fa rate-limited")
        return _page("login_2fa.html", 429, error="Too many attempts. Try again in %s." % wait_text(wait))
    how = c.accounts.check_second_factor(request.form.get("code", ""), c.clock.time())
    if how is None:
        c.limiter.record_fail(key)
        c.auth.limiter_2fa.record_fail("account")
        time.sleep(1)
        log_action("login", result="2fa failed")
        return _page("login_2fa.html", 401, error="That code is not right.")
    c.limiter.reset(ip)
    c.limiter.reset(key)
    c.auth.limiter_2fa.reset("account")
    target = start_session(admin)
    if how == "recovery":
        log_action("login", result="ok (recovery code)", recovery_left=c.accounts.recovery_left())
        flash("You signed in with a recovery code. %d left." % c.accounts.recovery_left(), "info")
    else:
        log_action("login", result="ok (2fa)")
    return _go(target)


def _refused(code, message, status=401):
    return jsonify(ok=False, error={"code": code, "message": message}), status


def _too_many(wait):
    message = "Too many attempts. Try again in %s." % wait_text(wait)
    return (*_refused("rate_limited", message, 429), {"Retry-After": str(wait)})


@bp.post("/login/passkey/options")
def passkey_options():
    c = container()
    wait = c.limiter.retry_after("passkey:" + (request.remote_addr or "-"))
    if wait:
        return _too_many(wait)
    made = core_passkeys.login_options(c)
    if made is None:
        return _refused("unavailable", "Passkey sign-in is not available here.", 404)
    session["passkey"], options = made
    return jsonify(ok=True, publicKey=options)


@bp.post("/login/passkey")
def passkey_login():
    c = container()
    key = "passkey:" + (request.remote_addr or "-")
    wait = c.limiter.retry_after(key)
    if wait:
        log_action("login", result="passkey rate-limited")
        return _too_many(wait)
    body = request.get_json(silent=True)
    try:
        core_passkeys.sign_in(
            c, session.pop("passkey", ""), body.get("credential") if isinstance(body, dict) else None
        )
    except PasskeyError as e:
        c.limiter.record_fail(key)
        time.sleep(1)
        log_action("login", result="passkey failed", why=str(e))
        return _refused("passkey_failed", "That passkey did not work. Try again or use your password.")
    c.limiter.reset(key)
    target = start_session(c.accounts.load())
    log_action("login", result="ok (passkey)")
    return jsonify(ok=True, next=target if target.startswith("/app/") else url_for("webapp.app_page"))


@bp.post("/logout")
def logout():
    log_action("logout")
    c = container()
    if c.auth.sessions is not None and session.get("sid"):
        c.auth.sessions.end(session["sid"])
    session.clear()
    return _go(url_for("auth.login"))
