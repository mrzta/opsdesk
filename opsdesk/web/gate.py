"""The sign-in page in front of sites put online (docs/ARCHITECTURE.md, "Sites online").

This is the only part of OpsDesk the internet can reach, so it is a separate small application on its own
socket: three addresses, and none of the pages, operations or sessions of the main one. A browser signed in
here can open the site it signed in to; its cookie is worth nothing in OpsDesk or on another site."""

import ipaddress
import logging
import re
import secrets
import socket
import threading
from urllib.parse import quote

from flask import Flask, abort, make_response, redirect, render_template, request, send_from_directory
from itsdangerous import BadSignature, URLSafeTimedSerializer
from werkzeug.exceptions import HTTPException

from opsdesk.container import Container
from opsdesk.errors import plain_reason
from opsdesk.helper_online import COOKIE, GATE_PATH
from opsdesk.services.auth import AccountStore, wait_text

log = logging.getLogger(__name__)
HOST_RE = re.compile(r"[a-z0-9.-]{1,253}(?::[0-9]{1,5})?\Z")
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",  # not no-referrer: browsers then send "Origin: null" with the form
    "Cache-Control": "no-store",
    "X-Robots-Tag": "noindex",
}


def local_path(wanted: str) -> str:
    """The page to go to after signing in: a path on this site, never another address."""
    if not re.match(r"/(?![/\\])[^\x00-\x20\\\x7f]{0,1000}\Z", wanted or "") or wanted.startswith(GATE_PATH):
        return "/"
    return wanted


def _site() -> str:
    host = request.headers.get("X-Forwarded-Host", "").lower()  # Caddy's own: a visitor's is replaced
    if not HOST_RE.match(host):
        abort(400)
    return host


def _visitor() -> str:
    """Caddy's word for the visitor's address. One IPv6 visitor has a whole /64."""
    given = request.headers.get("X-Forwarded-For", "").rsplit(",", 1)[-1].strip()
    try:
        ip = ipaddress.ip_address(given)
    except ValueError:
        return "-"
    return str(ip) if ip.version == 4 else str(ipaddress.ip_network((ip, 64), strict=False))


def create_gate(main: Flask) -> Flask:
    c: Container = main.extensions["opsdesk"]
    app = Flask("opsdesk-gate", root_path=main.root_path, template_folder="templates", static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
    signer = URLSafeTimedSerializer(str(main.config["SECRET_KEY"]), salt="opsdesk-gate")
    lifetime = c.auth.sessions.lifetime if c.auth.sessions else 0
    # A password check costs 64 MB and a second: strangers get two at a time, whatever they send.
    checks = threading.BoundedSemaphore(2)

    @app.after_request
    def headers(resp):
        resp.headers.update(HEADERS)
        return resp

    def signed_in() -> bool:
        if not c.auth.enabled or c.auth.sessions is None:
            return False  # OpsDesk without a password has nothing to protect a site with
        try:
            got = signer.loads(request.cookies.get(COOKIE, ""), max_age=lifetime)
        except BadSignature:
            return False
        if not isinstance(got, dict) or got.get("site") != _site():
            return False
        if not c.auth.is_logged_in(got.get("user"), got.get("fp"), got.get("sid")):
            return False
        c.auth.sessions.touch(got["sid"], _visitor())
        return True

    @app.get(GATE_PATH + "/check")
    def check():
        if signed_in():
            return "", 204
        page = "text/html" in request.headers.get("Accept", "")
        if page and request.headers.get("X-Forwarded-Method", "GET") == "GET":
            back = local_path(request.headers.get("X-Forwarded-Uri", "/"))
            return redirect("%s/sign-in?next=%s" % (GATE_PATH, quote(back, safe="")), code=302)
        return "Sign in first.", 401

    def page(status=200, error=""):
        ready = c.auth.enabled and c.accounts.totp_enabled()
        site = _site().partition(":")[0]
        back = local_path(request.values.get("next", "/"))
        return render_template(
            "gate.html", site=site, error=error, ready=ready, next=back, path=GATE_PATH
        ), status

    @app.get(GATE_PATH + "/sign-in")
    def sign_in_page():
        return page()

    @app.post(GATE_PATH + "/sign-in")
    def sign_in():
        site, ip = _site(), _visitor()
        if request.headers.get("Origin") != "https://" + site:
            abort(400)  # sent by another website
        admin = c.accounts.load()
        if not admin or not c.auth.enabled or not admin.get("totp") or c.auth.sessions is None:
            return page(403)  # a password alone is not enough on the internet
        key = "gate:" + ip
        wait = max(c.limiter.retry_after(key), c.auth.limiter_2fa.retry_after("gate"))
        if wait:
            return page(429, "Too many attempts. Try again in %s." % wait_text(wait))
        if not checks.acquire(blocking=False):
            return page(429, "Busy. Try again in a few seconds.")
        try:
            user, password = request.form.get("username", ""), request.form.get("password", "")
            good = len(password) <= 1000 and c.auth.check_credentials(admin, user, password)
            how = (
                c.accounts.check_second_factor(request.form.get("code", ""), c.clock.time()) if good else None
            )
            if how is None:
                c.limiter.record_fail(key)
                if good:  # someone who knows the password guesses codes: counted from every address
                    c.auth.limiter_2fa.record_fail("gate")
                # No pause here: it would hold one of the two places and keep the owner out.
        finally:
            checks.release()
        if how is None:
            c.actionlog.record("online_sign_in", user="-", ip=ip, result="failed", site=site)
            return page(401, "The name, password or code is not right.")
        c.limiter.reset(key)
        c.auth.limiter_2fa.reset("gate")
        agent = "%s (site %s)" % ((request.user_agent.string or "")[:200], site)
        got = {"site": site, "user": admin["user"], "fp": AccountStore.fingerprint(admin)}
        got["sid"] = c.auth.sessions.create(agent, ip)
        c.actionlog.record("online_sign_in", user=admin["user"], ip=ip, result="ok", site=site)
        resp = make_response(redirect(local_path(request.form.get("next", "/")), code=303))
        resp.set_cookie(
            COOKIE, signer.dumps(got), max_age=lifetime, secure=True, httponly=True, samesite="Lax", path="/"
        )
        return resp

    @app.errorhandler(Exception)
    def failed(e):
        """The internet sees plain words and a reference, never a traceback; the log has the rest."""
        if isinstance(e, HTTPException):
            return e
        rid = secrets.token_hex(8)
        log.exception(
            "sign-in gate: unhandled %s on %s %s [%s]",
            type(e).__name__,
            request.method,
            request.path[:100],
            rid,
        )
        text = plain_reason(e) or "The sign-in page has a problem. Try again in a minute."
        return "%s Reference: %s\n" % (text, rid), 503, {"Content-Type": "text/plain; charset=utf-8"}

    @app.get(GATE_PATH + "/style.css")
    def style():
        return send_from_directory(main.static_folder or "static", "site.css")

    return app


def install(main: Flask) -> None:
    """Whatever comes in on the gate's socket goes to the gate, and can never reach the main application."""
    gate, inner = create_gate(main).wsgi_app, main.wsgi_app

    def pick(environ, start_response):
        sock = environ.get("gunicorn.socket")
        if sock is not None and sock.family == socket.AF_UNIX:
            return gate(environ, start_response)
        return inner(environ, start_response)

    main.wsgi_app = pick  # type: ignore[method-assign]
