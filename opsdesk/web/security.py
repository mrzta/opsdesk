"""Cross-cutting HTTP behaviour: security headers, CSRF, upload limit, error pages, and the
template globals every page needs."""

import gzip
import hmac
import ipaddress
import logging
import os
import secrets
import time
from urllib.parse import urlparse

from flask import abort, g, jsonify, redirect, render_template, request, session
from werkzeug.exceptions import HTTPException

from opsdesk.brand import APP_NAME
from opsdesk.errors import HelperError, plain_reason
from opsdesk.logging_setup import mask_codes
from opsdesk.schemes import DEFAULT_SCHEME, theme_color
from opsdesk.services import canonical as canonicalmod
from opsdesk.web.app_token_auth import extract_bearer_token
from opsdesk.web.blueprints.files import upload_limit
from opsdesk.web.ctx import container, drop_snapshot, effective_canonical

log = logging.getLogger(__name__)

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; "
        "script-src 'self' 'wasm-unsafe-eval'; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'"
    ),
    "Strict-Transport-Security": "max-age=31536000",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(self), geolocation=(), payment=(), usb=()",
    "Cache-Control": "no-store",
}


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def api_failure(code, message, status, rid=None):
    """An error answer under /api/. /api/v1 (the interface) reads {ok: false, error: {code, message}};
    the older /api/ addresses (the PC agent) read a plain "error" string."""
    if request.path.startswith("/api/v1/"):
        error = {"code": code, "message": message}
        if rid:
            error["request_id"] = rid
        body = {"ok": False, "error": error}
    else:
        body = {"error": message}
    if rid:
        body["request_id"] = rid
    return jsonify(body), status


def http_error(e):
    """One friendly page (or JSON under /api/) for every HTTP error."""
    code = e.code or 500
    if request.path.startswith("/api/"):
        name = (e.name or "error").lower().replace(" ", "_")
        return api_failure(name, e.description or e.name or "The request failed.", code)
    return render_template("notice.html", title=e.name, message=e.description, home=code != 400), code


# Static files are served under a version stamp (?v=<mtime>-<size>, added to every
# url_for('static', ...)), so the browser may keep them for a year and still gets the
# new file after an upgrade. Pages and data stay no-store.
BUILT = ("/static/app/assets/", "/static/app/desk/assets/")  # file names that change with their content
STATIC_CACHE = "public, max-age=31536000, immutable"


_GZIP_TYPES = ("text/css", "text/javascript", "application/javascript", "image/svg+xml")
_gzip_cache: dict[tuple[str, str], bytes] = {}  # (path, etag) -> compressed body


# Sent many times a minute, and nothing the helper reads changes with them: keystrokes, a PC's
# measurements and pieces of a file.
CHANGES_NOTHING = (
    "/api/agent/metrics",
    "/api/agent/data/",
    "/api/v1/ops/terminal.type",
    "/api/v1/ops/terminal.resize",
    "/api/v1/files/upload/",
    "/api/v1/ops/client.report_error",
    "/api/v1/ops/logs.send",
    "/api/v1/ops/files.",
    "/api/v1/ops/s3.",
    "/api/v1/ops/sftp.",
    "/api/v1/ops/transfers.",
    "/api/v1/ops/vault.",
    "/api/v1/ops/ask.",
    "/api/v1/ops/ai.",
)


def gzip_static(resp):
    """Compress static CSS/JS/SVG (the bulk of a page load). Only static files: dynamic pages hold
    CSRF tokens, and compressing secrets next to attacker-influenced text is what BREACH exploits."""
    if (
        request.endpoint != "static"
        or resp.status_code != 200
        or resp.mimetype not in _GZIP_TYPES
        or "gzip" not in request.headers.get("Accept-Encoding", "")
        or "Content-Encoding" in resp.headers
    ):
        return
    etag = resp.headers.get("ETag", "")
    key = (request.path, etag)
    body = _gzip_cache.get(key)
    if body is None:
        resp.direct_passthrough = False
        body = gzip.compress(resp.get_data(), compresslevel=6, mtime=0)
        if etag:  # keyed by file version: an edited file has a new ETag
            if len(_gzip_cache) > 64:
                _gzip_cache.clear()
            _gzip_cache[key] = body
    resp.direct_passthrough = False
    resp.set_data(body)
    resp.headers["Content-Encoding"] = "gzip"
    resp.headers.add("Vary", "Accept-Encoding")
    if etag and not etag.startswith("W/"):
        resp.headers["ETag"] = "W/" + etag


def install(app):
    cfg = container_config(app)
    stamps: dict[str, str] = {}

    @app.url_defaults
    def static_version(endpoint, values):
        if endpoint != "static" or "v" in values or not values.get("filename"):
            return
        fn = values["filename"]
        folder = app.static_folder or "static"
        stamp = stamps.get(fn)
        if stamp is None:
            try:
                st = os.stat(os.path.join(folder, fn))
                stamp = "%d-%d" % (st.st_mtime, st.st_size)
            except OSError:
                stamp = ""
            if len(stamps) < 256:
                stamps[fn] = stamp
        if stamp:
            values["v"] = stamp

    app.jinja_env.globals.update(
        csrf_token=csrf_token,
        hostname=cfg.server_name,
        app_name=APP_NAME,
        default_theme_color=theme_color(DEFAULT_SCHEME),
    )

    @app.before_request
    def assign_request_id():
        """A short id per request: on every log line of the request (logging_setup) and in the
        X-Request-Id response header, so a user's error page can be matched to the journal."""
        g.request_id = secrets.token_hex(8)
        g.started = time.perf_counter()
        request.environ["opsdesk.request_id"] = g.request_id

    @app.before_request
    def canonical_redirect():
        """Bare-IP visits go to the one canonical host (308 keeps method, path and
        query); /api/health and named hosts are exempt, and with no valid zone
        certificate there is no canonical address to redirect to."""
        has_bearer, _ = extract_bearer_token(request.headers.get("Authorization", ""))
        app_device_path = has_bearer and (
            request.path.startswith("/api/agent/")
            or request.path == "/api/stream"
            or request.path in ["/api/v1/ops/" + op for op in ("app.status", "app.set_exit", "logs.send")]
        )
        if (
            request.path == "/api/health"
            or request.path.startswith(("/enrol/", "/join/", "/pc/"))
            or app_device_path
        ):
            return  # devices onboarding fetch by VPN IP (the certificate key is pinned instead)
        target = canonicalmod.redirect_target(
            request.host,
            request.path,
            request.query_string.decode("utf-8", "replace"),
            effective_canonical(),
        )
        if target:
            return redirect(target, code=308)

    @app.before_request
    def allow_uploads():
        """The only large request bodies: a backup to restore and files for S3. Registered before
        the CSRF check, which is the first thing to parse the form."""
        limit = upload_limit(request.endpoint)
        if (
            not limit
            and request.endpoint == "api_v1.run_any"
            and str((request.view_args or {}).get("op_id") or "") == "logs.send"
        ):
            from opsdesk.core.logs import MAX_CALL_BYTES

            limit = MAX_CALL_BYTES + 64 * 1024
            request.max_content_length = limit
            if request.content_length is not None and request.content_length > limit:
                abort(413, "The log report is too large.")
            return
        if not limit and request.endpoint == "api_v1.run_any" and session.get("user"):
            limit = 1024 * 1024  # "select all" sends every chosen file or DNS record in one call
        if limit:
            request.max_content_length = limit

    @app.before_request
    def check_csrf():
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            # No cookie is used with a Bearer token, so CSRF does not apply. What a token may change is
            # a fixed list, plus the agent API, which require_login opens only to a manage token from
            # its own PC.
            has_bearer, _ = extract_bearer_token(request.headers.get("Authorization", ""))
            if has_bearer:
                from opsdesk.web.app_token_auth import route_allowed

                if request.path.startswith("/api/agent/"):
                    return None
                if route_allowed(request.method, request.endpoint, request.view_args):
                    return None
                return jsonify(
                    ok=False, error={"code": "forbidden", "message": "This app token cannot change anything."}
                ), 403
            if request.endpoint in ("enrol.enrol_report", "enrol.join_peer", "enrol.pc_join"):
                return  # sent by the device itself: the single-use code (and its VPN IP) gate it
            if request.endpoint == "actions.action_page":
                return  # signed, expiring token in the URL is the capability
            sent = request.form.get("csrf") or request.headers.get("X-CSRF-Token", "")
            good = session.get("csrf", "")
            if not good or not hmac.compare_digest(sent.encode(), good.encode()):
                if request.endpoint == "auth.login":
                    # A sign-in page left open outlives its cookie: answer with a fresh form, not a dead end.
                    from opsdesk.web.blueprints.auth import login_page

                    return login_page(
                        400, stale=True, error="This page was open for too long. Enter your password again."
                    )
                abort(400, "CSRF token missing or invalid")

    @app.after_request
    def headers(resp):
        resp.headers.update(SECURITY_HEADERS)
        try:  # HSTS means nothing on an IP-address origin with a self-signed certificate
            ipaddress.ip_address(urlparse("//" + request.host).hostname or "")
            resp.headers.pop("Strict-Transport-Security", None)
        except ValueError:
            pass
        if rid := getattr(g, "request_id", None):
            resp.headers["X-Request-Id"] = rid
        if (
            request.endpoint == "static"
            and (request.args.get("v") or request.path.startswith(BUILT))
            and resp.status_code in (200, 304)
        ):
            resp.headers["Cache-Control"] = STATIC_CACHE
        gzip_static(resp)
        return resp

    @app.after_request
    def server_timing(resp):
        """How long the server spent on this request: a Server-Timing header the browser's
        timing report reads back, and a warning in the journal for anything over a second."""
        started = getattr(g, "started", None)
        if started is None:
            return resp
        ms = (time.perf_counter() - started) * 1000
        resp.headers["Server-Timing"] = "app;dur=%.1f" % ms
        if (
            ms > 1000
            and request.path != "/api/stream"
            and not request.path.startswith("/api/terminal/")
            and not request.path.startswith("/static/")
        ):
            log.warning(
                "slow request: %s %s took %.0f ms (%s)",
                request.method,
                mask_codes(request.path),
                ms,
                resp.status_code,
            )
        return resp

    @app.after_request
    def drop_snapshot_after_post(resp):
        """Adds, removals, enable/disable and restarts change what the snapshot shows."""
        if request.method == "POST" and not request.path.startswith(CHANGES_NOTHING):
            drop_snapshot()
            container().helper_client.invalidate()
        return resp

    app.register_error_handler(HTTPException, http_error)

    @app.errorhandler(HelperError)
    def helper_error(e):
        # A helper message is written for the admin; a timeout or a full disk gets plain words.
        log.warning("helper failed on %s %s: %s", request.method, mask_codes(request.path), str(e)[-300:])
        message = plain_reason(e) or str(e) or "The helper failed. Try again."
        if request.path.startswith("/api/"):
            return api_failure("helper_failed", message, 502)
        return render_template("notice.html", title="The helper failed", message=message, home=True), 502

    @app.errorhandler(Exception)
    def internal_error(e):
        """Anything unexpected: the traceback goes to the journal (with the request id); the
        user gets a generic 500 that never echoes the exception text. HTTP errors and
        HelperError keep their own, more specific handlers above (Flask picks by class)."""
        if isinstance(e, HTTPException):
            return http_error(e)
        rid = getattr(g, "request_id", "-")
        app.logger.exception(
            "unhandled %s on %s %s", type(e).__name__, request.method, mask_codes(request.path)
        )
        plain = plain_reason(e)  # a locked database, a full disk or a timeout: say so, and that it passes
        if request.path.startswith("/api/"):
            if plain:
                return api_failure("unavailable", plain, 503, rid)
            if request.path.startswith("/api/v1/"):
                text = "Something went wrong on the server. Try again; if it keeps happening, quote %s."
                return api_failure("internal", text % rid, 500, rid)
            return api_failure("internal", "Internal server error", 500, rid)
        msg = (
            "%s Reference: %s (see the log)." % (plain, rid)
            if plain
            else ("Something went wrong on the server. Reference: %s (see the journal)." % rid)
        )
        title = "Try again soon" if plain else "Internal server error"
        return render_template("notice.html", title=title, message=msg, home=True), 503 if plain else 500


def container_config(app):
    return app.extensions["opsdesk"].config
