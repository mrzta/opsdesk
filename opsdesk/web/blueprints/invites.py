"""The public invite page: one-time links that let a device fetch its own config.

Four endpoints, all listed in auth.PUBLIC_ENDPOINTS and kept together here so that small
list is easy to audit:

    GET  /i/<token>            the page; never reveals or uses up anything
    POST /i/<token>/open       marks the link used and grants this browser 10 minutes
    GET  /i/<token>/qr.svg     the config as a QR code (granted browsers only)
    GET  /i/<token>/download   the config file (granted browsers only)

Chat apps fetch links to build previews, so the GET must stay free of side effects. Only
the SHA-256 of a token is ever stored. Every response here is no-store, no-referrer and
noindex; the page loads nothing from another host.
"""

from flask import Blueprint, Response, abort, current_app, render_template, request, session

from opsdesk import core
from opsdesk.core import CoreError
from opsdesk.core import invites as core_invites
from opsdesk.services import invites as invitemod
from opsdesk.web.ctx import container, core_ctx
from opsdesk.web.qr import qr_svg

bp = Blueprint("invites", __name__)

GRANT_KEY = "invite_grants"


def _now() -> int:
    return int(container().clock.time())


def _limiter():
    lim = current_app.extensions.get("invite_rate_limiter")
    if lim is None:
        lim = current_app.extensions["invite_rate_limiter"] = invitemod.RequestLimiter(
            lambda: container().clock.time(), max_requests=30, window=600
        )
    return lim


def _grant(invite_id: str, granted_at: int) -> None:
    grants = session.get(GRANT_KEY)
    grants = dict(grants) if isinstance(grants, dict) else {}
    grants[invite_id] = granted_at
    session[GRANT_KEY] = grants


def _grant_time(invite_id: str) -> int:
    grants = session.get(GRANT_KEY)
    at = grants.get(invite_id) if isinstance(grants, dict) else None
    return int(at or 0)


def _granted(invite_id: str) -> bool:
    at = _grant_time(invite_id)
    return bool(at) and 0 <= _now() - at <= invitemod.GRANT_SECS


def _page(token: str, client: str, state: str, granted: bool = False, status: int = 200):
    message = (
        ""
        if granted
        else {
            "used": "This link has already been used. Ask for a new one.",
            "expired": "This link has expired. Ask for a new one.",
            "revoked": "This link has been revoked. Ask for a new one.",
        }.get(state, "")
    )
    return (
        render_template(
            "invite.html",
            token=token,
            client=client,
            state=state,
            granted=granted,
            message=message,
        ),
        status,
    )


@bp.before_request
def limit_public_requests():
    """30 requests per 10 minutes per address. Tokens are not guessable; this only keeps
    the log and the qrencode process quiet when someone tries."""
    if request.path.startswith("/i/") and not _limiter().allow(request.remote_addr or "-"):
        resp = Response(
            render_template(
                "invite.html",
                token="",
                client="",
                state="rate",
                granted=False,
                message="Too many requests. Try again in a few minutes.",
            ),
            status=429,
            mimetype="text/html",
        )
        resp.headers["Retry-After"] = "600"
        return resp
    return None


@bp.after_request
def invite_headers(resp):
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    return resp


@bp.get("/i/<token>")
def invite_page(token):
    try:
        res: core_invites.LookupInviteResult = core.execute(
            "invites.lookup", core_ctx(), core_invites.LookupInviteInput(token=token)
        )
    except CoreError as e:
        abort(e.status)
    if res.state == "used" and _granted(res.invite_id):
        return _page(token, res.client, res.state, granted=True)
    return _page(token, res.client, res.state)


@bp.post("/i/<token>/open")
def invite_open(token):
    try:
        res: core_invites.OpenInviteResult = core.execute(
            "invites.open",
            core_ctx(),
            core_invites.OpenInviteInput(
                token=token,
                user_agent=request.headers.get("User-Agent", ""),
            ),
        )
    except CoreError as e:
        abort(e.status)
    if res.granted:
        _grant(res.invite_id, res.granted_at)
    return _page(token, res.client, res.state, granted=res.granted)


def _fetch_granted_config(token: str, log_as: str = "") -> core_invites.InviteConfigResult:
    try:
        info: core_invites.LookupInviteResult = core.execute(
            "invites.lookup", core_ctx(), core_invites.LookupInviteInput(token=token)
        )
        return core.execute(
            "invites.get_config",
            core_ctx(),
            core_invites.InviteConfigInput(
                token=token,
                granted_at=_grant_time(info.invite_id),
                log_as=log_as,
            ),
        )
    except CoreError as e:
        abort(e.status)


@bp.get("/i/<token>/qr.svg")
def invite_qr(token):
    res = _fetch_granted_config(token)
    svg = qr_svg(res.config)
    if not svg:
        abort(500)
    return Response(svg, mimetype="image/svg+xml")


@bp.get("/i/<token>/download")
def invite_download(token):
    res = _fetch_granted_config(token, log_as="invite_download")
    return Response(
        res.config,
        mimetype="application/octet-stream",
        headers={"Content-Disposition": 'attachment; filename="%s.conf"' % res.client},
    )
