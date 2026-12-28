"""What a PC with the app calls to join the VPN: public and CSRF-exempt, gated by a single-use,
short-lived code. The admin makes the code with `clients.pc_code`."""

from flask import Blueprint, current_app, jsonify, make_response, request

from opsdesk import core
from opsdesk.core import pc_vpn
from opsdesk.services.invites import RequestLimiter
from opsdesk.web.ctx import container, core_ctx

bp = Blueprint("enrol", __name__)


def _limiter():
    lim = current_app.extensions.get("enrol_rate_limiter")
    if lim is None:
        lim = RequestLimiter(lambda: int(container().clock.time()), max_requests=30, window=600)
        current_app.extensions["enrol_rate_limiter"] = lim
    return lim


@bp.before_request
def limit_public_requests():
    if not _limiter().allow(request.remote_addr or "-"):
        resp = make_response("Too many requests. Try again in a few minutes.", 429)
        resp.headers["Content-Type"] = "text/plain; charset=utf-8"
        resp.headers["Retry-After"] = "600"
        return resp
    return None


@bp.post("/pc/join")
def pc_join():
    """A Windows PC with the app hands in its one-time code and its new public key."""
    body = request.get_json(silent=True) if (request.content_length or 0) <= 1024 else None
    body = body if isinstance(body, dict) else {}
    try:
        found = pc_vpn.pc_join(core_ctx(), str(body.get("code") or ""), str(body.get("public_key") or ""))
    except core.CoreError as e:
        return jsonify(ok=False, error={"code": e.code, "message": e.message}), e.status
    resp = jsonify(found)
    resp.headers["Cache-Control"] = "no-store"
    return resp
