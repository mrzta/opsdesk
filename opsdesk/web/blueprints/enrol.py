"""What a machine itself calls while it is being added: `curl … | sh` fetches and reports here.

Public and CSRF-exempt: gated by a single-use, short-lived code, and (except for /join) by the VPN
address the code was made for. The admin's side is `patching.join_start` / `onboard_*` in /api/v1."""

from flask import Blueprint, current_app, jsonify, make_response, request

from opsdesk import core
from opsdesk.core import patching as core_patching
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


def _text(body, status=200):
    resp = make_response(body, status)
    resp.headers["Content-Type"] = "text/plain; charset=utf-8"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@bp.get("/enrol/<code>")
def enrol_script(code):
    return _text(
        core_patching.onboard_script(core_ctx(), code, request.remote_addr, request.host, request.is_secure)
    )


@bp.get("/enrol/<code>/key")
def enrol_key(code):
    """OpsDesk's authorized_keys line for the join script."""
    body, status = core_patching.enrol_key(core_ctx(), code, request.remote_addr)
    return _text(body + "\n", status)


@bp.post("/enrol/<code>/report")
def enrol_report(code):
    """The machine reports its SSH host keys over the pinned channel."""
    res = core.execute(
        "patching.onboard_report",
        core_ctx(),
        core_patching.PatchOnboardReportInput(
            code=code, remote_addr=request.remote_addr or "", body=request.get_data(as_text=True)
        ),
    )
    return _text(res.message + "\n", res.status_code)


@bp.get("/join/<code>")
def join_script(code):
    """The join script with this code's address and pin filled in, piped into sh by the machine."""
    return _text(core_patching.join_script(core_ctx(), code))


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


@bp.post("/join/<code>/peer")
def join_peer(code):
    """The machine collects its VPN profile, once."""
    res = core.execute(
        "patching.join_peer",
        core_ctx(),
        core_patching.PatchJoinPeerInput(
            code=code,
            remote_addr=request.remote_addr or "",
            body=request.get_data(as_text=True)[:1024],
            enrol_base=core_patching.vpn_base(container()),
        ),
    )
    resp = _text(res.body if res.status_code == 200 else res.body + "\n", res.status_code)
    if res.enrol_base:
        resp.headers["X-OpsDesk-Enrol"] = res.enrol_base
        resp.headers["X-OpsDesk-Pin"] = core_patching.cert_pin(container())
    return resp
