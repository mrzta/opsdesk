"""The VPN of a Windows PC with the app: /api/agent/vpn/*.

Only a manage-scoped token from its own PC's VPN address is accepted, checked by
manage_access.manage_device(). No cookie is used, so no CSRF token is involved."""

from flask import Blueprint, g, jsonify, request

from opsdesk.core import CoreError, pc_vpn
from opsdesk.web import manage_access
from opsdesk.web.ctx import core_ctx

bp = Blueprint("agent", __name__, url_prefix="/api/agent")


def _err(code: str, message: str, status: int):
    return jsonify(ok=False, error={"code": code, "message": message}), status


def _vpn(call):
    """Run one VPN call for the PC this token belongs to; its own name is never taken from the request."""
    device = manage_access.manage_device(request)
    if not device:
        return _err("forbidden", "This token does not belong to a PC.", 403)
    body = request.get_json(silent=True) if (request.content_length or 0) <= 1024 else None
    key = str(body.get("public_key") or "") if isinstance(body, dict) else ""
    try:
        return jsonify(call(core_ctx(), device, key))
    except CoreError as e:
        return _err(e.code, e.message, e.status)


@bp.get("/vpn/settings")
def vpn_settings():
    return _vpn(lambda ctx, device, _key: {"settings": pc_vpn.pc_settings(ctx, device)})


@bp.post("/vpn/prepare")
def vpn_prepare():
    return _vpn(lambda ctx, device, key: {"settings": pc_vpn.pc_prepare(ctx, device, key)})


@bp.post("/vpn/confirm")
def vpn_confirm():
    token_id = str((getattr(g, "app_token", None) or {}).get("id") or "")

    def confirm(ctx, device, key):
        pc_vpn.pc_confirm(ctx, device, key, token_id)
        return {"ok": True}

    return _vpn(confirm)
