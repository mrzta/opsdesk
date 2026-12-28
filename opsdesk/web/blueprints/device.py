"""What a VPN device may see and change about itself, without anybody signing in: its own exit node.

WireGuard ties a device's address to its key, so a request from that address is that device. It gets no
more than an app token with the scope "exit" for this one device, and never hears about another device."""

from typing import Any

from flask import Blueprint, g, jsonify, request

from opsdesk.core.app_status import AppStatusInput, app_status
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.links import AppSetExitInput, app_set_exit
from opsdesk.core.server import net_status
from opsdesk.web.ctx import container

bp = Blueprint("device", __name__)

# A web page open on the device can't send this header: the browser asks first, and nothing here allows it.
HEADER = "X-OpsDesk-Device"
# Behind a proxy that isn't in OPSDESK_TRUSTED_PROXY everybody has the proxy's address, maybe a device's.
FORWARDED = ("X-Forwarded-For", "X-Real-IP", "Forwarded", "Via")


def _fail(code: str, message: str, status: int):
    return jsonify(ok=False, error={"code": code, "message": message}), status


@bp.before_request
def only_a_device():
    c = container()
    known_proxy = request.environ.get("opsdesk.trusted_proxy")
    behind_proxy = not known_proxy and any(request.headers.get(h) for h in FORWARDED)
    ip = request.remote_addr or "-"
    if request.headers.get(HEADER) == "1" and not behind_proxy:
        for client in c.status.snapshot().get("clients") or []:
            if str(client.get("ip") or "") == ip and client.get("enabled", True):
                name = str(client["name"])
                g.device = {"id": "device:" + name, "name": name, "scope": "exit", "device": name}
                return None
    return _fail("forbidden", "Only a device on this server's VPN can use this.", 403)


def _ctx() -> OpContext:
    device = g.device
    return OpContext(
        container(), actor="device:" + device["name"], ip=request.remote_addr or "-", app_token=device
    )


@bp.get("/api/v1/device")
def device_status():
    """The same shape as `app.status`, without the other devices."""
    ctx = _ctx()
    full = app_status(ctx, AppStatusInput(newest_app=request.args.get("newest_app") == "true"))
    result: dict[str, Any] = {k: full[k] for k in ("version", "server_name", "missing", "me")}
    result["health"] = {**full["health"], "detail": ""}
    result |= {k: full[k] for k in ("tray", "tray_error") if full.get(k)}
    return jsonify(ok=True, result=result)


@bp.post("/api/v1/device/exit")
def device_exit():
    ctx = _ctx()
    body = request.get_json(silent=True)
    node = body.get("exit") if isinstance(body, dict) else None
    if not isinstance(node, str) or len(node) > 100:
        return _fail("invalid_input", "Choose an exit node.", 400)
    device = g.device["name"]
    if node and any(
        str(x.get("name")) == device for x in net_status(ctx.container).get("split_clients") or []
    ):
        # The server can't change what the device sends into the VPN, so the exit would do nothing.
        return _fail(
            "own_network_only",
            "This device only uses the VPN for your own network. An exit node needs all traffic to use it.",
            409,
        )
    try:
        done = app_set_exit(ctx, AppSetExitInput(node))
    except CoreError as e:
        return _fail(e.code, e.message, e.status)
    return jsonify(ok=True, result={"exit": done.exit, "new_config": False, "address": done.address})
