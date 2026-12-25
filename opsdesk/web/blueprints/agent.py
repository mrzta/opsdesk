"""The agent API used by a Windows PC: /api/agent/* (docs/ARCHITECTURE.md).

Only a manage-scoped token from its own PC's VPN address is accepted, checked by
manage_access.manage_device(). No cookie is used, so no CSRF token is involved. The SSE stream
is one long-lived request; every other route is a small bounded POST or GET.
"""

import json
import logging
import queue
import time

from flask import Blueprint, Response, g, jsonify, request, stream_with_context

from opsdesk.core import CoreError, pc_vpn
from opsdesk.services.agents import MAX_METRICS, MAX_PIECE, MAX_RESULT, AgentError, validate_metrics
from opsdesk.services.pc_updates import MAX_UPDATES, UpdatesError, apply_install_record, validate_updates
from opsdesk.web import manage_access
from opsdesk.web.ctx import container, core_ctx
from opsdesk.web.stopping import is_stopping

log = logging.getLogger(__name__)

bp = Blueprint("agent", __name__, url_prefix="/api/agent")


def _managed():
    device = manage_access.manage_device(request)
    if not device:
        return None, None
    return device, request.remote_addr or "-"


def _err(code: str, message: str, status: int):
    return jsonify(ok=False, error={"code": code, "message": message}), status


def _agent_error(e: AgentError):
    return _err(e.code, e.message, e.status)


@bp.get("/stream")
def stream():
    device, ip = _managed()
    if not device:
        return _err("forbidden", "This token cannot manage a PC.", 403)
    c = container()
    info = getattr(g, "app_token", None)
    tok_hash = str((info or {}).get("hash") or "")
    try:
        conn = c.agents.connect(device, ip, tok_hash)
    except AgentError as e:
        return _agent_error(e)

    def events():
        started = beat = checked = time.monotonic()
        yield "retry: 3000\n\n"
        try:
            while not conn.closed and not is_stopping():
                try:
                    item = conn.events.get(timeout=1.0)
                except queue.Empty:
                    item = None
                if item is None:
                    if conn.closed or not c.agents.current(conn):
                        break
                    # A write at least once a second notices a closed socket and fails its jobs.
                    yield ": keepalive\n\n"
                else:
                    yield "event: %s\ndata: %s\n\n" % (
                        item["event"],
                        json.dumps(item["data"], separators=(",", ":")),
                    )
                now = time.monotonic()
                if now - beat >= 15.0:
                    beat = now
                    yield "event: ping\ndata: {}\n\n"
                if now - checked >= 5.0:
                    checked = now
                    valid = c.app_tokens.valid_hash(tok_hash) if tok_hash else False
                    still = manage_access.device_for_hash(c, tok_hash, ip) if valid else None
                    if still != device:
                        break
                if now - started > 8 * 3600 and not conn.jobs:  # never cuts a terminal or a transfer
                    break
        finally:
            c.agents.disconnect(conn)

    resp = Response(
        stream_with_context(events()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )
    resp.call_on_close(lambda: c.agents.disconnect(conn))
    return resp


@bp.post("/result/<job_id>")
def result(job_id: str):
    device, _ip = _managed()
    if not device:
        return _err("forbidden", "This token cannot manage a PC.", 403)
    data = request.get_data(cache=False, as_text=False)
    if len(data) > MAX_RESULT:
        return _err("too_large", "A result is at most 4 MiB.", 413)
    try:
        body = json.loads(data.decode("utf-8")) if data else None
    except UnicodeDecodeError, ValueError:
        return _err("invalid_input", "The result must be JSON.", 400)
    try:
        container().agents.post_result(job_id, device, body)
    except AgentError as e:
        return _agent_error(e)
    return jsonify(ok=True)


def _seq() -> int | None:
    raw = request.args.get("seq", "")
    try:
        seq = int(raw)
    except TypeError, ValueError:
        return None
    return seq


@bp.post("/data/<job_id>")
def data_post(job_id: str):
    device, _ip = _managed()
    if not device:
        return _err("forbidden", "This token cannot manage a PC.", 403)
    seq = _seq()
    if seq is None:
        return _err("invalid_input", "seq is required.", 400)
    body = request.get_data(cache=False, as_text=False)
    if len(body) > MAX_PIECE:
        return _err("too_large", "A data piece is at most 1 MiB.", 413)
    try:
        container().agents.post_data(job_id, device, seq, body)
    except AgentError as e:
        return _agent_error(e)
    return jsonify(ok=True)


@bp.get("/data/<job_id>")
def data_get(job_id: str):
    device, _ip = _managed()
    if not device:
        return _err("forbidden", "This token cannot manage a PC.", 403)
    seq = _seq()
    if seq is None:
        return _err("invalid_input", "seq is required.", 400)
    try:
        piece = container().agents.get_data(job_id, device, seq)
    except AgentError as e:
        return _agent_error(e)
    if piece is None:
        return Response(b"", status=204)
    return Response(piece, mimetype="application/octet-stream", headers={"Content-Length": str(len(piece))})


def _vpn(call):
    """Run one VPN call for the PC this token belongs to; its own name is never taken from the request."""
    device, _ip = _managed()
    if not device:
        return _err("forbidden", "This token cannot manage a PC.", 403)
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


@bp.post("/updates")
def updates():
    device, ip = _managed()
    if not device:
        return _err("forbidden", "This token cannot manage a PC.", 403)
    if request.content_length is not None and request.content_length > MAX_UPDATES:
        return _err("too_large", "An updates record is too large.", 413)
    raw = request.get_json(silent=True)
    if isinstance(raw, dict) and isinstance(raw.get("updates"), dict):
        raw = raw["updates"]
    c = container()
    now = int(c.clock.time())
    try:
        record = validate_updates(raw, now)
    except UpdatesError as e:
        return _err("invalid_updates", str(e), 400)
    host = c.patching.store.app_host_by_address(ip)
    if host is None:
        return _err("not_found", "No PC is registered for this address yet.", 404)
    c.patching.store.save_pc_updates(host["id"], record, now=now)
    apply_install_record(c.patching.store, host["id"], record, now)
    return jsonify(ok=True)


@bp.post("/metrics")
def metrics():
    device, ip = _managed()
    if not device:
        return _err("forbidden", "This token cannot manage a PC.", 403)
    if request.content_length is not None and request.content_length > MAX_METRICS:
        return _err("too_large", "A metrics sample is too large.", 413)
    raw = request.get_json(silent=True)
    c = container()
    now = int(c.clock.time())
    updates_raw = None
    if isinstance(raw, dict) and "updates" in raw:
        updates_raw = raw.get("updates")
        raw = {k: v for k, v in raw.items() if k != "updates"}
    if updates_raw is not None:
        try:
            record = validate_updates(updates_raw, now)
        except UpdatesError as e:
            return _err("invalid_updates", str(e), 400)
        host = c.patching.store.app_host_by_address(ip)
        if host is None:
            return _err("not_found", "No PC is registered for this address yet.", 404)
        c.patching.store.save_pc_updates(host["id"], record, now=now)
        apply_install_record(c.patching.store, host["id"], record, now)
        if not raw:
            return jsonify(ok=True)
    try:
        payload = validate_metrics(raw, now)
    except AgentError as e:
        return _agent_error(e)
    host = c.patching.store.app_host_by_address(ip)
    if host is None:
        return _err("not_found", "No PC is registered for this address yet.", 404)
    c.monitoring.record_agent_metrics(host, payload, now=now)
    return jsonify(ok=True)
