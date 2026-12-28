import json
import logging
import threading
import time
from typing import Any

from flask import Blueprint, Response, abort, g, jsonify, request

from opsdesk.core.app_status import current_app_status
from opsdesk.web.ctx import container
from opsdesk.web.stopping import is_stopping

log = logging.getLogger(__name__)

TOKEN_CHECK = 5.0  # re-check token validity well under the 30 s revoke window
APP_STREAMS = 6  # every open stream holds one of the server's threads: apps never get them all
APP_STREAMS_EACH = 2
_app_streams: list[dict[str, Any]] = []
_app_lock = threading.Lock()


def _open_app_stream(owner: str) -> dict[str, Any] | None:
    """A place for one app stream, or None when all are taken. An app that connects again (a laptop
    that slept) closes its own oldest stream."""
    with _app_lock:
        mine = [s for s in _app_streams if s["owner"] == owner]
        if len(mine) >= APP_STREAMS_EACH:
            mine[0]["closed"] = True
            _app_streams.remove(mine[0])
        if len(_app_streams) >= APP_STREAMS:
            return None
        slot = {"owner": owner, "closed": False}
        _app_streams.append(slot)
        return slot


def _close_app_stream(slot: dict[str, Any]) -> None:
    with _app_lock:
        _app_streams[:] = [s for s in _app_streams if s is not slot]


def _too_many():
    return jsonify(error="too many live streams open"), 503, {"Retry-After": "30"}


bp = Blueprint("stream", __name__)

HEARTBEAT = 15.0
MAX_LIFE = 1800.0  # the app connects again


@bp.get("/api/stream")
def api_stream():
    """Server-Sent Events for a connected app: the filtered `status` event, and an end within 5 s of a
    revoked token."""
    app_tok = getattr(g, "app_token", None)
    if app_tok is None:
        abort(404)
    c = container()
    tok_hash = str(app_tok["hash"])
    caller_ip = str(request.remote_addr or "-")
    slot = _open_app_stream(tok_hash)
    if slot is None:
        return _too_many()

    def events():
        try:
            yield from status_events()
        except Exception:  # noqa: BLE001 - the stream ends alone; the app reconnects in 5 s
            log.exception("app status stream failed; closing it so the app reconnects")

    def status_events():
        started = beat = time.monotonic()
        last_json = ""
        yield "retry: 5000\n\n"
        while not slot["closed"] and not is_stopping():
            if not c.app_tokens.valid_hash(tok_hash):
                break
            if str(app_tok.get("scope") or "look") == "manage" and not c.accounts.totp_enabled():
                break
            status = current_app_status(c, app_tok, caller_ip)
            payload = json.dumps(status, sort_keys=True, separators=(",", ":"))
            if payload != last_json:
                last_json = payload
                yield "event: status\ndata: %s\n\n" % payload
            now = time.monotonic()
            if now - beat >= HEARTBEAT:
                beat = now
                yield "event: ping\ndata: {}\n\n"
            if now - started > MAX_LIFE:
                break
            # Sleep in short steps so revoke/expiry and shutdown close promptly.
            while not slot["closed"] and not is_stopping() and time.monotonic() - now < TOKEN_CHECK:
                time.sleep(0.5)

    resp = Response(
        events(),  # needs nothing from the request
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )
    # Not in the generator: one that never started would keep its place for good.
    resp.call_on_close(lambda: _close_app_stream(slot))
    return resp
