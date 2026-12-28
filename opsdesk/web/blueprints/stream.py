import contextlib
import json
import logging
import queue
import threading
import time
from typing import Any

from flask import Blueprint, Response, current_app, g, jsonify, request, session, stream_with_context

from opsdesk.core.app_status import current_app_status
from opsdesk.core.stream import build_hub
from opsdesk.services.stream import StreamHub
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
_make = threading.Lock()

HEARTBEAT = 15.0  # also when the session is re-checked
MAX_LIFE = 1800.0  # EventSource reconnects and resumes: bounds how long a stale session can listen


def hub() -> StreamHub:
    """The one hub of this app (created on first use, so nothing runs until a viewer arrives)."""
    with _make:
        h = current_app.extensions.get("opsdesk_stream")
        if h is None:
            h = current_app.extensions["opsdesk_stream"] = build_hub(container())
    return h


@bp.get("/api/stream")
def api_stream():
    """Server-Sent Events: compact JSON deltas (rates, state changes, handshakes, activity).
    Needs the same login as every other /api route (enforced before this runs).
    Connected app tokens receive only the filtered `status` event and close within 5 s of revoke."""
    app_tok = getattr(g, "app_token", None)
    if app_tok is not None:
        c = container()
        tok_hash = str(app_tok["hash"])
        caller_ip = str(request.remote_addr or "-")
        slot = _open_app_stream(tok_hash)
        if slot is None:
            return _too_many()

        def token_events():
            try:
                yield from token_events_inner()
            except Exception:  # noqa: BLE001 - the stream ends alone; the app reconnects in 5 s
                log.exception("app status stream failed; closing it so the app reconnects")

        def token_events_inner():
            started = beat = time.monotonic()
            last_json = ""
            yield "retry: 5000\n\n"
            while not slot["closed"] and not is_stopping():
                if not c.app_tokens.valid_hash(tok_hash):
                    break
                if str(app_tok.get("scope") or "look") == "manage" and not c.accounts.totp_enabled():
                    break
                payload = json.dumps(
                    current_app_status(c, app_tok, caller_ip),
                    sort_keys=True,
                    separators=(",", ":"),
                )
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
            token_events(),  # needs nothing from the request
            mimetype="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )
        # Not in the generator: one that never started would keep its place for good.
        resp.call_on_close(lambda: _close_app_stream(slot))
        return resp
    h = hub()
    # The header comes from EventSource's own reconnects, the parameter from stream.js's.
    sub = h.subscribe(
        request.headers.get("Last-Event-ID") or request.args.get("lastEventId", ""),
        host=request.args.get("host", "").strip(),
        owner=str(session.get("sid") or ""),
    )
    if sub is None:
        resp = jsonify(error="too many live streams open; polling instead")
        resp.status_code = 503
        resp.headers["Retry-After"] = "30"
        return resp
    auth, user, fp, sid = container().auth, session.get("user"), session.get("pwfp"), session.get("sid")

    def events():
        started = beat = time.monotonic()
        try:
            yield "retry: 3000\n\n"
            yield from sub.backlog
            while not sub.closed and not is_stopping():
                with contextlib.suppress(queue.Empty):  # then just look at the clock
                    yield sub.q.get(timeout=1.0)
                now = time.monotonic()
                if now - beat >= HEARTBEAT:
                    beat = now
                    if not auth.is_logged_in(user, fp, sid):
                        break
                    # A real event, not a comment: the page can tell a silent dead stream apart.
                    yield "event: ping\ndata: {}\n\n"
                if now - started > MAX_LIFE:
                    break
        except Exception:  # noqa: BLE001 - this stream ends alone; the page reconnects in 3 s
            log.exception("live stream failed; closing it so the page reconnects")
        finally:
            h.unsubscribe(sub)

    resp = Response(
        stream_with_context(events()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )
    resp.call_on_close(lambda: h.unsubscribe(sub))
    return resp
