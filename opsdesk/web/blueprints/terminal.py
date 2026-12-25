"""The output of one terminal session as Server-Sent Events. Everything else about terminals is an
ordinary operation (core/terminal.py). Behind the login gate; a session answers only its own sign-in."""

import base64
import json
import time

from flask import Blueprint, Response, jsonify, request, session, stream_with_context

from opsdesk.core.errors import CoreError
from opsdesk.core.terminal import session_or_404
from opsdesk.web.ctx import container, core_ctx
from opsdesk.web.stopping import is_stopping

bp = Blueprint("terminal", __name__)
BEAT = 15.0  # also how often the sign-in is checked again


@bp.get("/api/terminal/<sid>")
def output(sid):
    try:
        term = session_or_404(core_ctx(), sid)
    except CoreError as e:
        return jsonify(error=e.message), e.status
    last = request.headers.get("Last-Event-ID", "")
    start = int(last) if last.isascii() and last.isdigit() else 0
    auth, who = container().auth, (session.get("user"), session.get("pwfp"), session.get("sid"))

    def events():
        # What is older than `live` is a replay: the page must not answer terminal queries in it.
        yield "retry: 1000\nevent: hello\ndata: %s\n\n" % json.dumps({"live": term.end})
        checked = time.monotonic()
        for item in term.watch(start, 1.0):  # wakes often enough to notice a stop
            if is_stopping():
                return
            now = time.monotonic()
            beat = now - checked >= BEAT
            if beat:
                checked = now
                if not auth.is_logged_in(*who):
                    term.close("signed out")
                    break
            if item is None and beat:
                yield "event: ping\ndata: {}\n\n"
            elif item is not None:
                yield "id: %d\ndata: %s\n\n" % (item[0], base64.b64encode(item[1]).decode())
        else:
            # The watch stopped by itself with the shell running: a newer viewer has it. A page that
            # reconnected would take it back, and the two would go on like that.
            if not term.ended:
                yield "event: taken\ndata: {}\n\n"
        if term.ended:
            yield "event: end\ndata: %s\n\n" % json.dumps({"why": term.reason})

    return Response(
        stream_with_context(events()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )
