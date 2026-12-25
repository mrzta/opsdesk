"""One-tap alert actions: /act/<signed token> shows a confirm page; its POST runs the action.

The token is the capability (HMAC, expiring, issued by opsdesk.core.actions). Public and
CSRF-exempt, rate limited; every run is recorded in the action log.
"""

from flask import Blueprint, current_app, jsonify, render_template, request

from opsdesk import core
from opsdesk.core import CoreError
from opsdesk.core import actions as core_actions
from opsdesk.services.invites import RequestLimiter
from opsdesk.web.ctx import container, core_ctx

bp = Blueprint("actions", __name__)


def _page(title, message, **kw):
    return render_template("notice.html", title=title, message=message, **kw)


@bp.before_request
def limit_requests():
    lim = current_app.extensions.get("act_rate_limiter")
    if lim is None:
        lim = RequestLimiter(lambda: int(container().clock.time()), max_requests=30, window=600)
        current_app.extensions["act_rate_limiter"] = lim
    if lim.allow(request.remote_addr or "-"):
        return None
    said = "Too many requests. Try again in a few minutes."
    body = {"ok": False, "message": said} if _wants_json() else _page("Not done", said)
    return body, 429, {"Retry-After": "600"}


def _wants_json():
    """A phone that does it from the notification itself (static/sw.js) wants no page back."""
    return request.accept_mimetypes.best == "application/json"


@bp.route("/act/<token>", methods=["GET", "POST"])
def action_page(token):
    if request.method == "POST":
        wants_json = _wants_json()
        try:
            res: core_actions.ActionRunResult = core.execute(
                "actions.run", core_ctx(), core_actions.ActionRunInput(token=token)
            )
        except CoreError as e:
            if wants_json:
                return jsonify(ok=False, message=e.message), e.status
            return _page("Not done", e.message), e.status
        if wants_json:
            return jsonify(ok=True, message=res.message)
        return _page("Done", res.message, note="You can close this page; the outcome is in Activity.")
    try:
        prev: core_actions.ActionPreviewResult = core.execute(
            "actions.preview", core_ctx(), core_actions.ActionPreviewInput(token=token)
        )
    except CoreError as e:
        return _page("Not done", e.message), e.status
    note = "This link is signed and expires 24 hours after it was sent."
    return _page(prev.label, prev.description, submit=prev.label, note=note)


@bp.after_request
def action_headers(resp):
    if request.path.startswith("/act/"):
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    return resp
