"""/app: the interface (Preact, built from frontend/ into static/app/ by frontend/build.sh).

Every /app path serves the same page, which talks to /api/v1. Behind the login gate like everything
else. Built files are not in git: a checkout without a build says how to build."""

from pathlib import Path

from flask import Blueprint, Response, current_app, redirect, render_template

bp = Blueprint("webapp", __name__)


@bp.get("/")
def home():
    return redirect("/app")


@bp.get("/app")
@bp.get("/app/")
@bp.get("/app/<path:rest>")
def app_page(rest=""):  # noqa: ARG001 - one page, whatever the address
    index = Path(current_app.static_folder or "static") / "app" / "index.html"
    if not index.is_file():
        message = "OpsDesk's interface is not built. Run sh frontend/build.sh, then reload."
        return render_template("notice.html", title="Not built", message=message), 503
    resp = Response(index.read_text(encoding="utf-8"), mimetype="text/html")
    resp.headers["Cache-Control"] = "no-cache"
    return resp
