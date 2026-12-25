"""/app: the interface (Preact, built from frontend/ into static/app/ by frontend/build.sh).

Every /app path serves the same page; it routes in the browser and talks to /api/v1. Behind the login
gate like everything else. Built files are not in git: a checkout without a build says how to build."""

import re
from pathlib import Path

from flask import Blueprint, Response, current_app, redirect, render_template, request

from opsdesk.schemes import normalize_scheme, theme_color
from opsdesk.web.ctx import container

bp = Blueprint("webapp", __name__)


# Phones and tablets get the touch layout; a computer gets the Windows app's screens
# (frontend/desktop/site.tsx).
SMALL = re.compile(r"Mobi|Android|iPhone|iPad|iPod")


def _index() -> Path:
    built = Path(current_app.static_folder or "static") / "app"
    if SMALL.search(request.headers.get("User-Agent", "")):
        return built / "index.html"
    return built / "desk" / "site.html"


@bp.get("/")
def home():
    return redirect("/app")


@bp.get("/app")
@bp.get("/app/")
@bp.get("/app/<path:rest>")
def app_page(rest=""):  # noqa: ARG001 - the browser routes on the path
    index = _index()
    if not index.is_file():
        message = "OpsDesk's interface is not built. Run sh frontend/build.sh, then reload."
        return render_template("notice.html", title="Not built", message=message), 503
    scheme = normalize_scheme(container().accounts.scheme())
    html = index.read_text(encoding="utf-8")
    html = re.sub(r'(<html\b[^>]*?)\sdata-scheme="[^"]*"', r"\1", html, count=1)
    html = re.sub(r"<html\b", '<html data-scheme="%s"' % scheme, html, count=1)
    html = re.sub(
        r'<meta name="theme-color" content="[^"]*"\s*/?>',
        '<meta name="theme-color" content="%s">' % theme_color(scheme),
        html,
        count=1,
    )
    resp = Response(html, mimetype="text/html")
    resp.headers["Cache-Control"] = "no-cache"
    resp.headers["Vary"] = "User-Agent"
    return resp
