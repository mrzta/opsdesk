import json

from flask import Blueprint, Response, url_for

bp = Blueprint("pwa", __name__)

# --- PWA manifest (public: browsers fetch it without cookies)
MANIFEST = {
    "id": "/",
    "name": "OpsDesk",
    "short_name": "OpsDesk",
    "start_url": "/",
    "scope": "/",
    "display": "standalone",
    "background_color": "#161412",
    "theme_color": "#161412",
    "icons": [
        {"src": "icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any"},
        {"src": "icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
        {"src": "icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
        {"src": "icon-maskable.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
        {"src": "icon-180.png", "sizes": "180x180", "type": "image/png"},
    ],
}


@bp.get("/manifest.webmanifest")
def manifest():
    # Stamped icon URLs (like every other static link): an unstamped one is never browser-cached.
    raw_icons: list[dict[str, str]] = MANIFEST["icons"]  # type: ignore[assignment]
    icons = [{**i, "src": url_for("static", filename=i["src"])} for i in raw_icons]
    return Response(json.dumps({**MANIFEST, "icons": icons}), mimetype="application/manifest+json")
