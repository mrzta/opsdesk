"""/api/v1/files: the few answers and requests that are files rather than JSON (the VPN backup, a device's
config and QR code). Behind the login gate like the rest of /api/v1; errors have its JSON shape."""

import urllib.parse

from flask import Blueprint, Response, jsonify, request
from werkzeug.exceptions import RequestEntityTooLarge

from opsdesk import core
from opsdesk.core import CoreError
from opsdesk.core import backups as core_backups
from opsdesk.core import clients as core_clients
from opsdesk.core import passkeys as core_passkeys
from opsdesk.web.ctx import app_config, core_ctx
from opsdesk.web.qr import qr_svg

bp = Blueprint("files", __name__, url_prefix="/api/v1/files")

FORM_OVERHEAD = 64 * 1024


def upload_limit(endpoint):
    """The largest request body an upload endpoint takes; None for every other endpoint."""
    return app_config().backup_max_upload + FORM_OVERHEAD if endpoint == "files.backup_upload" else None


@bp.errorhandler(CoreError)
def core_error(e):
    return jsonify(ok=False, error={"code": e.code, "message": e.message}), e.status


@bp.errorhandler(RequestEntityTooLarge)
def too_large(_e):
    mib = app_config().backup_max_upload // 1048576
    return core_error(CoreError("too_large", "That is larger than %d MiB." % mib, status=413))


def _attachment(name):
    return {"Content-Disposition": "attachment; filename*=UTF-8''%s" % urllib.parse.quote(name)}


@bp.get("/backup")
def backup_download():
    # Asked again once there are passkeys: the file holds every key.
    core_passkeys.require_confirmed(core_ctx())
    res = core.execute("backups.create", core_ctx(), core_backups.CreateBackupInput())
    return Response(res.data, mimetype="application/gzip", headers=_attachment(res.filename))


@bp.post("/backup")
def backup_upload():
    """Check and stage an uploaded backup. Restoring it is `backups.restore`, after a confirmation."""
    f = request.files.get("archive")
    if f is None or not f.filename:
        raise CoreError("empty_file", "Choose a backup file (.tar.gz).", status=400)
    data = f.stream.read(app_config().backup_max_upload + 1)
    res = core.execute("backups.stage", core_ctx(), core_backups.StageBackupInput(data=data))
    return jsonify(ok=True, result={"backup_id": res.backup_id})


def _client_config(name, log_as):
    return core.execute(
        "clients.get_config", core_ctx(), core_clients.GetConfigInput(name=name, log_as=log_as)
    )


@bp.get("/clients/<name>/qr.svg")
def client_qr(name):
    svg = qr_svg(_client_config(name, "qr").config)
    if not svg:
        raise CoreError("qr_failed", "The QR code could not be made.", status=500)
    return Response(svg, mimetype="image/svg+xml")


@bp.get("/clients/<name>/config")
def client_config(name):
    res = _client_config(name, "download")
    return Response(
        res.config, mimetype="application/octet-stream", headers=_attachment("%s.conf" % res.name)
    )
