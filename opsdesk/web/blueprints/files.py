"""/api/v1/files: the few answers and requests that are files rather than JSON (downloads, uploads,
QR codes). Behind the login gate like the rest of /api/v1; errors have its JSON shape."""

import json
import os
import urllib.parse

from flask import Blueprint, Response, jsonify, request, send_file
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.http import http_date

from opsdesk import core
from opsdesk.core import CoreError
from opsdesk.core import backups as core_backups
from opsdesk.core import clients as core_clients
from opsdesk.core import files_explorer as core_explorer
from opsdesk.core import local_files as core_local
from opsdesk.core import passkeys as core_passkeys
from opsdesk.core import s3_files as core_s3_files
from opsdesk.core import sftp as core_sftp
from opsdesk.core import uploads as core_uploads
from opsdesk.core import vault as core_vault
from opsdesk.web.ctx import app_config, container, core_ctx
from opsdesk.web.qr import qr_svg

bp = Blueprint("files", __name__, url_prefix="/api/v1/files")

FORM_OVERHEAD = 64 * 1024
S3_UPLOAD_MAX = core_backups.UPLOAD_MAX


def upload_limit(endpoint):
    """The largest request body an upload endpoint takes; None for every other endpoint."""
    if endpoint == "files.backup_upload":
        return app_config().backup_max_upload + FORM_OVERHEAD
    if endpoint == "files.s3_upload":
        return S3_UPLOAD_MAX + FORM_OVERHEAD
    if endpoint in ("files.sftp_upload", "files.local_upload", "files.app_upload"):
        return S3_UPLOAD_MAX + FORM_OVERHEAD
    if endpoint == "agent.result":
        from opsdesk.services.agents import MAX_RESULT

        return MAX_RESULT + 4096
    if endpoint in ("agent.data_post", "agent.data_get"):
        from opsdesk.services.agents import MAX_PIECE

        return MAX_PIECE
    if endpoint == "agent.metrics":
        from opsdesk.services.agents import MAX_METRICS

        return MAX_METRICS
    if endpoint == "agent.updates":
        from opsdesk.services.pc_updates import MAX_UPDATES

        return MAX_UPDATES
    if endpoint == "files.upload_piece":
        return core_uploads.PIECE
    if endpoint == "files.vault_put":
        return core_vault.MAX_VAULT_BYTES + 4096
    return None


@bp.errorhandler(CoreError)
def core_error(e):
    return jsonify(ok=False, error={"code": e.code, "message": e.message}), e.status


@bp.errorhandler(RequestEntityTooLarge)
def too_large(_e):
    limit = upload_limit(request.endpoint)
    if not limit:
        return core_error(CoreError("too_large", "That request is too large.", status=413))
    if request.endpoint in (
        "files.backup_upload",
        "files.s3_upload",
        "files.sftp_upload",
        "files.local_upload",
        "files.app_upload",
    ):
        limit -= FORM_OVERHEAD
    mib = max(1, limit // 1048576)
    return core_error(CoreError("too_large", "That is larger than %d MiB." % mib, status=413))


def _attachment(name):
    return {"Content-Disposition": "attachment; filename*=UTF-8''%s" % urllib.parse.quote(name)}


def _confirmed(renew=False):
    """Backups and vaults ask again once there are passkeys (core.passkeys.require_confirmed)."""
    core_passkeys.require_confirmed(core_ctx(), renew=renew)


@bp.get("/backup")
def backup_download():
    _confirmed()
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


def _span(total, validator=""):
    """The one byte range a download asks for, as (start, end inclusive); None for the whole file.
    A range for another version of the file (If-Range) gets the whole file."""
    h = request.headers.get("Range", "").strip()
    if not h.startswith("bytes=") or "," in h or not total:
        return None
    if_range = request.headers.get("If-Range", "")
    if if_range and if_range != validator:
        return None
    a, _, b = h[6:].strip().partition("-")
    try:
        if a:
            start, end = int(a), int(b) if b else total - 1
        else:
            start, end = max(0, total - int(b)), total - 1
    except ValueError:
        return None
    if start >= total or start > end:
        raise _Unsatisfiable(total)
    return start, min(end, total - 1)


class _Unsatisfiable(Exception):
    def __init__(self, total):
        self.total = total


@bp.errorhandler(_Unsatisfiable)
def unsatisfiable(e):
    return Response(b"", status=416, headers={"Content-Range": "bytes */%d" % e.total})


def _sent(body, name, total, span, validators):
    """A download as it streams; 206 with Content-Range when a range was asked for."""
    headers = {**_attachment(name), "Accept-Ranges": "bytes", **{k: v for k, v in validators.items() if v}}
    status = 200
    if span is not None:
        status = 206
        headers["Content-Range"] = "bytes %d-%d/%d" % (span[0], span[1], total)
        headers["Content-Length"] = str(span[1] - span[0] + 1)
    elif total is not None:
        headers["Content-Length"] = str(total)
    left = None if span is None else span[1] - span[0] + 1

    def chunks():
        n = left
        try:
            while n is None or n > 0:
                chunk = body.read(256 * 1024 if n is None else min(256 * 1024, n))
                if not chunk:
                    break
                if n is not None:
                    n -= len(chunk)
                yield chunk
        finally:
            body.close()

    return Response(chunks(), status=status, mimetype="application/octet-stream", headers=headers)


@bp.get("/s3/<cid>/<bucket>")
def s3_download(cid, bucket):
    key = request.args.get("key") or ""
    if not key:
        raise CoreError("invalid_input", "key is required", status=400)
    meta = core.execute(
        "s3.object_meta", core_ctx(), core_s3_files.S3ObjectRefInput(cid=cid, bucket=bucket, key=key)
    )
    etag = '"%s"' % meta.etag if meta.etag else ""
    span = _span(meta.size, etag)
    start, end = span if span is not None else (0, None)
    body = core_backups.s3_open_object(container(), cid, bucket, key, start=start, end=end)
    return _sent(body, key.rsplit("/", 1)[-1] or "download", meta.size, span, {"ETag": etag})


@bp.post("/s3/<cid>/<bucket>")
def s3_upload(cid, bucket):
    files = [
        (f.filename or "", f.stream, f.mimetype or "application/octet-stream")
        for f in request.files.getlist("files")
        if f and f.filename
    ]
    n = core_backups.s3_upload_streams(
        core_ctx(),
        cid,
        bucket,
        request.form.get("prefix", ""),
        files,
        new_only=request.form.get("new_only") == "1",
    )
    return jsonify(ok=True, result={"uploaded": n})


@bp.post("/zip")
def zip_download():
    """Several files or a folder of any store as one .zip, sent as it is made. X-Files-Bytes is the
    size of what is in it, for a progress bar: the zip itself has no length in advance."""
    f = request.form
    try:
        items = json.loads(f.get("items") or "[]")
    except ValueError:
        items = []
    if not isinstance(items, list) or not all(isinstance(i, str) for i in items):
        raise CoreError("invalid_input", "Choose files to download.", status=400)
    what = core_explorer.ItemsInput(f.get("kind", ""), tuple(items), f.get("cid", ""), f.get("bucket", ""))
    name, total, chunks = core_explorer.zip_stream(core_ctx(), what)
    headers = {**_attachment(name), "X-Files-Bytes": str(total)}
    return Response(chunks, mimetype="application/zip", headers=headers)


PREVIEW_MAX = 1024 * 1024
IMAGE_MAX = 25 * 1024 * 1024  # a photo opens in the viewer; it is streamed, never held in memory
PREVIEW_TYPES = {
    "image/png": "image/png",
    "image/jpeg": "image/jpeg",
    "image/gif": "image/gif",
    "image/webp": "image/webp",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
}
TEXT_EXTS = (
    ".txt",
    ".md",
    ".csv",
    ".json",
    ".yaml",
    ".yml",
    ".log",
    ".conf",
    ".xml",
    ".ini",
    ".sh",
    ".py",
    ".js",
    ".ts",
)


def _preview_type(content_type, name):
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if ct in PREVIEW_TYPES:
        return PREVIEW_TYPES[ct]
    low = name.lower()
    for ext, kind in PREVIEW_TYPES.items():
        if ext.startswith(".") and low.endswith(ext):
            return kind
    if ct.startswith("text/") or low.endswith(TEXT_EXTS):
        return "text/plain; charset=utf-8"
    return ""


def _chunks(body):
    try:
        while chunk := body.read(256 * 1024):
            yield chunk
    finally:
        body.close()


def _preview(body, name, size, content_type=""):
    """Show a picture (streamed) or a small text; closes `body`."""
    kind = _preview_type(content_type, name)
    image = kind.startswith("image/")
    try:
        if not kind:
            raise CoreError(
                "not_previewable", "This file type cannot be shown here; download it instead.", status=415
            )
        if size > (IMAGE_MAX if image else PREVIEW_MAX):
            limit = "25 MiB" if image else "1 MiB"
            raise CoreError(
                "too_large", "This file is larger than %s; download it instead." % limit, status=413
            )
        if not image:
            data = body.read(PREVIEW_MAX + 1).decode("utf-8", "replace").encode("utf-8")
            headers = {"Content-Disposition": "inline", "Cache-Control": "no-store"}
            body.close()
            return Response(data, mimetype=kind, headers=headers)
    except BaseException:
        body.close()
        raise
    headers = {"Content-Disposition": "inline", "Cache-Control": "private, max-age=300"}
    return Response(_chunks(body), mimetype=kind, headers=headers)


@bp.get("/s3/<cid>/<bucket>/preview")
def s3_preview(cid, bucket):
    key = request.args.get("key") or ""
    if not key:
        raise CoreError("invalid_input", "key is required", status=400)
    meta = core.execute(
        "s3.object_meta", core_ctx(), core_s3_files.S3ObjectRefInput(cid=cid, bucket=bucket, key=key)
    )
    body = core_backups.s3_open_object(container(), cid, bucket, key)
    return _preview(body, key, meta.size, meta.content_type)


@bp.get("/sftp/<cid>/download")
def sftp_download(cid):
    path = request.args.get("path") or ""
    if not path:
        raise CoreError("invalid_input", "path is required", status=400)
    body, entry = core_sftp.sftp_open_object(container(), cid, path)
    total = int(entry.get("size") or 0)
    modified = http_date(int(entry.get("modified") or 0)) if entry.get("modified") else ""
    try:
        span = _span(total, modified)
    except BaseException:
        body.close()
        raise
    if span and span[0]:
        body.close()  # opened again where the range starts, so nothing before it is read
        body, entry = core_sftp.sftp_open_object(container(), cid, path, span[0])
    name = entry.get("name") or path.rstrip("/").rsplit("/", 1)[-1] or "download"
    return _sent(body, name, total, span, {"Last-Modified": modified})


@bp.get("/sftp/<cid>/preview")
def sftp_preview(cid):
    path = request.args.get("path") or ""
    if not path:
        raise CoreError("invalid_input", "path is required", status=400)
    body, entry = core_sftp.sftp_open_object(container(), cid, path)
    return _preview(body, str(entry.get("name") or path), int(entry.get("size") or 0))


@bp.post("/sftp/<cid>/upload")
def sftp_upload(cid):
    """Upload files to a folder on an SFTP server (path in the form field `path`)."""
    return _upload("sftp", cid)


@bp.get("/app/<cid>/download")
def app_download(cid):
    path = request.args.get("path") or ""
    if not path:
        raise CoreError("invalid_input", "path is required", status=400)
    body, entry = core_explorer.app_open_object(container(), cid, path)
    total = int(entry.get("size") or 0)
    modified = http_date(int(entry.get("modified") or 0)) if entry.get("modified") else ""
    try:
        span = _span(total, modified)
    except BaseException:
        body.close()
        raise
    if span and span[0]:
        body.close()
        body, entry = core_explorer.app_open_object(container(), cid, path, span[0])
    name = entry.get("name") or path.rstrip("/").rsplit("/", 1)[-1] or "download"
    return _sent(body, name, total, span, {"Last-Modified": modified})


@bp.get("/app/<cid>/preview")
def app_preview(cid):
    path = request.args.get("path") or ""
    if not path:
        raise CoreError("invalid_input", "path is required", status=400)
    body, entry = core_explorer.app_open_object(container(), cid, path)
    return _preview(body, str(entry.get("name") or path), int(entry.get("size") or 0))


@bp.post("/app/<cid>/upload")
def app_upload(cid):
    """Upload files to a folder on a Windows PC (path in the form field `path`)."""
    return _upload("app", cid)


def _upload(kind, cid):
    files = [(f.filename or "", f.stream) for f in request.files.getlist("files") if f and f.filename]
    n = core_explorer.save_uploads(
        core_ctx(), kind, cid, request.form.get("path", ""), files, request.form.get("new_only") == "1"
    )
    return jsonify(ok=True, result={"uploaded": n, **({"note": n.note} if n.note else {})})


@bp.post("/upload/<sid>")
def upload_piece(sid):
    """One piece of an upload started with files.upload_start: the raw bytes from `offset` on."""
    try:
        offset = int(request.args.get("offset", ""))
    except ValueError:
        raise CoreError("invalid_input", "offset is required", status=400) from None
    if request.content_length is None:
        raise CoreError("invalid_input", "Send the piece with its length.", status=411)
    try:
        have = core_uploads.put_piece(core_ctx(), sid, offset, request.stream, request.content_length)
    except core_uploads.Elsewhere as e:
        return jsonify(ok=False, error={"code": e.code, "message": e.message, "have": e.have}), e.status
    return jsonify(ok=True, result={"have": have})


@bp.get("/local/preview")
def local_preview():
    _, full = core_local.resolve(container(), request.args.get("path") or "")
    if not os.path.isfile(full):
        raise CoreError("invalid_input", "Only files can be shown.", status=400)
    f = open(full, "rb")  # noqa: SIM115 - _preview closes the stream
    try:
        size = os.fstat(f.fileno()).st_size
    except BaseException:
        f.close()
        raise
    return _preview(f, os.path.basename(full), size)


@bp.get("/local/download")
def local_download():
    path = request.args.get("path") or ""
    _, full = core_local.resolve(container(), path)
    if not os.path.isfile(full):
        raise CoreError("invalid_input", "Only files can be downloaded.", status=400)
    # conditional: Range, If-Range and an ETag, so a download that stopped can carry on
    return send_file(
        full,
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=os.path.basename(full),
        conditional=True,
        max_age=0,
    )


@bp.post("/local/upload")
def local_upload():
    """Upload files into a folder of the server's files folder (path in the form field `path`)."""
    return _upload("local", "")


# ------------------------------------------------------------------ zero-knowledge vault blobs
@bp.get("/vault/<vid>")
def vault_get(vid):
    """Stream the raw encrypted .kdbx blob with ETag; 204 when the slot has no file yet."""
    _confirmed(renew=True)
    data, etag, filename = core_vault.get_blob(container(), vid)
    if data is None:
        return Response(b"", status=204, headers={"ETag": '"none"', "Cache-Control": "no-store"})
    headers = {
        **_attachment(filename),
        "ETag": '"%s"' % etag,
        "Cache-Control": "no-store",
        "Content-Length": str(len(data)),
    }
    return Response(data, mimetype="application/x-keepass2", headers=headers)


@bp.put("/vault/<vid>")
def vault_put(vid):
    """Save a raw encrypted .kdbx blob with If-None-Match (create) or If-Match (update)."""
    _confirmed(renew=True)
    data = request.get_data(cache=False, as_text=False)
    if len(data) > core_vault.MAX_VAULT_BYTES:
        raise CoreError("too_large", "Vault files cannot be larger than 16 MiB.", status=413)
    res = core_vault.put_blob(
        core_ctx(),
        vid,
        data,
        request.headers.get("If-Match", ""),
        request.headers.get("If-None-Match", ""),
    )
    return jsonify(ok=True, result=res)


@bp.get("/vault/<vid>/backups/<ts>")
def vault_backup_get(vid, ts):
    _confirmed(renew=True)
    data, filename = core_vault.get_backup(container(), vid, ts)
    headers = {**_attachment(filename), "Cache-Control": "no-store", "Content-Length": str(len(data))}
    return Response(data, mimetype="application/x-keepass2", headers=headers)


@bp.post("/vault/<vid>/restore/<ts>")
def vault_backup_restore(vid, ts):
    _confirmed(renew=True)
    res = core_vault.restore_backup(core_ctx(), vid, ts)
    return jsonify(ok=True, result=res)
