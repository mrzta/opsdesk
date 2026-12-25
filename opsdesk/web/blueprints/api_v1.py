"""/api/v1: the core operations over HTTP, for the interface (/app) and the Windows app.

Behind the same login gate and CSRF check as every other route (send the token from
/api/v1/session as X-CSRF-Token on every POST). One URL per operation:

    GET  /api/v1                   version and every exposed operation (docs/CORE.md as JSON)
    GET  /api/v1/session           who is signed in, the CSRF token, the app version
    GET  /api/v1/ops/<op_id>?a=b   a read operation; query values are strings ("true"/"false",
                                   numbers and repeated keys are converted by the input's types)
    POST /api/v1/ops/<op_id>       any operation; the input is a JSON object

Answers are {"ok": true, "result": ...} or {"ok": false, "error": {"code", "message"}} with
the operation's HTTP status. Operations whose input normally comes from the request itself
(a device's address, a browser's user agent) or whose output is a file are not exposed."""

import logging
import types
import typing
import urllib.parse
from dataclasses import MISSING, fields
from typing import Any

from flask import Blueprint, Response, jsonify, request, session, stream_with_context

from opsdesk.core import CoreError, registry
from opsdesk.core import backup_plans as core_backup_plans
from opsdesk.core.serialize import serialize
from opsdesk.core.server import vpn_ready
from opsdesk.logging_setup import warn_once
from opsdesk.web.ctx import container, core_ctx
from opsdesk.web.security import csrf_token

log = logging.getLogger(__name__)

bp = Blueprint("api_v1", __name__)

VERSION = 1
# Input fields the web layer fills in from the request: a client must not choose them.
TRANSPORT_FIELDS = frozenset({"remote_addr", "user_agent", "enrol_base"})
# Inputs only tests and the web layer set (a fake S3 client, for example): refused from clients.
INTERNAL_FIELDS = frozenset({"client_factory"})
# Operations that answer with a file rather than data.
FILE_OUTPUTS = frozenset({"backups.create"})


def exposed(spec: registry.OperationSpec) -> bool:
    if spec.id in FILE_OUTPUTS:
        return False
    return not any(f.name in TRANSPORT_FIELDS for f in fields(spec.input_type))


def _fail(code: str, message: str, status: int, extra: dict[str, Any] | None = None):
    error = {"code": code, "message": message}
    if extra:
        error.update(extra)
    return jsonify(ok=False, error=error), status


class InputError(ValueError):
    pass


def _coerce(name: str, tp: Any, value: Any, from_query: bool) -> Any:
    """Check (and for query strings, convert) one input value against its declared type."""
    origin = typing.get_origin(tp)
    args = typing.get_args(tp)
    if tp is Any:
        return value
    if origin in (typing.Union, types.UnionType):
        if value is None and type(None) in args:
            return None
        for a in args:
            if a is type(None):
                continue
            try:
                return _coerce(name, a, value, from_query)
            except InputError:
                continue
        raise InputError("%s has the wrong type" % name)
    if origin is typing.Literal:
        if value in args:
            return value
        raise InputError("%s must be one of %s" % (name, ", ".join(map(str, args))))
    if tp is bool:
        if from_query and isinstance(value, str) and value.lower() in ("true", "false", "1", "0"):
            return value.lower() in ("true", "1")
        if isinstance(value, bool):
            return value
        raise InputError("%s must be true or false" % name)
    if tp is int:
        if from_query and isinstance(value, str):
            try:
                return int(value)
            except ValueError as e:
                raise InputError("%s must be a whole number" % name) from e
        if isinstance(value, int) and not isinstance(value, bool):
            return value
        raise InputError("%s must be a whole number" % name)
    if tp is float:
        if from_query and isinstance(value, str):
            try:
                return float(value)
            except ValueError as e:
                raise InputError("%s must be a number" % name) from e
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
        raise InputError("%s must be a number" % name)
    if tp is str:
        if isinstance(value, str):
            return value
        raise InputError("%s must be text" % name)
    if origin in (list, tuple) or tp in (list, tuple):
        if from_query and isinstance(value, str):
            value = [value]
        if not isinstance(value, list):
            raise InputError("%s must be a list" % name)
        inner = args[0] if args else Any
        items = [_coerce(name, inner, v, from_query) for v in value]
        return tuple(items) if (origin is tuple or tp is tuple) else items
    if origin is dict or tp is dict:
        if isinstance(value, dict):
            return value
        raise InputError("%s must be an object" % name)
    return value


def build_input(spec: registry.OperationSpec, data: dict[str, Any], from_query: bool = False) -> Any:
    try:
        hints = typing.get_type_hints(spec.input_type)
    except Exception as e:  # noqa: BLE001 - unresolvable annotation: check against the raw field types
        warn_once(
            log,
            ("type-hints", spec.id),
            "input types of %s unresolvable: %s: %s",
            spec.id,
            type(e).__name__,
            e,
        )
        hints = {}
    known = {f.name for f in fields(spec.input_type)}
    unknown = sorted(set(data) - (known - INTERNAL_FIELDS))
    if unknown:
        raise InputError("unknown input: %s" % ", ".join(unknown))
    kwargs: dict[str, Any] = {}
    for f in fields(spec.input_type):
        if f.name not in data:
            if f.default is MISSING and f.default_factory is MISSING:
                raise InputError("%s is required" % f.name)
            continue
        kwargs[f.name] = _coerce(f.name, hints.get(f.name, f.type), data[f.name], from_query)
    return spec.input_type(**kwargs)


def _run(op_id: str, data: dict[str, Any], from_query: bool):
    try:
        spec = registry.get(op_id)
    except KeyError:
        return _fail("not_found", "No such operation.", 404)
    if not exposed(spec):
        return _fail("not_found", "No such operation.", 404)
    if request.method in ("GET", "HEAD") and spec.mode != "read":
        return _fail("method_not_allowed", "This operation changes something: use POST.", 405)
    try:
        inp = build_input(spec, data, from_query)
    except InputError as e:
        return _fail("invalid_input", str(e), 400)
    try:
        res = registry.execute(op_id, core_ctx(), inp)
    except CoreError as e:
        return _fail(e.code, e.message, e.status, e.extra)
    return jsonify(ok=True, result=serialize(res))


@bp.get("/api/v1")
def index():
    ops = [registry.describe(s) for s in registry.list_ops() if exposed(s)]
    return jsonify(ok=True, result={"version": VERSION, "operations": ops})


@bp.get("/api/v1/session")
def session_info():
    c = container()
    return jsonify(
        ok=True,
        result={
            "user": session.get("user") or ("" if c.config.auth == "password" else "internal"),
            "csrf": csrf_token(),
            "app_version": c.config.version,
            "api_version": VERSION,
            "vpn_ready": vpn_ready(c),
        },
    )


@bp.get("/api/v1/ops/<op_id>")
def run_read(op_id):
    data: dict[str, Any] = {}
    for key in request.args:
        vals = request.args.getlist(key)
        data[key] = vals if len(vals) > 1 else vals[0]
    return _run(op_id, data, from_query=True)


@bp.post("/api/v1/ops/<op_id>")
def run_any(op_id):
    data = request.get_json(silent=True)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        return _fail("invalid_input", "The body must be a JSON object.", 400)
    return _run(op_id, data, from_query=False)


@bp.get("/api/v1/files/backup-plans/<plan_id>/<copy_id>")
def backup_file(plan_id, copy_id):
    try:
        stream, filename = core_backup_plans.stream_backup_file(core_ctx(), plan_id, copy_id)
    except CoreError as e:
        return _fail(e.code, e.message, e.status, e.extra)

    def chunks():
        try:
            if hasattr(stream, "read"):
                while True:
                    block = stream.read(65536)
                    if not block:
                        break
                    yield block
            elif isinstance(stream, (bytes, bytearray)):
                yield bytes(stream)
            else:
                yield from stream
        finally:
            close = getattr(stream, "close", None)
            if callable(close):
                close()

    headers = {
        "Content-Disposition": "attachment; filename*=UTF-8''%s" % urllib.parse.quote(filename),
        "Cache-Control": "no-store",
    }
    return Response(stream_with_context(chunks()), mimetype="application/octet-stream", headers=headers)
