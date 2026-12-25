"""Cloudflare domains and public DNS records (Flask-free).

The root helper is the only code that reads keys or talks to Cloudflare. This module adds typed
operations, short in-memory caches and action logging; keys go to the helper on stdin and never
appear in a reply, a log line or an error.
"""

import json
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError

ZONES_TTL = 300.0
RECORDS_TTL = 60.0
_LOCK = threading.Lock()
_ZONES: dict[str, tuple[float, dict[str, Any]]] = {}
_RECORDS: dict[tuple[str, str], tuple[float, dict[str, Any]]] = {}

_STATUS = {
    "invalid_input": 400,
    "invalid_record": 400,
    "not_editable": 400,
    "key_missing": 400,
    "key_unreadable": 400,
    "not_found": 404,
    "changed": 409,
    "key_refused": 403,
    "rate_limited": 429,
    "refused": 502,
    "unreachable": 502,
    "reply_cut": 502,
    "page_limit": 502,
    "save_failed": 502,
    "outcome_unknown": 502,
    "helper_failed": 502,
}
READ_ERRORS = (
    "helper_failed",
    "invalid_input",
    "not_found",
    "key_refused",
    "rate_limited",
    "refused",
    "unreachable",
    "reply_cut",
    "page_limit",
)
WRITE_ERRORS = (
    "helper_failed",
    "invalid_input",
    "not_editable",
    "not_found",
    "changed",
    "key_refused",
    "rate_limited",
    "refused",
    "unreachable",
    "reply_cut",
    "page_limit",
    "save_failed",
    "outcome_unknown",
)


def _state_key(ctx: OpContext) -> str:
    return os.path.abspath(str(ctx.container.config.state))


def _call(
    ctx: OpContext,
    command: str,
    *args: str,
    input_bytes: bytes | None = None,
    timeout: int = 150,
) -> dict[str, Any]:
    try:
        raw = ctx.container.helper(command, *args, input=input_bytes or None, timeout=timeout)
        text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
        res = json.loads(text)
    except (HelperError, ValueError) as e:
        raise CoreError("helper_failed", "Cloudflare request failed: %s" % str(e)[:200], status=502) from e
    if not isinstance(res, dict):
        raise CoreError("helper_failed", "Unexpected reply from the helper.", status=502)
    if res.get("ok") is False:
        err: dict[str, Any] = _dict(res.get("error"))
        code = str(err.get("code") or "helper_failed")
        message = str(err.get("message") or "Cloudflare request failed.")
        extra = {k: v for k, v in err.items() if k not in ("code", "message")}
        status = _STATUS.get(code, 400)
        raise CoreError(code, message, status=status, **extra)
    return res


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _cached_zones(ctx: OpContext, fresh: bool) -> dict[str, Any]:
    state = _state_key(ctx)
    now = time.monotonic()
    if not fresh:
        with _LOCK:
            hit = _ZONES.get(state)
            if hit and now - hit[0] < ZONES_TTL:
                return hit[1]
    res = _call(ctx, "cf-zones")
    value = {
        "zones": list(res.get("zones") or []),
        "problems": list(res.get("problems") or []),
    }
    with _LOCK:
        _ZONES[state] = (now, value)
    return value


def _cached_records(ctx: OpContext, zone: str, fresh: bool) -> dict[str, Any]:
    state = _state_key(ctx)
    key = zone.strip().lower().rstrip(".")
    now = time.monotonic()
    if not fresh:
        with _LOCK:
            hit = _RECORDS.get((state, key))
            if hit and now - hit[0] < RECORDS_TTL:
                return hit[1]
    res = _call(ctx, "cf-records", "zone=" + zone)
    zone_info: dict[str, Any] = _dict(res.get("zone"))
    value: dict[str, Any] = {
        "zone": zone_info,
        "records": list(res.get("records") or []),
    }
    with _LOCK:
        _RECORDS[(state, key)] = (now, value)
    return value


def _clear_all_caches(ctx: OpContext) -> None:
    state = _state_key(ctx)
    with _LOCK:
        _ZONES.pop(state, None)
        for key in [k for k in _RECORDS if k[0] == state]:
            _RECORDS.pop(key, None)


def _clear_zone_cache(ctx: OpContext, zone_input: str, zone_info: Any) -> None:
    state = _state_key(ctx)
    names = {str(zone_input or "").strip().lower().rstrip(".")}
    if isinstance(zone_info, dict):
        for key in ("id", "name"):
            if zone_info.get(key):
                names.add(str(zone_info[key]).strip().lower().rstrip("."))
    with _LOCK:
        for rec_key in list(_RECORDS):
            if rec_key[0] == state and rec_key[1] in names:
                _RECORDS.pop(rec_key, None)


def _change_rows(changes: Any) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    if not isinstance(changes, (list, tuple)):
        return rows
    for item in changes:
        if not isinstance(item, dict):
            continue
        rec: dict[str, Any] = _dict(item.get("record"))
        before: dict[str, Any] = _dict(item.get("before"))
        rows.append(
            {
                "do": str(item.get("do") or ""),
                "type": str(rec.get("type") or before.get("type") or ""),
                "name": str(rec.get("name") or before.get("name") or ""),
                "id": str(item.get("id") or ""),
            }
        )
    return rows


# ---------------------------------------------------------------- inputs and outputs
@dataclass(frozen=True)
class CloudflareKeysInput:
    pass


@dataclass(frozen=True)
class CloudflareKeysResult:
    keys: list[dict[str, Any]]


@dataclass(frozen=True)
class CloudflareZonesInput:
    fresh: bool = False


@dataclass(frozen=True)
class CloudflareZonesResult:
    zones: list[dict[str, Any]]
    problems: list[dict[str, Any]]


@dataclass(frozen=True)
class CloudflareRecordsInput:
    zone: str
    fresh: bool = False


@dataclass(frozen=True)
class CloudflareRecordsResult:
    zone: dict[str, Any]
    records: list[dict[str, Any]]


@dataclass(frozen=True)
class CloudflareHistoryInput:
    zone: str


@dataclass(frozen=True)
class CloudflareHistoryResult:
    zone: dict[str, Any]
    history: list[dict[str, Any]]


@dataclass(frozen=True)
class CloudflareExportInput:
    zone: str


@dataclass(frozen=True)
class CloudflareExportResult:
    zone: dict[str, Any]
    text: str


@dataclass(frozen=True)
class CloudflareKeyAddInput:
    label: str
    token: str = field(default="", metadata={"secret": True})


@dataclass(frozen=True)
class CloudflareKeyRenameInput:
    id: str
    label: str


@dataclass(frozen=True)
class CloudflareKeyRemoveInput:
    id: str


@dataclass(frozen=True)
class CloudflareKeyResult:
    key: dict[str, Any]


@dataclass(frozen=True)
class CloudflareKeyRemovedResult:
    id: str
    removed: bool


@dataclass(frozen=True)
class CloudflareChangeInput:
    zone: str
    changes: list[dict[str, Any]]


@dataclass(frozen=True)
class CloudflareUndoInput:
    zone: str
    change: str


@dataclass(frozen=True)
class CloudflareChangeResult:
    id: str
    zone: dict[str, Any]
    status: str
    records: list[dict[str, Any]]
    changes: list[dict[str, Any]]


# ---------------------------------------------------------------- operations
@operation(
    "cloudflare.keys",
    mode="read",
    summary="List saved Cloudflare account keys and read-only certificate keys, without their values.",
    input_type=CloudflareKeysInput,
    output_type=CloudflareKeysResult,
    errors=READ_ERRORS,
)
def cloudflare_keys(ctx: OpContext, _inp: CloudflareKeysInput) -> CloudflareKeysResult:
    res = _call(ctx, "cf-keys")
    return CloudflareKeysResult(keys=list(res.get("keys") or []))


@operation(
    "cloudflare.zones",
    mode="read",
    summary="List reachable Cloudflare zones with edit permission, internal domains and key problems.",
    input_type=CloudflareZonesInput,
    output_type=CloudflareZonesResult,
    errors=READ_ERRORS,
)
def cloudflare_zones(ctx: OpContext, inp: CloudflareZonesInput) -> CloudflareZonesResult:
    res = _cached_zones(ctx, inp.fresh)
    return CloudflareZonesResult(zones=list(res.get("zones") or []), problems=list(res.get("problems") or []))


@operation(
    "cloudflare.records",
    mode="read",
    summary="List every public DNS record in one Cloudflare zone with warnings for important names.",
    input_type=CloudflareRecordsInput,
    output_type=CloudflareRecordsResult,
    errors=READ_ERRORS,
)
def cloudflare_records(ctx: OpContext, inp: CloudflareRecordsInput) -> CloudflareRecordsResult:
    res = _cached_records(ctx, inp.zone, inp.fresh)
    zone_info: dict[str, Any] = _dict(res.get("zone"))
    return CloudflareRecordsResult(zone=zone_info, records=list(res.get("records") or []))


@operation(
    "cloudflare.history",
    mode="read",
    summary="Read the last 20 changes made to one Cloudflare zone and whether each was undone.",
    input_type=CloudflareHistoryInput,
    output_type=CloudflareHistoryResult,
    errors=READ_ERRORS,
)
def cloudflare_history(ctx: OpContext, inp: CloudflareHistoryInput) -> CloudflareHistoryResult:
    res = _call(ctx, "cf-history", "zone=" + inp.zone)
    zone_info: dict[str, Any] = _dict(res.get("zone"))
    return CloudflareHistoryResult(zone=zone_info, history=list(res.get("history") or []))


@operation(
    "cloudflare.export",
    mode="read",
    summary="Export one Cloudflare zone as a BIND zone file text.",
    input_type=CloudflareExportInput,
    output_type=CloudflareExportResult,
    errors=READ_ERRORS,
)
def cloudflare_export(ctx: OpContext, inp: CloudflareExportInput) -> CloudflareExportResult:
    res = _call(ctx, "cf-export", "zone=" + inp.zone)
    zone_info: dict[str, Any] = _dict(res.get("zone"))
    return CloudflareExportResult(zone=zone_info, text=str(res.get("text") or ""))


@operation(
    "cloudflare.key_add",
    mode="write",
    summary="Test and save an account Cloudflare key that reaches at least one zone.",
    input_type=CloudflareKeyAddInput,
    output_type=CloudflareKeyResult,
    errors=WRITE_ERRORS,
)
def cloudflare_key_add(ctx: OpContext, inp: CloudflareKeyAddInput) -> CloudflareKeyResult:
    label = inp.label.strip()
    try:
        res = _call(
            ctx,
            "cf-key-add",
            "label=" + label,
            input_bytes=inp.token.strip().encode("utf-8"),
        )
    except CoreError as e:
        ctx.log_action(
            "cloudflare_key_add",
            result="error: %s" % e.message,
            domain="-",
            type="key",
            name=label or "-",
        )
        raise
    _clear_all_caches(ctx)
    key: dict[str, Any] = _dict(res.get("key"))
    ctx.log_action(
        "cloudflare_key_add",
        result="ok",
        domain="-",
        type="key",
        name=str(key.get("label") or label),
        key_id=str(key.get("id") or "-"),
    )
    return CloudflareKeyResult(key=key)


@operation(
    "cloudflare.key_rename",
    mode="write",
    summary="Rename a saved account Cloudflare key.",
    input_type=CloudflareKeyRenameInput,
    output_type=CloudflareKeyResult,
    errors=WRITE_ERRORS,
)
def cloudflare_key_rename(ctx: OpContext, inp: CloudflareKeyRenameInput) -> CloudflareKeyResult:
    try:
        res = _call(ctx, "cf-key-rename", "id=" + inp.id, "label=" + inp.label.strip())
    except CoreError as e:
        ctx.log_action(
            "cloudflare_key_rename",
            result="error: %s" % e.message,
            domain="-",
            type="key",
            name=inp.label.strip() or inp.id,
            key_id=inp.id,
        )
        raise
    _clear_all_caches(ctx)
    key: dict[str, Any] = _dict(res.get("key"))
    ctx.log_action(
        "cloudflare_key_rename",
        result="ok",
        domain="-",
        type="key",
        name=str(key.get("label") or inp.label.strip()),
        key_id=inp.id,
    )
    return CloudflareKeyResult(key=key)


@operation(
    "cloudflare.key_remove",
    mode="write",
    summary="Remove OpsDesk's saved copy of an account Cloudflare key.",
    input_type=CloudflareKeyRemoveInput,
    output_type=CloudflareKeyRemovedResult,
    errors=WRITE_ERRORS,
)
def cloudflare_key_remove(ctx: OpContext, inp: CloudflareKeyRemoveInput) -> CloudflareKeyRemovedResult:
    try:
        _call(ctx, "cf-key-remove", "id=" + inp.id)
    except CoreError as e:
        ctx.log_action(
            "cloudflare_key_remove",
            result="error: %s" % e.message,
            domain="-",
            type="key",
            name=inp.id,
            key_id=inp.id,
        )
        raise
    _clear_all_caches(ctx)
    ctx.log_action("cloudflare_key_remove", result="ok", domain="-", type="key", name=inp.id, key_id=inp.id)
    return CloudflareKeyRemovedResult(id=inp.id, removed=True)


def _log_change_rows(ctx: OpContext, action: str, zone: str, rows: list[dict[str, Any]], result: str) -> None:
    if not rows:
        ctx.log_action(action, result=result, domain=zone, type="-", name="-", what="-")
        return
    for row in rows:
        ctx.log_action(
            action,
            result=result,
            domain=zone,
            type=str(row.get("type") or "-"),
            name=str(row.get("name") or "-"),
            what=str(row.get("do") or "-"),
            record_id=str(row.get("id") or "-"),
        )


@operation(
    "cloudflare.change",
    mode="write",
    summary="Create, update or delete up to 100 DNS records in one all-or-nothing Cloudflare batch.",
    input_type=CloudflareChangeInput,
    output_type=CloudflareChangeResult,
    errors=WRITE_ERRORS,
)
def cloudflare_change(ctx: OpContext, inp: CloudflareChangeInput) -> CloudflareChangeResult:
    payload = json.dumps({"changes": inp.changes}).encode("utf-8")
    try:
        res = _call(ctx, "cf-change", "zone=" + inp.zone, input_bytes=payload)
    except CoreError as e:
        rows = _change_rows(inp.changes)
        for row in rows:
            row["type"] = row.get("type") or "-"
            row["name"] = row.get("name") or "-"
        _log_change_rows(ctx, "cloudflare_change", inp.zone, rows, "error: %s" % e.message)
        raise
    zone_info: dict[str, Any] = _dict(res.get("zone"))
    rows = [row for row in (res.get("changes") or []) if isinstance(row, dict)]
    _clear_zone_cache(ctx, inp.zone, zone_info)
    zone_name = str(zone_info.get("name") or inp.zone)
    _log_change_rows(ctx, "cloudflare_change", zone_name, rows, "ok")
    return CloudflareChangeResult(
        id=str(res.get("id") or ""),
        zone=zone_info,
        status=str(res.get("status") or "ok"),
        records=list(res.get("records") or []),
        changes=rows,
    )


@operation(
    "cloudflare.undo",
    mode="write",
    summary="Undo one earlier Cloudflare change, with the same changed-record check.",
    input_type=CloudflareUndoInput,
    output_type=CloudflareChangeResult,
    errors=WRITE_ERRORS,
)
def cloudflare_undo(ctx: OpContext, inp: CloudflareUndoInput) -> CloudflareChangeResult:
    try:
        res = _call(ctx, "cf-undo", "zone=" + inp.zone, "change=" + inp.change)
    except CoreError as e:
        ctx.log_action(
            "cloudflare_undo",
            result="error: %s" % e.message,
            domain=inp.zone,
            type="-",
            name=inp.change or "-",
            what="undo",
        )
        raise
    zone_info: dict[str, Any] = _dict(res.get("zone"))
    rows = [row for row in (res.get("changes") or []) if isinstance(row, dict)]
    _clear_zone_cache(ctx, inp.zone, zone_info)
    zone_name = str(zone_info.get("name") or inp.zone)
    _log_change_rows(ctx, "cloudflare_undo", zone_name, rows, "ok")
    return CloudflareChangeResult(
        id=str(res.get("id") or ""),
        zone=zone_info,
        status=str(res.get("status") or "ok"),
        records=list(res.get("records") or []),
        changes=rows,
    )
