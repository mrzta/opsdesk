"""S3 storage: read operations for the interface (Flask-free).

Wraps the stores and helpers in opsdesk.core.backups with API-shaped views. Credentials are
stripped from every read result; only the existing `s3.key_create` write answers with a new key's
secret, once."""

from dataclasses import dataclass
from typing import Any

from opsdesk.container import Container
from opsdesk.core import backups as core_backups
from opsdesk.core.context import OpContext
from opsdesk.core.registry import operation


def _safe_conn(conn: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(conn.get("id") or ""),
        "name": str(conn.get("name") or conn.get("id") or ""),
        "endpoint": str(conn.get("endpoint") or ""),
        "demo": bool(conn.get("demo")),
        "has_credentials": bool(conn.get("access_key") and conn.get("secret_key")),
    }


def _safe_bucket(b: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": str(b.get("name") or ""),
        "created": str(b.get("created") or ""),
        "versioning": str(b.get("versioning") or ""),
        "rules": int(b.get("rules") or 0),
    }


def _safe_key(k: dict[str, Any]) -> dict[str, Any]:
    return {
        "access_key": str(k.get("access_key") or ""),
        "name": str(k.get("name") or ""),
        "description": str(k.get("description") or ""),
        "enabled": bool(k.get("enabled", True)),
    }


def _safe_listing(listing: Any) -> dict[str, Any] | None:
    if not isinstance(listing, dict):
        return None
    return {
        "folders": [str(f) for f in listing.get("folders") or []],
        "objects": [
            {
                "key": str(o.get("key") or ""),
                "size": int(o.get("size") or 0),
                "modified": str(o.get("modified") or ""),
            }
            for o in listing.get("objects") or []
        ],
        "next": str(listing.get("next") or ""),
    }


def _safe_rules(rules: Any) -> list[dict[str, Any]]:
    out = []
    for r in rules or []:
        if not isinstance(r, dict):
            continue
        out.append(
            {
                "id": str(r.get("id") or ""),
                "enabled": bool(r.get("enabled", True)),
                "prefix": str(r.get("prefix") or ""),
                "expire_days": int(r.get("expire_days") or 0),
                "noncurrent_days": int(r.get("noncurrent_days") or 0),
                "abort_days": int(r.get("abort_days") or 0),
            }
        )
    return out


@dataclass(frozen=True)
class S3ConnectionsInput:
    pass


@dataclass(frozen=True)
class S3ConnectionsResult:
    connections: list[dict[str, Any]]


@operation(
    "s3.connections",
    mode="read",
    summary="List saved S3 connections without their credentials.",
    input_type=S3ConnectionsInput,
    output_type=S3ConnectionsResult,
)
def s3_connections(ctx: OpContext, _inp: S3ConnectionsInput) -> S3ConnectionsResult:
    container = ctx.container
    conns = core_backups.ensure_s3_connections(container)
    rows = [
        {
            "id": cid,
            "name": str(c.get("name") or cid),
            "endpoint": str(c.get("endpoint") or ""),
            "demo": bool(c.get("demo")),
        }
        for cid, c in conns.items()
    ]
    rows.sort(key=lambda c: str(c["name"]))
    return S3ConnectionsResult(connections=rows)


@dataclass(frozen=True)
class S3ConnInput:
    cid: str


@dataclass(frozen=True)
class S3ConnResult:
    conn: dict[str, Any]
    buckets: list[dict[str, Any]]
    keys: list[dict[str, Any]]
    error: str
    keys_error: str


@operation(
    "s3.conn",
    mode="read",
    summary="Read one S3 connection's buckets and access keys (never the connection's secret key).",
    input_type=S3ConnInput,
    output_type=S3ConnResult,
)
def s3_conn(ctx: OpContext, inp: S3ConnInput) -> S3ConnResult:
    view = core_backups.s3_conn_view(ctx.container, inp.cid)
    return S3ConnResult(
        conn=_safe_conn(view.get("conn") or {}),
        buckets=[_safe_bucket(b) for b in view.get("buckets") or []],
        keys=[_safe_key(k) for k in view.get("keys") or []],
        error=str(view.get("error") or ""),
        keys_error=str(view.get("keys_error") or ""),
    )


@dataclass(frozen=True)
class S3BucketInput:
    cid: str
    bucket: str
    tab: str = "files"
    prefix: str = ""
    token: str = ""
    include_usage: bool = False


@dataclass(frozen=True)
class S3BucketResult:
    conn: dict[str, Any]
    bucket: str
    tab: str
    prefix: str
    error: str
    listing: dict[str, Any] | None
    crumbs: list[dict[str, str]]
    rules: list[dict[str, Any]]
    versioning: str
    usage: list[Any] | None


@operation(
    "s3.bucket",
    mode="read",
    summary="Read one S3 bucket's files, lifecycle rules or settings without any credentials.",
    input_type=S3BucketInput,
    output_type=S3BucketResult,
)
def s3_bucket(ctx: OpContext, inp: S3BucketInput) -> S3BucketResult:
    container: Container = ctx.container
    view = core_backups.s3_bucket_view(
        container,
        inp.cid,
        inp.bucket,
        tab=inp.tab or "files",
        prefix=inp.prefix or "",
        token=inp.token or None,
        include_usage=bool(inp.include_usage),
    )
    crumbs = [
        {"name": str(name), "prefix": str(pfx)}
        for name, pfx in view.get("crumbs") or []
        if isinstance(name, str)
    ]
    usage = view.get("usage")
    usage_list: list[Any] | None = None
    if isinstance(usage, (list, tuple)):
        usage_list = [
            int(usage[0]) if len(usage) > 0 else 0,
            int(usage[1]) if len(usage) > 1 else 0,
            bool(usage[2]) if len(usage) > 2 else True,
        ]
    return S3BucketResult(
        conn=_safe_conn(view.get("conn") or {}),
        bucket=str(view.get("bucket") or inp.bucket),
        tab=str(view.get("tab") or inp.tab or "files"),
        prefix=str(view.get("prefix") or inp.prefix or ""),
        error=str(view.get("error") or ""),
        listing=_safe_listing(view.get("listing")),
        crumbs=crumbs,
        rules=_safe_rules(view.get("rules")),
        versioning=str(view.get("versioning") or ""),
        usage=usage_list,
    )
