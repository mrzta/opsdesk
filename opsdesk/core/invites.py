"""One-time client invite operations (Flask-free)."""

import logging
from dataclasses import dataclass

from opsdesk.core.clients import valid_name
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError
from opsdesk.logging_setup import degraded
from opsdesk.services import invites as invitemod

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class CreateInviteInput:
    name: str
    ttl: str = invitemod.DEFAULT_TTL


@dataclass(frozen=True)
class CreateInviteResult:
    name: str
    invite_id: str
    token: str
    ttl: str
    ttl_label: str
    created: int
    expires: int


@dataclass(frozen=True)
class RevokeInviteInput:
    name: str


@dataclass(frozen=True)
class RevokeInviteResult:
    name: str
    revoked: bool
    invite_id: str = ""


@dataclass(frozen=True)
class LookupInviteInput:
    token: str


@dataclass(frozen=True)
class LookupInviteResult:
    invite_id: str
    client: str
    state: str
    created: int
    expires: int


@dataclass(frozen=True)
class OpenInviteInput:
    token: str
    user_agent: str = ""


@dataclass(frozen=True)
class OpenInviteResult:
    invite_id: str
    client: str
    state: str
    granted: bool
    granted_at: int = 0


@dataclass(frozen=True)
class InviteConfigInput:
    token: str
    granted_at: int = 0
    log_as: str = ""


@dataclass(frozen=True)
class InviteConfigResult:
    invite_id: str
    client: str
    config: str


def _require_client_name(name: str) -> None:
    if not valid_name(name):
        raise CoreError("invalid_name", "Invalid client name.", status=404)


def _lookup_record(ctx: OpContext, token: str) -> dict:
    rec = ctx.container.invites.lookup(token)
    if rec is None:
        raise CoreError("not_found", "Invite link not found.", status=404)
    return rec


@operation(
    "invites.create",
    mode="write",
    summary="Create a one-time invite link for an existing VPN client.",
    input_type=CreateInviteInput,
    output_type=CreateInviteResult,
    errors=("invalid_name", "not_found", "helper_failed"),
)
def create_invite(ctx: OpContext, inp: CreateInviteInput) -> CreateInviteResult:
    _require_client_name(inp.name)
    if ctx.container.status.find_client(inp.name) is None:
        raise CoreError("not_found", "Client not found.", status=404)
    ttl = inp.ttl if inp.ttl in invitemod.TTLS else invitemod.DEFAULT_TTL
    created_by = ctx.actor if ctx.actor not in ("", "-") else "internal"
    rec, token = ctx.container.invites.create(inp.name, ttl, created_by)
    ctx.log_action("invite_create", inp.name, invite=rec["id"], ttl=ttl)
    return CreateInviteResult(
        name=inp.name,
        invite_id=str(rec["id"]),
        token=token,
        ttl=ttl,
        ttl_label=invitemod.TTL_LABELS[ttl],
        created=int(rec["created"]),
        expires=int(rec["expires"]),
    )


@operation(
    "invites.revoke",
    mode="write",
    summary="Revoke a VPN client's active invite link if one exists.",
    input_type=RevokeInviteInput,
    output_type=RevokeInviteResult,
    errors=("invalid_name",),
)
def revoke_invite(ctx: OpContext, inp: RevokeInviteInput) -> RevokeInviteResult:
    _require_client_name(inp.name)
    rec = ctx.container.invites.for_client(inp.name)
    if rec and ctx.container.invites.revoke(rec["id"]):
        ctx.log_action("invite_revoke", inp.name, invite=rec["id"])
        return RevokeInviteResult(name=inp.name, revoked=True, invite_id=str(rec["id"]))
    return RevokeInviteResult(name=inp.name, revoked=False)


@operation(
    "invites.lookup",
    mode="read",
    summary="Look up a public invite link's metadata and state without consuming it.",
    input_type=LookupInviteInput,
    output_type=LookupInviteResult,
    errors=("not_found",),
)
def lookup_invite(ctx: OpContext, inp: LookupInviteInput) -> LookupInviteResult:
    rec = _lookup_record(ctx, inp.token)
    now = int(ctx.container.clock.time())
    return LookupInviteResult(
        invite_id=str(rec["id"]),
        client=str(rec["client"]),
        state=invitemod.state(rec, now),
        created=int(rec.get("created") or 0),
        expires=int(rec.get("expires") or 0),
    )


@operation(
    "invites.open",
    mode="write",
    summary="Redeem an active one-time invite link, marking it used.",
    input_type=OpenInviteInput,
    output_type=OpenInviteResult,
    errors=("not_found",),
)
def open_invite(ctx: OpContext, inp: OpenInviteInput) -> OpenInviteResult:
    rec = _lookup_record(ctx, inp.token)
    now = int(ctx.container.clock.time())
    state = invitemod.state(rec, now)
    rec_id = str(rec["id"])
    if state != "active":
        return OpenInviteResult(
            invite_id=rec_id,
            client=str(rec["client"]),
            state=state,
            granted=False,
        )
    ip = "" if ctx.ip == "-" else ctx.ip
    marked = ctx.container.invites.mark_used(rec_id, ip, inp.user_agent)
    if not marked:
        latest = ctx.container.invites.get(rec_id) or {}
        return OpenInviteResult(
            invite_id=rec_id,
            client=str(latest.get("client") or ""),
            state="used",
            granted=False,
        )
    ctx.log_action("invite_open", marked["client"], invite=marked["id"])
    return OpenInviteResult(
        invite_id=str(marked["id"]),
        client=str(marked["client"]),
        state="used",
        granted=True,
        granted_at=now,
    )


@operation(
    "invites.get_config",
    mode="read",
    summary="Fetch a client's WireGuard config for a granted invite session.",
    input_type=InviteConfigInput,
    output_type=InviteConfigResult,
    errors=("not_found", "forbidden", "helper_failed"),
)
def get_invite_config(ctx: OpContext, inp: InviteConfigInput) -> InviteConfigResult:
    rec = _lookup_record(ctx, inp.token)
    now = int(ctx.container.clock.time())
    granted = bool(inp.granted_at) and 0 <= now - int(inp.granted_at) <= invitemod.GRANT_SECS
    if not granted or invitemod.state(rec, now) != "used":
        raise CoreError("forbidden", "Invite access has expired.", status=403)
    try:
        conf = str(ctx.container.helper("conf", rec["client"]))
    except HelperError as e:
        degraded(log, "invite config", e)
        raise CoreError("helper_failed", str(e), status=502) from e
    if "PrivateKey" not in conf:  # the device made its own key, so there is nothing to hand out
        raise CoreError("forbidden", "This invite no longer works.", status=403)
    if inp.log_as:
        ctx.log_action(inp.log_as, rec["client"], invite=rec["id"])
    return InviteConfigResult(invite_id=str(rec["id"]), client=str(rec["client"]), config=conf)
