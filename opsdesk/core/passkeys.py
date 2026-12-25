"""Passkeys: adding, removing and using them, and asking "is it still you?" (Flask-free).

The password (and two-factor code) always stays as a way in. A passkey is only accepted with
user verification, so it stands for both."""

import dataclasses
import unicodedata
from typing import Any

from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.core.security import (
    _check_password,
    _check_second_factor_if_on,
    passkey_party,
    passkeys_why,
)
from opsdesk.services.auth import MAX_PASSKEYS, wait_text
from opsdesk.services.passkeys import (
    ALGORITHMS,
    TIMEOUT_MS,
    PasskeyError,
    b64url,
    credential_id,
    verify_new,
    verify_use,
)

MAX_NAME = 40


def _descriptors(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"type": "public-key", "id": p["id"], "transports": p.get("transports") or []} for p in rows]


def _request_options(challenge: bytes, rp_id: str, allow: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "challenge": b64url(challenge),
        "rpId": rp_id,
        "timeout": TIMEOUT_MS,
        "userVerification": "required",
        "allowCredentials": allow,
    }


def _use(c: Container, purpose: str, key: str, credential: Any) -> None:
    """Accept one signature for one challenge, or PasskeyError."""
    # Taken first, so a challenge is spent whatever is wrong with the answer.
    challenge = c.passkey_challenges.take(purpose, key) if key else None
    party = passkey_party(c)
    if challenge is None or party is None:
        raise PasskeyError("The passkey request is out of date. Try again.")
    rp_id, origin = party

    def check(stored: dict[str, Any]) -> int:
        return verify_use(credential, challenge=challenge.value, rp_id=rp_id, origin=origin, stored=stored)

    if c.accounts.use_passkey(credential_id(credential), rp_id, check, c.clock.time()) is None:
        raise PasskeyError("That passkey is not known here.")


# ---------------------------------------------------------------- the sign-in page (not signed in)
def sign_in_at(c: Container) -> str:
    """The address the sign-in page offers a passkey at; empty when there is none to use."""
    party = passkey_party(c)
    return party[1] if party and c.accounts.passkeys(party[0]) else ""


def login_options(c: Container) -> tuple[str, dict[str, Any]] | None:
    """(challenge id, request options), or None when passkeys cannot be used to sign in."""
    party = passkey_party(c)
    if party is None or c.accounts.load() is None:
        return None
    if not c.accounts.passkeys(party[0]):
        return None
    key, challenge = c.passkey_challenges.new("login")
    return key, _request_options(challenge, party[0], [])


def sign_in(c: Container, key: str, credential: Any) -> None:
    _use(c, "login", key, credential)


# ---------------------------------------------------------------- asking again
def require_confirmed(ctx: OpContext, *, renew: bool = False) -> None:
    """Once there is a passkey, some downloads need this browser to have shown who is at it in
    the last 10 minutes. `renew` keeps the 10 minutes going."""
    c = ctx.container
    sessions = c.auth.sessions
    if not c.auth.enabled or sessions is None or not c.accounts.passkeys():
        return
    if not (sessions.renew_confirmed(ctx.sid) if renew else sessions.confirmed(ctx.sid)):
        raise CoreError("confirm_needed", "Confirm it is you first.", status=403)


def _party(ctx: OpContext) -> tuple[str, str]:
    party = passkey_party(ctx.container)
    if party is None or not ctx.sid or ctx.container.accounts.load() is None:
        raise CoreError("unavailable", passkeys_why(ctx.container) or "Sign in again first.", status=400)
    return party


# ---------------------------------------------------------------- operations
@dataclasses.dataclass(frozen=True)
class PasskeyBeginInput:
    password: str
    code: str = ""


@dataclasses.dataclass(frozen=True)
class PasskeyOptionsResult:
    publicKey: dict[str, Any] | None


@operation(
    "security.passkey_begin",
    mode="write",
    summary="Start adding a passkey after checking the password (and two-factor code).",
    input_type=PasskeyBeginInput,
    output_type=PasskeyOptionsResult,
    errors=("unavailable", "limit_reached", "rate_limited", "invalid_password", "invalid_code"),
)
def passkey_begin(ctx: OpContext, inp: PasskeyBeginInput) -> PasskeyOptionsResult:
    c = ctx.container
    rp_id, _origin = _party(ctx)
    rows = c.accounts.passkeys(rp_id)
    if len(rows) >= MAX_PASSKEYS:  # before the code: a recovery code works once
        raise CoreError("limit_reached", "At most %d passkeys. Remove one first." % MAX_PASSKEYS, status=400)
    _check_password(ctx, inp.password)
    _check_second_factor_if_on(ctx, inp.code)
    user = (c.accounts.load() or {}).get("user", "admin")
    _, challenge = c.passkey_challenges.new("add", ctx.sid, {"rp": rp_id})
    return PasskeyOptionsResult(
        publicKey={
            "rp": {"id": rp_id, "name": "OpsDesk VPN (%s)" % (c.config.server_name or "server")},
            "user": {"id": b64url(c.accounts.passkey_user()), "name": user, "displayName": user},
            "challenge": b64url(challenge),
            "pubKeyCredParams": [{"type": "public-key", "alg": a} for a in ALGORITHMS],
            "timeout": TIMEOUT_MS,
            "attestation": "none",
            "authenticatorSelection": {
                "residentKey": "required",
                "requireResidentKey": True,
                "userVerification": "required",
            },
            "excludeCredentials": _descriptors(rows),
        }
    )


@dataclasses.dataclass(frozen=True)
class PasskeyAddInput:
    name: str
    credential: dict[str, Any]


@dataclasses.dataclass(frozen=True)
class PasskeyAddResult:
    id: str


@operation(
    "security.passkey_add",
    mode="write",
    summary="Save the passkey this browser made after security.passkey_begin.",
    input_type=PasskeyAddInput,
    output_type=PasskeyAddResult,
    errors=("unavailable", "invalid_input", "passkey_failed"),
)
def passkey_add(ctx: OpContext, inp: PasskeyAddInput) -> PasskeyAddResult:
    c = ctx.container
    rp_id, origin = _party(ctx)
    name = inp.name.strip()
    if not 0 < len(name) <= MAX_NAME or any(unicodedata.category(ch).startswith("C") for ch in name):
        raise CoreError("invalid_input", "Give it a name of 1 to %d characters." % MAX_NAME, status=400)
    challenge = c.passkey_challenges.take("add", ctx.sid)
    try:
        if challenge is None or challenge.data.get("rp") != rp_id:
            raise PasskeyError("The passkey request is out of date. Try again.")
        entry = verify_new(inp.credential, challenge=challenge.value, rp_id=rp_id, origin=origin)
        now = int(c.clock.time())
        c.accounts.add_passkey({**entry, "rp": rp_id, "name": name, "created": now, "last_used": 0})
    except (PasskeyError, ValueError) as e:
        ctx.log_action("passkey_add", result="failed", why=str(e))
        raise CoreError("passkey_failed", str(e), status=400) from e
    ctx.log_action("passkey_add", name=name)
    return PasskeyAddResult(id=entry["id"])


@dataclasses.dataclass(frozen=True)
class PasskeyRemoveInput:
    id: str
    password: str
    code: str = ""


@dataclasses.dataclass(frozen=True)
class PasskeyRemoveResult:
    pass


@operation(
    "security.passkey_remove",
    mode="write",
    summary="Remove a passkey after checking the password, and sign out every other browser.",
    input_type=PasskeyRemoveInput,
    output_type=PasskeyRemoveResult,
    errors=("rate_limited", "invalid_password", "invalid_code", "not_found"),
)
def passkey_remove(ctx: OpContext, inp: PasskeyRemoveInput) -> PasskeyRemoveResult:
    c = ctx.container
    _check_password(ctx, inp.password)
    _check_second_factor_if_on(ctx, inp.code)
    gone = c.accounts.remove_passkey(inp.id)
    if gone is None:
        raise CoreError("not_found", "That passkey was not found.", status=404)
    if c.auth.sessions is not None:
        c.auth.sessions.end_others(ctx.sid)
    ctx.log_action("passkey_remove", name=str(gone.get("name") or ""))
    return PasskeyRemoveResult()


@dataclasses.dataclass(frozen=True)
class ConfirmBeginInput:
    pass


@operation(
    "security.confirm_begin",
    mode="write",
    summary="Start confirming it is you with a passkey; no options when there is none here.",
    input_type=ConfirmBeginInput,
    output_type=PasskeyOptionsResult,
    errors=("unavailable",),
)
def confirm_begin(ctx: OpContext, _inp: ConfirmBeginInput) -> PasskeyOptionsResult:
    c = ctx.container
    if not ctx.sid:
        raise CoreError("unavailable", "Sign in again first.", status=400)
    party = passkey_party(c)
    rows = c.accounts.passkeys(party[0]) if party else []
    if not party or not rows:
        return PasskeyOptionsResult(publicKey=None)
    _, challenge = c.passkey_challenges.new("confirm", ctx.sid)
    return PasskeyOptionsResult(publicKey=_request_options(challenge, party[0], _descriptors(rows)))


@dataclasses.dataclass(frozen=True)
class ConfirmInput:
    credential: dict[str, Any] | None = None
    password: str = ""


@dataclasses.dataclass(frozen=True)
class ConfirmResult:
    pass


@operation(
    "security.confirm",
    mode="write",
    summary="Confirm it is you (passkey or password), for this browser and the next 10 minutes.",
    input_type=ConfirmInput,
    output_type=ConfirmResult,
    errors=("unavailable", "rate_limited", "invalid_password", "passkey_failed"),
)
def confirm(ctx: OpContext, inp: ConfirmInput) -> ConfirmResult:
    c = ctx.container
    if c.auth.sessions is None or not ctx.sid:
        raise CoreError("unavailable", "Sign in again first.", status=400)
    if inp.credential is None:
        _check_password(ctx, inp.password)
    else:
        key = "passkey:" + (ctx.ip or "-")
        wait = c.limiter.retry_after(key)
        if wait:
            raise CoreError(
                "rate_limited", "Too many attempts. Try again in %s." % wait_text(wait), status=429
            )
        try:
            _use(c, "confirm", ctx.sid, inp.credential)
        except PasskeyError as e:
            c.limiter.record_fail(key)
            ctx.log_action("passkey_confirm", result="failed", why=str(e))
            raise CoreError(
                "passkey_failed", "That passkey did not work. Try again or use your password.", status=403
            ) from e
        c.limiter.reset(key)
    c.auth.sessions.confirm(ctx.sid)
    return ConfirmResult()
