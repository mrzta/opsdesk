"""Sign-in security: two-factor (TOTP) enrolment, signed-in browsers and recent sign-in activity
(Flask-free).

Secrets only leave the server once, in the POST result that creates them: the setup key and its
QR code from `security.start_2fa`, and the recovery codes from `security.confirm_2fa` or
`security.new_recovery_codes`. Reads never carry a TOTP secret or a recovery code."""

import base64
import dataclasses
import logging
import re
import subprocess
from typing import Any

from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.insights import effective_canonical
from opsdesk.core.registry import operation
from opsdesk.formatting import guard, plural
from opsdesk.logging_setup import degraded
from opsdesk.services.auth import MIN_PASSWORD, totp_uri, wait_text
from opsdesk.services.passkeys import relying_party

log = logging.getLogger(__name__)


def describe_agent(ua):
    """'Firefox on Linux' from a user-agent string: enough to recognise a browser, nothing more."""
    ua = ua or ""
    browser = next(
        (
            name
            for pat, name in (
                (r"Edg/", "Edge"),
                (r"OPR/|Opera", "Opera"),
                (r"Firefox/|FxiOS/", "Firefox"),
                (r"Chrome/|CriOS/", "Chrome"),
                (r"Safari/", "Safari"),
                (r"curl/", "curl"),
            )
            if re.search(pat, ua)
        ),
        "Unknown browser",
    )  # fmt: skip
    system = next(
        (
            name
            for pat, name in (
                (r"Android", "Android"),
                (r"iPhone|iPad|iOS", "iOS"),
                (r"Windows", "Windows"),
                (r"Mac OS X|Macintosh", "macOS"),
                (r"CrOS", "ChromeOS"),
                (r"Linux", "Linux"),
            )
            if re.search(pat, ua)
        ),
        "",
    )  # fmt: skip
    return "%s on %s" % (browser, system) if system else browser


def security_state(container: Container) -> dict[str, Any]:
    """The Security part's state for the Settings index and the live `settings` record."""
    enabled = guard(log, "security summary: two-factor state", container.accounts.totp_enabled, False)
    recovery = guard(log, "security summary: recovery codes", container.accounts.recovery_left, 0)
    sessions_store = container.auth.sessions
    sessions = guard(
        log,
        "security summary: signed-in browsers",
        lambda: len(sessions_store.listing()) if sessions_store is not None else 0,
        0,
    )
    if enabled:
        return {
            "key": "security",
            "label": "Two-factor on",
            "tone": "ok",
            "since": 0,
            "detail": "%s left · %s"
            % (plural(int(recovery or 0), "recovery code"), plural(sessions, "browser")),
        }
    return {
        "key": "security",
        "label": "Two-factor off",
        "tone": "warn",
        "since": 0,
        "detail": "Add a second step when signing in · %s" % plural(sessions, "signed-in browser"),
    }


def _qr_data_uri(container, text):
    """data: URI for an <img src> (CSP allows img-src data:); "" when no code was made."""
    try:
        r = subprocess.run(
            [container.config.qrencode, "-t", "SVG", "-l", "L", "-m", "2", "-o", "-"],
            input=str(text).encode(),
            capture_output=True,
            timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        degraded(log, "qrencode", e)
        return ""
    if r.returncode != 0:
        degraded(
            log,
            "qrencode (exit %d)" % r.returncode,
            RuntimeError((r.stderr or b"").decode("utf-8", "replace")[-200:]),
        )
        return ""
    svg = r.stdout
    return "data:image/svg+xml;base64," + base64.b64encode(svg).decode() if svg else ""


def _check_password(ctx: OpContext, password: str) -> None:
    """Re-check the admin password for a sensitive change, counted against the login limiter."""
    c = ctx.container
    key = "pw:" + (ctx.ip or "-")
    wait = c.limiter.retry_after(key)
    if wait:
        raise CoreError("rate_limited", "Too many attempts. Try again in %s." % wait_text(wait), status=429)
    admin = c.accounts.load()
    if not admin or not c.auth.check_credentials(admin, admin["user"], password or ""):
        c.limiter.record_fail(key)
        ctx.log_action("password_check", result="failed")
        raise CoreError("invalid_password", "That password is not right.", status=403)
    c.limiter.reset(key)


def passkey_party(container: Container) -> tuple[str, str] | None:
    """(rp id, origin) passkeys work at, or None: password sign-in and a canonical https name."""
    if not container.auth.enabled:
        return None
    return relying_party(guard(log, "canonical address", lambda: effective_canonical(container), ""))


def passkeys_why(container: Container) -> str:
    """Empty when passkeys can be added here, else why not."""
    if not container.auth.enabled:
        return "Passkeys need password sign-in, which is off on this server."
    if passkey_party(container) is None:
        return "Passkeys need this server to have an https address with a name, not just an IP."
    return ""


# ---------------------------------------------------------------- reads
@dataclasses.dataclass(frozen=True)
class SecurityViewInput:
    pass


@dataclasses.dataclass(frozen=True)
class SecurityViewResult:
    totp_enabled: bool
    recovery_left: int
    setup_pending: bool
    sessions: list[dict[str, Any]]
    passkeys: list[dict[str, Any]]
    passkeys_why: str
    passkeys_at: str  # the one address they work at


@operation(
    "security.view",
    mode="read",
    summary="Read two-factor state and signed-in browsers (never secrets).",
    input_type=SecurityViewInput,
    output_type=SecurityViewResult,
)
def security_view(ctx: OpContext, _inp: SecurityViewInput) -> SecurityViewResult:
    c = ctx.container
    enabled = guard(log, "two-factor state", c.accounts.totp_enabled, False)
    recovery_left = guard(log, "recovery code count", c.accounts.recovery_left, 0)
    pending = guard(
        log, "pending two-factor setup", lambda: bool(c.accounts.pending_totp(c.clock.time())), False
    )
    store = c.auth.sessions
    sessions = guard(log, "signed-in browsers", lambda: store.listing(ctx.sid or None), []) if store else []
    rows = []
    for s in sessions:
        rows.append(
            {
                "browser": describe_agent(s.get("agent", "")),
                "agent": str(s.get("agent") or ""),
                "ip": str(s.get("ip") or "-"),
                "created": int(s.get("created") or 0),
                "seen": int(s.get("seen") or 0),
                "current": bool(s.get("current")),
            }
        )
    party = passkey_party(c)
    # With no address to use them at, what is saved is still listed, so it can be removed.
    saved = guard(log, "passkeys", lambda: c.accounts.passkeys(party[0] if party else None), [])
    return SecurityViewResult(
        passkeys=[
            {
                "id": str(p["id"]),
                "name": str(p.get("name") or ""),
                "created": int(p.get("created") or 0),
                "last_used": int(p.get("last_used") or 0),
            }
            for p in saved
        ],
        passkeys_why=passkeys_why(c),
        passkeys_at=party[1] if party else "",
        totp_enabled=bool(enabled),
        recovery_left=int(recovery_left or 0),
        setup_pending=bool(pending),
        sessions=rows,
    )


# ---------------------------------------------------------------- writes
@dataclasses.dataclass(frozen=True)
class Start2faInput:
    password: str


@dataclasses.dataclass(frozen=True)
class Start2faResult:
    key: str
    qr: str


@operation(
    "security.start_2fa",
    mode="write",
    summary="Start two-factor enrolment and return the setup key and QR code once.",
    input_type=Start2faInput,
    output_type=Start2faResult,
    errors=("rate_limited", "invalid_password", "already_enabled"),
)
def start_2fa(ctx: OpContext, inp: Start2faInput) -> Start2faResult:
    c = ctx.container
    if c.accounts.totp_enabled():
        raise CoreError("already_enabled", "Two-factor sign-in is already on.", status=400)
    _check_password(ctx, inp.password)
    try:
        secret = c.accounts.begin_totp(c.clock.time())
    except ValueError as e:
        raise CoreError("already_enabled", "Two-factor sign-in is already on.", status=400) from e
    admin = c.accounts.load() or {}
    uri = totp_uri(
        secret, admin.get("user", "admin"), "OpsDesk VPN (%s)" % (c.config.server_name or "server")
    )
    ctx.log_action("2fa_setup_started")
    return Start2faResult(
        key=" ".join(secret[i : i + 4] for i in range(0, len(secret), 4)),
        qr=_qr_data_uri(c, uri),
    )


@dataclasses.dataclass(frozen=True)
class Confirm2faInput:
    code: str


@dataclasses.dataclass(frozen=True)
class Confirm2faResult:
    codes: list[str]


@operation(
    "security.confirm_2fa",
    mode="write",
    summary="Confirm two-factor enrolment with a code and return the recovery codes once.",
    input_type=Confirm2faInput,
    output_type=Confirm2faResult,
    errors=("rate_limited", "invalid_code"),
)
def confirm_2fa(ctx: OpContext, inp: Confirm2faInput) -> Confirm2faResult:
    c = ctx.container
    key = "2fa-setup:" + (ctx.ip or "-")
    wait = c.limiter.retry_after(key)
    if wait:
        raise CoreError("rate_limited", "Too many attempts. Try again in %s." % wait_text(wait), status=429)
    codes = c.accounts.confirm_totp(inp.code or "", c.clock.time())
    if codes is None:
        c.limiter.record_fail(key)
        ctx.log_action("2fa_enable", result="failed")
        raise CoreError(
            "invalid_code",
            "That code is not right. Check the clock on your phone and try the next one.",
            status=400,
        )
    c.limiter.reset(key)
    ctx.log_action("2fa_enable")
    return Confirm2faResult(codes=list(codes))


@dataclasses.dataclass(frozen=True)
class Cancel2faInput:
    pass


@dataclasses.dataclass(frozen=True)
class Cancel2faResult:
    cancelled: bool


@operation(
    "security.cancel_2fa",
    mode="write",
    summary="Cancel an unconfirmed two-factor setup and drop its setup key.",
    input_type=Cancel2faInput,
    output_type=Cancel2faResult,
    errors=("already_enabled",),
)
def cancel_2fa(ctx: OpContext, _inp: Cancel2faInput) -> Cancel2faResult:
    c = ctx.container
    had = c.accounts.cancel_pending_totp()
    if had is None:
        raise CoreError("already_enabled", "Two-factor sign-in is already on.", status=400)
    return Cancel2faResult(cancelled=had)


@dataclasses.dataclass(frozen=True)
class RecoveryCodesInput:
    password: str
    code: str = ""


@dataclasses.dataclass(frozen=True)
class RecoveryCodesResult:
    codes: list[str]


@operation(
    "security.new_recovery_codes",
    mode="write",
    summary="Replace the recovery codes after password and two-factor code, returning them once.",
    input_type=RecoveryCodesInput,
    output_type=RecoveryCodesResult,
    errors=("not_enabled", "rate_limited", "invalid_password", "invalid_code"),
)
def new_recovery_codes(ctx: OpContext, inp: RecoveryCodesInput) -> RecoveryCodesResult:
    c = ctx.container
    if not c.accounts.totp_enabled():
        raise CoreError("not_enabled", "Two-factor sign-in is off.", status=400)
    _check_password(ctx, inp.password)
    _check_second_factor_if_on(ctx, inp.code)
    codes = c.accounts.regenerate_recovery()
    if codes is None:
        raise CoreError("not_enabled", "Two-factor sign-in is off.", status=400)
    ctx.log_action("2fa_recovery_codes")
    return RecoveryCodesResult(codes=list(codes))


@dataclasses.dataclass(frozen=True)
class Disable2faInput:
    password: str
    code: str = ""


@dataclasses.dataclass(frozen=True)
class Disable2faResult:
    was_enabled: bool


@operation(
    "security.disable_2fa",
    mode="write",
    summary="Turn off two-factor sign-in after checking the password and a two-factor code.",
    input_type=Disable2faInput,
    output_type=Disable2faResult,
    errors=("rate_limited", "invalid_password", "invalid_code"),
)
def disable_2fa(ctx: OpContext, inp: Disable2faInput) -> Disable2faResult:
    c = ctx.container
    _check_password(ctx, inp.password)
    _check_second_factor_if_on(ctx, inp.code)
    had = c.accounts.disable_totp()
    ctx.log_action("2fa_disable")
    return Disable2faResult(was_enabled=bool(had))


@dataclasses.dataclass(frozen=True)
class EndSessionsInput:
    pass


@dataclasses.dataclass(frozen=True)
class EndSessionsResult:
    count: int


@operation(
    "security.end_all_sessions",
    mode="write",
    summary="Sign out every browser, including this one.",
    input_type=EndSessionsInput,
    output_type=EndSessionsResult,
    errors=("sessions_unavailable",),
)
def end_all_sessions(ctx: OpContext, _inp: EndSessionsInput) -> EndSessionsResult:
    c = ctx.container
    if c.auth.sessions is None:
        raise CoreError("sessions_unavailable", "Session management is not available.", status=400)
    n = c.auth.sessions.end_all()
    ctx.log_action("sessions_end_all", count=n)
    return EndSessionsResult(count=int(n))


def _check_second_factor_if_on(ctx: OpContext, code: str) -> None:
    """When two-factor sign-in is enabled, require a valid TOTP or recovery code."""
    c = ctx.container
    if not c.accounts.totp_enabled():
        return
    key = "2fa:" + (ctx.ip or "-")
    wait = max(c.limiter.retry_after(key), c.auth.limiter_2fa.retry_after("account"))
    if wait:
        raise CoreError("rate_limited", "Too many attempts. Try again in %s." % wait_text(wait), status=429)
    how = c.accounts.check_second_factor(code or "", c.clock.time())
    if how is None:
        c.limiter.record_fail(key)
        c.auth.limiter_2fa.record_fail("account")
        ctx.log_action("2fa_check", result="failed")
        raise CoreError("invalid_code", "That two-factor code is not right.", status=403)
    c.limiter.reset(key)
    c.auth.limiter_2fa.reset("account")


@dataclasses.dataclass(frozen=True)
class AppTokensListInput:
    pass


@dataclasses.dataclass(frozen=True)
class AppTokensListResult:
    tokens: list[dict[str, Any]]
    totp_enabled: bool
    max_tokens: int


@operation(
    "app_tokens.list",
    mode="read",
    summary="List connected app tokens (metadata only, never hashes or tokens).",
    input_type=AppTokensListInput,
    output_type=AppTokensListResult,
)
def app_tokens_list(ctx: OpContext, _inp: AppTokensListInput) -> AppTokensListResult:
    from opsdesk.services.app_tokens import MAX_TOKENS

    c = ctx.container
    return AppTokensListResult(
        tokens=c.app_tokens.listing(),
        totp_enabled=bool(guard(log, "two-factor state", c.accounts.totp_enabled, False)),
        max_tokens=MAX_TOKENS,
    )


@dataclasses.dataclass(frozen=True)
class AppTokenCreateInput:
    name: str
    password: str
    expires_days: int = 90
    code: str = ""
    scope: str = "look"
    device: str = ""


@dataclasses.dataclass(frozen=True)
class AppTokenCreateResult:
    token: str
    app: dict[str, Any]


@operation(
    "app_tokens.create",
    mode="write",
    summary="Create a read-only connected app token after password (and 2FA) check, returning it once.",
    input_type=AppTokenCreateInput,
    output_type=AppTokenCreateResult,
    errors=("invalid_input", "rate_limited", "invalid_password", "invalid_code", "limit_reached"),
)
def app_tokens_create(ctx: OpContext, inp: AppTokenCreateInput) -> AppTokenCreateResult:
    c = ctx.container
    scope = str(inp.scope or "look").strip().lower()
    device = str(inp.device or "").strip()
    try:  # before the code: a recovery code works once, and must not be spent on a typing mistake
        c.app_tokens.check(inp.name, int(inp.expires_days), scope, device)
    except ValueError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    if scope != "look":
        try:
            found = c.status.find_client(device)
        except Exception as e:  # noqa: BLE001 - a status read failure is a clear invalid input
            raise CoreError("invalid_input", "Could not verify that device.", status=400) from e
        if not found:
            raise CoreError("invalid_input", "That device does not exist.", status=400)
    if scope == "manage" and not c.accounts.totp_enabled():
        raise CoreError(
            "invalid_input",
            "Turn on two-factor sign-in before creating a manage token.",
            status=400,
        )
    try:
        c.app_tokens.ensure_room()
    except ValueError as e:
        raise CoreError("limit_reached", str(e), status=400) from e
    _check_password(ctx, inp.password)
    _check_second_factor_if_on(ctx, inp.code)
    try:
        raw, row = c.app_tokens.create(inp.name, int(inp.expires_days), scope, device)
    except ValueError as e:
        msg = str(e)
        code = "limit_reached" if "At most" in msg else "invalid_input"
        raise CoreError(code, msg, status=400) from e
    ctx.log_action("app_token_create", name=row["name"])
    return AppTokenCreateResult(token=raw, app=row)


@dataclasses.dataclass(frozen=True)
class AppTokenRevokeInput:
    id: str


@dataclasses.dataclass(frozen=True)
class AppTokenRevokeResult:
    revoked: bool


@operation(
    "app_tokens.revoke",
    mode="write",
    summary="Revoke one connected app token by id.",
    input_type=AppTokenRevokeInput,
    output_type=AppTokenRevokeResult,
    errors=("not_found",),
)
def app_tokens_revoke(ctx: OpContext, inp: AppTokenRevokeInput) -> AppTokenRevokeResult:
    c = ctx.container
    name = c.app_tokens.revoke(inp.id)
    if name is None:
        raise CoreError("not_found", "That connected app was not found.", status=404)
    ctx.log_action("app_token_revoke", name=name)
    return AppTokenRevokeResult(revoked=True)


@dataclasses.dataclass(frozen=True)
class AppTokenRevokeAllInput:
    pass


@dataclasses.dataclass(frozen=True)
class AppTokenRevokeAllResult:
    count: int


@operation(
    "app_tokens.revoke_all",
    mode="write",
    summary="Revoke every connected app token.",
    input_type=AppTokenRevokeAllInput,
    output_type=AppTokenRevokeAllResult,
    errors=("not_found",),
)
def app_tokens_revoke_all(ctx: OpContext, _inp: AppTokenRevokeAllInput) -> AppTokenRevokeAllResult:
    c = ctx.container
    n = c.app_tokens.revoke_all()
    ctx.log_action("app_token_revoke_all", count=n)
    return AppTokenRevokeAllResult(count=n)


@dataclasses.dataclass(frozen=True)
class ChangePasswordInput:
    current_password: str
    new_password: str
    confirm_password: str
    code: str = ""
    revoke_apps: bool = True


@dataclasses.dataclass(frozen=True)
class ChangePasswordResult:
    revoked_apps: int


@operation(
    "security.change_password",
    mode="write",
    summary="Change the admin password and optionally revoke all connected app tokens.",
    input_type=ChangePasswordInput,
    output_type=ChangePasswordResult,
    errors=("invalid_input", "rate_limited", "invalid_password", "invalid_code"),
)
def change_password(ctx: OpContext, inp: ChangePasswordInput) -> ChangePasswordResult:
    c = ctx.container
    if inp.new_password != inp.confirm_password:
        raise CoreError("invalid_input", "The new passwords do not match.", status=400)
    if len(inp.new_password) < MIN_PASSWORD:
        raise CoreError("invalid_input", "Use at least %d characters." % MIN_PASSWORD, status=400)
    _check_password(ctx, inp.current_password)
    _check_second_factor_if_on(ctx, inp.code)
    admin = c.accounts.load()
    if not admin:
        raise CoreError("invalid_input", "No admin account found.", status=400)
    try:
        c.accounts.set_password(admin["user"], inp.new_password)
    except ValueError as e:
        raise CoreError("invalid_input", str(e).capitalize() + ".", status=400) from e
    if c.auth.sessions is not None:
        c.auth.sessions.end_all()
    revoked = c.app_tokens.revoke_all() if inp.revoke_apps else 0
    ctx.log_action("password_change", revoked_apps=revoked)
    return ChangePasswordResult(revoked_apps=revoked)
