"""The "Web interface" setting (Flask-free): whether a browser gets any page.

On unless the file `web-interface-off` is in the state folder. Off, the app's pages, the sign-in pages
and first setup are gone for browsers. /api/v1, the live stream, signing in from the Windows and Android
apps and the one-time links for a new device stay. The web layer asks `is_on` in one request hook, after
the sign-in gate (`web/blueprints/auth.py`).

Switching it off asks for the password again (and a two-factor code when that is on): the server cannot tell
a Windows app's session from a browser's. `opsdesk-vpn-passwd --web-on` turns it on from the server.
"""

import os
from dataclasses import dataclass, field
from typing import Any

from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.core.security import _check_password, _check_second_factor_if_on

MARKER = "web-interface-off"
TURN_ON_COMMAND = "docker exec opsdesk opsdesk-vpn-passwd --web-on"


def is_on(container: Container) -> bool:
    return not os.path.exists(container.config.path(MARKER))


def turn_on(container: Container) -> bool:
    """True when it was off."""
    try:
        os.unlink(container.config.path(MARKER))
    except FileNotFoundError:
        return False
    return True


@dataclass(frozen=True)
class WebInterfaceGetInput:
    pass


@dataclass(frozen=True)
class WebInterfaceGetResult:
    part: dict[str, Any]


@operation(
    "web_interface.get",
    mode="read",
    summary="Whether the web interface is on, what switching it off asks for, and how to get it back.",
    input_type=WebInterfaceGetInput,
    output_type=WebInterfaceGetResult,
)
def web_interface_get(ctx: OpContext, _inp: WebInterfaceGetInput) -> WebInterfaceGetResult:
    c = ctx.container
    return WebInterfaceGetResult(
        part={
            "on": is_on(c),
            "password_sign_in": c.auth.enabled,
            "needs_code": bool(c.accounts.totp_enabled()),
            "command": TURN_ON_COMMAND,
        }
    )


@dataclass(frozen=True)
class WebInterfaceSetInput:
    on: bool
    password: str = field(default="", metadata={"secret": True})
    code: str = field(default="", metadata={"secret": True})


@dataclass(frozen=True)
class WebInterfaceSetResult:
    on: bool


@operation(
    "web_interface.set",
    mode="write",
    summary="Switch the web interface on, or off after checking the password (and 2FA code).",
    input_type=WebInterfaceSetInput,
    output_type=WebInterfaceSetResult,
    errors=("invalid_input", "rate_limited", "invalid_password", "invalid_code"),
)
def web_interface_set(ctx: OpContext, inp: WebInterfaceSetInput) -> WebInterfaceSetResult:
    c = ctx.container
    if inp.on:
        if turn_on(c):
            ctx.log_action("web_interface_on")
        return WebInterfaceSetResult(on=True)
    if not c.auth.enabled:
        raise CoreError(
            "invalid_input",
            "Password sign-in is off on this server, so the web interface stays on.",
            status=400,
        )
    _check_password(ctx, inp.password)
    _check_second_factor_if_on(ctx, inp.code)
    if is_on(c):
        os.close(os.open(c.config.path(MARKER), os.O_WRONLY | os.O_CREAT, 0o600))
        ctx.log_action("web_interface_off")
    return WebInterfaceSetResult(on=False)
