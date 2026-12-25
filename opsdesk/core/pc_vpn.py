"""The VPN of a Windows PC that runs the app: its settings, its own key, one-time codes and server moves.

The PC makes its key itself and hands in the public half. That key works next to the old one until the PC
confirms it through the new tunnel (`client-key-prepare` and `client-key-confirm` in the helper)."""

import dataclasses
import hashlib
import json
import logging
import re
import ssl
from pathlib import Path
from typing import Any

from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.patching import vpn_base
from opsdesk.core.registry import operation
from opsdesk.core.security import _check_password, _check_second_factor_if_on
from opsdesk.errors import HelperError

log = logging.getLogger(__name__)

HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
KEY = re.compile(r"[A-Za-z0-9+/]{43}=")


def _helper(ctx: OpContext, *args: str) -> dict[str, Any]:
    try:
        raw = ctx.container.helper(*args)
        return json.loads(raw)
    except HelperError as e:
        raise CoreError("refused", str(e) or "The server refused it.", status=409) from e


def _complete(c: Container, found: dict[str, Any]) -> dict[str, Any]:
    """Add what the app needs besides the profile: where to test, and where the server moves to."""
    found["check"] = vpn_base(c).split("://", 1)[1]
    if place := c.pc_vpn.next_place():
        found["next"] = {
            "endpoint": place["endpoint"],
            "public_key": place.get("public_key") or found["server"]["public_key"],
        }
    return found


def pc_settings(ctx: OpContext, device: str) -> dict[str, Any]:
    return _complete(ctx.container, _helper(ctx, "client-settings", device))


def pc_prepare(ctx: OpContext, device: str, key: str) -> dict[str, Any]:
    try:
        found = _helper(ctx, "client-key-prepare", device, key)
    except CoreError as e:
        ctx.log_action("pc_key_prepare", device, result="refused: %s" % e.message)
        raise
    ctx.log_action("pc_key_prepare", device, result="ok")
    return _complete(ctx.container, found)


def pc_confirm(ctx: OpContext, device: str, key: str, token_id: str) -> None:
    c = ctx.container
    try:
        _helper(ctx, "client-key-confirm", device, key, ctx.ip or "-")
    except CoreError as e:
        ctx.log_action("pc_key_confirm", device, result="refused: %s" % e.message)
        raise
    c.app_tokens.keep(token_id)
    try:  # this PC has the device's key now: the tokens of earlier connections have no use left
        c.app_tokens.revoke_device(device, "PC %s" % device, keep=token_id)
    except OSError as e:
        log.warning("cannot revoke the earlier app tokens of %s: %s", device, e)

    def same_device(meta: dict[str, Any]) -> None:  # its name, type and tunnel stay
        if device in meta:
            meta[device] = {**meta[device], "pubkey": key}

    c.clientmeta.update(same_device)
    ctx.drop_state()
    ctx.log_action("pc_key_confirm", device, result="ok")


def pc_join(ctx: OpContext, code: str, key: str) -> dict[str, Any]:
    """A PC with a one-time code: its key is prepared and it gets its token, which ends in ten minutes
    unless the key is confirmed."""
    c = ctx.container
    if not c.pc_vpn.limiter.allow(ctx.ip or "-"):
        raise CoreError("rate_limited", "Too many attempts. Try again in ten minutes.", status=429)
    if not KEY.fullmatch(key):
        raise CoreError("invalid_input", "That is not a WireGuard public key.", status=400)
    if c.app_tokens.full():  # said before the code is used up
        ctx.log_action("pc_join", result="refused: too many connected apps")
        raise CoreError("limit_reached", "Too many connected apps. Revoke one in OpsDesk first.", status=409)
    device = c.pc_vpn.use_code(code)
    if not device or not c.accounts.totp_enabled():
        ctx.log_action("pc_join", result="refused")
        raise CoreError("invalid_code", "That code is wrong, used or older than 15 minutes.", status=403)
    found = pc_prepare(ctx, device, key)
    try:
        token, _ = c.app_tokens.create("PC %s" % device, 365, "manage", device, trial=600)
    except ValueError as e:
        raise CoreError("limit_reached", str(e), status=409) from e
    ctx.log_action("pc_join", device, result="ok")
    base = vpn_base(c)
    return {"settings": found, "token": token, "base": base, "cert_sha256": _cert(c, base)}


def _cert(c: Container, base: str) -> str:
    if not base.startswith("https:"):
        return ""
    try:
        pem = Path(c.config.path("tls/cert.pem")).read_text()
    except OSError:
        return ""
    end = "-----END CERTIFICATE-----"
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.partition(end)[0] + end + "\n")).hexdigest()


@dataclasses.dataclass(frozen=True)
class PcCodeInput:
    name: str
    password: str
    code: str = ""


@dataclasses.dataclass(frozen=True)
class PcCodeResult:
    pc_code: str
    expires: int
    address: str


@operation(
    "clients.pc_code",
    mode="write",
    summary="Make a one-time code that connects a Windows PC with the app, after password and 2FA.",
    input_type=PcCodeInput,
    output_type=PcCodeResult,
    errors=("invalid_input", "rate_limited", "invalid_password", "invalid_code"),
)
def pc_code(ctx: OpContext, inp: PcCodeInput) -> PcCodeResult:
    c = ctx.container
    if not c.status.find_client(inp.name):
        raise CoreError("invalid_input", "That device does not exist.", status=400)
    if not c.accounts.totp_enabled():
        raise CoreError("invalid_input", "Turn on two-factor sign-in first.", status=400)
    _check_password(ctx, inp.password)
    _check_second_factor_if_on(ctx, inp.code)
    made, until = c.pc_vpn.new_code(inp.name)
    ctx.log_action("pc_code", inp.name)
    outside = str(c.public_address.load().get("url") or "")
    return PcCodeResult(pc_code=made, expires=until, address=outside or vpn_base(c))


@dataclasses.dataclass(frozen=True)
class MoveInput:
    endpoint: str = ""
    public_key: str = ""
    password: str = ""
    code: str = ""


@dataclasses.dataclass(frozen=True)
class MoveResult:
    endpoint: str


@operation(
    "server.announce_move",
    mode="write",
    summary="Tell PCs with the app where the VPN server moves to; an empty address takes it back.",
    input_type=MoveInput,
    output_type=MoveResult,
    errors=("invalid_input", "rate_limited", "invalid_password", "invalid_code"),
)
def announce_move(ctx: OpContext, inp: MoveInput) -> MoveResult:
    endpoint, key = inp.endpoint.strip(), inp.public_key.strip()
    host, _, port = endpoint.rpartition(":")
    if endpoint and not (HOST.fullmatch(host) and port.isdigit() and 0 < int(port) < 65536):
        raise CoreError(
            "invalid_input", "Enter the new address with its port, like vpn.example.com:51820.", status=400
        )
    if key and not KEY.fullmatch(key):
        raise CoreError("invalid_input", "That is not a WireGuard public key.", status=400)
    if endpoint:  # every PC with the app may follow it, so a signed-in browser alone is not enough
        _check_password(ctx, inp.password)
        _check_second_factor_if_on(ctx, inp.code)
    ctx.container.pc_vpn.set_next({"endpoint": endpoint, "public_key": key} if endpoint else None)
    ctx.log_action("server_move", endpoint or "taken back")
    return MoveResult(endpoint=endpoint)
