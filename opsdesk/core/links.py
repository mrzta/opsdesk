"""Exit nodes, and which device uses which exit (Flask-free). Public VPN providers and servers of your own
are added in vpn_providers; servers linked by OpsDesk before 4.0 keep working.

The two are independent: a node can offer either or both, and a device keeps its LAN access whatever
exit it uses. This server is never listed as an exit: going out here is what a full tunnel does.
"""

import ipaddress
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.core.server import net_status
from opsdesk.core.vpn_providers import direct_exits, notes, set_direct
from opsdesk.errors import HelperError

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class LinksInput:
    pass


@dataclass(frozen=True)
class LinksResult:
    nodes: list[dict[str, Any]]  # what offers something now
    exits: dict[str, str]  # device -> its exit node
    lans: list[dict[str, Any]]  # network, the node that carries it ("" = this server), all that offer it
    own: list[str]  # networks this server is on itself
    fallback: list[str]  # devices that go out through this server while their exit does not answer
    home: list[str]  # those that do so now
    dns: dict[str, dict[str, Any]]  # device that uses its exit now -> {ok, text}: its DNS leaves there too
    devices: list[dict[str, Any]]  # devices that can choose an exit; `full`: no new config needed


@dataclass(frozen=True)
class SetExitInput:
    device: str
    node: str = ""
    fallback: bool | None = (
        None  # while the node does not answer: this server, or no internet; None = as it is
    )


@dataclass(frozen=True)
class SetExitResult:
    device: str
    node: str
    new_config: bool  # the device only sent VPN traffic before: load its config on it again


@dataclass(frozen=True)
class AppSetExitInput:
    exit: str = ""


@dataclass(frozen=True)
class AppSetExitResult:
    exit: str
    device: str
    new_config: bool  # the device only sent VPN traffic before: load its config on it again
    address: str = ""  # the exit's public address, when this server sees it


def exit_address(c: Container, node: str) -> str:
    """The address the exit node itself comes from. Its internet leaves there too. Nobody is asked."""
    key = str(((c.status.find_client(node) if node else None) or {}).get("pubkey") or "-")
    peer: dict[str, Any] = next(
        (p for p in c.status.snapshot().get("peers") or [] if p.get("pubkey") == key), {}
    )
    try:
        ip = ipaddress.ip_address(str(peer.get("endpoint") or "").rpartition(":")[0].strip("[]"))
    except ValueError:
        return ""
    return str(ip) if ip.is_global else ""


def _status(ctx: OpContext) -> dict[str, Any]:
    try:
        return dict(ctx.container.helper_client.json("links-status"))
    except (HelperError, ValueError) as e:
        raise CoreError("helper_failed", "Could not read the exit nodes: %s" % e, status=502) from e


def dns_lines(st: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """For each device that goes out through an exit now: whether its DNS leaves there too, or why not."""
    out = {}
    for device, x in (st.get("dns") or {}).items():
        node, own = st["exits"].get(device, ""), ", ".join(x["servers"])
        says = {
            "ok": "DNS leaves through %s too" % node,
            "own": "DNS does not only leave through %s: %s is your own DNS server, "
            "and it looks names up from where it is" % (node, own),
            "device": "Its own config asks %s for names, not OpsDesk's DNS, so they are looked up from there"
            % own
            if own
            else "Its config names no DNS server, so it may ask the network it is on",
            "off": "OpsDesk's own DNS is off, so DNS leaves wherever the device's DNS server is",
            "down": "No names: the DNS for %s did not start. OpsDesk keeps trying" % node,
            "ipv6": "No names: your DNS servers only have IPv6 addresses, which can't be asked through %s"
            % node,
        }
        out[device] = {"ok": x["state"] == "ok", "text": says[x["state"]]}
    return out


@operation(
    "links.list",
    mode="read",
    summary="Exit nodes, the LANs they carry, and which device uses which exit.",
    input_type=LinksInput,
    output_type=LinksResult,
    errors=("helper_failed",),
)
def links_list(ctx: OpContext, _inp: LinksInput) -> LinksResult:
    c, st = ctx.container, _status(ctx)
    servers = {str(n["name"]) for n in st["nodes"]}
    split = {x["name"] for x in net_status(c).get("split_clients") or []}
    why = notes(c)  # a public VPN that could not be connected again
    known = [str(x["name"]) for x in c.status.snapshot().get("clients") or []]
    return LinksResult(
        nodes=[
            {**n, "problem": why.get(n["name"], ""), "address": exit_address(c, n["name"])}
            for n in st["nodes"]
        ],
        exits={**st["exits"], **{d: n for d, n in direct_exits(c).items() if d in known}},
        lans=list(st["lans"]),
        own=list(st["own"]),
        fallback=list(st["fallback"]),
        home=list(st["home"]),
        dns=dns_lines(st),
        devices=[{"name": n, "full": n not in split} for n in known if n not in servers],
    )


def _undo(name: str, step: Callable[[], object]) -> None:
    """Put one thing back after a failed change. When that fails too, it is logged."""
    try:
        step()
    except Exception as e:  # noqa: BLE001
        log.error("the failed exit node change of %s could not be undone: %s", name, e)


def _undo_exit(ctx: OpContext, device: str, before: dict[str, Any], allowed: str) -> None:
    helper, node = ctx.container.helper_client, str((before.get("exits") or {}).get(device) or "")
    how = "home" if device in (before.get("fallback") or []) else "block"
    _undo(device, lambda: helper.json("exit-set", device, *([node, how] if node else [])))
    if allowed:
        _undo(device, lambda: helper.json("client-allowed", device, allowed.replace(" ", "")))


@operation(
    "links.set_exit",
    mode="write",
    summary="Send one device's internet out through an exit node, or (no node) through this server again.",
    input_type=SetExitInput,
    output_type=SetExitResult,
    errors=("not_found", "is_server", "helper_failed"),
)
def links_set_exit(ctx: OpContext, inp: SetExitInput) -> SetExitResult:
    c = ctx.container
    app_token = ctx.app_token
    if app_token is not None:
        scope = str(app_token.get("scope") or "look")
        device = str(app_token.get("device") or "")
        if scope not in ("exit", "manage"):
            raise CoreError("forbidden", "This app token cannot set an exit node.", status=403)
        client = c.status.find_client(device) if device else None
        if not client or str(client.get("ip") or "") != str(ctx.ip or "-"):
            raise CoreError("forbidden", "This app token is not from its own device.", status=403)
        if inp.device != device:
            raise CoreError("forbidden", "This app token can only set its own device.", status=403)
    client = c.status.find_client(inp.device)
    if not client:
        raise CoreError("not_found", "Client not found.", status=404)
    if inp.node and any(str(n["name"]) == inp.device for n in _status(ctx)["nodes"]):
        raise CoreError(
            "is_server",
            "%s is an exit node itself, so it can't go out through another one." % inp.device,
            status=400,
        )
    split = {x["name"]: str(x.get("allowed") or "") for x in net_status(c).get("split_clients") or []}
    rewrite = bool(inp.node) and inp.device in split
    try:
        before = _status(ctx) if rewrite else {}
        how = [] if inp.fallback is None else ["home" if inp.fallback else "block"]
        c.helper_client.json("exit-set", inp.device, *([inp.node, *how] if inp.node else []))
        if rewrite:  # its saved config only sends VPN traffic here: make it send everything
            try:
                c.helper_client.json("client-allowed", inp.device, "0.0.0.0/0,::/0")
                c.clientmeta.set_tunnel(inp.device, "full", "set", str(client.get("pubkey") or ""))
            except Exception:  # both or neither: a device must not be left with half of the change
                _undo_exit(ctx, inp.device, before, split[inp.device])
                raise
    except (HelperError, ValueError) as e:
        ctx.log_action("exit_node", inp.device, result="error: %s" % e, node=inp.node or "-")
        raise CoreError("helper_failed", str(e), status=400) from e
    finally:
        ctx.drop_state("client:%s" % inp.device, "net")
    set_direct(c, inp.device, "")  # its app follows when the new node is one it can reach by itself
    said = {} if inp.fallback is None else {"if_down": "this server" if inp.fallback else "blocked"}
    ctx.log_action("exit_node", inp.device, result="ok", node=inp.node or "this server", **said)
    return SetExitResult(inp.device, inp.node, rewrite)


@operation(
    "app.set_exit",
    mode="write",
    summary="Let an exit-scoped app token choose its own device's exit node.",
    input_type=AppSetExitInput,
    output_type=AppSetExitResult,
    errors=("forbidden", "not_found", "helper_failed"),
)
def app_set_exit(ctx: OpContext, inp: AppSetExitInput) -> AppSetExitResult:
    app_token = ctx.app_token
    if app_token is None:
        raise CoreError("forbidden", "This operation requires an app token.", status=403)
    scope = str(app_token.get("scope") or "look")
    if scope not in ("exit", "manage"):
        raise CoreError("forbidden", "This app token cannot set an exit node.", status=403)
    device = str(app_token.get("device") or "")
    node = str(inp.exit or "").strip()
    if node:
        st = _status(ctx)
        if not any(str(n.get("name") or "") == node and n.get("exit") for n in st.get("nodes") or []):
            raise CoreError("not_found", "That exit node does not exist.", status=404)
    if not ctx.container.app_tokens.take_exit_change(str(app_token["id"])):
        raise CoreError("rate_limited", "Too many exit changes.", status=429)
    result = links_set_exit(ctx, SetExitInput(device=device, node=node))
    return AppSetExitResult(
        exit=result.node,
        device=result.device,
        new_config=result.new_config,
        address=exit_address(ctx.container, result.node),
    )
