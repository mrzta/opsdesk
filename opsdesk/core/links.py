"""Exit nodes and LANs offered by managed servers, and which device uses which exit (Flask-free).
Public VPN providers are exit nodes too: see vpn_providers.

The two are independent: a node can offer either or both, and a device keeps its LAN access whatever
exit it uses. This server is never listed as an exit: going out here is what a full tunnel does.
"""

import ipaddress
import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from opsdesk import remote_hosts
from opsdesk.container import Container
from opsdesk.core.clients import managed_host, managed_names
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.core.server import net_status
from opsdesk.core.vpn_providers import notes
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
    servers: list[str]  # managed servers that could offer something
    devices: list[dict[str, Any]]  # devices that can choose an exit; `full`: no new config needed


@dataclass(frozen=True)
class NodeInput:
    name: str


@dataclass(frozen=True)
class NodeFactsResult:
    name: str
    exit_ok: bool
    lans: list[str]


@dataclass(frozen=True)
class SetNodeInput:
    name: str
    exit: bool = False
    lans: tuple[str, ...] = ()


@dataclass(frozen=True)
class SetNodeResult:
    name: str
    exit: bool
    lans: list[str]
    note: str = ""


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


def link_troubles(st: dict[str, Any]) -> list[dict[str, Any]]:
    """Nodes that stopped answering, and what that means for the devices that use them. And exits whose DNS
    does not work (`secs` 0): their devices get no names, because asking from here would give them away."""
    out = []
    dns, lines = st.get("dns") or {}, dns_lines(st)
    for n in st["nodes"]:
        if not n.get("lost"):
            dark = [d for d in n["devices"] if (dns.get(d) or {}).get("state") in ("down", "ipv6")]
            if dark:
                text = "%s: %s." % (", ".join(dark), lines[dark[0]]["text"])
                title = "Devices that use %s get no names" % n["name"]
                out.append({"name": n["name"], "secs": 0, "cut": True, "text": text, "title": title})
            continue
        cut = [d for d in n["devices"] if d not in st["home"]] if n["exit"] else []
        here = [d for d in n["devices"] if d in st["home"]]
        nets = [x for x in st["lans"] if n["name"] in x["nodes"] and x["via"]]
        moved = ["%s now goes through %s" % (x["net"], x["via"]) for x in nets if x["via"] != n["name"]]
        dark = [x["net"] for x in nets if x["via"] == n["name"]]
        says = []
        if cut:
            says.append("%s: no internet until it is back" % ", ".join(cut))
        if here:
            says.append("%s: out through this server meanwhile" % ", ".join(here))
        if dark:
            says.append("%s can't be reached through the VPN" % ", ".join(dark))
        text = ". ".join(says + moved) + "." if says or moved else "Nothing uses it now."
        out.append({"name": n["name"], "secs": int(n["lost"]), "cut": bool(cut or dark), "text": text})
    return out


def _node(ctx: OpContext, name: str) -> tuple[dict[str, Any], str]:
    host = managed_host(ctx.container, name)
    if not host:
        raise CoreError("not_managed", "%s is not a server OpsDesk manages." % name, status=400)
    return host, str((ctx.container.status.find_client(name) or {}).get("ip") or "")


def _remote(ctx: OpContext, host: dict[str, Any], req: dict[str, Any]) -> dict[str, Any]:
    if ctx.container.config.backend == "fake":
        return {"exit_ok": True, "lans": ["192.168.50.0/24"], "pub": "A" * 43 + "="}
    return dict(
        remote_hosts.run_remote(ctx.container.config.state, host, "vpn-link", input_obj=req, timeout=600)
    )


@operation(
    "links.list",
    mode="read",
    summary="Exit nodes, LANs offered by managed servers, and which device uses which exit.",
    input_type=LinksInput,
    output_type=LinksResult,
    errors=("helper_failed",),
)
def links_list(ctx: OpContext, _inp: LinksInput) -> LinksResult:
    c, st = ctx.container, _status(ctx)
    managed = managed_names(c)
    split = {x["name"] for x in net_status(c).get("split_clients") or []}
    why = notes(c)  # a public VPN that could not be connected again
    known = [str(x["name"]) for x in c.status.snapshot().get("clients") or []]
    return LinksResult(
        nodes=[{**n, "problem": why.get(n["name"], "")} for n in st["nodes"]],
        exits=dict(st["exits"]),
        lans=list(st["lans"]),
        own=list(st["own"]),
        fallback=list(st["fallback"]),
        home=list(st["home"]),
        dns=dns_lines(st),
        servers=sorted(managed),
        devices=[{"name": n, "full": n not in split} for n in known if n not in managed],
    )


@operation(
    "links.node_facts",
    mode="read",
    summary="What a managed server could offer: its internet connection, and the private networks it is on.",
    input_type=NodeInput,
    output_type=NodeFactsResult,
    errors=("not_managed", "remote_failed"),
)
def links_node_facts(ctx: OpContext, inp: NodeInput) -> NodeFactsResult:
    host, ip = _node(ctx, inp.name)
    try:
        res = _remote(ctx, host, {"facts": True, "vpn_ip": ip})
    except HelperError as e:
        raise CoreError("remote_failed", "Could not ask %s: %s" % (inp.name, e), status=502) from e
    return NodeFactsResult(inp.name, bool(res.get("exit_ok")), [str(n) for n in res.get("lans") or []])


@operation(
    "links.set_node",
    mode="write",
    summary="Choose what a managed server offers VPN devices: its internet connection, its LANs, or nothing.",
    input_type=SetNodeInput,
    output_type=SetNodeResult,
    errors=("not_managed", "remote_failed", "helper_failed"),
)
def links_set_node(ctx: OpContext, inp: SetNodeInput) -> SetNodeResult:
    host, ip = _node(ctx, inp.name)
    helper, lans, note = ctx.container.helper_client, sorted(set(inp.lans)), ""
    offer = {"exit": inp.exit, "lans": lans}
    said = "exit=%s lans=%s" % ("on" if inp.exit else "off", ",".join(lans) or "-")
    try:
        if inp.exit or lans:
            link = helper.json("link-prepare", inp.name)
            before: dict[str, Any] = next((n for n in _status(ctx)["nodes"] if n["name"] == inp.name), {})
            res = _remote(ctx, host, {**link, **offer, "vpn_ip": ip})
            try:
                helper.json("link-set", inp.name, json.dumps({**offer, "pub": res.get("pub")}))
            except HelperError, ValueError:  # this side kept what it had, so the server goes back too
                had = {"exit": bool(before.get("exit")), "lans": list(before.get("lans") or [])}
                _undo(inp.name, lambda: _remote(ctx, host, {**link, **had, "vpn_ip": ip}))
                raise
        else:  # closed here first: it stops being used even if the server can't be reached now
            if inp.name in {n["name"] for n in _status(ctx)["nodes"]}:
                helper.json("link-set", inp.name, json.dumps(offer))
            try:
                _remote(ctx, host, {**offer, "vpn_ip": ip})
            except HelperError as e:
                log.warning("vpn link on %s not removed: %s", inp.name, e)
                note = "%s could not be reached to remove its side; nothing uses it any more." % inp.name
    except (HelperError, ValueError) as e:
        ctx.log_action("link_node", inp.name, result="error: %s" % e, offer=said)
        raise CoreError("remote_failed", "Could not set up %s: %s" % (inp.name, e), status=502) from e
    finally:
        ctx.drop_state("net")
    ctx.log_action("link_node", inp.name, result="ok", offer=said)
    return SetNodeResult(inp.name, inp.exit, lans, note)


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
    if inp.node and managed_host(c, inp.device):
        raise CoreError(
            "is_server",
            "%s is a server. Sending its own traffic elsewhere would cut off what it hosts." % inp.device,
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
