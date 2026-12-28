"""Server and network operations and read helpers (Flask-free)."""

import ipaddress
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any

from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError
from opsdesk.services import canonical as canonicalmod
from opsdesk.services.cache import cached

log = logging.getLogger(__name__)


# ---------------------------------------------------------------- read & shared helpers
def net_status(container: Container) -> dict[str, Any]:
    try:
        st: dict[str, Any] = container.helper_client.json("net-status")
    except (HelperError, ValueError) as e:
        return {
            "error": str(e),
            "lan_access": False,
            "client_to_client": False,
            "lan_subnet": "",
            "default_lan_subnet": "",
            "split_clients": [],
            "c2c_source": "off",
        }
    # Single source of truth for the chips, the toggle and its sub-label: a
    # hand-made wg0.conf rule (or the app's chain) means client-to-client is
    # effectively on, even if the saved desired state says otherwise.
    if st.get("c2c_source") in ("app", "wg0.conf"):
        st["client_to_client"] = True
    return st


def run_net_apply(
    container: Container,
    lan_on: bool,
    c2c_on: bool,
    subnet: str,
    chosen: list[str] | tuple[str, ...],
    exact: bool = False,
) -> dict[str, Any]:
    """One `net-apply` helper call with explicit globals (shared by the Network page form
    and the per-client LAN switch, which reads the globals fresh instead of trusting any
    values a rendered page happened to carry). Raises HelperError."""
    args = [
        "net-apply",
        "lan=%s" % ("on" if lan_on else "off"),
        "c2c=%s" % ("on" if c2c_on else "off"),
    ]
    if subnet:
        args.append("lan_subnet=%s" % subnet)
    args += ["client=%s" % n for n in chosen]
    if exact:
        args.append("clients=exact")
    res: dict[str, Any] = container.helper_client.json(*args)
    return res


def wg_unit(container: Container) -> str:
    return "wg-quick@%s" % (container.helper_client.info().get("iface") or "wg0")


def server_status(container: Container) -> dict[str, Any]:
    try:
        st: dict[str, Any] = container.helper_client.json("status")
    except (HelperError, ValueError) as e:
        st = {"active": "unknown", "error": str(e)}
    st.setdefault("unit", wg_unit(container))
    container.status.remember_status(st)
    return st


def server_dns_status(container: Container) -> dict[str, Any]:
    try:
        res: dict[str, Any] = container.helper_client.json("server-dns-status")
        return res
    except (HelperError, ValueError) as e:
        return {"error": str(e), "via_local": False, "nameservers": []}


def has_lan(st: dict[str, Any]) -> bool:
    """Whether this server has a private network to give access to. A rented server usually has none.
    When the helper could not say, assume it has one rather than hide the settings."""
    return bool(
        st.get("error") or st.get("lan_access") or st.get("lan_subnet") or st.get("default_lan_subnet")
    )


def on_lan(st: dict[str, Any], endpoint: str) -> bool:
    """Whether a device connects from the server's own LAN, so it needs no way into it."""
    try:
        net = ipaddress.ip_network(str(st.get("lan_subnet") or st.get("default_lan_subnet") or ""))
        return ipaddress.ip_address(endpoint.rpartition(":")[0].strip("[]")) in net
    except ValueError:
        return False


def lan_ip(container: Container) -> str:
    data = cached("net", lambda: container.helper_client.json("net-status")) or {}
    return str(data.get("lan_ip") or "")


# ---------------------------------------------------------------- operation types
@dataclass(frozen=True)
class EmptyServerInput:
    pass


@dataclass(frozen=True)
class RestartServerInput:
    ack: bool = False


@dataclass(frozen=True)
class RestartServerResult:
    unit: str
    port: int | str
    peer_count: int | None
    expected_peers: int | None
    raw: dict[str, Any]


@dataclass(frozen=True)
class ServerDnsApplyResult:
    backup: str
    raw: dict[str, Any]


@dataclass(frozen=True)
class CertRenewResult:
    changed: bool
    raw: dict[str, Any]


@dataclass(frozen=True)
class CertSettingsInput:
    email: str = ""
    token: str = ""
    clear_token: bool = False


@dataclass(frozen=True)
class CertSettingsResult:
    token_configured: bool
    token_tested: bool
    token_ok: bool
    token_detail: str
    raw: dict[str, Any]


@dataclass(frozen=True)
class CertTokenTestResult:
    ok: bool
    detail: str


@dataclass(frozen=True)
class NetworkApplyInput:
    lan_access: bool
    client_to_client: bool
    lan_subnet: str = ""
    split_clients: tuple[str, ...] = ()
    exact: bool = False


@dataclass(frozen=True)
class NetworkApplyResult:
    lan_access: bool
    lan_subnet: str
    client_to_client: bool
    after: str
    clients_changed: tuple[str, ...]
    raw: dict[str, Any]


@dataclass(frozen=True)
class NetworkTestHostInput:
    host: str
    port: str


@dataclass(frozen=True)
class NetworkTestHostResult:
    host: str
    port: str
    reachable: bool
    detail: str
    raw: dict[str, Any]


@dataclass(frozen=True)
class AdoptC2CInput:
    ack: bool = False


@dataclass(frozen=True)
class AdoptC2CResult:
    backup: str
    raw: dict[str, Any]


# ---------------------------------------------------------------- registered operations
@operation(
    "server.restart",
    mode="write",
    summary="Restart the WireGuard service and verify the interface and peers come back.",
    input_type=RestartServerInput,
    output_type=RestartServerResult,
    errors=("not_confirmed", "helper_failed"),
)
def restart_server(ctx: OpContext, inp: RestartServerInput) -> RestartServerResult:
    if not inp.ack:
        raise CoreError("not_confirmed", "Restart not confirmed.", status=400)
    try:
        res: dict[str, Any] = ctx.container.helper_client.json("restart")
    except (HelperError, ValueError) as e:
        ctx.log_action("restart", result="error: %s" % e)
        raise CoreError("helper_failed", "Restart failed: %s" % e, status=502) from e
    ctx.container.status.drop_status()
    ctx.drop_state()
    peers: int | None = res.get("peer_count")
    expected: int | None = res.get("expected_peers")
    port: int | str = res.get("port") or ""
    unit = str(res.get("unit") or wg_unit(ctx.container))
    ctx.log_action("restart", peers=peers if peers is not None else "-", port=res.get("port") or "-")
    return RestartServerResult(
        unit=unit,
        port=port,
        peer_count=peers,
        expected_peers=expected,
        raw=res,
    )


@operation(
    "server.dns_apply",
    mode="write",
    summary="Point this server's /etc/resolv.conf at its own local DNS resolver (127.0.0.1).",
    input_type=EmptyServerInput,
    output_type=ServerDnsApplyResult,
    errors=("helper_failed",),
)
def apply_server_dns(ctx: OpContext, _inp: EmptyServerInput) -> ServerDnsApplyResult:
    try:
        res: dict[str, Any] = ctx.container.helper_client.json("server-dns-apply")
    except (HelperError, ValueError) as e:
        ctx.log_action("server_dns_apply", result="error: %s" % e)
        raise CoreError(
            "helper_failed",
            "Could not switch this server to its own DNS: %s" % e,
            status=502,
        ) from e
    ctx.container.helper_client.invalidate("server-dns-status")
    backup = str(res.get("backup") or "")
    ctx.log_action("server_dns_apply", result="ok", backup=backup or "-")
    return ServerDnsApplyResult(backup=backup, raw=res)


@operation(
    "server.cert_renew",
    mode="write",
    summary="Run certificate renewal via the root helper.",
    input_type=EmptyServerInput,
    output_type=CertRenewResult,
    errors=("helper_failed",),
)
def renew_cert(ctx: OpContext, _inp: EmptyServerInput) -> CertRenewResult:
    try:
        res: dict[str, Any] = json.loads(ctx.container.helper("cert-renew", timeout=330))
    except (HelperError, ValueError) as e:
        ctx.log_action("cert_renew", result="error: %s" % e)
        raise CoreError("helper_failed", "Certificate renewal failed: %s" % e, status=502) from e
    changed = bool(res.get("changed", True))
    ctx.drop_state("cert-status")
    ctx.log_action("cert_renew", result="ok", changed="yes" if changed else "no")
    return CertRenewResult(changed=changed, raw=res)


@operation(
    "server.cert_settings_save",
    mode="write",
    summary="Save certificate renewal email and Cloudflare API token settings.",
    input_type=CertSettingsInput,
    output_type=CertSettingsResult,
    errors=("helper_failed",),
)
def save_cert_settings(ctx: OpContext, inp: CertSettingsInput) -> CertSettingsResult:
    args = [
        "cert-settings-save",
        "email=%s" % inp.email.strip(),
    ]
    if inp.clear_token:
        args.append("clear_token=1")
    token_bytes = inp.token.strip().encode()
    try:
        res: dict[str, Any] = json.loads(
            ctx.container.helper(*args, input=token_bytes)  # the token goes on stdin, never argv
        )
    except (HelperError, ValueError) as e:
        ctx.log_action("cert_settings", result="error: %s" % e)
        raise CoreError("helper_failed", "Certificate settings not saved: %s" % e, status=400) from e
    what = "removed" if inp.clear_token else ("replaced" if token_bytes else "kept")
    ctx.log_action("cert_settings", result="ok", token=what)
    ctx.drop_state("cert-status")
    token_configured = bool(res.get("token_configured"))
    token_tested = False
    token_ok = False
    token_detail = ""
    if token_bytes and token_configured:
        token_tested = True
        try:
            t: dict[str, Any] = ctx.container.helper_client.json("cert-token-test")
        except (HelperError, ValueError) as e:
            t = {"ok": False, "detail": str(e)}
        token_ok = bool(t.get("ok"))
        raw_detail = t.get("detail", "unknown") if not token_ok else t.get("detail", "")
        token_detail = str(raw_detail)
    return CertSettingsResult(
        token_configured=token_configured,
        token_tested=token_tested,
        token_ok=token_ok,
        token_detail=token_detail,
        raw=res,
    )


@operation(
    "server.cert_token_test",
    mode="read",
    summary="Verify the stored Cloudflare API token with Cloudflare.",
    input_type=EmptyServerInput,
    output_type=CertTokenTestResult,
    errors=("helper_failed",),
)
def test_cert_token(ctx: OpContext, _inp: EmptyServerInput) -> CertTokenTestResult:
    try:
        t: dict[str, Any] = ctx.container.helper_client.json("cert-token-test")
    except (HelperError, ValueError) as e:
        raise CoreError("helper_failed", "Token check failed: %s" % e, status=400) from e
    return CertTokenTestResult(ok=bool(t.get("ok")), detail=str(t.get("detail", "")))


@operation(
    "network.apply",
    mode="write",
    summary="Apply LAN access, client-to-client, LAN subnet, and split-client settings.",
    input_type=NetworkApplyInput,
    output_type=NetworkApplyResult,
    errors=("invalid_client", "helper_failed"),
)
def apply_network(ctx: OpContext, inp: NetworkApplyInput) -> NetworkApplyResult:
    from opsdesk.core.clients import valid_name

    chosen = list(inp.split_clients)
    if any(not valid_name(n) for n in chosen):
        raise CoreError("invalid_client", "Invalid split client name.", status=400)
    try:
        res = run_net_apply(
            ctx.container,
            inp.lan_access,
            inp.client_to_client,
            inp.lan_subnet.strip(),
            chosen,
            exact=inp.exact,
        )
    except (HelperError, ValueError) as e:
        ctx.log_action("net_apply", result="error: %s" % e)
        raise CoreError("helper_failed", "Could not apply network settings: %s" % e, status=502) from e
    clients_changed = tuple(str(n) for n in (res.get("clients_changed") or []))
    ctx.drop_state("net", *("client:%s" % n for n in clients_changed))
    ctx.log_action(
        "net_apply",
        result="ok",
        before=res.get("before", "-"),
        after=res.get("after", "-"),
        clients=",".join(clients_changed) or "-",
    )
    c2c_on = bool(res.get("client_to_client") or res.get("c2c_source") in ("app", "wg0.conf"))
    return NetworkApplyResult(
        lan_access=bool(res.get("lan_access")),
        lan_subnet=str(res.get("lan_subnet") or ""),
        client_to_client=c2c_on,
        after=str(res.get("after") or ""),
        clients_changed=clients_changed,
        raw=res,
    )


@operation(
    "network.test_host",
    mode="read",
    summary="Test TCP reachability to a LAN host and port from the VPN server.",
    input_type=NetworkTestHostInput,
    output_type=NetworkTestHostResult,
    errors=("test_failed",),
)
def test_network_host(ctx: OpContext, inp: NetworkTestHostInput) -> NetworkTestHostResult:
    host = inp.host.strip()
    port = inp.port.strip()
    try:
        res: dict[str, Any] = ctx.container.helper_client.json("net-test-host", host, port)
    except (HelperError, ValueError) as e:
        ctx.log_action("net_test", result="error: %s" % e, host=host, port=port)
        raise CoreError("test_failed", "Test failed: %s" % e, status=400) from e
    reachable = bool(res.get("reachable"))
    ctx.log_action(
        "net_test",
        result="reachable" if reachable else "unreachable",
        host=res.get("host", host),
        port=res.get("port", port),
    )
    return NetworkTestHostResult(
        host=str(res.get("host", host)),
        port=str(res.get("port", port)),
        reachable=reachable,
        detail=str(res.get("detail") or ""),
        raw=res,
    )


@operation(
    "network.adopt_c2c",
    mode="write",
    summary="Adopt a hand-made wg0.conf client-to-client rule into app management.",
    input_type=AdoptC2CInput,
    output_type=AdoptC2CResult,
    errors=("not_confirmed", "helper_failed"),
)
def adopt_c2c(ctx: OpContext, inp: AdoptC2CInput) -> AdoptC2CResult:
    if not inp.ack:
        raise CoreError(
            "not_confirmed",
            "Tick the box to confirm adopting the hand-made rule.",
            status=400,
        )
    try:
        res: dict[str, Any] = ctx.container.helper_client.json("net-adopt-c2c")
    except (HelperError, ValueError) as e:
        ctx.log_action("net_adopt_c2c", result="error: %s" % e)
        raise CoreError(
            "helper_failed",
            "Could not adopt the client-to-client rule: %s" % e,
            status=502,
        ) from e
    ctx.drop_state("net")
    backup = str(res.get("backup") or "")
    ctx.log_action("net_adopt_c2c", result="ok", backup=res.get("backup", "-"))
    return AdoptC2CResult(backup=backup, raw=res)


# ---------------------------------------------------------------- replace-server wizard


# ------------------------------------------------------------------ the VPN server itself
@dataclass(frozen=True)
class ServerSettingsInput:
    pass


@dataclass(frozen=True)
class ServerSettingsResult:
    configured: bool
    settings: dict[str, str]
    interfaces: list[dict[str, str]]
    published_port: str = ""  # in Docker with its own network: the UDP port Docker passes on
    moving_to: str = ""  # the address PCs with the app were told to try next


@operation(
    "server.settings",
    mode="read",
    summary="The WireGuard server's settings, or a proposal when this machine has no VPN yet.",
    input_type=ServerSettingsInput,
    output_type=ServerSettingsResult,
    errors=("helper_failed",),
)
def server_settings(ctx: OpContext, _inp: ServerSettingsInput) -> ServerSettingsResult:
    moving_to = (ctx.container.pc_vpn.next_place() or {}).get("endpoint", "")
    try:
        found = json.loads(ctx.container.helper("server-settings", timeout=30))
        return ServerSettingsResult(**found, moving_to=moving_to)
    except (HelperError, ValueError, TypeError) as e:
        raise CoreError("helper_failed", str(e), status=502) from e


def finish_new_server(c: Container) -> list[str]:
    """Firewall, DNS and the interface's own address on a machine that just got its VPN. The VPN works
    without them, so a failure is a note, not an error."""
    notes = []
    for cmd, what in (
        ("net-apply", "Internet access for devices is not set up yet"),
        ("dns-setup", "DNS with ad blocking is not set up yet"),
        ("app-restart", "Restart OpsDesk once so that it also answers on the VPN address"),
    ):
        try:
            c.helper(cmd, timeout=300)
        except HelperError as e:
            log.warning("new server: %s failed: %s", cmd, str(e)[:300])
            notes.append("%s: %s" % (what, e))
    mismatch = port_mismatch(c)
    if mismatch:
        notes.append(mismatch)
    return notes


def port_mismatch(c: Container) -> str:
    """What to change when Docker passes on another UDP port than the VPN uses; "" when all is well."""
    try:
        got = json.loads(c.helper("server-settings", timeout=30))
        published, port = str(got.get("published_port") or ""), str(got["settings"].get("port") or "")
    except HelperError, ValueError, KeyError, TypeError:
        return ""
    if not published or published == port:
        return ""
    return (
        "Docker passes on UDP port %s, but the VPN uses %s. Set VPN_PORT=%s in the .env file next to "
        "compose.yaml, then run: docker compose up -d" % (published, port, port)
    )


def vpn_ready(container: Container) -> bool:
    """Whether this machine has its VPN. Unknown counts as yes: only a clear "no" opens the setup."""
    try:
        return bool(json.loads(container.helper("server-ready", timeout=10))["configured"])
    except HelperError, ValueError, KeyError, TypeError:
        return True


@dataclass(frozen=True)
class ServerSetupInput:
    host: str
    lan_interface: str
    port: str = "51820"
    subnet: str = ""


@dataclass(frozen=True)
class ServerSetupResult:
    address: str
    port: int
    behind_router: bool
    notes: list[str]


@operation(
    "server.setup",
    mode="write",
    summary="Create this machine's VPN: keys, network, firewall rules and DNS, then start WireGuard.",
    input_type=ServerSetupInput,
    output_type=ServerSetupResult,
    errors=("setup_failed",),
)
def server_setup(ctx: OpContext, inp: ServerSetupInput) -> ServerSetupResult:
    c = ctx.container
    args = ["host=" + inp.host.strip(), "lan=" + inp.lan_interface.strip(), "port=" + inp.port.strip()]
    if inp.subnet.strip():
        args.append("subnet=" + inp.subnet.strip())
    try:
        made = json.loads(c.helper("server-init", *args, timeout=120))
    except (HelperError, ValueError) as e:
        ctx.log_action("server_setup", result="error: %s" % e)
        raise CoreError("setup_failed", str(e), status=400) from e
    notes = []
    if made["firewall_opened"]:
        notes.append("Opened UDP port %d in this server's firewall (ufw)." % made["port"])
    notes += finish_new_server(c)
    ctx.log_action("server_setup", result="ok", host=inp.host, port=made["port"], address=made["address"])
    c.helper_client.invalidate()
    c.status.drop()
    return ServerSetupResult(made["address"], made["port"], made["behind_router"], notes)


@dataclass(frozen=True)
class ServerSaveInput:
    host: str
    port: str
    mtu: str = "1420"
    keepalive: str = ""
    client_allowed_ips: str = "0.0.0.0/0, ::/0"


@dataclass(frozen=True)
class ServerSaveResult:
    profiles_changed: list[str]
    port_note: str = ""
    warnings: list[str] = field(default_factory=list)


@operation(
    "server.settings_save",
    mode="write",
    summary="Change the server's public address, port, MTU, keepalive and full-tunnel traffic, live.",
    input_type=ServerSaveInput,
    output_type=ServerSaveResult,
    errors=("invalid_settings",),
)
def server_settings_save(ctx: OpContext, inp: ServerSaveInput) -> ServerSaveResult:
    c = ctx.container
    args = ["host=" + inp.host.strip(), "port=" + inp.port.strip(), "mtu=" + inp.mtu.strip()]
    args += ["keepalive=" + inp.keepalive.strip(), "allowed=" + inp.client_allowed_ips.strip()]
    try:
        res = json.loads(c.helper("server-save", *args, timeout=60))
    except (HelperError, ValueError) as e:
        ctx.log_action("server_settings", result="error: %s" % e)
        raise CoreError("invalid_settings", str(e), status=400) from e
    ctx.log_action("server_settings", result="ok", host=inp.host, port=inp.port)
    c.helper_client.invalidate()
    c.status.drop()
    return ServerSaveResult(profiles_changed=res["profiles_changed"], port_note=port_mismatch(c))


def vpn_base(container: Container) -> str:
    """OpsDesk's address inside the VPN, on its own port: every device reaches it without DNS."""
    cfg = container.config
    subnet = str(container.helper_client.info().get("vpn_subnet") or "")
    try:
        host = str(next(ipaddress.ip_network(subnet, strict=False).hosts()))
    except StopIteration, ValueError:
        host = cfg.server_name or "localhost"
    return "%s://%s:%d" % ("http" if cfg.backend == "fake" else "https", host, cfg.app_port)


def effective_canonical(container: Container) -> str:
    """The one canonical app address: the explicit setting when valid, else
    https://<server>.<zone>:<port> when a zone certificate is installed and the
    name resolves, else "" (no redirect). Cached for a minute."""
    cfg = container.config
    if cfg.canonical_url:
        return canonicalmod.normalize_canonical(cfg.canonical_url)
    cert = cached("cert-status", lambda: container.helper_client.json("cert-status"), ttl=60) or {}
    return canonicalmod.default_canonical(
        cfg.server_name, cfg.app_port, cert, int(time.time()), zone=cert.get("zone") or ""
    )
