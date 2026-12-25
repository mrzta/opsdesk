"""The Services page: checks that run every minute from this server, their history, and DNS lookups
(Flask-free). Definitions and results live in history.db (opsdesk/service_checks_store.py)."""

import json
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from typing import Any

from opsdesk.core.context import OpContext
from opsdesk.core.docker import ContainersInput, containers
from opsdesk.core.errors import CoreError
from opsdesk.core.patching import host_or_404
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError

log = logging.getLogger(__name__)
SERVICE_ID_RE = re.compile(r"^svc-[0-9a-f]{8}$")
PUBLIC_DNS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")


@dataclass(frozen=True)
class ServiceSaveInput:
    """kind: web, tcp, ping or dns. Empty service_id adds a check, else that one is changed."""

    kind: str
    address: str
    service_id: str = ""
    name: str = ""
    port: str = ""
    expected: str = ""
    text: str = ""
    insecure: bool = False
    record: str = "A"
    server: str = ""
    answer: str = ""
    link: str = ""
    section: str = ""
    icon: str = ""


@dataclass(frozen=True)
class ServiceSaveResult:
    check: dict[str, Any]
    state: str
    detail: str


@dataclass(frozen=True)
class ServiceIdInput:
    service_id: str


@dataclass(frozen=True)
class ServiceRunResult:
    name: str
    state: str
    detail: str


@dataclass(frozen=True)
class ServiceRemoveResult:
    service_id: str


@dataclass(frozen=True)
class ServicePauseInput:
    service_id: str
    paused: bool


@dataclass(frozen=True)
class ServiceDetailResult:
    check: dict[str, Any]
    history: dict[str, Any]


@dataclass(frozen=True)
class FindAppsInput:
    host_id: str


@dataclass(frozen=True)
class FindAppsResult:
    apps: list[dict[str, Any]]


def app_name(container: dict[str, Any]) -> str:
    """A name for people: media-jellyfin-1 of the stack media is Jellyfin."""
    name = str(container.get("service") or container["name"])
    words = re.sub(r"[-_.]+", " ", name).strip() or str(container["name"])
    return words[:1].upper() + words[1:]


@dataclass(frozen=True)
class DnsLookupInput:
    name: str
    record: str = "A"
    server: str = ""


@dataclass(frozen=True)
class DnsLookupResult:
    name: str
    type: str
    rows: list[dict[str, Any]]


def _get(ctx: OpContext, service_id: str) -> dict[str, Any]:
    check = None
    if SERVICE_ID_RE.match(service_id or ""):
        check = ctx.container.service_checks.store.get(service_id)
    if check is None:
        raise CoreError("not_found", "No such service check.", status=404)
    res: dict[str, Any] = check
    return res


@operation(
    "services.save",
    mode="write",
    summary="Add a check that runs every minute (website, port, ping or DNS name), or change one.",
    input_type=ServiceSaveInput,
    output_type=ServiceSaveResult,
    errors=("not_found", "invalid_service", "helper_failed"),
)
def save_service(ctx: OpContext, inp: ServiceSaveInput) -> ServiceSaveResult:
    if inp.service_id:
        _get(ctx, inp.service_id)
    act = "service_change" if inp.service_id else "service_add"
    svc = ctx.container.service_checks
    try:
        row = svc.save(asdict(inp), inp.service_id)
    except ValueError as e:
        raise CoreError("invalid_service", str(e), status=400) from e
    except (HelperError, OSError) as e:
        ctx.log_action(act, result="error: %s" % e)
        raise CoreError("helper_failed", str(e), status=502) from e
    ctx.log_action(act, name=row["name"], target=row["target"], kind=row["kind"])
    last = svc.store.latest(row["id"]) or {}
    return ServiceSaveResult(check=row, state=str(last.get("state")), detail=str(last.get("detail") or ""))


@operation(
    "services.try",
    mode="read",
    summary="Run a check once from the form's fields, without saving it.",
    input_type=ServiceSaveInput,
    output_type=ServiceRunResult,
    errors=("invalid_service", "helper_failed"),
)
def try_service(ctx: OpContext, inp: ServiceSaveInput) -> ServiceRunResult:
    try:
        check, got = ctx.container.service_checks.try_form(asdict(inp))
    except ValueError as e:
        raise CoreError("invalid_service", str(e), status=400) from e
    except (HelperError, OSError) as e:
        raise CoreError("helper_failed", str(e), status=502) from e
    return ServiceRunResult(
        name=check["name"], state="up" if got.get("ok") else "down", detail=str(got.get("detail") or "")
    )


@operation(
    "services.detail",
    mode="read",
    summary="One check with its uptime over 24 hours to 90 days, each day, answer times and outages.",
    input_type=ServiceIdInput,
    output_type=ServiceDetailResult,
    errors=("not_found",),
)
def service_detail(ctx: OpContext, inp: ServiceIdInput) -> ServiceDetailResult:
    return ServiceDetailResult(
        check=_get(ctx, inp.service_id), history=ctx.container.service_checks.history(inp.service_id)
    )


@operation(
    "services.find_apps",
    mode="read",
    summary="Web pages that containers on one managed server offer and the Apps page does not have yet.",
    input_type=FindAppsInput,
    output_type=FindAppsResult,
    errors=("not_found", "not_supported", "docker_failed"),
)
def find_apps(ctx: OpContext, inp: FindAppsInput) -> FindAppsResult:
    host = host_or_404(ctx.container, inp.host_id)
    svc = ctx.container.service_checks
    rows = containers(ctx, ContainersInput(host_id=inp.host_id)).containers
    ask = [
        (port, app_name(c), "/web/index.html" if "plex" in str(c.get("image")) else "")  # its / is no page
        for c in rows
        if not c.get("own")
        for port in c.get("open") or []
    ]
    ask.append((8006, "Proxmox", ""))  # the one server page that is no container
    address = str(host.get("address") or "")
    have = {(c["target"], c["port"]) for c in svc.store.list_checks()}
    ask = [a for a in ask if address and (address, a[0]) not in have][:40]

    def one(a: tuple[int, str, str]) -> dict[str, Any] | None:
        try:
            found: dict[str, Any] | None = svc.find_page(address, *a)
            return found
        except (HelperError, ValueError, OSError) as e:
            log.info("no web page at %s port %s: %s", host["name"], a[0], e)
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        return FindAppsResult(apps=[x for x in pool.map(one, ask) if x])


@operation(
    "services.pause",
    mode="write",
    summary="Stop checking a service for now, or go on.",
    input_type=ServicePauseInput,
    output_type=ServiceRemoveResult,
    errors=("not_found",),
)
def pause_service(ctx: OpContext, inp: ServicePauseInput) -> ServiceRemoveResult:
    check = _get(ctx, inp.service_id)
    ctx.container.service_checks.pause(inp.service_id, inp.paused)
    ctx.log_action("service_pause" if inp.paused else "service_resume", name=check["name"])
    return ServiceRemoveResult(service_id=inp.service_id)


@operation(
    "services.dns_lookup",
    mode="read",
    summary="Ask this VPN's DNS, its upstreams and three public servers for one name, side by side.",
    input_type=DnsLookupInput,
    output_type=DnsLookupResult,
    errors=("lookup_failed",),
)
def dns_lookup(ctx: OpContext, inp: DnsLookupInput) -> DnsLookupResult:
    servers = [s for s in (inp.server.strip(), *PUBLIC_DNS) if s]
    ask = json.dumps({"name": inp.name.strip(), "type": inp.record.strip().upper(), "servers": servers})
    try:
        got = ctx.container.helper_client.json("dns-ask", input=ask.encode(), timeout=30)
    except (HelperError, ValueError) as e:
        raise CoreError("lookup_failed", str(e), status=400) from e
    return DnsLookupResult(name=got["name"], type=got["type"], rows=got["rows"])


@operation(
    "services.check",
    mode="write",
    summary="Run one service check now and return its result.",
    input_type=ServiceIdInput,
    output_type=ServiceRunResult,
    errors=("not_found",),
)
def check_service(ctx: OpContext, inp: ServiceIdInput) -> ServiceRunResult:
    check = _get(ctx, inp.service_id)
    latest = ctx.container.service_checks.run_now(inp.service_id)
    if latest is None:
        raise CoreError("not_found", "No such service check.", status=404)
    state = latest.get("state") or "down"
    ctx.log_action("service_check", name=check["name"], result=state)
    return ServiceRunResult(name=check["name"], state=state, detail=latest.get("detail") or "")


@operation(
    "services.remove",
    mode="write",
    summary="Remove a service check.",
    input_type=ServiceIdInput,
    output_type=ServiceRemoveResult,
    errors=("not_found",),
)
def remove_service(ctx: OpContext, inp: ServiceIdInput) -> ServiceRemoveResult:
    check = _get(ctx, inp.service_id)
    ctx.container.service_checks.remove(inp.service_id)
    ctx.log_action("service_remove", name=check["name"], target=check["target"])
    return ServiceRemoveResult(service_id=inp.service_id)
