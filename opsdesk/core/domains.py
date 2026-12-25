"""Internal domains: each with its own names, Cloudflare key and Let's Encrypt certificate (Flask-free).

The first domain is the main one: this app's own address and certificate are in it. The helper keeps
the keys, tests each one against Cloudflare before saving it, and never prints them.
"""

import json
import logging
from dataclasses import dataclass, field
from typing import Any

from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class DomainsInput:
    pass


@dataclass(frozen=True)
class DomainsResult:
    enabled: bool
    domains: list[dict[str, Any]]
    time: int


@dataclass(frozen=True)
class DomainInput:
    domain: str


@dataclass(frozen=True)
class DomainAddInput:
    domain: str
    token: str = field(default="", metadata={"secret": True})
    no_certificate: bool = False
    devices: bool = False


@dataclass(frozen=True)
class DomainSetInput:
    domain: str
    devices: bool = False


@dataclass(frozen=True)
class DomainKeyInput:
    domain: str
    token: str = field(default="", metadata={"secret": True})


@dataclass(frozen=True)
class DomainResult:
    domain: str
    has_key: bool = False
    changed: bool = False


@dataclass(frozen=True)
class DomainFilesResult:
    domain: str
    certificate: str
    private_key: str


def _run(
    ctx: OpContext, command: str, domain: str, *args: str, token: str = "", timeout: int = 150, **note: Any
) -> dict[str, Any]:
    """One helper command about one domain, logged. The key goes on stdin, never on a command line."""
    zone = domain.strip().lower().rstrip(".")
    action = command.replace("-", "_")
    try:
        res: dict[str, Any] = json.loads(
            ctx.container.helper(
                command, "zone=" + zone, *args, input=token.strip().encode(), timeout=timeout
            )
        )
    except (HelperError, ValueError) as e:
        ctx.log_action(action, result="error: %s" % e, domain=zone)
        raise CoreError("helper_failed", str(e), status=400) from e
    finally:
        ctx.drop_state("cert-status", "zone-status", "domains-status")
    ctx.log_action(action, result="ok", domain=zone, **note)
    return res


@operation(
    "domains.list",
    mode="read",
    summary="Internal domains with their names, Cloudflare key (has_key only) and certificate.",
    input_type=DomainsInput,
    output_type=DomainsResult,
    errors=("helper_failed",),
)
def domains_list(ctx: OpContext, _inp: DomainsInput) -> DomainsResult:
    try:
        res = ctx.container.helper_client.json("domains-status")
    except (HelperError, ValueError) as e:
        raise CoreError("helper_failed", "Could not read the domains: %s" % e, status=502) from e
    return DomainsResult(
        enabled=bool(res.get("enabled")),
        domains=list(res.get("domains") or []),
        time=int(ctx.container.clock.time()),
    )


@operation(
    "domains.add",
    mode="write",
    summary="Add an internal domain after testing its Cloudflare key (or, without one, the saved keys).",
    input_type=DomainAddInput,
    output_type=DomainResult,
    errors=("helper_failed",),
)
def domains_add(ctx: OpContext, inp: DomainAddInput) -> DomainResult:
    args = (["nokey=1"] if inp.no_certificate else []) + (["devices=1"] if inp.devices else [])
    res = _run(ctx, "domain-add", inp.domain, *args, token=inp.token)
    return DomainResult(domain=str(res["zone"]), has_key=bool(res.get("has_key")))


@operation(
    "domains.set",
    mode="write",
    summary="Choose whether device names answer in a further domain too.",
    input_type=DomainSetInput,
    output_type=DomainResult,
    errors=("helper_failed",),
)
def domains_set(ctx: OpContext, inp: DomainSetInput) -> DomainResult:
    on = "1" if inp.devices else "0"
    res = _run(ctx, "domain-set", inp.domain, "devices=" + on, devices="on" if inp.devices else "off")
    return DomainResult(domain=str(res["zone"]))


@operation(
    "domains.set_key",
    mode="write",
    summary="Replace a domain's Cloudflare key; it is kept only when it can change that domain.",
    input_type=DomainKeyInput,
    output_type=DomainResult,
    errors=("helper_failed",),
)
def domains_set_key(ctx: OpContext, inp: DomainKeyInput) -> DomainResult:
    res = _run(ctx, "domain-key", inp.domain, token=inp.token)
    return DomainResult(domain=str(res["zone"]), has_key=True)


@operation(
    "domains.remove",
    mode="write",
    summary="Remove a further domain with its names, key and certificate.",
    input_type=DomainInput,
    output_type=DomainResult,
    errors=("helper_failed",),
)
def domains_remove(ctx: OpContext, inp: DomainInput) -> DomainResult:
    res = _run(ctx, "domain-remove", inp.domain)
    return DomainResult(domain=str(res["zone"]))


@operation(
    "domains.certificate",
    mode="write",
    summary="Get or renew one domain's Let's Encrypt certificate (*.domain and domain).",
    input_type=DomainInput,
    output_type=DomainResult,
    errors=("helper_failed",),
)
def domains_certificate(ctx: OpContext, inp: DomainInput) -> DomainResult:
    res = _run(ctx, "cert-renew", inp.domain, timeout=330)
    return DomainResult(domain=inp.domain, has_key=True, changed=bool(res.get("changed")))


@operation(
    "domains.certificate_files",
    mode="write",
    summary="A domain's certificate and private key as text, to use on another machine (logged).",
    input_type=DomainInput,
    output_type=DomainFilesResult,
    errors=("helper_failed",),
)
def domains_certificate_files(ctx: OpContext, inp: DomainInput) -> DomainFilesResult:
    res = _run(ctx, "cert-files", inp.domain)
    return DomainFilesResult(domain=str(res["zone"]), certificate=res["cert"], private_key=res["key"])
