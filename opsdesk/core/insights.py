"""Needs attention + setup checklist: collects the facts and runs the checks in
opsdesk.services.insights (Flask-free)."""

import logging
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from opsdesk import alerts as alertmod
from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.links import link_troubles
from opsdesk.core.registry import operation
from opsdesk.core.stores import history_store
from opsdesk.services import canonical as canonicalmod
from opsdesk.services.cache import _cache, cached
from opsdesk.services.homenet import title
from opsdesk.services.insights import evaluate

log = logging.getLogger("opsdesk.insights")

CACHE_KEY = "insights"
CACHE_SECS = 30.0
ID_RE = re.compile(r"^[A-Za-z0-9:._-]{1,100}$")
EMPTY: dict[str, Any] = {"findings": [], "dismissed": [], "checklist": None}


def effective_canonical(container: Container) -> str:
    """The one canonical app address: the explicit setting when valid, else
    https://<server>.<zone>:<port> when a zone certificate is installed and the
    name resolves, else "" (no redirect, no canonical host to show). Cached via
    the cert-status facts for a minute."""
    cfg = container.config
    explicit = canonicalmod.normalize_canonical(cfg.canonical_url)
    if cfg.canonical_url:
        return explicit
    cert = cached("cert-status", lambda: container.helper_client.json("cert-status"), ttl=60) or {}
    return canonicalmod.default_canonical(
        cfg.server_name, cfg.app_port, cert, int(time.time()), zone=cert.get("zone") or ""
    )


def collect_facts(container: Container) -> dict[str, Any]:
    """Every fact the checks use. Helper calls run side by side; one that fails is left
    out (and logged) so only the checks that need it are skipped."""
    c = container
    client = c.helper_client
    facts: dict[str, Any] = {}

    def fetch(name: str, fn: Any) -> Any:
        try:
            return fn()
        except Exception as e:  # noqa: BLE001 - see above
            log.warning("insights fact %s unavailable: %s: %s", name, type(e).__name__, e)
            return None

    helper_calls = {
        "snap": c.status.snapshot,
        "net": lambda: client.json("net-status"),
        "cert": lambda: client.json("cert-status"),
        "links": lambda: client.json("links-status"),
        # Shared with the Overview's DNS column: one query-log scan a minute, not one per view.
        "dns_bypass": lambda: cached("dns-bypass", lambda: client.json("dns-bypass-status"), ttl=60),
    }
    with ThreadPoolExecutor(max_workers=len(helper_calls)) as pool:
        futures = {k: pool.submit(fetch, k, fn) for k, fn in helper_calls.items()}
    got = {k: f.result() for k, f in futures.items()}
    if isinstance(got["snap"], dict):
        facts["wg_up"] = bool((got["snap"].get("interface") or {}).get("up"))
        facts["clients"] = got["snap"]["clients"]
    for key in ("net", "cert", "dns_bypass"):
        if isinstance(got[key], dict):
            facts[key] = got[key]
    if isinstance(got["links"], dict):
        facts["links"] = link_troubles(got["links"])
    new = fetch("home", lambda: [{"name": title(d), "ip": d["ip"]} for d in c.home.newcomers()])
    facts["home_new"] = new or []
    seen = fetch("last_seen", lambda: history_store(c).last_seen())
    if seen is not None:
        facts["last_seen"] = seen
    update = fetch("update", lambda: c.updates.current_view(c.updates.load_settings().get("last_check")))
    facts["update"] = update or {}  # no check yet: nothing to report
    facts["canonical_url"] = fetch("canonical", lambda: effective_canonical(c)) or ""
    facts["patch_hosts"] = fetch("patch_hosts", lambda: _patch_facts(c)) or []
    facts["security"] = fetch("security", lambda: _security_bad(c)) or []
    facts["access"] = fetch("access", lambda: _access_facts(c)) or []
    dest = fetch(
        "alerts", lambda: alertmod.enabled_destinations(alertmod.load_settings(c.config.alerts_file))
    )
    if dest is not None:
        facts["alert_destinations"] = dest
    return facts


def _security_bad(container: Container) -> list[dict[str, Any]]:
    from opsdesk.core import security_center

    return security_center.bad_for_insights(container)


def _access_facts(container: Container) -> list[dict[str, Any]]:
    from opsdesk.core import security_center

    return security_center.access_for_insights(container)


def _patch_facts(container: Container) -> list[dict[str, Any]]:
    """Patching roll-up facts from the DB only (no helper calls, no SSH)."""
    svc = container.patching
    svc.ensure_local()
    out = []
    for host in svc.store.hosts():
        if host.get("transport") == "app":
            continue
        snap = svc.latest(host["id"])
        payload = (snap or {}).get("payload") or {}
        runs = svc.store.runs(host["id"], 3)
        stacks = payload.get("stacks") or []
        ctx = svc.host_context(payload)
        debt = ctx["debt"]
        out.append(
            {
                "id": host["id"],
                "name": host["name"],
                "unsupported": not host.get("supported", 1),
                "unsupported_reason": host.get("unsupported_reason") or "",
                "reachable": bool(snap and snap.get("ok", True)),
                "never_checked": snap is None,
                "error": (snap or {}).get("error") or "",
                "gone": svc.pve.gone(host, snap),
                "security": int((payload.get("pending") or {}).get("security") or 0),
                "restarting": svc.restarting(host["id"]),
                "reboot_required": bool((payload.get("reboot") or {}).get("required")),
                "reboot_packages": (payload.get("reboot") or {}).get("packages") or [],
                "reboot_debt_days": debt["days"] if debt and debt["since"] else None,
                "reboot_debt_limit": int(
                    (svc.policy_of(host).get("notify") or {}).get("reboot_debt_days", 14) or 0
                ),
                "last_failed": bool(runs and runs[0]["result"] == "failed"),
                "drives": payload.get("drives") or {},
                "adopt_present": bool((payload.get("handmade") or {}).get("present")),
                "stacks_to_update": sum(
                    1
                    for s in stacks
                    if s.get("mode") == "notify"
                    and not s.get("protected")
                    and any(i.get("update_available") for i in s.get("images") or [])
                ),
            }
        )
    return out


def build_report(container: Container) -> dict[str, Any]:
    c = container
    state = c.insights.load()
    facts = collect_facts(c)
    report = evaluate(facts, int(c.clock.time()), state)
    try:
        c.insights.save_state(report)
    except OSError as e:
        log.warning("insights.json not saved: %s", e)
    return report


def _cache_key(container: Container) -> str:
    return CACHE_KEY + ":" + str(container.config.state)


def insights_view(container: Container) -> dict[str, Any]:
    """The cached report, or an empty one: the Overview must render even if this breaks."""
    try:
        return {**EMPTY, **cached(_cache_key(container), lambda: build_report(container), ttl=CACHE_SECS)}
    except Exception as e:  # noqa: BLE001
        log.warning("insights failed: %s: %s", type(e).__name__, e)
        return dict(EMPTY)


def forget_cached_report() -> None:
    _cache.pop(CACHE_KEY, None)
    for key in [k for k in _cache if k.startswith(CACHE_KEY + ":")]:
        _cache.pop(key, None)


@dataclass(frozen=True)
class InsightsInput:
    pass


@dataclass(frozen=True)
class InsightsResult:
    findings: list[dict[str, Any]] = field(default_factory=list)
    dismissed: list[dict[str, Any]] = field(default_factory=list)
    checklist: dict[str, Any] | None = None


@dataclass(frozen=True)
class InsightIdInput:
    id: str


@dataclass(frozen=True)
class InsightAckResult:
    id: str


@operation(
    "insights.report",
    mode="read",
    summary="Read the needs-attention findings, dismissed findings and setup checklist (cached 30 s).",
    input_type=InsightsInput,
    output_type=InsightsResult,
)
def report(ctx: OpContext, _inp: InsightsInput) -> InsightsResult:
    view = insights_view(ctx.container)
    return InsightsResult(findings=view["findings"], dismissed=view["dismissed"], checklist=view["checklist"])


@operation(
    "insights.dismiss",
    mode="write",
    summary="Dismiss a finding until its situation changes.",
    input_type=InsightIdInput,
    output_type=InsightAckResult,
    errors=("not_found",),
)
def dismiss(ctx: OpContext, inp: InsightIdInput) -> InsightAckResult:
    if not ID_RE.match(inp.id):
        raise CoreError("not_found", "No such finding.", status=404)
    # Fingerprint the finding as it is now, not as cached up to CACHE_SECS ago: a stale
    # fingerprint would not match the next report and the dismissal would not stick.
    forget_cached_report()
    item = next(
        (i for i in insights_view(ctx.container)["findings"] if i["id"] == inp.id and i["dismissible"]),
        None,
    )
    if item is None:
        raise CoreError("not_found", "No such finding.", status=404)
    ctx.container.insights.dismiss(inp.id, item["fingerprint"])
    forget_cached_report()
    ctx.log_action("insight_dismiss", result="ok", id=inp.id)
    return InsightAckResult(id=inp.id)


@operation(
    "insights.restore",
    mode="write",
    summary="Bring a dismissed finding back.",
    input_type=InsightIdInput,
    output_type=InsightAckResult,
    errors=("not_found",),
)
def restore(ctx: OpContext, inp: InsightIdInput) -> InsightAckResult:
    if not ID_RE.match(inp.id):
        raise CoreError("not_found", "No such finding.", status=404)
    ctx.container.insights.restore(inp.id)
    forget_cached_report()
    ctx.log_action("insight_restore", result="ok", id=inp.id)
    return InsightAckResult(id=inp.id)
