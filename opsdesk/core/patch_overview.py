"""Everything the Updates overview page shows, in one stored-data read (docs/PATCHING.md §14)."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.registry import operation
from opsdesk.logging_setup import degraded
from opsdesk.services.patch_overview_attention import build_attention, build_facts
from opsdesk.services.patch_overview_calendar import (
    build_coming_up,
    build_history,
    build_lately,
)
from opsdesk.services.patch_overview_host import build_server
from opsdesk.services.patch_overview_packages import build_containers, build_packages
from opsdesk.services.patch_overview_rows import RUN_KINDS

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class PatchOverviewInput:
    pass


@dataclass(frozen=True)
class PatchOverviewResult:
    time: int
    facts: dict[str, Any]
    attention: list[dict[str, Any]]
    servers: list[dict[str, Any]]
    packages: list[dict[str, Any]]
    containers: list[dict[str, Any]]
    coming_up: list[dict[str, Any]]
    lately: list[dict[str, Any]]
    history: dict[str, Any]


def _tray_version(container: Container) -> str:
    try:
        last = container.updates.load_settings().get("last_check") or {}
        tray = last.get("tray") if isinstance(last, dict) else None
        return str(tray.get("version") or "") if isinstance(tray, dict) else ""
    except Exception:  # noqa: BLE001 - release metadata is optional for this read
        return ""


def build_overview(container: Container, now: int) -> PatchOverviewResult:
    svc = container.patching
    lock = getattr(svc, "_seed_lock", None)
    if lock is not None:
        with lock:
            return _build_overview(container, svc, now)
    return _build_overview(container, svc, now)


def _build_overview(container: Container, svc: Any, now: int) -> PatchOverviewResult:
    svc.ensure_local()
    freezes = svc.freezes.upcoming()
    active_freeze = svc.freezes.active()
    tray_version = _tray_version(container)
    rows = [
        build_server(svc, host, now, tray_version, freezes)
        for host in svc.store.hosts()
        if not host.get("detached")
    ]
    for row in rows:
        row["freeze"] = active_freeze if not row.get("is_windows") else None
    rows.sort(key=lambda r: str(r.get("name") or "").lower())
    last_failure = svc.store.last_failed_run()
    runs = svc.store.recent_runs(10, RUN_KINDS)
    cve_items: list[dict[str, Any]] = []
    cves = getattr(container, "cves", None)
    if cves is not None:
        try:
            cve_items = list(cves.query().get("items") or [])
        except Exception as e:  # noqa: BLE001 - CVE data is optional for the overview
            degraded(log, "updates overview (CVE list)", e)
            cve_items = []
    return PatchOverviewResult(
        time=now,
        facts=build_facts(rows, last_failure, cve_items),
        attention=build_attention(rows, now, cve_items),
        servers=rows,
        packages=build_packages(rows),
        containers=build_containers(rows),
        coming_up=build_coming_up(rows, svc, freezes, now),
        lately=build_lately(runs),
        history=build_history(svc, now),
    )


@operation(
    "patching.overview",
    mode="read",
    summary=(
        "Everything on the Updates overview: servers, packages, containers, attention, calendar and history."
    ),
    input_type=PatchOverviewInput,
    output_type=PatchOverviewResult,
)
def overview(ctx: OpContext, _inp: PatchOverviewInput) -> PatchOverviewResult:
    return build_overview(ctx.container, int(ctx.container.clock.time()))
