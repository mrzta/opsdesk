"""OpsDesk release checks: settings and the last check (Flask-free).

OpsDesk runs in Docker and updates by pulling the image; the app only reports when a
newer release exists and how to install it (`docker compose pull && docker compose up -d`).
"""

import logging
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any

from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.logging_setup import degraded

log = logging.getLogger(__name__)

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


# ---------------------------------------------------------------- operation types
@dataclass(frozen=True)
class EmptyInput:
    pass


@dataclass(frozen=True)
class UpdatesOverviewResult:
    settings: dict[str, Any]
    check: dict[str, Any]
    installed: str


@dataclass(frozen=True)
class UpdateSettingsInput:
    server_url: str = ""
    repo: str = ""
    include_prereleases: bool = False
    token: str = ""
    token_clear: bool = False
    save_anyway: bool = False


@dataclass(frozen=True)
class UpdateSettingsResult:
    server: str
    repo: str


@dataclass(frozen=True)
class UpdateCheckResult:
    check: dict[str, Any]


# ---------------------------------------------------------------- operations
@operation(
    "updates.overview",
    mode="read",
    summary="Read update source settings and the last release check.",
    input_type=EmptyInput,
    output_type=UpdatesOverviewResult,
)
def overview(ctx: OpContext, _inp: EmptyInput) -> UpdatesOverviewResult:
    c = ctx.container
    svc = c.updates
    cfg = svc.load_settings()
    return UpdatesOverviewResult(
        settings={**cfg, "has_token": bool(cfg["token"]), "token": ""},
        check=svc.current_view(cfg.get("last_check")),
        installed=c.config.version,
    )


@operation(
    "updates.save_settings",
    mode="write",
    summary="Validate and save the update source (server URL, repository, token) after trying it.",
    input_type=UpdateSettingsInput,
    output_type=UpdateSettingsResult,
    errors=("invalid_server_url", "invalid_repo", "source_unreachable"),
)
def save_settings(ctx: OpContext, inp: UpdateSettingsInput) -> UpdateSettingsResult:
    svc = ctx.container.updates
    cfg = svc.load_settings()
    server = inp.server_url.strip().rstrip("/")
    repo = inp.repo.strip()
    p = urllib.parse.urlparse(server)
    if server and (p.scheme not in ("http", "https") or not p.netloc):
        raise CoreError("invalid_server_url", "Server URL must be an http(s) URL.", status=400)
    if repo and not _REPO_RE.match(repo):
        raise CoreError("invalid_repo", "Repository must look like owner/name.", status=400)
    cfg["server_url"], cfg["repo"] = server, repo
    cfg["own_source"] = bool(server and repo)
    cfg["include_prereleases"] = inp.include_prereleases
    if inp.token_clear:
        cfg["token"] = ""
    elif inp.token.strip():
        cfg["token"] = inp.token.strip()
    if server and repo and not inp.save_anyway:
        try:
            svc.fetch_releases(cfg)
        except Exception as e:  # noqa: BLE001 - any failure means "this source does not work"
            degraded(log, "reading releases from %s" % server, e)
            raise CoreError(
                "source_unreachable",
                "Not saved: could not read releases from %s (%s)." % (server, e),
                status=400,
            ) from e
    svc.save_settings(cfg)
    ctx.log_action(
        "updates_settings",
        result="ok",
        server=server or "-",
        repo=repo or "-",
        token="set" if cfg["token"] else "none",
    )
    return UpdateSettingsResult(server=server, repo=repo)


@operation(
    "updates.check",
    mode="write",
    summary="Check the update source for a newer release now.",
    input_type=EmptyInput,
    output_type=UpdateCheckResult,
)
def check(ctx: OpContext, _inp: EmptyInput) -> UpdateCheckResult:
    view = ctx.container.updates.check(force=True)
    ctx.log_action(
        "updates_check",
        result="error: %s" % view["error"] if view.get("error") else "ok",
        latest=(view.get("latest") or {}).get("version", "-"),
    )
    return UpdateCheckResult(check=view)
