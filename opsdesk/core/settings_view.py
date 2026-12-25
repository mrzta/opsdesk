"""Settings in the interface (Flask-free): the index's live record and the Backup,
Certificate and OpsDesk-version parts.

Each part has one state, worked out here: {key, label, tone, since, detail}, tones
ok · warn · bad · wait · idle. Times are timestamps. Secrets never leave the server: tokens
and S3 keys appear only as has_token / a connection's id and name.

Other parts (Alerts, Security, Integrations) add themselves to PARTS from their own modules
with `register_part`, so the index and its `settings` stream record list every part.
"""

import datetime
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from opsdesk.container import Container
from opsdesk.core import server as core_server
from opsdesk.core.context import OpContext
from opsdesk.core.registry import operation
from opsdesk.logging_setup import degraded

log = logging.getLogger(__name__)

DAY = 86400
CERT_WARN = 21 * DAY  # certificate expiring sooner than this: warn
CERT_BAD = 7 * DAY


def _epoch(when: Any) -> int:
    """Seconds, from what the storage server says: ISO 8601 ("2026-12-21T15:17:56.630Z") or a number."""
    text = str(when or "0")
    return int(datetime.datetime.fromisoformat(text).timestamp()) if "T" in text else int(float(text))


def state(key: str, label: str, tone: str, since: int = 0, detail: str = "") -> dict[str, Any]:
    return {"key": key, "label": label, "tone": tone, "since": int(since or 0), "detail": detail}


# (id, label, path under /app/settings, fn(container) -> state); order = index order
PARTS: list[tuple[str, str, str, Callable[[Container], dict[str, Any]]]] = []


def register_part(
    pid: str, label: str, path: str, fn: Callable[[Container], dict[str, Any]], order: int = 50
):
    """Add a Settings part to the index. Parts from other modules call this at import."""
    PARTS[:] = [p for p in PARTS if p[0] != pid]
    PARTS.append((pid, label, path, fn))
    _ORDER[pid] = order
    PARTS.sort(key=lambda p: _ORDER.get(p[0], 50))


_ORDER: dict[str, int] = {}


# ------------------------------------------------------------------ certificate
def _cert_time(v: Any) -> int:
    try:
        return int(v or 0)
    except TypeError, ValueError:
        log.warning("certificate time %r is not a number", v)
        return 0


def certificate_view(container: Container) -> dict[str, Any]:
    cert = core_server.cert_status(container) or {}
    keep = (
        "present",
        "subject",
        "issuer",
        "not_after",
        "zone",
        "email",
        "last_renew",
        "error",
        "token_error",
    )
    out = {k: cert.get(k) for k in keep}
    out["has_token"] = bool(cert.get("token_configured"))
    out["not_after"] = _cert_time(cert.get("not_after_epoch"))
    out["state"] = certificate_state(container, cert)
    return out


def certificate_state(container: Container, cert: dict[str, Any] | None = None) -> dict[str, Any]:
    now = int(container.clock.time())
    if cert is None:
        cert = core_server.cert_status(container) or {}
    if cert.get("error") and not cert.get("present"):
        return state("error", "Can't read the certificate", "bad", detail=str(cert["error"])[:200])
    if not cert.get("present"):
        return state("none", "No certificate", "warn")
    end = _cert_time(cert.get("not_after_epoch"))
    subject, issuer = str(cert.get("subject") or "").strip(), str(cert.get("issuer") or "").strip()
    if subject and subject == issuer:
        return state("self_signed", "Self-signed", "idle", end)
    if end and end - now < 0:
        return state("expired", "Expired", "bad", end)
    if end and end - now < CERT_BAD:
        return state("expiring", "Expires soon", "bad", end)
    if end and end - now < CERT_WARN:
        return state("expiring", "Expires soon", "warn", end)
    return state("ok", "Valid", "ok", end)


# ------------------------------------------------------------------ OpsDesk version
def version_state(container: Container) -> dict[str, Any]:
    try:
        svc = container.updates
        cfg = svc.load_settings()
        check = svc.current_view(cfg.get("last_check")) or {}
    except Exception as e:  # noqa: BLE001
        degraded(log, "OpsDesk version state", e)
        return state("unknown", "Unknown", "idle", detail=str(e)[:200])
    latest = (
        str((check.get("latest") or {}).get("version") or "") if isinstance(check.get("latest"), dict) else ""
    )
    if check.get("update_available"):
        return state(
            "available", "%s available" % latest if latest else "Update available", "warn", detail=latest
        )
    if check.get("error"):
        return state("check_failed", "Can't check for updates", "warn", detail=str(check["error"])[:200])
    return state("current", "Up to date", "ok", detail=container.config.version)


def _alerts_state(container: Container) -> dict[str, Any]:
    from opsdesk.core.alerts_view import build_alerts  # Alerts is phase 5a's module

    return dict(build_alerts(container)["state"])


def _security_state(container: Container) -> dict[str, Any]:
    from opsdesk.core.security import security_state  # Security is phase 5c's module

    return security_state(container)


def _integrations_state(container: Container) -> dict[str, Any]:
    from opsdesk.core.integrations_view import integrations_state  # Integrations is phase 5c's module

    return integrations_state(container)


register_part("alerts", "Alerts", "/settings/alerts", _alerts_state, order=10)
register_part("certificate", "Certificate", "/settings/certificate", lambda c: certificate_state(c), order=30)
register_part("version", "OpsDesk version", "/settings/version", version_state, order=40)
register_part("security", "Signing in", "/settings/security", _security_state, order=50)
register_part("integrations", "Integrations", "/settings/integrations", _integrations_state, order=60)


def summary(container: Container) -> dict[str, Any]:
    """The `settings` record: one state per part, for the index and the stream."""
    parts = []
    for pid, label, path, fn in PARTS:
        try:
            st = fn(container)
        except Exception as e:  # noqa: BLE001 - one part never blanks the index
            degraded(log, "settings part %s" % pid, e)
            st = state("unknown", "Unknown", "idle", detail=str(e)[:200])
        parts.append({"id": pid, "label": label, "path": path, "state": st})
    return {"id": "settings", "parts": parts}


# ------------------------------------------------------------------ operations
@dataclass(frozen=True)
class EmptyInput:
    pass


@dataclass(frozen=True)
class SettingsSummaryResult:
    settings: dict[str, Any]
    time: int


@dataclass(frozen=True)
class SettingsPartResult:
    part: dict[str, Any]
    time: int


@operation(
    "settings.summary",
    mode="read",
    summary="Every Settings part with its one state (the index and the live `settings` record).",
    input_type=EmptyInput,
    output_type=SettingsSummaryResult,
)
def settings_summary(ctx: OpContext, _inp: EmptyInput) -> SettingsSummaryResult:
    return SettingsSummaryResult(settings=summary(ctx.container), time=int(ctx.container.clock.time()))


@operation(
    "settings.certificate",
    mode="read",
    summary="The certificate, its renewal settings (has_token, never the token) and its state.",
    input_type=EmptyInput,
    output_type=SettingsPartResult,
)
def settings_certificate(ctx: OpContext, _inp: EmptyInput) -> SettingsPartResult:
    return SettingsPartResult(part=certificate_view(ctx.container), time=int(ctx.container.clock.time()))
