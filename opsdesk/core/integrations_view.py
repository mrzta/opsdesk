"""The Settings -> Integrations part's state for the Settings index and live `settings` record
(Flask-free). Every source is guarded so one failing integration never blanks Settings; secrets
never appear here."""

import logging
from typing import Any

from opsdesk.container import Container
from opsdesk.core import container_registry as core_registry
from opsdesk.formatting import guard, plural

log = logging.getLogger(__name__)


def integrations_state(container: Container) -> dict[str, Any]:
    reg_n = guard(
        log,
        "settings summary: registry connections",
        lambda: len(core_registry.ensure_connections(container)),
        0,
    )
    ai_key = guard(
        log,
        "settings summary: AI assistant",
        lambda: bool(container.ai.load_settings().get("key_set")),
        False,
    )
    parts = [
        "Container registry: %s" % (plural(reg_n, "connection") if reg_n else "not set up"),
        "AI assistant: %s" % ("key saved" if ai_key else "not connected"),
    ]
    if reg_n or ai_key:
        return {
            "key": "integrations",
            "label": "Configured",
            "tone": "ok",
            "since": 0,
            "detail": " · ".join(parts),
        }
    return {
        "key": "integrations",
        "label": "Not set up",
        "tone": "idle",
        "since": 0,
        "detail": " · ".join(parts),
    }
