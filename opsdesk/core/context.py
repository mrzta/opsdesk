"""Execution context passed to every opsdesk.core operation (Flask-free)."""

from dataclasses import dataclass
from typing import Any

from opsdesk.container import Container
from opsdesk.services.cache import invalidate


@dataclass
class OpContext:
    container: Container
    actor: str = ""
    ip: str = "-"
    sid: str = ""
    app_token: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        if self.actor == "":
            self.actor = "-" if self.container.config.auth == "password" else "internal"

    def log_action(self, action: str, name: str = "", result: str = "ok", **extra: Any) -> None:
        self.container.actionlog.record(
            action,
            user=self.actor,
            ip=self.ip,
            name=name,
            result=result,
            **extra,
        )

    def drop_state(self, *cache_keys: str) -> None:
        self.container.status.drop()
        self.container.helper_client.invalidate()
        invalidate(*cache_keys)
