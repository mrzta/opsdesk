"""Typed domain errors raised by opsdesk.core operations (Flask-free)."""

from typing import Any


class CoreError(Exception):
    """A domain or validation error from an operation, carrying a stable code and HTTP status."""

    def __init__(
        self,
        code: str,
        message: str,
        status: int = 400,
        *,
        extra: dict[str, Any] | None = None,
        **fields: Any,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.extra: dict[str, Any] = dict(extra or {})
        self.extra.update(fields)
        for key, value in self.extra.items():
            setattr(self, key, value)

    def __str__(self) -> str:
        return self.message
