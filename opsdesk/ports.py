"""The interfaces the services depend on. Concrete implementations live in opsdesk.adapters
(and in tests); services never import them, they are handed one at construction."""

import time
from typing import Protocol


class Helper(Protocol):
    """Runs one privileged subcommand and returns its output (bytes when binary=True).
    Raises opsdesk.errors.HelperError when the operation fails."""

    def __call__(
        self, *args: str, binary: bool = False, timeout: int = 150, input: bytes | None = None
    ) -> str | bytes: ...


class Clock(Protocol):
    def time(self) -> float: ...
    def monotonic(self) -> float: ...
    def sleep(self, seconds: float) -> None: ...


class SystemClock:
    def time(self):
        return time.time()

    def monotonic(self):
        return time.monotonic()

    def sleep(self, seconds):
        time.sleep(seconds)
