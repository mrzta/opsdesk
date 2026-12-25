"""Where a file waits while it passes through this server (Flask-free).

An upload, or a copy to S3, is held for a moment before it goes on. Small ones stay in memory; the rest
go to a folder in the state volume, never /tmp, which the compose files keep small and in memory. The
free space is checked first, and whatever is left there after a restart is cleared at start-up.
"""

import contextlib
import logging
import os
import shutil
import tempfile
from typing import Any

from opsdesk.core.errors import CoreError
from opsdesk.formatting import human_bytes

log = logging.getLogger(__name__)

IN_MEMORY = 8 * 1024 * 1024  # held in memory up to this size; larger goes to the folder
KEEP_FREE = 512 * 1024 * 1024  # never fill the state volume: history, keys and settings live there too


def folder(container: Any) -> str:
    path = container.config.path("spool")
    os.makedirs(path, 0o700, exist_ok=True)
    return path


CHECK_EVERY = 4 * 1024 * 1024  # while writing, check free space at most once per this many bytes


def require_space(container: Any, remaining: int, total: int = 0) -> None:
    """Refuse when `remaining` bytes would leave less than KEEP_FREE on the state volume."""
    free = shutil.disk_usage(folder(container)).free
    remaining = max(0, int(remaining))
    if remaining > free - KEEP_FREE:
        shown = int(total) if total else remaining
        if shown:
            message = "This server has %s free, not enough to pass on %s." % (
                human_bytes(max(0, free)),
                human_bytes(shown),
            )
        else:
            message = "This server has only %s free; OpsDesk keeps %s free for its own files." % (
                human_bytes(max(0, free)),
                human_bytes(KEEP_FREE),
            )
        raise CoreError("no_space", message, status=507)


def make_room(container: Any, size: int) -> None:
    """Refuse before anything is written when `size` bytes would not fit."""
    if size <= IN_MEMORY:
        return
    require_space(container, size, size)


def spooled(container: Any, size: int = 0, in_memory: int = IN_MEMORY) -> Any:
    """A temporary file for `size` bytes: in memory up to `in_memory`, then in the folder. It has no
    name on disk, so it is gone when it is closed or the process ends."""
    make_room(container, size)
    return tempfile.SpooledTemporaryFile(max_size=in_memory, mode="w+b", dir=folder(container))


def clear(container: Any) -> int:
    """Remove what an earlier run left; called once when the web server starts."""
    path = folder(container)
    gone = 0
    for name in os.listdir(path):
        full = os.path.join(path, name)
        with contextlib.suppress(OSError):
            if os.path.isdir(full) and not os.path.islink(full):
                shutil.rmtree(full)
            else:
                os.remove(full)
            gone += 1
    if gone:
        log.info("cleared %d leftovers from %s", gone, path)
    return gone
