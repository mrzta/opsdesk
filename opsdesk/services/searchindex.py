"""Names remembered for the command palette: S3 buckets and registry repositories.

Listing them takes a call to the remote service, so the palette never does that. The S3 and Registry pages
note what they just listed (names only, no secrets), and the palette searches those notes. They are kept in
memory and in a small file so a restart does not forget them.
"""

import json
import logging
import os
import tempfile
import threading
from collections.abc import Callable

from opsdesk.logging_setup import warn_once

log = logging.getLogger(__name__)


class SearchIndex:
    def __init__(self, path: Callable[[], str]):
        self._path = path
        self._lock = threading.Lock()
        self._data: dict[str, dict[str, list[str]]] | None = None

    def _load(self) -> dict[str, dict[str, list[str]]]:
        if self._data is None:
            try:
                with open(self._path()) as f:
                    raw = json.load(f)
            except FileNotFoundError:
                raw = {}
            except (OSError, ValueError) as e:
                warn_once(
                    log,
                    "read",
                    "search index %s unreadable, starting empty: %s: %s",
                    self._path(),
                    type(e).__name__,
                    e,
                )
                raw = {}
            self._data = (
                {k: v for k, v in raw.items() if isinstance(v, dict)} if isinstance(raw, dict) else {}
            )
        return self._data

    def remember(self, kind: str, conn_id: str, names) -> None:
        """Note the names listed for one connection; a no-op when nothing changed."""
        names = sorted({str(n) for n in names})[:500]
        with self._lock:
            data = self._load()
            if data.get(kind, {}).get(conn_id) == names:
                return
            data.setdefault(kind, {})[conn_id] = names
            self._save(data)

    def forget(self, kind: str, conn_id: str) -> None:
        with self._lock:
            data = self._load()
            if data.get(kind, {}).pop(conn_id, None) is not None:
                self._save(data)

    def names(self, kind: str) -> dict[str, list[str]]:
        with self._lock:
            return {k: list(v) for k, v in self._load().get(kind, {}).items()}

    def _save(self, data) -> None:
        path = self._path()
        try:
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".search-")
            with os.fdopen(fd, "w") as f:
                json.dump(data, f)
            os.replace(tmp, path)
        except OSError as e:  # the memory copy still serves this process
            warn_once(log, "write", "search index not saved: %s", e)
