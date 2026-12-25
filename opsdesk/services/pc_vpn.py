"""One-time codes that connect a new PC, and the address the server is moving to.

Only a hash of a code is stored. The file is 0600 and written in one step."""

import hashlib
import logging
import secrets
import threading
from collections.abc import Callable
from typing import Any

from opsdesk.jsonstate import read_json, write_json
from opsdesk.ports import Clock
from opsdesk.services.invites import RequestLimiter

log = logging.getLogger(__name__)

CODE_SECS = 900
MAX_CODES = 20
LETTERS = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L


def _hash(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


class PcVpnStore:
    def __init__(self, path: Callable[[], str], clock: Clock):
        self._path, self._clock = path, clock
        self._lock = threading.Lock()
        self.limiter = RequestLimiter(clock.time, 10, 600)

    def _read(self) -> dict[str, Any]:
        data = read_json(self._path(), {}, log, "PC VPN codes", dict)
        now = self._clock.time()
        codes = {h: r for h, r in (data.get("codes") or {}).items() if r["until"] > now}
        return {"codes": codes, "next": data.get("next") or None}

    def _write(self, data: dict[str, Any]) -> None:
        write_json(self._path(), data)

    def new_code(self, device: str) -> tuple[str, int]:
        """A code for this device; an earlier one for it stops working."""
        code = "".join(secrets.choice(LETTERS) for _ in range(16))
        until = int(self._clock.time()) + CODE_SECS
        with self._lock:
            data = self._read()
            codes = {h: r for h, r in data["codes"].items() if r["device"] != device}
            codes = dict(list(codes.items())[-(MAX_CODES - 1) :])
            data["codes"] = codes | {_hash(code): {"device": device, "until": until}}
            self._write(data)
        return "-".join(code[i : i + 4] for i in range(0, 16, 4)), until

    def use_code(self, code: str) -> str | None:
        """The device the code was made for, once."""
        code = str(code).upper().replace("-", "").replace(" ", "")
        with self._lock:
            data = self._read()
            row = data["codes"].pop(_hash(code), None)
            if row is None:
                return None
            self._write(data)
            return str(row["device"])

    def next_place(self) -> dict[str, str] | None:
        return self._read()["next"]

    def set_next(self, place: dict[str, str] | None) -> None:
        with self._lock:
            self._write(self._read() | {"next": place})
