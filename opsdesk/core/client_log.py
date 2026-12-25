"""Errors the interface (or the Windows app) ran into, written to the server's log (Flask-free).

A browser's own failures (a panel that crashed, a request that could not be read) are otherwise only
in a console nobody looks at. One line per report on the `opsdesk.client` logger: every field cut short,
control characters removed and one-time codes masked; at most RATE reports per WINDOW seconds for one
signed-in browser. It always answers ok: a report that is dropped must never become a second error.
"""

import collections
import logging
import re
import threading
from dataclasses import dataclass

from opsdesk.core.context import OpContext
from opsdesk.core.logs import mask
from opsdesk.core.registry import operation
from opsdesk.core.stores import logs_store
from opsdesk.logging_setup import mask_codes

log = logging.getLogger("opsdesk.client")

RATE = 20
WINDOW = 600.0
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
_lock = threading.Lock()
_sent: dict[str, collections.deque[float]] = {}


@dataclass(frozen=True)
class ReportErrorInput:
    where: str
    message: str
    stack: str = ""
    version: str = ""
    app: str = "web"


@dataclass(frozen=True)
class ReportErrorResult:
    ok: bool


def _clean(text: object, most: int) -> str:
    """One line: control characters (line breaks too) become spaces; codes in links and every secret the
    central log hides are masked here too, as this also goes to the container log."""
    return mask_codes(_CONTROL.sub(" ", mask(str(text or "")[: most * 2]))).strip()[:most]


def _allowed(key: str, now: float) -> bool:
    with _lock:
        times = _sent.setdefault(key, collections.deque())
        while times and now - times[0] > WINDOW:
            times.popleft()
        if len(times) >= RATE:
            return False
        times.append(now)
        if len(_sent) > 1000:  # bounded: forget browsers that went quiet
            for k in [k for k, t in _sent.items() if not t or now - t[-1] > WINDOW]:
                _sent.pop(k, None)
        return True


_PAGE_APPS = {"web": "web", "windows": "windows", "android": "android", "app": "windows"}


@operation(
    "client.report_error",
    mode="write",
    summary="Write an error the interface ran into to the server's log (rate-limited, always ok).",
    input_type=ReportErrorInput,
    output_type=ReportErrorResult,
    errors=("invalid_input",),
)
def report_error(ctx: OpContext, inp: ReportErrorInput) -> ReportErrorResult:
    key = "sid:" + ctx.sid if ctx.sid else "ip:" + str(ctx.ip)
    if _allowed(key, ctx.container.clock.monotonic()):
        app_raw = _clean(inp.app, 20).lower() or "web"
        app = _PAGE_APPS.get(app_raw, "web")
        where = _clean(inp.where, 200) or "-"
        message = _clean(inp.message, 300) or "-"
        stack = str(inp.stack or "")[:2000]
        stack_clean = _clean(inp.stack, 1500)
        device = str((ctx.app_token or {}).get("device") or "")[:64]
        entry = {
            "at": float(ctx.container.clock.time()),
            "app": app,
            "device": device,
            "version": _clean(inp.version, 40),
            "level": "error",
            "part": "page",
            "text": "%s: %s%s" % (where, message, "\n" + stack if stack else ""),
            "ref": None,
        }
        logs_store(ctx.container).add([entry], now=entry["at"])
        log.warning(
            "client error app=%s version=%s user=%s where=%s: %s | stack: %s",
            _clean(inp.app, 20) or "web",
            _clean(inp.version, 40) or "-",
            _clean(ctx.actor, 60) or "-",
            where,
            message,
            stack_clean or "-",
            extra={"no_store": True},
        )
    return ReportErrorResult(ok=True)
