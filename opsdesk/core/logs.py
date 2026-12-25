"""The central log operations (logs.send, logs.list), masking, and system.log ingestion.

All four apps write into one SQLite store (app `server`, `web`, `windows`, `android`).  Every
line of every app passes through `mask()` before it is stored: WireGuard keys, odk_ tokens,
Bearer/Basic values, password=/token=/key= values, one-time links and everything after `?` in
an address are replaced.  A stack trace keeps its line breaks as `\\n`; other control
characters go and one entry is at most 2000 characters.

`logs.send` is for a signed-in session (with CSRF) or an `exit`/`manage` app token; a `look`
token is refused.  `logs.list` is signed-in only and never for app tokens.
"""

import datetime
import json
import logging
import math
import os
import re
import sqlite3
import stat
from dataclasses import dataclass
from typing import Any

from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.core.stores import logs_store
from opsdesk.logs_store import KEEP_DAYS

log = logging.getLogger(__name__)

MAX_TEXT = 2000
MAX_CALL_BYTES = 256 * 1024
MAX_LINES = 200
REF_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}\Z")
APPS = ("server", "web", "windows", "android")
SEND_APPS = ("windows", "android")
LEVELS = ("info", "warn", "error")
PARTS = frozenset({"vpn", "exit", "update", "agent", "page", "sign-in", "helper", "jobs", "app", "crash"})
MASK = "***"

# ---------------------------------------------------------------- masking (one place for every app)
_WG_KEY = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")
_COOKIE = re.compile(r"(?i)\b((?:set-)?cookie|(?:proxy-)?authorization)([\"']?\s*:)[^\n]+")
_ODK = re.compile(r"\bodk_[A-Za-z0-9._~+/=-]+")
_BEARER = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+")
_ASSIGN = re.compile(
    r"(?i)(?<![\w.-])([\"']?(?:[a-z0-9]+[_.-])*"
    r"(?:passw(?:or)?d|passphrase|passwd|pwd|token|secret|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|key|cookie|authorization)[a-z0-9_.-]*[\"']?\s*[:=]\s*)"
    r"(?:\"[^\"\n]*\"|'[^'\n]*'|(?:(?:bearer|basic)\s+)?[^\s&,;)}\]]+)"
)
_CODES = re.compile(r"(/(?:act|enrol|join|i)/|[?&](?:token|code|key|sig|signature)=)[^/?&\s\"'<>]+", re.I)
_QUERY = re.compile(
    r"(?i)((?:(?<![\w.+-])[a-z][a-z0-9+.-]*://[^\s?#\"'<>]+"
    r"|(?<![\w.])/[^\s?#\"'<>]*"
    r"|(?<![\w.-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:/[^\s?#\"'<>]*)?))\?[^\s\"'<>)\]]*"
)
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029]")
_MASK_RULES = (
    (_QUERY, lambda m: m.group(1) + "?" + MASK),
    (_COOKIE, lambda m: m.group(1) + m.group(2) + " " + MASK),
    (_CODES, lambda m: m.group(1) + MASK),
    (_WG_KEY, lambda _m: MASK),
    (_ODK, lambda _m: MASK),
    (_BEARER, lambda m: m.group(1) + " " + MASK),
    (_ASSIGN, lambda m: m.group(1) + MASK),
)


def _clean_controls(text):
    text = str(text).replace("\r\n", "\n").replace("\r", "\n")
    return _CONTROL.sub("", text)


def mask(text):
    """Mask every secret the contract names, clean control characters (keeping \\n for a
    stack trace) and cap one entry at MAX_TEXT characters."""
    value = _clean_controls(text)
    if len(value) > MAX_TEXT * 4:
        value = value[: MAX_TEXT * 4]
    for pattern, replace in _MASK_RULES:
        value = pattern.sub(replace, value)
    return value[:MAX_TEXT]


# ---------------------------------------------------------------- types
@dataclass(frozen=True)
class LogsSendInput:
    app: str
    lines: tuple[dict[str, Any], ...]
    version: str = ""
    device: str = ""


@dataclass(frozen=True)
class LogsSendResult:
    accepted: int
    repeated: int


@dataclass(frozen=True)
class LogsListInput:
    app: str = ""
    device: str = ""
    level: str = ""
    q: str = ""
    before: int = 0
    after: int = 0
    limit: int = 100


@dataclass(frozen=True)
class LogsListResult:
    lines: list[dict[str, Any]]
    more: bool
    apps: list[str]
    devices: list[str]
    kept_days: int
    total: int


def _field(value, most):
    return _clean_controls(value or "").strip()[:most]


def _invalid(message):
    return CoreError("invalid_input", message, status=400)


# ---------------------------------------------------------------- logs.send
@operation(
    "logs.send",
    mode="write",
    summary="Accept log lines from the Windows or Android app, with repeats safe to send again",
    input_type=LogsSendInput,
    output_type=LogsSendResult,
    errors=("invalid_input", "busy", "forbidden"),
)
def logs_send(ctx: OpContext, inp: LogsSendInput) -> LogsSendResult:
    app = str(inp.app or "").strip().lower()
    if app not in SEND_APPS:
        raise _invalid("app must be windows or android")
    token = ctx.app_token
    if token is not None:
        scope = str(token.get("scope") or "look")
        if scope not in ("exit", "manage"):
            raise CoreError("forbidden", "This app token cannot send logs.", status=403)
        device = _field(token.get("device") or "", 64)
    else:
        device = _field(inp.device, 64)
    version = _field(inp.version, 40)
    raw_lines = list(inp.lines or ())
    if len(raw_lines) > MAX_LINES:
        raise _invalid("At most %d lines in one call." % MAX_LINES)
    try:
        size = len(
            json.dumps(raw_lines, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
        )
    except (TypeError, ValueError) as e:
        raise _invalid("The lines are not valid JSON data.") from e
    if size > MAX_CALL_BYTES:
        raise _invalid("At most 256 KB of lines in one call.")
    now = float(ctx.container.clock.time())
    prepared: list[dict[str, Any]] = []
    for item in raw_lines:
        if not isinstance(item, dict):
            raise _invalid("Each line must be an object.")
        ref = item.get("ref")
        if not isinstance(ref, str) or not REF_RE.match(ref):
            raise _invalid("ref must be 1 to 64 characters of A-Z a-z 0-9 . _ : -")
        at = item.get("at")
        if isinstance(at, bool) or not isinstance(at, (int, float)) or not math.isfinite(float(at)):
            raise _invalid("at must be a number of unix seconds")
        level = str(item.get("level") or "").strip().lower()
        if level not in LEVELS:
            raise _invalid("level must be info, warn or error")
        part = str(item.get("part") or "").strip().lower()
        if part not in PARTS:
            raise _invalid("part is not a known short word")
        text = item.get("text")
        if not isinstance(text, str):
            raise _invalid("text must be text")
        prepared.append(
            {
                "at": float(at),
                "app": app,
                "device": device,
                "version": version,
                "level": level,
                "part": part,
                "text": text,
                "ref": ref,
            }
        )
    store = logs_store(ctx.container)
    sender = "%s\x00%s" % (app, device)
    if not store.check_rate(sender, len(prepared), now):
        raise CoreError("busy", "Too many log lines; wait a few minutes.", status=429)
    try:
        accepted, repeated = store.add(prepared, now=now, strict=True)
    except (sqlite3.Error, OSError) as e:
        raise CoreError("busy", "The log can't be written right now; send again later.", status=503) from e
    return LogsSendResult(accepted=accepted, repeated=repeated)


# ---------------------------------------------------------------- logs.list
@operation(
    "logs.list",
    mode="read",
    summary="Read the central log newest first with filters for app, device, level and text",
    input_type=LogsListInput,
    output_type=LogsListResult,
    errors=("invalid_input", "forbidden"),
)
def logs_list(ctx: OpContext, inp: LogsListInput) -> LogsListResult:
    if ctx.app_token is not None:
        raise CoreError("forbidden", "logs.list is not available to app tokens.", status=403)
    level = str(inp.level or "").strip().lower()
    if level not in ("", "warn", "error", "info"):
        raise CoreError("invalid_input", "level must be empty, warn or error", status=400)
    got = logs_store(ctx.container).list_lines(
        app=str(inp.app or "").strip(),
        device=str(inp.device or "").strip(),
        level=level,
        q=str(inp.q or ""),
        before=int(inp.before or 0),
        after=int(inp.after or 0),
        limit=int(inp.limit or 100),
    )
    return LogsListResult(
        lines=got["lines"],
        more=bool(got["more"]),
        apps=got["apps"],
        devices=got["devices"],
        kept_days=KEEP_DAYS,
        total=int(got["total"]),
    )


# ---------------------------------------------------------------- system.log (helper daemon and jobs)
_LOG_LINE = re.compile(
    r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:,(\d{3}))? "
    r"([A-Z]+) ([\w.]+) \[[^\]]*\] (.*)$"
)


def _part_for_logger(name):
    low = name.lower()
    if "helper" in low:
        return "helper"
    if "update" in low:
        return "update"
    if any(x in low for x in ("collect", "jobs", "patch", "activity", "heal", "cves", "morning")):
        return "jobs"
    if any(x in low for x in ("auth", "signin", "sign-in", "passkey")):
        return "sign-in"
    if any(x in low for x in ("agent", "stream")):
        return "agent"
    if "client" in low:
        return "crash"
    if any(x in low for x in ("online", "link", "exit")):
        return "exit"
    if any(x in low for x in ("vpn", "wireguard")):
        return "vpn"
    return "app"


def _parse_log_time(text, millis):
    try:
        dt = datetime.datetime.strptime(text, "%Y-%m-%d %H:%M:%S")
        if millis:
            dt = dt.replace(microsecond=int(millis) * 1000)
        return dt.timestamp()
    except ValueError:
        return None


def _plain_level(line):
    low = line.lower()
    if any(x in low for x in ("error", "exception", "traceback")):
        return "error"
    if any(x in low for x in ("fail", "warn", "stopped", "timeout")):
        return "warn"
    return "info"


def _parse_system_lines(text, version, default_at):
    entries: list[dict[str, Any]] = []
    in_traceback = False
    for raw in text.split("\n"):
        line = raw.rstrip("\r")
        if not line:
            continue
        m = _LOG_LINE.match(line)
        if m:
            level_name = m.group(3).upper()
            level = (
                "error"
                if level_name in ("ERROR", "CRITICAL", "FATAL")
                else ("warn" if level_name == "WARNING" else "info")
            )
            at = _parse_log_time(m.group(1), m.group(2))
            entries.append(
                {
                    "at": float(default_at if at is None else at),
                    "app": "server",
                    "device": "",
                    "version": version,
                    "level": level,
                    "part": _part_for_logger(m.group(4)),
                    "text": m.group(5),
                    "ref": None,
                }
            )
            in_traceback = False
        elif entries and (
            in_traceback
            or line[:1].isspace()
            or line.startswith(
                ("Traceback (most recent call last):", "During handling", "The above exception")
            )
        ):
            entries[-1]["text"] += "\n" + line
            if line.startswith("Traceback (most recent call last):"):
                in_traceback = True
            elif in_traceback and not line[:1].isspace():
                in_traceback = False
        else:
            entries.append(
                {
                    "at": float(default_at),
                    "app": "server",
                    "device": "",
                    "version": version,
                    "level": _plain_level(line),
                    "part": "jobs",
                    "text": line,
                    "ref": None,
                }
            )
            in_traceback = False
    return entries


def ingest_system_log(container, now=None):
    """Read new complete lines from the helper/jobs system.log into logs.db, remembering the
    byte offset and inode so rotation starts again at the beginning of the new file."""
    store = logs_store(container)
    path = str(getattr(container.config, "system_log", "") or "")
    if not path:
        return 0
    version = str(getattr(container.config, "version", "") or "")
    now = float(container.clock.time() if now is None else now)
    offset = int(store.state_get("system_log_offset", "0") or 0)
    inode = str(store.state_get("system_log_inode", "") or "")
    done = 0
    older = _new_bytes(path + ".1", offset, inode, same=True)  # what was written before it rotated
    if older is not None:
        done += _ingest(store, older[0], older[1], older[2], version, now)
    fresh = _new_bytes(path, offset, inode)
    if fresh is not None:
        done += _ingest(store, fresh[0], fresh[1], fresh[2], version, now)
    return done


def _new_bytes(path, offset, inode, same=False):
    """(bytes, where they start, inode) after `offset`, or None. `same`: only when it is the file read
    last time. Never follows a link and never waits for a pipe somebody put there."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (same and str(st.st_ino) != inode):
            return None
        if str(st.st_ino) != inode or st.st_size < offset:
            offset = 0
        if st.st_size <= offset:
            return None
        os.lseek(fd, offset, os.SEEK_SET)
        with os.fdopen(os.dup(fd), "rb") as f:
            return f.read(min(st.st_size - offset, 4 * 1024 * 1024)), offset, str(st.st_ino)
    except OSError:
        return None
    finally:
        os.close(fd)


def _ingest(store, raw, offset, inode, version, now):
    last_newline = raw.rfind(b"\n")
    if last_newline < 0:
        return 0
    consumed = last_newline + 1
    text = raw[:consumed].decode("utf-8", "replace")
    entries = _parse_system_lines(text, version, now)
    if not entries and not text.strip():
        store.set_state("system_log_offset", str(offset + consumed))
        store.set_state("system_log_inode", inode)
        return 0
    store.add(
        entries,
        now=now,
        state={"system_log_offset": offset + consumed, "system_log_inode": inode},
    )
    return len(entries)
