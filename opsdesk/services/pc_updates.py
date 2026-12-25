"""Windows PC update records: validation, limits and Windows support dates.

The tray app sends one small JSON record; every text is treated as hostile (control characters
removed, cut to 200 characters) and the lists are capped at 100 waiting and 50 recent updates.
Nothing here guesses a value the app did not send.
"""

from __future__ import annotations

import datetime
import json
from typing import Any

TEXT_MAX = 200
MAX_WAITING = 100
MAX_RECENT = 50
MAX_UPDATES = 256 * 1024

KINDS = ("security", "quality", "feature", "driver", "defender", "other")
INSTALL_STATES = ("idle", "searching", "downloading", "installing", "done", "failed")
MAX_INSTALL_IDS = 100
AGREED_KINDS = ("driver", "feature")
SERVICE_MISSING = (
    "Updates on this PC are installed in Windows' own settings, because the OpsDesk VPN "
    "service is not installed."
)

# Windows release end-of-servicing dates for Home/Pro, from Microsoft's lifecycle pages:
# https://learn.microsoft.com/lifecycle/products/windows-10-home-and-pro
# https://learn.microsoft.com/windows/release-health/windows11-release-information
# (checked 2026-12-23; Enterprise/Education/Server have other dates and are left unknown here).
_WINDOWS_ENDS = {
    "10:22h2": "2025-10-14",
    "11:21h2": "2023-10-10",
    "11:22h2": "2024-10-08",
    "11:23h2": "2025-11-11",
    "11:24h2": "2027-10-13",
    "11:25h2": "2027-10-12",
}
_WINDOWS_BUILDS = {
    "19044": "10:22h2",
    "19045": "10:22h2",
    "22000": "11:21h2",
    "22621": "11:22h2",
    "22631": "11:23h2",
    "26100": "11:24h2",
    "26200": "11:25h2",
}


class UpdatesError(ValueError):
    pass


def _text(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    clean = "".join(ch for ch in value if ord(ch) >= 32 and ord(ch) != 127)
    return clean.strip()[:TEXT_MAX]


def _int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, float) and value.is_integer():
        return max(0, int(value))
    return default


def _bool(value: Any) -> bool:
    return value if isinstance(value, bool) else False


def _opt_bool(value: Any, default: bool) -> bool:
    return value if isinstance(value, bool) else default


def _install(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    state = str(raw.get("state") or "idle").strip().lower()
    if state not in INSTALL_STATES:
        state = "idle"
    ids: list[str] = []
    raw_ids = raw.get("ids")
    if isinstance(raw_ids, list):
        for item in raw_ids[:MAX_INSTALL_IDS]:
            text = _text(item)
            if text:
                ids.append(text)
    return {
        "state": state,
        "done": _int(raw.get("done")),
        "total": _int(raw.get("total")),
        "error": _text(raw.get("error")),
        "warning": _text(raw.get("warning")),
        "reboot": _bool(raw.get("reboot")),
        "started": _int(raw.get("started")),
        "finished": _int(raw.get("finished")),
        "ids": ids,
    }


def _waiting(raw: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not isinstance(raw, list):
        return out
    for item in raw[:MAX_WAITING]:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind") or "other").strip().lower()
        if kind not in KINDS:
            kind = "other"
        out.append(
            {
                "id": _text(item.get("id")),
                "title": _text(item.get("title")),
                "kb": _text(item.get("kb")),
                "kind": kind,
                "size": _int(item.get("size")),
                "restart": _bool(item.get("restart")),
                "downloaded": _bool(item.get("downloaded")),
                "since": _int(item.get("since")),
            }
        )
    return out


def _recent(raw: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not isinstance(raw, list):
        return out
    for item in raw[:MAX_RECENT]:
        if not isinstance(item, dict):
            continue
        out.append(
            {
                "title": _text(item.get("title")),
                "kb": _text(item.get("kb")),
                "at": _int(item.get("at")),
                "ok": _bool(item.get("ok")),
                "code": _text(item.get("code")),
            }
        )
    return out


def _active_hours(raw: Any) -> list[int] | None:
    if not isinstance(raw, list) or len(raw) != 2:
        return None
    start, end = raw
    if isinstance(start, bool) or isinstance(end, bool):
        return None
    if not isinstance(start, int) or not isinstance(end, int):
        return None
    if not (0 <= start <= 23 and 0 <= end <= 24):
        return None
    return [start, end]


def validate_updates(raw: Any, now: int = 0) -> dict[str, Any]:
    """Check one PC's updates record and return the clean, bounded shape to store."""
    if not isinstance(raw, dict):
        raise UpdatesError("The updates record must be a JSON object.")
    checked = _int(raw.get("checked"), int(now or 0))
    if not checked:
        checked = int(now or 0)
    record = {
        "checked": checked,
        "ok": _bool(raw.get("ok")),
        "error": _text(raw.get("error")),
        "edition": _text(raw.get("edition")),
        "build": _text(raw.get("build")),
        "restart": _bool(raw.get("restart")),
        "active_hours": _active_hours(raw.get("active_hours")),
        "waiting": _waiting(raw.get("waiting")),
        "recent": _recent(raw.get("recent")),
        "app": _text(raw.get("app")),
        "can_install": _opt_bool(raw.get("can_install"), True),
        "install": _install(raw.get("install")),
    }
    return record


def install_from_record(
    record: dict[str, Any], mode: str, ids: tuple[str, ...] | list[str] = ()
) -> list[dict[str, Any]]:
    """Pick exactly the waiting updates to install, refusing driver/feature unless named."""
    waiting = [dict(w) for w in record.get("waiting") or [] if isinstance(w, dict) and w.get("id")]
    by_id = {str(w["id"]): w for w in waiting}
    wanted = [str(x).strip() for x in ids if str(x).strip()]
    if wanted:
        chosen: list[dict[str, Any]] = []
        seen: set[str] = set()
        for raw in wanted[: MAX_WAITING + MAX_INSTALL_IDS]:
            if raw in seen:
                continue
            seen.add(raw)
            item = by_id.get(raw)
            if item is None:
                continue
            chosen.append(item)
        if not chosen:
            raise UpdatesError("None of the chosen updates are waiting on this PC any more.")
        return chosen
    if mode == "security":
        chosen = [w for w in waiting if str(w.get("kind") or "") == "security"]
    elif mode == "all":
        chosen = [w for w in waiting if str(w.get("kind") or "") not in AGREED_KINDS]
    elif mode == "chosen":
        raise UpdatesError("Choose at least one Windows update to install.")
    else:
        raise UpdatesError("Choose security updates, all updates or particular updates.")
    if not chosen:
        raise UpdatesError("No matching Windows updates are waiting on this PC.")
    return chosen


def _checks(run: dict[str, Any]) -> dict[str, Any]:
    raw = run.get("checks")
    if isinstance(raw, dict):
        return dict(raw)
    try:
        parsed = json.loads(raw or "{}")
    except ValueError:
        return {}
    return dict(parsed) if isinstance(parsed, dict) else {}


def install_summary(install: dict[str, Any] | None) -> str:
    """The one-line plain progress wording for the history run."""
    inst = install or {}
    state = str(inst.get("state") or "")
    done, total = int(inst.get("done") or 0), int(inst.get("total") or 0)
    if state == "searching":
        return "Searching for Windows updates"
    if state == "downloading":
        return "Downloading %d of %d Windows updates" % (max(1, done) if total else 0, total)
    if state == "installing":
        return "Installing %d of %d Windows updates" % (max(1, done) if total else 0, total)
    if state == "done":
        n = total or done or len(inst.get("ids") or [])
        line = "Installed %d Windows update%s%s" % (
            n,
            "" if n == 1 else "s",
            " — restart to finish" if inst.get("reboot") else "",
        )
        warning = str(inst.get("warning") or "")
        return line + (" — " + warning if warning else "")
    if state == "failed":
        error = str(inst.get("error") or "")
        if done and total and done < total and error:
            return error
        return "Windows update failed: %s" % (error or "Windows reported a failure.")
    return ""


def apply_install_record(store: Any, host_id: str, record: dict[str, Any], now: int) -> dict[str, Any] | None:
    """Fold the PC's install progress/result into its latest running Windows update run."""
    inst = record.get("install")
    if not isinstance(inst, dict):
        return None
    state = str(inst.get("state") or "")
    if state not in ("searching", "downloading", "installing", "done", "failed"):
        return None
    runs = store.runs(host_id, 30)
    run = next(
        (
            r
            for r in runs
            if r.get("kind") == "os" and r.get("result") == "running" and bool(_checks(r).get("windows"))
        ),
        None,
    )
    if run is None:
        return None
    checks = _checks(run)
    checks["progress"] = {
        "state": state,
        "done": int(inst.get("done") or 0),
        "total": int(inst.get("total") or 0),
        "error": str(inst.get("error") or ""),
    }
    if state in ("done", "failed"):
        finished = int(inst.get("finished") or 0) or int(now)
        checks["windows"] = True
        checks["finished"] = finished
        checks["reboot"] = bool(inst.get("reboot"))
        if state == "done":
            checks["changed"] = int(inst.get("total") or len(inst.get("ids") or checks.get("ids") or []))
            checks["total"] = checks["changed"]
            result = "ok"
            summary = install_summary(inst)
        else:
            checks["changed"] = 0
            result = "failed"
            summary = install_summary(inst)
        duration = max(0, finished - int(run.get("ts") or finished))
        store.update_run(
            int(run["id"]),
            result,
            finished=finished,
            duration_secs=duration,
            summary=summary,
            checks=checks,
            now=now,
        )
        return {**run, "result": result, "finished": finished, "duration_secs": duration, "summary": summary}
    summary = install_summary(inst)
    if summary:
        store.update_run(int(run["id"]), "running", summary=summary, checks=checks, now=now)
    return {**run, "summary": summary}


def windows_name(edition: str, build: str) -> str:
    return " ".join(x for x in (edition.strip(), build.strip()) if x)


def _key_from_build(build: str) -> str:
    digits = [p for p in str(build or "").replace(".", " ").split() if p.isdigit()]
    for part in reversed(digits):
        if part in _WINDOWS_BUILDS:
            return _WINDOWS_BUILDS[part]
    upper = str(build or "").upper()
    for version in ("10", "11"):
        for release in ("21H2", "22H2", "23H2", "24H2", "25H2"):
            if version in upper and release in upper:
                return "%s:%s" % (version, release)
    return ""


def support_info(edition: str, build: str, now: int) -> dict[str, Any]:
    """End of support when the table knows this edition/build; ended is only true on a known date."""
    text = "%s %s" % (edition or "", build or "")
    low = text.lower()
    if any(word in low for word in ("enterprise", "education", "server", "iot", "lts")):
        return {"known": False, "ended": False, "ends": "", "release": ""}
    key = _key_from_build(build)
    if not key:
        upper = text.upper()
        for candidate in ("22H2", "23H2", "24H2", "25H2", "21H2"):
            if candidate in upper:
                version = "10" if "WINDOWS 10" in upper or "10." in upper else "11"
                key = "%s:%s" % (version, candidate.lower())
                break
    if not key or key not in _WINDOWS_ENDS:
        return {"known": False, "ended": False, "ends": "", "release": ""}
    iso = _WINDOWS_ENDS[key]
    end = datetime.date.fromisoformat(iso)
    today = datetime.datetime.fromtimestamp(int(now), datetime.UTC).date()
    version, release = key.split(":", 1)
    return {
        "known": True,
        "ended": today > end,
        "ends": iso,
        "release": "Windows %s %s" % (version, release.upper()),
    }
