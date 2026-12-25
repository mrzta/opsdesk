"""Pure helpers for patching.overview rows: run parsing, packages, stacks, next window."""

from __future__ import annotations

import datetime
import json
import re
from typing import Any

from opsdesk.helper import patch_package_risks
from opsdesk.services.patch_rules import host_offset, host_zone, next_window_start
from opsdesk.services.updates import valid_version_str, version_key

RUN_KINDS = ("os", "stacks", "reboot", "snapshot")
PKG_RE = re.compile(r"(\d+)\s+package", re.I)


def checks_of(run: dict[str, Any]) -> dict[str, Any]:
    raw = run.get("checks")
    if isinstance(raw, dict):
        return raw
    try:
        out = json.loads(raw or "{}")
    except ValueError:
        return {}
    return out if isinstance(out, dict) else {}


def changed_of(run: dict[str, Any]) -> int | None:
    checks = checks_of(run)
    n = checks.get("changed")
    if isinstance(n, int) and not isinstance(n, bool) and n >= 0:
        return n
    m = PKG_RE.search(str(run.get("summary") or ""))
    if m:
        return int(m.group(1))
    total = checks.get("total")
    if run.get("result") == "ok" and isinstance(total, int) and not isinstance(total, bool):
        return max(0, total)
    return None


def _duration(run: dict[str, Any]) -> int:
    d = int(run.get("duration_secs") or 0)
    if d:
        return d
    ts, fin = int(run.get("ts") or 0), int(run.get("finished") or 0)
    return max(0, fin - ts) if fin > ts else 0


def _last_install(runs: list[dict[str, Any]], record: dict[str, Any] | None) -> dict[str, Any] | None:
    if record is None:
        for r in runs:
            if r.get("kind") == "os" and r.get("result") not in ("running", "pending_reboot"):
                return {
                    "at": int(r.get("finished") or r.get("ts") or 0),
                    "count": changed_of(r),
                    "duration_secs": _duration(r),
                    "result": str(r.get("result") or ""),
                    "summary": str(r.get("summary") or ""),
                }
        return None
    recent = [x for x in record.get("recent") or [] if isinstance(x, dict)]
    if not recent:
        return None
    latest = max(recent, key=lambda x: int(x.get("at") or 0))
    return {
        "at": int(latest.get("at") or 0),
        "count": 1,
        "duration_secs": 0,
        "result": "ok" if latest.get("ok") else "failed",
        "summary": str(latest.get("title") or latest.get("kb") or ""),
    }


def _last_runs(runs: list[dict[str, Any]], record: dict[str, Any] | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if record is not None:
        recent = [x for x in record.get("recent") or [] if isinstance(x, dict)]
        for item in sorted(recent, key=lambda x: int(x.get("at") or 0), reverse=True)[:3]:
            name = str(item.get("title") or item.get("kb") or "")
            out.append(
                {
                    "at": int(item.get("at") or 0),
                    "count": 1,
                    "packages": [name] if name else [],
                    "duration_secs": 0,
                    "result": "ok" if item.get("ok") else "failed",
                    "kind": "windows",
                }
            )
        return out
    for run in runs:
        if run.get("kind") not in ("os", "stacks", "reboot", "snapshot"):
            continue
        if run.get("result") in ("running", "pending_reboot"):
            continue
        checks = checks_of(run)
        raw_names = checks.get("packages")
        packages: list[str] = []
        if isinstance(raw_names, list):
            packages = [str(x) for x in raw_names if str(x).strip()][:4]
        elif isinstance(checks.get("changed"), list):
            packages = [str(x) for x in checks["changed"] if str(x).strip()][:4]
        out.append(
            {
                "at": int(run.get("finished") or run.get("ts") or 0),
                "count": changed_of(run),
                "packages": packages,
                "duration_secs": _duration(run),
                "result": str(run.get("result") or ""),
                "kind": str(run.get("kind") or ""),
            }
        )
        if len(out) >= 3:
            break
    return out


def _unresolved(
    runs: list[dict[str, Any]], snap: dict[str, Any] | None, pending_total: int | None, stacks_newer: int
) -> dict[str, Any] | None:
    last = next((r for r in runs if r.get("kind") in RUN_KINDS), None)
    if not last or last.get("kind") == "snapshot":
        return None
    if last.get("result") not in ("failed", "dryrun_changed", "rolled_back"):
        return None
    kind = last.get("kind")
    if kind == "os" and not pending_total:
        return None
    if kind == "stacks" and not stacks_newer:
        return None
    if kind == "reboot":
        if last.get("result") != "failed":
            return None
        finished = int(last.get("finished") or last.get("ts") or 0)
        if snap and snap.get("ok", True) and int(snap.get("ts") or 0) > finished:
            return None
    return {
        "run_id": int(last.get("id") or 0),
        "kind": kind,
        "result": last.get("result"),
        "at": int(last.get("finished") or last.get("ts") or 0),
        "summary": str(last.get("summary") or ""),
    }


def _stacks(payload: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    from opsdesk.core.patching import stack_view

    images: list[dict[str, Any]] = []
    due: list[dict[str, Any]] = []
    for raw in payload.get("stacks") or []:
        if not isinstance(raw, dict):
            continue
        v = stack_view(raw)
        path = str(v.get("path") or "")
        name = path.rstrip("/").rsplit("/", 1)[-1] or "stack"
        last_run = v.get("last_run") if isinstance(v.get("last_run"), dict) else {}
        updated = int((last_run or {}).get("finished_at") or 0)
        if v.get("newer"):
            due.append({"path": path, "name": name, "updates": v.get("updates") or "off", "newer": True})
        for img in v.get("images") or []:
            if not isinstance(img, dict):
                continue
            local = str(img.get("local_digest") or "")
            remote = str(img.get("registry_digest") or "")
            newer = bool(img.get("update_available"))
            images.append(
                {
                    "image": str(img.get("name") or ""),
                    "running": local[7:19] if local.startswith("sha256:") else local[:12],
                    "available": (remote[7:19] if remote.startswith("sha256:") else remote[:12])
                    if newer
                    else "",
                    "newer": newer,
                    "stack": name,
                    "path": path,
                    "updates_by": str(v.get("updates") or "off"),
                    "locked": str(v.get("locked") or ""),
                    "last_updated": updated,
                    "checked_at": int(img.get("checked_at") or 0),
                }
            )
    return images, due


def _linux_packages(payload: dict[str, Any], seen: dict[tuple[str, str], int]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for raw in (payload.get("pending") or {}).get("packages") or []:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name") or "").strip()
        if not name:
            continue
        version = str(raw.get("new") or "")
        risks = patch_package_risks(name)
        out.append(
            {
                "name": name,
                "source": str(raw.get("source") or name),
                "current": str(raw.get("current") or ""),
                "new": version,
                "security": bool(raw.get("security")),
                "origin": str(raw.get("origin") or ""),
                "changelog": str(raw.get("changelog") or ""),
                "risks": risks,
                "touches": "; ".join(str(r.get("reason") or "") for r in risks),
                "waiting_since": int(seen.get((name, version), 0)),
            }
        )
    return out


def _windows_waiting(record: dict[str, Any], tray_version: str) -> list[dict[str, Any]]:
    waiting = [dict(w) for w in record.get("waiting") or [] if isinstance(w, dict)]
    for w in waiting:
        w["app_update"] = False
    app = str(record.get("app") or "")
    if (
        app
        and tray_version
        and valid_version_str(app)
        and valid_version_str(tray_version)
        and version_key(app) < version_key(tray_version)
    ):
        waiting.insert(
            0,
            {
                "id": "opsdesk-app",
                "title": "Update the OpsDesk app %s → %s" % (app, tray_version),
                "kb": "",
                "kind": "other",
                "size": 0,
                "restart": False,
                "downloaded": False,
                "since": 0,
                "app_update": True,
            },
        )
    return waiting


def _next_auto(
    host: dict[str, Any],
    policy: dict[str, Any],
    payload: dict[str, Any],
    now: int,
    freezes: list[dict[str, Any]],
) -> tuple[int, str]:
    if host.get("updates_owner") == "host":
        return 0, "Updates itself"
    if (policy.get("os_updates") or "all") == "off":
        return 0, "Only when you say so"
    offset = host_offset(payload)
    zone = host_zone(payload)
    candidate = next_window_start(policy, now, offset, zone)
    if not candidate:
        return 0, "Schedule unknown"
    for _ in range(400):
        day = datetime.datetime.fromtimestamp(candidate).date().isoformat()
        if not any(f["start"] <= day <= f["end"] for f in freezes):
            return int(candidate), ""
        candidate = next_window_start(policy, candidate + 60, offset, zone)
    return 0, "Schedule unknown"
