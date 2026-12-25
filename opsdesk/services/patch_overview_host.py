"""One row per managed machine for patching.overview, from stored records only (no server calls)."""

from __future__ import annotations

from typing import Any

from opsdesk.patching_store import is_own_host
from opsdesk.services.patch_overview_rows import (
    _last_install,
    _last_runs,
    _linux_packages,
    _next_auto,
    _stacks,
    _unresolved,
    _windows_waiting,
)
from opsdesk.services.patch_rules import host_offset, host_zone
from opsdesk.services.pc_updates import support_info, windows_name


def build_server(
    svc: Any,
    host: dict[str, Any],
    now: int,
    tray_version: str,
    freezes: list[dict[str, Any]],
) -> dict[str, Any]:
    host_id = str(host["id"])
    is_windows = bool(svc.is_app(host) or host.get("kind") == "windows")
    snap = svc.latest(host_id)
    payload = (snap or {}).get("payload") or {}
    policy = svc.policy_of(host) if not is_windows else {}
    runs = svc.store.runs(host_id, 30)
    notify = policy.get("notify") or {}
    sla_days = int(notify.get("security_stale_days") or 3) if not is_windows else 3
    reboot_days = int(notify.get("reboot_stale_days") or 7) if not is_windows else 7
    pc = svc.store.pc_updates(host_id) if is_windows else None
    record = (pc or {}).get("record") if pc else None
    record_ts = int((pc or {}).get("updated") or 0)

    monitoring = getattr(svc, "monitoring", None)
    mon_latest = None
    if is_windows and monitoring is not None:
        mon_latest = monitoring.store.latest(host_id)
    offline = bool(
        mon_latest and not mon_latest.get("ok", True) and mon_latest.get("error") == "not connected"
    )
    offline_since = int(mon_latest.get("ts") or 0) if mon_latest and offline else 0

    security: int | None
    other: int | None
    total: int | None
    containers_count: int | None
    images, due_stacks = _stacks(payload)
    if is_windows:
        payload_win = payload.get("windows") or {}
        edition = str((record or {}).get("edition") or payload_win.get("edition") or "")
        build = str((record or {}).get("build") or payload_win.get("version") or "")
        system = windows_name(edition, build)
        waiting = _windows_waiting(record, tray_version) if record else []
        updates = waiting
        security = sum(1 for w in waiting if w.get("kind") == "security")
        other = len(waiting) - security
        pending = {
            "known": record is not None,
            "security": security if record else None,
            "other": other if record else None,
            "containers": None,
            "total": len(waiting) if record else None,
        }
        packages: list[dict[str, Any]] = []
        containers: list[dict[str, Any]] = []
        check_ok = bool(record and record.get("ok")) if record else True
        error = str((record or {}).get("error") or "")
        checked = int((record or {}).get("checked") or record_ts or 0)
        security_since = min(
            (int(w.get("since") or 0) for w in waiting if w.get("kind") == "security" and w.get("since")),
            default=0,
        )
        restarting = 0
        restart_required = bool(record and record.get("restart"))
        restart_since = min(
            (int(w.get("since") or 0) for w in waiting if w.get("restart") and w.get("since")), default=0
        )
        if restart_required and not restart_since:
            restart_since = checked
        restart_packages = [str(w.get("title") or w.get("kb") or "") for w in waiting if w.get("restart")][:5]
        services: list[str] = []
        old_containers: list[dict[str, Any]] = []
        restart_reason = "Windows updates need a restart to finish." if restart_required else ""
        support = support_info(edition, build, now) if system else {"known": False, "ended": False}
        waiting_since = min((int(w.get("since") or 0) for w in waiting if w.get("since")), default=0)
        last_install = _last_install(runs, record) if record else None
        last_runs = _last_runs(runs, record) if record else []
        auto = {
            "enabled": False,
            "start": "",
            "end": "",
            "offset": None,
            "zone": "",
            "what": "",
            "rule": "",
            "restart": "Never",
        }
        next_auto, next_note = 0, "No automatic installs on Windows yet"
        safe_copy = {"possible": False, "reason": "Not for Windows PCs yet."}
        containers_count = None
    else:
        hostinfo = payload.get("host") or {}
        os_name = str(hostinfo.get("os") or "")
        os_version = str(hostinfo.get("os_version") or "")
        system = " ".join(x for x in (os_name.capitalize() if os_name else "", os_version) if x)
        has_pending = isinstance(payload, dict) and "pending" in payload
        pend = payload.get("pending") or {}
        seen = svc.store.package_seen(host_id)
        packages = _linux_packages(payload, seen) if has_pending else []
        security = int(pend.get("security") or 0) if has_pending else None
        total = int(pend.get("total") or 0) if has_pending else None
        other = (
            max(0, total - security) if has_pending and total is not None and security is not None else None
        )
        containers_count = sum(1 for i in images if i.get("newer"))
        pending = {
            "known": has_pending,
            "security": security,
            "other": other,
            "containers": containers_count if has_pending else None,
            "total": total,
        }
        updates = []
        containers = images
        check_ok = bool(snap and snap.get("ok", True))
        error = str((snap or {}).get("error") or "")
        checked = int((snap or {}).get("ts") or 0)
        security_since = min(
            (
                int(p.get("waiting_since") or 0)
                for p in packages
                if p.get("security") and p.get("waiting_since")
            ),
            default=0,
        ) or int(pend.get("pending_since_security") or 0)
        reb = payload.get("reboot") or {}
        restarts = payload.get("restarts") or {}
        restarting = svc.restarting(host_id)
        restart_required = bool(reb.get("required")) and not restarting
        restart_since = int(reb.get("since") or 0) or int(hostinfo.get("kernel_debt_since") or 0)
        run_k, new_k = (
            str(hostinfo.get("kernel_running") or ""),
            str(hostinfo.get("kernel_installed_newest") or ""),
        )
        restart_packages = [str(x) for x in reb.get("packages") or []]
        services = [str(x) for x in restarts.get("services") or [] if isinstance(x, str)]
        old_containers = [c for c in restarts.get("containers") or [] if isinstance(c, dict)]
        if restart_required and run_k and new_k and run_k != new_k:
            restart_reason = "kernel %s → %s" % (run_k, new_k)
        elif restart_required and restart_packages:
            restart_reason = "for %s" % ", ".join(restart_packages[:4])
        elif restart_required and services:
            restart_reason = "services still run old code"
        elif restart_required and old_containers:
            restart_reason = "containers still run old code"
        else:
            restart_reason = ""
        support = {
            "known": False,
            "ended": not bool(host.get("supported", 1) and payload.get("supported", True)),
            "ends": "",
            "release": "",
        }
        unsupported_reason = str(host.get("unsupported_reason") or payload.get("unsupported_reason") or "")
        waiting_since = min(
            (int(p.get("waiting_since") or 0) for p in packages if p.get("waiting_since")), default=0
        )
        last_install = _last_install(runs, None)
        last_runs = _last_runs(runs, None)
        auto_on = bool(
            host.get("updates_owner") != "host"
            and (policy.get("os_updates") or "all") != "off"
            and support["ended"] is False
            and host.get("supported", 1)
            and payload.get("supported", True)
        )
        window = policy.get("window") or {}
        auto = {
            "enabled": auto_on,
            "start": str(window.get("start") or "03:00"),
            "end": str(window.get("end") or "05:00"),
            "offset": host_offset(payload),
            "zone": host_zone(payload),
            "what": "Security updates" if policy.get("os_updates") == "security" else "All updates",
            "rule": str(policy.get("name") or "Update rule"),
            "restart": str(policy.get("auto_reboot") or "never"),
        }
        next_auto, next_note = (
            _next_auto(host, policy, payload, now, freezes)
            if auto_on
            else (
                0,
                "Not supported"
                if support["ended"]
                else ("Updates itself" if host.get("updates_owner") == "host" else "Only when you say so"),
            )
        )
        try:
            pv = svc.pve.view(host)
            link = pv.get("link") or {}
            safe_copy = {
                "possible": bool(pv.get("will_snapshot")),
                "reason": str(pv.get("reason") or ""),
                "pve_host_name": str((pv.get("pve_host") or {}).get("name") or ""),
                "soak_days": int(link.get("soak_days") or 0),
            }
        except Exception:  # noqa: BLE001 - no Proxmox data is still a clear "no"
            safe_copy = {"possible": False, "reason": "No Proxmox guest link.", "soak_days": 0}
        support["ended"] = bool(
            support["ended"] or not host.get("supported", 1) or not payload.get("supported", True)
        )
        if support["ended"] and not unsupported_reason:
            unsupported_reason = "System version without support."
    if is_windows:
        unsupported_reason = ""
        if support.get("ended"):
            unsupported_reason = "%s support ended %s." % (
                support.get("release") or "Windows",
                support.get("ends") or "",
            )
    booted_at = int((payload.get("host") or {}).get("booted_at") or 0)
    if not booted_at and is_windows and mon_latest and mon_latest.get("ok", True):
        uptime = int(((mon_latest.get("payload") or {}).get("host") or {}).get("uptime") or 0)
        if uptime:
            booted_at = max(0, int(mon_latest.get("ts") or 0) - uptime)
    space = payload.get("space") or {}
    root_free = space.get("root_free_mb") if isinstance(space, dict) else None
    stack_newer = sum(
        1
        for s in payload.get("stacks") or []
        if isinstance(s, dict)
        and any(i.get("update_available") for i in s.get("images") or [] if isinstance(i, dict))
    )
    failure = _unresolved(runs, snap, pending["total"], stack_newer) if not is_windows else None
    age = now - checked if checked else 0
    row: dict[str, Any] = {
        "host_id": host_id,
        "name": str(host.get("name") or host_id),
        "kind": str(host.get("kind") or ""),
        "is_windows": is_windows,
        "is_local": is_own_host(host),
        "system": system,
        "supported": not support.get("ended", False),
        "unsupported_reason": unsupported_reason,
        "support": support,
        "checked": checked,
        "ok": check_ok,
        "error": error,
        "gone": "" if is_windows else svc.pve.gone(host, snap),
        "stale": bool(checked and age > 2 * 86400),
        "age": age,
        "offline": offline,
        "offline_since": offline_since,
        "windows_sent": bool(record) if is_windows else None,
        "can_install": (bool(record.get("can_install", True)) if is_windows and record else None),
        "install": (record.get("install") if is_windows and record else None),
        "recent": (list(record.get("recent") or []) if is_windows and record else []),
        "active_hours": (record.get("active_hours") if is_windows and record else None),
        "app": (str(record.get("app") or "") if is_windows and record else ""),
        "pending": pending,
        "waiting_since": waiting_since,
        "restart": {
            "required": restart_required,
            "restarting": restarting,
            "since": restart_since,
            "reason": restart_reason,
            "packages": restart_packages,
            "kernel_running": str((payload.get("host") or {}).get("kernel_running") or ""),
            "kernel_installed": str((payload.get("host") or {}).get("kernel_installed_newest") or ""),
            "services": services,
            "services_known": bool((payload.get("restarts") or {}).get("services_known"))
            if not is_windows
            else False,
            "containers": old_containers,
        },
        "booted_at": booted_at,
        "last_install": last_install,
        "last_runs": last_runs,
        "next_auto": next_auto,
        "next_note": next_note,
        "safe_copy": safe_copy,
        "packages": packages,
        "updates": updates,
        "containers": containers,
        "due_stacks": due_stacks,
        "auto": auto,
        "policy": {
            "os_updates": policy.get("os_updates") or "all",
            "updates_owner": host.get("updates_owner") or "",
            "security_stale_days": sla_days,
            "reboot_stale_days": reboot_days,
            "stacks_rollback": (policy.get("stacks") or {}).get("rollback", True) is not False,
        },
        "security_since": security_since,
        "unresolved_failure": failure,
        "space": {
            "root_free_mb": root_free,
            "boot_free_mb": space.get("boot_free_mb") if isinstance(space, dict) else None,
        },
    }
    return row
