"""Demo data for the Updates overview (fake backend only): mail server, two Windows PCs, history."""

from __future__ import annotations

from typing import Any


def mail_status(now: int) -> dict[str, Any]:
    from opsdesk.services import patching as pm

    payload = pm.demo_remote_status(now)
    payload["host"] = {
        "hostname": "mail (demo)",
        "os": "debian",
        "os_version": "13 (trixie)",
        "codename": "trixie",
        "booted_at": now - 8 * 86400,
        "kernel_running": "6.12.38+rpt-rpi-2712",
        "kernel_installed_newest": "6.12.38+rpt-rpi-2712",
        "kernel_reboot_needed": False,
    }
    payload["reboot"] = {"required": False, "since": 0, "packages": []}
    payload["restarts"] = {
        "source": "needrestart",
        "services_known": True,
        "kernel": {
            "running": "6.12.38+rpt-rpi-2712",
            "expected": "6.12.38+rpt-rpi-2712",
            "status": "current",
        },
        "services": ["postfix.service"],
        "containers": [],
        "sessions": 0,
        "reboot_required": False,
        "reboot_packages": [],
    }
    payload["pending"] = {
        "total": 3,
        "security": 2,
        "packages": [
            {
                "name": "openssl",
                "current": "3.5.1-1",
                "new": "3.5.2-1+b1",
                "security": True,
                "origin": "Debian-Security:stable-security",
                "changelog": "https://tracker.debian.org/pkg/openssl",
            },
            {
                "name": "linux-image-generic",
                "source": "linux-meta",
                "current": "6.8.0-45.45",
                "new": "6.8.0-90.99",
                "security": True,
                "origin": "Debian-Security:stable-security",
                "changelog": "",
            },
            {
                "name": "curl",
                "current": "8.11.1-1",
                "new": "8.11.1-1+deb13u2",
                "security": False,
                "origin": "Debian:stable-updates",
                "changelog": "https://tracker.debian.org/pkg/curl",
            },
        ],
        "removals": [],
    }
    return payload


def windows_status(now: int, computer: str, app_version: str = "1.2.0") -> dict[str, Any]:
    from opsdesk.services import patching as pm

    payload = pm.demo_windows_status(now)
    payload["host"]["hostname"] = computer
    payload["windows"]["app_version"] = app_version
    payload["windows"]["edition"] = "Windows 11 Pro"
    payload["windows"]["version"] = "10.0.26100"
    payload["host"]["os_version"] = "Windows 11 Pro 10.0.26100"
    return payload


def office_pc_record(now: int) -> dict[str, Any]:
    return {
        "checked": now - 8 * 60,
        "ok": True,
        "error": "",
        "edition": "Windows 11 Pro",
        "build": "24H2",
        "restart": True,
        "active_hours": [8, 18],
        "waiting": [
            {
                "id": "w-1",
                "title": "2026-12 Security Update for Windows 11",
                "kb": "KB5063878",
                "kind": "security",
                "size": 268_435_456,
                "restart": True,
                "downloaded": True,
                "since": now - 2 * 86400,
            },
            {
                "id": "w-2",
                "title": "2026-12 Cumulative Update for Windows 11 24H2",
                "kb": "KB5063879",
                "kind": "quality",
                "size": 812_646_400,
                "restart": True,
                "downloaded": False,
                "since": now - 86400,
            },
            {
                "id": "w-3",
                "title": "Security intelligence update for Microsoft Defender",
                "kb": "KB2267602",
                "kind": "defender",
                "size": 43_000_000,
                "restart": False,
                "downloaded": True,
                "since": now - 6 * 3600,
            },
        ],
        "recent": [
            {
                "title": "2026-11 Cumulative Update for Windows 11 24H2",
                "kb": "KB5063456",
                "at": now - 5 * 86400,
                "ok": True,
                "code": "0",
            }
        ],
        "app": "1.2.0",
        "can_install": True,
        "install": None,
    }


def laptop_pc_record(now: int) -> dict[str, Any]:
    return {
        "checked": now - 2 * 86400,
        "ok": True,
        "error": "",
        "edition": "Windows 11 Pro",
        "build": "24H2",
        "restart": False,
        "active_hours": [9, 17],
        "waiting": [
            {
                "id": "l-1",
                "title": "2026-12 Cumulative Update for Windows 11 24H2",
                "kb": "KB5063879",
                "kind": "quality",
                "size": 812_646_400,
                "restart": False,
                "downloaded": False,
                "since": now - 3 * 86400,
            }
        ],
        "recent": [
            {
                "title": "2026-11 Security Update for Windows 11",
                "kb": "KB5063456",
                "at": now - 6 * 86400,
                "ok": True,
                "code": "0",
            }
        ],
        "app": "1.1.0",
        "can_install": True,
        "install": None,
    }


def seed_history(svc: Any, hosts: list[dict[str, Any]], now: int) -> None:
    """Runs over about nine weeks (for the 90-day chart), plus a few recent ones for Lately."""
    if not hosts:
        return
    names = [h["name"] for h in hosts if h["name"] != "oldpi"] or [hosts[0]["name"]]
    for week in range(1, 10):
        base = now - week * 7 * 86400 + 3 * 3600
        for j, name in enumerate(names[:4]):
            ts = base + j * 2 * 3600
            ok = not (week in (3, 7) and j == 1)
            count = 2 + (week + j) % 4
            svc.store.record_run(
                next(h["id"] for h in hosts if h["name"] == name),
                "os",
                "security" if j % 2 == 0 else "all",
                "ok" if ok else "failed",
                summary="%d package(s) updated" % count if ok else "Demo: dpkg failed on libssl3",
                duration_secs=38 + (week * 13 + j * 7) % 90,
                actor="",
                now=ts,
                finished=ts,
                checks={"changed": count} if ok else {"changed": 0},
            )
    recent = [
        ("nas", "os", "all", "ok", 3, 52, 2 * 3600),
        ("uk-vps", "os", "security", "ok", 2, 74, 4 * 3600),
        ("pve", "stacks", "all", "ok", 0, 31, 6 * 3600),
        ("local", "os", "security", "ok", 2, 44, 8 * 3600),
        ("nas", "stacks", "all", "ok", 0, 26, 10 * 3600),
        ("mail", "os", "all", "ok", 1, 29, 12 * 3600),
    ]
    by_name = {h["name"]: h for h in hosts}
    for name, kind, action, result, count, secs, ago in recent:
        host = by_name.get(name)
        if not host:
            continue
        ts = now - ago
        svc.store.record_run(
            host["id"],
            kind,
            action,
            result,
            summary=("%d package(s) updated" % count) if kind == "os" else "Containers updated",
            duration_secs=secs,
            actor="opsdesk",
            now=ts,
            finished=ts,
            checks={"changed": count} if kind == "os" else {},
        )
