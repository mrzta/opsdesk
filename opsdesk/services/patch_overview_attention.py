"""Needs attention and the facts for patching.overview."""

from __future__ import annotations

from typing import Any


def _ago(now: int, ts: int) -> str:
    sec = max(0, now - int(ts or 0))
    if sec < 60:
        return "just now"
    if sec < 3600:
        return "%d min ago" % (sec // 60)
    if sec < 86400:
        n = sec // 3600
        return "%d hour%s ago" % (n, "" if n == 1 else "s")
    n = sec // 86400
    return "%d day%s ago" % (n, "" if n == 1 else "s")


def _action(kind: str, host_id: str) -> dict[str, str]:
    label = {
        "install": "Install…",
        "retry": "Try again…",
        "restart": "Restart…",
        "disk": "Free up space",
        "check": "Check again",
    }[kind]
    return {"label": label, "kind": kind, "host_id": host_id}


def _join(parts: list[str]) -> str:
    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    if len(parts) == 2:
        return "%s and %s" % (parts[0], parts[1])
    return "%s and %s" % (", ".join(parts[:-1]), parts[-1])


def _tone(tones: list[str]) -> str:
    return "bad" if "bad" in tones else "warn"


def _cve_attacked_by_host(cve_items):
    """host_id -> attacked CVEs with a waiting fix, most severe first, one entry per CVE."""
    out: dict[str, dict[str, dict[str, Any]]] = {}
    for item in cve_items or []:
        if not isinstance(item, dict):
            continue
        if not item.get("attacked") or item.get("state") != "waiting" or not item.get("fixable"):
            continue
        hid = str(item.get("server_id") or "")
        cve = str(item.get("cve") or "")
        if hid and cve:
            out.setdefault(hid, {})[cve] = item
    return out


def build_attention(
    rows: list[dict[str, Any]], now: int, cve_items: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    attacked = _cve_attacked_by_host(cve_items)
    out: list[dict[str, Any]] = []
    for r in rows:
        name = r["name"]
        host_id = r["host_id"]

        def emit(
            action_kind: str,
            kind: str,
            tone: str,
            parts: list[str],
            key: str = "",
            name=name,
            host_id=host_id,
        ) -> None:
            out.append(
                {
                    "id": "%s:%s" % (key or action_kind, host_id),
                    "kind": kind,
                    "tone": tone,
                    "text": "%s: %s." % (name, _join(parts)),
                    "host_id": host_id,
                    "action": _action(action_kind, host_id),
                }
            )

        failure = r.get("unresolved_failure")
        install_problems: list[dict[str, Any]] = []
        since = int(r.get("security_since") or 0)
        sla = int((r.get("policy") or {}).get("security_stale_days") or 3)
        if since and now - since > sla * 86400:
            days = max(1, (now - since) // 86400)
            install_problems.append(
                {
                    "kind": "security_stale",
                    "tone": "bad",
                    "text": "security updates have waited %d days" % days,
                }
            )
        host_cves = attacked.get(host_id) or {}
        if host_cves:
            ids = list(host_cves)[:2]
            more = len(host_cves) - len(ids)
            shown = ", ".join(ids) + (" and %d more" % more if more > 0 else "")
            install_problems.append(
                {
                    "kind": "attacked_cve",
                    "tone": "bad",
                    "text": (
                        "attacked CVE %s has a waiting fix" % shown
                        if len(host_cves) == 1
                        else "attacked CVEs %s have waiting fixes" % shown
                    ),
                }
            )
        if failure:
            why = str(failure.get("summary") or "").splitlines()[0][:100]
            fail_text = "the last run failed %s%s" % (
                _ago(now, failure.get("at") or 0),
                (": " + why) if why and not install_problems else "",
            )
            if install_problems:
                # One button, Install, puts both the failed run and the waiting updates right.
                install_problems.append({"kind": "failed_run", "tone": "bad", "text": fail_text})
            else:
                emit("retry", "failed_run", "bad", [fail_text])
        if install_problems:
            primary = next((p for p in install_problems if p["kind"] == "failed_run"), install_problems[0])
            emit(
                "install",
                primary["kind"],
                _tone([p["tone"] for p in install_problems]),
                [p["text"] for p in install_problems],
            )

        if not r["offline"]:
            if r.get("windows_sent") is False:
                pass  # the row itself says to update the app; not an alarm
            elif not r["ok"] and r["checked"]:
                emit(
                    "check",
                    "check",
                    "warn",
                    [
                        "the update check failed%s"
                        % ((": " + (r.get("error") or "no reason given")) if r.get("error") else "")
                    ],
                )
            elif not r["checked"]:
                emit("check", "check", "warn", ["no update check is stored yet"])
            elif r["stale"]:
                days = max(1, (now - int(r["checked"])) // 86400)
                emit("check", "check", "warn", ["the update check is %d days old" % days])

        reb = r.get("restart") or {}
        reboot_days = int((r.get("policy") or {}).get("reboot_stale_days") or 7)
        if reb.get("required") and reb.get("since") and now - int(reb["since"]) > reboot_days * 86400:
            days = max(1, (now - int(reb["since"])) // 86400)
            emit("restart", "restart_stale", "warn", ["a restart has waited %d days" % days])
        if not r.get("supported", True) and not (r.get("is_windows") and r.get("windows_sent") is False):
            emit(
                "check",
                "unsupported",
                "bad",
                [str(r.get("unsupported_reason") or "its system version has no support")],
                key="support",
            )
        free = (r.get("space") or {}).get("root_free_mb")
        if not r.get("is_windows") and isinstance(free, int) and free < 512:
            emit(
                "disk",
                "low_disk",
                "bad",
                ["only %d MB free on / for updates (512 MB needed)" % free],
            )
    return out


def build_facts(
    rows: list[dict[str, Any]],
    last_failure: dict[str, Any] | None,
    cve_items: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    security = sum(int((r.get("pending") or {}).get("security") or 0) for r in rows)
    other = sum(int((r.get("pending") or {}).get("other") or 0) for r in rows)
    containers = sum(int((r.get("pending") or {}).get("containers") or 0) for r in rows)
    sec_times = [int(r["security_since"]) for r in rows if int(r.get("security_since") or 0)]
    restarts = [r for r in rows if (r.get("restart") or {}).get("required")]
    restart_times = [int(r["restart"]["since"]) for r in restarts if int(r["restart"].get("since") or 0)]
    nexts = [
        {"host_id": r["host_id"], "host_name": r["name"], "at": int(r["next_auto"])}
        for r in rows
        if int(r.get("next_auto") or 0)
    ]
    last = None
    if last_failure:
        last = {
            "host_id": str(last_failure.get("host_id") or ""),
            "host_name": str(last_failure.get("host_name") or ""),
            "at": int(last_failure.get("ts") or 0),
            "summary": str(last_failure.get("summary") or ""),
        }
    cve_open: set[str] = set()
    cve_fixable: set[str] = set()
    cve_attacked: set[str] = set()
    cve_no_fix: set[str] = set()
    for item in cve_items or []:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cve") or "")
        if not cve:
            continue
        cve_open.add(cve)
        if item.get("state") in ("waiting", "restart"):
            cve_fixable.add(cve)
        if item.get("state") == "no_fix":
            cve_no_fix.add(cve)
        if item.get("attacked"):
            cve_attacked.add(cve)
    return {
        "security": {"count": security, "oldest": min(sec_times) if sec_times else 0},
        "other": {"count": other},
        "containers": {"count": containers},
        "restarts": {
            "count": len(restarts),
            "longest": min(restart_times) if restart_times else 0,
        },
        "cves": {
            "open": len(cve_open),
            "fixable": len(cve_fixable),
            "attacked": len(cve_attacked),
            "no_fix": len(cve_no_fix),
        },
        "last_failure": last,
        "next_install": min(nexts, key=lambda x: x["at"]) if nexts else None,
    }
