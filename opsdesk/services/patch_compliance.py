"""Compliance at a glance (docs/PATCHING.md §13).

Per host: when updates were last applied (by OpsDesk or the host's own automatic run),
the oldest pending security update, and whether it meets the policy's SLA: security
updates applied within `notify.security_stale_days` days (default 3, the same setting as
the "pending too long" alert). A host with no usable status is shown as unknown, never
as compliant.
"""


def _sla_days(policy):
    try:
        return max(1, int((policy.get("notify") or {}).get("security_stale_days") or 3))
    except TypeError, ValueError:
        return 3


def host_compliance(svc, host, now):
    snap = svc.store.latest_snapshot(host["id"])
    payload = (snap or {}).get("payload") or {}
    pend = payload.get("pending") or {}
    sla = _sla_days(svc.policy_of(host))
    last_ts, source = 0, ""
    for r in svc.store.runs(host["id"], 50):
        if r["kind"] == "os" and r["result"] == "ok" and (r.get("finished") or 0) > last_ts:
            last_ts, source = int(r["finished"] or r["ts"]), "OpsDesk"
            break
    auto = payload.get("last_auto_run") or {}
    if (
        auto.get("result") == "ok"
        and auto.get("packages_changed")
        and int(auto.get("finished_at") or 0) > last_ts
    ):
        last_ts, source = int(auto["finished_at"]), "automatic"
    oldest = int(pend.get("pending_since_security") or 0) if pend.get("security") else 0
    if snap is None or not snap.get("ok", True) or not payload.get("supported", True):
        status, why = "unknown", (snap or {}).get("error") or "no current status"
    elif oldest and now - oldest > sla * 86400:
        status, why = (
            "overdue",
            "security updates pending for %d days (SLA %d)" % ((now - oldest) // 86400, sla),
        )
    else:
        status, why = "ok", "within %d days" % sla
    return {
        "host": host,
        "sla_days": sla,
        "last_applied": last_ts,
        "last_source": source,
        "days_since_applied": (now - last_ts) // 86400 if last_ts else None,
        "pending_security": int(pend.get("security") or 0),
        "oldest_pending": oldest,
        "status": status,
        "why": why,
    }
