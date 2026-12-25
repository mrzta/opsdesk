"""Alerting in one place, for the interface (Flask-free).

One `alerts` record holds everything alerting: where alerts go, which events alert, the fleet
defaults for machines, how long history is kept, and the devices that override the defaults.
It carries one state (`key`, `label`, `tone`, `since`, `detail`), worked out here. Secrets stay
on the server: the record says `has_token` / `has_password`, never the value. The stream sends it
as the `alerts` event when something real changed.
"""

import logging
from dataclasses import dataclass
from typing import Any

from opsdesk import alerts as alertmod
from opsdesk.container import Container
from opsdesk.core import alert_page
from opsdesk.core.context import OpContext
from opsdesk.core.machines import _rules_form
from opsdesk.core.registry import operation
from opsdesk.logging_setup import degraded
from opsdesk.services.monitoring import DEFAULT_RULES

log = logging.getLogger(__name__)

# Yes/no events, in the order the page lists them. The three with extra settings are the page's own.
EVENT_CATALOG = [  # key, group, label
    ("tunnel_down", "VPN and network", "The VPN goes down"),
    ("tunnel_up", "VPN and network", "The VPN is back up"),
    ("dns_down", "VPN and network", "The DNS server stops answering"),
    ("service_down", "Services", "A service you check stops answering"),
    ("service_cert", "Services", "The certificate of a website you check ends within 14 days"),
    ("heal_failed", "Services", "A self-healing rule tried a fix and it did not help"),
    ("link_down", "VPN and network", "An exit node, or a server that offers its LAN, stops answering"),
    ("lan_unknown", "VPN and network", "A device that was not there before joins your home network"),
    ("client_expired", "Devices", "A device reaches its end date and is turned off"),
    ("client_usage_cap", "Devices", "A device uses 80% or 100% of its monthly data"),
    ("patch_security_stale", "Server updates", "Security updates wait too long"),
    ("patch_run_failed", "Server updates", "An update fails"),
    ("patch_regression", "Server updates", "Something stops working after an update"),
    ("patch_wave_stopped", "Server updates", "Update all stops because one of the first servers failed"),
    ("patch_stack_failed", "Server updates", "A container update fails"),
    ("patch_reboot_stale", "Server updates", "A needed reboot waits too long"),
    (
        "patch_reboot_notice",
        "Server updates",
        "30 minutes before a scheduled reboot, with a link to postpone",
    ),
    ("patch_drive", "Servers", "A drive or storage pool has a problem, or is about to fail"),
    ("patch_host_down_after_reboot", "Server updates", "A server does not come back after a reboot"),
    ("patch_daily_summary", "Server updates", "A summary of every server each morning"),
    ("pve_backup_stale", "Backups", "A Proxmox guest has no backup from the last 7 days"),
    ("pve_storage_full", "Backups", "Proxmox storage is over 90% full"),
    ("backup_failed", "Backups", "A backup plan failed after retrying once"),
    ("backup_late", "Backups", "A backup plan has not had a good copy for too long"),
    ("backup_check", "Backups", "A weekly check of stored backup copies failed"),
    ("update_available", "OpsDesk", "A new OpsDesk version is available"),
]

RULE_LABELS = {
    "cpu": "CPU",
    "cpu_for": "CPU time",
    "mem": "Memory",
    "mem_for": "Memory time",
    "disk_warn": "Disk warning",
    "disk_critical": "Disk critical",
    "load_mult": "Load",
    "load_for": "Load time",
    "unreachable_for": "Unreachable time",
    "services": "Extra services",
    "notify_mode": "Notifications",
    "notify_topic": "ntfy topic",
}

STATES = {
    "ok": ("Alerts are on", "ok"),
    "failing": ("Last delivery failed", "warn"),
    "off": ("Nowhere to send alerts", "warn"),
    "unknown": ("Can't tell", "warn"),
}


def _state(key: str, since: int = 0, detail: str = "") -> dict[str, Any]:
    label, tone = STATES[key]
    return {"key": key, "label": label, "tone": tone, "since": int(since or 0), "detail": detail}


def _host_rows(container: Container) -> list[dict[str, Any]]:
    from opsdesk.core.attention import _device_lookup

    mon = container.monitoring
    fleet = mon.fleet_rules()
    host_device, host_name = _device_lookup(container)
    out = []
    for h in mon.hosts():
        hid = str(h["id"])
        own = mon.store.rules(hid) or {}
        rules = mon.rules_for(h)
        differs = [
            k for k in DEFAULT_RULES if k in own and own[k] != fleet.get(k) and (own[k] or fleet.get(k))
        ]
        pause = mon.maintenance_until(hid)
        out.append(
            {
                "id": hid,
                "device": host_device.get(hid) or "host-%s" % hid,
                "name": host_name.get(hid) or str(h.get("name") or hid),
                "rules": _rules_form(rules),
                "overrides": [RULE_LABELS[k] for k in differs],
                "paused_until": int(pause["until"]) if pause else 0,
                "pause_reason": str(pause.get("reason") or "") if pause else "",
            }
        )
    out.sort(key=lambda r: str(r["name"]).lower())
    return out


def build_alerts(container: Container) -> dict[str, Any]:
    c = container
    try:
        settings = alertmod.public_settings(alertmod.load_settings(c.config.alerts_file))
    except Exception as e:  # noqa: BLE001 - the page still opens with defaults
        degraded(log, "alert settings", e)
        settings = alertmod.public_settings(alertmod.default_settings())
        failed = True
    else:
        failed = False
    try:
        names = [x["name"] for x in c.status.snapshot()["clients"]]
    except Exception as e:  # noqa: BLE001
        degraded(log, "alert client list", e)
        names = []
    try:
        last = alertmod._load_json(c.config.alerts_state_file, {}).get("last_delivery")
    except Exception as e:  # noqa: BLE001
        degraded(log, "last alert delivery", e)
        last = None
    try:
        hosts = _host_rows(c)
        stats = c.monitoring.storage_stats()
        fleet_rules = _rules_form(c.monitoring.fleet_rules())
    except Exception as e:  # noqa: BLE001 - destinations still work without machine data
        degraded(log, "machine alert rules", e)
        hosts, stats, fleet_rules = [], {}, _rules_form(DEFAULT_RULES)
    on = [n for n in ("push", "webhook", "ntfy", "smtp") if settings[n].get("enabled")]
    results = (last or {}).get("results") or []
    bad = [r for r in results if not r.get("ok")]
    if failed:
        state = _state("unknown")
    elif not on:
        state = _state("off", detail="Turn on notifications, a webhook, ntfy or email below.")
    elif bad:
        state = _state(
            "failing",
            (last or {}).get("ts", 0),
            "; ".join("%s: %s" % (r.get("destination"), r.get("detail")) for r in bad)[:200],
        )
    else:
        state = _state("ok", (last or {}).get("ts", 0), "Sending to " + ", ".join(on))
    retention = stats.get("retention") or {}
    return {
        "id": "alerts",
        "state": state,
        "destinations": {k: settings[k] for k in ("push", "webhook", "ntfy", "smtp")},
        "events": settings["events"],
        "event_catalog": [{"key": k, "group": g, "label": label} for k, g, label in EVENT_CATALOG],
        "open": alert_page.open_alerts(c),
        "cooldown_secs": settings.get("cooldown_secs", alertmod.DEFAULT_COOLDOWN),
        "clients": names,
        "last_delivery": last,
        "fleet_rules": fleet_rules,
        "retention": {"raw_hours": retention.get("raw_hours"), "hourly_days": retention.get("hourly_days")},
        "storage": {k: stats.get(k, 0) for k in ("db_bytes", "samples", "hourly", "hosts", "oldest_sample")},
        "hosts": hosts,
        "overrides": [h for h in hosts if h["overrides"] or h["paused_until"]],
    }


@dataclass(frozen=True)
class AlertsViewInput:
    pass


@dataclass(frozen=True)
class AlertsViewResult:
    alerts: dict[str, Any]
    time: int


@operation(
    "alerts.view",
    mode="read",
    summary="The alerts record: destinations, events, defaults, retention and overriding devices.",
    input_type=AlertsViewInput,
    output_type=AlertsViewResult,
)
def alerts_view(ctx: OpContext, _inp: AlertsViewInput) -> AlertsViewResult:
    return AlertsViewResult(alerts=build_alerts(ctx.container), time=int(ctx.container.clock.time()))
