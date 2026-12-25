"""Where the activity timeline's rows come from, and which category each belongs to.

Three sources: the history event log (what OpsDesk noticed), the update runs (with their logs) and the
action log (who did what). `timeline.feed` merges them. Two categories are kept out of the normal view
because they bury everything else: devices connecting, and routine background work.
"""

import datetime
import logging
import re
from typing import Any

from opsdesk.container import Container

log = logging.getLogger(__name__)

CATEGORIES = {
    "updates": "Updates",
    "access": "Sign-ins",
    "devices": "Devices",
    "network": "VPN",
    "files": "Files",
    "backups": "Backups",
    "settings": "Settings",
    "connections": "Connections",
    "routine": "Routine",
}
QUIET = {"connections", "routine"}  # shown only when asked for

_EVENT_PREFIX = (
    (("client_online", "client_offline", "lan_new_host"), "connections"),
    (("patch_daily_summary",), "routine"),
    (("patch_host_", "client_", "machine_"), "devices"),
    (("patch_", "update_"), "updates"),
    (("terminal_",), "access"),
    (("backup_",), "backups"),
    (("mount_",), "files"),
    (("tunnel_", "server_", "service_"), "network"),
    (("heal_",), "devices"),
)

# Written by the system on its own, or a page asking for fresh numbers: no one did anything.
_ROUTINE = {
    "patch_refresh", "patch_discover", "updates_check", "net_apply", "zone_reconcile", "insights_record",
    "dns_check", "service_check", "net_test", "offsite_copy", "patch_join_expired",
}  # fmt: skip
# The same thing is already in the event log or the update runs, with more detail.
_TOLD_ELSEWHERE = {
    "add", "remove", "enable", "disable", "terminal_open", "terminal_close", "machine_ack", "ai_audit",
    "ai_audit_start", "ai_audit_nightly", "patch_run", "patch_stacks_run", "patch_reboot", "patch_enrol",
    "patch_adopt", "patch_policy", "patch_policy_assign", "patch_repin", "backup_drill_start",
}  # fmt: skip
_ACTION_PREFIX = (
    (("login", "logout", "first_run", "2fa_", "sessions_", "password", "web_interface_"), "access"),
    (("files_", "s3_", "sftp_", "local_", "registry_", "mount_"), "files"),
    (("backup", "restore", "offsite"), "backups"),
    (("net_", "dns_", "zone_", "domain_", "cert_", "link_", "exit_", "cloudflare_"), "network"),
    (("service_", "server_", "public_address", "restart"), "network"),
    (("patch_join", "patch_onboard", "patch_remove", "patch_guest"), "devices"),
    (("client", "invite", "machine_", "pve_", "container_", "stack_", "app_", "heal_"), "devices"),
    (("rename", "expiry", "qr", "usage", "place", "tunnel"), "devices"),
    (("patch_", "updates_"), "updates"),
    (("sec_", "access_", "pc_"), "devices"),
)  # fmt: skip
_ACTION_LABELS = {
    "pc_code": "One-time code for a PC made", "pc_join": "PC connected with a one-time code",
    "pc_key_prepare": "PC handed in its own key", "pc_key_confirm": "PC changed to its own key",
    "server_move": "Server move announced",
    "login": "Sign-in", "logout": "Sign-out", "first_run": "Account created",
    "2fa_enable": "Two-factor turned on", "2fa_disable": "Two-factor turned off",
    "web_interface_on": "Web interface turned on", "web_interface_off": "Web interface turned off",
    "2fa_recovery_codes": "New recovery codes", "sessions_end_all": "Signed out everywhere",
    "password_check": "Password checked", "net_apply": "Firewall rules applied",
    "link_node": "Exit node or LAN offer changed", "exit_node": "Exit node chosen",
    "net_test": "LAN connection tested", "patch_refresh": "Checked for updates",
    "updates_check": "Checked for a new OpsDesk", "client_lan_access": "LAN access changed",
    "qr": "QR code shown", "expiry": "Access end changed", "rename": "Device renamed",
    "place": "Place named", "tunnel": "Tunnel type noted", "ai_tool": "AI looked something up",
    "ai_settings_save": "AI settings saved",
    "ai_use_save": "AI limit saved", "ai_explain": "AI explanation asked",
    "files_upload": "Files uploaded", "files_zip": "Zip downloaded",
    "files_delete": "Files deleted", "files_move": "Files moved", "files_copy": "Files copied",
    "files_rename": "File renamed", "files_mkdir": "Folder created",
    "registry_tag_delete": "Image tag deleted",
    "registry_cleanup": "Registry cleaned up", "patch_wave_set": "Update order changed",
    "container_start": "Container started", "container_stop": "Container stopped",
    "stack_create": "Stack made", "stack_change": "Stack changed", "stack_start": "Stack started",
    "stack_stop": "Stack stopped", "stack_remove": "Stack removed",
    "heal_rule": "Self-healing rule saved", "heal_rule_remove": "Self-healing rule removed",
    "heal_rule_on": "Self-healing rule turned on", "heal_rule_off": "Self-healing rule turned off",
    "ai_ask": "Question answered", "ai_ask_start": "Question asked",
    "ai_ask_fix": "Fix from an answer tried", "ai_morning": "Morning summary sent",
    "alert_fix": "Fix tried from an alert", "alert_snooze": "Alert snoozed",
    "alert_ack": "Alert acknowledged",
    "home_device": "Home device saved", "home_forget": "Home device forgotten",
    "home_wake": "Wake-up signal sent", "home_net": "Home network turned on or off",
    "alert_wake": "Alert no longer snoozed",
    "heal_try": "Self-healing fix tried by hand", "container_restart": "Container restarted",
    "patch_drives_setup": "Drive checks set up",
    "patch_stack_auto": "Automatic stack updates changed", "patch_freeze_add": "Update freeze added",
    "patch_freeze_delete": "Update freeze removed", "patch_join_start": "Server join started",
    "patch_remove_host": "Server removed", "dns_lists_update": "Block lists updated",
    "dns_save": "DNS settings saved", "zone_add": "Internal name added",
    "zone_delete": "Internal name removed",
    "zone_enable": "Internal names turned on", "zone_disable": "Internal names turned off",
    "zone_reconcile": "Internal names synced", "zone_update": "Internal name changed",
    "cert_renew": "Certificate renewed",
    "cert_settings": "Certificate settings saved", "domain_add": "Domain added",
    "domain_remove": "Domain removed", "domain_key": "Cloudflare key replaced",
    "domain_set": "Domain changed", "cert_files": "Certificate downloaded", "backup": "Backup downloaded",
    "backup_place_add": "Backup place added", "backup_place_remove": "Backup place removed",
    "backup_plan_save": "Backup plan saved", "backup_plan_remove": "Backup plan removed",
    "backup_plan_pause": "Backup plan paused", "backup_plan_resume": "Backup plan resumed",
    "backup_run_start": "Backup started", "backup_run_stop": "Backup stop asked",
    "backup_check_start": "Backup check started", "backup_restore_start": "Restore started",
    "backup_key_shown": "Backup recovery key shown", "backup_key_saved": "Backup recovery key marked saved",
    "backup_file_download": "OpsDesk backup copy downloaded",
    "cloudflare_key_add": "Cloudflare key added", "cloudflare_key_rename": "Cloudflare key renamed",
    "cloudflare_key_remove": "Cloudflare key removed", "cloudflare_change": "Cloudflare DNS changed",
    "cloudflare_undo": "Cloudflare DNS change undone",
    "public_address_save": "Public address saved", "service_add": "Service check added",
    "service_remove": "Service check removed",
    "service_change": "Service check changed",
    "service_pause": "Service check paused", "service_resume": "Service check resumed",
    "server_settings": "VPN settings saved",
    "sec_unban": "Address unblocked", "sec_ban": "Address blocked",
    "sec_fix": "Security fix applied", "sec_fix_undo": "Security fix undone",
    "sec_ignore": "Security finding ignored", "sec_unignore": "Security finding unignored",
    "access_change": "Way into a server changed", "access_accept": "New ways into a server accepted",
    "pve_hosts": "Proxmox hosts listed",
    "pve_stats": "Proxmox resources read", "pve_view": "Proxmox page viewed",
    "pve_guest": "Proxmox guest viewed", "pve_options": "Proxmox choices read",
    "pve_content": "Proxmox storage listed", "pve_appliances": "Proxmox appliances listed",
    "pve_tasks": "Proxmox tasks listed", "pve_task_log": "Proxmox task log read",
    "pve_power": "Proxmox guest power changed", "pve_snapshot": "Proxmox snapshot taken",
    "pve_rollback": "Proxmox snapshot rolled back", "pve_snapshot_delete": "Proxmox snapshot deleted",
    "pve_backup": "Proxmox backup started", "pve_create_ct": "Proxmox container created",
    "pve_create_vm": "Proxmox VM created", "pve_clone": "Proxmox guest cloned",
    "pve_restore": "Proxmox guest restored", "pve_delete": "Proxmox guest deleted",
    "pve_set": "Proxmox guest settings changed", "pve_resize": "Proxmox disk grown",
    "pve_appliance": "Proxmox appliance downloaded", "pve_iso": "Proxmox ISO downloaded",
    "pve_backup_delete": "Proxmox backup deleted",
    "pve_config_set": "Proxmox guest settings changed", "pve_action": "Proxmox guest changed",
    "pve_schema": "Proxmox settings form read", "pve_config": "Proxmox guest settings read",
    "pve_firewall": "Proxmox guest firewall read", "pve_choices": "Proxmox choices read",
    "pve_cloudinit_regenerate": "Proxmox cloud-init written again",
    "pve_move_volume": "Proxmox disk moved", "pve_volume_remove": "Proxmox disk detached or deleted",
    "pve_template": "Proxmox guest made a template", "pve_migrate": "Proxmox guest moved to another server",
    "pve_firewall_options": "Proxmox firewall settings changed",
    "pve_firewall_rule_add": "Proxmox firewall rule added",
    "pve_firewall_rule_change": "Proxmox firewall rule changed",
    "pve_firewall_rule_remove": "Proxmox firewall rule removed",
    "pve_firewall_alias_add": "Proxmox address name added",
    "pve_firewall_alias_change": "Proxmox address name changed",
    "pve_firewall_alias_remove": "Proxmox address name removed",
    "pve_firewall_ipset_add": "Proxmox address group added",
    "pve_firewall_ipset_remove": "Proxmox address group removed",
    "pve_firewall_ipset_entry_add": "Proxmox address added to a group",
    "pve_firewall_ipset_entry_remove": "Proxmox address removed from a group",
    "vault.save": "Password saved",
}  # fmt: skip
_RUN_LABELS = {
    ("os", "security"): "Security updates installed", ("os", "all"): "Updates installed",
    ("os", "chosen"): "Chosen updates installed",
    ("reboot", "now"): "Rebooted", ("reboot", "detected"): "Reboot noticed",
    ("reboot", "scheduled"): "Reboot scheduled", ("reboot", "cancel"): "Reboot cancelled",
    ("stacks", "all"): "Docker stacks updated", ("enrol", "hello"): "Server added",
    ("adopt", "adopt"): "Updates taken over", ("policy", "remove"): "Update plan removed",
    ("python", "install"): "Python installed",
    ("holds", "release"): "Held packages released",
    ("policy", "apply"): "Update plan applied", ("policy", "assign"): "Update plan assigned",
}  # fmt: skip
_BAD = ("error", "fail", "refused", "rate-limited", "2fa failed", "2fa rate", "denied")
_HIDE = {"user", "ip", "action", "result", "client", "host", "session", "rid"}
_TAIL = 1024 * 1024
RUN_EVENTS = (
    "patch_run_",
    "patch_stack_",
    "patch_reboot_completed",
    "patch_reboot_failed",
    "patch_host_enrolled",
)


def _match(name: str, table: Any, fallback: str) -> str:
    return next((cat for prefixes, cat in table if name.startswith(prefixes)), fallback)


def event_category(etype: str) -> str:
    return _match(etype, _EVENT_PREFIX, "settings")


def action_category(action: str) -> str:
    return "routine" if action in _ROUTINE else _match(action, _ACTION_PREFIX, "settings")


def _tail(path: str) -> list[str]:
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - _TAIL))
            lines = f.read().decode("utf-8", "replace").splitlines()
        return lines[1:] if size > _TAIL else lines  # the first one may be cut in half
    except OSError:
        return []


def action_rows(container: Container) -> list[dict[str, Any]]:
    """The action log as timeline rows. It never holds a secret."""
    out = []
    for n, line in enumerate(_tail(container.config.action_log)):
        stamp, _, rest = line.partition(" ")
        # Values may hold spaces: a value runs up to the next " key=".
        kv = {m[1]: m[2] for m in re.finditer(r"(?:^| )([a-z0-9_]+)=(.*?)(?= [a-z0-9_]+=|$)", rest)}
        action = kv.get("action", "")
        if not action or action in _TOLD_ELSEWHERE:
            continue
        try:
            ts = int(datetime.datetime.fromisoformat(stamp).timestamp())
        except ValueError:
            continue
        result = kv.get("result", "ok")
        bad = result.startswith(_BAD)
        said = [] if result in ("ok", "") else [result]
        said += [
            "%s %s" % (k.replace("_", " "), v)
            for k, v in kv.items()
            if k not in _HIDE and v not in ("", "-", "0")
        ]
        who = kv.get("user", "")
        out.append(
            {
                "id": "a%d-%d" % (ts, n),
                "ts": ts,
                "type": action,
                "client": kv.get("client") or kv.get("host") or "",
                "detail": " · ".join(said)[:300],
                "label": _ACTION_LABELS.get(action) or action.replace("_", " ").capitalize(),
                "kind": "alerts" if bad else "actions",
                "tone": "bad" if bad else "idle",
                "category": action_category(action) if who and who != "system" or bad else "routine",
                "who": who,
                "ip": kv.get("ip", ""),
            }
        )
    return out


def run_rows(container: Container, limit: int = 300) -> list[dict[str, Any]]:
    """Update runs on every managed server. Their logs are read one at a time with `timeline.run_log`."""
    out = []
    for host in container.patching.store.hosts():
        if host.get("transport") == "app":
            continue
        for r in container.patching.store.runs(host["id"], limit):
            kind, action, result = str(r["kind"]), str(r["action"]), str(r["result"])
            bad = result in ("failed", "error")
            label = _RUN_LABELS.get((kind, action))
            if not label and kind == "stacks":
                label = "Stack %s updated" % action.rstrip("/").rpartition("/")[2]
            if bad:
                label = {
                    "os": "Updates failed",
                    "stacks": "Stack update failed",
                    "reboot": "Reboot failed",
                    "python": "Python not installed",
                }.get(kind, label)
            secs = int(r["duration_secs"] or 0)
            said = [str(r["summary"] or ""), "took %d s" % secs if secs else ""]
            out.append(
                {
                    "id": "r%d" % r["id"],
                    "ts": int(r["ts"]),
                    "type": "run_" + kind,
                    "client": str(host["name"]),
                    "detail": " · ".join(x for x in said if x),
                    "label": label
                    or _ACTION_LABELS.get("%s_%s" % (kind, action))
                    or ("%s %s" % (kind, action)).replace("_", " ").capitalize(),
                    "kind": "alerts" if bad else "actions",
                    "tone": "bad" if bad else "ok" if result in ("ok", "success", "updated") else "warn",
                    "category": "devices" if kind in ("enrol", "adopt", "pve") else "updates",
                    "who": str(r["actor"] or ""),
                    "ip": "",
                    "run_id": int(r["id"]),
                    "has_log": bool(r["log_excerpt"]),
                }
            )
    return out
