"""Pure patching helpers: policy form parsing, windows, risks/reboot debt (no Flask/store)."""

import datetime
import time
from zoneinfo import ZoneInfo

from opsdesk.helper import patch_kernel_older, patch_package_risks, patch_validate_policy

_DROPPED = (
    "closed by remote host",
    "connection reset",
    "broken pipe",
    "connection closed",
    "exit status 255",
    "timed out",
)


def _zone_name(zone):
    name = str(zone or "").strip()
    if not name or len(name) > 64 or name.startswith("/"):
        return ""
    if any(part in ("", ".", "..") for part in name.split("/")):
        return ""
    allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_+-/")
    if any(ch not in allowed for ch in name):
        return ""
    return name


def host_tz(offset_secs=None, zone=""):
    """A tzinfo for a host's IANA zone (DST aware), else its UTC offset, or None for server local."""
    if not zone and isinstance(offset_secs, str):
        zone, offset_secs = offset_secs, None
    name = _zone_name(zone)
    if name:
        try:
            return ZoneInfo(name)
        except KeyError, ValueError, OSError:
            pass
    if offset_secs is None:
        return None
    return datetime.timezone(datetime.timedelta(seconds=int(offset_secs)))


def host_offset(payload):
    """A host's UTC offset from its status payload (None = unknown → server local)."""
    off = ((payload or {}).get("host") or {}).get("utc_offset_secs")
    try:
        return int(off) if off is not None else None
    except TypeError, ValueError:
        return None


def host_zone(payload):
    """A host's IANA time zone from its status payload ("" = unknown → use its offset)."""
    name = _zone_name(((payload or {}).get("host") or {}).get("timezone"))
    if not name:
        return ""
    try:
        ZoneInfo(name)
    except KeyError, ValueError, OSError:
        return ""
    return name


def next_window_start(policy, now=None, offset_secs=None, zone=""):
    """Epoch of the next window start at/after `now`, in the HOST's local time
    (IANA zone or offset_secs; None/"" = this server's). 0 if the policy is unusable."""
    try:
        start = (policy.get("window") or {}).get("start") or "03:00"
        hh, mm = (int(x) for x in start.split(":"))
    except Exception:
        return 0
    now = int(time.time() if now is None else now)
    dt = datetime.datetime.fromtimestamp(now, host_tz(offset_secs, zone))
    cand = dt.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if cand.timestamp() < now:
        cand += datetime.timedelta(days=1)
    return int(cand.timestamp())


def _per_stack_from_form(text):
    """Parse 'path=mode' lines (per-stack overrides in the policy editor)."""
    out = {}
    for line in (text or "").replace(",", "\n").splitlines():
        line = line.strip()
        if not line or "=" not in line:
            continue
        path, _, mode = line.partition("=")
        path, mode = path.strip(), mode.strip()
        if path and mode:
            out[path] = mode
    return out


def policy_from_form(form):
    """Build a validated policy dict from the editor form (web layer input)."""
    excluded = []
    for chunk in (form.get("excluded_packages") or "").replace(",", "\n").splitlines():
        n = chunk.strip()
        if n and n not in excluded:
            excluded.append(n)
    auto = form.get("auto_reboot") or "never"
    if auto == "weekday":
        auto = "weekday:" + (form.get("reboot_weekday") or "sun")
    raw: dict = {
        "name": (form.get("name") or "Default").strip() or "Default",
        "os_updates": form.get("os_updates") or "all",
        "stacks": {
            "mode": form.get("stacks_mode") or "auto",
            "interval_hours": form.get("stacks_interval") or 4,
            "root": (form.get("stacks_root") or "/srv/stacks").strip() or "/srv/stacks",
            "protected": [
                ln.strip()
                for ln in (form.get("stacks_protected") or "").replace(",", "\n").splitlines()
                if ln.strip()
            ],
            "per_stack": _per_stack_from_form(form.get("stacks_per_stack") or ""),
            "rollback": (form.get("stacks_rollback") or "yes") != "no",
        },
        "window": {"start": form.get("window_start") or "03:00", "end": form.get("window_end") or "05:00"},
        "auto_reboot": auto,
        "excluded_packages": excluded,
        "notify": {
            "mode": form.get("notify_mode") or "alerts",
            "topic": (form.get("notify_topic") or "").strip(),
            "summary": form.get("notify_summary") == "on",
            "security_stale_days": form.get("security_stale_days") or 3,
            "reboot_stale_days": form.get("reboot_stale_days") or 7,
            "reboot_debt_days": form.get("reboot_debt_days") or 14,
        },
    }
    return patch_validate_policy(raw)


def _connection_dropped(message):
    """An SSH error that means the host went away (as it does when it reboots)."""
    m = message.lower()
    return any(k in m for k in _DROPPED)


def valid_ssh_port(port):
    """An SSH port from a form or a report: 1-65535, 22 when empty."""
    try:
        p = 22 if port in (None, "") else int(str(port).strip())
    except ValueError:
        raise ValueError("The SSH port must be a number from 1 to 65535") from None
    if not 1 <= p <= 65535:
        raise ValueError("The SSH port must be a number from 1 to 65535")
    return p


def reboot_debt(payload, now):
    """A newer kernel is installed but the host still runs the old one: {running, newest,
    since, days}, or None. `since` is the kernel's install time (or when we first saw it)."""
    h = (payload or {}).get("host") or {}
    running, newest = h.get("kernel_running") or "", h.get("kernel_installed_newest") or ""
    if not patch_kernel_older(running, newest):
        return None
    since = int(h.get("kernel_installed_at") or 0) or int(h.get("kernel_debt_since") or 0)
    return {
        "running": running,
        "newest": newest,
        "since": since,
        "days": max(0, (int(now) - since) // 86400) if since else 0,
    }


_RISK_NOTES = {
    "kernel": "reboot for kernel",
    "libc": "reboot likely",
    "ssh": "restarts sshd",
    "docker": "restarts containers",
    "wireguard": "restarts WireGuard",
}


def careful_summary(packages):
    """Packages whose update is likely to disturb the host: {keys, text, reasons, notes}."""
    reasons, keys, notes = [], [], []
    for p in packages or []:
        for r in p.get("risks") or patch_package_risks(p.get("name")):
            reasons.append(
                {"package": p["name"], "key": r["key"], "label": r["label"], "reason": r["reason"]}
            )
            if r["label"] not in keys:
                keys.append(r["label"])
            note = _RISK_NOTES.get(r["key"])
            if note and note not in notes:
                notes.append(note)
    return {"keys": keys, "text": ", ".join(keys), "reasons": reasons, "notes": notes}


def demo_restarts(payload):
    """needrestart-shaped restart facts for the demo hosts."""
    kernel = (payload.get("host") or {}).get("kernel_reboot_needed")
    host = payload.get("host") or {}
    return {
        "source": "needrestart",
        "services_known": True,
        "kernel": {
            "running": host.get("kernel_running") or "",
            "expected": host.get("kernel_installed_newest") or "",
            "status": "newer" if kernel else "current",
        },
        "services": ["ssh.service", "cron.service", "systemd-logind.service"] if kernel else ["ssh.service"],
        "containers": [{"kind": "docker", "name": "nextcloud-aio-mastercontainer"}] if kernel else [],
        "sessions": 1,
        "reboot_required": bool(kernel),
        "reboot_packages": (payload.get("reboot") or {}).get("packages") or [],
    }
