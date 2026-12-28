"""Alert destinations and the anti-spam engine for OpsDesk VPN 1.4.

Settings live in /var/lib/opsdesk-vpn/alerts.json (0600, app user only);
delivery/cooldown state in alerts-state.json next to it. Secrets (SMTP
password, ntfy token) are never returned to the UI: `public_settings`
replaces them with "" and records that one is set.

The engine is pure: `evaluate(conditions, wanted, state, now)` takes the
current condition booleans and returns (messages, new_state). A condition
that stays true alerts once, then again at most once per cooldown; when it
clears, one "resolved" message is sent. Instantaneous events (tunnel came
back up, client came back online) alert on the transition sample only and
never emit a resolved message.
"""

import contextlib
import json
import logging
import os
import secrets
import smtplib
import socket
import ssl
import time
import urllib.error
import urllib.request
from email.message import EmailMessage
from email.utils import formataddr
from urllib.parse import urlparse

from opsdesk import USER_AGENT, push, secretbox
from opsdesk.jsonstate import file_lock, read_json, write_json

log = logging.getLogger(__name__)

DEFAULT_COOLDOWN = 3600
INSTANT_KEYS = {"tunnel_up", "client_online_back", "client_expired"}
ONCE_PREFIXES = ("usage_cap_",)  # milestones that alert once when crossed
SAY_ONCE = {
    "patch_drive",
    "service_cert",
    "heal_failed",
    "lan_unknown",
    "crowdsec_stopped",
    "access_new",
    "backup_failed",
    "backup_late",
    "backup_check",
}  # lasts for weeks: said once, then it stays on the Overview

TITLES = {
    "tunnel_down": ("WireGuard tunnel down", "The WireGuard interface on %s is down"),
    "tunnel_up": ("WireGuard tunnel back up", "The WireGuard interface on %s is up again"),
    "client_offline_long": ("%s has been offline too long", "%s has been offline longer than allowed on %s"),
    "client_online_back": ("%s is back online", "%s came back online on %s"),
    "client_expired": ("Client %s expired", "The client %s reached its expiry date on %s and was disabled"),
    "usage_cap_80": (
        "%s reached 80%% of its monthly data cap",
        "The client %s has used 80%% of its monthly data cap on %s",
    ),
    "usage_cap_100": (
        "%s reached its monthly data cap",
        "The client %s has used its full monthly data cap on %s",
    ),
    "disk_low": ("Disk space low", "Free space for /var/lib/opsdesk-vpn on %s is low"),
    "dns_down": ("DNS server not answering", "A configured DNS server stopped answering on %s"),
    "update_available": ("Update available: %s", "OpsDesk VPN %s is available for %s"),
    "patch_run_failed": ("%s: update run failed", "The last patching run on %s failed"),
    "patch_security_stale": (
        "%s: security updates pending too long",
        "Security updates have been pending on %s",
    ),
    "patch_reboot_stale": ("%s: reboot required too long", "A reboot has been required on %s for too long"),
    "patch_host_down_after_reboot": (
        "%s: host did not come back after reboot",
        "%s did not come back after a reboot",
    ),
    "patch_stack_failed": ("%s: container stack update failed", "A container stack update failed on %s"),
    "patch_regression": (
        "%s: post-update regression",
        "An update run on %s left something failing that was healthy before",
    ),
    "patch_summary": ("%s: update run finished", "An update run finished on %s"),
    "pve_storage_full": ("Proxmox storage nearly full: %s", "Proxmox storage over 90%% full: %s"),
    "pve_backup_stale": (
        "Proxmox guests without a recent backup: %s",
        "Proxmox guests with no backup from the last 7 days: %s",
    ),
    "patch_wave_stopped": (
        "Update all stopped: a canary failed",
        "The canary wave of Update all on %s failed, so the main wave was not started",
    ),
    "patch_drive": ("A drive in %s needs attention", "A drive in %s reports a problem"),
    "link_down": ("%s is not answering", "The exit node or LAN route %s does not answer %s"),
    "service_cert": ("The certificate of %s ends soon", "The certificate of %s ends soon, says %s"),
    "lan_unknown": ("New at home: %s", "%s joined the home network of %s"),
    "heal_failed": ("%s needs a look", "OpsDesk could not fix %s, says %s"),
    "service_down": ("%s is down", "The service check %s is not answering on %s"),
    "crowdsec_stopped": (
        "CrowdSec stopped blocking",
        "CrowdSec stopped blocking on %s",
    ),
    "access_new": ("New ways into %s", "New ways into %s appeared"),
    "backup_failed": ("Backup failed: %s", "The backup plan %s failed on %s"),
    "backup_late": ("Backup late: %s", "The backup plan %s has not had a good copy recently on %s"),
    "backup_check": ("Backup check failed: %s", "The backup check for %s failed on %s"),
}


CAUSES = "alert-causes"  # a file in the state folder: an alert just went out (core/explain.py)


def default_settings():
    return {
        "webhook": {"enabled": False, "url": ""},
        "ntfy": {"enabled": False, "server": "", "topic": "", "token": ""},
        "smtp": {
            "enabled": False,
            "host": "",
            "port": 587,
            "security": "starttls",
            "user": "",
            "password": "",
            "from_addr": "",
            "from_name": "",
            "to": "",
        },
        # Phones and browsers that take notifications (opsdesk/push.py): signing key, and the list as JSON.
        "push": {"key": "", "devices": ""},
        "events": {
            "tunnel_down": True,
            "tunnel_up": True,
            "client_offline_long": {"enabled": False, "client": "", "minutes": 60},
            "client_online_back": {"enabled": False, "client": ""},
            "client_expired": True,
            "client_usage_cap": True,
            "disk_low": {"enabled": False, "threshold_mb": 512},
            "dns_down": False,
            "update_available": True,
            "patch_run_failed": True,
            "patch_security_stale": True,
            "patch_reboot_stale": True,
            "patch_drive": True,
            "patch_host_down_after_reboot": True,
            "patch_stack_failed": True,
            "patch_regression": True,
            "patch_wave_stopped": True,
            "patch_reboot_notice": True,
            "pve_storage_full": True,
            "pve_backup_stale": True,
            "patch_daily_summary": True,
            "service_down": True,
            "service_cert": True,
            "heal_failed": True,
            "link_down": True,
            "lan_unknown": True,
            "crowdsec_stopped": True,
            "access_new": True,
            "backup_failed": True,
            "backup_late": True,
            "backup_check": True,
        },
        "cooldown_secs": DEFAULT_COOLDOWN,
    }


def _load_json(path, default):
    return read_json(path, default, log, "alert settings", dict)


def _merge(base, over):
    if not isinstance(over, dict):
        return base
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        elif k in base:
            base[k] = v
    return base


# Credentials in alerts.json, encrypted at rest (opsdesk.secretbox). Many webhook addresses are
# credentials too (Slack, Discord).
SECRET_FIELDS = (
    ("webhook", "url"),
    ("ntfy", "token"),
    ("smtp", "password"),
    ("push", "key"),
    ("push", "devices"),
)


def _repair_smtp_user(smtp):
    """A display name saved as the sign-in name ("OpsDesk VPN") is refused by every mail server: use it
    as the sender name, and sign in with the From address."""
    user = str(smtp.get("user") or "").strip()
    if " " in user and "@" not in user and "@" in str(smtp.get("from_addr") or ""):
        smtp["from_name"] = smtp.get("from_name") or user
        smtp["user"] = smtp["from_addr"]


def load_settings(path):
    settings = _merge(default_settings(), _load_json(path, {}))
    for section, field in SECRET_FIELDS:
        settings[section][field] = secretbox.unseal_or_blank(
            settings[section][field], "alerts.%s.%s" % (section, field), os.path.dirname(path)
        )
    _repair_smtp_user(settings["smtp"])
    settings["path"] = path  # where a phone that stopped taking notifications is removed again
    return settings


def push_devices(settings):
    try:
        found = json.loads(settings["push"]["devices"] or "[]")
        return found if isinstance(found, list) else []
    except ValueError:
        log.warning("the list of phones that take notifications is damaged; turn them on again")
        return []


def _save_settings_unlocked(path, settings):
    out = json.loads(json.dumps(settings))
    out.pop("path", None)
    for section, field in SECRET_FIELDS:
        out[section][field] = secretbox.seal(
            out[section][field], "alerts.%s.%s" % (section, field), os.path.dirname(path)
        )
    save_json(path, out)


def set_push_devices(path, change):
    """Rewrite the saved list with change(list), starting from what is saved now."""
    with locked(path):
        settings = load_settings(path)
        devices = change(push_devices(settings))
        settings["push"]["devices"] = json.dumps(devices)
        settings["push"]["key"] = settings["push"]["key"] or push.new_key()
        _save_settings_unlocked(path, settings)
        return settings


def save_settings(path, settings):
    with locked(path):
        _save_settings_unlocked(path, settings)


def save_json(path, data):
    """Write JSON 0600 (secrets!), atomically, in the same directory."""
    write_json(path, data, end="\n", indent=1, sort_keys=True)


def public_settings(settings):
    """Settings safe to render: secrets blanked, presence recorded."""
    out = json.loads(json.dumps(settings))
    out["ntfy"]["has_token"] = bool(out["ntfy"].pop("token", ""))
    out["ntfy"]["token"] = ""
    out["smtp"]["has_password"] = bool(out["smtp"].pop("password", ""))
    out["smtp"]["password"] = ""
    _url = out.get("webhook", {}).get("url", "")
    out["webhook"]["has_url"] = bool(_url)
    out["webhook"]["url_host"] = (urlparse(_url).hostname or "") if _url else ""
    out["webhook"]["url"] = ""
    out.pop("path", None)
    devices = [{k: d[k] for k in ("id", "name", "added")} for d in push_devices(settings)]
    out["push"] = {"enabled": bool(devices), "devices": devices}
    return out


def merge_submitted(old, submitted):
    """Merge a form submission into stored settings. An empty secret field
    keeps the stored secret; "__clear__" removes it."""
    new = json.loads(json.dumps(old))
    for section in ("webhook", "ntfy", "smtp"):
        for k, v in (submitted.get(section) or {}).items():
            if k in ("token", "password", "url") and v == "":
                continue  # blank = keep stored secret (Replace button supplies a new one)
            new[section][k] = "" if v == "__clear__" else v
    for k, v in (submitted.get("events") or {}).items():
        if isinstance(v, dict) and isinstance(new["events"].get(k), dict):
            new["events"][k].update(v)
        else:
            new["events"][k] = v
    if "cooldown_secs" in submitted:
        new["cooldown_secs"] = submitted["cooldown_secs"]
    return new


def secrets_stay_home(old, submitted):
    """ValueError when a server changed while its saved secret was left blank: the secret was typed
    for the old address and is never sent to a new one."""
    for section, address, secret, label in (
        ("ntfy", "server", "token", "ntfy server changed: enter its access token"),
        ("smtp", "host", "password", "mail server changed: enter its password"),
    ):
        new = submitted.get(section) or {}
        if (
            address in new
            and str(new[address]).strip().rstrip("/")
            != str(old[section].get(address) or "").strip().rstrip("/")
            and old[section].get(secret)
            and not new.get(secret)
        ):
            raise ValueError("The %s again, or remove it." % label)


def validate_settings(s):
    """Raise ValueError with a user-facing message on the first problem."""
    if s["webhook"]["enabled"]:
        p = urlparse(s["webhook"]["url"])
        if p.scheme not in ("http", "https") or not p.netloc:
            raise ValueError("Webhook URL must be an http(s) URL")
    if s["ntfy"]["enabled"]:
        p = urlparse(s["ntfy"]["server"])
        if p.scheme not in ("http", "https") or not p.netloc:
            raise ValueError("ntfy server must be an http(s) URL")
        if not s["ntfy"]["topic"]:
            raise ValueError("ntfy topic is required")
    if s["smtp"]["enabled"]:
        if not s["smtp"]["host"]:
            raise ValueError("SMTP host is required")
        if any(c in str(s["smtp"].get("from_name") or "") for c in "\r\n"):
            raise ValueError("The sender name must be one line")
        if not s["smtp"]["to"]:
            raise ValueError("SMTP 'to' address is required")
        if s["smtp"]["security"] not in ("starttls", "tls", "none"):
            raise ValueError("SMTP security must be starttls, tls or none")
        try:
            port = int(s["smtp"]["port"])
        except TypeError, ValueError:
            raise ValueError("SMTP port must be a number") from None
        if not (1 <= port <= 65535):
            raise ValueError("SMTP port must be 1-65535")
        s["smtp"]["port"] = port
    ev = s["events"]
    for key in ("client_offline_long", "client_online_back"):
        sub = ev[key]
        if sub.get("enabled") and not sub.get("client"):
            raise ValueError("Choose which device to watch")
    if ev["client_offline_long"].get("enabled"):
        try:
            mins = int(ev["client_offline_long"]["minutes"])
        except TypeError, ValueError:
            raise ValueError("Offline minutes must be a number") from None
        if not (1 <= mins <= 10080):
            raise ValueError("Offline minutes must be 1-10080")
        ev["client_offline_long"]["minutes"] = mins
    if ev["disk_low"].get("enabled"):
        try:
            mb = int(ev["disk_low"]["threshold_mb"])
        except TypeError, ValueError:
            raise ValueError("Disk threshold must be a number") from None
        if not (1 <= mb <= 1024 * 1024):
            raise ValueError("Disk threshold out of range")
        ev["disk_low"]["threshold_mb"] = mb
    try:
        cd = int(s.get("cooldown_secs", DEFAULT_COOLDOWN))
    except TypeError, ValueError:
        raise ValueError("Cooldown must be a number of seconds") from None
    if not (0 <= cd <= 86400):
        raise ValueError("Cooldown must be 0-86400 seconds")
    s["cooldown_secs"] = cd
    return s


# --------------------------------------------------------------- engine
def make_message(key, kind, server_name, detail=""):
    title_t, body_t = TITLES.get(key.split(":")[0], (key, "%s on %s"))
    title_plain = title_t % (detail or server_name) if "%s" in title_t else title_t
    title = title_plain
    if kind == "resolved":
        title = "Resolved: " + title
        body = "The condition %s cleared on %s." % (title_plain, server_name)
    elif body_t.count("%s") == 2:
        body = body_t % (detail or server_name, server_name)
    elif key.split(":")[0].startswith(("patch_", "pve_", "crowdsec_")):
        body = body_t % (detail or server_name)  # patching and security bodies name the host via detail
    else:
        body = body_t % server_name
    return {"key": key, "kind": kind, "title": title, "message": body, "server": server_name}


def evaluate(conditions, state, now, cooldown=DEFAULT_COOLDOWN, server_name="", caps=True):
    """conditions: {key: (active: bool, detail: str[, text: str])} for enabled checks only
    (absent/None = not evaluated); `text` replaces the alert's standard sentence.
    Returns (messages, new_state)."""
    state = json.loads(json.dumps(state or {}))
    messages = []
    details = {k: (v[1] if isinstance(v, tuple) else "") for k, v in conditions.items()}
    for key, val in conditions.items():
        if val is None:
            continue
        active = bool(val[0] if isinstance(val, tuple) else val)
        cur = state.get(key, {"active": False, "last_sent": 0})
        if active and not cur.get("active"):
            cur["since"] = int(now)
        base = key.split(":")[0]
        if base in INSTANT_KEYS:
            if active and now - cur.get("last_sent", 0) >= cooldown:
                messages.append(make_message(key, "alert", server_name, details.get(key, "")))
                cur["last_sent"] = int(now)
            cur["active"] = False
        elif base.startswith(ONCE_PREFIXES):
            if active and not cur.get("active"):
                messages.append(make_message(key, "alert", server_name, details.get(key, "")))
                cur["last_sent"] = int(now)
            cur["active"] = active
        elif active:
            if isinstance(val, tuple) and val[2:]:
                cur["text"] = val[2]
            if cur.get("acked"):
                cur["active"] = True  # acknowledged from a one-tap link: stay quiet until it clears
            elif now < cur.get("snoozed", 0):
                cur["active"] = True
            else:
                again = base not in SAY_ONCE and now - cur.get("last_sent", 0) >= cooldown
                if not cur.get("active") or again or cur.pop("snoozed", 0):
                    msg = make_message(key, "alert", server_name, details.get(key, ""))
                    if isinstance(val, tuple) and val[2:]:
                        msg["message"] = val[2]
                    messages.append(msg)
                    cur.update(last_sent=int(now), title=msg["title"], text=msg["message"])
                cur["active"] = True
        else:
            if cur.get("active"):
                msg = make_message(key, "resolved", server_name, details.get(key, ""))
                messages.append({**msg, "message": val[2]} if isinstance(val, tuple) and val[2:] else msg)
                cur["last_sent"] = int(now)
            cur["active"] = False
            for gone in ("acked", "snoozed", "title", "text", "since"):
                cur.pop(gone, None)
        state[key] = cur
    # A client's cap keys change with the month: forget old months (and caps removed).
    # Only the check that knows about caps may: the server check must not bring them back as new.
    for key in list(state) if caps else ():
        if key.split(":")[0].startswith(ONCE_PREFIXES) and key not in conditions:
            state.pop(key, None)
    return messages, state


# --------------------------------------------------------------- the saved state
# alerts-state.json is changed by the web server and by two background jobs. Every read-change-write
# holds locked(); nothing is sent while it is held. What is to be said is written into the "outbox" in
# the same write that marks it as said, and leaves it only after it was sent: a job that is stopped
# half way sends the rest at its next run.
def locked(path):
    return file_lock(path + ".lock")


def load_state(path):
    return _load_json(path, {"conditions": {}, "last_delivery": None})


def queue_messages(state, queue, messages):
    """Add to the outbox of one job. Call inside locked(), then save the state."""
    box = state.get("outbox") or []
    for m in messages:
        # A failed message still waiting is out of date once it is said again, or the alert has cleared.
        box = [
            x
            for x in box
            if not (
                x.get("queue") == queue
                and x.get("tries")
                and x["message"].get("key") == m.get("key")
                and (x["message"].get("kind") != m.get("kind") or x["message"] == m)
            )
        ]
        box.append({"id": secrets.token_hex(8), "queue": queue, "message": m})
    state["outbox"] = box


RETRY_WAITS = (60, 300, 900, 3600)  # seconds after each failed try; the last one repeats
RETRY_FOR = 86400


def _after_failure(entry, failed, now):
    """The outbox entry kept for another try at the destinations in `failed`, or None to give up."""
    since = entry.get("since") or int(now)
    if now - since >= RETRY_FOR:
        log.warning("gave up sending an alert after a day (%s)", entry["message"].get("key", "?"))
        return None
    tries = int(entry.get("tries") or 0) + 1
    kept = {**entry, "tries": tries, "since": since}
    kept["next"] = int(now) + RETRY_WAITS[min(tries, len(RETRY_WAITS)) - 1]
    if failed:
        kept["to"] = failed
    return kept


def send_queued(path, queue, send, now):
    """Send what waits in one job's outbox with send(message) -> results, outside the state lock.
    A destination that failed is tried again later; where it worked it is not sent twice.
    Returns the results. Only one sender per queue at a time."""
    deliveries: list[dict] = []
    tried: set = set()
    down: set = set()  # destinations that failed in this run: their old messages wait for the next one
    with file_lock("%s.send-%s.lock" % (path, queue)):
        while True:
            with locked(path):
                waiting = load_state(path).get("outbox") or []
            due = [
                e
                for e in waiting
                if e.get("queue") == queue and e.get("id") not in tried and e.get("next", 0) <= now
            ]
            if not due:
                return deliveries
            entry = min(due, key=lambda e: bool(e.get("tries")))  # new alerts before retries
            tried.add(entry.get("id"))
            to = entry.get("to")
            if to and set(to) <= down:
                continue  # one timeout a run is enough for a dead destination
            try:
                results = send({**entry["message"], "retry_to": to} if to else dict(entry["message"]))
                failed = [r["destination"].split(":")[0] for r in results if not r["ok"]]
                again = bool(failed)
                down.update(failed)
            except Exception as e:  # noqa: BLE001 - one message that cannot be sent never blocks the rest
                log.warning("an alert could not be sent: %s: %s", type(e).__name__, str(e)[:200])
                results, failed, again = [], to, True
            deliveries += results
            kept = _after_failure(entry, failed, now) if again else None
            with locked(path):
                state = load_state(path)
                box = []
                for x in state.get("outbox") or []:
                    if x.get("id") != entry["id"]:
                        box.append(x)
                    elif kept:
                        box.append(kept)
                state["outbox"] = box
                if deliveries:
                    state["last_delivery"] = {"ts": int(now), "results": deliveries}
                save_json(path, state)


# --------------------------------------------------------------- senders
def _post_json(url, payload, headers=None, timeout=5, bearer=""):
    req = urllib.request.Request(  # noqa: S310 - admin-configured http(s) URL, validated on save
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT, **(headers or {})},
        method="POST",
    )
    if bearer:  # not sent on when the server redirects somewhere else
        req.add_unredirected_header("Authorization", "Bearer " + bearer)
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
        return r.status


def send_webhook(cfg, msg):
    text = "%s\n%s" % (msg["title"], msg["message"])
    for link in msg.get("links") or []:
        text += "\n\n%s: %s" % (link["label"], link["url"])
    _post_json(
        cfg["url"],
        {
            "title": msg["title"],
            "message": msg["message"],
            "event": msg["key"],
            "kind": msg["kind"],
            "text": text,
            **({"links": msg["links"]} if msg.get("links") else {}),
        },
    )


def send_ntfy(cfg, msg):
    headers = {}
    if msg.get("actions"):
        headers["Actions"] = msg["actions"]
    _post_json(
        cfg["server"].rstrip("/") + "/",
        {"topic": cfg["topic"], "title": msg["title"], "message": msg["message"], "tags": ["vpn"]},
        headers,
        bearer=cfg.get("token") or "",
    )


def send_smtp(cfg, msg):
    from opsdesk import email_render

    from_addr = cfg.get("from_addr") or cfg.get("user") or "opsdesk-vpn@localhost"
    if cfg.get("from_name"):
        from_addr = formataddr((cfg["from_name"], from_addr))
    subject, text, html_body = email_render.render(msg)
    email = EmailMessage()
    email["Subject"] = subject
    email["From"] = from_addr
    email["To"] = cfg["to"]
    email.set_content(text)  # plain text first: clients without HTML show this
    email.add_alternative(html_body, subtype="html")
    port = int(cfg.get("port") or 587)
    ctx = ssl.create_default_context()
    if cfg.get("security") == "tls":
        with smtplib.SMTP_SSL(cfg["host"], port, timeout=10, context=ctx) as s:
            if cfg.get("user"):
                s.login(cfg["user"], cfg.get("password", ""))
            s.send_message(email)
    else:
        with smtplib.SMTP(cfg["host"], port, timeout=10) as s:
            if cfg.get("security") == "starttls":
                s.starttls(context=ctx)
            if cfg.get("user"):
                s.login(cfg["user"], cfg.get("password", ""))
            s.send_message(email)


def send_push(settings, msg):
    devices = push_devices(settings)
    gone = push.send(settings["push"]["key"], devices, msg)
    if gone and settings.get("path"):
        set_push_devices(settings["path"], lambda ds: [d for d in ds if d["id"] not in gone])
    if len(gone) == len(devices):
        names = ", ".join(d["name"] for d in devices)
        raise push.PushError("%s no longer takes notifications. Turn them on again there." % names)


SENDERS = {"webhook": send_webhook, "ntfy": send_ntfy, "smtp": send_smtp}


def enabled_destinations(settings):
    out = []
    if settings["webhook"]["enabled"] and settings["webhook"]["url"]:
        out.append("webhook")
    if settings["ntfy"]["enabled"] and settings["ntfy"]["server"] and settings["ntfy"]["topic"]:
        out.append("ntfy")
    if settings["smtp"]["enabled"] and settings["smtp"]["host"] and settings["smtp"]["to"]:
        out.append("smtp")
    if settings["push"]["key"] and push_devices(settings):
        out.append("push")
    return out


def _failure(e, cfg):
    if isinstance(e, push.PushError):
        return str(e)
    if isinstance(e, smtplib.SMTPAuthenticationError):
        hint = "" if "@" in str(cfg.get("user") or "") else " Most servers want the full email address."
        return "The mail server refused the sign-in: check the sign-in name and password.%s" % hint
    if isinstance(e, ssl.SSLError):
        where = cfg.get("host") or urlparse(cfg.get("server") or cfg.get("url") or "").hostname or "it"
        return "%s has a certificate that can't be trusted (%s). Check the server name." % (where, e)
    if isinstance(e, (TimeoutError, ConnectionError, socket.gaierror)):
        where = cfg.get("host") or urlparse(cfg.get("server") or cfg.get("url") or "").hostname or "it"
        return "Could not reach %s: %s" % (where, e.strerror or "no answer")
    return "%s: %s" % (type(e).__name__, e)


def send_to_destinations(settings, msg, only=""):
    """Send to every enabled destination. Never raises: failures come back
    as {destination, ok: False, detail} so the collector keeps running."""
    results = []
    for name in enabled_destinations(settings):
        if (only and name != only) or name not in (msg.get("retry_to") or [name]):
            continue
        started = time.monotonic()
        try:
            if name == "push":
                send_push(settings, msg)
            else:
                SENDERS[name](settings[name], msg)
            results.append({"destination": name, "ok": True, "detail": "sent"})
            if time.monotonic() - started > 5:
                log.info("alert via %s was slow: %.1f s", name, time.monotonic() - started)
        except Exception as e:  # noqa: BLE001 - delivery must never break the collector
            log.warning(
                "alert via %s failed after %.1f s (%s): %s: %s",
                name,
                time.monotonic() - started,
                msg.get("key", "?"),
                type(e).__name__,
                str(e)[:200],
            )
            results.append({"destination": name, "ok": False, "detail": _failure(e, settings[name])})
    first = not msg.get("retry_to")
    if first and msg.get("kind") == "alert" and not msg.get("quiet") and settings.get("path"):
        # docker/jobs.sh looks for the likely cause next; the alert did not wait for it
        with contextlib.suppress(OSError), open(os.path.join(os.path.dirname(settings["path"]), CAUSES), "w"):
            pass
    return results
