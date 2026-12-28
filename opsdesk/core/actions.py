"""Signed one-tap alert actions (Flask-free): issue tokens, decorate alert messages, run them.

A token is an HMAC-SHA256 over a small JSON payload with an expiry and is signed with a
per-install key in the state directory. Links open a confirm page; only its POST runs the
action. Nothing here authenticates a browser session: the token is the capability.
"""

from __future__ import annotations

import base64
import contextlib
import datetime
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import tempfile
import threading
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from opsdesk import jsonstate
from opsdesk.alerts import save_json
from opsdesk.container import Container
from opsdesk.core import alert_page
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation

log = logging.getLogger(__name__)
_spend_lock = threading.Lock()

ACTION_SECS = 24 * 3600

ACTIONS: dict[str, tuple[str, str]] = {
    "ack": (
        "Acknowledge alert",
        "Stop notifications for this alert until it clears and fires again.",
    ),
    "snooze": (
        "Snooze 1 hour",
        "No more notifications about this for an hour.",
    ),
    "fix": ("Try the fix", "Do what the button says, and check that it helped."),
    "restart_wg": (
        "Restart WireGuard",
        "Restart the WireGuard service and verify the interface and peers come back. "
        "Every peer disconnects briefly.",
    ),
    "reboot_postpone": (
        "Postpone reboot 1 h",
        "Move this scheduled reboot one hour later. Works once, until the reboot starts.",
    ),
    "update_all": (
        "Start Update all",
        "Update every host with security updates, one at a time, without reboots.",
    ),
}

# Harmless, so a phone does it straight from the notification. Everything else asks first, on its own page.
QUICK = {"snooze", "ack", "reboot_postpone"}

# Alert condition key (before ':') -> the specific action offered first.
ALERT_ACTIONS: dict[str, str] = {
    "tunnel_down": "restart_wg",
    "patch_run_failed": "update_all",
    "patch_security_stale": "update_all",
    "patch_reboot_stale": "update_all",
    "patch_host_down_after_reboot": "update_all",
    "patch_stack_failed": "update_all",
    "patch_regression": "update_all",
}


def _key_path(container: Container) -> str:
    return container.config.path("actions.key")


def _signing_key(container: Container) -> bytes:
    path = _key_path(container)
    try:
        with open(path, "rb") as f:
            key = f.read()
    except OSError:
        key = b""
    if len(key) >= 32:
        return key
    key = secrets.token_bytes(32)
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".actions-key-")
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(key)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(tmp, path)
        except FileExistsError:
            with open(path, "rb") as f:
                existing = f.read()
            if len(existing) >= 32:
                return existing
            os.replace(tmp, path)
            return key
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
    return key


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def issue(
    container: Container,
    action: str,
    params: dict[str, Any] | None = None,
    now: int = 0,
    ttl: int = ACTION_SECS,
) -> str:
    payload = {"a": str(action), "p": params or {}, "e": int(now) + int(ttl), "n": secrets.token_hex(4)}
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    sig = hmac.new(_signing_key(container), raw, hashlib.sha256).hexdigest()[:48]
    return _b64(raw) + "." + sig


ALL_BEFORE = "*"  # in the used links: every link that ends by this time counts as used


def _spent(container: Container) -> dict[str, int]:
    path = container.config.path("actions-used.json")
    try:
        with open(path, encoding="utf-8") as f:
            return {str(k): int(v) for k, v in json.load(f).items()}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, AttributeError) as e:
        # Nobody knows any more which links were used: none made before now works again.
        jsonstate.keep_damaged(path, log, "used alert links", e)
        used = {ALL_BEFORE: int(container.clock.time()) + ACTION_SECS}
        save_json(path, used)  # now, so that the time does not move with every try
        return used


def _spend(container: Container, data: dict[str, Any], now: int, back: bool = False) -> None:
    """Each link works once: remember its number until it would have expired anyway."""
    number = str(data.get("n") or "")
    with _spend_lock:
        used = {k: v for k, v in _spent(container).items() if v >= now}
        if back:
            used.pop(number, None)
        elif number in used or int(data["e"]) <= used.get(ALL_BEFORE, 0):
            raise CoreError("invalid_token", "This action link has already been used.", status=400)
        else:
            used[number] = int(data["e"])
        save_json(container.config.path("actions-used.json"), used)


def verify(container: Container, token: str, now: int = 0) -> dict[str, Any] | None:
    try:
        body, sig = str(token).split(".", 1)
        raw = _unb64(body)
        want = hmac.new(_signing_key(container), raw, hashlib.sha256).hexdigest()[:48]
        if not hmac.compare_digest(sig, want):
            return None
        data = json.loads(raw)
        if not isinstance(data, dict) or int(data.get("e") or 0) < int(now):
            return None
        if str(data.get("a") or "") not in ACTIONS:
            return None
        return data
    except Exception:  # noqa: BLE001 - any malformed token is simply invalid
        return None


def absolute_url(container: Container, path: str) -> str:
    """Where the phone can reach this app: the canonical address when there is one
    (the same one the app redirects IP visits to), else the VPN address."""
    from opsdesk.core import insights as core_insights
    from opsdesk.services import canonical as canonicalmod

    try:
        base = canonicalmod.normalize_canonical(
            container.config.canonical_url
        ) or core_insights.effective_canonical(container)
    except Exception:  # noqa: BLE001 - fall back to the VPN address
        base = ""
    if not base:
        ip = ""
        try:
            subnet = container.patching.vpn_subnet()
            ip = str(next(subnet.hosts())) if subnet is not None else ""
        except Exception:  # noqa: BLE001 - fall back to the server name
            ip = ""
        host = ip or (container.config.server_name or "localhost").strip() or "localhost"
        port = int(container.config.app_port or 0)
        base = "https://%s%s" % (host, (":%d" % port) if port and port != 443 else "")
    return base + path


def reboot_notices(container: Container, now: int) -> int:
    """Collector: "<host> reboots in N min" with a Postpone 1 h link, once per scheduled reboot."""
    from opsdesk import alerts as alertmod

    svc = container.patching
    due = svc.reboot_notices_due()
    if not due:
        return 0
    settings = alertmod.load_settings(container.config.alerts_file)
    if (settings.get("events") or {}).get("patch_reboot_notice", True) is False:
        for _host, run in due:
            svc.mark_reboot_notified(run)
        return 0
    sent = 0
    for host, run in due:
        at = int(run["checks"]["expected_at"])
        mins = max(1, (at - now + 59) // 60)
        tok = issue(
            container, "reboot_postpone", {"run": int(run["id"]), "at": at}, now, ttl=max(60, at - now)
        )
        url = absolute_url(container, "/act/" + tok)
        msg = {
            "key": "patch_reboot_notice:%s" % host["id"],
            "kind": "alert",
            "title": "%s reboots in %d min" % (host["name"], mins),
            "message": "%s reboots at %s (scheduled). Postpone it by an hour: %s"
            % (host["name"], datetime.datetime.fromtimestamp(at).strftime("%H:%M"), url),
            "links": [{"label": "Postpone 1 h", "url": url, "quick": True}],
            "actions": "view, Postpone 1 h, %s, clear=true" % url,
        }
        alertmod.send_to_destinations(settings, msg)
        svc.mark_reboot_notified(run)
        sent += 1
    return sent


def decorate(container: Container, msg: dict[str, Any], now: int) -> None:
    """Attach what can be done about it to an outgoing alert: signed one-tap links, best one first."""
    aid = str(msg.get("tag") or msg.get("key") or "")
    if msg.get("kind") != "alert" or not alert_page.lasting(aid):
        return
    links: list[dict[str, Any]] = []

    def add(action: str, label: str, params: dict[str, Any] | None = None) -> None:
        url = absolute_url(container, "/act/" + issue(container, action, params, now))
        mine = action == "fix" and (params or {})["fix"]["rule"]["fix"] == "know"  # only remembers something
        links.append({"label": label, "url": url, "quick": action in QUICK or mine})

    known = ALERT_ACTIONS.get(aid.split(":")[0])
    if known:
        add(known, ACTIONS[known][0])
    else:
        try:
            fix = alert_page.fix_for(container, aid)
        except Exception as e:  # noqa: BLE001 - the alert goes out without this button
            log.warning("no fix to offer for %s: %s: %s", aid, type(e).__name__, str(e)[:200])
            fix = None
        if fix:
            add("fix", fix["label"], {"key": aid, "fix": fix})
    add("snooze", "Snooze 1 hour", {"key": aid})
    add("ack", "Acknowledge", {"key": aid})
    msg["links"], msg["page"] = links, "/app/alerts/" + quote(aid, safe="")
    msg["actions"] = "; ".join("view, %s, %s, clear=true" % (_plain(lk["label"]), lk["url"]) for lk in links)


def _plain(label: str) -> str:
    """ntfy separates its fields with commas and semicolons."""
    return re.sub(r"[,;=\"']", " ", label)


@dataclass(frozen=True)
class ActionPreviewInput:
    token: str = ""


@dataclass(frozen=True)
class ActionPreviewResult:
    action: str
    label: str
    description: str
    key: str


@operation(
    "actions.preview",
    mode="read",
    summary="Read a signed one-tap alert action link without running it.",
    input_type=ActionPreviewInput,
    output_type=ActionPreviewResult,
    errors=("invalid_token",),
)
def preview(ctx: OpContext, inp: ActionPreviewInput) -> ActionPreviewResult:
    data = verify(ctx.container, inp.token, int(ctx.container.clock.time()))
    if not data:
        raise CoreError("invalid_token", "This action link is invalid or has expired.", status=400)
    action = str(data["a"])
    label, desc = ACTIONS[action]
    params = data.get("p") or {}
    if action == "fix":
        label, desc = str(params["fix"]["label"]), str(params["fix"]["ask"])
    return ActionPreviewResult(action=action, label=label, description=desc, key=str(params.get("key") or ""))


@dataclass(frozen=True)
class ActionRunInput:
    token: str = ""


@dataclass(frozen=True)
class ActionRunResult:
    action: str
    message: str


@operation(
    "actions.run",
    mode="write",
    summary="Run a signed one-tap alert action (its fix, snooze, acknowledge).",
    input_type=ActionRunInput,
    output_type=ActionRunResult,
    errors=("invalid_token", "action_failed"),
)
def run(ctx: OpContext, inp: ActionRunInput) -> ActionRunResult:
    c = ctx.container
    now = int(c.clock.time())
    data = verify(c, inp.token, now)
    if not data:
        raise CoreError("invalid_token", "This action link is invalid or has expired.", status=400)
    action = str(data["a"])
    params = data.get("p") or {}
    _spend(c, data, now)
    try:
        message = _run(ctx, action, params, now)
    except CoreError as e:
        _spend(c, data, now, back=True)  # nothing happened: the link may be tried again
        ctx.log_action("alert_action", result="error: %s" % e.message, do=action)
        raise
    ctx.log_action("alert_action", result="ok", do=action)
    return ActionRunResult(action=action, message=message)


def _run(ctx: OpContext, action: str, params: dict[str, Any], now: int) -> str:
    c = ctx.container
    if action in ("ack", "snooze"):
        until = now + 3600 if action == "snooze" else 0
        if not alert_page.quiet(c, str(params.get("key") or ""), until, ack=action == "ack", by="link"):
            return "That alert has already cleared."
        return alert_page.ACKED if action == "ack" else alert_page.snoozed_text(1)

    if action == "fix":
        return alert_page.run_fix(c, str(params.get("key") or ""), params["fix"])

    if action == "restart_wg":
        from opsdesk.core import server as core_server

        restarted = core_server.restart_server(ctx, core_server.RestartServerInput(ack=True))
        peers = restarted.peer_count
        expected = restarted.expected_peers
        tail = ""
        if peers is not None:
            tail = "; %s peer(s)%s" % (peers, (" of %d" % expected) if expected is not None else "")
        return "WireGuard restarted on port %s%s." % (restarted.port, tail)

    if action == "reboot_postpone":
        try:
            host, new_at = c.patching.postpone_reboot(
                int(params.get("run") or 0), int(params.get("at") or 0), actor="postpone link"
            )
        except Exception as e:  # noqa: BLE001 - shown on the confirm page
            raise CoreError("action_failed", str(e), status=409) from e
        return "%s now reboots at %s." % (
            host["name"],
            datetime.datetime.fromtimestamp(new_at).strftime("%H:%M"),
        )

    if action == "update_all":
        from opsdesk.core import patching as core_patching

        started = core_patching.update_all(
            ctx, core_patching.PatchUpdateAllInput(mode="security", reboot=False, actor="alert-link")
        )
        return "Updating %d host(s) in the background; follow it on the Patching page." % started.host_count

    raise CoreError("invalid_token", "Unknown action.", status=400)
