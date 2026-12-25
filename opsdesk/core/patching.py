"""Patching operations and read helpers for managed hosts (Flask-free).

Pages read the last collected snapshot from the DB: they never call the helper/SSH on load.
Actions (refresh, dry run, run, policy, adopt, enrol, reboot, ...) are registered here as
operations, each keeping its audit entry and its post-action `collect`. See docs/PATCHING.md.
"""

import contextlib
import copy
import datetime
import ipaddress
import json
import logging
from dataclasses import dataclass, field
from typing import Any, Literal

from opsdesk import remote_hosts
from opsdesk.container import Container
from opsdesk.core.clients import valid_name
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError
from opsdesk.formatting import abs_time, ago
from opsdesk.logging_setup import best_effort, degraded
from opsdesk.services import onboarding as onboardmod
from opsdesk.services import public_address as publicmod
from opsdesk.services.patching import (
    LOST_OWN_RUN,
    PATCH_ENGINE_PACKAGES,
    host_offset,
    host_tz,
    host_zone,
    next_window_start,
    policy_from_form,
)

log = logging.getLogger(__name__)

# ------------------------------------------------------------------ shared stores

_onboard_stores: dict[str, onboardmod.OnboardStore] = {}


def onboard_store(container: Container) -> onboardmod.OnboardStore:
    path = container.config.path("onboarding.json")
    st = _onboard_stores.get(path)
    if st is None:
        st = _onboard_stores[path] = onboardmod.OnboardStore(path, clock=lambda: container.clock.time())
    return st


def batch(container: Container) -> Any:
    return container.patching.batch_runner(container.config.path("patch-batch.json"))


# ------------------------------------------------------------------ inputs and results


@dataclass(frozen=True)
class HostIdInput:
    host_id: str


@dataclass(frozen=True)
class EmptyPatchInput:
    pass


@dataclass(frozen=True)
class PatchOkResult:
    host_id: str
    host_name: str


@dataclass(frozen=True)
class PatchRemoveHostResult:
    host_id: str
    host_name: str
    warnings: list[str]  # sites online that were switched off with it


@dataclass(frozen=True)
class PatchGuestConfirmInput:
    host_id: str
    choice: str


@dataclass(frozen=True)
class PatchSnapshotOptionsInput:
    host_id: str
    snapshot_on: bool
    vmstate: bool
    soak_days: str = "3"


@dataclass(frozen=True)
class PatchSnapshotActionInput:
    host_id: str
    snap_id: int
    confirm: str = ""
    actor: str = ""


@dataclass(frozen=True)
class PatchSnapshotResult:
    host_id: str
    host_name: str
    snapshot: str


@dataclass(frozen=True)
class PolicySaveInput:
    host_id: str
    form: dict[str, str]
    ack_local_reboot: bool = False
    ack_engine: bool = False


@dataclass(frozen=True)
class PolicySaveResult:
    host_id: str
    host_name: str
    written: tuple[str, ...]


@dataclass(frozen=True)
class PatchDryrunInput:
    host_id: str
    mode: str = "all"


@dataclass(frozen=True)
class PatchDryrunResult:
    host_id: str
    mode: str
    plan: dict[str, Any]


@dataclass(frozen=True)
class PatchRunInput:
    host_id: str
    mode: str = "all"
    digest: str = ""
    engine_ack: bool = False
    actor: str = ""
    override: str = ""


@dataclass(frozen=True)
class PatchRunResult:
    host_id: str
    host_name: str
    changed: tuple[str, ...]
    result: dict[str, Any]


@dataclass(frozen=True)
class PatchAdoptInput:
    host_id: str
    form: dict[str, str]
    ack: bool = False


@dataclass(frozen=True)
class PatchAdoptResult:
    host_id: str
    host_name: str
    removed: tuple[str, ...]
    backup_dir: str


@dataclass(frozen=True)
class PatchDiscoverResult:
    checked: int
    ssh_ok: int


@dataclass(frozen=True)
class PatchEnrolInput:
    address: str
    name: str = ""
    ssh_user: str = "root"
    fingerprint: str = ""
    ssh_port: str = ""
    ack_fingerprint: bool = False
    ack_key: bool = False
    bootstrap_key: str = ""
    bootstrap_pem: str = ""


@dataclass(frozen=True)
class PatchEnrolResult:
    host_id: str
    host_name: str
    address: str


@dataclass(frozen=True)
class PatchJoinClientInput:
    name: str
    lan_ip: str = ""


@dataclass(frozen=True)
class PatchJoinClientResult:
    name: str
    lan_ip: str


@dataclass(frozen=True)
class PatchRemoveHostInput:
    host_id: str
    confirm: str = ""


@dataclass(frozen=True)
class PatchStacksRunInput:
    host_id: str
    targets: tuple[str, ...] = ()
    actor: str = ""
    override: str = ""


@dataclass(frozen=True)
class PatchStacksRunResult:
    host_id: str
    host_name: str
    done_count: int
    result: dict[str, Any]


@dataclass(frozen=True)
class PatchDiskResult:
    host_id: str
    host_name: str
    result: dict[str, Any]


def _docker_clean(ctx: OpContext, host: dict[str, Any], look: bool) -> dict[str, Any]:
    svc = ctx.container.patching
    if host.get("kind") == "local" and ctx.container.config.backend != "fake":
        return dict(svc.helper.json("docker-clean", input=json.dumps({"look": look}).encode()) or {})
    return dict(ctx.container.healing.ask(host, "docker-clean", {"look": look}, 600) or {})


@operation(
    "patching.disk_preview",
    mode="read",
    summary="Count old Docker images that could be cleared to free disk space on a server.",
    input_type=HostIdInput,
    output_type=PatchDiskResult,
    errors=("not_found", "helper_failed"),
)
def disk_preview(ctx: OpContext, inp: HostIdInput) -> PatchDiskResult:
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "checking disk space")
    try:
        result = _docker_clean(ctx, host, True)
    except (HelperError, ValueError, OSError) as e:
        raise CoreError("helper_failed", "Could not check old images: %s" % e, status=502) from e
    return PatchDiskResult(host_id=host["id"], host_name=host["name"], result=result)


@operation(
    "patching.disk_clean",
    mode="write",
    summary="Clear old Docker images that nothing uses to free disk space on a server.",
    input_type=HostIdInput,
    output_type=PatchDiskResult,
    errors=("not_found", "helper_failed"),
)
def disk_clean(ctx: OpContext, inp: HostIdInput) -> PatchDiskResult:
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "freeing disk space")
    try:
        result = _docker_clean(ctx, host, False)
    except (HelperError, ValueError, OSError) as e:
        ctx.log_action("patch_disk_clean", result="error: %s" % e, host=host["name"])
        raise CoreError("helper_failed", "Could not free disk space: %s" % e, status=502) from e
    ctx.log_action("patch_disk_clean", result="ok", host=host["name"])
    return PatchDiskResult(host_id=host["id"], host_name=host["name"], result=result)


@dataclass(frozen=True)
class PatchStackAutoInput:
    host_id: str
    path: str
    auto: bool


@dataclass(frozen=True)
class PatchStackAutoResult:
    host_id: str
    path: str
    stack_name: str
    auto: bool


@dataclass(frozen=True)
class PatchRebootNowInput:
    host_id: str
    confirm: str = ""
    actor: str = ""
    override: str = ""


@dataclass(frozen=True)
class PatchRebootScheduleInput:
    host_id: str
    at_raw: str
    actor: str = ""
    override: str = ""


@dataclass(frozen=True)
class PatchRebootScheduleResult:
    host_id: str
    host_name: str
    at: int


@dataclass(frozen=True)
class PatchPolicyAssignInput:
    host_id: str
    policy_id: str
    actor: str = ""


@dataclass(frozen=True)
class PatchUpdateAllInput:
    mode: str = "all"
    reboot: bool = False
    actor: str = ""
    override: str = ""


@dataclass(frozen=True)
class PatchFreezeAddInput:
    start: str
    end: str
    reason: str


@dataclass(frozen=True)
class PatchFreezeIdInput:
    freeze_id: int


@dataclass(frozen=True)
class PatchFreezeResult:
    freeze_id: int
    not_paused: list[str] = field(default_factory=list)  # hosts still updating by themselves


@dataclass(frozen=True)
class PatchUpdateAllResult:
    host_count: int
    reboot: bool
    state: dict[str, Any]


@dataclass(frozen=True)
class PatchUpdateAllCancelInput:
    pass


@dataclass(frozen=True)
class PatchUpdateAllCancelResult:
    stopped: bool


@dataclass(frozen=True)
class PatchWaveInput:
    host_id: str
    wave: str


@dataclass(frozen=True)
class PatchOnboardStartInput:
    address: str
    name: str = ""


@dataclass(frozen=True)
class PatchOnboardStartResult:
    code: str
    address: str
    command: str = ""  # only for a sealed join: shown once


@dataclass(frozen=True)
class PatchOnboardCodeInput:
    code: str


@dataclass(frozen=True)
class PatchOnboardFinishResult:
    state: dict[str, Any]
    status_code: int


@dataclass(frozen=True)
class PatchOnboardReportInput:
    code: str
    remote_addr: str
    body: str


@dataclass(frozen=True)
class PatchOnboardReportResult:
    ok: bool
    message: str
    status_code: int


@dataclass(frozen=True)
class PatchJoinStartInput:
    name: str
    mode: Literal["lan", "internet", "sealed"] = "lan"


@dataclass(frozen=True)
class PatchJoinPeerInput:
    code: str
    remote_addr: str
    body: str = ""
    enrol_base: str = ""  # https://<server VPN IP>:<port>, where the script continues


@dataclass(frozen=True)
class PatchJoinPeerResult:
    body: str
    status_code: int
    enrol_base: str = ""


@dataclass(frozen=True)
class PatchOnboardStatusResult:
    kind: str  # "join" (not on the VPN yet) or "vpn" (a VPN device)
    name: str
    address: str
    expires: int
    command: str
    state: dict[str, Any]


# ------------------------------------------------------------------ read helpers


def windows_refusal(host: dict[str, Any], what: str) -> None:
    """Windows PCs are managed by the tray app; Linux update/patch steps are hidden, not failed."""
    if host.get("transport") == "app":
        raise CoreError(
            "not_supported",
            "%s is a Windows PC managed by the tray app; %s is not available there yet."
            % (host.get("name") or "This PC", what),
            status=409,
        )


def _owner_updates_refusal(host: dict[str, Any], code: str = "invalid_input") -> None:
    """A host kept on its own update setup is only reported on, not installed by OpsDesk."""
    if host.get("updates_owner") == "host":
        raise CoreError(
            code,
            "%s updates itself. Let OpsDesk manage its updates first." % (host.get("name") or "This host"),
            status=400,
        )


def host_or_404(container: Container, host_id: str) -> dict[str, Any]:
    svc = container.patching
    if host_id == "local":  # once added over SSH, that row is this server
        local = svc.ensure_local()
        host = svc.store.own_host() or local
    else:
        host = svc.host(host_id)
    if host is None or host.get("detached"):
        raise CoreError("not_found", "Host not found.", status=404)
    return host


def stack_view(st: dict[str, Any]) -> dict[str, Any]:
    """One stack as the page shows it: it either updates automatically or it does not.
    `updates`: "auto" | "off" | "self" (Nextcloud AIO updates itself); `locked` explains why
    there is no switch (the choice is made on the host, not here); `newer`: a newer image exists."""
    reason = st.get("protection_reason") or ""
    view = {**st, "locked": "", "newer": any(i.get("update_available") for i in st.get("images") or [])}
    if reason.startswith("Nextcloud AIO"):
        view["updates"] = "self"
    elif st.get("no_auto_update_marker"):
        view["updates"] = "off"
        view["locked"] = "its folder has a .no-auto-update file; delete it to choose here"
    else:
        view["updates"] = "auto" if (not st.get("protected") and st.get("mode") == "auto") else "off"
    return view


def reboot_watch(container: Container, host: dict[str, Any], now: int) -> dict[str, Any] | None:
    """The reboot OpsDesk is waiting on right now (issued, or a scheduled one that is due)."""
    for run in container.patching.store.pending_reboots(host["id"]):
        checks = run.get("checks") or {}
        expected = int(checks.get("expected_at") or run["ts"])
        if run.get("action") == "scheduled":
            if now < expected:
                continue
            issued_at = expected
        else:
            issued_at = int(checks.get("issued_at") or run["ts"])
        return {
            "id": run["id"],
            "issued_at": issued_at,
            "deadline": int(checks.get("deadline") or run["ts"] + 900),
        }
    return None


def _host_compliance(svc: Any, host: dict[str, Any], now: int) -> dict[str, Any]:
    from opsdesk.services import patch_compliance

    return dict(patch_compliance.host_compliance(svc, host, now))


def host_view(container: Container, host: dict[str, Any]) -> dict[str, Any]:  # noqa: C901
    """Template context for one host: latest snapshot, policy, derived display data."""
    svc = container.patching
    snap = svc.latest(host["id"])
    policy = svc.policy_of(host)
    payload = (snap or {}).get("payload") or {}
    now = int(container.clock.time())
    pend = payload.get("pending") or {}
    reb = payload.get("reboot") or {}
    h = payload.get("host") or {}
    needs = bool(pend.get("security") or reb.get("required") or snap is None or not snap.get("ok", True))
    age = now - int(snap["ts"]) if snap else 0
    return {
        "host": host,
        "policy": policy,
        "snap": snap,
        "payload": payload,
        "pending": pend,
        "reboot": reb,
        "hostinfo": h,
        "age_secs": age,
        "age_label": ago(int(snap["ts"]), now) if snap else "never",
        "age_abs": abs_time(int(snap["ts"])) if snap else "",
        "stale": bool(snap and (not snap.get("ok", True) or age > 3600)),
        "needs_attention": needs,
        "next_run": (
            next_window_start(policy, now, host_offset(payload), host_zone(payload))
            if policy.get("os_updates") != "off"
            else 0
        ),
        "now": now,
        "last_auto": payload.get("last_auto_run") or {},
        "runs": svc.store.runs(host["id"], 30),
        "engine_excluded": [n for n in policy.get("excluded_packages") or [] if n in PATCH_ENGINE_PACKAGES],
        "stacks": [stack_view(st) for st in payload.get("stacks") or []],
        "all_policies": svc.store.policies(),
        "stacks_newer": sum(
            1 for s in payload.get("stacks") or [] for i in s.get("images") or [] if i.get("update_available")
        ),
        "reboot_watch": reboot_watch(container, host, now),
        "ctx": svc.host_context(payload),
        "pve": svc.pve.view(host),
        "freeze": svc.freezes.active(),
        "compliance": _host_compliance(svc, host, now),
    }


def onboard_state(container: Container, rec: dict[str, Any]) -> dict[str, Any]:
    """The onboarding record as the wait page polls it (the web layer adds `redirect`)."""
    out: dict[str, Any] = {
        "state": rec["state"],
        "error": rec.get("error") or "",
        "host_id": rec.get("host_id") or "",
    }
    if rec["state"] in ("waiting", "joining") and container.clock.time() > float(rec["expires"]):
        out.update(state="expired", error="The command expired before it ran. Start again.")
    if rec.get("fetched"):
        out["fetched"] = True
    if rec.get("joined"):
        out["joined"] = True
    rep = rec.get("reported") or {}
    out["hostname"] = rep.get("hostname") or ""
    out["os"] = rep.get("os") or ""
    return out


def server_base(container: Container, host: str, is_secure: bool) -> str:
    """https://<server VPN IP>:<port>: reachable from every VPN device without DNS."""
    svc = container.patching
    ip = svc.server_vpn_ip() or host.rsplit(":", 1)[0]
    port = host.rsplit(":", 1)[1] if ":" in host else "443"
    scheme = "https" if is_secure or svc.backend != "fake" else "http"
    return "%s://%s:%s" % (scheme, ip, port)


def cert_pin(container: Container) -> str:
    if container.patching.backend == "fake":
        return ""
    return onboardmod.cert_pin(container.config.path("tls/cert.pem"))


def add_check_data(
    container: Container,
    address: str,
    name: str,
    ssh_user: str,
    lan_ip: str,
    ssh_port: Any = "",
) -> dict[str, Any]:
    """Everything the "add a host" check page shows. `warnings` are non-fatal problems to flash."""
    svc = container.patching
    try:
        checked = svc.check_address(address, ssh_port)
    except (HelperError, ValueError) as e:
        raise CoreError("check_failed", str(e), status=400) from e
    warnings: list[str] = []
    pub = ""
    install_cmd = ""
    try:
        user_clean = remote_hosts.ssh_user(ssh_user)
    except HelperError as e:
        raise CoreError("check_failed", str(e), status=400) from e
    if svc.backend != "fake":
        try:
            _priv, pub = svc.remote.ensure_keypair()
        except Exception as e:  # noqa: BLE001 - the check result still shows; enrol will surface it
            degraded(log, "creating the managed-host SSH key", e)
            warnings.append("SSH key: %s" % e)
        if pub:
            # Run on the server, signed in as that user: it lets OpsDesk's own key in, nothing else.
            line = svc.onboard_authorized_line()
            install_cmd = (
                "install -d -m 0700 ~/.ssh && "
                f"printf '%s\\n' '{line}' >> ~/.ssh/authorized_keys && chmod 0600 ~/.ssh/authorized_keys"
            )
    try:
        sought = svc.seek_keys()
    except Exception as e:  # noqa: BLE001 - no keys to offer; terminal path still works
        degraded(log, "looking for SSH keys to offer", e)
        sought = []
    return {
        "check": {
            **checked,
            "ssh_user": user_clean,
            "name": (name or "").strip(),
            "lan_ip": (lan_ip or "").strip(),
        },
        "pubkey": pub,
        "install_cmd": install_cmd,
        "sought_keys": sought,
        "warnings": warnings,
    }


@dataclass(frozen=True)
class PatchEnrolCheckInput:
    address: str
    ssh_user: str = "root"
    ssh_port: str = ""


@dataclass(frozen=True)
class PatchEnrolCheckResult:
    check: dict[str, Any]
    pubkey: str
    install_cmd: str
    sought_keys: list[dict[str, Any]]
    warnings: list[str]


@operation(
    "patching.enrol_check",
    mode="write",
    summary="Read a server's SSH host key and list the ways to give OpsDesk access, before enrolling it.",
    input_type=PatchEnrolCheckInput,
    output_type=PatchEnrolCheckResult,
    errors=("check_failed",),
)
def enrol_check(ctx: OpContext, inp: PatchEnrolCheckInput) -> PatchEnrolCheckResult:
    return PatchEnrolCheckResult(
        **add_check_data(ctx.container, inp.address.strip(), "", inp.ssh_user, "", inp.ssh_port)
    )


def onboard_script(ctx: OpContext, code: str, remote_addr: str | None, host: str, is_secure: bool) -> str:
    """Public: what `curl … | sudo sh` runs on the device. Only for the device the code was made
    for (its VPN IP), only while the code is fresh. Not an operation: the web layer serves it."""
    c = ctx.container
    st = onboard_store(c)
    rec, why = st.usable(code, remote_addr)
    if not rec:
        ctx.log_action("patch_onboard_fetch", result="refused: %s" % why, source=remote_addr or "")
        return onboardmod.error_script(why)
    st.update(code, fetched=int(c.clock.time()))
    return onboardmod.enrol_script(
        rec, server_base(c, host, is_secure), cert_pin(c), c.patching.onboard_authorized_line()
    )


def enrol_key(ctx: OpContext, code: str, remote_addr: str | None) -> tuple[str, int]:
    """Public: the authorized_keys line (OpsDesk's public key, limited to the VPN subnet) for the
    generic join script, over the VPN. Only from the code's VPN IP while the code is fresh."""
    rec, why = onboard_store(ctx.container).usable(code, remote_addr)
    if not rec:
        ctx.log_action("patch_join_key", result="refused: %s" % why, source=remote_addr or "")
        return why, 403
    return ctx.container.patching.onboard_authorized_line(), 200


def vpn_base(container: Container) -> str:
    """OpsDesk's address inside the VPN, on its own port (whatever port the request came in on)."""
    host = "%s:%d" % (container.config.server_name or "localhost", int(container.config.app_port))
    return server_base(container, host, container.patching.backend != "fake")


def join_target(container: Container, rec: dict[str, Any]) -> tuple[str, str]:
    """(address, certificate pin) a joining machine uses. Behind the user's own proxy the pin is
    empty: the proxy's certificate is checked the ordinary way."""
    if rec.get("mode") == "internet":
        cfg = container.public_address.load()
        return str(cfg.get("url") or ""), "" if cfg.get("own_proxy") else cert_pin(container)
    port = int(container.config.app_port)
    scheme = "https" if container.patching.backend != "fake" else "http"
    host = "%s:%d" % (container.config.server_name or "localhost", port)
    return join_base(container, host, scheme), cert_pin(container)


def join_script(ctx: OpContext, code: str) -> str:
    """Public: the script a joining machine pipes into sh; a refusal is a script that says why."""
    st = onboard_store(ctx.container)
    rec, why = st.usable_join(code)
    if not rec:
        return onboardmod.error_script(why)
    st.update(code, fetched=int(ctx.container.clock.time()))
    return onboardmod.join_script(*_script_args(ctx.container, rec))


def _script_args(container: Container, rec: dict[str, Any]) -> tuple[str, str, str]:
    base, pin = join_target(container, rec)
    return base, rec["code"], pin


def join_base(container: Container, host: str, scheme: str) -> str:
    """The address a machine off the VPN reaches OpsDesk at: the host of the split-tunnel
    Endpoint (the server's LAN IP by default), which the machine must reach to join anyway.
    Internal names such as the canonical one often resolve only through the VPN's DNS.
    Falls back to the address the admin uses."""
    port = host.rsplit(":", 1)[1] if ":" in host and not host.endswith("]") else ""
    ep = str((container.helper_client.info() or {}).get("split_endpoint") or "")
    lan = ep.rsplit(":", 1)[0] if ":" in ep else ""
    if not lan:
        return "%s://%s" % (scheme, host)
    return "%s://%s%s" % (scheme, lan, ":" + port if port else "")


# ------------------------------------------------------------------ operations


def _freeze_override(ctx: OpContext, override: str, at: int | None = None) -> str:
    """During a freeze a manual action needs a reason; returns it ('' outside a freeze)."""
    try:
        return str(ctx.container.patching.freezes.check(override, at))
    except ValueError as e:
        raise CoreError("frozen", str(e), status=409) from e


def _ok(host: dict[str, Any]) -> PatchOkResult:
    return PatchOkResult(host_id=host["id"], host_name=host["name"])


@operation(
    "patching.refresh",
    mode="write",
    summary="Update the host's package lists and collect a fresh status snapshot.",
    input_type=HostIdInput,
    output_type=PatchOkResult,
    errors=("not_found", "helper_failed"),
)
def refresh(ctx: OpContext, inp: HostIdInput) -> PatchOkResult:
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "checking updates")
    try:
        ctx.container.patching.collect(host, update_first=True)
    except (HelperError, ValueError) as e:
        ctx.log_action("patch_refresh", result="error: %s" % e, host=host["name"])
        raise CoreError("helper_failed", "Refresh failed: %s" % e, status=502) from e
    ctx.log_action("patch_refresh", result="ok", host=host["name"])
    return _ok(host)


@operation(
    "patching.drives_setup",
    mode="write",
    summary="Install smartmontools on a server, so its drives' own health reports can be read.",
    input_type=HostIdInput,
    output_type=PatchOkResult,
    errors=("not_found", "helper_failed"),
)
def drives_setup(ctx: OpContext, inp: HostIdInput) -> PatchOkResult:
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "drive health checks")
    try:
        ctx.container.patching.drives_setup(host)
    except (HelperError, ValueError) as e:
        ctx.log_action("patch_drives_setup", result="error: %s" % e, host=host["name"])
        raise CoreError("helper_failed", str(e), status=502) from e
    ctx.log_action("patch_drives_setup", result="ok", host=host["name"])
    return _ok(host)


@operation(
    "patching.policy_save",
    mode="write",
    summary="Validate a patch policy from the editor form and write it to the host.",
    input_type=PolicySaveInput,
    output_type=PolicySaveResult,
    errors=("not_found", "invalid_input", "ack_reboot_required", "ack_engine_required", "helper_failed"),
)
def policy_save(ctx: OpContext, inp: PolicySaveInput) -> PolicySaveResult:
    svc = ctx.container.patching
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "an update policy")
    _owner_updates_refusal(host)
    try:
        policy = policy_from_form(inp.form)
    except ValueError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    if host.get("own") and policy["auto_reboot"] != "never":
        raise CoreError(
            "invalid_input",
            "OpsDesk runs on this server, so it is only restarted by hand. Set automatic reboot to never.",
            status=400,
        )
    if host["kind"] == "local" and policy["auto_reboot"] != "never" and not inp.ack_local_reboot:
        raise CoreError(
            "ack_reboot_required",
            "Automatic reboot on the VPN server needs the explicit warning ticked.",
            status=400,
        )
    engine_now = set(policy["excluded_packages"]) & PATCH_ENGINE_PACKAGES
    engine_before = set(svc.policy_of(host).get("excluded_packages") or []) & PATCH_ENGINE_PACKAGES
    if engine_before - engine_now and not inp.ack_engine:
        raise CoreError(
            "ack_engine_required",
            "Engine packages were un-excluded: confirm you mean it (see the tick box).",
            status=400,
        )
    try:
        result = svc.apply_policy(host, policy)
    except (HelperError, ValueError) as e:
        ctx.log_action("patch_policy", result="error: %s" % e, host=host["name"])
        raise CoreError("helper_failed", "Could not apply the policy: %s" % e, status=502) from e
    written = tuple(result.get("written") or [])
    ctx.log_action(
        "patch_policy",
        result="ok",
        host=host["name"],
        os_updates=policy["os_updates"],
        reboot=policy["auto_reboot"],
        written=";".join(written),
    )
    with contextlib.suppress(HelperError, ValueError):
        svc.collect(host)
    return PolicySaveResult(host_id=host["id"], host_name=host["name"], written=written)


def _engine_packages(plan: dict[str, Any]) -> list[str]:
    return [p["name"] for p in plan.get("packages") or [] if p["name"] in PATCH_ENGINE_PACKAGES]


@operation(
    "patching.dryrun",
    mode="read",
    summary="Show what an update run would change on the host, without changing anything.",
    input_type=PatchDryrunInput,
    output_type=PatchDryrunResult,
    errors=("not_found", "invalid_input", "helper_failed"),
)
def dryrun(ctx: OpContext, inp: PatchDryrunInput) -> PatchDryrunResult:
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "planning updates")
    if inp.mode not in ("security", "all"):
        raise CoreError("invalid_input", "mode must be security or all", status=400)
    try:
        plan = ctx.container.patching.dryrun(host, inp.mode)
    except (HelperError, ValueError) as e:
        raise CoreError("helper_failed", str(e), status=502) from e
    plan["engine_packages"] = _engine_packages(plan)
    return PatchDryrunResult(host_id=host["id"], mode=inp.mode, plan=plan)


@operation(
    "patching.run",
    mode="write",
    summary="Run the confirmed OS update on the host (the dry-run digest must still match).",
    input_type=PatchRunInput,
    output_type=PatchRunResult,
    errors=("not_found", "invalid_input", "engine_ack_required", "dryrun_changed", "helper_failed", "frozen"),
)
def run(ctx: OpContext, inp: PatchRunInput) -> PatchRunResult:
    svc = ctx.container.patching
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "installing updates")
    _owner_updates_refusal(host)
    mode = inp.mode
    if mode not in ("security", "all") or not inp.digest:
        raise CoreError(
            "invalid_input", "Missing or invalid confirmation. Review the dry run again.", status=400
        )
    override = _freeze_override(ctx, inp.override)
    snap = svc.latest(host["id"])
    pkgs = (((snap or {}).get("payload") or {}).get("pending") or {}).get("packages") or []
    engine = [p["name"] for p in pkgs if p.get("name") in PATCH_ENGINE_PACKAGES]
    if engine and mode == "all" and not inp.engine_ack:
        raise CoreError(
            "engine_ack_required",
            "Docker engine packages (%s) need the explicit tick naming them." % ", ".join(engine),
            status=400,
        )
    try:
        from opsdesk.core import jobs as core_jobs

        job = core_jobs.track(
            ctx.container,
            "patch:%s" % host["id"],
            "Updating %s" % host["name"],
            "Installing %s updates" % mode,
        )
        result = svc.run(host, mode, inp.digest, engine_ack=inp.engine_ack, actor=inp.actor, watch=job)
    except HelperError as e:
        ctx.log_action("patch_run", result="error: %s" % e, host=host["name"], mode=mode)
        if str(e) == LOST_OWN_RUN:  # not failed: the run carries on there
            raise CoreError("helper_failed", str(e), status=502) from e
        if str(e).startswith("dryrun_changed"):
            raise CoreError(
                "dryrun_changed",
                "The update plan changed since you confirmed it — review the new dry run.",
                status=409,
            ) from e
        raise CoreError("helper_failed", "Update run failed: %s" % e, status=502) from e
    except ValueError as e:
        ctx.log_action("patch_run", result="error: %s" % e, host=host["name"], mode=mode)
        raise CoreError("invalid_input", str(e), status=400) from e
    changed = tuple(result.get("changed") or [])
    ctx.log_action(
        "patch_run",
        result="ok",
        host=host["name"],
        mode=mode,
        changed=",".join(changed),
        duration=result.get("duration_secs"),
        **({"freeze_override": override} if override else {}),
    )
    # The snapshot is now stale by definition: collect fresh state after a run.
    try:
        svc.collect(host)
    except (HelperError, ValueError) as e:  # noqa: BLE001 - the run itself succeeded
        log.warning("post-run collect failed: %s", e)
    # Match the stored CVE lists again from the fresh installed packages, without downloading.
    svc.rematch_cves()
    return PatchRunResult(host_id=host["id"], host_name=host["name"], changed=changed, result=result)


@operation(
    "patching.keep_own_updates",
    mode="write",
    summary="Let the host keep its own update setup; OpsDesk only reports on it.",
    input_type=HostIdInput,
    output_type=PatchOkResult,
    errors=("not_found",),
)
def keep_own_updates(ctx: OpContext, inp: HostIdInput) -> PatchOkResult:
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "update settings")
    ctx.container.patching.store.set_updates_owner(host["id"], "host")
    ctx.log_action("patch_keep_own_updates", host=host["name"])
    return _ok(host)


@operation(
    "patching.adopt",
    mode="write",
    summary="Adopt the host's hand-made update automation under OpsDesk's policy.",
    input_type=PatchAdoptInput,
    output_type=PatchAdoptResult,
    errors=("not_found", "ack_required", "invalid_input", "helper_failed"),
)
def adopt(ctx: OpContext, inp: PatchAdoptInput) -> PatchAdoptResult:
    svc = ctx.container.patching
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "adopting updates")
    if not inp.ack:
        raise CoreError("ack_required", "Tick the box to adopt the hand-made files.", status=400)
    try:
        policy = policy_from_form(inp.form)
    except ValueError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    try:
        result = svc.adopt_apply(host, policy)
    except (HelperError, ValueError) as e:
        ctx.log_action("patch_adopt", result="error: %s" % e, host=host["name"])
        raise CoreError("helper_failed", "Adopt failed: %s" % e, status=502) from e
    removed = tuple(result.get("removed") or [])
    backup_dir = result.get("backup_dir") or ""
    ctx.log_action(
        "patch_adopt",
        result="ok",
        host=host["name"],
        removed=";".join(removed),
        backup=backup_dir,
    )
    with contextlib.suppress(HelperError, ValueError):
        svc.collect(host)
    return PatchAdoptResult(
        host_id=host["id"], host_name=host["name"], removed=removed, backup_dir=backup_dir
    )


@operation(
    "patching.discover",
    mode="write",
    summary="Check which VPN clients answer SSH, as candidates to manage.",
    input_type=EmptyPatchInput,
    output_type=PatchDiscoverResult,
    errors=("helper_failed",),
)
def discover(ctx: OpContext, inp: EmptyPatchInput) -> PatchDiscoverResult:
    try:
        rows = ctx.container.patching.discover()
    except (HelperError, ValueError) as e:
        raise CoreError("helper_failed", "Discovery failed: %s" % e, status=502) from e
    ssh_ok = sum(1 for r in rows if r.get("ssh_ok"))
    ctx.log_action("patch_discover", result="ok", checked=len(rows), ssh=ssh_ok)
    return PatchDiscoverResult(checked=len(rows), ssh_ok=ssh_ok)


@operation(
    "patching.enrol",
    mode="write",
    summary="Enrol another host for agentless patching after its SSH fingerprint is confirmed.",
    input_type=PatchEnrolInput,
    output_type=PatchEnrolResult,
    errors=("ack_fingerprint_required", "bootstrap_failed", "ack_key_required", "enrol_failed"),
)
def enrol(ctx: OpContext, inp: PatchEnrolInput) -> PatchEnrolResult:
    svc = ctx.container.patching
    if not inp.ack_fingerprint:
        raise CoreError(
            "ack_fingerprint_required",
            "Tick that you compared the fingerprint with the host itself.",
            status=400,
        )
    bootstrap_ref = inp.bootstrap_key.strip()
    pem = inp.bootstrap_pem.strip()
    if pem:
        try:
            bootstrap_ref, _path = svc.store_bootstrap_key(pem)
        except HelperError as e:
            raise CoreError("bootstrap_failed", str(e), status=400) from e
    if not bootstrap_ref and not inp.ack_key:
        raise CoreError(
            "ack_key_required",
            "Pick how to install: choose an SSH key above, or run the terminal commands "
            "and tick that they succeeded.",
            status=400,
        )
    try:
        host = svc.enrol(
            inp.address,
            inp.name,
            inp.ssh_user,
            inp.fingerprint,
            bootstrap_ref=bootstrap_ref,
            ssh_port=inp.ssh_port,
        )
    except (HelperError, ValueError) as e:
        ctx.log_action("patch_enrol", result="error: %s" % e, address=inp.address)
        raise CoreError("enrol_failed", "Enrolment failed: %s" % e, status=400) from e
    ctx.log_action("patch_enrol", result="ok", host=host["name"], address=host["address"])
    return PatchEnrolResult(host_id=host["id"], host_name=host["name"], address=host["address"])


@dataclass(frozen=True)
class PatchSelfStartResult:
    address: str
    name: str
    command: str


@operation(
    "patching.self_start",
    mode="write",
    summary="The one command that lets OpsDesk manage the server it runs on, with its address and name.",
    input_type=EmptyPatchInput,
    output_type=PatchSelfStartResult,
    errors=("already_managed", "helper_failed"),
)
def self_start(ctx: OpContext, _inp: EmptyPatchInput) -> PatchSelfStartResult:
    svc = ctx.container.patching
    if svc.store.own_host():
        raise CoreError("already_managed", "This server is already added.", status=400)
    try:
        setup = svc.self_setup()
    except (HelperError, ValueError) as e:
        raise CoreError("helper_failed", str(e), status=502) from e
    return PatchSelfStartResult(**setup)


@operation(
    "patching.join_client",
    mode="write",
    summary="Create a new VPN client for a machine that will then be enrolled.",
    input_type=PatchJoinClientInput,
    output_type=PatchJoinClientResult,
    errors=("invalid_name", "helper_failed"),
)
def join_client(ctx: OpContext, inp: PatchJoinClientInput) -> PatchJoinClientResult:
    name = inp.name.strip()
    if not valid_name(name):
        raise CoreError(
            "invalid_name", "Client name must be letters/digits (max 15), not all numbers.", status=400
        )
    try:
        ctx.container.patching.join_create(name)
    except (HelperError, ValueError) as e:
        raise CoreError("helper_failed", "Could not create the client: %s" % e, status=502) from e
    ctx.log_action("patch_join_client", result="ok", name=name)
    return PatchJoinClientResult(name=name, lan_ip=inp.lan_ip.strip())


@operation(
    "patching.remove_host",
    mode="write",
    summary="Stop managing a host (its history is kept).",
    input_type=PatchRemoveHostInput,
    output_type=PatchRemoveHostResult,
    errors=("not_found", "invalid_input"),
)
def remove_host(ctx: OpContext, inp: PatchRemoveHostInput) -> PatchRemoveHostResult:
    host = host_or_404(ctx.container, inp.host_id)
    try:
        ctx.container.patching.remove_host(host, inp.confirm)
    except ValueError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    ctx.log_action("patch_remove_host", result="ok", host=host["name"])
    from opsdesk.core.online import switch_off_removed

    warnings = switch_off_removed(ctx)
    return PatchRemoveHostResult(host_id=host["id"], host_name=host["name"], warnings=warnings)


@operation(
    "patching.stacks_run",
    mode="write",
    summary="Update the host's Docker stacks that update automatically (or the chosen ones).",
    input_type=PatchStacksRunInput,
    output_type=PatchStacksRunResult,
    errors=("not_found", "invalid_input", "helper_failed", "frozen"),
)
def stacks_run(ctx: OpContext, inp: PatchStacksRunInput) -> PatchStacksRunResult:
    svc = ctx.container.patching
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "updating containers")
    _owner_updates_refusal(host)
    targets = [t.strip() for t in inp.targets if t.strip()] or None
    override = _freeze_override(ctx, inp.override)
    try:
        from opsdesk.core import jobs as core_jobs

        with core_jobs.track(
            ctx.container,
            "stacks:%s" % host["id"],
            "Updating containers on %s" % host["name"],
            ", ".join(targets) if targets else "Updating due stacks",
        ):
            result = svc.stacks_update(host, targets=targets, actor=inp.actor)
    except ValueError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    except HelperError as e:
        ctx.log_action("patch_stacks_run", result="error: %s" % e, host=host["name"])
        raise CoreError("helper_failed", "Stack update failed: %s" % e, status=502) from e
    ctx.log_action(
        "patch_stacks_run",
        result="ok",
        host=host["name"],
        stacks=",".join(targets or ["all"]),
        **({"freeze_override": override} if override else {}),
    )
    with contextlib.suppress(HelperError, ValueError):
        svc.collect(host)
    done_count = len([s for s in result.get("stacks") or [] if s.get("result") in ("updated", "unchanged")])
    return PatchStacksRunResult(
        host_id=host["id"], host_name=host["name"], done_count=done_count, result=result
    )


@operation(
    "patching.stack_auto",
    mode="write",
    summary="Switch one stack between updating automatically and not, and write the host's policy.",
    input_type=PatchStackAutoInput,
    output_type=PatchStackAutoResult,
    errors=("not_found", "stack_locked", "helper_failed"),
)
def stack_auto(ctx: OpContext, inp: PatchStackAutoInput) -> PatchStackAutoResult:
    """Sets the stack's own mode in the host's policy (and drops it from the old protected list,
    so there is one setting), then writes the policy to the host."""
    svc = ctx.container.patching
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "container updates")
    _owner_updates_refusal(host, "stack_locked")
    path = inp.path.strip()
    on = inp.auto
    st = next((stack_view(s) for s in svc.stacks_of(host) if s.get("path") == path), None)
    if st is None:
        raise CoreError("not_found", "No stack %s on %s." % (path, host["name"]), status=404)
    if st["updates"] == "self" or st["locked"]:
        why = st["locked"] or "it updates itself"
        raise CoreError("stack_locked", "%s is not updated from here: %s." % (path, why), status=400)
    policy = copy.deepcopy(svc.policy_of(host))
    stacks = policy.setdefault("stacks", {})
    stacks["per_stack"] = {**(stacks.get("per_stack") or {}), path: "auto" if on else "off"}
    stacks["protected"] = [p for p in stacks.get("protected") or [] if p != path]
    try:
        svc.apply_policy(host, policy)
    except (HelperError, ValueError) as e:
        ctx.log_action("patch_stack_auto", result="error: %s" % e, host=host["name"], stack=path)
        raise CoreError("helper_failed", "Could not change %s: %s" % (path, e), status=502) from e
    ctx.log_action("patch_stack_auto", result="ok", host=host["name"], stack=path, auto="on" if on else "off")
    with contextlib.suppress(HelperError, ValueError):
        svc.collect(host)
    name = path.rstrip("/").rsplit("/", 1)[-1]
    return PatchStackAutoResult(host_id=host["id"], path=path, stack_name=name, auto=on)


@operation(
    "patching.reboot_now",
    mode="write",
    summary="Reboot the host now, after its name was typed to confirm.",
    input_type=PatchRebootNowInput,
    output_type=PatchOkResult,
    errors=("not_found", "confirm_mismatch", "restarting", "helper_failed", "frozen"),
)
def reboot_now(ctx: OpContext, inp: PatchRebootNowInput) -> PatchOkResult:
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "this reboot control")
    if inp.confirm != host["name"]:
        raise CoreError("confirm_mismatch", "Type the host name exactly to reboot it.", status=400)
    svc = ctx.container.patching
    if svc.restarting(host["id"]):
        why = "%s is already restarting. This page shows when it is back." % host["name"]
        raise CoreError("restarting", why, status=409)
    override = _freeze_override(ctx, inp.override)
    try:
        svc.reboot_now(host, actor=inp.actor)
    except (HelperError, ValueError) as e:
        ctx.log_action("patch_reboot", result="error: %s" % e, host=host["name"])
        raise CoreError("helper_failed", "Reboot failed: %s" % e, status=502) from e
    ctx.log_action(
        "patch_reboot",
        result="issued",
        host=host["name"],
        **({"freeze_override": override} if override else {}),
    )
    svc.follow_restart(host)
    return _ok(host)


@operation(
    "patching.reboot_schedule",
    mode="write",
    summary="Schedule a reboot inside the host's update window.",
    input_type=PatchRebootScheduleInput,
    output_type=PatchRebootScheduleResult,
    errors=("not_found", "invalid_input", "schedule_failed", "frozen"),
)
def reboot_schedule(ctx: OpContext, inp: PatchRebootScheduleInput) -> PatchRebootScheduleResult:
    svc = ctx.container.patching
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "scheduled reboots")
    try:
        naive = datetime.datetime.strptime(inp.at_raw, "%Y-%m-%dT%H:%M")
        snap = svc.latest(host["id"])
        payload = (snap or {}).get("payload")
        tz = host_tz(host_offset(payload), host_zone(payload))
        at = int(naive.replace(tzinfo=tz).timestamp()) if tz is not None else int(naive.timestamp())
    except TypeError, ValueError:
        raise CoreError(
            "invalid_input", "Choose a date and time inside the host's window.", status=400
        ) from None
    override = _freeze_override(ctx, inp.override, at)
    try:
        svc.schedule_reboot(host, at, actor=inp.actor)
    except (HelperError, ValueError) as e:
        raise CoreError("schedule_failed", str(e), status=400) from e
    ctx.log_action(
        "patch_reboot_schedule",
        result="ok",
        host=host["name"],
        at=at,
        **({"freeze_override": override} if override else {}),
    )
    return PatchRebootScheduleResult(host_id=host["id"], host_name=host["name"], at=at)


@operation(
    "patching.reboot_cancel",
    mode="write",
    summary="Cancel the host's scheduled reboot.",
    input_type=HostIdInput,
    output_type=PatchOkResult,
    errors=("not_found", "helper_failed"),
)
def reboot_cancel(ctx: OpContext, inp: HostIdInput) -> PatchOkResult:
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "scheduled reboots")
    try:
        ctx.container.patching.cancel_reboot(host)
    except (HelperError, ValueError) as e:
        ctx.log_action("patch_reboot_cancel", result="error: %s" % e, host=host["name"])
        raise CoreError("helper_failed", "Could not cancel the scheduled reboot: %s" % e, status=502) from e
    ctx.log_action("patch_reboot_cancel", result="ok", host=host["name"])
    return _ok(host)


@operation(
    "patching.repin",
    mode="write",
    summary="Re-pin the opsdesk-remote script on the host.",
    input_type=HostIdInput,
    output_type=PatchOkResult,
    errors=("not_found", "helper_failed"),
)
def repin(ctx: OpContext, inp: HostIdInput) -> PatchOkResult:
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "re-pinning opsdesk-remote")
    try:
        ctx.container.patching.repin(host)
    except (HelperError, ValueError) as e:
        raise CoreError("helper_failed", "Re-pin failed: %s" % e, status=502) from e
    ctx.log_action("patch_repin", result="ok", host=host["name"])
    return _ok(host)


@operation(
    "patching.policy_assign",
    mode="write",
    summary="Assign a saved patch policy to the host and write it there.",
    input_type=PatchPolicyAssignInput,
    output_type=PatchOkResult,
    errors=("not_found", "invalid_input", "helper_failed"),
)
def policy_assign(ctx: OpContext, inp: PatchPolicyAssignInput) -> PatchOkResult:
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "an update policy")
    _owner_updates_refusal(host)
    try:
        ctx.container.patching.assign_policy(host, inp.policy_id, actor=inp.actor)
    except HelperError as e:
        raise CoreError("helper_failed", str(e), status=502) from e
    except ValueError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    ctx.log_action("patch_policy_assign", result="ok", host=host["name"], policy_id=inp.policy_id)
    return _ok(host)


@operation(
    "patching.update_all",
    mode="write",
    summary="Update every managed host, one at a time, in the background.",
    input_type=PatchUpdateAllInput,
    output_type=PatchUpdateAllResult,
    errors=("batch_busy", "invalid_input", "frozen"),
)
def update_all(ctx: OpContext, inp: PatchUpdateAllInput) -> PatchUpdateAllResult:
    from opsdesk.services.patch_batch import BatchBusy

    override = _freeze_override(ctx, inp.override)
    try:
        st = batch(ctx.container).start(inp.mode, inp.reboot, actor=inp.actor)
    except BatchBusy as e:
        raise CoreError("batch_busy", str(e), status=400) from e
    except ValueError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    ctx.log_action(
        "patch_update_all",
        mode=inp.mode,
        hosts=len(st["hosts"]),
        reboot=st["reboot"],
        **({"freeze_override": override} if override else {}),
    )
    return PatchUpdateAllResult(host_count=len(st["hosts"]), reboot=bool(st["reboot"]), state=st)


@operation(
    "patching.update_all_cancel",
    mode="write",
    summary="Ask a running update-all job to stop after the host it is working on.",
    input_type=PatchUpdateAllCancelInput,
    output_type=PatchUpdateAllCancelResult,
    errors=("not_running",),
)
def update_all_cancel(ctx: OpContext, inp: PatchUpdateAllCancelInput) -> PatchUpdateAllCancelResult:
    if not batch(ctx.container).cancel():
        raise CoreError("not_running", "No update-all job is running.", status=409)
    ctx.log_action("patch_update_all_cancel")
    return PatchUpdateAllCancelResult(stopped=True)


@operation(
    "patching.update_all_main_now",
    mode="write",
    summary="Skip the rest of the canary soak (and the update windows): run the main wave now.",
    input_type=PatchUpdateAllCancelInput,
    output_type=PatchUpdateAllCancelResult,
    errors=("not_running",),
)
def update_all_main_now(ctx: OpContext, inp: PatchUpdateAllCancelInput) -> PatchUpdateAllCancelResult:
    if not batch(ctx.container).start_main_now():
        raise CoreError("not_running", "No rollout is waiting for its main wave.", status=409)
    ctx.log_action("patch_update_all_main_now")
    return PatchUpdateAllCancelResult(stopped=False)


@operation(
    "patching.wave_set",
    mode="write",
    summary="Put the host in the canary wave (updated first) or the main wave of Update all.",
    input_type=PatchWaveInput,
    output_type=PatchOkResult,
    errors=("not_found", "invalid_input"),
)
def wave_set(ctx: OpContext, inp: PatchWaveInput) -> PatchOkResult:
    host = host_or_404(ctx.container, inp.host_id)
    try:
        ctx.container.patching.set_wave(host, inp.wave)
    except ValueError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    ctx.log_action("patch_wave_set", result="ok", host=host["name"], wave=inp.wave)
    return _ok(host)


def rollout_plan_data(container: Container, mode: str, reboot: bool) -> dict[str, Any]:
    """What "Update all" would do, before it starts: waves, order and why (§16)."""
    from opsdesk.services import patch_order

    b = batch(container)
    updates = b.candidates(mode)
    reboots = b.reboot_candidates() if reboot else []
    out = patch_order.plan(container.patching, updates, reboots)
    by_hand = out.get("by_hand") or []
    asked = sum(h["id"] not in by_hand for h in reboots)
    out.update(mode=mode, reboot=reboot, count=len(updates), reboot_count=asked)
    return out


@operation(
    "patching.onboard_start",
    mode="write",
    summary="Start a one-command onboarding for a VPN device and return its code.",
    input_type=PatchOnboardStartInput,
    output_type=PatchOnboardStartResult,
    errors=("invalid_input", "outside_subnet", "already_managed"),
)
def onboard_start(ctx: OpContext, inp: PatchOnboardStartInput) -> PatchOnboardStartResult:
    svc = ctx.container.patching
    address = inp.address.strip()
    name = inp.name.strip()
    try:
        ip = ipaddress.ip_address(address)
    except ValueError as e:
        raise CoreError("invalid_input", "Pick a device from the list.", status=400) from e
    subnet = svc.vpn_subnet()
    if subnet is not None and ip not in subnet:
        raise CoreError(
            "outside_subnet", "%s is not inside the VPN subnet %s." % (address, subnet), status=400
        )
    if svc.store.host_by_address(address) and not svc.store.host_by_address(address).get("detached"):
        raise CoreError("already_managed", "%s is already managed." % address, status=400)
    rec = onboard_store(ctx.container).new(address, name)
    ctx.log_action("patch_onboard_start", address=address, name=name or "-")
    return PatchOnboardStartResult(code=rec["code"], address=address)


def onboard_command(container: Container, rec: dict[str, Any]) -> str:
    """The one line for an onboarding code without a request at hand (the /api/v1 clients):
    this server's own port, and for a join the LAN address the machine must reach anyway."""
    port = int(container.config.app_port)
    secure = container.patching.backend != "fake"
    host = "%s:%d" % (container.config.server_name or "localhost", port)
    if rec.get("kind") == "join":
        if rec.get("mode") == "sealed":
            return ""  # it holds the machine's private key, so it is shown once, by join_start
        return onboardmod.join_command(*_script_args(container, rec))
    return onboardmod.command(server_base(container, host, secure), rec["code"], cert_pin(container))


@operation(
    "patching.onboard_status",
    mode="read",
    summary="An onboarding or join code's progress, with the command to run on the machine.",
    input_type=PatchOnboardCodeInput,
    output_type=PatchOnboardStatusResult,
    errors=("not_found",),
)
def onboard_status(ctx: OpContext, inp: PatchOnboardCodeInput) -> PatchOnboardStatusResult:
    c = ctx.container
    rec = onboard_store(c).get(inp.code)
    if not rec:
        raise CoreError("not_found", "This code was replaced or forgotten. Start again.", status=404)
    return PatchOnboardStatusResult(
        kind="join" if rec.get("kind") == "join" else "vpn",
        name=str(rec.get("name") or ""),
        address=str(rec.get("address") or ""),
        expires=int(float(rec["expires"])),
        command=onboard_command(c, rec),
        state=onboard_state(c, rec),
    )


@operation(
    "patching.join_start",
    mode="write",
    summary="Start a one-command join for a machine that is not on the VPN yet; returns its code.",
    input_type=PatchJoinStartInput,
    output_type=PatchOnboardStartResult,
    errors=("invalid_name", "name_taken", "no_public_address", "helper_failed"),
)
def join_start(ctx: OpContext, inp: PatchJoinStartInput) -> PatchOnboardStartResult:
    name = inp.name.strip()
    if not valid_name(name):
        raise CoreError(
            "invalid_name", "Name: letters, digits, - or _ (max 15), not all numbers.", status=400
        )
    try:
        taken = {str(x.get("name")) for x in ctx.container.status.snapshot().get("clients") or []}
    except Exception as e:  # noqa: BLE001 - the helper refuses a duplicate anyway
        degraded(log, "VPN client list for join", e)
        taken = set()
    if name in taken:
        raise CoreError("name_taken", "A VPN client called %s already exists." % name, status=400)
    c = ctx.container
    st = onboard_store(c)
    if inp.mode == "internet" and not c.public_address.load().get("url"):
        raise CoreError("no_public_address", "Set the public address first.", status=409)
    rec = st.new_join(name, inp.mode)
    ctx.log_action("patch_join_start", name=name, mode=inp.mode)
    if inp.mode != "sealed":
        return PatchOnboardStartResult(code=rec["code"], address="")
    base = vpn_base(c)
    res = join_peer(ctx, PatchJoinPeerInput(code=rec["code"], remote_addr=ctx.ip, enrol_base=base))
    if res.status_code != 200:
        raise CoreError("helper_failed", res.body[:1].upper() + res.body[1:], status=502)
    line = onboardmod.sealed_command(res.body, base, rec["code"], cert_pin(c))
    return PatchOnboardStartResult(code=rec["code"], address="", command=line)


@dataclass(frozen=True)
class PublicAddressInput:
    pass


@dataclass(frozen=True)
class PublicAddressResult:
    url: str
    vpn: str
    own_proxy: bool
    app_port: int


def _public_address(c: Container) -> PublicAddressResult:
    cfg = c.public_address.load()
    return PublicAddressResult(
        url=str(cfg.get("url") or ""),
        vpn=str(cfg.get("vpn") or (c.helper_client.info() or {}).get("full_endpoint") or ""),
        own_proxy=bool(cfg.get("own_proxy")),
        app_port=int(c.config.app_port),
    )


@operation(
    "patching.public_address",
    mode="read",
    summary="The public web and VPN addresses that servers outside the network join through.",
    input_type=PublicAddressInput,
    output_type=PublicAddressResult,
)
def public_address(ctx: OpContext, _inp: PublicAddressInput) -> PublicAddressResult:
    return _public_address(ctx.container)


@dataclass(frozen=True)
class PublicAddressSaveInput:
    url: str
    vpn: str = ""
    own_proxy: bool = False


@operation(
    "patching.public_address_save",
    mode="write",
    summary="Set the public addresses that servers outside the network join through; opens no port.",
    input_type=PublicAddressSaveInput,
    output_type=PublicAddressResult,
    errors=("invalid_input",),
)
def public_address_save(ctx: OpContext, inp: PublicAddressSaveInput) -> PublicAddressResult:
    c = ctx.container
    port = str((c.helper_client.info() or {}).get("full_endpoint") or "").rsplit(":", 1)[-1]
    try:
        cfg = publicmod.clean(inp.url, inp.vpn, inp.own_proxy, int(port) if port.isdigit() else 51820)
    except ValueError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    c.public_address.save(cfg)
    ctx.log_action("public_address_save", url=cfg["url"], vpn=cfg["vpn"])
    return _public_address(c)


def drop_unused_joins(ctx: OpContext) -> int:
    """A sealed join makes its VPN client up front. If the command was never used, remove that client
    again, so a private key left in a clipboard or a shell history opens nothing."""
    c = ctx.container
    st = onboard_store(c)
    rows = st.unused_sealed()
    if not rows:
        return 0
    snap = c.status.snapshot()
    clients = {str(x.get("name")): x for x in snap.get("clients") or []}
    used = {str(p.get("pubkey")) for p in snap.get("peers") or [] if p.get("handshake")}
    expired = "The command expired before it ran. Start again."
    n = 0
    for rec in rows:
        try:
            now_there = clients.get(rec["client"])
            if now_there and rec.get("pubkey"):
                ours = now_there.get("pubkey") == rec["pubkey"]
            else:  # no key was noted: ours was made before the command was handed out, a newer one after
                made = (now_there or {}).get("created")
                ours = bool(made and int(made) <= int(rec.get("joined") or 0))
            if (
                not now_there or not ours
            ):  # removed, or another device has the name now: that one is not ours to remove
                st.update(rec["code"], state="error", error=expired)
                continue
            if now_there["pubkey"] in used:  # it did join: only the last step is missing
                st.update(
                    rec["code"], state="error", error="The machine joined the VPN but did not report back."
                )
                continue
            c.helper("remove", rec["client"])
            st.update(rec["code"], state="error", error=expired)
            ctx.log_action("patch_join_expired", name=rec["client"])
            n += 1
            from opsdesk.core.online import switch_off_removed

            switch_off_removed(ctx, rec["address"])
        except (HelperError, ValueError, KeyError, OSError) as e:  # the next minute tries this one again
            log.warning("unused join command for %s not cleared: %s", rec.get("client"), str(e)[:200])
    if n:
        ctx.drop_state()
    return n


@operation(
    "patching.join_peer",
    mode="write",
    summary="Public: a joining machine gets its split-tunnel VPN profile (once per code).",
    input_type=PatchJoinPeerInput,
    output_type=PatchJoinPeerResult,
    errors=("refused", "helper_failed"),  # answered as status_code + one line, not raised
)
def join_peer(ctx: OpContext, inp: PatchJoinPeerInput) -> PatchJoinPeerResult:
    """Creates the VPN client and answers with its profile, or with a one-line refusal. The code
    turns into an ordinary onboarding code for the new VPN IP, so the enrol step follows as usual.
    A profile holds the client's private key: it is handed out once, over the pinned channel."""
    c = ctx.container
    st = onboard_store(c)
    rec, why = st.claim_join(inp.code)  # single use, even if two requests race
    if why or not rec:
        ctx.log_action("patch_join_peer", result="refused: %s" % why, source=inp.remote_addr)
        return PatchJoinPeerResult(body=why, status_code=403)
    name = rec["client"]
    try:
        c.patching.join_create(name)
        raw = c.helper("conf", name)
    except (HelperError, ValueError) as e:
        st.update(inp.code, state="error", error="Could not create the VPN client %s: %s" % (name, e))
        ctx.log_action("patch_join_peer", result="error: %s" % e, name=name, source=inp.remote_addr)
        return PatchJoinPeerResult(body="could not create the VPN client: %s" % e, status_code=502)
    conf = raw.decode() if isinstance(raw, bytes) else str(raw)
    if rec.get("mode") in ("internet", "sealed"):  # the LAN address means nothing out there
        public = _public_address(c).vpn
        conf = onboardmod.with_endpoint(conf, public) if public else conf
    ip = onboardmod.conf_address(conf)
    if not ip:
        st.update(inp.code, state="error", error="The new VPN client %s has no IPv4 address." % name)
        return PatchJoinPeerResult(body="the new VPN profile has no IPv4 address", status_code=502)
    now = c.clock.time()
    pubkey = ""
    try:  # which key this command made: only that client is removed if the command is never run
        c.status.drop()
        pubkey = str((c.status.find_client(name) or {}).get("pubkey") or "")
    except (HelperError, ValueError, KeyError) as e:
        degraded(log, "the key of a joining client", e)
    st.update(
        inp.code, state="waiting", address=ip, pubkey=pubkey, joined=int(now), expires=now + onboardmod.TTL
    )
    ctx.log_action("patch_join_peer", result="ok", name=name, address=ip, source=inp.remote_addr)
    return PatchJoinPeerResult(body=conf, status_code=200, enrol_base=inp.enrol_base)


@operation(
    "patching.onboard_finish",
    mode="write",
    summary="The device reported in: check its SSH host key, then enrol it and collect a status.",
    input_type=PatchOnboardCodeInput,
    output_type=PatchOnboardFinishResult,
    errors=(),
)
def onboard_finish(ctx: OpContext, inp: PatchOnboardCodeInput) -> PatchOnboardFinishResult:
    """Returns the poll state and the HTTP status to answer with (404, 409 and 502 included)."""
    c = ctx.container
    svc = c.patching
    st = onboard_store(c)
    code = inp.code
    rec = st.get(code)
    if not rec:
        return PatchOnboardFinishResult(
            state={"state": "unknown", "error": "This onboarding was replaced or forgotten."},
            status_code=404,
        )
    if rec["state"] == "done":
        return PatchOnboardFinishResult(state=onboard_state(c, rec), status_code=200)
    if rec["state"] != "reported":
        return PatchOnboardFinishResult(state=onboard_state(c, rec), status_code=409)
    reported = rec["reported"] or {}
    # The machine says which port(s) its SSH server listens on; port 22 may be something else
    # entirely (a container's SSH, for example), so try the reported ports first.
    ports = [p for p in reported.get("ssh_ports") or [] if isinstance(p, int)] or [22]
    scanned: Any = None
    port: Any = ports[0]
    last_error: Exception | None = None
    for port in ports:
        try:
            found = svc.check_address(rec["address"], port)["key"]
        except (HelperError, ValueError) as e:
            last_error = e
            continue
        if onboardmod.match_reported(reported.get("keys") or [], found):
            scanned = found
            break
        last_error = None
        scanned = None
    if scanned is None and last_error is not None:
        st.update(
            code,
            state="error",
            error="Could not reach %s over SSH on port %s: %s" % (rec["address"], port, last_error),
        )
        return PatchOnboardFinishResult(state=onboard_state(c, st.get(code)), status_code=502)
    if scanned is None:
        st.update(
            code,
            state="error",
            error="The SSH key at %s port %s is not one the machine reported (its SSH ports: %s). "
            "Nothing was added. Check that the address belongs to that machine."
            % (rec["address"], port, ", ".join(str(p) for p in ports)),
        )
        ctx.log_action("patch_onboard", result="error: host key mismatch", address=rec["address"])
        return PatchOnboardFinishResult(state=onboard_state(c, st.get(code)), status_code=409)
    name = rec["name"] or reported.get("hostname") or rec["address"]
    try:
        host = svc.enrol(rec["address"], name, "root", scanned["fingerprint"], ssh_port=port)
    except (HelperError, ValueError) as e:
        st.update(code, state="error", error="Enrolment failed: %s" % e)
        ctx.log_action("patch_onboard", result="error: %s" % e, address=rec["address"])
        return PatchOnboardFinishResult(state=onboard_state(c, st.get(code)), status_code=502)
    st.update(code, state="done", host_id=host["id"])
    ctx.log_action("patch_onboard", result="ok", host=host["name"], address=rec["address"])
    return PatchOnboardFinishResult(state=onboard_state(c, st.get(code)), status_code=200)


@operation(
    "patching.onboard_report",
    mode="write",
    summary="Public: the device reports its SSH host keys over the pinned channel.",
    input_type=PatchOnboardReportInput,
    output_type=PatchOnboardReportResult,
    errors=(),
)
def onboard_report(ctx: OpContext, inp: PatchOnboardReportInput) -> PatchOnboardReportResult:
    """Returns the plain-text answer (without its newline) and the HTTP status to send."""
    st = onboard_store(ctx.container)
    rec, why = st.usable(inp.code, inp.remote_addr or None)
    if not rec:
        return PatchOnboardReportResult(ok=False, message=why, status_code=403)
    try:
        rep = onboardmod.parse_report(inp.body[: onboardmod.REPORT_MAX + 1])
    except ValueError as e:
        st.update(inp.code, state="error", error="The device's report was not usable: %s" % e)
        return PatchOnboardReportResult(ok=False, message="bad report: %s" % e, status_code=400)
    st.update(inp.code, state="reported", reported=rep)
    ctx.log_action("patch_onboard_report", address=rec["address"], keys=len(rep["keys"]))
    return PatchOnboardReportResult(ok=True, message="ok", status_code=200)


@operation(
    "patching.onboard_simulate",
    mode="write",
    summary="Demo backend only: stand in for running the onboarding command on the device.",
    input_type=PatchOnboardCodeInput,
    output_type=PatchOnboardStartResult,
    errors=("not_found",),
)
def onboard_simulate(ctx: OpContext, inp: PatchOnboardCodeInput) -> PatchOnboardStartResult:
    c = ctx.container
    if c.patching.backend != "fake":
        raise CoreError("not_found", "Not found.", status=404)
    st = onboard_store(c)
    rec = st.get(inp.code)
    if not rec:
        raise CoreError("not_found", "Not found.", status=404)
    key = c.patching.check_address(rec["address"])["key"]
    st.update(
        inp.code,
        fetched=int(c.clock.time()),
        state="reported",
        reported={
            "keys": [{"type": key["type"], "key_b64": key["key_b64"]}],
            "hostname": "",
            "os": "debian:13",
        },
    )
    return PatchOnboardStartResult(code=inp.code, address=rec["address"])


# ------------------------------------------------------------------ Proxmox snapshots (§15)


@operation(
    "patching.guest_confirm",
    mode="write",
    summary="Confirm or correct which Proxmox guest this host is (or that it is none).",
    input_type=PatchGuestConfirmInput,
    output_type=PatchOkResult,
    errors=("not_found", "invalid_input"),
)
def guest_confirm(ctx: OpContext, inp: PatchGuestConfirmInput) -> PatchOkResult:
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "Proxmox snapshots")
    try:
        ctx.container.patching.pve.confirm(host, inp.choice)
    except ValueError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    ctx.log_action("patch_guest_confirm", result="ok", host=host["name"], guest=inp.choice)
    return _ok(host)


@operation(
    "patching.snapshot_options",
    mode="write",
    summary="Set whether a snapshot is taken before patching, with RAM or not, and how long it is kept.",
    input_type=PatchSnapshotOptionsInput,
    output_type=PatchOkResult,
    errors=("not_found", "invalid_input"),
)
def snapshot_options(ctx: OpContext, inp: PatchSnapshotOptionsInput) -> PatchOkResult:
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "Proxmox snapshots")
    try:
        ctx.container.patching.pve.set_options(host, inp.snapshot_on, inp.vmstate, inp.soak_days)
    except ValueError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    ctx.log_action(
        "patch_snapshot_options",
        result="ok",
        host=host["name"],
        on=inp.snapshot_on,
        vmstate=inp.vmstate,
        soak=inp.soak_days,
    )
    return _ok(host)


@operation(
    "patching.snapshot_rollback",
    mode="write",
    summary="Roll the host back to a snapshot OpsDesk took before patching (the guest restarts).",
    input_type=PatchSnapshotActionInput,
    output_type=PatchSnapshotResult,
    errors=("not_found", "invalid_input", "helper_failed"),
)
def snapshot_rollback(ctx: OpContext, inp: PatchSnapshotActionInput) -> PatchSnapshotResult:
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "Proxmox snapshots")
    if inp.confirm != host["name"]:
        raise CoreError("invalid_input", "Type the host name to confirm the rollback.", status=400)
    try:
        s = ctx.container.patching.pve.rollback(host, inp.snap_id, actor=inp.actor)
    except ValueError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    except HelperError as e:
        ctx.log_action("patch_snapshot_rollback", result="error: %s" % e, host=host["name"])
        raise CoreError("helper_failed", "Rollback failed: %s" % e, status=502) from e
    ctx.log_action("patch_snapshot_rollback", result="ok", host=host["name"], snapshot=s["name"])
    return PatchSnapshotResult(host_id=host["id"], host_name=host["name"], snapshot=s["name"])


@operation(
    "patching.snapshot_delete",
    mode="write",
    summary="Delete a snapshot OpsDesk took before patching.",
    input_type=PatchSnapshotActionInput,
    output_type=PatchSnapshotResult,
    errors=("not_found", "invalid_input", "helper_failed"),
)
def snapshot_delete(ctx: OpContext, inp: PatchSnapshotActionInput) -> PatchSnapshotResult:
    host = host_or_404(ctx.container, inp.host_id)
    windows_refusal(host, "Proxmox snapshots")
    try:
        s = ctx.container.patching.pve.delete(host, inp.snap_id, actor=inp.actor)
    except ValueError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    except HelperError as e:
        raise CoreError("helper_failed", "Deleting the snapshot failed: %s" % e, status=502) from e
    ctx.log_action("patch_snapshot_delete", result="ok", host=host["name"], snapshot=s["name"])
    return PatchSnapshotResult(host_id=host["id"], host_name=host["name"], snapshot=s["name"])


# ------------------------------------------------------------------ calendar and freezes (§17)


@operation(
    "patching.freeze_add",
    mode="write",
    summary="Add a freeze period: no automatic patching or reboots; manual runs need a reason.",
    input_type=PatchFreezeAddInput,
    output_type=PatchFreezeResult,
    errors=("invalid_input",),
)
def freeze_add(ctx: OpContext, inp: PatchFreezeAddInput) -> PatchFreezeResult:
    svc = ctx.container.patching
    try:
        fid = svc.freezes.add(inp.start, inp.end, inp.reason)
    except ValueError as e:
        raise CoreError("invalid_input", str(e), status=400) from e
    ctx.log_action("patch_freeze_add", result="ok", start=inp.start, end=inp.end, reason=inp.reason[:200])
    with best_effort(
        log, "update freeze enforcement"
    ):  # pause hosts now when it starts today (else the collector does)
        svc.freezes.enforce()
    return PatchFreezeResult(freeze_id=int(fid), not_paused=svc.freezes.not_paused())


@operation(
    "patching.freeze_delete",
    mode="write",
    summary="Remove a freeze period (hosts get their own automatic updates back).",
    input_type=PatchFreezeIdInput,
    output_type=PatchFreezeResult,
    errors=("not_found",),
)
def freeze_delete(ctx: OpContext, inp: PatchFreezeIdInput) -> PatchFreezeResult:
    svc = ctx.container.patching
    try:
        svc.freezes.delete(inp.freeze_id)
    except ValueError as e:
        raise CoreError("not_found", str(e), status=404) from e
    ctx.log_action("patch_freeze_delete", result="ok", freeze_id=inp.freeze_id)
    with best_effort(log, "update freeze enforcement"):
        svc.freezes.enforce()
    return PatchFreezeResult(freeze_id=inp.freeze_id)


def calendar_data(container: Container) -> dict[str, Any]:
    svc = container.patching
    return {
        "days": svc.freezes.calendar(batch(container).state()),
        "freezes": svc.freezes.upcoming(),
        "active_freeze": svc.freezes.active(),
        "not_paused": svc.freezes.not_paused(),
        "today": datetime.date.fromtimestamp(int(container.clock.time())).isoformat(),
    }


@dataclass(frozen=True)
class PatchRolloutInput:
    mode: str = "all"
    reboot: bool = False


@dataclass(frozen=True)
class PatchRolloutResult:
    plan: dict[str, Any]
    job: dict[str, Any] | None
    days: list[dict[str, Any]]
    freezes: list[dict[str, Any]]
    active_freeze: dict[str, Any] | None
    not_paused: list[str]
    today: str


@operation(
    "patching.rollout",
    mode="read",
    summary="What Update all would do now, its running job, the next 14 days and the freeze periods.",
    input_type=PatchRolloutInput,
    output_type=PatchRolloutResult,
    errors=("invalid_input",),
)
def rollout(ctx: OpContext, inp: PatchRolloutInput) -> PatchRolloutResult:
    if inp.mode not in ("security", "all"):
        raise CoreError("invalid_input", "mode must be security or all", status=400)
    return PatchRolloutResult(
        plan=rollout_plan_data(ctx.container, inp.mode, inp.reboot),
        job=batch(ctx.container).state(),
        **calendar_data(ctx.container),
    )


@dataclass(frozen=True)
class PatchStacksFleetInput:
    pass


@dataclass(frozen=True)
class PatchStacksFleetResult:
    stacks: list[dict[str, Any]]
    hosts: int
    hosts_without: list[str]
    checked: int


@operation(
    "patching.stacks_fleet",
    mode="read",
    summary="Every Docker stack on every managed host: images, newer versions, auto-update choice, last run.",
    input_type=PatchStacksFleetInput,
    output_type=PatchStacksFleetResult,
)
def stacks_fleet(ctx: OpContext, inp: PatchStacksFleetInput) -> PatchStacksFleetResult:
    """Read from the last collected snapshots only; nothing calls a host."""
    svc = ctx.container.patching
    rows: list[dict[str, Any]] = []
    without: list[str] = []
    hosts = [h for h in svc.store.hosts() if not h.get("detached") and h.get("transport") != "app"]
    checked = 0
    for host in hosts:
        snap = svc.latest(host["id"])
        payload = (snap or {}).get("payload") or {}
        stacks = payload.get("stacks") or []
        if not stacks:
            without.append(host["name"])
            continue
        checked = max(checked, int((snap or {}).get("ts") or 0))
        for st in stacks:
            v = stack_view(st)
            rows.append(
                {
                    "host_id": host["id"],
                    "host_name": host["name"],
                    "path": v.get("path", ""),
                    "name": str(v.get("path", "")).rstrip("/").rsplit("/", 1)[-1],
                    "updates": v["updates"],
                    "locked": v["locked"],
                    "reason": v.get("protection_reason") or "",
                    "newer": v["newer"],
                    "images": [
                        {
                            "name": i.get("name", ""),
                            "local": i.get("local_digest") or "",
                            "registry": i.get("registry_digest") or "",
                            "newer": bool(i.get("update_available")),
                            "checked": int(i.get("checked_at") or 0),
                        }
                        for i in v.get("images") or []
                    ],
                    "last_run": v.get("last_run") or {},
                }
            )
    rows.sort(key=lambda r: (not r["newer"], r["host_name"], r["name"]))
    return PatchStacksFleetResult(stacks=rows, hosts=len(hosts), hosts_without=without, checked=checked)


@dataclass(frozen=True)
class PatchRunsFleetInput:
    limit: int = 20


@dataclass(frozen=True)
class PatchRunsFleetResult:
    runs: list[dict[str, Any]]


@operation(
    "patching.runs_fleet",
    mode="read",
    summary="The latest update runs across every managed host: when, what, result, how long, who.",
    input_type=PatchRunsFleetInput,
    output_type=PatchRunsFleetResult,
)
def runs_fleet(ctx: OpContext, inp: PatchRunsFleetInput) -> PatchRunsFleetResult:
    svc = ctx.container.patching
    limit = max(1, min(int(inp.limit), 100))
    rows: list[dict[str, Any]] = []
    for host in svc.store.hosts():
        for r in svc.store.runs(host["id"], limit):
            rows.append(
                {
                    "host_id": host["id"],
                    "host_name": host["name"],
                    "ts": int(r["ts"]),
                    "finished": int(r["finished"] or 0),
                    "kind": r["kind"],
                    "action": r["action"],
                    "result": r["result"],
                    "duration_secs": int(r["duration_secs"] or 0),
                    "summary": r["summary"],
                    "actor": r["actor"],
                }
            )
    rows.sort(key=lambda r: r["ts"], reverse=True)
    return PatchRunsFleetResult(runs=rows[:limit])


@dataclass(frozen=True)
class PatchPoliciesFleetInput:
    pass


@dataclass(frozen=True)
class PatchPoliciesFleetResult:
    hosts: list[dict[str, Any]]


@operation(
    "patching.policies_fleet",
    mode="read",
    summary="The update policy of every managed host: what installs, when, reboot, wave, who owns updates.",
    input_type=PatchPoliciesFleetInput,
    output_type=PatchPoliciesFleetResult,
)
def policies_fleet(ctx: OpContext, inp: PatchPoliciesFleetInput) -> PatchPoliciesFleetResult:
    svc = ctx.container.patching
    rows: list[dict[str, Any]] = []
    for host in svc.store.hosts():
        if host.get("detached") or host.get("transport") == "app":
            continue
        pol = svc.store.host_policy(host)
        body = pol["body"] if pol else svc.policy_of(host)
        now = int(ctx.container.clock.time())
        planned = [
            int((run.get("checks") or {}).get("expected_at") or 0)
            for run in svc.store.pending_reboots(host["id"])
            if run.get("action") == "scheduled"
        ]
        rows.append(
            {
                "host_id": host["id"],
                "host_name": host["name"],
                "kind": host.get("kind", ""),
                "wave": host.get("wave") or "main",
                "updates_owner": host.get("updates_owner") or "",
                "policy_id": (pol or {}).get("id", ""),
                "policy_name": body.get("name") or "Default",
                "os_updates": body.get("os_updates") or "all",
                "window": body.get("window") or {},
                "auto_reboot": body.get("auto_reboot") or "never",
                "stacks_mode": (body.get("stacks") or {}).get("mode") or "auto",
                "reboot_at": min((at for at in planned if at > now), default=0),
            }
        )
    return PatchPoliciesFleetResult(hosts=rows)
