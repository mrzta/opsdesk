"""Proxmox management operations (docs/PROXMOX.md): live resources, guest power, snapshots,
backups, and creating, cloning, restoring, changing, resizing and deleting guests on enrolled
Proxmox VE hosts."""

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError
from opsdesk.services.pve_manage import PveRefused

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class HostIdInput:
    host_id: str


@dataclass(frozen=True)
class PveHostsInput:
    pass


@dataclass(frozen=True)
class PvePowerInput:
    host_id: str
    node: str
    kind: str
    vmid: int
    action: str
    confirm: str = ""
    actor: str = ""


@dataclass(frozen=True)
class PveSnapshotInput:
    host_id: str
    node: str
    kind: str
    vmid: int
    note: str = ""
    vmstate: bool = False
    actor: str = ""


@dataclass(frozen=True)
class PveSnapNameInput:
    host_id: str
    node: str
    kind: str
    vmid: int
    name: str
    confirm: str = ""
    actor: str = ""


@dataclass(frozen=True)
class PveBackupInput:
    host_id: str
    node: str
    kind: str
    vmid: int
    storage: str
    mode: str = "snapshot"
    actor: str = ""


@dataclass(frozen=True)
class PveActionResult:
    host_id: str
    host_name: str
    guest: str
    message: str
    job: str = ""
    kind: str = ""


@dataclass(frozen=True)
class PveStatsResult:
    host_id: str
    stats: dict[str, Any]


@dataclass(frozen=True)
class PveHostsResult:
    hosts: list[dict[str, Any]]


@dataclass(frozen=True)
class PveViewResult:
    host_id: str
    host_name: str
    version: str
    ts: int
    stats: dict[str, Any]
    backup_storages: list[str]
    backup_jobs: list[dict[str, Any]]
    guests: list[dict[str, Any]]


@dataclass(frozen=True)
class PveGuestInput:
    host_id: str
    node: str
    kind: str
    vmid: int


@dataclass(frozen=True)
class PveGuestResult:
    host_id: str
    host_name: str
    guest: dict[str, Any]


@dataclass(frozen=True)
class PveNodeInput:
    host_id: str
    node: str


@dataclass(frozen=True)
class PveOptionsResult:
    host_id: str
    host_name: str
    options: dict[str, Any]


@dataclass(frozen=True)
class PveContentInput:
    host_id: str
    node: str
    storage: str
    content: str


@dataclass(frozen=True)
class PveContentResult:
    host_id: str
    host_name: str
    items: list[dict[str, Any]]


@dataclass(frozen=True)
class PveAppliancesResult:
    host_id: str
    host_name: str
    items: list[dict[str, Any]]


@dataclass(frozen=True)
class PveTasksInput:
    host_id: str
    node: str
    vmid: int | None = None


@dataclass(frozen=True)
class PveTasksResult:
    host_id: str
    host_name: str
    tasks: list[dict[str, Any]]


@dataclass(frozen=True)
class PveTaskLogInput:
    host_id: str
    node: str
    upid: str


@dataclass(frozen=True)
class PveTaskLogResult:
    host_id: str
    host_name: str
    lines: list[str]
    running: bool
    status: str


def _empty() -> dict[str, Any]:
    return {}


@dataclass(frozen=True)
class PveCreateCtInput:
    host_id: str
    node: str
    vmid: int
    hostname: str
    ostemplate: str
    storage: str
    disk_gb: int
    cores: int = 1
    memory: int = 512
    swap: int = 512
    bridge: str = "vmbr0"
    vlan: int = 0
    ip: str = "dhcp"
    gw: str = ""
    firewall: bool = True
    unprivileged: bool = True
    nesting: bool = False
    onboot: bool = False
    start: bool = False
    ssh_keys: str = ""
    nameserver: str = ""
    extra: dict[str, Any] = field(default_factory=_empty)
    accept: list[str] = field(default_factory=list)
    actor: str = ""


@dataclass(frozen=True)
class PveCreateVmInput:
    host_id: str
    node: str
    vmid: int
    name: str
    ostype: str
    storage: str
    disk_gb: int
    cores: int = 1
    memory: int = 1024
    cpu: str = "x86-64-v2-AES"
    bridge: str = "vmbr0"
    vlan: int = 0
    iso: str = ""
    uefi: bool = False
    tpm: bool = False
    onboot: bool = False
    start: bool = False
    extra: dict[str, Any] = field(default_factory=_empty)
    accept: list[str] = field(default_factory=list)
    actor: str = ""


@dataclass(frozen=True)
class PveCloneInput:
    host_id: str
    node: str
    kind: str
    vmid: int
    newid: int
    name: str = ""
    storage: str = ""
    actor: str = ""


@dataclass(frozen=True)
class PveRestoreInput:
    host_id: str
    node: str
    kind: str
    vmid: int
    volid: str
    storage: str
    name: str = ""
    unique: bool = False
    overwrite: bool = False
    actor: str = ""


@dataclass(frozen=True)
class PveDeleteInput:
    host_id: str
    node: str
    kind: str
    vmid: int
    confirm: str
    actor: str = ""
    # The linked OpsDesk machine to remove as well, by the name the person was shown; empty: it stays.
    also_remove: str = ""


@dataclass(frozen=True)
class PveSetInput:
    host_id: str
    node: str
    kind: str
    vmid: int
    digest: str
    set: dict[str, Any] = field(default_factory=_empty)
    actor: str = ""


@dataclass(frozen=True)
class PveResizeInput:
    host_id: str
    node: str
    kind: str
    vmid: int
    disk: str
    add_gb: int
    actor: str = ""


@dataclass(frozen=True)
class PveApplianceInput:
    host_id: str
    node: str
    storage: str
    template: str
    actor: str = ""


@dataclass(frozen=True)
class PveIsoInput:
    host_id: str
    node: str
    storage: str
    url: str
    filename: str
    actor: str = ""


@dataclass(frozen=True)
class PveBackupDeleteInput:
    host_id: str
    node: str
    storage: str
    volid: str
    actor: str = ""


def pve_host_or_404(container: Container, host_id: str) -> dict[str, Any]:
    from opsdesk.core.patching import host_or_404, windows_refusal

    host = host_or_404(container, host_id)
    windows_refusal(host, "Proxmox management")
    if host["id"] not in container.patching.store.inventories():
        raise CoreError(
            "not_found", "%s is not a Proxmox host OpsDesk has listed." % host["name"], status=404
        )
    return host


def _pve_read(
    ctx: OpContext,
    action: str,
    host: dict[str, Any],
    fn: Any,
    vmid: int | None = None,
) -> Any:
    try:
        out = fn()
    except ValueError as e:
        ctx.log_action("pve_" + action, result="error: %s" % e, host=host["name"], vmid=int(vmid or 0))
        raise CoreError("invalid_input", str(e), status=400) from e
    except HelperError as e:
        ctx.log_action("pve_" + action, result="error: %s" % e, host=host["name"], vmid=int(vmid or 0))
        raise CoreError("helper_failed", "Proxmox %s failed: %s" % (action, e), status=502) from e
    return out


def _pve_do(ctx: OpContext, action: str, inp: Any, fn: Any, message: Any) -> PveActionResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    try:
        out = fn(ctx.container.patching.pve_manage, host)
    except ValueError as e:
        ctx.log_action("pve_" + action, result="error: %s" % e, host=host["name"], vmid=inp.vmid)
        raise CoreError("invalid_input", str(e), status=400) from e
    except HelperError as e:
        ctx.log_action("pve_" + action, result="error: %s" % e, host=host["name"], vmid=inp.vmid)
        raise CoreError("helper_failed", "Proxmox %s failed: %s" % (action, e), status=502) from e
    except CoreError as e:
        ctx.log_action("pve_" + action, result="error: %s" % e, host=host["name"], vmid=inp.vmid)
        raise
    ctx.log_action("pve_" + action, result="ok", host=host["name"], vmid=inp.vmid)
    text, guest = message(out)
    extra: dict[str, Any] = {}
    if isinstance(out, dict) and out.get("job"):
        extra = {"job": str(out.get("job") or ""), "kind": str(out.get("kind") or "")}
    return PveActionResult(host_id=host["id"], host_name=host["name"], guest=guest, message=text, **extra)


def pve_page_data(container: Container, host: dict[str, Any]) -> dict[str, Any]:
    pve_host_or_404(container, host["id"])
    return dict(container.patching.pve_manage.view(host), host=host, now=int(container.clock.time()))


def pve_view_data(container: Container, host: dict[str, Any]) -> dict[str, Any]:
    """The Proxmox page data shaped for the updates tab and API."""
    from opsdesk.core.attention import _device_lookup

    pd = pve_page_data(container, host)
    host_dev, _ = _device_lookup(container)
    inv = pd.get("inventory") or {}
    guests = []
    for g in pd.get("guests") or []:
        gh = g.get("host")
        guests.append(
            {
                "node": str(g.get("node") or ""),
                "kind": str(g.get("kind") or ""),
                "vmid": int(g.get("vmid") or 0),
                "name": str(g.get("name") or ""),
                "status": str(g.get("status") or ""),
                "device_id": host_dev.get(gh["id"], "host-%s" % gh["id"]) if gh else "",
                "host_name": str(gh["name"]) if gh else "",
                "this_server": bool(g.get("this_server")),
                "blockers": list(g.get("blockers") or []),
                "all_snapshots": list(g.get("all_snapshots") or []),
                "backup": dict(g.get("backup") or {}),
                "backup_age_days": g.get("backup_age_days"),
                "backup_other_guest": bool(g.get("backup_other_guest")),
                "job": g.get("job"),
            }
        )
    return {
        "version": str(inv.get("version") or ""),
        "ts": int(inv.get("ts") or 0),
        "stats": dict(pd.get("stats") or {}),
        "backup_storages": list(pd.get("backup_storages") or []),
        "backup_jobs": list(pd.get("jobs") or []),
        "guests": guests,
    }


@operation(
    "proxmox.hosts",
    mode="read",
    summary="Proxmox hosts OpsDesk has listed, with guest and running counts.",
    input_type=PveHostsInput,
    output_type=PveHostsResult,
    errors=(),
)
def pve_hosts(ctx: OpContext, _inp: Any) -> PveHostsResult:
    return pve_hosts_impl(ctx)


def pve_hosts_impl(ctx: OpContext) -> PveHostsResult:
    svc = ctx.container.patching
    inventories = svc.store.inventories()
    out = []
    for host in svc.store.hosts():
        if host.get("detached") or host.get("transport") == "app":
            continue
        inv = inventories.get(host["id"])
        if inv is None:
            continue
        guests = inv.get("guests") or []
        out.append(
            {
                "host_id": str(host["id"]),
                "name": str(host["name"]),
                "version": str(inv.get("version") or ""),
                "ts": int(inv.get("ts") or 0),
                "guests": len(guests),
                "running": sum(1 for g in guests if str(g.get("status") or "") == "running"),
            }
        )
    return PveHostsResult(hosts=out)


@operation(
    "proxmox.stats",
    mode="read",
    summary="Live resources of a Proxmox host: node, storage and every guest.",
    input_type=HostIdInput,
    output_type=PveStatsResult,
    errors=("not_found", "helper_failed"),
)
def pve_stats(ctx: OpContext, inp: HostIdInput) -> PveStatsResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    stats = _pve_read(ctx, "stats", host, lambda: ctx.container.patching.pve_manage.stats(host))
    return PveStatsResult(host_id=host["id"], stats=dict(stats))


@operation(
    "proxmox.view",
    mode="read",
    summary="The Proxmox page data for one host, shaped from its last listing.",
    input_type=HostIdInput,
    output_type=PveViewResult,
    errors=("not_found",),
)
def pve_view(ctx: OpContext, inp: HostIdInput) -> PveViewResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    data = pve_view_data(ctx.container, host)
    return PveViewResult(host_id=host["id"], host_name=host["name"], **data)


@operation(
    "proxmox.power",
    mode="write",
    summary="Start, shut down, reboot, stop, suspend, resume or reset a Proxmox guest.",
    input_type=PvePowerInput,
    output_type=PveActionResult,
    errors=("not_found", "invalid_input", "helper_failed"),
)
def pve_power(ctx: OpContext, inp: PvePowerInput) -> PveActionResult:
    def run(m: Any, host: dict[str, Any]) -> Any:
        return m.power(host, inp.node, inp.kind, inp.vmid, inp.action, actor=inp.actor, confirm=inp.confirm)

    def msg(out: Any) -> tuple[str, str]:
        g, res = out
        verb = {
            "start": "Starting",
            "shutdown": "Shutting down",
            "reboot": "Rebooting",
            "stop": "Stopping",
            "suspend": "Suspending",
            "resume": "Resuming",
            "reset": "Resetting",
        }.get(inp.action, "Powering")
        tail = " (OpsDesk goes away with it; come back in a few minutes)" if res.get("detached") else ""
        return "%s %s.%s" % (verb, g["name"], tail), g["name"]

    return _pve_do(ctx, "power", inp, run, msg)


@operation(
    "proxmox.snapshot",
    mode="write",
    summary="Take a snapshot of a Proxmox guest now (opsdesk-manual-<date>).",
    input_type=PveSnapshotInput,
    output_type=PveActionResult,
    errors=("not_found", "invalid_input", "helper_failed"),
)
def pve_snapshot(ctx: OpContext, inp: PveSnapshotInput) -> PveActionResult:
    def run(m: Any, host: dict[str, Any]) -> Any:
        return m.snapshot(
            host, inp.node, inp.kind, inp.vmid, note=inp.note, vmstate=inp.vmstate, actor=inp.actor
        )

    return _pve_do(ctx, "snapshot", inp, run, lambda name: ("Snapshot %s taken." % name, ""))


@operation(
    "proxmox.rollback",
    mode="write",
    summary="Roll a Proxmox guest back to a snapshot OpsDesk made (type the guest name).",
    input_type=PveSnapNameInput,
    output_type=PveActionResult,
    errors=("not_found", "invalid_input", "helper_failed"),
)
def pve_rollback(ctx: OpContext, inp: PveSnapNameInput) -> PveActionResult:
    def run(m: Any, host: dict[str, Any]) -> Any:
        return m.rollback(host, inp.node, inp.kind, inp.vmid, inp.name, confirm=inp.confirm, actor=inp.actor)

    return _pve_do(
        ctx,
        "rollback",
        inp,
        run,
        lambda g: ("Rolling %s back to %s; it restarts." % (g["name"], inp.name), g["name"]),
    )


@operation(
    "proxmox.snapshot_delete",
    mode="write",
    summary="Delete a snapshot OpsDesk made of a Proxmox guest.",
    input_type=PveSnapNameInput,
    output_type=PveActionResult,
    errors=("not_found", "invalid_input", "helper_failed"),
)
def pve_snapshot_delete(ctx: OpContext, inp: PveSnapNameInput) -> PveActionResult:
    def run(m: Any, host: dict[str, Any]) -> Any:
        return m.delete_snapshot(host, inp.node, inp.kind, inp.vmid, inp.name, actor=inp.actor)

    return _pve_do(ctx, "snapshot_delete", inp, run, lambda g: ("Snapshot %s deleted." % inp.name, g["name"]))


@operation(
    "proxmox.backup",
    mode="write",
    summary="Back up a Proxmox guest now (vzdump) to a backup storage.",
    input_type=PveBackupInput,
    output_type=PveActionResult,
    errors=("not_found", "invalid_input", "helper_failed"),
)
def pve_backup(ctx: OpContext, inp: PveBackupInput) -> PveActionResult:
    def run(m: Any, host: dict[str, Any]) -> Any:
        return m.backup(host, inp.node, inp.kind, inp.vmid, inp.storage, mode=inp.mode, actor=inp.actor)

    return _pve_do(
        ctx,
        "backup",
        inp,
        run,
        lambda g: ("Backup of %s started; it shows as running until it is done." % g["name"], g["name"]),
    )


@operation(
    "proxmox.guest",
    mode="read",
    summary="One Proxmox guest's configuration, disks, network, addresses and snapshots.",
    input_type=PveGuestInput,
    output_type=PveGuestResult,
    errors=("not_found", "invalid_input", "helper_failed"),
)
def pve_guest(ctx: OpContext, inp: PveGuestInput) -> PveGuestResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    detail = _pve_read(
        ctx,
        "guest",
        host,
        lambda: ctx.container.patching.pve_manage.guest_detail(host, inp.node, inp.kind, inp.vmid),
        inp.vmid,
    )
    return PveGuestResult(host_id=host["id"], host_name=host["name"], guest=dict(detail))


@operation(
    "proxmox.options",
    mode="read",
    summary="Choices for creating Proxmox guests: ids, bridges, storages and templates.",
    input_type=PveNodeInput,
    output_type=PveOptionsResult,
    errors=("not_found", "invalid_input", "helper_failed"),
)
def pve_options(ctx: OpContext, inp: PveNodeInput) -> PveOptionsResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    data = _pve_read(ctx, "options", host, lambda: ctx.container.patching.pve_manage.options(host, inp.node))
    return PveOptionsResult(host_id=host["id"], host_name=host["name"], options=dict(data))


@operation(
    "proxmox.content",
    mode="read",
    summary="Files in one Proxmox storage: backups, ISO images or container templates.",
    input_type=PveContentInput,
    output_type=PveContentResult,
    errors=("not_found", "invalid_input", "helper_failed"),
)
def pve_content(ctx: OpContext, inp: PveContentInput) -> PveContentResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    data = _pve_read(
        ctx,
        "content",
        host,
        lambda: ctx.container.patching.pve_manage.content(host, inp.node, inp.storage, inp.content),
    )
    return PveContentResult(host_id=host["id"], host_name=host["name"], items=list(data.get("items") or []))


@operation(
    "proxmox.appliances",
    mode="read",
    summary="Container templates Proxmox can download from its appliance catalog.",
    input_type=PveNodeInput,
    output_type=PveAppliancesResult,
    errors=("not_found", "invalid_input", "helper_failed"),
)
def pve_appliances(ctx: OpContext, inp: PveNodeInput) -> PveAppliancesResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    data = _pve_read(
        ctx, "appliances", host, lambda: ctx.container.patching.pve_manage.appliances(host, inp.node)
    )
    return PveAppliancesResult(
        host_id=host["id"], host_name=host["name"], items=list(data.get("items") or [])
    )


@operation(
    "proxmox.tasks",
    mode="read",
    summary="The newest Proxmox tasks of one node, optionally for one guest.",
    input_type=PveTasksInput,
    output_type=PveTasksResult,
    errors=("not_found", "invalid_input", "helper_failed"),
)
def pve_tasks(ctx: OpContext, inp: PveTasksInput) -> PveTasksResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    data = _pve_read(
        ctx,
        "tasks",
        host,
        lambda: ctx.container.patching.pve_manage.tasks(host, inp.node, vmid=inp.vmid),
        inp.vmid,
    )
    return PveTasksResult(host_id=host["id"], host_name=host["name"], tasks=list(data.get("tasks") or []))


@operation(
    "proxmox.task_log",
    mode="read",
    summary="The log and state of one Proxmox task.",
    input_type=PveTaskLogInput,
    output_type=PveTaskLogResult,
    errors=("not_found", "invalid_input", "helper_failed"),
)
def pve_task_log(ctx: OpContext, inp: PveTaskLogInput) -> PveTaskLogResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    data = _pve_read(
        ctx,
        "task_log",
        host,
        lambda: ctx.container.patching.pve_manage.task_log(host, inp.node, inp.upid),
    )
    return PveTaskLogResult(
        host_id=host["id"],
        host_name=host["name"],
        lines=list(data.get("lines") or []),
        running=bool(data.get("running")),
        status=str(data.get("status") or ""),
    )


_REFUSAL_STATUS = {"changed": 409, "risks_not_accepted": 409, "no_schema": 409}
_PVE_DO_ERRORS = ("not_found", "invalid_input", "busy", "helper_failed")
_PVE_CREATE_ERRORS = (*_PVE_DO_ERRORS, "locked", "risks_not_accepted", "no_schema")


def _refusal(e: PveRefused) -> CoreError:
    extra: dict[str, Any] = {"risks": e.risks} if e.risks else {}
    return CoreError(e.code, str(e), status=_REFUSAL_STATUS.get(e.code, 400), **extra)


def _start_do(
    ctx: OpContext,
    action: str,
    inp: Any,
    host: dict[str, Any],
    do: str,
    req: dict[str, Any],
    summary: str,
    guest: str,
    message: str,
    after: Callable[[], str] | None = None,
) -> PveActionResult:
    vmid = int(getattr(inp, "vmid", 0) or 0)
    if getattr(inp, "extra", None):
        req = dict(req, extra=inp.extra, accept=inp.accept)
    try:
        out = ctx.container.patching.pve_manage.start_do(
            ctx.container, host, do, req, summary, inp.actor, after=after
        )
    except PveRefused as e:
        ctx.log_action("pve_" + action, result="error: %s" % e.code, host=host["name"], vmid=vmid)
        raise _refusal(e) from e
    except ValueError as e:
        ctx.log_action("pve_" + action, result="error: %s" % e, host=host["name"], vmid=vmid)
        raise CoreError("invalid_input", str(e), status=400) from e
    except HelperError as e:
        ctx.log_action("pve_" + action, result="error: %s" % e, host=host["name"], vmid=vmid)
        raise CoreError("helper_failed", "Proxmox %s failed: %s" % (action, e), status=502) from e
    ctx.log_action("pve_" + action, result="ok", host=host["name"], vmid=vmid)
    return PveActionResult(
        host_id=host["id"],
        host_name=host["name"],
        guest=guest,
        message=message,
        job=str(out.get("job") or ""),
        kind=str(out.get("kind") or ""),
    )


@operation(
    "proxmox.create_ct",
    mode="write",
    summary="Create a new LXC container on a Proxmox host.",
    input_type=PveCreateCtInput,
    output_type=PveActionResult,
    errors=_PVE_CREATE_ERRORS,
)
def pve_create_ct(ctx: OpContext, inp: PveCreateCtInput) -> PveActionResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    req: dict[str, Any] = {
        "node": inp.node,
        "do": "create_ct",
        "vmid": inp.vmid,
        "ostemplate": inp.ostemplate,
        "hostname": inp.hostname,
        "cores": inp.cores,
        "memory": inp.memory,
        "swap": inp.swap,
        "storage": inp.storage,
        "disk_gb": inp.disk_gb,
        "bridge": inp.bridge,
        "unprivileged": inp.unprivileged,
        "nesting": inp.nesting,
        "onboot": inp.onboot,
        "start": inp.start,
        "firewall": inp.firewall,
    }
    if inp.vlan:
        req["vlan"] = inp.vlan
    if inp.ip:
        req["ip"] = inp.ip
    if inp.gw:
        req["gw"] = inp.gw
    if inp.ssh_keys:
        req["ssh_keys"] = inp.ssh_keys
    if inp.nameserver:
        req["nameserver"] = inp.nameserver
    summary = "Create container %s (%d)" % (inp.hostname, inp.vmid)
    return _start_do(
        ctx,
        "create_ct",
        inp,
        host,
        "create_ct",
        req,
        summary,
        inp.hostname,
        "%s started; it shows as running until it is done." % summary,
    )


@operation(
    "proxmox.create_vm",
    mode="write",
    summary="Create a new virtual machine on a Proxmox host.",
    input_type=PveCreateVmInput,
    output_type=PveActionResult,
    errors=_PVE_CREATE_ERRORS,
)
def pve_create_vm(ctx: OpContext, inp: PveCreateVmInput) -> PveActionResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    req: dict[str, Any] = {
        "node": inp.node,
        "do": "create_vm",
        "vmid": inp.vmid,
        "name": inp.name,
        "ostype": inp.ostype,
        "cores": inp.cores,
        "memory": inp.memory,
        "cpu": inp.cpu,
        "storage": inp.storage,
        "disk_gb": inp.disk_gb,
        "bridge": inp.bridge,
        "uefi": inp.uefi,
        "tpm": inp.tpm,
        "onboot": inp.onboot,
        "start": inp.start,
    }
    if inp.vlan:
        req["vlan"] = inp.vlan
    if inp.iso:
        req["iso"] = inp.iso
    summary = "Create VM %s (%d)" % (inp.name, inp.vmid)
    return _start_do(
        ctx,
        "create_vm",
        inp,
        host,
        "create_vm",
        req,
        summary,
        inp.name,
        "%s started; it shows as running until it is done." % summary,
    )


@operation(
    "proxmox.clone",
    mode="write",
    summary="Clone an existing Proxmox guest to a new guest id.",
    input_type=PveCloneInput,
    output_type=PveActionResult,
    errors=_PVE_DO_ERRORS,
)
def pve_clone(ctx: OpContext, inp: PveCloneInput) -> PveActionResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    req = {
        "node": inp.node,
        "do": "clone",
        "kind": inp.kind,
        "vmid": inp.vmid,
        "newid": inp.newid,
    }
    if inp.name:
        req["name"] = inp.name
    if inp.storage:
        req["storage"] = inp.storage
    summary = "Clone %s %d to %d" % (inp.kind, inp.vmid, inp.newid)
    return _start_do(
        ctx,
        "clone",
        inp,
        host,
        "clone",
        req,
        summary,
        str(inp.newid),
        "%s started; it shows as running until it is done." % summary,
    )


@operation(
    "proxmox.restore",
    mode="write",
    summary="Restore a Proxmox guest from a backup.",
    input_type=PveRestoreInput,
    output_type=PveActionResult,
    errors=_PVE_DO_ERRORS,
)
def pve_restore(ctx: OpContext, inp: PveRestoreInput) -> PveActionResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    req = {
        "node": inp.node,
        "do": "restore",
        "kind": inp.kind,
        "vmid": inp.vmid,
        "volid": inp.volid,
        "storage": inp.storage,
        "unique": inp.unique,
        "overwrite": inp.overwrite,
    }
    if inp.name:
        req["name"] = inp.name
    verb = "Restore over" if inp.overwrite else "Restore"
    summary = "%s %s %d from %s" % (verb, inp.kind, inp.vmid, inp.volid)
    return _start_do(
        ctx,
        "restore",
        inp,
        host,
        "restore",
        req,
        summary,
        inp.name or str(inp.vmid),
        "%s started; it shows as running until it is done." % summary,
    )


def _remove_machine(ctx: OpContext, machine: dict[str, Any]) -> str:
    """Take a deleted guest's machine off the VPN and the managed list. The guest is gone by now, so a
    problem here is said in the job, not reported as a failed deletion."""
    from opsdesk.core.clients import RemoveClientInput, remove_client

    patching = ctx.container.patching
    name = machine["name"]
    address = str(machine.get("address") or "")
    try:
        clients = ctx.container.status.snapshot()["clients"]
        vpn = next((str(c["name"]) for c in clients if address and str(c.get("ip") or "") == address), "")
        warnings = remove_client(ctx, RemoveClientInput(name=vpn, confirm=vpn)).warnings if vpn else []
        left = patching.store.get_host(machine["id"])
        if left:
            patching.remove_host(left, left["name"])
            ctx.log_action("patch_remove_host", result="ok", host=name)
    except (CoreError, HelperError, ValueError, OSError) as e:
        why = str(getattr(e, "message", "") or e)
        ctx.log_action("patch_remove_host", result="error: %s" % why, host=name)
        return "%s is still in OpsDesk: %s Remove it under Devices." % (name, why.rstrip(".") + ".")
    return " ".join(["%s was removed from OpsDesk too." % name, *warnings])


@operation(
    "proxmox.delete",
    mode="write",
    summary="Delete a Proxmox guest after typing its name to confirm.",
    input_type=PveDeleteInput,
    output_type=PveActionResult,
    errors=("not_found", "invalid_input", "confirmation_mismatch", "busy", "helper_failed"),
)
def pve_delete(ctx: OpContext, inp: PveDeleteInput) -> PveActionResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    m = ctx.container.patching.pve_manage
    try:
        g = m.guest(host, inp.node, inp.kind, inp.vmid)
    except ValueError as e:
        raise CoreError("not_found", str(e), status=404) from e
    if inp.confirm != g["name"]:
        raise CoreError("confirmation_mismatch", "Type the guest name exactly to delete it.", status=400)
    req = {
        "node": inp.node,
        "do": "delete",
        "kind": inp.kind,
        "vmid": inp.vmid,
        "name": g["name"],
    }
    summary = "Delete %s %s (%d)" % (inp.kind, g["name"], inp.vmid)
    message = "Deleting %s; it shows as running until it is done." % g["name"]
    linked = m.linked_host(host, g)
    after = None
    if inp.also_remove:
        # What was on screen must still be what is linked: this deletes a VPN profile for good.
        if not linked or linked.get("name") != inp.also_remove or linked["id"] == host["id"]:
            raise CoreError(
                "invalid_input",
                "%s no longer belongs to this guest. Refresh the page." % inp.also_remove,
                400,
            )
        gone = linked
        message += " Then %s is removed from OpsDesk and the VPN." % gone["name"]

        def after() -> str:
            return _remove_machine(ctx, gone)

    elif linked:
        message += " The device %s stays listed in OpsDesk." % linked.get("name")
    return _start_do(ctx, "delete", inp, host, "delete", req, summary, g["name"], message, after)


@operation(
    "proxmox.set",
    mode="write",
    summary="Change settings on a Proxmox guest (with its configuration digest).",
    input_type=PveSetInput,
    output_type=PveActionResult,
    errors=("not_found", "invalid_input", "helper_failed"),
)
def pve_set(ctx: OpContext, inp: PveSetInput) -> PveActionResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    m = ctx.container.patching.pve_manage
    try:
        g = m.guest(host, inp.node, inp.kind, inp.vmid)
        m.set_config(host, inp.node, inp.kind, inp.vmid, inp.digest, inp.set, actor=inp.actor)
    except ValueError as e:
        ctx.log_action("pve_set", result="error: %s" % e, host=host["name"], vmid=inp.vmid)
        raise CoreError("invalid_input", str(e), status=400) from e
    except HelperError as e:
        ctx.log_action("pve_set", result="error: %s" % e, host=host["name"], vmid=inp.vmid)
        raise CoreError("helper_failed", "Proxmox set failed: %s" % e, status=502) from e
    ctx.log_action("pve_set", result="ok", host=host["name"], vmid=inp.vmid)
    return PveActionResult(
        host_id=host["id"],
        host_name=host["name"],
        guest=g["name"],
        message="Settings saved on %s." % g["name"],
    )


@operation(
    "proxmox.resize",
    mode="write",
    summary="Grow a disk on a Proxmox guest by a number of GB.",
    input_type=PveResizeInput,
    output_type=PveActionResult,
    errors=("not_found", "invalid_input", "helper_failed"),
)
def pve_resize(ctx: OpContext, inp: PveResizeInput) -> PveActionResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    m = ctx.container.patching.pve_manage
    try:
        g = m.guest(host, inp.node, inp.kind, inp.vmid)
        m.resize(host, inp.node, inp.kind, inp.vmid, inp.disk, inp.add_gb, actor=inp.actor)
    except ValueError as e:
        ctx.log_action("pve_resize", result="error: %s" % e, host=host["name"], vmid=inp.vmid)
        raise CoreError("invalid_input", str(e), status=400) from e
    except HelperError as e:
        ctx.log_action("pve_resize", result="error: %s" % e, host=host["name"], vmid=inp.vmid)
        raise CoreError("helper_failed", "Proxmox resize failed: %s" % e, status=502) from e
    ctx.log_action("pve_resize", result="ok", host=host["name"], vmid=inp.vmid)
    return PveActionResult(
        host_id=host["id"],
        host_name=host["name"],
        guest=g["name"],
        message="Grew disk %s on %s by %d GB." % (inp.disk, g["name"], inp.add_gb),
    )


@operation(
    "proxmox.appliance_download",
    mode="write",
    summary="Download a container template from the Proxmox appliance catalog.",
    input_type=PveApplianceInput,
    output_type=PveActionResult,
    errors=_PVE_DO_ERRORS,
)
def pve_appliance_download(ctx: OpContext, inp: PveApplianceInput) -> PveActionResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    req = {
        "node": inp.node,
        "do": "appliance",
        "storage": inp.storage,
        "template": inp.template,
    }
    summary = "Download appliance %s to %s" % (inp.template, inp.storage)
    return _start_do(
        ctx,
        "appliance",
        inp,
        host,
        "appliance",
        req,
        summary,
        inp.template,
        "%s started; it shows as running until it is done." % summary,
    )


@operation(
    "proxmox.iso_download",
    mode="write",
    summary="Download an ISO image to a Proxmox storage from an https URL.",
    input_type=PveIsoInput,
    output_type=PveActionResult,
    errors=_PVE_DO_ERRORS,
)
def pve_iso_download(ctx: OpContext, inp: PveIsoInput) -> PveActionResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    req = {
        "node": inp.node,
        "do": "iso",
        "storage": inp.storage,
        "url": inp.url,
        "filename": inp.filename,
    }
    summary = "Download ISO %s to %s" % (inp.filename, inp.storage)
    return _start_do(
        ctx,
        "iso",
        inp,
        host,
        "iso",
        req,
        summary,
        inp.filename,
        "%s started; it shows as running until it is done." % summary,
    )


@operation(
    "proxmox.backup_delete",
    mode="write",
    summary="Delete a backup volume from a Proxmox storage.",
    input_type=PveBackupDeleteInput,
    output_type=PveActionResult,
    errors=_PVE_DO_ERRORS,
)
def pve_backup_delete(ctx: OpContext, inp: PveBackupDeleteInput) -> PveActionResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    req = {
        "node": inp.node,
        "do": "backup_delete",
        "storage": inp.storage,
        "volid": inp.volid,
    }
    summary = "Delete backup %s" % inp.volid
    return _start_do(
        ctx,
        "backup_delete",
        inp,
        host,
        "backup_delete",
        req,
        summary,
        inp.volid,
        "%s started; it shows as running until it is done." % summary,
    )


# ---------------------------------------------------------------- settings, from the host's own schema


@dataclass(frozen=True)
class PveSchemaInput:
    host_id: str
    kind: str


@dataclass(frozen=True)
class PveSchemaResult:
    version: str
    config: list[dict[str, Any]]
    create: list[dict[str, Any]]
    actions: list[dict[str, Any]]


@dataclass(frozen=True)
class PveConfigResult:
    digest: str
    values: dict[str, str]
    parts: dict[str, dict[str, str]]
    pending: list[dict[str, Any]]


@dataclass(frozen=True)
class PveConfigSetInput:
    host_id: str
    node: str
    kind: str
    vmid: int
    digest: str
    set: dict[str, Any] = field(default_factory=_empty)
    remove: list[str] = field(default_factory=list)
    accept: list[str] = field(default_factory=list)
    actor: str = ""


@dataclass(frozen=True)
class PveConfigSetResult:
    host_id: str
    host_name: str
    guest: str
    message: str
    restart: list[str]


@dataclass(frozen=True)
class PveActionInput:
    host_id: str
    node: str
    kind: str
    vmid: int
    action: str
    params: dict[str, Any] = field(default_factory=_empty)
    confirm: str = ""
    actor: str = ""


@dataclass(frozen=True)
class PveFirewallResult:
    options: dict[str, Any]
    rules: list[dict[str, Any]]
    aliases: list[dict[str, Any]]
    ipsets: list[dict[str, Any]]
    log: list[str]


@dataclass(frozen=True)
class PveChoicesResult:
    bridges: list[str]
    storages: list[dict[str, Any]]
    nodes: list[str]
    isos: list[dict[str, Any]]
    templates: list[dict[str, Any]]
    usb: list[dict[str, Any]]
    pci: list[dict[str, Any]]
    cpus: list[str]


_PVE_FORM_ERRORS = ("not_found", "invalid_input", "no_schema", "helper_failed")
_PVE_WRITE_ERRORS = (*_PVE_FORM_ERRORS, "locked", "changed", "risks_not_accepted", "not_allowed")


def _pve_call(ctx: OpContext, action: str, host: dict[str, Any], vmid: int, fn: Any) -> Any:
    """Run `fn(manager)`; refusals keep their code. Writes are logged by the caller, never values."""
    try:
        return fn(ctx.container.patching.pve_manage)
    except PveRefused as e:
        ctx.log_action("pve_" + action, result="error: %s" % e.code, host=host["name"], vmid=vmid)
        raise _refusal(e) from e
    except ValueError as e:
        ctx.log_action("pve_" + action, result="error: %s" % e, host=host["name"], vmid=vmid)
        raise CoreError("invalid_input", str(e), status=400) from e
    except HelperError as e:
        ctx.log_action("pve_" + action, result="error", host=host["name"], vmid=vmid)
        raise CoreError("helper_failed", "Proxmox %s failed: %s" % (action, e), status=502) from e


@operation(
    "proxmox.schema",
    mode="read",
    summary="The fields of the settings forms, from the Proxmox host's own API description.",
    input_type=PveSchemaInput,
    output_type=PveSchemaResult,
    errors=_PVE_FORM_ERRORS,
)
def pve_schema(ctx: OpContext, inp: PveSchemaInput) -> PveSchemaResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    if inp.kind not in ("qemu", "lxc"):
        raise CoreError("invalid_input", "The guest kind must be qemu or lxc.", status=400)
    out = _pve_call(ctx, "schema", host, 0, lambda m: m.schema(host, inp.kind))
    return PveSchemaResult(
        version=str(out.get("version") or ""),
        config=out["config"],
        create=out["create"],
        actions=out["actions"],
    )


@operation(
    "proxmox.config",
    mode="read",
    summary="Every setting of a Proxmox guest, and what waits for a restart, without its secrets.",
    input_type=PveGuestInput,
    output_type=PveConfigResult,
    errors=_PVE_FORM_ERRORS,
)
def pve_config(ctx: OpContext, inp: PveGuestInput) -> PveConfigResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    out = _pve_call(
        ctx,
        "config",
        host,
        inp.vmid,
        lambda m: m.guest_read(host, "pve-config", inp.node, inp.kind, inp.vmid),
    )
    return PveConfigResult(
        digest=out["digest"], values=out["values"], parts=out["parts"], pending=out["pending"]
    )


@operation(
    "proxmox.config_set",
    mode="write",
    summary="Change or remove any setting of a Proxmox guest, checked against the host's schema.",
    input_type=PveConfigSetInput,
    output_type=PveConfigSetResult,
    errors=_PVE_WRITE_ERRORS,
)
def pve_config_set(ctx: OpContext, inp: PveConfigSetInput) -> PveConfigSetResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    g, res = _pve_call(
        ctx,
        "config_set",
        host,
        inp.vmid,
        lambda m: m.config_set(
            host,
            inp.node,
            inp.kind,
            inp.vmid,
            inp.digest,
            inp.set,
            inp.remove,
            inp.accept,
            actor=inp.actor,
        ),
    )
    changed = list(res.get("changed") or [])
    restart = list(res.get("restart") or [])
    ctx.log_action(
        "pve_config_set", result="ok", host=host["name"], vmid=inp.vmid, settings=",".join(changed)
    )
    message = "Settings saved on %s." % g["name"]
    if restart:
        message += " After a restart: %s." % ", ".join(restart)
    return PveConfigSetResult(
        host_id=host["id"], host_name=host["name"], guest=g["name"], message=message, restart=restart
    )


@operation(
    "proxmox.action",
    mode="write",
    summary="Move or remove a disk, template, migrate, snapshot note, cloud-init and guest firewall.",
    input_type=PveActionInput,
    output_type=PveActionResult,
    errors=(*_PVE_WRITE_ERRORS, "confirmation_mismatch", "busy"),
)
def pve_action(ctx: OpContext, inp: PveActionInput) -> PveActionResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    g, res = _pve_call(
        ctx,
        "action",
        host,
        inp.vmid,
        lambda m: m.action(
            ctx.container,
            host,
            inp.node,
            inp.kind,
            inp.vmid,
            inp.action,
            inp.params,
            inp.confirm,
            actor=inp.actor,
        ),
    )
    ctx.log_action(
        "pve_action",
        result="ok",
        host=host["name"],
        vmid=inp.vmid,
        change=inp.action,
        settings=",".join(sorted(str(k) for k in inp.params)),
    )
    job = str(res.get("job") or "")
    what = inp.action.replace("_", " ").capitalize()
    tail = " started; it shows as running until it is done." if job else " done."
    return PveActionResult(
        host_id=host["id"],
        host_name=host["name"],
        guest=g["name"],
        message="%s on %s%s" % (what, g["name"], tail),
        job=job,
        kind=str(res.get("kind") or ""),
    )


@operation(
    "proxmox.firewall",
    mode="read",
    summary="A Proxmox guest's firewall: options, rules, aliases, IP sets and the last log lines.",
    input_type=PveGuestInput,
    output_type=PveFirewallResult,
    errors=_PVE_FORM_ERRORS,
)
def pve_firewall(ctx: OpContext, inp: PveGuestInput) -> PveFirewallResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    out = _pve_call(
        ctx,
        "firewall",
        host,
        inp.vmid,
        lambda m: m.guest_read(host, "pve-firewall", inp.node, inp.kind, inp.vmid),
    )
    return PveFirewallResult(
        options=out["options"],
        rules=out["rules"],
        aliases=out["aliases"],
        ipsets=out["ipsets"],
        log=out["log"],
    )


@operation(
    "proxmox.choices",
    mode="read",
    summary="What the settings forms offer as lists: bridges, storages, nodes, images and devices.",
    input_type=PveNodeInput,
    output_type=PveChoicesResult,
    errors=_PVE_FORM_ERRORS,
)
def pve_choices(ctx: OpContext, inp: PveNodeInput) -> PveChoicesResult:
    host = pve_host_or_404(ctx.container, inp.host_id)
    out = _pve_call(ctx, "choices", host, 0, lambda m: m.choices(host, inp.node))
    return PveChoicesResult(**{f: list(out.get(f) or []) for f in PveChoicesResult.__annotations__})
