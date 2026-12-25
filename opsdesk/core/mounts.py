"""Mounts between managed hosts: plan, apply, check, remove, and page data (Flask-free)."""

import atexit
import secrets
import threading
from dataclasses import dataclass
from typing import Any

from opsdesk import mounts as mountmod
from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError
from opsdesk.mounts_store import MountStore
from opsdesk.services.mounts import BUSY_STATES, MountsService

_stores: dict[str, MountStore] = {}
_stores_lock = threading.Lock()

DEMO_SEEDED: set[tuple[str, str, str]] = set()

valid_mount_id = mountmod.valid_mount_id


def new_mount_id() -> str:
    return "m-" + secrets.token_hex(4)


def mount_store(container: Container) -> MountStore:
    """One MountStore per history.db (not one per request: the schema runs once)."""
    path = container.config.history_db
    with _stores_lock:
        st = _stores.get(path)
        if st is None:
            for other in list(_stores):
                if other != path:
                    _stores.pop(other).close()
            st = _stores[path] = MountStore(path)
        return st


@atexit.register
def _close_mount_stores() -> None:
    with _stores_lock:
        for st in _stores.values():
            st.close()
        _stores.clear()


def mounts_service(container: Container) -> MountsService:
    c = container
    return MountsService(
        mount_store(c), c.helper_client, c.patching, c.config.state, backend=c.config.backend
    )


def _hosts(container: Container) -> list[dict[str, Any]]:
    res: list[dict[str, Any]] = mounts_service(container).hosts()
    return res


def seed_demo(container: Container) -> None:
    """The demo backend invents data (the real one never does): one NFS mount and one
    Samba mount between the seeded hosts, so the list and detail pages show something."""
    store = mount_store(container)
    if container.config.backend != "fake" or store.list():
        return
    hs = _hosts(container)
    seed_key = (container.config.state, hs[0]["id"] if hs else "", hs[1]["id"] if len(hs) > 1 else "")
    if len(hs) < 2 or seed_key in DEMO_SEEDED:
        return
    src, dst = hs[0], hs[1]
    now = int(container.clock.time())
    src_ip = src.get("address") or "10.8.0.1"
    dst_ip = dst.get("address") or "10.8.0.2"
    for mid, protocol, access, state in (
        ("m-1a2b3c4d", "nfs", "ro", "mounted"),
        ("m-5e6f7a8b", "cifs", "rw", "unmounted"),
    ):
        src_path, dst_path = "/mnt/data/media", "/mnt/media"
        if protocol == "nfs":
            lines = [mountmod.nfs_export_line(src_path, dst_ip, access)]
            fstab = mountmod.nfs_fstab_line(src_ip, src_path, dst_path, access, "wg-quick@wg0.service")
        else:
            lines = mountmod.samba_share_block(mid, src_path, dst_ip, access, "admin").splitlines()
            fstab = mountmod.cifs_fstab_line(
                src_ip, "opsdesk-" + mid, dst_path, access, "/etc/opsdesk-mounts/%s.cred" % mid
            )
        store.add(
            id=mid,
            source_host_id=src["id"],
            source_path=src_path,
            dest_host_id=dst["id"],
            dest_path=dst_path,
            protocol=protocol,
            access=access,
            permanent=True,
            boot_only_vpn=True,
            created=now - 86400,
            state=state,
            state_detail="" if state == "mounted" else "not mounted",
            checked_at=now - 300,
            source_meta={"lines": lines, "firewall_tag": "opsdesk-mount-" + mid},
            dest_meta={"fstab": mountmod.fstab_block(mid, fstab), "fstab_line": fstab},
        )
    DEMO_SEEDED.add(seed_key)


# ---------------------------------------------------------------- operation types
@dataclass(frozen=True)
class EmptyInput:
    pass


@dataclass(frozen=True)
class MountsListResult:
    mounts: list[dict[str, Any]]
    hosts: dict[str, dict[str, Any]]
    now: int


@dataclass(frozen=True)
class MountHostsResult:
    hosts: list[dict[str, Any]]


@dataclass(frozen=True)
class MountFormInput:
    mount_id: str = ""
    source_host_id: str = ""
    source_path: str = ""
    dest_host_id: str = ""
    dest_path: str = ""
    protocol: str = ""
    access: str = ""
    owner_user: str = ""
    permanent: str = ""
    boot_only_vpn: str = ""
    overwrite: str = ""
    rw_ack: str = ""


@dataclass(frozen=True)
class MountPlanResult:
    plan: Any


@dataclass(frozen=True)
class MountDrivePanelsResult:
    panels: dict[str, Any]


@dataclass(frozen=True)
class MountApplyResult:
    mount: dict[str, Any]


@dataclass(frozen=True)
class MountIdInput:
    mount_id: str


@dataclass(frozen=True)
class MountRowResult:
    mount: dict[str, Any]


@dataclass(frozen=True)
class MountRemoveResult:
    mount_id: str


@dataclass(frozen=True)
class MountDetailResult:
    mount: dict[str, Any] | None
    hosts: dict[str, dict[str, Any]]
    now: int
    busy: bool


@dataclass(frozen=True)
class MountHostPathInput:
    host: str = ""
    path: str = ""


@dataclass(frozen=True)
class MountDataResult:
    data: Any


def _plan_args(form: MountFormInput) -> dict[str, Any]:
    return {
        "mount_id": form.mount_id,
        "source_host_id": form.source_host_id,
        "source_path": form.source_path,
        "dest_host_id": form.dest_host_id,
        "dest_path": form.dest_path,
        "protocol": form.protocol or "nfs",
        "access": form.access or "ro",
        "owner_user": form.owner_user,
        "permanent": form.permanent == "on",
        "boot_only_vpn": form.boot_only_vpn == "on",
        "overwrite_ok": form.overwrite == "on",
        "rw_ack": form.rw_ack == "on",
    }


def _host_or_raise(svc: MountsService, host_id: str) -> Any:
    host = svc.host(host_id)
    if host is None:
        raise CoreError("host_not_found", "Pick a server first.", status=404)
    return host


# ---------------------------------------------------------------- operations
@operation(
    "mounts.list",
    mode="read",
    summary="List all mounts with the managed hosts they connect.",
    input_type=EmptyInput,
    output_type=MountsListResult,
)
def list_mounts(ctx: OpContext, _inp: EmptyInput) -> MountsListResult:
    c = ctx.container
    seed_demo(c)
    rows = mount_store(c).list()
    return MountsListResult(
        mounts=rows,
        hosts={h["id"]: h for h in _hosts(c)},
        now=int(c.clock.time()),
    )


@operation(
    "mounts.hosts",
    mode="read",
    summary="List the managed hosts a mount can be shared between.",
    input_type=EmptyInput,
    output_type=MountHostsResult,
)
def list_hosts(ctx: OpContext, _inp: EmptyInput) -> MountHostsResult:
    return MountHostsResult(hosts=_hosts(ctx.container))


@operation(
    "mounts.drive_panels",
    mode="read",
    summary="Read the drive space of the chosen source and destination servers.",
    input_type=MountFormInput,
    output_type=MountDrivePanelsResult,
)
def drive_panels(ctx: OpContext, inp: MountFormInput) -> MountDrivePanelsResult:
    svc = mounts_service(ctx.container)
    return MountDrivePanelsResult(
        panels={
            "source": svc.drives(svc.host(inp.source_host_id), inp.source_path),
            "dest": svc.drives(svc.host(inp.dest_host_id), inp.dest_path),
        }
    )


@operation(
    "mounts.plan",
    mode="write",
    summary="Build and review the exact plan for a new mount without changing anything.",
    input_type=MountFormInput,
    output_type=MountPlanResult,
    errors=("invalid_mount", "helper_failed"),
)
def plan_mount(ctx: OpContext, inp: MountFormInput) -> MountPlanResult:
    try:
        plan = mounts_service(ctx.container).plan(**_plan_args(inp))
    except mountmod.MountError as e:
        raise CoreError("invalid_mount", str(e), status=400) from e
    except (HelperError, ValueError, KeyError) as e:
        raise CoreError("helper_failed", str(e), status=502) from e
    ctx.log_action("mount_plan", mount=inp.mount_id, protocol=inp.protocol or "nfs")
    return MountPlanResult(plan=plan)


@operation(
    "mounts.apply",
    mode="write",
    summary="Set up the reviewed mount: re-plan from both hosts, then run the job in the background.",
    input_type=MountFormInput,
    output_type=MountApplyResult,
    errors=("review_expired", "invalid_mount", "helper_failed"),
)
def apply_mount(ctx: OpContext, inp: MountFormInput) -> MountApplyResult:
    if not valid_mount_id(inp.mount_id):
        raise CoreError("review_expired", "This review has expired; start again.", status=400)
    try:
        row = mounts_service(ctx.container).apply(**_plan_args(inp))
    except mountmod.MountError as e:
        raise CoreError("invalid_mount", str(e), status=400) from e
    except (HelperError, ValueError, KeyError) as e:
        raise CoreError("helper_failed", str(e), status=502) from e
    ctx.log_action("mount_apply", mount=row["id"], protocol=row["protocol"], access=row["access"])
    return MountApplyResult(mount=row)


def _existing(ctx: OpContext, mount_id: str) -> None:
    if not valid_mount_id(mount_id) or mount_store(ctx.container).get(mount_id) is None:
        raise CoreError("not_found", "No such mount.", status=404)


@operation(
    "mounts.check",
    mode="write",
    summary="Re-check whether a mount is working and record its state.",
    input_type=MountIdInput,
    output_type=MountRowResult,
    errors=("not_found", "check_failed"),
)
def check_mount(ctx: OpContext, inp: MountIdInput) -> MountRowResult:
    _existing(ctx, inp.mount_id)
    try:
        row = mounts_service(ctx.container).check(inp.mount_id)
    except (mountmod.MountError, HelperError, ValueError) as e:
        raise CoreError("check_failed", str(e), status=502) from e
    return MountRowResult(mount=row)


@operation(
    "mounts.remove",
    mode="write",
    summary="Remove a mount from both servers in the background; no data is deleted.",
    input_type=MountIdInput,
    output_type=MountRemoveResult,
    errors=("not_found", "remove_failed"),
)
def remove_mount(ctx: OpContext, inp: MountIdInput) -> MountRemoveResult:
    _existing(ctx, inp.mount_id)
    try:
        mounts_service(ctx.container).remove(inp.mount_id)
    except mountmod.MountError as e:
        raise CoreError("remove_failed", str(e), status=400) from e
    ctx.log_action("mount_remove", mount=inp.mount_id)
    return MountRemoveResult(mount_id=inp.mount_id)


@operation(
    "mounts.detail",
    mode="read",
    summary="Read one mount's state; a removed mount returns no row.",
    input_type=MountIdInput,
    output_type=MountDetailResult,
    errors=("not_found",),
)
def mount_detail(ctx: OpContext, inp: MountIdInput) -> MountDetailResult:
    c = ctx.container
    if not valid_mount_id(inp.mount_id):
        raise CoreError("not_found", "No such mount.", status=404)
    seed_demo(c)
    store = mount_store(c)
    row = store.get(inp.mount_id)
    now = int(c.clock.time())
    if row is None:
        return MountDetailResult(mount=None, hosts={}, now=now, busy=False)
    by_id = {h["id"]: h for h in _hosts(c)}
    busy = mounts_service(c).busy(row)
    if row["state"] in BUSY_STATES and not busy:
        row = store.update(
            inp.mount_id, state="error", state_detail="interrupted (the app restarted mid-way)"
        )
    return MountDetailResult(mount=row, hosts=by_id, now=int(c.clock.time()), busy=bool(busy))


@operation(
    "mounts.browse",
    mode="read",
    summary="List the folders at a path on a managed host.",
    input_type=MountHostPathInput,
    output_type=MountDataResult,
    errors=("host_not_found", "helper_failed"),
)
def browse(ctx: OpContext, inp: MountHostPathInput) -> MountDataResult:
    svc = mounts_service(ctx.container)
    host = _host_or_raise(svc, inp.host)
    try:
        return MountDataResult(data=svc.browse(host, inp.path or "/"))
    except (HelperError, ValueError) as e:
        raise CoreError("helper_failed", str(e), status=502) from e


@operation(
    "mounts.facts",
    mode="read",
    summary="Read the facts about a folder on a managed host (free space, services, addresses).",
    input_type=MountHostPathInput,
    output_type=MountDataResult,
    errors=("host_not_found", "helper_failed"),
)
def facts(ctx: OpContext, inp: MountHostPathInput) -> MountDataResult:
    svc = mounts_service(ctx.container)
    host = _host_or_raise(svc, inp.host)
    try:
        return MountDataResult(data=svc.facts(host, inp.path or "/"))
    except (HelperError, ValueError) as e:
        raise CoreError("helper_failed", str(e), status=502) from e


@operation(
    "mounts.drives",
    mode="read",
    summary="Read the drive-space table for one managed host and folder.",
    input_type=MountHostPathInput,
    output_type=MountDataResult,
    errors=("host_not_found",),
)
def drives(ctx: OpContext, inp: MountHostPathInput) -> MountDataResult:
    svc = mounts_service(ctx.container)
    host = _host_or_raise(svc, inp.host)
    return MountDataResult(data=svc.drives(host, inp.path or "/"))
