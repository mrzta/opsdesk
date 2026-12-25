"""Long-running work as keyed `job` records (Flask-free), for the interface.

A job is {id, kind, label, state: running|done|failed, started, finished, detail}. The stream
sends a `job` event when one changes, so a page shows progress without polling. Jobs started
here run in a thread and are kept in memory (the last of each kind).
"""

import contextlib
import logging
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError, plain_reason

log = logging.getLogger(__name__)

KEEP = 60  # finished jobs beyond this are forgotten, oldest first
_lock = threading.Lock()
_jobs: dict[str, dict[str, Any]] = {}  # kind -> the last job of that kind


def _prune_locked(keep_kind: str) -> None:
    old = [k for k, j in _jobs.items() if j.get("state") != "running" and k != keep_kind]
    for gone in old[: max(0, len(_jobs) - KEEP)]:
        del _jobs[gone]


def _set(kind: str, **fields: Any) -> dict[str, Any]:
    with _lock:
        job = dict(_jobs.get(kind) or {"id": kind, "kind": kind})
        job.update(fields)
        _jobs[kind] = job
        _prune_locked(kind)
        return dict(job)


def tell(kind: str, detail: str) -> None:
    """Say which step the running job `kind` is at."""
    _set(kind, detail=detail)


def last(kind: str) -> dict[str, Any]:
    """The last job of this kind, running or done."""
    with _lock:
        return dict(_jobs.get(kind) or {})


def running() -> dict[str, dict[str, Any]]:
    """The jobs started here that run now, by kind."""
    with _lock:
        return {k: dict(j) for k, j in _jobs.items() if j.get("state") == "running"}


def claim(container: Container, kind: str, label: str) -> dict[str, Any]:
    """Take the running slot for `kind` and mark its record running, under one lock."""
    now = int(container.clock.time())
    with _lock:
        if (_jobs.get(kind) or {}).get("state") == "running":
            raise CoreError("busy", "%s is already running." % label, status=409)
        job = dict(_jobs.get(kind) or {"id": kind, "kind": kind})
        job.update(label=label, state="running", started=now, finished=0, detail="")
        _jobs[kind] = job
        _prune_locked(kind)
        return dict(job)


def fail_claimed(container: Container, kind: str, detail: str) -> None:
    """Free a slot taken by claim() when its start failed before run_claimed()."""
    _set(kind, state="failed", finished=int(container.clock.time()), detail=str(detail)[-300:])


def run_claimed(container: Container, kind: str, label: str, fn) -> None:
    """Run fn(container) in a thread for a job already claimed by claim()."""

    def run() -> None:
        try:
            detail = str(fn(container) or "")
            _set(kind, state="done", finished=int(container.clock.time()), detail=detail)
        except Exception as e:  # noqa: BLE001 - a failed job is a record, not a crash
            expected = isinstance(e, (CoreError, HelperError, OSError))
            log.warning("job %s failed: %s: %s", kind, type(e).__name__, str(e)[-300:], exc_info=not expected)
            detail = plain_reason(e) or (
                str(e)[-300:]
                if expected
                else "%s stopped because of a problem in OpsDesk; the log has the details." % label
            )
            _set(kind, state="failed", finished=int(container.clock.time()), detail=detail)

    threading.Thread(target=run, name="opsdesk-job-%s" % kind, daemon=True).start()


def start(container: Container, kind: str, label: str, fn) -> dict[str, Any]:
    """Run fn(container) -> detail in a thread as the job `kind`; refuse a second at once."""
    job = claim(container, kind, label)
    run_claimed(container, kind, label, fn)
    return job


@contextlib.contextmanager
def track(container: Container, kind: str, label: str, detail: str = "") -> Iterator[None]:
    """Expose a synchronous operation as a keyed `job` record while it runs."""
    now = int(container.clock.time())
    _set(kind, label=label, state="running", started=now, finished=0, detail=detail)
    try:
        yield
    except Exception as e:
        _set(kind, state="failed", finished=int(container.clock.time()), detail=str(e)[-300:])
        raise
    else:
        _set(kind, state="done", finished=int(container.clock.time()), detail="Finished")


def _reboot_jobs(container: Container) -> list[dict[str, Any]]:
    """Pending host reboots as live `job` records, read from stored state only.

    A read operation must never ask a server: the collector and the reboot watcher
    finish these watches in the background.
    """
    from opsdesk.core import patching as core_patching

    now = int(container.clock.time())
    out: list[dict[str, Any]] = []
    for host in container.patching.store.hosts():
        if host.get("transport") == "app":
            continue
        watch = core_patching.reboot_watch(container, host, now)
        if not watch:
            continue
        out.append(
            {
                "id": "reboot:%s" % host["id"],
                "kind": "reboot",
                "label": "Rebooting %s" % host["name"],
                "state": "running",
                "started": int(watch["issued_at"]),
                "finished": 0,
                "detail": "Waiting for %s to come back online" % host["name"],
            }
        )
    return out


def _mount_jobs(container: Container) -> list[dict[str, Any]]:
    """In-progress mount setups and removals as live `job` records."""
    from opsdesk.core import mounts as core_mounts
    from opsdesk.services.mounts import BUSY_STATES

    out: list[dict[str, Any]] = []
    for m in core_mounts.mount_store(container).list():
        st = str(m.get("state") or "")
        if st not in BUSY_STATES:
            continue
        verb = "Setting up" if st == "applying" else "Removing"
        out.append(
            {
                "id": "mount:%s" % m["id"],
                "kind": "mount",
                "label": "%s %s" % (verb, m.get("dest_path") or m["id"]),
                "state": "running",
                "started": int(m.get("created") or 0),
                "finished": 0,
                "detail": str(m.get("state_detail") or st),
            }
        )
    return out


def list_jobs(container: Container) -> list[dict[str, Any]]:
    with _lock:
        out = [dict(j) for j in _jobs.values()]
    try:
        out.extend(_reboot_jobs(container))
    except Exception as e:  # noqa: BLE001 - reboot probing must not hide other jobs
        log.warning("job list: reboot watch failed: %s", e)
    try:
        out.extend(_mount_jobs(container))
    except Exception as e:  # noqa: BLE001 - mount jobs must not hide other jobs
        log.warning("job list: mount watch failed: %s", e)
    try:
        from opsdesk.core import transfers

        out.extend(transfers.queue(container).jobs())  # one record (and kind) per transfer
    except Exception as e:  # noqa: BLE001 - transfers must not hide other jobs
        log.warning("job list: transfers failed: %s", e)
    return sorted(out, key=lambda j: j["id"])


@dataclass(frozen=True)
class EmptyInput:
    pass


@dataclass(frozen=True)
class JobsResult:
    jobs: list[dict[str, Any]]
    time: int


@operation(
    "jobs.list",
    mode="read",
    summary="Long work (app installs, reboots, mounts, transfers) with its state; live as `job` events.",
    input_type=EmptyInput,
    output_type=JobsResult,
)
def jobs_list(ctx: OpContext, _inp: EmptyInput) -> JobsResult:
    return JobsResult(jobs=list_jobs(ctx.container), time=int(ctx.container.clock.time()))
