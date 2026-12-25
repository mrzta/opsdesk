"""Ongoing watch on every way into a managed server (Flask-free).

The helper's `host_access` result (payload["security"]["access"]) is compared with what
was known on the last check. The first complete check of each group is the normal state:
it records the group's items silently (nothing pending, no change log, no alert). A group
that was unknown on the first check gets that silent baseline when it is first read. Later
checks turn new and gone items into changes; items in an unknown group are skipped so a
group that could not be read never looks empty. Only new non-volatile items with risk
"provider" or "check" stay pending ("to look at") until the owner accepts them; new info
and volatile items are only in the change list. Volatile items are logged once when new,
never reported as gone, and forgotten after 30 days.

State lives in its own JSON file (0600) in the state directory, with a lock and atomic writes.
"""

import contextlib
import fcntl
import json
import logging
import os
import tempfile
import threading
import time
from typing import Any

from opsdesk.jsonstate import read_json
from opsdesk.logging_setup import best_effort

log = logging.getLogger(__name__)

FILE = "access-watch.json"
MAX_CHANGES = 200
VOLATILE_DAYS = 30
VOLATILE_KEEP_SECS = VOLATILE_DAYS * 86400
GROUPS = (
    "provider",
    "console",
    "keys",
    "accounts",
    "services",
    "jobs",
    "modules",
    "sources",
    "network",
    "files",
)
NEW_RISKS = ("provider", "check")
RISKS = ("provider", "check", "info")


def _clean_item(item: dict[str, Any]) -> dict[str, Any]:
    risk = str(item.get("risk") or "info")
    if risk not in RISKS:
        risk = "info"
    out: dict[str, Any] = {
        "group": str(item.get("group") or ""),
        "id": str(item.get("id") or ""),
        "label": str(item.get("label") or ""),
        "detail": str(item.get("detail") or ""),
        "risk": risk,
    }
    if item.get("volatile"):
        out["volatile"] = True
    if item.get("first"):
        out["first"] = True
    return out


def _empty_host() -> dict[str, Any]:
    return {
        "known": {},
        "volatile_seen": {},
        "first_at": 0,
        "seen_at": 0,
        "changes": [],
        "accepted": [],
        "pending": {},
        "unknown": [],
        "based": [],
    }


def _normalise(rec: Any) -> dict[str, Any]:
    out = _empty_host()
    if not isinstance(rec, dict):
        return out
    known = rec.get("known")
    if isinstance(known, dict):
        out["known"] = {str(k): _clean_item(v) for k, v in known.items() if isinstance(v, dict) and str(k)}
    elif isinstance(known, list):
        out["known"] = {
            str(i.get("id")): _clean_item(i) for i in known if isinstance(i, dict) and str(i.get("id") or "")
        }
    for key in ("first_at", "seen_at"):
        with contextlib.suppress(TypeError, ValueError):
            out[key] = int(rec.get(key) or 0)
    changes = rec.get("changes")
    if isinstance(changes, list):
        out["changes"] = [
            c for c in changes[-MAX_CHANGES:] if isinstance(c, dict) and isinstance(c.get("item"), dict)
        ]
    accepted = rec.get("accepted")
    if isinstance(accepted, list):
        out["accepted"] = [str(x) for x in accepted if str(x)]
    pending = rec.get("pending")
    if isinstance(pending, dict):
        out["pending"] = {str(k): int(v or 0) for k, v in pending.items() if str(k)}
    volatile_seen = rec.get("volatile_seen")
    if isinstance(volatile_seen, dict):
        out["volatile_seen"] = {str(k): int(v or 0) for k, v in volatile_seen.items() if str(k)}
    unknown = rec.get("unknown")
    if isinstance(unknown, list):
        out["unknown"] = sorted({str(x) for x in unknown if str(x)})
    based = rec.get("based")
    if isinstance(based, list):
        out["based"] = sorted({str(g) for g in based if str(g)})
    elif out["known"]:
        # Older records without `based`: groups already present were baselined.
        out["based"] = sorted({str(item.get("group") or "") for item in out["known"].values()} - {""})
    return out


class AccessWatchStore:
    """Per-host baselines and changes for the access watch. One JSON file, like OnboardStore."""

    def __init__(self, path: str, clock: Any = time.time) -> None:
        self.path = str(path)
        self.clock = clock
        self._threads = threading.Lock()

    @property
    @contextlib.contextmanager
    def _lock(self) -> Any:
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with self._threads, open(self.path + ".lock", "w") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            yield

    def _load(self) -> dict[str, Any]:
        return read_json(self.path, {}, log, "access watch state", dict)

    def _save(self, data: dict[str, Any]) -> None:
        d = os.path.dirname(self.path) or "."
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".access-watch-")
        try:
            with os.fdopen(fd, "w") as f:
                os.fchmod(f.fileno(), 0o600)
                json.dump(data, f, indent=1, sort_keys=True)
                f.write("\n")
            os.replace(tmp, self.path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def _now(self, now: int | None) -> int:
        return int(self.clock() if now is None else now)

    def _change(
        self,
        rec: dict[str, Any],
        now: int,
        action: str,
        item: dict[str, Any],
        host_name: str,
        host_id: str,
        actionlog: Any,
    ) -> None:
        rec["changes"].append({"time": now, "action": action, "item": item})
        rec["changes"] = rec["changes"][-MAX_CHANGES:]
        if actionlog is None:
            return
        with best_effort(log, "activity log entry for an access change"):
            actionlog.record(
                "access_change",
                user="system",
                ip="-",
                result="ok",
                host=host_name or host_id,
                change=action,
                item=str(item.get("id") or ""),
                label=str(item.get("label") or "")[:160],
            )

    def _baseline_item(self, item: dict[str, Any]) -> dict[str, Any]:
        stored = dict(item)
        if item.get("risk") in NEW_RISKS:
            stored["first"] = True
        return stored

    def ingest(
        self,
        host_id: str,
        result: Any,
        *,
        now: int | None = None,
        host_name: str = "",
        actionlog: Any = None,
    ) -> dict[str, Any]:
        """Record one check result for a host and return its current view."""
        ts = self._now(now)
        host_id = str(host_id)
        raw = result if isinstance(result, dict) else {}
        unknown_val = raw.get("unknown")
        unknown_raw: list[Any] = unknown_val if isinstance(unknown_val, list) else []
        unknown = {str(g) for g in unknown_raw if str(g)}
        items_val = raw.get("items")
        raw_items: list[Any] = items_val if isinstance(items_val, list) else []
        observed: dict[str, dict[str, Any]] = {}
        for row in raw_items:
            if not isinstance(row, dict):
                continue
            item = _clean_item(row)
            if not item["id"]:
                continue
            if item["group"] in unknown:
                continue
            observed[item["id"]] = item
        with self._lock:
            data = self._load()
            rec = _normalise(data.get(host_id))
            rec["unknown"] = sorted(unknown)
            if not rec["first_at"]:
                rec["first_at"] = ts
            known = rec["known"]
            accepted = set(rec["accepted"])
            pending = rec["pending"]
            based = set(rec["based"])
            # Every readable group gets its silent baseline the first time it is complete.
            all_groups = set(GROUPS) | set(based) | set(unknown)
            all_groups |= {item["group"] for item in observed.values() if item["group"]}
            newly_based = {g for g in all_groups if g not in based and g not in unknown}
            baseline_ids: set[str] = set()
            for ident, item in observed.items():
                if item["group"] not in newly_based:
                    continue
                old = known.get(ident)
                if old is None:
                    known[ident] = self._baseline_item(item)
                else:
                    merged = self._baseline_item(item)
                    if old.get("first"):
                        merged["first"] = True
                    known[ident] = merged
                if item.get("volatile"):
                    rec["volatile_seen"][ident] = ts
                baseline_ids.add(ident)
            based |= newly_based
            # Later checks: new items and detail updates.
            observed_ids = set(observed)
            for ident, item in observed.items():
                if ident in baseline_ids:
                    continue
                old = known.get(ident)
                if old is None:
                    known[ident] = item
                    if item.get("volatile"):
                        rec["volatile_seen"][ident] = ts
                    self._change(rec, ts, "added", item, host_name, host_id, actionlog)
                    if not item.get("volatile") and item["risk"] in NEW_RISKS:
                        pending[ident] = ts
                else:
                    merged = dict(item)
                    if old.get("first"):
                        merged["first"] = True
                    known[ident] = merged
                    if item.get("volatile"):
                        rec["volatile_seen"][ident] = ts
            # Gone items: unknown groups are skipped; volatile ones are never reported gone.
            for ident, item in list(known.items()):
                if ident in observed_ids:
                    continue
                if item.get("group") in unknown:
                    continue
                if item.get("volatile"):
                    seen = int(rec["volatile_seen"].get(ident) or rec["seen_at"] or ts)
                    if ts - seen > VOLATILE_KEEP_SECS:
                        known.pop(ident, None)
                        rec["volatile_seen"].pop(ident, None)
                        accepted.discard(ident)
                        pending.pop(ident, None)
                    continue
                if item.get("group") not in based:
                    continue
                known.pop(ident, None)
                accepted.discard(ident)
                pending.pop(ident, None)
                self._change(rec, ts, "removed", item, host_name, host_id, actionlog)
            rec["based"] = sorted(based)
            rec["accepted"] = sorted(x for x in accepted if x in known)
            rec["pending"] = {k: v for k, v in pending.items() if k in known and k not in rec["accepted"]}
            rec["seen_at"] = ts
            data[host_id] = rec
            self._save(data)
            return self._view_rec(host_id, rec)

    def _view_rec(self, host_id: str, rec: dict[str, Any]) -> dict[str, Any]:
        pending = set(rec.get("pending") or {})
        accepted = set(rec.get("accepted") or [])
        items: dict[str, list[dict[str, Any]]] = {}
        for ident in sorted(rec.get("known") or {}):
            base = dict(rec["known"][ident])
            base["new"] = ident in pending and ident not in accepted
            base["accepted"] = ident in accepted
            items.setdefault(str(base.get("group") or "other"), []).append(base)
        return {
            "host_id": str(host_id),
            "never_checked": not bool(rec.get("seen_at")),
            "first_at": int(rec.get("first_at") or 0),
            "seen_at": int(rec.get("seen_at") or 0),
            "items": items,
            "changes": [dict(c) for c in rec.get("changes") or []],
            "accepted": sorted(accepted),
            "unknown": list(rec.get("unknown") or []),
        }

    def view(self, host_id: str) -> dict[str, Any]:
        """Current view for one host; an empty one (never checked) when there is no record."""
        host_id = str(host_id)
        if not os.path.exists(self.path):
            return self._view_rec(host_id, _empty_host())
        with self._lock:
            data = self._load()
            rec = _normalise(data.get(host_id)) if isinstance(data.get(host_id), dict) else None
            if rec is None:
                return self._view_rec(host_id, _empty_host())
            return self._view_rec(host_id, rec)

    def accept(
        self,
        host_id: str,
        ids: list[str] | tuple[str, ...] | None = None,
        all: bool = False,
        *,
        now: int | None = None,
    ) -> dict[str, Any] | None:
        """Mark items as "this is mine"; returns the new view, or None when never checked."""
        host_id = str(host_id)
        ts = self._now(now)
        with self._lock:
            data = self._load()
            if host_id not in data:
                return None
            rec = _normalise(data.get(host_id))
            known = rec["known"]
            pending = rec["pending"]
            accepted = set(rec["accepted"])
            wanted = list(pending.keys()) if all else [str(x) for x in (ids or [])]
            for ident in wanted:
                if ident not in known:
                    continue
                accepted.add(ident)
                pending.pop(ident, None)
            rec["accepted"] = sorted(accepted)
            rec["pending"] = pending
            rec["seen_at"] = rec["seen_at"] or ts
            data[host_id] = rec
            self._save(data)
            return self._view_rec(host_id, rec)
