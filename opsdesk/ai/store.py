"""Storage for AI audit reports, progress and small state (morning summary time and day).

Files live under <state>/ai-reports/ as 0600 JSON: audit-<timestamp>-<hex>.json per report,
progress.json for the running/completed job shown on the audit page, and state.json.
"""

import contextlib
import fcntl
import json
import os
import re
import secrets
import tempfile
import time

REPORT_ID_RE = re.compile(r"^audit-\d{8}-\d{6}-[0-9a-f]{6}$")
KEEP_REPORTS = 50


@contextlib.contextmanager
def locked(path):
    """One change at a time to a file that the web app and the minute jobs both write."""
    fd = os.open(path + ".lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _atomic_json(path, data, mode=0o600):
    d = os.path.dirname(path) or "."
    os.makedirs(d, 0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".ai-")
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), mode)
            json.dump(data, f, indent=1, sort_keys=True)
            f.write("\n")
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


class ReportStore:
    def __init__(self, state_dir):
        self.dir = os.path.join(state_dir, "ai-reports")

    def _ensure(self):
        os.makedirs(self.dir, 0o700, exist_ok=True)

    def new_id(self, now=None):
        now = int(time.time() if now is None else now)
        stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
        for _ in range(20):
            rid = "audit-%s-%s" % (stamp, secrets.token_hex(3))
            if not os.path.exists(os.path.join(self.dir, rid + ".json")):
                return rid
        return "audit-%s-%s" % (stamp, secrets.token_hex(6)[:6])

    def _path(self, rid):
        if not REPORT_ID_RE.match(rid or ""):
            return None
        return os.path.join(self.dir, rid + ".json")

    def save(self, report):
        self._ensure()
        rid = report.get("id")
        path = self._path(rid)
        if path is None:
            raise ValueError("bad report id")
        report = {**report, "created": int(report.get("created") or time.time())}
        _atomic_json(path, report)
        self._prune()
        return report

    def _prune(self):
        ids = self._ids()
        for old in ids[KEEP_REPORTS:]:
            with contextlib.suppress(OSError):
                os.unlink(os.path.join(self.dir, old + ".json"))

    def _ids(self):
        """Report ids, newest first (file mtime then id)."""
        try:
            names = os.listdir(self.dir)
        except OSError:
            return []
        rows = []
        for fn in names:
            if not fn.endswith(".json"):
                continue
            rid = fn[:-5]
            if not REPORT_ID_RE.match(rid):
                continue
            try:
                rows.append((os.lstat(os.path.join(self.dir, fn)).st_mtime_ns, rid))
            except OSError:
                continue
        rows.sort(reverse=True)
        return [rid for _, rid in rows]

    def get(self, rid):
        if not REPORT_ID_RE.match(rid or ""):
            return None
        path = os.path.join(self.dir, rid + ".json")
        try:
            with open(path) as f:
                data = json.load(f)
            return data if isinstance(data, dict) else None
        except OSError, ValueError:
            return None

    def summaries(self):
        out = []
        for rid in self._ids():
            rep = self.get(rid)
            if not rep:
                continue
            findings = rep.get("findings") or []
            counts = {"critical": 0, "warning": 0, "info": 0}
            for f in findings:
                sev = f.get("severity")
                if sev in counts:
                    counts[sev] += 1
            out.append(
                {
                    "id": rid,
                    "created": rep.get("created") or 0,
                    "trigger": rep.get("trigger") or "manual",
                    "status": rep.get("status") or "ok",
                    "provider": rep.get("provider") or "",
                    "model": rep.get("model") or "",
                    "summary": rep.get("summary") or "",
                    "findings": len(findings),
                    "counts": counts,
                    "usage": rep.get("usage") or {},
                    "warning": rep.get("warning") or "",
                }
            )
        return out

    def latest(self):
        ids = self._ids()
        return self.get(ids[0]) if ids else None

    # ------------------------------------------------------------ progress / state
    def _progress_path(self):
        return os.path.join(self.dir, "progress.json")

    def progress(self):
        try:
            with open(self._progress_path()) as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except OSError, ValueError:
            return {}

    def _write_progress_unlocked(self, data):
        self._ensure()
        data = {**data, "updated": int(time.time())}
        _atomic_json(self._progress_path(), data)
        return data

    def write_progress(self, data):
        self._ensure()
        with locked(self._progress_path()):
            return self._write_progress_unlocked(data)

    def update_progress(self, **changes):
        self._ensure()
        with locked(self._progress_path()):
            data = self.progress()
            data.update(changes)
            return self._write_progress_unlocked(data)

    def append_progress(self, event, max_items=80):
        self._ensure()
        with locked(self._progress_path()):
            data = self.progress()
            items = list(data.get("progress") or [])
            items.append(event)
            if len(items) > max_items:
                items = items[-max_items:]
            data["progress"] = items
            if "usage" in event:
                data["usage"] = event["usage"]
            return self._write_progress_unlocked(data)

    def _state_path(self):
        return os.path.join(self.dir, "state.json")

    def state(self):
        try:
            with open(self._state_path()) as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except OSError, ValueError:
            return {}

    def update_state(self, **changes):
        self._ensure()
        with locked(self._state_path()):
            data = {**self.state(), **changes}
            _atomic_json(self._state_path(), data)
            return data
