"""Made-up containers for the demo (fake backend): the same answers opsdesk-remote gives."""

import time

from opsdesk.services import demo_stacks

_SETS = {
    "nas": [
        ("jellyfin", "jellyfin/jellyfin", "running", "Up 9 days", ["8096"], "media", "2.31%", "612MiB"),
        ("sonarr", "linuxserver/sonarr", "running", "Up 9 days", ["8989"], "media", "0.12%", "188MiB"),
        ("immich", "immich-app/immich-server", "exited", "Exited (1) 2 hours ago", [], "immich", "", ""),
        ("backup", "restic/restic", "exited", "Exited (0) 5 hours ago", [], "", "", ""),
    ],
    "uk-vps": [("uptime", "nginx:alpine", "running", "Up 3 weeks", ["8080"], "", "0.00%", "9.4MiB")],
}  # fmt: skip
_state: dict[tuple[str, str], tuple[str, str]] = {}
_cleaned: set[str] = set()


def _rows(host):
    out = []
    for name, image, state, status, ports, stack, cpu, mem in _SETS.get(host, []):
        state, status = _state.get((host, name), (state, status))
        up = state == "running"
        bad = not up and "(1)" in status
        out.append({
            "name": name, "image": image, "state": state, "status": status, "ports": ports if up else [],
            "open": [int(x) for x in ports] if up else [],
            "tone": "ok" if up else "bad" if bad else "idle",
            "word": "running" if up else "crashed" if bad else "stopped",
            "created": "2026-12-01 10:00:00 +0000 UTC", "stack": stack, "service": name, "own": False,
            **({"cpu": cpu, "mem": mem} if up and cpu else {}),
        })  # fmt: skip
    return out


def answer(host, op, req):
    if op == "stack":
        return demo_stacks.answer(host, req)
    if op == "docker-clean":
        done = host in _cleaned
        if not req.get("look"):
            time.sleep(1.2)
            _cleaned.add(host)
        full = 71 if done else 88
        return {"mount": "/", "before": full, "pct": full if req.get("look") else 71,
                "images": 0 if done else 14, "bytes": 0 if done else 6_400_000_000}  # fmt: skip
    if op == "unit-restart":
        return {"state": "active"}
    if op == "metrics":
        return {"services": [{"name": n, "state": "active"} for n in req.get("services") or []]}
    if op == "update-notes":
        notes = {
            "openssl": "* CVE-2026-0001: a crash in TLS 1.3",
            "openssh-server": "* sshd refuses DSA keys",
        }
        return {
            "packages": [{"package": n, "changes": t} for n, t in notes.items()],
            "unread": 1,
            "images": [],
        }
    if op == "containers":
        return {"docker": host in _SETS, "containers": _rows(host)}
    if op == "container-act":
        up = req["act"] != "stop"
        _state[(host, req["name"])] = (
            ("running", "Up 3 seconds") if up else ("exited", "Exited (143) 1 second ago")
        )
    row = next((c for c in _rows(host) if c["name"] == req["name"]), None)
    if op == "container-act" or row is None:
        return {"container": row}
    now = int(time.time())
    lines = []
    for ago in range(int(req.get("lines") or 200), 0, -1):
        t = now - ago * 7 - now % 7
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S.000000000Z", time.gmtime(t))
        if stamp > str(req.get("since") or ""):
            word = (
                "ERROR database connection refused"
                if row["tone"] == "bad"
                else "INFO request served in 12 ms"
            )
            lines.append([stamp, "[demo] %s %d" % (word, t % 1000)])
    return {"container": row, "lines": lines, "cut": False}
