"""What the drives and storage pools of a server say about themselves, as sentences and alerts.
The readings come from the server check (`drives_status` in opsdesk/helper.py)."""

import re


def _mark(text):
    """A problem without its exact numbers, so it is said again when it grows a lot, not by one more."""
    text = re.sub(r"\d+ °C|\d+(?:\.\d+)?%", "", text)
    return re.sub(r"\d+", lambda m: str(int(m.group()).bit_length()), text)


def troubles(drives):
    """[{key, name, tone, title, detail, mark}] for each drive or pool with a problem."""
    out = []
    for d in (drives or {}).get("drives") or []:
        if d.get("tone") in ("warn", "bad"):
            text = "; ".join(d.get("problems") or [])
            what = "is failing" if d["tone"] == "bad" else "has a problem"
            out.append({
                "key": "drive-" + d["dev"], "name": d["dev"], "tone": d["tone"], "mark": _mark(text),
                "title": "Drive %s %s" % (d["dev"], what),
                "detail": "%s: %s." % (d.get("model") or d["dev"], text),
            })  # fmt: skip
    for p in (drives or {}).get("pools") or []:
        if p.get("tone") in ("warn", "bad"):
            out.append({
                "key": "drive-pool-" + re.sub(r"[^A-Za-z0-9_.-]", "_", p["name"]), "name": p["name"],
                "tone": p["tone"], "mark": _mark(p["detail"].split(",")[0]),
                "title": "Storage pool %s has a problem" % p["name"],
                "detail": "%s: %s." % (p["type"], p["detail"]),
            })  # fmt: skip
    return out


def unread(drives):
    """Whether there are real drives here that can't be read, because the tool for it is missing."""
    return bool(drives) and not drives.get("tool") and any(d["kind"] != "virtual" for d in drives["drives"])
