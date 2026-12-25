"""Packages across servers and containers for patching.overview."""

from __future__ import annotations

from typing import Any

KIND_WORDS = {
    "security": "Security update",
    "quality": "Quality update",
    "feature": "Feature update",
    "driver": "Driver update",
    "defender": "Defender update",
    "other": "Other update",
}


def build_packages(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[str, dict[str, Any]] = {}

    def add_server(group: dict[str, Any], row: dict[str, Any]) -> None:
        if not any(s["host_id"] == row["host_id"] for s in group["servers"]):
            group["servers"].append({"host_id": row["host_id"], "name": row["name"]})

    for row in rows:
        if row.get("is_windows"):
            for w in row.get("updates") or []:
                app = bool(w.get("app_update"))
                kb = str(w.get("kb") or "")
                title = str(w.get("title") or kb or "Windows update")
                key = "win:app" if app else ("win:%s" % (kb.upper() if kb else title))
                group = groups.get(key)
                if group is None:
                    kind = str(w.get("kind") or "other")
                    group = groups[key] = {
                        "key": key,
                        "kind": "app" if app else "windows",
                        "name": "OpsDesk app" if app else title,
                        "title": title,
                        "kb": kb,
                        "new": "",
                        "security": bool(w.get("security")) or kind == "security",
                        "servers": [],
                        "waiting_since": 0,
                        "risks": [],
                        "touches": "Update the OpsDesk app"
                        if app
                        else KIND_WORDS.get(kind, "Windows update"),
                        "changelog": "",
                        "restart": bool(w.get("restart")),
                    }
                if title:
                    group["name"] = group["name"] or title
                group["security"] = (
                    group["security"] or bool(w.get("security")) or str(w.get("kind")) == "security"
                )
                group["restart"] = group["restart"] or bool(w.get("restart"))
                since = int(w.get("since") or 0)
                if since and (not group["waiting_since"] or since < group["waiting_since"]):
                    group["waiting_since"] = since
                add_server(group, row)
        else:
            for p in row.get("packages") or []:
                name = str(p.get("name") or "")
                key = "linux:%s" % name
                group = groups.get(key)
                if group is None:
                    group = groups[key] = {
                        "key": key,
                        "kind": "linux",
                        "name": name,
                        "title": name,
                        "kb": "",
                        "new": "",
                        "versions": [],
                        "security": False,
                        "servers": [],
                        "waiting_since": 0,
                        "risks": [],
                        "touches": "",
                        "changelog": "",
                        "restart": False,
                    }
                ver = str(p.get("new") or "")
                if ver and ver not in group["versions"]:
                    group["versions"].append(ver)
                group["new"] = ", ".join(group["versions"])
                group["security"] = group["security"] or bool(p.get("security"))
                since = int(p.get("waiting_since") or 0)
                if since and (not group["waiting_since"] or since < group["waiting_since"]):
                    group["waiting_since"] = since
                if not group["changelog"] and p.get("changelog"):
                    group["changelog"] = str(p["changelog"])
                for risk in p.get("risks") or []:
                    if not any(x.get("key") == risk.get("key") for x in group["risks"]):
                        group["risks"].append(risk)
                touches = str(p.get("touches") or "")
                if touches and touches not in group["touches"]:
                    group["touches"] = (group["touches"] + "; " + touches).strip("; ")
                group["restart"] = bool(
                    group["restart"] or any(x.get("key") in ("kernel", "libc") for x in group["risks"])
                )
                add_server(group, row)
    out = list(groups.values())
    for g in out:
        g.pop("versions", None)
    out.sort(key=lambda g: (0 if g["security"] else 1, str(g["name"]).lower(), str(g["new"])))
    return out


def build_containers(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in rows:
        for c in row.get("containers") or []:
            out.append({"host_id": row["host_id"], "host_name": row["name"], **c})
    out.sort(
        key=lambda c: (
            not c.get("newer"),
            str(c.get("host_name") or "").lower(),
            str(c.get("image") or "").lower(),
        )
    )
    return out
