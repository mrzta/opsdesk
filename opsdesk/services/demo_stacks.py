"""Made-up stacks for the demo (fake backend). Risks are judged by the helper's own rules; the compose
file is read line by line, which is enough for a simple one. Nothing is written or started.

An image with "broken" in its name fails to start, and ports 80 and 443 are held on uk-vps."""

import os
from typing import Any

from opsdesk.errors import HelperError
from opsdesk.helper import STACK_NAME, stack_env_asked, stack_env_merge, stack_env_names, stack_risks

_ROOT = "/srv/stacks"
_FLAGS = ("privileged", "use_api_socket")
_WORDS = ("image", "network_mode", "pid", "ipc")
_LISTS = ("ports", "volumes", "cap_add", "devices", "security_opt")
_stacks: dict[tuple[str, str], dict[str, Any]] = {
    ("nas", "whoami"): {
        "compose": 'services:\n  web:\n    image: traefik/whoami\n    ports:\n      - "8081:80"\n',
        "env": "",
        "risks": [],
        "running": True,
    }
}


def _services(compose: str) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    inside, service, key = False, "", ""
    for line in compose.splitlines():
        text = line.split(" #")[0].rstrip()
        indent = len(text) - len(text.lstrip())
        text = text.strip()
        if not text or text.startswith("#"):
            continue
        if indent == 0:
            inside = text == "services:"
        elif inside and indent == 2 and text.endswith(":"):
            service = text[:-1]
            out[service] = {}
        elif inside and service and text.startswith("- ") and key in _LISTS:
            out[service].setdefault(key, []).append(text[2:].strip().strip("\"'"))
        elif inside and service and indent == 4:
            key, _, value = text.partition(":")
            value = value.strip().strip("\"'")
            if key in _FLAGS:
                out[service][key] = value == "true"
            elif key in _WORDS:
                out[service][key] = value
    return out


def _check(host: str, name: str, compose: str) -> dict[str, Any]:
    services = _services(compose)
    if not services or not all(s.get("image") for s in services.values()):
        raise HelperError("Compose cannot read this file: every service needs a name and an image.")
    folder = "%s/%s" % (_ROOT, name)
    config: dict[str, Any] = {"name": name, "services": {}}
    rows, problems = [], []
    for service, s in sorted(services.items()):
        volumes = []
        for v in s.get("volumes") or []:
            source = v.split(":")[0]
            if source.startswith(("/", ".")):
                path = os.path.normpath(os.path.join(folder, source))
                volumes.append({"type": "bind", "source": path})
        config["services"][service] = {**s, "volumes": volumes}
        ports = []
        for p in s.get("ports") or []:
            parts = p.split(":")
            published = parts[-2] if len(parts) > 1 else ""
            ports.append("%s%s/tcp" % (published + "->" if published else "", parts[-1]))
            if host == "uk-vps" and published in ("80", "443"):
                problems.append("Port %s is already used by something else on this server." % published)
        rows.append({"name": service, "image": s["image"], "ports": ports})
    return {
        "services": rows,
        "images": sorted({r["image"] for r in rows}),
        "risks": stack_risks(config, folder),
        "problems": problems,
    }


def _containers(name: str, stack: dict[str, Any]) -> list[dict[str, str]]:
    state, status = ("running", "Up 3 seconds") if stack["running"] else ("exited", "Exited (0)")
    return [
        {"name": "%s-%s-1" % (name, s), "service": s, "state": state, "status": status}
        for s in sorted(_services(stack["compose"]))
    ]


def _refusal(found: dict[str, Any], accepted: list[str], allowed: list[str]) -> dict[str, Any] | None:
    if found["problems"]:
        return {"refused": "ports", "problems": found["problems"], "risks": found["risks"]}
    if not set(found["risks"]) <= set(allowed) and set(found["risks"]) != set(accepted):
        return {"refused": "risks", "problems": [], "risks": found["risks"]}
    return None


def _up(name: str, stack: dict[str, Any]) -> dict[str, Any]:
    broken = any("broken" in str(s.get("image")) for s in _services(stack["compose"]).values())
    stack["running"] = not broken
    reason = "manifest unknown: there is no such image." if broken else ""
    return {"started": not broken, "reason": reason, "output": reason, "containers": _containers(name, stack)}


def answer(host: str, req: dict[str, Any]) -> dict[str, Any]:
    do, name = req["do"], str(req.get("name") or "")
    if do == "list":
        return {
            "stacks": [
                {"name": n, "folder": "%s/%s" % (_ROOT, n), "containers": _containers(n, s)}
                for (h, n), s in sorted(_stacks.items())
                if h == host
            ]
        }
    if not STACK_NAME.fullmatch(name):
        raise HelperError("That is not a stack name.")
    stack = _stacks.get((host, name))
    accepted = list(req.get("accepted") or [])
    try:
        values, unset = stack_env_asked(req.get("env_set"), req.get("env_unset"))
    except ValueError as e:
        raise HelperError(str(e)) from e
    if do == "check":
        return {**_check(host, name, req["compose"]), "exists": stack is not None}
    if do == "create":
        if stack is not None:
            raise HelperError("There is already a folder %s/%s. Choose another name." % (_ROOT, name))
        found = _check(host, name, req["compose"])
        refusal = _refusal(found, accepted, [])
        if refusal:
            return refusal
        env = stack_env_merge(req.get("env") or "", values, unset)
        stack = {"compose": req["compose"], "env": env, "risks": found["risks"]}
        _stacks[(host, name)] = stack
        return {"folder": "%s/%s" % (_ROOT, name), **_up(name, stack)}
    if stack is None:
        raise HelperError("OpsDesk has no stack called %s on this server." % name)
    if do == "get":
        keys = stack_env_names(stack["env"])
        return {
            "folder": "%s/%s" % (_ROOT, name),
            "compose": stack["compose"],
            "env_keys": keys,
            "containers": _containers(name, stack),
        }
    if do == "change":
        compose = req.get("compose") or stack["compose"]
        found = _check(host, name, compose)
        refusal = _refusal(found, accepted, [])
        if refusal:
            return refusal
        old, was_running = dict(stack), stack["running"]
        env = stack["env"] if req.get("env") is None else req["env"]
        stack.update(compose=compose, env=stack_env_merge(env, values, unset), risks=found["risks"])
        if not was_running:
            return {"started": False, "reason": "", "output": "", "containers": _containers(name, stack)}
        out = _up(name, stack)
        if not out["started"]:
            stack.update(old)
            out.update(restored=True, containers=_containers(name, stack))
        return out
    if do == "start":
        refusal = _refusal(_check(host, name, stack["compose"]), accepted, stack["risks"])
        return refusal or _up(name, stack)
    containers = _containers(name, stack)
    if do == "stop":
        stack["running"] = False
        return {"containers": _containers(name, stack)}
    del _stacks[(host, name)]
    return {"containers": containers, "kept_folder": ""}
