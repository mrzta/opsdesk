"""Changes the owner asks for in words ("send Samsung through uk"): a fixed list, each run by its operation.

The model only names one of these changes and its few values. What the button does, and every word the owner
confirms, is made here from OpsDesk's own data, never from the model's text. A change is stored with the
answer and runs through `ask.fix` after a tap, by the operation the page for it uses, so the same checks,
limits and log entries apply. Nothing here deletes anything or opens anything to the internet.
"""

import ipaddress
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import execute, get
from opsdesk.services.service_checks import parse_form

GOOD_FOR = 3600  # an offer older than this may describe a state that is gone
HOST = re.compile(r"[a-z0-9_](?:[a-z0-9-]{0,62})(?:\.[a-z0-9_](?:[a-z0-9-]{0,62}))*")
ON = {"on": True, "off": False}


@dataclass(frozen=True)
class Change:
    label: str  # the button
    lines: list[str]  # exactly what happens, one line each; the first is the change itself
    op: str
    input: dict[str, Any]
    done: str


class Asked:
    """What one offer needs to look up. `ip` is where the question came from."""

    def __init__(self, c: Container, server: Callable[[str], dict[str, Any]], ip: str = ""):
        self.c, self.server, self.ip = c, server, ip

    def device(self, name: str) -> dict[str, Any]:
        rows = self.c.helper_client.json("list")
        want = name.strip().lower()
        row = next((r for r in rows if str(r.get("name") or "").lower() == want), None)
        if not row:
            raise ValueError("No VPN device named %s. Look at clients for the names." % (name[:60] or '""'))
        return dict(row)

    def yours(self, row: dict[str, Any]) -> list[str]:
        mine = self.ip and self.ip in (row.get("ip"), row.get("ip6"))
        return ["This is the device you are using now."] if mine else []


Maker = Callable[[Asked, str, str, str, int], Change]
KINDS: dict[str, Maker] = {}  # what each takes is told to the model in ai/ask.py, CHANGES


def _kind(name: str) -> Callable[[Maker], Maker]:
    def add(fn: Maker) -> Maker:
        KINDS[name] = fn
        return fn

    return add


@_kind("exit_node")
def _exit(a: Asked, name: str, server: str, _value: str, _hours: int) -> Change:
    row = a.device(name)
    st = a.c.helper_client.json("links-status")
    nodes = {str(n["name"]).lower(): str(n["name"]) for n in st["nodes"] if n.get("exit")}
    node = nodes.get(server.strip().lower(), "")
    if server.strip() and not node:
        raise ValueError("%s is not an exit node. There are: %s." % (
            server[:60], ", ".join(nodes.values()) or "none"))  # fmt: skip
    now = str((st.get("exits") or {}).get(row["name"]) or "")
    if now == node:
        raise ValueError("%s already goes out through %s." % (row["name"], node or "OpsDesk's own server"))
    to = node or "OpsDesk's own server"
    lines = [
        "%s: internet traffic goes out through %s." % (row["name"], to),
        "Now it goes out through %s." % (now or "OpsDesk's own server"),
    ]
    split = {x["name"] for x in a.c.helper_client.json("net-status").get("split_clients") or []}
    if node and row["name"] in split:
        lines.append("Its VPN settings change: load the new config on the device afterwards.")
    return Change("Send %s through %s" % (row["name"], to), lines + a.yours(row), "links.set_exit",
                  {"device": row["name"], "node": node},
                  "%s now goes out through %s." % (row["name"], to))  # fmt: skip


@_kind("dns_name")
def _dns(a: Asked, name: str, _server: str, value: str, _hours: int) -> Change:
    zone = a.c.helper_client.json("zone-status")
    if not zone.get("enabled"):
        raise ValueError("Internal names are off. They are switched on on the Domains page.")
    domain, host = str(zone.get("zone") or ""), name.strip().lower().rstrip(".")
    full = host if host.endswith("." + domain) else "%s.%s" % (host, domain)
    if not HOST.fullmatch(full):
        raise ValueError("%s is not a name OpsDesk can add." % name[:60])
    try:
        ip = str(ipaddress.ip_address(value.strip()))
    except ValueError:
        ip = str(a.server(value).get("address") or "")
        ipaddress.ip_address(ip)  # OpsDesk's own server and names have none
    for r in [*(zone.get("manual_records") or []), *(zone.get("desired_auto") or [])]:
        if str(r.get("domain") or "").rstrip(".").lower() == full:
            raise ValueError("%s is there already: %s." % (full, r.get("answer")))
    kind = "AAAA" if ":" in ip else "A"
    return Change("Add %s" % full, ["%s points to %s, for devices on the VPN." % (full, ip)],
                  "dns.zone_add_record", {"name": full, "answer": ip, "rtype": kind},
                  "%s now points to %s." % (full, ip))  # fmt: skip


@_kind("allow_site")
def _allow(_a: Asked, name: str, _server: str, _value: str, _hours: int) -> Change:
    site = name.strip().lower().rstrip(".")
    if "." not in site or not HOST.fullmatch(site):
        raise ValueError("%s is not a site's name." % name[:60])
    return Change("Allow %s" % site, ["Ad blocking lets %s through, for every device." % site],
                  "dns.allow_site", {"name": site}, "%s is allowed." % site)  # fmt: skip


@_kind("ad_blocking")
def _blocking(_a: Asked, _name: str, _server: str, value: str, _hours: int) -> Change:
    if ON.get(value.strip().lower()) is None:
        raise ValueError('value has to be "on" or "off".')
    if ON[value.strip().lower()]:
        return Change("Turn ad blocking on", ["Ad blocking goes on again, for every device."],
                      "dns.pause", {"choice": "resume"}, "Ad blocking is on.")  # fmt: skip
    line = "No ad blocking for one hour, for every device. Then it comes back."
    return Change(
        "Pause ad blocking", [line], "dns.pause", {"choice": "60"}, "Ad blocking is off for one hour."
    )


@_kind("device")
def _device(a: Asked, name: str, _server: str, value: str, _hours: int) -> Change:
    row, on = a.device(name), ON.get(value.strip().lower())
    if on is None or on == bool(row.get("enabled")):
        raise ValueError("%s is %s already, or value is not on or off." % (
            row["name"], "on" if row.get("enabled") else "off"))  # fmt: skip
    if not on and a.yours(row):
        raise ValueError("That is the device the owner is using now; switching it off would cut them off.")
    if on:
        line = "%s can use the VPN again." % row["name"]
        return Change("Switch %s on" % row["name"], [line], "clients.enable", {"name": row["name"]}, line)
    lines = ["%s can not use the VPN until you switch it on again." % row["name"]]
    if any(h["name"] == row["name"] for h in a.c.patching.store.hosts() if not h.get("detached")):
        raise ValueError("%s is a server OpsDesk manages over the VPN; it would lose it." % row["name"])
    return Change("Switch %s off" % row["name"], lines, "clients.disable", {"name": row["name"]},
                  "%s is switched off." % row["name"])  # fmt: skip


@_kind("home_network")
def _lan(a: Asked, name: str, _server: str, value: str, _hours: int) -> Change:
    row, on = a.device(name), ON.get(value.strip().lower())
    if on is None:
        raise ValueError('value has to be "on" or "off".')
    net = a.c.helper_client.json("net-status")
    if not net.get("lan_access"):
        raise ValueError("LAN access is off for the whole VPN. It is switched on on the LAN access page.")
    split = {x["name"]: x for x in net.get("split_clients") or []}
    managed = any(h["name"] == row["name"] for h in a.c.patching.store.hosts() if not h.get("detached"))
    if row["name"] not in split and not managed:
        raise ValueError("%s sends everything through the VPN, so it reaches the home network." % row["name"])
    if row["name"] in split and bool(split[row["name"]].get("has_lan")) == on:
        raise ValueError("That is how it is already.")
    words = "can reach" if on else "can no longer reach"
    line = "%s %s your home network through the VPN." % (row["name"], words)
    return Change("%s home network for %s" % ("Allow" if on else "Stop", row["name"]), [line, *a.yours(row)],
                  "clients.set_lan_access", {"name": row["name"], "enabled": on}, line)  # fmt: skip


@_kind("container")
def _container(a: Asked, name: str, server: str, value: str, _hours: int) -> Change:
    host, act = a.server(server), value.strip().lower()
    if act not in ("start", "stop", "restart"):
        raise ValueError("value has to be start, stop or restart.")
    rows = a.c.healing.ask(host, "containers", {}, 30).get("containers") or []
    if not any(r["name"] == name and not r.get("own") for r in rows):
        raise ValueError("No container named %s on %s." % (name[:60], host["name"]))
    line = {
        "start": "%s on %s starts.",
        "stop": "%s on %s stops, and stays stopped until you start it.",
        "restart": "%s on %s restarts. It is away for a moment.",
    }[act] % (name, host["name"])
    return Change("%s %s" % (act.capitalize(), name), [line], "docker.act",
                  {"host_id": host["id"], "name": name, "act": act}, "Done: %s" % line)  # fmt: skip


@_kind("watch")
def _watch(a: Asked, name: str, _server: str, value: str, _hours: int) -> Change:
    target, called = value.strip(), " ".join(name.split())[:60]
    form = {"kind": "web" if "://" in target else "ping", "address": target, "name": called}
    parse_form(form)  # ValueError when it can not be checked
    if any(r["name"].lower() == called.lower() for r in a.c.service_checks.store.list_checks()):
        raise ValueError("There is a check named %s already." % called)
    line = "OpsDesk checks %s every minute and tells you when it stops answering." % target
    return Change("Watch %s" % (called or target), [line], "services.save", form, "Watched now: %s" % target)


@_kind("pause_check")
def _pause(a: Asked, name: str, _server: str, value: str, _hours: int) -> Change:
    on, want = ON.get(value.strip().lower()), name.strip().lower()
    row = next((r for r in a.c.service_checks.store.list_checks() if r["name"].lower() == want), None)
    if on is None or not row:
        raise ValueError("Name one of the uptime checks, and on or off.")
    line = "OpsDesk checks %s again." if on else "OpsDesk does not check %s, and sends no alerts about it."
    return Change("%s checking %s" % ("Go on" if on else "Stop", row["name"]), [line % row["name"]],
                  "services.pause", {"service_id": row["id"], "paused": not on},
                  line % row["name"])  # fmt: skip


@_kind("hold_off_updates")
def _freeze(a: Asked, _name: str, _server: str, _value: str, hours: int) -> Change:
    if not 1 <= hours <= 720:
        raise ValueError("hours has to be 1 to 720.")
    now = int(a.c.clock.time())
    start, end = (time.strftime("%Y-%m-%d", time.localtime(t)) for t in (now, now + hours * 3600))
    line = "No automatic updates or restarts on any server from %s to the end of %s." % (start, end)
    return Change("No updates until %s" % end, [line, "You can still update by hand."], "patching.freeze_add",
                  {"start": start, "end": end, "reason": "Asked for in Ask OpsDesk"}, line)  # fmt: skip


def offer(
    a: Asked, kind: str, name: str = "", server: str = "", value: str = "", hours: int = 0
) -> dict[str, Any]:
    """A button for this change, or ValueError with what is wrong (the model reads it)."""
    if kind not in KINDS:
        raise ValueError("Choose one of: %s." % ", ".join(sorted(KINDS)))
    ch = KINDS[kind](a, name, server, value, hours)
    return {"label": ch.label, "ask": ch.lines[0], "lines": ch.lines, "change": kind, "op": ch.op,
            "input": ch.input, "said": ch.done, "at": int(a.c.clock.time())}  # fmt: skip


def run(ctx: OpContext, fix: dict[str, Any]) -> str:
    """Do what the owner confirmed, by the operation that belongs to it."""
    if int(ctx.container.clock.time()) - int(fix.get("at") or 0) > GOOD_FOR:
        raise CoreError("action_failed", "That was offered over an hour ago. Ask again.", status=409)
    execute(fix["op"], ctx, get(fix["op"]).input_type(**fix["input"]))
    return str(fix["said"])
