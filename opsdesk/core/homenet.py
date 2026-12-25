"""The home map (Flask-free): everything on the home network and the VPN in one record, and what can be done
there: say a device is yours, wake one, look again, or look at another network behind a managed server."""

import logging
from dataclasses import dataclass
from typing import Any

from opsdesk.container import Container
from opsdesk.core import alert_page, jobs
from opsdesk.core.context import OpContext
from opsdesk.core.devices import build_devices
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.services.homenet import LEARN_SECS, TYPES, HomeError, guess_type, private_mac, title

log = logging.getLogger(__name__)
LOOK = "home-look"


def _endpoint_ip(d: dict[str, Any]) -> str:
    vpn = d.get("vpn") or {}
    return str(vpn.get("endpoint") or "").rpartition(":")[0].strip("[]") if vpn.get("online") else ""


def _node(
    c: Container, net: dict[str, Any], d: dict[str, Any], ours: dict[str, Any], devices: list[dict[str, Any]]
) -> dict[str, Any]:
    """One thing on the home network, with what OpsDesk knows about it from elsewhere."""
    own = ours.get(d["mac"]) or {}
    dev = next((x for x in devices if own.get("host_id") and x["host_id"] == own["host_id"]), None)
    # A phone on the VPN while at home connects from its own home address.
    dev = dev or next((x for x in devices if d["ip"] and _endpoint_ip(x) == d["ip"]), None)
    name = d["label"] or str((dev or {}).get("name") or own.get("name") or "") or title(d)
    role = "router" if d["ip"] == net["gateway"] else "opsdesk" if own.get("host_id") == "local" else ""
    kind = d["type"] or ("router" if role == "router" else "")
    kind = kind or ("server" if own else str((dev or {}).get("type") or "").replace("other", ""))
    vpn = (dev or {}).get("vpn")
    return {
        "id": d["id"],
        "name": name,
        "named": bool(d["label"] or dev or own or d["name"]),
        "label": d["label"],
        "own_name": d["name"],
        "type": kind or guess_type(d["name"], d["vendor"], d["mac"]),
        "role": role or ("server" if (dev or {}).get("managed") else "guest" if own else ""),
        "guest_of": str(own.get("guest_of") or ""),
        "ip": d["ip"],
        "mac": d["mac"],
        "vendor": d["vendor"],
        "private": private_mac(d["mac"]),
        "known": d["known"] or bool(own),
        "online": c.home.online(net, d),
        "first_seen": d["first_seen"],
        "last_seen": d["last_seen"],
        "device": str((dev or {}).get("id") or ""),
        "vpn": "" if not vpn else "on" if vpn["online"] else "off",
        "can_wake": not own.get("guest_of") and c.home.can_wake(d),
    }


def build_map(c: Container) -> dict[str, Any]:
    devices, ours = build_devices(c), c.home.ours()
    names = {h["id"]: h["name"] for h in c.home._hosts()}
    nets, placed = [], set()
    for net in c.home.store.nets():
        if not net["hosts"]:
            continue
        rows = c.home.store.devices(net["id"])
        if not net["enabled"]:  # what is known without looking: the servers that said they are there
            rows = [{"id": net["id"] + "|" + v["mac"], "net": net["id"], "mac": v["mac"], "ip": v["ip"],
                     "name": "", "label": "", "type": "", "vendor": "", "known": True, "first_seen": 0,
                     "last_seen": net["looked"]} for v in net["hosts"].values() if v["mac"]]  # fmt: skip
        nodes = [_node(c, net, d, ours, devices) for d in rows]
        placed |= {n["device"] for n in nodes if n["device"]}
        state = {d["id"]: d["state"]["tone"] for d in devices}
        for n in nodes:
            if not net["enabled"]:
                n["online"] = state.get(n["device"]) in ("ok", "warn", "bad")
        first = {"router": 0, "opsdesk": 1, "server": 2, "guest": 3}
        nodes.sort(key=lambda n: (n["known"], first.get(n["role"], 4), not n["online"], n["name"].lower()))
        ends = net["started"] + LEARN_SECS if net["started"] else 0
        nets.append(
            {
                "id": net["id"],
                "cidr": net["cidr"],
                "gateway": net["gateway"],
                "enabled": net["enabled"],
                "own": "local" in net["hosts"],
                "via": [names[h] for h in net["hosts"] if h in names],
                "looker": names.get(net["looker"], ""),
                "looked": net["looked"],
                "error": net["error"],
                "learning_until": ends if ends > int(c.clock.time()) else 0,
                "nodes": nodes,
            }
        )
    nets.sort(key=lambda n: (not n["own"], not n["enabled"], n["cidr"]))
    away = [
        {
            "id": d["id"],
            "name": d["name"],
            "type": d["type"],
            "server": d["managed"],
            "here": d["this_server"],
            "state": d["state"],
            "online": bool(d["vpn"]["online"]) if d["vpn"] else d["state"]["tone"] in ("ok", "warn", "bad"),
            "last_seen": int((d["vpn"] or {}).get("handshake") or 0),
            "address": d["address"] or str((d["vpn"] or {}).get("ip") or ""),
        }
        for d in devices
        if d["id"] not in placed
    ]
    away.sort(key=lambda d: (not d["here"], not d["online"], not d["server"], d["name"].lower()))
    return {"nets": nets, "away": away, "looking": LOOK in jobs.running()}


@dataclass(frozen=True)
class MapInput:
    pass


@dataclass(frozen=True)
class MapResult:
    nets: list[dict[str, Any]]
    away: list[dict[str, Any]]
    looking: bool


@operation(
    "home.map",
    mode="read",
    summary="Everything on the home network and the VPN, and how it is connected.",
    input_type=MapInput,
    output_type=MapResult,
)
def home_map(ctx: OpContext, _inp: MapInput) -> MapResult:
    return MapResult(**build_map(ctx.container))


@dataclass(frozen=True)
class HomeDone:
    message: str


@operation(
    "home.look",
    mode="write",
    summary="Look at the home network now, as a job.",
    input_type=MapInput,
    output_type=HomeDone,
    errors=("busy",),
)
def look(ctx: OpContext, _inp: MapInput) -> HomeDone:
    def work(c: Any) -> str:
        jobs.tell(LOOK, "Asking every address who is there")
        seen = sum(c.home.run(now_too=True).values())
        return "%d device%s answered" % (seen, "" if seen == 1 else "s")

    jobs.start(ctx.container, LOOK, "Looking at your home network", work)
    return HomeDone(message="Looking.")


@dataclass(frozen=True)
class DeviceInput:
    id: str


def _device(c: Container, dev_id: str) -> dict[str, Any]:
    d = c.home.store.device(dev_id)
    if d is None:
        raise CoreError("not_found", "That device is no longer on the map.", status=404)
    return dict(d)


def know(c: Container, d: dict[str, Any], **changes: Any) -> None:
    """It is yours: no more alerts about it, and the one that is open ends."""
    c.home.store.save_device({**d, **changes, "known": True})
    alert_page.forget(c, "lan_unknown:" + d["mac"].replace(":", "-"))


@dataclass(frozen=True)
class SaveDeviceInput:
    id: str
    label: str = ""
    type: str = ""


@operation(
    "home.save_device",
    mode="write",
    summary="Say that a device on the home network is yours, and what it is called and is.",
    input_type=SaveDeviceInput,
    output_type=HomeDone,
    errors=("not_found", "invalid_input"),
)
def save_device(ctx: OpContext, inp: SaveDeviceInput) -> HomeDone:
    d, label = _device(ctx.container, inp.id), " ".join(inp.label.split())
    if len(label) > 40 or not label.isprintable():
        raise CoreError("invalid_input", "A name has at most 40 characters.", status=400)
    if inp.type and inp.type not in TYPES:
        raise CoreError("invalid_input", "Choose what it is from the list.", status=400)
    know(ctx.container, d, label=label, type=inp.type)
    ctx.log_action("home_device", device=label or title(d), mac=d["mac"])
    return HomeDone(message="Saved.")


@operation(
    "home.forget_device",
    mode="write",
    summary="Take a device off the map; if it comes back it counts as new.",
    input_type=DeviceInput,
    output_type=HomeDone,
    errors=("not_found",),
)
def forget_device(ctx: OpContext, inp: DeviceInput) -> HomeDone:
    d = _device(ctx.container, inp.id)
    ctx.container.home.store.forget_device(d)
    alert_page.forget(ctx.container, "lan_unknown:" + d["mac"].replace(":", "-"))
    ctx.log_action("home_forget", device=title(d), mac=d["mac"])
    return HomeDone(message="Forgotten. If it comes back, you hear about it.")


@operation(
    "home.wake",
    mode="write",
    summary="Send the signal that wakes a sleeping computer, and wait for it as a job.",
    input_type=DeviceInput,
    output_type=HomeDone,
    errors=("not_found", "not_supported", "busy"),
)
def wake(ctx: OpContext, inp: DeviceInput) -> HomeDone:
    d = _device(ctx.container, inp.id)
    if not ctx.container.home.can_wake(d):
        raise CoreError("not_supported", "No server on its network can send it the signal.", status=409)
    kind = "wake:" + d["id"]

    def work(c: Any) -> str:
        try:
            return str(c.home.wake(d, say=lambda text: jobs.tell(kind, text)))
        except HomeError as e:
            raise RuntimeError(str(e)) from e

    jobs.start(ctx.container, kind, "Waking %s" % title(d), work)
    ctx.log_action("home_wake", device=title(d), mac=d["mac"])
    return HomeDone(message="Signal sent.")


@dataclass(frozen=True)
class SetNetInput:
    id: str
    enabled: bool


@operation(
    "home.set_net",
    mode="write",
    summary="Look at a home network every two minutes, or stop.",
    input_type=SetNetInput,
    output_type=HomeDone,
    errors=("not_found", "busy"),
)
def set_net(ctx: OpContext, inp: SetNetInput) -> HomeDone:
    c = ctx.container
    net = c.home.store.net(inp.id)
    if net is None:
        raise CoreError("not_found", "That network is no longer there.", status=404)
    # Off for a while, things come and go unseen: learn again what is yours.
    c.home.store.save_net(
        {**net, "enabled": inp.enabled, "error": "", **({"started": 0} if inp.enabled else {})}
    )
    ctx.log_action("home_net", network=net["cidr"], on=inp.enabled)
    if inp.enabled:
        return look(ctx, MapInput())
    for d in c.home.store.devices(net["id"]):
        alert_page.forget(c, "lan_unknown:" + d["mac"].replace(":", "-"))
    return HomeDone(message="OpsDesk no longer looks at %s." % net["cidr"])
