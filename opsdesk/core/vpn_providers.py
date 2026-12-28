"""A public VPN provider as an exit node: Private Internet Access with your own account, or any other
one with the WireGuard file it gives you (Flask-free).

The server connects to the provider; devices choose it like any other exit node. The account is saved
encrypted, never returned and never logged. A connection that stops answering is made again here."""

import base64
import contextlib
import ipaddress
import json
import logging
import os
import re
import socket
import tempfile
import threading
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from opsdesk import secretbox
from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError
from opsdesk.jsonstate import read_json
from opsdesk.services import pia

log = logging.getLogger(__name__)

RENEW_AFTER = 120  # seconds without an answer before the connection is made again
RENEW_WAIT = 300  # between two tries
REFUSED_WAIT = 6 * 3600  # after the provider refused the account: more tries could lock it
FILE_MAX = 8192
KEY_RE = re.compile(r"[A-Za-z0-9+/]{43}=")
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
_lock = threading.Lock()
DEMO_PLACES = [
    {"id": "uk", "name": "UK London", "country": "GB", "servers": []},
    {"id": "uk_manchester", "name": "UK Manchester", "country": "GB", "servers": []},
    {"id": "nl_amsterdam", "name": "Netherlands", "country": "NL", "servers": []},
    {"id": "us_new_york_city", "name": "US New York", "country": "US", "servers": []},
]


def _path(c: Container) -> str:
    return c.config.path("vpn-providers.json")


def _load(c: Container) -> dict[str, Any]:
    data = read_json(_path(c), {}, log, "public VPN providers", dict)
    data.setdefault("links", {})
    return data


def _save(c: Container, data: dict[str, Any]) -> None:
    path = _path(c)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".providers-")
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), 0o600)
            json.dump(data, f, indent=1)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _account(c: Container, data: dict[str, Any]) -> tuple[str, str]:
    saved = data.get("pia") or {}
    password = secretbox.unseal_or_blank(saved.get("password") or "", "vpn.pia.password", c.config.state)
    return str(saved.get("username") or ""), str(password or "")


def new_key() -> tuple[str, str]:
    """(private, public) WireGuard key."""
    key, enc, raw = X25519PrivateKey.generate(), serialization.Encoding.Raw, serialization.PublicFormat.Raw
    private = key.private_bytes(enc, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    return tuple(base64.b64encode(b).decode() for b in (private, key.public_key().public_bytes(enc, raw)))  # type: ignore[return-value]


def _ipv4(text: str) -> str:
    try:
        return str(ipaddress.IPv4Address(text.strip().split("/")[0]))
    except ValueError:
        return ""


def _lookup(host: str) -> str:
    if _ipv4(host):
        return host
    try:
        return str(socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0])
    except (OSError, UnicodeError) as e:
        raise CoreError("bad_file", "The provider's server %s was not found." % host[:80], status=400) from e


def read_file(text: str) -> dict[str, str]:
    """What the link needs from a provider's WireGuard file. Only the values below are read; anything else
    in it, such as commands to run, is never used."""

    def bad(why: str) -> CoreError:
        return CoreError("bad_file", "This is not a WireGuard file OpsDesk can use: %s." % why, status=400)

    if len(text) > FILE_MAX:
        raise bad("it is too long")
    got: dict[tuple[str, str], str] = {}
    part, peers = "", 0
    for raw in text.splitlines():
        line = raw.split("#")[0].strip()
        if line.startswith("["):
            part = line.strip("[]").strip().lower()
            peers += part == "peer"
        elif "=" in line:
            key, _, value = line.partition("=")
            at = (part, key.strip().lower())
            got[at] = ", ".join(x for x in (got.get(at), value.strip()) if x)
    if peers != 1:
        raise bad("it must name exactly one server")
    key, pub = got.get(("interface", "privatekey"), ""), got.get(("peer", "publickey"), "")
    psk = got.get(("peer", "presharedkey"), "")
    if not all(KEY_RE.fullmatch(k) for k in (key, pub, *([psk] if psk else []))):
        raise bad("a key is missing or damaged")
    if "0.0.0.0/0" not in got.get(("peer", "allowedips"), "").replace(" ", "").split(","):
        raise bad("it does not carry all internet traffic")
    address = next(filter(None, map(_ipv4, got.get(("interface", "address"), "").split(","))), "")
    host, _, port = got.get(("peer", "endpoint"), "").rpartition(":")
    if not address:
        raise bad("it has no IPv4 address")
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host) or not port.isdigit():
        raise bad("the server's address is missing")
    ask = next(filter(None, map(_ipv4, got.get(("interface", "dns"), "").split(","))), "1.1.1.1")
    return {"key": key, "psk": psk, "pub": pub, "address": address, "ask": ask, "host": host, "port": port}


def _set(c: Container, name: str, link: dict[str, str]) -> None:
    """Hand the link to the helper; its keys go on stdin, never on a command line."""
    c.helper_client.json("provider-set", name, input=json.dumps(link).encode())


def _pia_link(c: Container, user: str, password: str, place: str) -> dict[str, str]:
    private, public = new_key()
    if c.config.backend == "fake":
        name = next((p["name"] for p in DEMO_PLACES if p["id"] == place), place)
        got = {"pub": public, "endpoint": "203.0.113.9:1337", "address": "10.20.30.40", "ask": "10.0.0.243"}
        return {**got, "place": str(name), "key": private, "provider": "pia"}
    return {**pia.connect(user, password, place, public), "key": private, "provider": "pia"}


@dataclass(frozen=True)
class PlacesInput:
    pass


@dataclass(frozen=True)
class PlacesResult:
    places: list[dict[str, str]]  # id, name, country
    account: bool  # an account is saved already: no need to type it again


@operation(
    "links.provider_places",
    mode="read",
    summary="The places Private Internet Access offers, and whether an account is saved.",
    input_type=PlacesInput,
    output_type=PlacesResult,
    errors=("provider_failed",),
)
def provider_places(ctx: OpContext, _inp: PlacesInput) -> PlacesResult:
    c = ctx.container
    try:
        found = DEMO_PLACES if c.config.backend == "fake" else pia.places()
    except pia.PiaError as e:
        raise CoreError("provider_failed", str(e), status=502) from e
    places = [{k: str(p[k]) for k in ("id", "name", "country")} for p in found]
    return PlacesResult(places, all(_account(c, _load(c))))


@dataclass(frozen=True)
class ProviderAddInput:
    kind: str  # pia or file
    place: str = ""  # pia
    username: str = ""  # pia; empty: the saved account
    password: str = field(default="", metadata={"secret": True})
    name: str = ""  # file: what to call it
    file: str = field(default="", metadata={"secret": True})  # the WireGuard file; it holds a private key


@dataclass(frozen=True)
class ProviderResult:
    name: str


def _free_name(wanted: str, taken: set[str]) -> str:
    base = re.sub(r"[^A-Za-z0-9]+", "-", wanted).strip("-")[:26] or "VPN"
    lower = {t.lower() for t in taken}
    return next(n for n in (base, *("%s-%d" % (base, i) for i in range(2, 99))) if n.lower() not in lower)


@operation(
    "links.provider_add",
    mode="write",
    summary="Add a public VPN provider as an exit node, with an account or with its WireGuard file.",
    input_type=ProviderAddInput,
    output_type=ProviderResult,
    errors=("bad_file", "invalid_input", "provider_failed", "helper_failed"),
)
def provider_add(ctx: OpContext, inp: ProviderAddInput) -> ProviderResult:
    c = ctx.container
    with _lock:
        data = _load(c)
        try:
            taken = {str(x["name"]) for x in c.status.snapshot().get("clients") or []}
            taken |= {str(n["name"]) for n in c.helper_client.json("links-status")["nodes"]}
            if inp.kind == "pia":
                user, password = inp.username.strip(), inp.password
                if not (user or password):
                    user, password = _account(c, data)
                if not (user and password and inp.place):
                    raise CoreError(
                        "invalid_input", "Type your username and password, and choose a place.", status=400
                    )
                link = _pia_link(c, user, password, inp.place)
                name = _free_name("PIA " + link["place"], taken)
                sealed = secretbox.seal(password, "vpn.pia.password", c.config.state)
                data["pia"] = {"username": user, "password": sealed}
                data["links"][name] = {"kind": "pia", "place": inp.place}
            elif inp.kind == "file":
                got = read_file(inp.file)
                name = inp.name.strip()
                if not NAME_RE.fullmatch(name):
                    raise CoreError(
                        "invalid_input", "Give it a name with letters, numbers and dashes.", status=400
                    )
                if name.lower() in {t.lower() for t in taken}:
                    raise CoreError("invalid_input", "Something already has that name.", status=400)
                host, port = got.pop("host"), got.pop("port")
                link = {**got, "endpoint": "%s:%s" % (_lookup(host), port), "provider": "file", "place": host}
                again = {k: v for k, v in link.items() if k not in ("key", "psk", "endpoint")}
                data["links"][name] = {"kind": "file", "host": host, "port": port, "link": again}
            else:
                raise CoreError("invalid_input", "Choose a provider or a file.", status=400)
            _set(c, name, link)
        except pia.PiaError as e:
            ctx.log_action("vpn_provider", inp.place, result="error: %s" % e, what="add")
            raise CoreError("provider_failed", str(e), status=400 if e.refused else 502) from e
        except (HelperError, ValueError) as e:
            ctx.log_action("vpn_provider", inp.name or inp.place, result="error: %s" % e, what="add")
            raise CoreError("helper_failed", str(e), status=400) from e
        _save(c, data)
    ctx.drop_state("net")
    ctx.log_action("vpn_provider", name, result="ok", what="add")
    return ProviderResult(name)


@dataclass(frozen=True)
class ProviderRemoveInput:
    name: str


@operation(
    "links.provider_remove",
    mode="write",
    summary="Remove an exit node; its devices go out through this server again.",
    input_type=ProviderRemoveInput,
    output_type=ProviderResult,
    errors=("helper_failed",),
)
def provider_remove(ctx: OpContext, inp: ProviderRemoveInput) -> ProviderResult:
    c = ctx.container
    with _lock:
        try:
            nodes = c.helper_client.json("links-status")["nodes"]
            if any(n["name"] == inp.name and not n.get("provider") for n in nodes):  # linked before 4.0
                c.helper_client.json("link-set", inp.name, json.dumps({"exit": False, "lans": []}))
            else:
                c.helper_client.json("provider-remove", inp.name)
        except (HelperError, ValueError) as e:
            ctx.log_action("vpn_provider", inp.name, result="error: %s" % e, what="remove")
            raise CoreError("helper_failed", str(e), status=400) from e
        data = _load(c)
        data["links"].pop(inp.name, None)
        if not any(x.get("kind") == "pia" for x in data["links"].values()):
            data.pop("pia", None)  # the last one gone: the account is not kept
        _save(c, data)
    ctx.drop_state("net")
    ctx.log_action("vpn_provider", inp.name, result="ok", what="remove")
    return ProviderResult(inp.name)


def notes(c: Container) -> dict[str, str]:
    """{exit: why it could not be connected again}, for the exit node list."""
    return {n: str(x["problem"]) for n, x in _load(c)["links"].items() if x.get("problem")}


def direct_nodes(c: Container) -> list[str]:
    """Exit nodes a device can connect to by itself, so that its traffic never passes this server. A
    provider's file holds one key for one connection, so only an account can do that."""
    return [n for n, x in _load(c)["links"].items() if x.get("kind") == "pia"]


def direct_exits(c: Container) -> dict[str, str]:
    """{device: the exit node it connects to by itself}."""
    data = _load(c)
    return {d: n for d, n in (data.get("direct") or {}).items() if n in data["links"]}


def set_direct(c: Container, device: str, node: str) -> None:
    with _lock:
        data = _load(c)
        before = dict(data.get("direct") or {})
        now = {d: n for d, n in before.items() if d != device and n in data["links"]}
        if node:
            now[device] = node
        if now != before:
            data["direct"] = now
            _save(c, data)


def connect_directly(c: Container, name: str, public_key: str) -> dict[str, str]:
    """Make a device's own key known at the exit node: what the device needs to connect there itself. Its
    private key never comes here, and the account never goes to the device."""
    try:
        good = len(base64.b64decode(public_key, validate=True)) == 32 and KEY_RE.fullmatch(public_key)
    except ValueError:
        good = None
    if not good:
        raise CoreError("invalid_input", "The device's key is not valid.", status=400)
    data = _load(c)
    place = str((data["links"].get(name) or {}).get("place") or "")
    if c.config.backend == "fake":
        return {
            "pub": public_key,
            "endpoint": "203.0.113.9:1337",
            "address": "10.20.30.41",
            "ask": "10.0.0.243",
        }
    user, password = _account(c, data)
    if not (user and password):
        raise CoreError(
            "provider_failed", "The account for this exit node is not saved on the server.", status=502
        )
    try:
        return pia.connect(user, password, place, public_key)
    except pia.PiaError as e:
        raise CoreError("provider_failed", str(e), status=502) from e


def renew_lost(c: Container, now: float) -> list[str]:
    """Each minute: connect again to a provider that stopped answering. A provider forgets a key after a
    while, and servers come and go; a new key at another server of the same place solves both."""
    if not _load(c)["links"]:
        return []
    lost = {
        str(n["name"])
        for n in c.helper_client.json("links-status")["nodes"]
        if n.get("provider") and int(n.get("lost") or 0) >= RENEW_AFTER
    }
    done = []
    with _lock:
        data = _load(c)
        before = json.dumps(data, sort_keys=True)
        for name, saved in data["links"].items():
            if name not in lost:
                saved.pop("problem", None)
                saved.pop("next", None)
                continue
            if now < float(saved.get("next") or 0):
                continue
            saved["next"], error = now + RENEW_WAIT, ""
            try:
                if saved["kind"] == "pia":
                    user, password = _account(c, data)
                    if not (user and password):
                        raise pia.PiaError("The account is not saved here. Remove it and add it again.", True)
                    _set(c, name, _pia_link(c, user, password, str(saved["place"])))
                else:
                    endpoint = "%s:%s" % (_lookup(str(saved["host"])), saved["port"])
                    _set(c, name, {**saved["link"], "endpoint": endpoint})
                done.append(name)
            except pia.PiaError as e:
                error = str(e)
                if e.refused:
                    saved["next"] = now + REFUSED_WAIT
            except (CoreError, HelperError, ValueError, KeyError) as e:
                error = "It could not be connected again: %s" % e
            if error:
                saved["problem"] = error
                log.warning("public VPN %s: %s", name, error)
            else:
                saved.pop("problem", None)
                log.info("public VPN %s stopped answering: connected again", name)
        if json.dumps(data, sort_keys=True) != before:
            _save(c, data)
    return done
