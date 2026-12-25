"""Sites put online: the saved list and the rules for names, ports and domains.

Nothing here talks to the network. The list lives in `online.json` in the state folder (mode 0600,
written atomically). It holds no secrets: names, places and the ids of the DNS records OpsDesk made."""

import contextlib
import copy
import ipaddress
import json
import logging
import os
import re
import secrets
from typing import Any

from opsdesk.jsonstate import SharedLock, read_json

log = logging.getLogger(__name__)

NAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$")
# Ports that are never put online: remote login, DNS, Docker's API, databases and the Proxmox page.
REFUSED_PORTS = frozenset({22, 53, 2375, 2376, 3306, 5432, 6379, 8006})
DEFAULT_PORT = 45000
COMMENT = "OpsDesk online"


def clean_name(text: str) -> str:
    """One DNS label, or ''."""
    name = str(text or "").strip().lower()
    return name if NAME.match(name) else ""


def suggest_name(app: str) -> str:
    """A container name as a site name: letters, digits and hyphens, at most 40."""
    name = re.sub(r"[^a-z0-9]+", "-", str(app or "").lower()).strip("-")[:40].strip("-")
    return name if NAME.match(name) else ""


def private_address(text: str) -> str:
    """An IPv4 address on a private network or a VPN, or ''. Never this machine itself by loopback."""
    try:
        ip = ipaddress.IPv4Address(str(text or "").strip())
    except ValueError:
        return ""
    ours = ip.is_private or ip in ipaddress.IPv4Network("100.64.0.0/10")
    return str(ip) if ours and not (ip.is_loopback or ip.is_link_local or ip.is_unspecified) else ""


def longest_zone(full: str, zones: list[str]) -> str:
    """The longest of these Cloudflare domains that ends the name: int.example.org lives in example.org."""
    full = full.lower().rstrip(".")
    found = [z for z in zones if full.endswith("." + z)]
    return max(found, key=len) if found else ""


def server_address(subnet: str) -> str:
    """This server's own address in the VPN: the first one in its subnet."""
    try:
        return str(next(ipaddress.ip_network(subnet, strict=False).hosts()))
    except ValueError, StopIteration:
        return ""


def record_kind(public_host: str) -> str:
    """The DNS record that points a name at the server's public name or address."""
    try:
        return "A" if ipaddress.ip_address(public_host).version == 4 else "AAAA"
    except ValueError:
        return "CNAME"


class OnlineStore:
    def __init__(self, path: str):
        self.path = path
        self.lock = SharedLock(path + ".lock")

    def load(self) -> dict[str, Any]:
        data = read_json(self.path, {}, log, "sites online settings")
        data = data if isinstance(data, dict) else {}
        sites = [s for s in data.get("sites") or [] if isinstance(s, dict) and s.get("id")]
        return {"enabled": bool(data.get("enabled")), "sites": sites}

    def put(self, data: dict[str, Any]) -> None:
        text = json.dumps({"enabled": bool(data["enabled"]), "sites": data["sites"]}, indent=1)
        tmp = "%s.%s.tmp" % (self.path, secrets.token_hex(4))
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def copy(self) -> dict[str, Any]:
        return copy.deepcopy(self.load())

    @staticmethod
    def new_id() -> str:
        return "site-" + secrets.token_hex(4)
