"""Where machines outside the network reach OpsDesk: its public address and the VPN's.

OpsDesk only records these and writes them into join commands and VPN profiles. It opens no port and
runs no proxy: the user's router or own proxy sends whatever public port they like to OpsDesk's."""

import ipaddress
import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_HOST = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$"
)


def _host_port(text: str, what: str) -> tuple[str, int | None]:
    try:
        parts = urlsplit(text if "//" in text else "//" + text)
        host, port = parts.hostname or "", parts.port
    except ValueError:
        raise ValueError("%s is not a valid address" % what) from None
    if parts.path not in ("", "/") or parts.query or parts.username or not host:
        raise ValueError("%s: only a name or IP address, with a port if it needs one" % what)
    if ":" in host:
        ipaddress.IPv6Address(host)
        host = "[%s]" % host
    elif not _HOST.match(host):
        raise ValueError("%s is not a valid address" % what)
    if port == 0:
        raise ValueError("%s: port 0 is not possible" % what)
    return host, port


def clean(url: str, vpn: str, own_proxy: bool, default_vpn_port: int) -> dict[str, Any]:
    """The settings, checked. ValueError messages are safe to show."""
    url, vpn = url.strip(), vpn.strip()
    if url.startswith("http://"):
        raise ValueError("The public address must use https")
    host, port = _host_port(url, "The public address")
    vhost, vport = _host_port(vpn or host, "The VPN address")
    return {
        "url": "https://%s%s" % (host, "" if port in (None, 443) else ":%d" % port),
        "vpn": "%s:%d" % (vhost, vport or default_vpn_port),
        "own_proxy": bool(own_proxy),
    }


class PublicAddress:
    def __init__(self, path: str):
        self.path = path

    def load(self) -> dict[str, Any]:
        try:
            data = json.loads(Path(self.path).read_text())
            return data if isinstance(data, dict) else {}
        except OSError, ValueError:
            return {}

    def save(self, data: dict[str, Any]) -> None:
        tmp = Path(self.path + ".tmp")
        tmp.write_text(json.dumps(data))
        os.replace(tmp, self.path)
