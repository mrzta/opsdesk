"""Where devices connect from: group a client's public endpoint by its address and give
the group a friendly label. Shared by the Clients list, the client sheet and the Network
page's "Where devices connect from" panel. No network lookups: everything is derived from
the endpoint address itself."""

import ipaddress
from collections import Counter
from collections.abc import Iterable

LABELS = ("Home", "Office")


def endpoint_host(endpoint):
    """The address part of a WireGuard endpoint ("[v6]:port", "v4:port" or a bare host)."""
    endpoint = (endpoint or "").strip()
    if not endpoint:
        return ""
    if endpoint.startswith("["):
        return endpoint[1:].split("]", 1)[0].lower()
    if endpoint.count(":") == 1:
        return endpoint.rsplit(":", 1)[0].lower()
    return endpoint.strip("[]").lower()


_LOCAL_V4 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
)


def _is_local(host):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return bool(ip.version == 4 and any(ip in net for net in _LOCAL_V4))


def _is_v6(host):
    try:
        return ipaddress.ip_address(host).version == 6
    except ValueError:
        return False


def _sort_key(host):
    try:
        return (0, int(ipaddress.ip_address(host)), "")
    except ValueError:
        return (1, 0, host)


def labels_for_hosts(hosts: Iterable[str]) -> dict[str, str]:
    """Friendly labels for every distinct endpoint host. Same input, same labels."""
    counts = Counter(h for h in hosts if h)
    out: dict[str, str] = {}
    public: list[str] = []
    for host in counts:
        if _is_v6(host):
            out[host] = "Mobile network"
        elif _is_local(host):
            out[host] = "Local network"
        else:
            public.append(host)
    public.sort(key=lambda h: (-counts[h], _sort_key(h)))
    for i, host in enumerate(public):
        out[host] = LABELS[i] if i < len(LABELS) else "Network %d" % (i + 1)
    return out


def label_for_endpoint(endpoint, endpoints: Iterable[str] = ()) -> str:
    """The friendly label for one endpoint; pass the other endpoints so the labels agree."""
    hosts = [endpoint_host(e) for e in endpoints]
    host = endpoint_host(endpoint)
    if not host:
        return ""
    if host not in hosts:
        hosts.append(host)
    return labels_for_hosts(hosts).get(host, "")
