"""Where devices connect from: group a client's public endpoint by its address and give
the group a friendly label. Shared by the Clients list, the client sheet and the Network
page's "Where devices connect from" panel. No network lookups: everything is derived from
the endpoint address itself."""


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
