"""One canonical address for the app.

Visiting by bare IP is fragile (a remote LAN may also use that subnet, and the
WireGuard kill switch then swallows the route), so when the server has a certificate
for the internal DNS zone and its zone name resolves, bare-IP visits get a 308 to
`https://<server>.<zone>:<port>`. Pure functions; the resolver and the certificate
facts are handed in by the web layer."""

import ipaddress
import logging
import re
import socket
import urllib.parse

from opsdesk.logging_setup import degraded

log = logging.getLogger(__name__)

_LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


def is_ip_host(host):
    text = (host or "").strip().strip("[]")
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _host_of(host_header):
    text = (host_header or "").strip()
    if text.startswith("["):
        end = text.find("]")
        return text[1:end] if end > 0 else text
    return text.split(":", 1)[0]


def normalize_canonical(url):
    """The canonical URL with no trailing slash, or "" when it is not a plain
    scheme://host[:port] URL with a named (non-IP) host."""
    text = (url or "").strip().rstrip("/")
    if not text:
        return ""
    try:
        p = urllib.parse.urlparse(text)
        port = p.port
    except ValueError:
        return ""
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        return ""
    if p.path not in ("", "/") or p.query or p.fragment:
        return ""
    if is_ip_host(p.hostname):
        return ""
    host = p.hostname.lower()
    if ":" in host:
        host = "[%s]" % host
    return "%s://%s%s" % (p.scheme, host, ":%d" % port if port else "")


def canonical_host(url):
    try:
        return (urllib.parse.urlparse(url or "").hostname or "").lower()
    except ValueError:
        return ""


def redirect_target(host_header, path, query, canonical):
    """308 target for a bare-IP visit, or None: no canonical address, the health
    endpoint, a named host already, or the canonical host itself (never a loop)."""
    canonical = normalize_canonical(canonical)
    if not canonical or path == "/api/health":
        return None
    req_host = _host_of(host_header)
    if not is_ip_host(req_host):
        return None
    if req_host.lower() == canonical_host(canonical):
        return None
    suffix = ("?" + query) if query else ""
    return canonical + (path or "/") + suffix


def _system_resolver(host):
    try:
        return socket.gethostbyname(host)
    except OSError as e:
        degraded(log, "resolving %s" % host, e)
        return ""


def cert_covers_zone(cert, server_name, now, zone=""):
    """True when the installed certificate is present, unexpired, and names the zone
    (a wildcard for it, or this server's name in it) in its SANs or subject."""
    cert = cert or {}
    if not cert.get("present"):
        return False
    expiry = cert.get("not_after_epoch")
    if expiry is not None and int(expiry) <= int(now):
        return False
    text = " ".join(str(cert.get(k) or "") for k in ("sans", "subject", "subjectAltName")).lower()
    if not text:
        return False
    names = re.findall(r"(?:dns:)?([a-z0-9_*.\-]+)", text)
    host = zone_host(server_name, zone)
    for name in names:
        name = name.rstrip(".")
        if host and name == host:
            return True
        if host and name == "*." + zone and host.endswith("." + zone) and host.count(".") >= 2:
            return True
    return False


def zone_host(server_name, zone):
    zone = (zone or "").strip().lower().rstrip(".")
    if not zone:
        return ""
    name = (server_name or "").strip().lower().rstrip(".")
    if name == zone or name.endswith("." + zone):
        return name
    label = name.split(".")[0]
    return "%s.%s" % (label, zone) if _LABEL_RE.match(label) else ""


def default_canonical(server_name, port, cert, now, resolver=None, zone=""):
    """https://<server>.<zone>:<port> when a zone certificate is installed and the
    name resolves (through the app's internal DNS names), else ""."""
    host = zone_host(server_name, zone)
    if not host or not cert_covers_zone(cert, server_name, now, zone):
        return ""
    resolve = resolver or _system_resolver
    try:
        if not resolve(host):
            return ""
    except Exception as e:  # noqa: BLE001 - resolution is best-effort: no canonical, no redirect
        degraded(log, "canonical address resolution", e, logging.INFO)
        return ""
    try:
        port_i = int(port or 0)
    except TypeError, ValueError:
        port_i = 0
    suffix = ":%d" % port_i if port_i and port_i != 443 else ""
    return "https://%s%s" % (host, suffix)
