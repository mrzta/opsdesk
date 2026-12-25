"""The web server that puts chosen sites on the internet (Caddy): its configuration and its log.

Used by the root helper only. Everything here checks its input again: the web process asks, but this
decides what may be reachable from outside. Caddy itself runs as its own user, without root and
without any capability (docker/online.sh)."""

import datetime
import ipaddress
import json
import os
import re
from collections import deque
from typing import Any

PORT = 45000
SAVED = "/etc/opsdesk-vpn/online"  # sites.json (what was applied) and certificates, root's own
RUN = "/run/opsdesk-online"  # what Caddy reads; in memory
GATE = "/run/opsdesk-gate/gate.sock"  # the sign-in page, and nothing else of OpsDesk
LOG = "/var/log/opsdesk-vpn/online/access.log"
CADDYFILE = RUN + "/Caddyfile"
ADMIN = "unix/" + RUN + "/admin.sock"
GATE_PATH = "/.opsdesk-gate"
COOKIE = "__Host-opsdesk-gate"
HOST_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){2,}[a-z]{2,63}\Z")
ID_RE = re.compile(r"[A-Za-z0-9_-]{1,40}\Z")
MAX_SITES = 50
LOG_TAIL = 4 * 1024 * 1024


class OnlineError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message

    def reply(self) -> dict[str, Any]:
        return {"ok": False, "error": {"code": self.code, "message": self.message}}


def _bad(message: str) -> OnlineError:
    return OnlineError("invalid_input", message)


def _address(value: Any, own: set[str], port: int, web_port: int) -> str:
    try:
        ip = ipaddress.IPv4Address(str(value))
    except ValueError:
        raise _bad("The app's address is not an IPv4 address.") from None
    tailnet = ip in ipaddress.IPv4Network("100.64.0.0/10")
    if not (ip.is_private or tailnet) or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
        raise _bad("Only an app on your own network or VPN can be put online.")
    if str(ip) in own and port in (web_port, PORT):
        raise _bad("OpsDesk itself can't be put online.")
    return str(ip)


def parse(raw: str, own: set[str], web_port: int) -> dict[str, Any]:
    """The request, checked: {"enabled": bool, "sites": [...]}. Anything unexpected is refused."""
    try:
        got = json.loads(raw)
    except ValueError:
        raise _bad("The sites must be valid JSON.") from None
    if not isinstance(got, dict) or set(got) != {"enabled", "sites"} or not isinstance(got["enabled"], bool):
        raise _bad("Give the sites and whether public access is on.")
    rows = got["sites"]
    if not isinstance(rows, list) or len(rows) > MAX_SITES:
        raise _bad("At most %d sites can be online." % MAX_SITES)
    sites: list[dict[str, Any]] = []
    for row in rows:
        keys = {"id", "host", "scheme", "address", "port", "insecure", "access"}
        if not isinstance(row, dict) or set(row) != keys:
            raise _bad("A site has a missing or unknown field.")
        host, port = str(row["host"]), row["port"]
        if len(host) > 253 or not HOST_RE.match(host):
            raise _bad("%r is not a full site name." % host[:80])
        if any(s["host"] == host for s in sites):
            raise _bad("%s is there twice." % host)
        if type(port) is not int or not 1 <= port <= 65535:
            raise _bad("The app's port must be 1 to 65535.")
        if row["scheme"] not in ("http", "https") or row["access"] not in ("signin", "everyone"):
            raise _bad("A site has an unknown kind of address or access.")
        if type(row["insecure"]) is not bool or not ID_RE.match(str(row["id"])):
            raise _bad("A site has a bad field.")
        sites.append({**row, "host": host, "address": _address(row["address"], own, port, web_port)})
    return {"enabled": got["enabled"], "sites": sites}


def zone_for(host: str, zones: list[str]) -> str:
    """The certificate that covers this name: a wildcard covers exactly one level."""
    parent = host.partition(".")[2]
    return parent if parent in zones else ""


# To the sign-in app: its socket speaks TLS with OpsDesk's own certificate; only Caddy can open the socket.
_TO_GATE = """transport http {
				tls
				tls_insecure_skip_verify
				tls_server_name gate
			}"""


def _site(site: dict[str, Any], zone: str) -> str:
    out = ["https://%s:%d {" % (site["host"], PORT)]
    out.append("\ttls %s/certs/%s.crt %s/certs/%s.key" % (RUN, zone, RUN, zone))
    out.append("\timport visitors")
    if site["access"] == "signin":
        out += [
            "\thandle %s/* {" % GATE_PATH,
            "\t\trequest_body {",
            "\t\t\tmax_size 16KB",
            "\t\t}",
            "\t\treverse_proxy unix/%s {" % GATE,
            "\t\t\trequest_buffers 16KB",  # a slow sender waits here, not in OpsDesk
            "\t\t\t%s" % _TO_GATE,
            "\t\t}",
            "\t}",
        ]
    else:
        out += ["\thandle %s/* {" % GATE_PATH, "\t\trespond 404", "\t}"]
    out.append("\thandle {")
    if site["access"] == "signin":
        out += [
            "\t\tforward_auth unix/%s {" % GATE,
            "\t\t\turi %s/check" % GATE_PATH,
            "\t\t\t%s" % _TO_GATE,
            "\t\t}",
        ]
    # The site keeps its public name (apps build their links from it) and never sees the sign-in cookie.
    out += [
        "\t\treverse_proxy %s://%s:%d {" % (site["scheme"], site["address"], site["port"]),
        "\t\t\theader_up Host {http.request.hostport}",
        '\t\t\theader_up Cookie "%s=[^;]*;? ?" ""' % re.escape(COOKIE),
    ]
    if site["scheme"] == "https":
        out.append("\t\t\ttransport http {")
        # The name on the app's own certificate is not known here; the way to it is the VPN or the LAN.
        out.append("\t\t\t\ttls_insecure_skip_verify" if site["insecure"] else "\t\t\t\ttls")
        out.append("\t\t\t}")
    out += ["\t\t}", "\t}", "}"]
    return "\n".join(out)


def render(sites: list[dict[str, Any]], zones: list[str]) -> str:
    """The Caddyfile. A name without a usable certificate is refused before this."""
    head = """{
	admin %s
	persist_config off
	auto_https off
	servers {
		protocols h1 h2
		max_header_size 64KB
		timeouts {
			read_header 10s
			idle 2m
		}
	}
	log default {
		output stderr
		level WARN
	}
}

(visitors) {
	log {
		output file %s {
			roll_size 8MiB
			roll_keep 1
		}
		format filter {
			wrap json
			fields {
				request>headers delete
				request>uri delete
				request>tls delete
				resp_headers delete
			}
		}
	}
}
""" % (ADMIN, LOG)
    blocks = [_site(s, zone_for(s["host"], zones)) for s in sites]
    # Any other name on this port: no site, no hint.
    blocks.append(":%d {\n\timport visitors\n\tabort\n}" % PORT)
    return head + "\n" + "\n\n".join(blocks) + "\n"


def visitors(path: str, now: float, hosts: set[str]) -> dict[str, Any]:
    """Today's visitors and refusals from Caddy's log: its last few MB are enough for a home server."""
    midnight = datetime.datetime.fromtimestamp(now).replace(hour=0, minute=0, second=0, microsecond=0)
    seen: set[str] = set()
    refused: deque[dict[str, Any]] = deque(maxlen=20)
    n = 0
    try:
        with open(path, "rb") as f:
            f.seek(max(0, os.fstat(f.fileno()).st_size - LOG_TAIL))
            lines = f.read().splitlines()
    except OSError:
        lines = []
    for line in lines:
        try:
            row = json.loads(line)
            at, req = float(row["ts"]), row["request"]
            ip, name = str(req["remote_ip"])[:45], str(req["host"])[:253].rsplit(":", 1)[0].lower()
            status = int(row.get("status") or 0)
        except ValueError, KeyError, TypeError:
            continue  # a line cut by the seek, or not a visit
        if at < midnight.timestamp():
            continue
        why = ""
        if name not in hosts:
            why, name = "No such site", ""
        elif status == 401:
            why = "Not signed in"
        elif status == 429:
            why = "Too many sign-in attempts"
        if why:
            n += 1
            refused.appendleft({"at": int(at), "ip": ip, "site": name, "why": why})
        else:
            seen.add(ip)
    return {"visitors_today": len(seen), "refused_today": n, "refused": list(refused)}
