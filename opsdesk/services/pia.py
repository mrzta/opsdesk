"""Private Internet Access as an exit: sign in, choose a place and register a key there (Flask-free).

The same calls as PIA's own scripts (github.com/pia-foss/manual-connections, MIT), with nothing of theirs
installed. PIA is told the account, the place and this server's public key; pia-ca.crt is PIA's own
certificate authority, which signs its VPN servers."""

import http.client
import json
import os
import random
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

TOKEN_URL = "https://www.privateinternetaccess.com/api/client/v2/token"  # noqa: S105 - an address
PLACES_URL = "https://serverlist.piaservers.net/vpninfo/servers/v7"
CA = os.path.join(os.path.dirname(__file__), "pia-ca.crt")
ADD_KEY_PORT = 1337
PLACES_KEEP = 3600
_places: tuple[float, list[dict[str, Any]]] = (0.0, [])


class PiaError(Exception):
    """In plain words, for the person. `refused`: trying again with the same account will not help."""

    def __init__(self, text: str, refused: bool = False):
        super().__init__(text)
        self.refused = refused


def _get(url: str, data: bytes | None = None) -> bytes:
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "wireguard-client"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=15) as r:  # noqa: S310 - the two https addresses above
        return bytes(r.read(8 * 1024 * 1024))


def places() -> list[dict[str, Any]]:
    """Every place with a WireGuard server that is up: {id, name, country, servers: [{ip, cn}]}."""
    global _places
    at, known = _places
    if known and time.monotonic() - at < PLACES_KEEP:
        return known
    try:
        got = json.loads(_get(PLACES_URL).split(b"\n", 1)[0])
        found = [
            {
                "id": str(r["id"]),
                "name": str(r["name"]),
                "country": str(r["country"]),
                "servers": [{"ip": str(s["ip"]), "cn": str(s["cn"])} for s in r["servers"]["wg"]],
            }
            for r in got["regions"]
            if not r.get("offline") and (r.get("servers") or {}).get("wg")
        ]
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError) as e:
        if known:
            return known
        raise PiaError("Private Internet Access did not answer. Try again in a minute.") from e
    _places = (time.monotonic(), sorted(found, key=lambda r: r["name"]))
    return _places[1]


def token(user: str, password: str) -> str:
    """A pass for a day. The password goes to PIA only, in the body of the request."""
    form = urllib.parse.urlencode({"username": user, "password": password}).encode()
    try:
        got = str(json.loads(_get(TOKEN_URL, form)).get("token") or "")
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise PiaError("Private Internet Access refused this username or password.", True) from e
        if e.code == 429:
            raise PiaError("Private Internet Access says: too many tries. Wait a few minutes.") from e
        raise PiaError("Private Internet Access answered with an error (%d)." % e.code) from e
    except (OSError, http.client.HTTPException, ValueError, AttributeError) as e:
        raise PiaError("Private Internet Access did not answer. Try again in a minute.") from e
    if not got:
        raise PiaError("Private Internet Access refused this username or password.", True)
    return got


class _At(http.client.HTTPSConnection):
    """HTTPS to one address while checking the certificate for the server's own name."""

    def __init__(self, ip: str, name: str):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # only PIA's own authority counts
        context.load_verify_locations(CA)
        super().__init__(ip, ADD_KEY_PORT, timeout=10, context=context)
        self._context, self._name = context, name

    def connect(self) -> None:
        http.client.HTTPConnection.connect(self)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self._name)


def register(server: dict[str, str], pass_: str, public_key: str) -> dict[str, str]:
    """Make this key known to one server: what the link to it needs."""
    query = urllib.parse.urlencode({"pt": pass_, "pubkey": public_key})
    conn = _At(server["ip"], server["cn"])
    try:
        conn.request("GET", "/addKey?" + query)
        got = json.loads(conn.getresponse().read(65536))
        if got.get("status") != "OK":
            raise PiaError("Private Internet Access did not accept the connection.")
        return {
            "pub": str(got["server_key"]),
            "endpoint": "%s:%d" % (server["ip"], int(got["server_port"])),
            "address": str(got["peer_ip"]),
            "ask": str((got.get("dns_servers") or ["1.1.1.1"])[0]),
        }
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError) as e:
        raise PiaError("That Private Internet Access server did not answer.") from e
    finally:
        conn.close()


def connect(user: str, password: str, place: str, public_key: str) -> dict[str, str]:
    """Sign in and register at the first server of the place that answers; the order differs each time."""
    where = next((p for p in places() if p["id"] == place), None)
    if where is None:
        raise PiaError("That place is not available now. Choose another one.")
    pass_, error = token(user, password), PiaError("No server there answered. Choose another place.")
    for server in random.sample(where["servers"], min(3, len(where["servers"]))):
        try:
            return {**register(server, pass_, public_key), "place": where["name"]}
        except PiaError as e:
            error = e
    raise error
