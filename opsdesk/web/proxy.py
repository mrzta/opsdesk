"""OpsDesk behind the owner's own reverse proxy (nginx, Caddy, Traefik).

Without this every visitor has the proxy's address, so one person's wrong passwords lock everybody out.
The headers count only for connections from the addresses in OPSDESK_TRUSTED_PROXY: anyone can send them,
and a visitor's address decides more than the login limit (a device is known by its VPN address)."""

import ipaddress
import logging
import re

HOST = re.compile(r"(?:[A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?\Z")
log = logging.getLogger("opsdesk.proxy")


def networks(text: str) -> list:
    """The addresses and networks in the setting. One that is not right is left out, and said."""
    found = []
    for word in text.replace(",", " ").split():
        try:
            found.append(ipaddress.ip_network(word, strict=False))
        except ValueError:
            log.warning("OPSDESK_TRUSTED_PROXY: %r is not an address or network, so it is not used", word)
    return found


class TrustedProxy:
    def __init__(self, app, trusted):
        self.app, self.trusted = app, trusted

    def known(self, address: str) -> bool:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        return any(ip in net for net in self.trusted)

    def __call__(self, environ, start_response):
        if self.known(environ.get("REMOTE_ADDR", "")):
            environ["opsdesk.trusted_proxy"] = True
            # Each proxy adds the address it saw at the end; what is before the first unknown one is hearsay.
            for hop in reversed(environ.get("HTTP_X_FORWARDED_FOR", "").split(",")):
                try:
                    environ["REMOTE_ADDR"] = str(ipaddress.ip_address(hop.strip()))
                except ValueError:
                    break
                if not self.known(environ["REMOTE_ADDR"]):
                    break
            host = environ.get("HTTP_X_FORWARDED_HOST", "").rsplit(",", 1)[-1].strip()
            if HOST.match(host):
                environ["HTTP_HOST"] = host
        return self.app(environ, start_response)
