"""gunicorn settings for opsdesk-vpn, read from the environment
(/etc/default/opsdesk-vpn, loaded by the systemd unit)."""

import ipaddress
import os
import threading

_addrs = os.environ.get("OPSDESK_VPN_BIND", "").split()
_port = int(os.environ.get("OPSDESK_VPN_PORT", "8090"))
if not _addrs:
    raise SystemExit("OPSDESK_VPN_BIND is empty: set it in /etc/default/opsdesk-vpn")
for _a in _addrs:
    if ipaddress.ip_address(_a).is_unspecified:
        raise SystemExit("refusing to listen on all interfaces (%s): list LAN/VPN addresses" % _a)


def _wait_for_addresses(addrs, timeout=30.0):
    """At boot the LAN address can appear a few seconds after we start: wait for each
    address to be assignable (bind to port 0) rather than fail and be restarted."""
    import socket
    import time

    deadline = time.monotonic() + timeout
    for a in addrs:
        fam = socket.AF_INET6 if ":" in a else socket.AF_INET
        while True:
            with socket.socket(fam, socket.SOCK_STREAM) as s:
                try:
                    s.bind((a, 0))
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        break  # let gunicorn report the real error
            time.sleep(0.5)


_wait_for_addresses(_addrs)
bind = [("[%s]:%d" if ":" in _a else "%s:%d") % (_a, _port) for _a in _addrs]
# The sign-in page of sites put online: a separate small app on its own socket (opsdesk/web/gate.py).
if os.environ.get("OPSDESK_VPN_GATE"):
    bind.append("unix:" + os.environ["OPSDESK_VPN_GATE"])
workers = 1  # login rate limiting and the live-stream hub are kept in memory
worker_class = "gthread"
# Open tabs, apps, PCs and terminals may hold 30 of these; the rest serve requests.
threads = 64
# Gunicorn closes an idle connection after 2 s by default, so nearly every page change opened a new
# TCP/TLS connection (and a fresh DNS lookup: "Looking up host..." in Firefox/Edge). Keep them open.
keepalive = 75
_state = os.environ.get("OPSDESK_VPN_STATE", "/var/lib/opsdesk-vpn")
certfile = os.path.join(_state, "tls", "cert.pem")
keyfile = os.path.join(_state, "tls", "key.pem")
# Development with the fake backend may run without a certificate (plain HTTP on loopback only).
if os.environ.get("OPSDESK_VPN_BACKEND") == "fake" and not os.path.exists(certfile):
    if any(not ipaddress.ip_address(_a).is_loopback for _a in _addrs):
        raise SystemExit("the fake backend without TLS listens on loopback only")
    certfile = keyfile = None


_domain_cache: dict[str, tuple[int, object]] = {}
_domain_lock = threading.Lock()


def _domain_context(name):
    """The TLS context for a further internal domain (Domains page), or None for the app's own."""
    import ssl

    folder = os.path.join(_state, "tls", "zones")
    for zone in (name, name.partition(".")[2]):  # a certificate covers the domain and one level below
        cert = os.path.join(folder, zone + ".crt")
        if not zone or "/" in zone or not os.path.exists(cert):
            continue
        stamp = os.stat(cert).st_mtime_ns
        with _domain_lock:
            cached = _domain_cache.get(zone)
            if cached is not None and cached[0] == stamp:
                return cached[1]
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, os.path.join(folder, zone + ".key"))
        with _domain_lock:
            _domain_cache[zone] = (stamp, ctx)
        return ctx
    return None


def ssl_context(_conf, default_ssl_context_factory):
    """Serve each internal domain with its own certificate, chosen by the name the browser asks for."""

    def pick(sock, name, _ctx):
        try:
            found = _domain_context((name or "").lower())
        except (OSError, ValueError) as e:  # ssl.SSLError is an OSError
            print("certificate for %r not usable, using the main one: %s" % (name, e), file=sys.stderr)
            return
        if found is not None:
            sock.context = found

    context = default_ssl_context_factory()
    context.sni_callback = pick
    return context


def post_worker_init(_worker):
    from opsdesk.config import read_version
    from opsdesk.logging_setup import important_info
    from opsdesk.web.stopping import watch_for_stop

    watch_for_stop()
    important_info("OpsDesk VPN %s started", read_version())


def worker_exit(_server, _worker):
    from opsdesk.logging_setup import important_info

    important_info("OpsDesk VPN stopped")


accesslog = "-"
# The default line plus how long the request took, so slow pages show up in the journal.
access_log_format = '%(h)s %(l)s %(u)s %(t)s "%(r)s" %(s)s %(b)s "%(f)s" "%(a)s" %(M)sms'

# A browser closing a live /api/stream connection must log one line, not a traceback.
import sys  # noqa: E402

sys.path.insert(
    0, os.path.dirname(os.path.abspath(__file__))
)  # the config loads before app:app's path is set
from opsdesk.logging_setup import quiet_client_disconnects  # noqa: E402

quiet_client_disconnects()
