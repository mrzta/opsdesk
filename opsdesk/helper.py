"""Root helper for opsdesk-vpn: called by the root helper daemon, in-process from a root
process, or as a CLI.

Every subcommand is fixed; client names are re-validated here, and every
external program is run with an argument list (never through a shell).
It alone changes /etc/wireguard (clients, keys, wg0.conf), all or nothing. The one
exception is restoring a backup (backup-restore), which writes the backed-up files
back atomically after taking an automatic backup, and rolls back on failure.
"""

import contextlib
import contextvars
import datetime
import fcntl
import hashlib
import io
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}\Z")
WG = "/usr/bin/wg"
WGQUICK = "/usr/bin/wg-quick"
SYSTEMCTL = "/usr/bin/systemctl"
# Set by the Docker image (OPSDESK_VPN_CONTAINER=1); older images also set the DNS process flag.
IN_CONTAINER = (
    os.environ.get("OPSDESK_VPN_CONTAINER") == "1" or os.environ.get("OPSDESK_VPN_DNS_PROCESS") == "1"
)
# The app's own firewall chains (see the Network tab). IPTABLES stays None until
# detect_iptables() finds the binary in use; the fake backend sets it directly.
IPTABLES = None
IPTABLES_CANDIDATES = (
    "/usr/sbin/iptables",
    "/usr/bin/iptables",
    "/usr/sbin/iptables-legacy",
    "/usr/bin/iptables-legacy",
)
FWD_CHAIN = "OPSDESK-FWD"
NAT_CHAIN = "OPSDESK-NAT"
DNS_CHAIN = "OPSDESK-DNS"
NET_STATE_FILE = "/var/lib/opsdesk-vpn/network.json"
ACTION_LOG = "/var/log/opsdesk-vpn/actions.log"
DNS_PORT = 53
DNS_TIMEOUT = 3.0
DNS_TEST_NAME = "example.com"
# "Is our dnsmasq answering?" asks a dotless name: with domain-needed, dnsmasq answers it
# itself ("not found") and never forwards it, so the check is about this server only (a slow
# or unreachable upstream must not make the pages that show it wait) and a reply takes ms.
DNS_SELF_TEST_NAME = "opsdesk-dns-check"
DNS_SELF_TIMEOUT = 1.0
WGDIR = "/etc/wireguard"
CONFDIR = "/etc/wireguard/configs"
SERVER_CONF = "/etc/opsdesk-vpn/server.conf"  # this WireGuard server's settings (see SERVER_KEYS)
DEFAULTS_FILE = "/etc/default/opsdesk-vpn"
IP = "/usr/bin/ip"
# Serialises changes, so two requests cannot race on client IP allocation or files.
LOCK_FILE = "/run/opsdesk-vpn-helper.lock"
DOCKER = "/usr/bin/docker"
ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
    "TERM": "dumb",
    "DEBIAN_FRONTEND": "noninteractive",  # apt/dpkg never stop to ask (updates run unattended)
}
# The CLI entry point (used by the container entrypoint and docker/jobs.sh): bin/opsdesk-vpn-helper.


# ---------------------------------------------------------------- call I/O
# The helper runs in the web process (as root), one call per request thread, so a command's
# stdin, stdout and stderr belong to the call, not to the process. `call()` binds a CallIO to
# the current context; `print`, `out_write`, `err_write` and `stdin_read` use it. Run from the
# command line, with no CallIO bound, they fall through to the real streams.
class CallIO:
    def __init__(self, stdin=b""):
        self.stdin = io.BytesIO(stdin)
        self.out = io.BytesIO()
        self.err = io.StringIO()


_call_io: contextvars.ContextVar[CallIO | None] = contextvars.ContextVar("opsdesk_call_io", default=None)


def out_write(data):
    cio = _call_io.get()
    if cio is None:
        buf = getattr(sys.stdout, "buffer", None)
        if buf is not None:
            buf.write(data)
            buf.flush()
        else:  # a text-only stdout (a test capturing output)
            sys.stdout.write(data.decode("utf-8", "replace"))
    else:
        cio.out.write(data)


def print(*args, sep=" ", end="\n"):  # noqa: A001 - command output goes to the call, not the process
    out_write((sep.join(str(a) for a in args) + end).encode())


def err_write(text):
    cio = _call_io.get()
    if cio is None:
        sys.stderr.write(text)
    else:
        cio.err.write(text)


def stdin_read(n):
    cio = _call_io.get()
    return (sys.stdin.buffer if cio is None else cio.stdin).read(n)


class DieExit(SystemExit):
    """SystemExit that remembers the die() message for background jobs."""

    def __init__(self, code, msg):
        super().__init__(code)
        self.msg = msg


def die(msg, code=2):
    err_write(msg + "\n")
    raise DieExit(code, msg)


def read_kv(path):
    """Read a shell-style KEY=value file without executing it."""
    out = {}
    try:
        with open(path) as f:
            for ln in f:
                ln = ln.strip()
                if not ln or ln.startswith("#") or "=" not in ln:
                    continue
                k, v = ln.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    except FileNotFoundError, PermissionError:  # the unprivileged web process imports this too, and sees none
        pass
    return out


# server.conf: KEY=value lines.
SERVER_KEYS = (
    "INTERFACE",  # wg0
    "PORT",  # UDP port WireGuard listens on
    "HOST",  # public name or address clients connect to
    "SUBNET",  # the VPN, 10.8.0.0/24; the server is its first address
    "SUBNET6",  # the VPN's IPv6 network (/64), or empty: IPv4 only
    "LAN_INTERFACE",  # the way out to the LAN and the internet
    "MTU",
    "DNS1",  # what new full-tunnel clients use
    "DNS2",
    "KEEPALIVE",  # seconds, or empty: none
    "CLIENT_ALLOWED_IPS",  # what a full-tunnel client sends through the VPN
    "PROFILE_HOME",  # client profiles are also copied to <this>/configs; empty: no copy
)
INTERFACE_RE = re.compile(r"[a-zA-Z0-9_.-]{1,15}")


def load_server():
    """The server's settings from server.conf."""
    return read_kv(SERVER_CONF)


def render_server(values):
    lines = ["# OpsDesk VPN: this WireGuard server's settings. After an edit: docker compose restart opsdesk"]
    for k in SERVER_KEYS:
        v = str(values.get(k, ""))
        if not re.fullmatch(r"[A-Za-z0-9 .,:/_@+\[\]-]*", v):
            die("bad %s in the server settings" % k)
        lines.append('%s="%s"' % (k, v) if " " in v else "%s=%s" % (k, v))
    return "\n".join(lines) + "\n"


SERVER = load_server()
IFACE = SERVER.get("INTERFACE", "wg0")
if not INTERFACE_RE.fullmatch(IFACE):
    die("bad INTERFACE in " + SERVER_CONF)


def host_interface():
    """The server's own LAN address and network when OpsDesk runs in a container with its own network
    (HOST_IP in docker/compose: 192.168.1.10, or with a prefix; /24 when there is none). None when it
    sees the server's network itself."""
    text = os.environ.get("OPSDESK_HOST_IP", "").strip()
    if not text:
        return None
    try:
        return ipaddress.IPv4Interface(text if "/" in text else text + "/24")
    except ValueError:
        logging.getLogger("opsdesk.helper").warning("HOST_IP is not an IPv4 address: %s", text[:40])
        return None


def published_port():
    """The UDP port Docker publishes for WireGuard; "" when it needs none."""
    port = os.environ.get("OPSDESK_PUBLISHED_PORT", "").strip()
    return port if port.isdigit() and host_interface() else ""


def lan_ip(dev):
    host = host_interface()
    if host and dev != IFACE:
        return str(host.ip)
    if not re.fullmatch(r"^[a-zA-Z0-9_.@-]{1,15}$", dev or ""):
        return ""
    r = subprocess.run(
        [IP, "-4", "-o", "addr", "show", "dev", dev],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        env=ENV,
    )
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", r.stdout)
    return m.group(1) if m else ""


def lan_cidr(dev):
    host = host_interface()
    if host:
        return str(host.network)
    """LAN subnet (CIDR) of the server's LAN interface, e.g. "192.168.0.0/24"."""
    if not re.fullmatch(r"^[a-zA-Z0-9_.@-]{1,15}$", dev or ""):
        return ""
    r = subprocess.run(
        [IP, "-4", "-o", "addr", "show", "dev", dev],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        env=ENV,
    )
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d{1,2})\b", r.stdout)
    if not m:
        return ""
    return str(ipaddress.ip_network("%s/%s" % (m.group(1), m.group(2)), strict=False))


def settings():
    """Profile values from server.conf, with optional overrides in the environment
    (OPSDESK_VPN_SPLIT_*). Nothing about a particular network is hard-coded."""
    cfg = {
        k: os.environ[k]
        for k in ("OPSDESK_VPN_SPLIT_ALLOWED", "OPSDESK_VPN_SPLIT_ENDPOINT", "OPSDESK_VPN_SPLIT_KEEPALIVE")
        if os.environ.get(k)
    }
    port, subnet = SERVER.get("PORT", "51820"), SERVER.get("SUBNET", "")
    s = {
        "iface": IFACE,
        "vpn_subnet": subnet,
        "split_allowed": cfg.get("OPSDESK_VPN_SPLIT_ALLOWED") or subnet,
        "split_endpoint": cfg.get("OPSDESK_VPN_SPLIT_ENDPOINT")
        or "%s:%s" % (lan_ip(SERVER.get("LAN_INTERFACE", "")), port),
        "split_keepalive": cfg.get("OPSDESK_VPN_SPLIT_KEEPALIVE") or "25",
        "full_endpoint": "%s:%s" % (SERVER.get("HOST", ""), port),
        "full_allowed": SERVER.get("CLIENT_ALLOWED_IPS", ""),
        "install_home": SERVER.get("PROFILE_HOME", ""),
    }
    # These values are written into client configs: accept only plain values.
    if not re.fullmatch(r"^[0-9a-fA-F.:/, ]+$", s["split_allowed"]):
        die("bad split AllowedIPs setting")
    if not re.fullmatch(r"^[A-Za-z0-9][A-Za-z0-9.-]*:\d{1,5}$", s["split_endpoint"]):
        die("bad split Endpoint; set OPSDESK_VPN_SPLIT_ENDPOINT in the container environment")
    if not s["split_keepalive"].isdigit():
        die("bad OPSDESK_VPN_SPLIT_KEEPALIVE")
    return s


def valid_name(name):
    return bool(NAME_RE.match(name)) and not name.isdigit() and name != "server"


def need_name(args):
    if len(args) < 1 or not valid_name(args[0]):
        die("invalid client name")
    return args[0]


@contextlib.contextmanager
def exclusive_lock(path=None):
    fd = os.open(path or LOCK_FILE, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)  # releases the lock


def run(argv, timeout=60):
    return subprocess.run(
        argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, env=ENV, timeout=timeout, cwd="/"
    )


def client_ipv6(ipdec):
    """A client's IPv6 address, or "" when the VPN is IPv4 only. clients.txt stores just the IPv4
    address (as a number); the IPv6 one is the IPv6 network plus that number."""
    try:
        net = ipaddress.IPv6Network(SERVER.get("SUBNET6", ""), strict=False)
        return str(net.network_address + (ipdec & 0xFFFFFFFF))
    except ValueError:
        return ""


def clients():
    """Clients as recorded in clients.txt plus the disabled flag from wg0.conf."""
    listed = os.path.join(CONFDIR, "clients.txt")
    if not SERVER and not os.path.exists(listed):  # a new server, before its first-time setup
        return []
    out = []
    with open(listed) as f:
        for line in f:
            p = line.split()
            if len(p) < 4:
                continue
            ipdec = int(p[3])
            ip = ".".join(str((ipdec >> s) & 255) for s in (24, 16, 8, 0))
            out.append({"name": p[0], "pubkey": p[1], "created": int(p[2]), "ip": ip})
            out[-1]["ip6"] = client_ipv6(ipdec)
    with open(os.path.join(WGDIR, IFACE + ".conf")) as f:
        disabled = set(re.findall(r"^#\[disabled\] ### begin (\S+) ###", f.read(), re.M))
    for c in out:
        c["enabled"] = c["name"] not in disabled
    return out


def client_exists(name):
    return any(c["name"] == name for c in clients())


def cmd_list(_):
    print(json.dumps(clients()))


def parse_dump(text):
    """Peers from `wg show IFACE dump`. The first line is the interface (private key,
    public key, port, fwmark); each further line is a peer, tab-separated:
    public-key, preshared-key, endpoint, allowed-ips, latest-handshake, rx, tx, keepalive.
    Private and preshared keys are dropped: only public keys and stats leave this helper.
    Malformed lines are skipped rather than failing the whole list."""
    peers = []
    for line in text.splitlines()[1:]:
        f = line.split("\t")
        if len(f) < 8:
            continue
        try:
            hs, rx, tx = int(f[4]), int(f[5]), int(f[6])
        except ValueError:
            continue
        peers.append(
            {
                "pubkey": f[0],
                "endpoint": "" if f[2] == "(none)" else f[2],
                "allowed": "" if f[3] == "(none)" else f[3],
                "handshake": hs,
                "rx": rx,
                "tx": tx,
                "keepalive": 0 if f[7] == "off" else int(f[7]) if f[7].isdigit() else 0,
            }
        )
    return peers


def parse_dump_header(text):
    """Listening port from the first `wg show dump` line (private key, public key,
    port, fwmark). None when the line is missing or malformed."""
    lines = text.splitlines()
    if not lines:
        return None
    f = lines[0].split("\t")
    try:
        return int(f[2]) if len(f) >= 3 and f[2].isdigit() else None
    except ValueError:
        return None


def wg_dump_text():
    """Raw `wg show <iface> dump` output, or None when the interface is not there."""
    r = run([WG, "show", IFACE, "dump"])
    return r.stdout if r.returncode == 0 else None


def configured_port():
    try:
        return int(SERVER.get("PORT", ""))
    except ValueError:
        return None


def expected_peers():
    """Public keys of enabled clients, as clients.txt records them. None when the
    client files cannot be read (then verification cannot check peer count)."""
    try:
        return [c["pubkey"] for c in clients() if c["enabled"]]
    except OSError, ValueError, KeyError:
        return None


def wireguard_health():
    """Live WireGuard state from `wg show dump`: interface presence, listening
    port, peer count and latest handshake. Never raises for a down interface."""
    text = wg_dump_text()
    if text is None:
        return {
            "interface": "down",
            "port": None,
            "peer_count": 0,
            "latest_handshake": 0,
            "peers": [],
        }
    peers = parse_dump(text)
    return {
        "interface": "up",
        "port": parse_dump_header(text),
        "peer_count": len(peers),
        "latest_handshake": max((p["handshake"] for p in peers), default=0),
        "peers": peers,
    }


def restart_problem(health, expected):
    """Why a restarted interface is not yet usable, or None when it is back:
    interface present, listening on the configured port (when known), and every
    enabled peer loaded again."""
    if health["interface"] != "up":
        return "the %s interface did not come back" % IFACE
    want_port = configured_port()
    if want_port is not None and health["port"] != want_port:
        return "listening port is %s, expected %d" % (health["port"], want_port)
    if expected is not None:
        back = {p["pubkey"] for p in health["peers"]}
        missing = [k for k in expected if k not in back]
        if missing:
            return "only %d of %d enabled peers came back" % (len(expected) - len(missing), len(expected))
    return None


# How long cmd_restart waits for the interface, port and peers to be back.
RESTART_VERIFY_SECS = 10.0
RESTART_VERIFY_INTERVAL = 0.25


def parse_dump_interface(text):
    """The interface line of `wg show IFACE dump` (private key, public key, listen port,
    fwmark). Only the listen port leaves this helper."""
    f = (text.splitlines() or [""])[0].split("\t")
    port = int(f[2]) if len(f) >= 3 and f[2].isdigit() else None
    return {"listen_port": port}


def cmd_snapshot(_):
    """`list` and `dump` in one call, plus the interface: what the UI polls. One sudo
    process per refresh instead of two. A down interface is reported, not an error."""
    r = run([WG, "show", IFACE, "dump"])
    up = r.returncode == 0
    iface = {"name": IFACE, "up": up, "listen_port": None, "error": ""}
    peers = []
    if up:
        iface.update(parse_dump_interface(r.stdout))
        peers = parse_dump(r.stdout)
    else:
        iface["error"] = r.stderr.strip()[-200:] or "wg show failed"
    print(json.dumps({"clients": clients(), "peers": peers, "interface": iface}))


def rewrite_split(name):
    """Rewrite only the generated client profile(s) for a split-tunnel LAN server."""
    path = os.path.join(CONFDIR, name + ".conf")
    with open(path) as f:
        lines = f.read().splitlines()
    new, section = [], None
    for ln in lines:
        s = ln.strip()
        if s.startswith("["):
            section = s
        key = s.split("=", 1)[0].strip().lower() if "=" in s else ""
        if section == "[Interface]" and key == "dns":
            continue
        if section == "[Peer]" and key in ("allowedips", "endpoint", "persistentkeepalive"):
            continue
        new.append(ln)
    while new and not new[-1].strip():
        new.pop()
    prof = settings()
    new += [
        "Endpoint = " + prof["split_endpoint"],
        "AllowedIPs = " + prof["split_allowed"],
        "PersistentKeepalive = " + prof["split_keepalive"],
    ]
    data = "\n".join(new) + "\n"

    def atomic_write(dst, content):
        st = os.stat(dst)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(dst), prefix=".opsdesk-vpn-")
        with os.fdopen(fd, "w") as t:
            t.write(content)
        os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, st.st_mode & 0o7777)
        os.replace(tmp, dst)

    # The copy in <PROFILE_HOME>/configs stays identical.
    with open(path) as f:
        old = f.read()
    atomic_write(path, data)
    home = prof["install_home"]
    if home:
        hp = os.path.join(home, "configs", name + ".conf")
        if os.path.isfile(hp) and not os.path.islink(hp):
            with open(hp) as f:
                if f.read() == old:
                    atomic_write(hp, data)


# --------------------------------------------------------------------- VPN clients
# The files, all under WGDIR:
#   <iface>.conf          one block per client: "### begin NAME ###", its [Peer], "### end NAME ###";
#                         every line of a client that is off starts with "#[disabled] "
#   configs/clients.txt   NAME PUBLICKEY CREATED IPV4-AS-A-NUMBER
#   configs/NAME.conf     the client's own profile
#   keys/NAME_{priv,pub,psk}
DISABLED = "#[disabled] "


def _wg_key(*args, stdin=""):
    r = subprocess.run([WG, *args], input=stdin, capture_output=True, text=True, env=ENV, timeout=20)
    out = r.stdout.strip()
    if r.returncode != 0 or not re.fullmatch(r"[A-Za-z0-9+/]{43}=", out):
        raise RuntimeError("wg %s failed: %s" % (args[0], r.stderr.strip()[-200:] or "no key"))
    return out


def _wg_conf_path():
    return os.path.join(WGDIR, IFACE + ".conf")


def _client_block(text, name):
    """(start, end) of a client's block in <iface>.conf, markers and final newline included."""
    n = re.escape(name)
    m = re.search(
        r"^(?:#\[disabled\] )?### begin %s ###\n(?:.*\n)*?(?:#\[disabled\] )?### end %s ###(?:\n|\Z)"
        % (n, n),
        text,
        re.M,
    )
    return m.span() if m else None


def _sync_wireguard():
    """Load <iface>.conf into the running interface without dropping connected clients. An interface
    that is down reads the file when it starts, so there is nothing to do."""
    if wg_dump_text() is None:
        return
    r = run([WGQUICK, "strip", IFACE])
    if r.returncode != 0:
        raise RuntimeError(
            "WireGuard refused the configuration: " + (r.stderr.strip() or "wg-quick strip")[-300:]
        )
    # In WGDIR: Ubuntu's AppArmor profile lets wg read files there and nowhere else.
    fd, tmp = tempfile.mkstemp(prefix=".opsdesk-wg-", dir=WGDIR)  # 0600, it holds the server's key
    try:
        with os.fdopen(fd, "w") as f:
            f.write(_with_new_keys(r.stdout))
        r = run([WG, "syncconf", IFACE, tmp])
        if r.returncode != 0:
            raise RuntimeError(
                "WireGuard refused the configuration: " + (r.stderr.strip() or "wg syncconf")[-300:]
            )
    finally:
        os.unlink(tmp)


@contextlib.contextmanager
def _all_or_nothing(*paths):
    """Put every path back as it was (content, owner, mode, or absent) when the change fails."""
    before = {}
    for p in paths:
        try:
            with open(p, "rb") as f:
                before[p] = (f.read(), os.fstat(f.fileno()))
        except FileNotFoundError:
            before[p] = None
    try:
        yield
    except BaseException as e:
        for p, old in before.items():
            if old is None:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(p)
                continue
            data, st = old
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p), prefix=".opsdesk-vpn-")
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.chown(tmp, st.st_uid, st.st_gid)
            os.chmod(tmp, st.st_mode & 0o7777)
            os.replace(tmp, p)
        if SERVER_CONF in before:
            reload_server()  # the running helper uses the settings that are back
        with contextlib.suppress(RuntimeError, OSError, subprocess.SubprocessError):
            _sync_wireguard()
        if isinstance(e, (RuntimeError, OSError, subprocess.SubprocessError)):
            die("nothing was changed: %s" % e, 1)
        raise


def _client_files(name):
    keys = os.path.join(WGDIR, "keys")
    return {
        "server": _wg_conf_path(),
        "list": os.path.join(CONFDIR, "clients.txt"),
        "profile": os.path.join(CONFDIR, name + ".conf"),
        **{k: os.path.join(keys, "%s_%s" % (name, k)) for k in ("priv", "pub", "psk")},
    }


def _home_profile(name):
    """The copy of a client's profile in <PROFILE_HOME>/configs, or "" when there is no such folder."""
    home = home_configs_dir(SERVER)
    return os.path.join(home, name + ".conf") if home and os.path.isdir(home) else ""


def _free_client_ip(server_text):
    net = ipaddress.ip_network(wg_subnet() or die("the VPN subnet is not configured"))
    used = {int(ipaddress.IPv4Address(c["ip"])) for c in clients()}
    used |= {int(ipaddress.IPv4Address(p["ip"])) for p in _new_keys().values()}
    for addr in re.findall(r"^(?:#\[disabled\] )?(?:AllowedIPs|Address)\s*=\s*(.+)$", server_text, re.M):
        for tok in addr.split(","):
            with contextlib.suppress(ValueError):
                used.add(int(ipaddress.IPv4Interface(tok.strip()).ip))
    first, last = int(net.network_address) + 2, int(net.broadcast_address) - 1
    for ip in range(first, last + 1):
        if ip not in used:
            return ip
    die("no free address left in %s" % net)
    return 0  # unreachable; die() exits


def _client_profile(priv, psk, server_pub, ip, ip6):
    port, mtu = SERVER.get("PORT", "51820"), SERVER.get("MTU", "")
    dns = ", ".join(d for d in (SERVER.get("DNS1", ""), SERVER.get("DNS2", "")) if d)
    host, keepalive = SERVER.get("HOST", ""), SERVER.get("KEEPALIVE", "")
    if not re.fullmatch(r"[A-Za-z0-9.:\[\]-]+", host):
        die("the server's public address is not configured")
    lines = ["[Interface]", "PrivateKey = " + priv]
    address = "%s/%s" % (ip, wg_subnet().rpartition("/")[2])
    prefix6 = SERVER.get("SUBNET6", "").rpartition("/")[2]
    lines.append("Address = " + address + (",%s/%s" % (ip6, prefix6) if ip6 else ""))
    if mtu.isdigit() and mtu != "1420":
        lines.append("MTU = " + mtu)
    if dns:
        lines.append("DNS = " + dns)
    lines += ["", "[Peer]", "PublicKey = " + server_pub, "PresharedKey = " + psk]
    lines.append("Endpoint = %s:%s" % (host, port))
    lines.append("AllowedIPs = " + (SERVER.get("CLIENT_ALLOWED_IPS") or "0.0.0.0/0, ::0/0"))
    if keepalive.isdigit():
        lines.append("PersistentKeepalive = " + keepalive)
    return "\n".join(lines) + "\n"


def _server_public_key(server_text):
    with contextlib.suppress(OSError), open(os.path.join(WGDIR, "keys", "server_pub")) as f:
        key = f.read().strip()
        if re.fullmatch(r"[A-Za-z0-9+/]{43}=", key):
            return key
    m = re.search(r"^PrivateKey\s*=\s*(\S+)", server_text, re.M)
    if not m:
        raise RuntimeError("the server's key is missing from %s" % _wg_conf_path())
    return _wg_key("pubkey", stdin=m.group(1) + "\n")


def cmd_add(args):
    name = need_name(args)
    if name in ("map", "proxmox"):
        die("%s is the name of a page under Devices: choose another" % name)
    if len(args) < 2 or args[1] not in ("full", "split"):
        die("profile must be full or split")
    if client_exists(name) or os.path.exists(os.path.join(CONFDIR, name + ".conf")):
        die("client already exists")
    if name in (load_net_state().get("links") or {}):
        die("an exit node already has that name")
    if args[1] == "split":
        settings()  # validate split settings before creating anything
    files, home_copy = _client_files(name), _home_profile(name)
    with open(files["server"]) as f:
        text = f.read()
    ipdec = _free_client_ip(text)
    ip, ip6 = str(ipaddress.IPv4Address(ipdec)), client_ipv6(ipdec)
    with _all_or_nothing(*files.values(), *([home_copy] if home_copy else [])):
        priv, psk = _wg_key("genkey"), _wg_key("genpsk")
        pub = _wg_key("pubkey", stdin=priv + "\n")
        profile = _client_profile(priv, psk, _server_public_key(text), ip, ip6)
        os.makedirs(os.path.join(WGDIR, "keys"), 0o700, exist_ok=True)
        for kind, value in (("priv", priv), ("pub", pub), ("psk", psk)):
            atomic_write_new(files[kind], value + "\n", 0o600)
        atomic_write_new(files["profile"], profile, 0o600)
        if home_copy:  # readable by the user whose folder it is
            atomic_write_new(home_copy, profile, 0o640)
            st = os.stat(os.path.dirname(home_copy))
            os.chown(home_copy, st.st_uid, st.st_gid)
        if args[1] == "split":
            rewrite_split(name)
        allowed = ip + "/32" + (",%s/128" % ip6 if ip6 else "")
        block = (
            "### begin %s ###\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s\n### end %s ###\n"
        )
        sep = "" if text.endswith("\n") or not text else "\n"
        atomic_write(files["server"], text + sep + block % (name, pub, psk, allowed, name))
        with open(files["list"]) as f:
            listed = f.read()
        sep = "" if listed.endswith("\n") or not listed else "\n"
        atomic_write(files["list"], "%s%s%s %s %d %d\n" % (listed, sep, name, pub, int(time.time()), ipdec))
        _sync_wireguard()
    print(json.dumps({"ok": True}))


def _onoff(args, on):
    name = need_name(args)
    if not client_exists(name):
        die("no such client")
    path = _wg_conf_path()
    with open(path) as f:
        text = f.read()
    span = _client_block(text, name)
    if not span:
        die("%s has no entry in %s" % (name, path))
    lines = [ln.removeprefix(DISABLED) for ln in text[span[0] : span[1]].splitlines()]
    if not on:
        lines = [DISABLED + ln for ln in lines]
    new = text[: span[0]] + "\n".join(lines) + "\n" + text[span[1] :]
    if new != text:
        with _all_or_nothing(path):
            atomic_write(path, new)
            _sync_wireguard()
    print(json.dumps({"ok": True}))


def cmd_on(args):
    _onoff(args, True)


def cmd_off(args):
    _onoff(args, False)


def cmd_remove(args):
    name = need_name(args)
    if not client_exists(name):
        die("no such client")
    files, home_copy = _client_files(name), _home_profile(name)
    with open(files["server"]) as f:
        text = f.read()
    with open(files["list"]) as f:
        listed = f.read().splitlines(keepends=True)
    span = _client_block(text, name)
    with _all_or_nothing(*files.values(), *([home_copy] if home_copy else [])):
        atomic_write(files["list"], "".join(ln for ln in listed if ln.split()[:1] != [name]))
        if span:
            atomic_write(files["server"], text[: span[0]] + text[span[1] :])
        _sync_wireguard()
        for p in (files["profile"], files["priv"], files["pub"], files["psk"], home_copy):
            if p:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(p)
    st = load_net_state()  # a later device with this name or address must not inherit its exit
    had = [(st.get(k) or {}).pop(name, None) for k in ("links", "exits")]
    if any(had):
        st["exit_home"] = [d for d in st.get("exit_home") or [] if d != name]
        save_net_state(st)
        apply_network(st)
    print(json.dumps({"ok": True}))


def cmd_conf(args):
    name = need_name(args)
    if not client_exists(name):
        die("no such client")
    path = os.path.join(CONFDIR, name + ".conf")
    if os.path.islink(path):
        die("refusing symlink")
    with open(path) as f:
        out_write(f.read().encode())


# A PC that makes its own key hands in the public half. The new key first works next to the old one, on
# a spare address; only what arrives from that address can make it the device's key. The records live in
# a file of their own, never in <iface>.conf, so a restart also ends what was not confirmed.
NEW_KEY_SECS = 600
NEW_KEY_AFTER = 60  # a confirmed key keeps the spare address this long, so that the answer still arrives


def _new_keys_path():
    return os.path.join(WGDIR, "opsdesk-new-keys.json")


def _new_keys():
    """{device: {pub, psk, ip, until, old}} that still count: in time, and for the device as it was."""
    try:
        with open(_new_keys_path()) as f:
            rows = json.load(f)
    except FileNotFoundError, ValueError:
        return {}
    now, known = time.time(), {c["name"]: c for c in clients()}
    return {
        n: p
        for n, p in rows.items()
        if p["until"] > now
        and n in known
        and known[n]["enabled"]
        and known[n]["pubkey"] in (p["old"], p["pub"])
    }


def _save_new_keys(rows):
    atomic_write_new(_new_keys_path(), json.dumps(rows), 0o600)


def _with_new_keys(text):
    """The stripped configuration plus the keys being tried."""
    for p in _new_keys().values():
        spare = p["ip"] + "/32"
        known = re.compile(
            r"^(PublicKey\s*=\s*%s\n(?:(?!\[).*\n)*?AllowedIPs\s*=\s*[^\n]+)" % re.escape(p["pub"]), re.M
        )
        if known.search(text):
            text = known.sub(lambda m, spare=spare: m.group(1) + ", " + spare, text, count=1)
        else:
            text = text.rstrip("\n") + "\n\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s\n" % (
                p["pub"], p["psk"], spare,
            )  # fmt: skip
    return text


def _client_settings(name):
    """The device's profile as checked fields, without keys of its own."""
    with open(os.path.join(CONFDIR, name + ".conf")) as f:
        rows = [ln.partition("=") for ln in f.read().splitlines() if "=" in ln]
    got = {k.strip().lower(): v.strip() for k, _, v in rows}

    def items(key, parse):
        out = []
        for item in got.get(key, "").split(","):
            with contextlib.suppress(ValueError):  # DNS may also hold a search domain
                out.append(str(parse(item.strip())))
        return out

    mtu, alive = (
        int(got.get(k, "")) if got.get(k, "").isdigit() else 0 for k in ("mtu", "persistentkeepalive")
    )
    return {
        "addresses": items("address", ipaddress.ip_interface),
        "dns": items("dns", ipaddress.ip_address),
        "mtu": mtu if 1280 <= mtu <= 1500 else 0,
        "keepalive": alive if 0 < alive < 65536 else 0,
        "allowed": items("allowedips", lambda t: ipaddress.ip_network(t, strict=False)),
        "server": {"endpoint": got.get("endpoint", ""), "public_key": got.get("publickey", "")},
    }


def _device_and_key(args, count):
    name = need_name(args)
    if len(args) != count or not re.fullmatch(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=", args[1]):
        die("that is not a WireGuard public key")
    device = next((c for c in clients() if c["name"] == name), None)
    if not device:
        die("no such client")
    if not device["enabled"]:
        die("%s is switched off" % name)
    return name, args[1], device


def cmd_client_settings(args):
    name = need_name(args)
    if not client_exists(name):
        die("no such client")
    print(json.dumps(_client_settings(name)))


def cmd_client_key_prepare(args):
    """NAME PUBKEY: let a device's new key in on a spare address for ten minutes."""
    name, pub, device = _device_and_key(args, 2)
    rows = _new_keys()
    rows.pop(name, None)
    with open(_wg_conf_path()) as f:
        text = f.read()
    taken = {c["pubkey"] for c in clients()} | {p["pub"] for p in rows.values()}
    if pub in taken or pub == _server_public_key(text):
        die("that key is already in use")
    if len(rows) >= 20:
        die("too many devices are changing their key; try again in ten minutes")
    found = _client_settings(name)
    with _all_or_nothing(_new_keys_path()):
        _save_new_keys(rows)  # without this device's earlier try, so its address is free again
        spare = str(ipaddress.IPv4Address(_free_client_ip(text)))
        rows[name] = {
            "pub": pub,
            "psk": _wg_key("genpsk"),
            "ip": spare,
            "until": int(time.time()) + NEW_KEY_SECS,
            "old": device["pubkey"],
        }
        _save_new_keys(rows)
        _sync_wireguard()
    found |= {"final": found["addresses"], "addresses": [spare + "/32"], "preshared_key": rows[name]["psk"]}
    print(json.dumps(found))


def cmd_client_key_confirm(args):
    """NAME PUBKEY SOURCE: the new key becomes the device's key and the old one ends. SOURCE is where
    the request came from: only the spare address proves that the new tunnel works."""
    name, pub, device = _device_and_key(args, 3)
    rows = _new_keys()
    p = rows.get(name)
    if not p or p["pub"] != pub:
        die("that key is not waiting; start again")
    if args[2] != p["ip"]:
        die("the confirmation did not come through the new connection")
    if device["pubkey"] == pub:  # the first answer was lost
        print(json.dumps({"ok": True, "old": p["old"]}))
        return
    files, home_copy = _client_files(name), _home_profile(name)
    if home_copy and not os.path.isfile(home_copy):
        home_copy = ""
    with open(files["server"]) as f:
        text = f.read()
    with open(files["list"]) as f:
        listed = f.read()
    with open(files["profile"]) as f:
        profile = f.read()
    span = _client_block(text, name) or die("%s has no entry in %s" % (name, files["server"]))
    block = _set_line(text[span[0] : span[1]], "Peer", "PublicKey", pub)
    block = _set_line(block, "Peer", "PresharedKey", p["psk"]).rstrip("\n") + "\n"
    profile = _set_line(_set_line(profile, "Interface", "PrivateKey", ""), "Peer", "PresharedKey", p["psk"])
    with _all_or_nothing(*files.values(), _new_keys_path(), *([home_copy] if home_copy else [])):
        atomic_write(files["server"], text[: span[0]] + block + text[span[1] :])
        atomic_write(
            files["list"],
            re.sub(r"(?m)^(%s) \S+" % re.escape(name), lambda m: m.group(1) + " " + pub, listed),
        )
        for path in (files["profile"], home_copy):
            if path:
                atomic_write(path, profile)
        os.makedirs(os.path.join(WGDIR, "keys"), 0o700, exist_ok=True)
        atomic_write_new(files["pub"], pub + "\n", 0o600)
        atomic_write_new(files["psk"], p["psk"] + "\n", 0o600)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(files["priv"])
        p["until"] = int(time.time()) + NEW_KEY_AFTER
        _save_new_keys(rows)
        _sync_wireguard()
    print(json.dumps({"ok": True, "old": p["old"]}))


def _end_new_keys():
    """Every half minute: a key that was not confirmed in time stops working."""
    with contextlib.suppress(FileNotFoundError, ValueError), open(_new_keys_path()) as f:
        rows, valid = json.load(f), _new_keys()
        if len(valid) != len(rows):
            _save_new_keys(valid)
            _sync_wireguard()


def cmd_info(_):
    print(json.dumps(settings()))


def parse_systemd_time(text):
    """Epoch seconds for a systemd timestamp ("Mon 2026-12-12 09:41:03 UTC"),
    or None when it does not parse (e.g. empty when the unit never started)."""
    text = (text or "").strip()
    if not text:
        return None
    for fmt in ("%a %Y-%m-%d %H:%M:%S %Z", "%a %Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.datetime.strptime(text, fmt)
        except ValueError:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.datetime.now().astimezone().tzinfo)
        return int(dt.timestamp())
    return None


def cmd_status(_):
    a = run([SYSTEMCTL, "is-active", "wg-quick@" + IFACE]).stdout.strip()
    s = run(
        [
            SYSTEMCTL,
            "show",
            "wg-quick@" + IFACE,
            "--property=ActiveState,SubState,ActiveEnterTimestamp,Result",
        ]
    ).stdout
    props = dict(ln.split("=", 1) for ln in s.splitlines() if "=" in ln)
    health = wireguard_health()
    expected = expected_peers()
    since = parse_systemd_time(props.get("ActiveEnterTimestamp", ""))
    print(
        json.dumps(
            {
                "active": a,
                "unit": "wg-quick@" + IFACE,
                **props,
                "interface": health["interface"],
                "port": health["port"],
                "configured_port": configured_port(),
                "peer_count": health["peer_count"],
                "expected_peers": len(expected) if expected is not None else None,
                "latest_handshake": health["latest_handshake"],
                # Counter sums over every peer, from the same `wg show dump`
                # parse as the counts above: since the interface came up.
                "traffic_rx": sum(p["rx"] for p in health["peers"]),
                "traffic_tx": sum(p["tx"] for p in health["peers"]),
                "since": since,
                "ip_forward": ip_forward_on(),
            }
        )
    )


def wait_until_back(expected):
    """Poll until the restarted interface is usable again (see restart_problem).
    Returns (health, problem); problem is None when WireGuard is verified."""
    deadline = time.monotonic() + RESTART_VERIFY_SECS
    health = wireguard_health()
    while restart_problem(health, expected) is not None and time.monotonic() < deadline:
        time.sleep(RESTART_VERIFY_INTERVAL)
        health = wireguard_health()
    return health, restart_problem(health, expected)


def verify_restart(expected):
    """The healthy state after a restart, or die describing what is still missing."""
    health, problem = wait_until_back(expected)
    if problem is not None:
        die("restart finished but WireGuard is not verified: " + problem, 1)
    return health


def restart_checked():
    """The verified restart, for callers that must not exit on failure (restore):
    returns (health, expected, problem); problem is None when WireGuard is back."""
    expected = expected_peers()
    r = run([SYSTEMCTL, "restart", "wg-quick@" + IFACE], timeout=60)
    if r.returncode != 0:
        return None, expected, "restart failed: " + (r.stderr.strip() or "exit %d" % r.returncode)[-300:]
    health, problem = wait_until_back(expected)
    if problem is not None:
        problem = "restart finished but WireGuard is not verified: " + problem
    return health, expected, problem


def cmd_restart(_):
    expected = expected_peers()
    r = run([SYSTEMCTL, "restart", "wg-quick@" + IFACE], timeout=60)
    if r.returncode != 0:
        die("restart failed: " + r.stderr.strip()[-500:], 1)
    health = verify_restart(expected)
    print(
        json.dumps(
            {
                "ok": True,
                "unit": "wg-quick@" + IFACE,
                "verified": True,
                "port": health["port"],
                "peer_count": health["peer_count"],
                "expected_peers": len(expected) if expected is not None else None,
            }
        )
    )


# ------------------------------------------------------------------ backup and restore
# One archive: manifest.json plus files under fixed "areas", each mapped to a place on
# this server. Archives are only ever read into memory and written by our own code:
# nothing is extracted with tarfile, and nothing from an archive reaches a command line.
#
#   wireguard/<rel>          -> WGDIR (wg0.conf, keys, configs/, clients.txt)
#   home-configs/<name>.conf -> <PROFILE_HOME>/configs (copies of client profiles)
#   state/<file>             -> the app's state (network.json, clients.json, admin.json)
#   settings/opsdesk-vpn     -> DEFAULTS_FILE
#   settings/server.conf     -> SERVER_CONF
SERVER_ARC = "settings/server.conf"
STATE_DIR = "/var/lib/opsdesk-vpn"
BACKUP_DIR = "/var/lib/opsdesk-vpn/backups"
ROOT_OWNER = (0, 0)
BACKUP_FORMAT = "opsdesk-vpn-backup"
BACKUP_FORMAT_VERSION = 2
BACKUP_MAX_UPLOAD = 32 * 1024 * 1024  # compressed
BACKUP_MAX_TOTAL = 128 * 1024 * 1024  # uncompressed (older backups may carry up to 48 MiB of flow history)
BACKUP_MAX_FILE = 8 * 1024 * 1024
BACKUP_MAX_MEMBERS = 4096
KEEP_PRE_RESTORE = 5
UPLOAD_MAX_AGE = 3600
STATE_FILES = ("network.json", "clients.json", "admin.json")
# Older backups may carry files of removed features (the traffic map, sites put online): accepted, never
# restored.
LEGACY_STATE_FILES = ("flow-history.db", "online.json")
LEGACY_ARC = "online/sites.json"
LEGACY_STATE_MAX = 48 * 1024 * 1024
AREAS = ("wireguard", "home-configs", "state", "settings", "links", "online")
LINK_ARC_RE = re.compile(r"links/([1-9]\d?)\.key\Z")
# Restoring a backup without these keeps the current ones (never locks you out).
NEVER_REMOVE = {"state/admin.json", "settings/opsdesk-vpn", SERVER_ARC}
BACKUP_ID_RE = re.compile(r"^(upload|pre-restore)-\d{8}-\d{6}-[0-9a-f]{8}\Z")
COMPONENT_RE = re.compile(r"^[A-Za-z0-9@_.+=,~-]{1,128}\Z")
SAFE_ARG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~-]{0,62}\Z")


class BackupError(Exception):
    pass


def parse_kv_text(text):
    out = {}
    for ln in text.splitlines():
        ln = ln.strip()
        if ln and not ln.startswith("#") and "=" in ln:
            k, v = ln.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def home_configs_dir(sv):
    """<PROFILE_HOME>/configs when PROFILE_HOME is a plain absolute path to an existing
    directory, else ""."""
    home = sv.get("PROFILE_HOME", "")
    if not re.fullmatch(r"^/[A-Za-z0-9._/-]{1,200}$", home) or ".." in home.split("/"):
        return ""
    if not os.path.isdir(home) or os.path.islink(home):
        return ""
    return os.path.join(home, "configs")


def target_path(arc, home):
    """Where an archive file goes on this server (None: nowhere, e.g. no profile home)."""
    area, _, rel = arc.partition("/")
    if area == "wireguard":
        return os.path.join(WGDIR, rel)
    if area == "home-configs":
        return os.path.join(home, rel) if home else None
    if area == "state":
        if rel in LEGACY_STATE_FILES:
            return None
        return NET_STATE_FILE if rel == "network.json" else os.path.join(STATE_DIR, rel)
    if area == "settings":
        return SERVER_CONF if rel == "server.conf" else DEFAULTS_FILE
    if area == "links":
        return os.path.join(LINK_KEYS, rel)
    return None


def kept_on_restore(arc):
    """A restore never removes these: a backup from before they were saved must not lose them."""
    return arc in NEVER_REMOVE or arc.startswith("links/")


def backup_content_ok(arc, data):
    """The strict content check for the files that have one."""
    if arc.startswith("links/"):
        return bool(re.fullmatch(rb"[A-Za-z0-9+/]{43}=(\n[A-Za-z0-9+/]{43}=)?\n?", data))
    return True


def valid_components(parts):
    return bool(parts) and all(COMPONENT_RE.match(p) and p not in (".", "..") for p in parts)


def canonical_arc(name):
    """The area/relative name for an archive member, or raise BackupError."""
    if name.startswith("/"):
        raise BackupError("%s: absolute path" % name)
    parts = name.split("/")
    if ".." in parts:
        raise BackupError("%s: path goes outside the backup (..)" % name)
    if not valid_components(parts) or len(parts) > 6:
        raise BackupError("%s: unexpected file name" % name)
    area = parts[0]
    ok = (
        (area == "wireguard" and len(parts) >= 2)
        or (area == "home-configs" and len(parts) == 2 and parts[1].endswith(".conf"))
        or (area == "state" and len(parts) == 2 and parts[1] in STATE_FILES + LEGACY_STATE_FILES)
        or (area == "settings" and parts[1:] in (["opsdesk-vpn"], ["server.conf"]))
        or bool((m := LINK_ARC_RE.match(name)) and int(m[1]) <= LINK_MAX)
        or name == LEGACY_ARC
    )
    if not ok:
        raise BackupError("%s: not part of a backup" % name)
    return name


def member_kind(m):
    if m.issym():
        return "symlink"
    if m.islnk():
        return "hard link"
    if m.ischr() or m.isblk():
        return "device file"
    if m.isfifo():
        return "FIFO"
    return "special file"


def read_archive(data):
    """Validate a backup archive held in memory. Returns {"legacy", "manifest",
    "files": {arc: {"data", "mode", "mtime"}}}; raises BackupError saying what is wrong."""
    if len(data) > BACKUP_MAX_UPLOAD:
        raise BackupError("archive is larger than %d MiB" % (BACKUP_MAX_UPLOAD // 1048576))
    if data[:2] != b"\x1f\x8b":
        raise BackupError("not a .tar.gz archive")
    raw, dirs, manifest_raw, total, count = {}, [], None, 0, 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for m in tar:
                count += 1
                if count > BACKUP_MAX_MEMBERS:
                    raise BackupError("too many files in the archive (over %d)" % BACKUP_MAX_MEMBERS)
                name = m.name
                if name.startswith("/"):
                    raise BackupError("%s: absolute path" % name)
                if ".." in name.split("/"):
                    raise BackupError("%s: path goes outside the backup (..)" % name)
                if m.isdir():
                    dirs.append(name.rstrip("/"))
                    continue
                if not m.isreg():
                    raise BackupError("%s: %s not allowed" % (name, member_kind(m)))
                limit = LEGACY_STATE_MAX if name.startswith("state/flow-") else BACKUP_MAX_FILE
                if m.size > limit:
                    raise BackupError("%s: file larger than %d MiB" % (name, limit // 1048576))
                total += m.size
                if total > BACKUP_MAX_TOTAL:
                    raise BackupError("archive unpacks to more than %d MiB" % (BACKUP_MAX_TOTAL // 1048576))
                if name in raw or (name == "manifest.json" and manifest_raw is not None):
                    raise BackupError("%s: appears twice" % name)
                f = tar.extractfile(m)
                content = f.read(m.size + 1) if f else b""
                if len(content) != m.size:
                    raise BackupError("%s: truncated" % name)
                if name == "manifest.json":
                    manifest_raw = content
                else:
                    raw[name] = {"data": content, "mode": m.mode & 0o777, "mtime": int(m.mtime)}
    except BackupError:
        raise
    except (tarfile.TarError, EOFError, OSError, ValueError, zlib.error) as e:
        raise BackupError("archive is damaged or not a tar.gz: %s" % e) from e
    if manifest_raw is None:
        raise BackupError("not an OpsDesk VPN backup (no manifest.json)")
    for d in dirs:
        if not (d in AREAS or (d.split("/")[0] == "wireguard" and valid_components(d.split("/")))):
            raise BackupError("%s: not part of a backup" % d)
    files = {}
    for name, f in raw.items():
        arc = canonical_arc(name)
        if arc in files:
            raise BackupError("%s: appears twice" % name)
        if not backup_content_ok(arc, f["data"]):
            raise BackupError("%s: the content is not what this file holds" % arc)
        files[arc] = f
    manifest = check_manifest(manifest_raw, files)
    text = files.get(SERVER_ARC, {}).get("data", b"").decode("utf-8", "replace")
    server = parse_kv_text(text)
    if not server:
        raise BackupError("no server settings (settings/server.conf) in the backup")
    dev = server.get("INTERFACE", "wg0")
    if not INTERFACE_RE.fullmatch(dev):
        raise BackupError("bad INTERFACE in the backup's server settings")
    if "wireguard/%s.conf" % dev not in files:
        raise BackupError("no WireGuard config (%s.conf) in the backup" % dev)
    return {"manifest": manifest, "files": files, "server": server}


def check_manifest(manifest_raw, files):
    try:
        man = json.loads(manifest_raw.decode("utf-8"))
    except UnicodeDecodeError, ValueError:
        raise BackupError("manifest.json is not valid JSON") from None
    if not isinstance(man, dict) or man.get("format") != BACKUP_FORMAT:
        raise BackupError("not an OpsDesk VPN backup (manifest format)")
    ver = man.get("format_version")
    if not isinstance(ver, int) or ver < 1:
        raise BackupError("manifest has no valid format_version")
    if ver > BACKUP_FORMAT_VERSION:
        raise BackupError(
            "backup format %d is newer than this app understands (%d)" % (ver, BACKUP_FORMAT_VERSION)
        )
    listed = man.get("files")
    if not isinstance(listed, list) or not all(isinstance(e, dict) for e in listed):
        raise BackupError("manifest has no file list")
    seen = set()
    for e in listed:
        path, digest, size = e.get("path"), e.get("sha256"), e.get("size")
        if not isinstance(path, str) or path in seen:
            raise BackupError("manifest lists a file twice or without a path")
        seen.add(path)
        if path not in files:
            raise BackupError("%s: in the manifest but missing from the archive" % path)
        data = files[path]["data"]
        if size != len(data):
            raise BackupError("%s: size does not match the manifest" % path)
        if digest != hashlib.sha256(data).hexdigest():
            raise BackupError("%s: checksum does not match the manifest" % path)
    extra = sorted(set(files) - seen)
    if extra:
        raise BackupError("%s: in the archive but not in the manifest" % extra[0])
    for k in ("server", "app_version"):
        if not isinstance(man.get(k, ""), str):
            raise BackupError("manifest %s is not text" % k)
    if not isinstance(man.get("created", 0), int):
        raise BackupError("manifest created time is not a number")
    return man


def read_regular(path):
    """Bytes and mode of a regular file, never following a symlink; None otherwise."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > BACKUP_MAX_FILE:
            raise BackupError("%s is larger than %d MiB" % (path, BACKUP_MAX_FILE // 1048576))
        return f.read(), st.st_mode & 0o777


def _portable_admin(data):
    """admin.json with its two-factor secret opened. Unreadable: left out, and two-factor is off
    after a restore instead of locking the admin out."""
    if b"enc:" not in data:
        return data
    admin = json.loads(data)
    sb = _secretbox()
    for key in ("totp", "totp_pending"):
        if isinstance(admin.get(key), dict):
            try:
                admin[key]["secret"] = sb.unseal(admin[key].get("secret") or "", "admin.totp", STATE_DIR)
            except sb.SecretError:
                admin.pop(key)
    return json.dumps(admin).encode()


def collect_current(home):
    """{arc: {"data", "mode", "path"}} for what a backup of this server holds now."""
    files = {}

    def take(arc, path):
        got = read_regular(path)
        if got is not None:
            files[arc] = {"data": got[0], "mode": got[1], "path": path}

    for area, top in (("wireguard", WGDIR),):
        for dirpath, dirnames, filenames in os.walk(top):
            dirnames[:] = sorted(d for d in dirnames if not os.path.islink(os.path.join(dirpath, d)))
            for fn in sorted(filenames):
                rel = os.path.relpath(os.path.join(dirpath, fn), top).split(os.sep)
                if valid_components(rel) and len(rel) <= 5:
                    take("/".join([area, *rel]), os.path.join(dirpath, fn))
    if home and os.path.isdir(home) and not os.path.islink(home):
        for fn in sorted(os.listdir(home)):
            if fn.endswith(".conf") and COMPONENT_RE.match(fn):
                take("home-configs/" + fn, os.path.join(home, fn))
    for fn in STATE_FILES:
        take("state/" + fn, target_path("state/" + fn, home))
    with contextlib.suppress(FileNotFoundError):
        for fn in sorted(os.listdir(LINK_KEYS)):
            arc = "links/" + fn
            m = LINK_ARC_RE.match(arc)
            if m and int(m[1]) <= LINK_MAX:
                take(arc, os.path.join(LINK_KEYS, fn))
    # A damaged file is left out: it would make the whole backup impossible to restore.
    for arc in [a for a, f in files.items() if not backup_content_ok(a, f["data"])]:
        logging.getLogger("opsdesk.helper").warning("backup: %s is damaged and was left out", arc)
        del files[arc]
    admin = files.get("state/admin.json")
    if admin:  # a backup must restore on another server, which has another key
        admin["data"] = _portable_admin(admin["data"])
    take("settings/opsdesk-vpn", DEFAULTS_FILE)
    take(SERVER_ARC, SERVER_CONF)
    if SERVER_ARC not in files and SERVER:
        files[SERVER_ARC] = {"data": render_server(SERVER).encode(), "mode": 0o644, "path": SERVER_CONF}
    return files


def count_clients(files):
    data = files.get("wireguard/configs/clients.txt", {}).get("data", b"")
    return [ln.split()[0] for ln in data.decode("utf-8", "replace").splitlines() if len(ln.split()) >= 4]


def build_archive(files, server, version, created=None):
    created = int(created or time.time())
    entries = [
        {
            "path": arc,
            "sha256": hashlib.sha256(f["data"]).hexdigest(),
            "size": len(f["data"]),
            "mode": "%04o" % f["mode"],
        }
        for arc, f in sorted(files.items())
    ]
    manifest = {
        "format": BACKUP_FORMAT,
        "format_version": BACKUP_FORMAT_VERSION,
        "app_version": version,
        "server": server,
        "created": created,
        "created_utc": datetime.datetime.fromtimestamp(created, datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "clients": len(count_clients(files)),
        "files": entries,
    }
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as tar:

        def add(name, data, mode):
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode, ti.mtime = len(data), mode, created
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = "root"
            tar.addfile(ti, io.BytesIO(data))

        add("manifest.json", (json.dumps(manifest, indent=1) + "\n").encode(), 0o600)
        for arc, f in sorted(files.items()):
            add(arc, f["data"], f["mode"])
    return buf.getvalue()


def parse_backup_args(args):
    out = {}
    for a in args:
        k, sep, v = a.partition("=")
        if not sep or k not in ("id", "server", "version"):
            die("bad backup argument %r" % a)
        if k == "id" and not BACKUP_ID_RE.match(v):
            die("bad backup id")
        if k in ("server", "version") and not SAFE_ARG_RE.match(v):
            die("bad %s" % k)
        out[k] = v
    return out


def default_server_name():
    name = re.sub(r"[^A-Za-z0-9._-]", "-", socket.gethostname())[:63]
    return name if SAFE_ARG_RE.match(name) else "server"


def backup_dir():
    """The root-only backup directory (created 0700 when missing); refuses anything
    that is not a real directory owned by root."""
    with contextlib.suppress(FileExistsError):
        os.mkdir(BACKUP_DIR, 0o700)
    st = os.lstat(BACKUP_DIR)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != ROOT_OWNER[0]:
        die("refusing %s: not a directory owned by root" % BACKUP_DIR)
    os.chmod(BACKUP_DIR, 0o700)
    return BACKUP_DIR


def new_backup_id(kind):
    return "%s-%s-%s" % (kind, time.strftime("%Y%m%d-%H%M%S"), os.urandom(4).hex())


def save_backup(backup_id, data):
    path = os.path.join(backup_dir(), backup_id + ".tar.gz")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    return path


def load_backup(backup_id):
    if not BACKUP_ID_RE.match(backup_id or ""):
        die("bad backup id")
    path = os.path.join(backup_dir(), backup_id + ".tar.gz")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        die("no such backup: %s" % backup_id)
    except OSError as e:  # a symlink or an unreadable file is never a backup
        die("backup unreadable (%s): %s" % (backup_id, e))
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            die("no such backup: %s" % backup_id)
        return f.read(BACKUP_MAX_UPLOAD + 1)


def stored_backups(kind):
    """Ids of stored backups of one kind, oldest first."""
    d = backup_dir()
    found = []
    for fn in os.listdir(d):
        bid = fn[: -len(".tar.gz")] if fn.endswith(".tar.gz") else ""
        if BACKUP_ID_RE.match(bid) and bid.startswith(kind + "-"):
            with contextlib.suppress(FileNotFoundError):
                found.append((os.lstat(os.path.join(d, fn)).st_mtime_ns, bid))
    return [bid for _, bid in sorted(found)]


def rotate_pre_restore(keep=None):
    """Keep only the newest KEEP_PRE_RESTORE automatic pre-restore backups."""
    keep = KEEP_PRE_RESTORE if keep is None else keep
    ids = stored_backups("pre-restore")
    for old in ids[: max(0, len(ids) - keep)]:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(BACKUP_DIR, old + ".tar.gz"))


def prune_uploads():
    now = time.time()
    for bid in stored_backups("upload"):
        p = os.path.join(BACKUP_DIR, bid + ".tar.gz")
        with contextlib.suppress(FileNotFoundError):
            if now - os.lstat(p).st_mtime > UPLOAD_MAX_AGE:
                os.unlink(p)


def wg_private_key(files, dev):
    data = files.get("wireguard/%s.conf" % dev, {}).get("data", b"").decode("utf-8", "replace")
    m = re.search(r"^\s*PrivateKey\s*=\s*(\S+)", data, re.M)
    return hashlib.sha256(m.group(1).encode()).hexdigest() if m else ""


def backup_preview(parsed, backup_id="", size=0, sha256=""):
    """What the backup holds and what restoring it would change, without secrets."""
    files, man, bsv = parsed["files"], parsed["manifest"], parsed["server"]
    home = home_configs_dir(bsv) or home_configs_dir(SERVER)
    current = collect_current(home)
    areas = sorted({a.split("/")[0] for a in files})
    now_clients, bk_clients = count_clients(current), count_clients(files)
    added = sorted(a for a in files if a not in current)
    changed = sorted(a for a in files if a in current and current[a]["data"] != files[a]["data"])
    removed = sorted(
        a for a in current if a.split("/")[0] in areas and a not in files and not kept_on_restore(a)
    )
    cur_sv = parse_kv_text(current.get(SERVER_ARC, {}).get("data", b"").decode("utf-8", "replace"))
    created = man.get("created") or max((f["mtime"] for f in files.values()), default=0)
    dev_now, dev_bk = cur_sv.get("INTERFACE", "wg0"), bsv.get("INTERFACE", "wg0")
    return {
        "id": backup_id,
        "sha256": sha256,
        "server": man.get("server", ""),
        "app_version": man.get("app_version", ""),
        "format_version": man.get("format_version", 0),
        "created": int(created),
        "size": size,
        "clients": len(bk_clients),
        "client_names": bk_clients,
        "clients_now": len(now_clients),
        "clients_added": sorted(set(bk_clients) - set(now_clients)),
        "clients_removed": sorted(set(now_clients) - set(bk_clients)),
        "areas": areas,
        "files": len(files),
        "files_added": added,
        "files_changed": changed,
        "files_removed": removed,
        "unchanged": len(files) - len(added) - len(changed),
        "settings_changed": [
            {"key": k, "now": cur_sv.get(k, ""), "backup": bsv.get(k, "")}
            for k in SERVER_KEYS
            if cur_sv.get(k, "") != bsv.get(k, "")
        ],
        "server_key_changed": wg_private_key(current, dev_now) != wg_private_key(files, dev_bk),
        "skipped": sorted(a for a in files if target_path(a, home) is None),
    }


def mode_for(arc, recorded):
    if arc == "state/network.json" or arc.startswith("settings/"):
        return 0o644
    if arc.startswith(("state/", "links/")):
        return 0o600
    return (recorded & 0o777) or 0o600


def web_user_owner(name="opsdesk-vpn"):
    """(uid, gid) of the unprivileged web user (the image runs the web UI as it), or None."""
    import pwd

    try:
        pw = pwd.getpwnam(name)
    except KeyError:
        return None
    return pw.pw_uid, pw.pw_gid


def owner_for(arc, home):
    """(uid, gid) a restored file gets: the home owner for profile copies, the state
    directory's owner for app state, root for everything else."""
    if arc.startswith("home-configs/"):
        st = os.stat(home if os.path.isdir(home) else os.path.dirname(home))
        return st.st_uid, st.st_gid
    web_files = ("state/admin.json", "state/clients.json")
    if arc in web_files and os.path.isdir(STATE_DIR):
        ids = web_user_owner()
        if ids:
            return ids
        st = os.stat(STATE_DIR)
        return st.st_uid, st.st_gid
    return ROOT_OWNER


def ensure_dirs(path, stop, mode, owner):
    """Create missing directories from `stop` down to dirname(path)."""
    d = os.path.dirname(path)
    missing = []
    while d and not os.path.isdir(d) and d != stop and d != os.path.dirname(d):
        missing.append(d)
        d = os.path.dirname(d)
    for d in reversed(missing):
        os.mkdir(d, mode)
        os.chown(d, *owner)


def area_root(arc, home):
    area = arc.split("/")[0]
    return {"wireguard": WGDIR, "home-configs": home}.get(area) or os.path.dirname(
        target_path(arc, home) or "/"
    )


def apply_files(files, home, areas, keep=()):
    """Make the server's files in `areas` match `files`: stage every file in a temp file
    next to its target (owner and mode set, synced), rename them all into place, then
    remove files the backup does not have. Raises on any error (the caller rolls back)."""
    current = collect_current(home)
    staged = []
    try:
        for arc, f in sorted(files.items()):
            path = target_path(arc, home)
            if path is None:
                continue
            owner = owner_for(arc, home)
            if arc.split("/")[0] in ("wireguard", "home-configs", "links"):
                ensure_dirs(
                    path,
                    os.path.dirname(area_root(arc, home)),
                    0o755 if arc.startswith("home-configs/") else 0o700,
                    owner,
                )
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".opsdesk-vpn-restore-")
            staged.append((tmp, path))
            with os.fdopen(fd, "wb") as t:
                t.write(f["data"])
                t.flush()
                os.fchown(t.fileno(), *owner)
                os.fchmod(t.fileno(), mode_for(arc, f["mode"]))
                os.fsync(t.fileno())
    except BaseException:
        for tmp, _ in staged:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
        raise
    done = 0
    try:
        for tmp, path in staged:
            os.replace(tmp, path)
            done += 1
    finally:
        for tmp, _ in staged[done:]:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
    removed = []
    for arc, f in sorted(current.items()):
        if arc.split("/")[0] in areas and arc not in files and arc not in keep:
            os.unlink(f["path"])
            removed.append(arc)
    return removed


def reload_server():
    global SERVER, IFACE
    SERVER = load_server()
    iface = SERVER.get("INTERFACE", "wg0")
    IFACE = iface if INTERFACE_RE.fullmatch(iface) else "wg0"


def save_server(changes):
    """Write server.conf with `changes`; the previous file stays as server.conf.bak. Returns its name."""
    text = render_server({**load_server(), **changes})
    os.makedirs(os.path.dirname(SERVER_CONF), 0o755, exist_ok=True)
    backup = ""
    with contextlib.suppress(FileNotFoundError), open(SERVER_CONF) as f:
        old = f.read()
        backup = os.path.basename(SERVER_CONF) + ".bak"
        atomic_write_new(SERVER_CONF + ".bak", old)
    atomic_write_new(SERVER_CONF, text)
    reload_server()
    return backup


HOST_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
CHECKIP_URL = "https://checkip.amazonaws.com"


def _key_values(args, allowed):
    out = {}
    for a in args:
        k, sep, v = a.partition("=")
        if not sep or k not in allowed or k in out:
            die("bad argument %r" % a[:60])
        out[k] = v.strip()
    return out


def _valid_host(text):
    if not HOST_RE.fullmatch(text or ""):
        die("The public address must be a name or an IPv4 address")
    return text


def _valid_port(text):
    if not str(text).isdigit() or not 1 <= int(text) <= 65535:
        die("The port must be 1-65535")
    return str(int(text))


def _default_route():
    """(interface, this machine's address on it) of the default route, or ("", "")."""
    r = run([IP, "-4", "route", "get", "1.1.1.1"], timeout=10)
    m = re.search(r"\bdev (\S+)(?:.*\bsrc ([0-9.]+))?", r.stdout)
    return (m.group(1), m.group(2) or "") if m else ("", "")


def _public_address(own):
    """What clients can connect to: this machine's address, or the router's when that is private."""
    try:
        if ipaddress.ip_address(own).is_global:
            return own
        with urllib.request.urlopen(CHECKIP_URL, timeout=6) as resp:  # noqa: S310 - fixed https URL
            return str(ipaddress.IPv4Address(resp.read(64).decode("ascii", "replace").strip()))
    except OSError, ValueError:
        return ""


def _lan_networks():
    r = run([IP, "-4", "-o", "addr", "show"], timeout=10)
    found = re.findall(r"^\d+: (\S+)\s+inet ([0-9.]+/\d+)", r.stdout, re.M)
    return [(dev, ipaddress.ip_interface(a).network) for dev, a in found if dev != "lo"]


def _taken_networks():
    host = host_interface()
    return [n for _, n in _lan_networks()] + ([host.network] if host else [])


def _pick_subnet():
    taken = _taken_networks()
    for _ in range(50):
        net = ipaddress.ip_network(
            "10.%d.%d.0/24" % (os.urandom(1)[0] % 200 + 20, os.urandom(1)[0] % 250 + 1)
        )
        if not any(net.overlaps(t) for t in taken):
            return str(net)
    return ""


def server_configured():
    return bool(SERVER) and os.path.exists(_wg_conf_path())


def cmd_server_settings(_):
    """The server's settings for the interface, or what to propose when there is no VPN yet."""
    if server_configured():
        out = {k.lower(): SERVER.get(k, "") for k in SERVER_KEYS}
        answer = {"configured": True, "settings": out, "interfaces": []}
        print(json.dumps({**answer, "published_port": published_port()}))
        return
    dev, own = _default_route()
    host = host_interface()
    own = str(host.ip) if host else own
    print(
        json.dumps(
            {
                "configured": False,
                "published_port": published_port(),
                "settings": {
                    "host": _public_address(own),
                    "port": published_port() or "51820",
                    "subnet": _pick_subnet(),
                    "lan_interface": dev,
                },
                "interfaces": [{"name": d, "network": str(n)} for d, n in _lan_networks()],
            }
        )
    )


def cmd_server_ready(_):
    print(json.dumps({"configured": server_configured()}))


def cmd_app_restart(_):
    """Restart the web interface in 2 seconds (after the answer to the request that asked), so that
    it also listens on a VPN address that did not exist when it started."""
    restart = [SYSTEMCTL, "restart", "opsdesk-vpn.service"]
    if not IN_CONTAINER:  # in the container, docker/systemctl waits by itself
        restart = ["/usr/bin/systemd-run", "--on-active=2", "--timer-property=AccuracySec=200ms", *restart]
    r = run(restart, timeout=15)
    if r.returncode != 0:
        die(r.stderr.strip()[-300:] or "the restart was refused", 1)
    print(json.dumps({"ok": True}))


def cmd_server_settle(_):
    """After a backup was restored on a new machine: use this machine's network card and addresses
    instead of the old server's, and start WireGuard at boot."""
    if not server_configured():
        die("There is no VPN on this server yet")
    if SERVER.get("LAN_INTERFACE") not in [d for d, _ in _lan_networks()]:
        dev, _own = _default_route()
        if not dev:
            die("This server has no network connection to the internet")
        save_server({"LAN_INTERFACE": dev})
    r = run([SYSTEMCTL, "enable", "wg-quick@" + IFACE], timeout=60)
    if r.returncode != 0:
        die("WireGuard will not start at boot: " + r.stderr.strip()[-300:], 1)
    _open_ufw(SERVER.get("PORT") or "51820")
    print(json.dumps({"ok": True}))


def _start_wireguard():
    r = run([SYSTEMCTL, "enable", "--now", "wg-quick@" + IFACE], timeout=60)
    if r.returncode != 0 or wg_dump_text() is None:
        run([SYSTEMCTL, "disable", "--now", "wg-quick@" + IFACE], timeout=60)
        raise RuntimeError(
            "WireGuard did not start: " + (r.stderr.strip()[-300:] or "see journalctl -u wg-quick@" + IFACE)
        )


def _open_ufw(port):
    """A ufw that is on would keep clients out. True when a rule was added."""
    ufw = shutil.which("ufw", path="/usr/sbin:/usr/bin")
    if not ufw or "Status: active" not in run([ufw, "status"], timeout=20).stdout:
        return False
    return run([ufw, "allow", "%s/udp" % port], timeout=20).returncode == 0


def cmd_server_init(args):
    """Create this server's VPN: keys, <iface>.conf, server.conf; then start WireGuard. Refuses when
    there is one already; a failure leaves nothing behind."""
    opts = _key_values(args, ("host", "lan", "port", "subnet"))
    conf = os.path.join(WGDIR, "wg0.conf")
    for p in (SERVER_CONF, conf):
        if os.path.exists(p):
            die("This machine already has a WireGuard server (%s)" % p)
    host, port = _valid_host(opts.get("host")), _valid_port(opts.get("port") or published_port() or "51820")
    lan = opts.get("lan", "")
    if lan not in [d for d, _ in _lan_networks()]:
        die("Choose the network interface that leads to the internet")
    try:
        net = ipaddress.IPv4Network(opts.get("subnet") or _pick_subnet())
    except ValueError:
        die("The VPN network must look like 10.8.0.0/24")
    if not net.is_private or not 16 <= net.prefixlen <= 29:
        die("The VPN network must be a private one, from /16 to /29")
    clash = [str(n) for n in _taken_networks() if net.overlaps(n)]
    if clash:
        die("The VPN network overlaps %s, which this server already uses" % clash[0])
    server_ip = str(net.network_address + 1)
    keys = os.path.join(WGDIR, "keys")
    listed = os.path.join(CONFDIR, "clients.txt")
    priv_path, pub_path = os.path.join(keys, "server_priv"), os.path.join(keys, "server_pub")
    try:
        with _all_or_nothing(conf, listed, priv_path, pub_path, SERVER_CONF):
            for d in (WGDIR, CONFDIR, keys):
                os.makedirs(d, 0o700, exist_ok=True)
            priv = _wg_key("genkey")
            atomic_write_new(priv_path, priv + "\n", 0o600)
            atomic_write_new(pub_path, _wg_key("pubkey", stdin=priv + "\n") + "\n", 0o600)
            text = "[Interface]\nPrivateKey = %s\nAddress = %s/%d\nMTU = 1420\nListenPort = %s\n"
            atomic_write_new(conf, text % (priv, server_ip, net.prefixlen, port), 0o600)
            atomic_write_new(listed, "", 0o600)
            save_server(
                {
                    "INTERFACE": "wg0",
                    "PORT": port,
                    "HOST": host,
                    "SUBNET": str(net),
                    "LAN_INTERFACE": lan,
                    "MTU": "1420",
                    "DNS1": server_ip,
                    "KEEPALIVE": "25",
                    "CLIENT_ALLOWED_IPS": "0.0.0.0/0, ::/0",
                }
            )
            _start_wireguard()
    except BaseException:
        reload_server()
        raise
    print(
        json.dumps(
            {
                "ok": True,
                "address": server_ip,
                "port": int(port),
                "firewall_opened": _open_ufw(port),
                "behind_router": not ipaddress.ip_address(lan_ip(lan) or "127.0.0.1").is_global,
            }
        )
    )


def _set_line(text, section, key, value):
    """`text` with KEY set to `value` in [section]; an empty value removes the line."""
    out, here, done = [], False, False
    for ln in text.splitlines():
        head = ln.strip()
        if head.startswith("["):
            if here and value and not done:  # the section ends without the key
                at = len(out)
                while at and not out[at - 1].strip():
                    at -= 1
                out.insert(at, "%s = %s" % (key, value))
                done = True
            here = head == "[%s]" % section and not done
        elif here and re.match(r"%s\s*=" % re.escape(key), head, re.I):
            if value and not done:
                out.append("%s = %s" % (key, value))
            done = True
            continue
        out.append(ln)
    if here and value and not done:
        out.append("%s = %s" % (key, value))
    return "\n".join(out) + "\n"


def _profile_line(text, section, key):
    here = False
    for ln in text.splitlines():
        if ln.strip().startswith("["):
            here = ln.strip() == "[%s]" % section
        elif here and re.match(r"%s\s*=" % re.escape(key), ln.strip(), re.I):
            return ln.split("=", 1)[1].strip()
    return ""


def _updated_profile(text, old, new):
    """A client's profile moved from the `old` server settings to the `new` ones. What was chosen for
    this client (another endpoint host, its AllowedIPs) stays."""
    host, _, port = _profile_line(text, "Peer", "Endpoint").rpartition(":")
    if host == old.get("HOST"):
        host = new["HOST"]
    if port == old.get("PORT"):
        port = new["PORT"]
    if host and port:
        text = _set_line(text, "Peer", "Endpoint", "%s:%s" % (host, port))
    text = _set_line(text, "Interface", "MTU", new["MTU"] if new["MTU"] != "1420" else "")
    if _profile_line(text, "Peer", "PersistentKeepalive") == old.get("KEEPALIVE", ""):
        text = _set_line(text, "Peer", "PersistentKeepalive", new["KEEPALIVE"])
    return text


def cmd_server_save(args):
    """Change the server's settings: host, port, mtu, keepalive, allowed (what full-tunnel clients
    send through the VPN). Applied live, and written into every client's profile."""
    if not server_configured():
        die("There is no VPN on this server yet")
    opts = _key_values(args, ("host", "port", "mtu", "keepalive", "allowed"))
    old = load_server()
    new = {**old, "MTU": old.get("MTU") or "1420", "KEEPALIVE": old.get("KEEPALIVE", "")}
    if "host" in opts:
        new["HOST"] = _valid_host(opts["host"])
    if "port" in opts:
        new["PORT"] = _valid_port(opts["port"])
    if "mtu" in opts:
        if not opts["mtu"].isdigit() or not 1280 <= int(opts["mtu"]) <= 9000:
            die("The MTU must be 1280-9000 (1420 is normal)")
        new["MTU"] = opts["mtu"]
    if "keepalive" in opts:
        if opts["keepalive"] not in ("", "0") and not (
            opts["keepalive"].isdigit() and int(opts["keepalive"]) <= 3600
        ):
            die("Keepalive must be a number of seconds up to 3600, or empty for none")
        new["KEEPALIVE"] = "" if opts["keepalive"] in ("", "0") else opts["keepalive"]
    if "allowed" in opts:
        try:
            asked = "" if "%" in opts["allowed"] else opts["allowed"]  # see valid_upstream
            nets = [str(ipaddress.ip_network(t.strip(), strict=False)) for t in asked.split(",")]
        except ValueError:
            die("Full-tunnel traffic must be networks separated by commas, such as 0.0.0.0/0, ::/0")
        new["CLIENT_ALLOWED_IPS"] = ", ".join(nets)
    conf = _wg_conf_path()
    profiles = {}
    for c in clients():
        path = os.path.join(CONFDIR, c["name"] + ".conf")
        with contextlib.suppress(OSError), open(path) as f:
            text = f.read()
            changed = _updated_profile(text, old, new)
            if changed != text:
                profiles[path] = (text, changed)
    homes = [_home_profile(os.path.basename(p)[: -len(".conf")]) for p in profiles]
    with _all_or_nothing(conf, SERVER_CONF, *profiles, *[h for h in homes if h]):
        with open(conf) as f:
            text = _set_line(f.read(), "Interface", "ListenPort", new["PORT"])
        atomic_write(conf, _set_line(text, "Interface", "MTU", new["MTU"]))
        for path, (before, after) in profiles.items():
            atomic_write(path, after)
            sync_home_copy(path, before, after)
        save_server(new)
        if old.get("MTU") != new["MTU"] and wg_dump_text() is not None:
            r = run([IP, "link", "set", "dev", IFACE, "mtu", new["MTU"]], timeout=10)
            if r.returncode != 0:
                raise RuntimeError("the MTU was refused: " + r.stderr.strip()[-200:])
        _sync_wireguard()
    if old.get("PORT") != new["PORT"]:
        _open_ufw(new["PORT"])
    names = sorted(os.path.basename(p)[: -len(".conf")] for p in profiles)
    print(json.dumps({"ok": True, "profiles_changed": names}))


def reapply_firewall():
    """Rebuild the app's firewall chains from the (restored) network.json."""
    apply_network(load_net_state())


def restore_files(parsed, home):
    """Write the backup, restart WireGuard (verified) and re-apply the app's firewall
    chains. Returns (health, expected, problem, notes); problem is None on success."""
    current = collect_current(home)
    files, notes = parsed["files"], []
    areas = {a.split("/")[0] for a in files}
    apply_files(files, home, areas, keep=NEVER_REMOVE | {a for a in current if kept_on_restore(a)})
    reload_server()
    health, expected, problem = restart_checked()
    # Also when the backup has no network.json: the restore then removed the current one.
    if problem is None and areas & {"state", "links"}:
        try:
            reapply_firewall()
        except SystemExit:
            notes.append("firewall chains not re-applied (see the VPN page)")
    return health, expected, problem, notes


def rollback(snapshot, areas, home):
    """Put back the pre-restore files and restart. Returns a short description."""
    try:
        apply_files(snapshot, home, areas)
    except (OSError, BackupError) as e:
        logging.getLogger("opsdesk.helper").error("restore rollback FAILED: %s: %s", type(e).__name__, e)
        return "rollback FAILED too (%s); restore the pre-restore backup by hand" % e
    reload_server()
    _health, _expected, problem = restart_checked()
    with contextlib.suppress(SystemExit):
        reapply_firewall()
    if problem:
        return "files rolled back, but WireGuard is not verified after rollback: %s" % problem
    return "rolled back; WireGuard verified on the previous files"


def restore_log(note):
    try:
        os.makedirs(os.path.dirname(ACTION_LOG), exist_ok=True)
        with open(ACTION_LOG, "a") as f:
            f.write("%s action=backup_restore %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S%z"), note))
    except OSError:
        pass


def cmd_backup_create(args):
    opts = parse_backup_args(args)
    home = home_configs_dir(SERVER)
    try:
        files = collect_current(home)
        data = build_archive(
            files, opts.get("server") or default_server_name(), opts.get("version", "unknown")
        )
    except BackupError as e:
        die("backup failed: %s" % e, 1)
    out_write(data)


def cmd_backup_stage(_):
    """Read an uploaded archive from stdin, validate it, keep it root-only for the
    confirm step and print the preview."""
    data = stdin_read(BACKUP_MAX_UPLOAD + 1)
    try:
        parsed = read_archive(data)
    except BackupError as e:
        die("backup rejected: %s" % e)
    prune_uploads()
    backup_id = new_backup_id("upload")
    save_backup(backup_id, data)
    print(json.dumps(backup_preview(parsed, backup_id, len(data), hashlib.sha256(data).hexdigest())))


def cmd_backup_preview(args):
    opts = parse_backup_args(args)
    data = load_backup(opts.get("id", ""))
    try:
        parsed = read_archive(data)
    except BackupError as e:
        die("backup rejected: %s" % e)
    print(json.dumps(backup_preview(parsed, opts["id"], len(data), hashlib.sha256(data).hexdigest())))


def cmd_backup_discard(args):
    opts = parse_backup_args(args)
    bid = opts.get("id", "")
    if not bid.startswith("upload-"):
        die("only uploaded backups can be discarded")
    with contextlib.suppress(FileNotFoundError):
        os.unlink(os.path.join(backup_dir(), bid + ".tar.gz"))
    print(json.dumps({"ok": True}))


def cmd_backup_restore(args):
    opts = parse_backup_args(args)
    data = load_backup(opts.get("id", ""))
    try:
        parsed = read_archive(data)
    except BackupError as e:
        die("backup rejected: %s" % e)
    home = home_configs_dir(parsed["server"]) or home_configs_dir(SERVER)
    # 1. Automatic backup of the current state, kept root-only under BACKUP_DIR.
    try:
        snapshot = collect_current(home)
        pre = new_backup_id("pre-restore")
        save_backup(
            pre,
            build_archive(
                snapshot, opts.get("server") or default_server_name(), opts.get("version", "unknown")
            ),
        )
    except (OSError, BackupError) as e:
        die("restore not started: could not take the automatic backup first (%s)" % e, 1)
    rotate_pre_restore()
    areas = {a.split("/")[0] for a in parsed["files"]} | {a.split("/")[0] for a in snapshot}
    # 2. Write the files, 3. verified restart; any failure rolls back to the snapshot.
    try:
        health, expected, problem, notes = restore_files(parsed, home)
    except Exception as e:  # anything at all: roll back, then report it
        logging.getLogger("opsdesk.helper").exception(
            "restore %s: writing files failed, rolling back", opts["id"]
        )
        problem, notes, health, expected = "writing files failed: %s" % e, [], None, None
    if problem is not None:
        how = rollback(snapshot, areas, home)
        restore_log("id=%s result=failed pre=%s" % (opts["id"], pre))
        die("restore failed: %s. %s (automatic backup %s)." % (problem, how, pre), 1)
    if opts["id"].startswith("upload-"):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(BACKUP_DIR, opts["id"] + ".tar.gz"))
    restore_log("id=%s result=ok pre=%s" % (opts["id"], pre))
    print(
        json.dumps(
            {
                "ok": True,
                "id": opts["id"],
                "pre_restore": pre,
                "files": len(parsed["files"]),
                "clients": len(count_clients(parsed["files"])),
                "unit": "wg-quick@" + IFACE,
                "port": health["port"] if health else None,
                "peer_count": health["peer_count"] if health else None,
                "expected_peers": len(expected) if expected is not None else None,
                "notes": notes,
            }
        )
    )


# ------------------------------------------------------------------ network tab
def atomic_write(path, content):
    """Write `content` to `path` atomically, keeping owner and mode."""
    st = os.stat(path)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".opsdesk-vpn-")
    with os.fdopen(fd, "w") as t:
        t.write(content)
    os.chown(tmp, st.st_uid, st.st_gid)
    os.chmod(tmp, st.st_mode & 0o7777)
    os.replace(tmp, path)


def private_lan(dev=None):
    """The server's own private network, or "": a rented server's network is the internet, and
    offering that as a LAN would route strangers' addresses into the VPN."""
    cidr = lan_cidr(dev or lan_dev())
    try:
        net = ipaddress.ip_network(cidr)
    except ValueError:
        return ""
    home = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    return cidr if 8 <= net.prefixlen <= 30 and any(net.subnet_of(h) for h in home) else ""


def valid_private_cidr(text):
    """Normalised private IPv4 CIDR, or die. Used for the LAN subnet setting."""
    try:
        net = ipaddress.ip_network((text or "").strip(), strict=False)
    except ValueError:
        die("bad LAN subnet %r (want a CIDR like 192.168.0.0/24)" % text)
    if not isinstance(net, ipaddress.IPv4Network) or not net.is_private or not (8 <= net.prefixlen <= 30):
        die("LAN subnet %r must be a private IPv4 CIDR (/8-/30)" % text)
    return str(net)


def detect_iptables():
    """The iptables binary actually in use. On a Debian system using nftables
    the `iptables` name resolves to the nft variant; a legacy setup resolves
    to iptables-legacy. Never guess: follow the executable that exists."""
    if IPTABLES:
        return IPTABLES
    for cand in IPTABLES_CANDIDATES:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    die("no iptables binary found")
    return ""  # unreachable; die() exits


def lan_dev():
    dev = SERVER.get("LAN_INTERFACE", "")
    return dev if re.fullmatch(r"^[a-zA-Z0-9_.@-]{1,15}$", dev or "") else ""


def wg_subnet():
    try:
        return str(ipaddress.IPv4Network(SERVER.get("SUBNET", ""), strict=False))
    except ValueError:
        return ""


def default_net_state():
    return {"lan_access": False, "lan_subnet": private_lan(), "client_to_client": False}


def load_net_state():
    st = default_net_state()
    try:
        with open(NET_STATE_FILE) as f:
            saved = json.load(f)
    except OSError, ValueError:
        return st
    if isinstance(saved, dict):
        st["lan_access"] = bool(saved.get("lan_access", False))
        st["client_to_client"] = bool(saved.get("client_to_client", False))
        if isinstance(saved.get("lan_subnet"), str) and saved["lan_subnet"]:
            st["lan_subnet"] = saved["lan_subnet"]
        for key in ("links", "exits"):  # nodes that offer their internet or LAN, and who uses which exit
            if isinstance(saved.get(key), dict) and saved[key]:
                st[key] = saved[key]
        if isinstance(saved.get("exit_home"), list):  # devices that may go out here while their exit is down
            st["exit_home"] = [str(d) for d in saved["exit_home"]]
    return st


def save_net_state(st):
    d = os.path.dirname(NET_STATE_FILE)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".network-")
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(st, indent=1, sort_keys=True) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, NET_STATE_FILE)


def net_summary(st):
    return "lan=%s(%s) c2c=%s" % (
        "on" if st["lan_access"] else "off",
        st["lan_subnet"] or "-",
        "on" if st["client_to_client"] else "off",
    )


def net_log(before, after, note=""):
    try:
        os.makedirs(os.path.dirname(ACTION_LOG), exist_ok=True)
        ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        with open(ACTION_LOG, "a") as f:
            f.write(
                ("%s action=net_apply before=%s after=%s %s\n" % (ts, before, after, note)).rstrip() + "\n"
            )
    except OSError:
        pass  # the app logs the user action too; a missing log dir must not fail an apply


def rule_plan(st, dev, docker_user, home=()):
    """iptables arguments for a desired network state, as (table, argv) lists.

    Pure: no subprocess calls, so every option combination is unit-tested.
    `home`: devices whose exit does not answer and that go out here meanwhile.
    The app owns OPSDESK-FWD (filter), OPSDESK-NAT and OPSDESK-DNS (nat); Docker's and
    other hand-made rules are never part of the plan."""
    fwd, nat, jumps = [], [], []
    sub, wgnet = st.get("lan_subnet", ""), wg_subnet()
    if dev and wgnet:
        # A device with an exit never gets this server's internet, whatever the routes say: just after a start
        # they are not there yet. Private networks stay as they are.
        ways = exit_ways(st, home)
        if ways:
            ips = {c["name"]: c["ip"] for c in clients()}
            here = ["-i", IFACE, "-o", dev]
            fwd += [["-A", FWD_CHAIN, "-s", wgnet, *here, "-d", net, "-j", "ACCEPT"] for net in DNS_KEEP]
            fwd += [["-A", FWD_CHAIN, "-s", ips[d], *here, "-j", "DROP"] for d in sorted(ways)]
        # Internet egress for VPN clients (their default route is the tunnel).
        # Owning these rules here means a new install works after a restart
        # without iptables-persistent.
        fwd.append(["-A", FWD_CHAIN, "-s", wgnet, "-i", IFACE, "-o", dev, "-j", "ACCEPT"])
        fwd.append(
            [
                "-A",
                FWD_CHAIN,
                "-i",
                dev,
                "-o",
                IFACE,
                "-d",
                wgnet,
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ]
        )
        nat.append(["-A", NAT_CHAIN, "-s", wgnet, "-o", dev, "-j", "MASQUERADE"])
    if st.get("lan_access") and dev and sub and wgnet:
        fwd.append(["-A", FWD_CHAIN, "-s", wgnet, "-i", IFACE, "-o", dev, "-d", sub, "-j", "ACCEPT"])
        fwd.append(
            [
                "-A",
                FWD_CHAIN,
                "-i",
                dev,
                "-o",
                IFACE,
                "-d",
                wgnet,
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ]
        )
        nat.append(["-A", NAT_CHAIN, "-s", wgnet, "-o", dev, "-d", sub, "-j", "MASQUERADE"])
    if st.get("client_to_client"):
        fwd.append(["-A", FWD_CHAIN, "-i", IFACE, "-o", IFACE, "-j", "ACCEPT"])
    # Reach our chain: from DOCKER-USER when Docker owns FORWARD's first jump
    # (its DROP policy would otherwise eat wg0->wg0 traffic), else FORWARD top.
    link_fwd, link_nat = link_rules(st, home)
    fwd, nat = link_fwd + fwd, link_nat + nat
    jumps.append((None, "DOCKER-USER" if docker_user else "FORWARD", FWD_CHAIN))
    jumps.append(("nat", "POSTROUTING", NAT_CHAIN))
    jumps.append(("nat", "PREROUTING", DNS_CHAIN))
    return {
        "create": [(None, ["-N", FWD_CHAIN]), ("nat", ["-N", NAT_CHAIN]), ("nat", ["-N", DNS_CHAIN])],
        "filter": fwd,
        "nat": nat,
        "dns": dns_rules(exit_ways(st, home)),
        "jumps": jumps,
    }


def _ipt(table, args, check=False):
    argv = [detect_iptables()] + (["-t", table] if table else []) + args
    r = run(argv)
    if check and r.returncode != 0:
        die(
            "iptables %s failed: %s"
            % (" ".join(args), (r.stderr.strip() or "exit %d" % r.returncode)[-300:]),
            1,
        )
    return r


def _ipt_replace_chain(table, chain, rules):
    """Swap `chain`'s rules for `rules` atomically with iptables-restore --noflush (declaring
    the chain empties it inside the same commit). False when that is not possible."""
    restore = detect_iptables() + "-restore"
    if not os.path.exists(restore) or any(" " in a or not a for r in rules for a in r):
        return False
    text = "*%s\n:%s - [0:0]\n%sCOMMIT\n" % (table, chain, "".join(" ".join(r) + "\n" for r in rules))
    try:
        r = subprocess.run(
            [restore, "--noflush", "--wait"], input=text, capture_output=True, text=True, env=ENV, timeout=60
        )
    except OSError, subprocess.TimeoutExpired:
        return False
    return r.returncode == 0


def _ipt_set_chain(table, chain, rules):
    """`chain` holds exactly `rules`. In one transaction, so an upgrade (which re-runs this) never leaves
    devices without them; else (iptables-restore missing or refusing) the new ones go in above the old."""
    if _ipt_replace_chain(table, chain, rules):
        return
    old = sum(ln.startswith("-A ") for ln in _ipt(table, ["-S", chain]).stdout.splitlines())
    for i, args in enumerate(rules, 1):
        _ipt(table, ["-I", chain, str(i), *args[2:]], check=True)
    for _ in range(old):
        _ipt(table, ["-D", chain, str(len(rules) + 1)], check=True)


def chain_exists(table, chain):
    return _ipt(table, ["-S", chain]).returncode == 0


def rule_present(table, chain, rule_tail):
    return _ipt(table, ["-C", chain, *rule_tail]).returncode == 0


IP_FORWARD = "/proc/sys/net/ipv4/ip_forward"


def ip_forward_on(path=IP_FORWARD):
    """True/False for the kernel's IPv4 forwarding switch, None if unreadable."""
    try:
        with open(path) as f:
            return f.read().strip() == "1"
    except OSError:
        return None


def ensure_ip_forward(path=IP_FORWARD):
    """Switch IPv4 forwarding on if something (a hardening drop-in, a cloud image
    default) left it off. Without it the tunnel comes up but clients reach nothing
    past the server. True when it had to be switched on."""
    if ip_forward_on(path) is not False:
        return False
    try:
        with open(path, "w") as f:
            f.write("1\n")
    except OSError:
        return False
    return True


def apply_network(st):
    """Idempotently (re)build the app's chains from the desired state."""
    if ensure_ip_forward():
        net_log("-", "-", "ip_forward=0 found; switched on")
    dev = lan_dev()
    if st.get("lan_access"):
        if not dev:
            die("LAN access needs LAN_INTERFACE in " + SERVER_CONF)
        valid_private_cidr(st.get("lan_subnet", ""))
    docker = chain_exists(None, "DOCKER-USER")
    seen = link_seen() if st.get("links") or st.get("exits") else {}
    home = exits_home(st, seen)
    plan = rule_plan(st, dev, docker, home)
    for table, args in plan["create"]:
        _ipt(table, args)  # "already exists" is fine
    # The order keeps a device's internet and its DNS on the same way out. First the filter: it closes the
    # exit a device leaves. Then its DNS moves, to a dnsmasq that already runs. Its internet follows last.
    _ipt_set_chain("filter", FWD_CHAIN, plan["filter"])
    _ipt_set_chain("nat", NAT_CHAIN, plan["nat"])
    ready = [j for j in plan["jumps"] if j[2] != DNS_CHAIN]
    _ipt_jumps(ready)
    broken = None
    try:
        apply_links(st)
    except (SystemExit, OSError, subprocess.SubprocessError) as e:
        broken = e  # what follows keeps the devices of that exit closed off, so it must still come
    exit_dns_apply(st)
    before = _ipt("nat", ["-S", DNS_CHAIN]).stdout
    _ipt_set_chain("nat", DNS_CHAIN, plan["dns"])
    _ipt_jumps([j for j in plan["jumps"] if j not in ready])
    if _ipt("nat", ["-S", DNS_CHAIN]).stdout != before:  # a known lookup keeps going to its old server
        for proto in ("udp", "tcp"):
            _forget_connections(wg_subnet(), "-p", proto, "--dport", "53")
    apply_exits(st, seen, home)
    # docker/entrypoint.sh held everything back until now.
    _ipt(None, ["-D", "FORWARD", "-i", IFACE, "-j", "DROP"])
    if broken:
        raise broken
    return plan


def _ipt_jumps(jumps):
    for table, chain, target in jumps:
        if not rule_present(table, chain, ["-j", target]):
            _ipt(table, ["-I", chain, "1", "-j", target], check=True)


def _forget_connections(source, *more):
    """End what the kernel remembers of the connections from `source` (an address or the VPN's network), so
    that they start again the new way instead of hanging on the old one."""
    tool = shutil.which("conntrack", path="/usr/sbin:/usr/bin:/sbin:/bin")
    if tool and source:
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            run([tool, "-D", "-s", source, *more], timeout=20)  # it fails when there were none


# -- links to nodes: exit nodes, and LANs offered by other machines
#
# A node is a server of your own that lets VPN devices out through its own internet connection (exit) or
# into a network it is on (LAN). Each has one extra WireGuard link to this server, inside the VPN
# connection it already has: no new public port, and its own traffic stays as it is. WireGuard picks a
# peer by destination, so the main interface cannot send some devices' internet to one of its peers.
# Devices are chosen by policy routing. Networks this server knows (the VPN, LANs) always win over an
# exit, and an exit that is down means no internet for its devices, never this server's by surprise.
#
# A public VPN provider is a link too, with `provider` set: this server is an ordinary customer there, with
# the address, key and server the provider gave. It is no device here, and nothing may come in from it.
LINK_PREFIX = "opsx"
LINK_TABLE = 51900  # + slot; also the link's UDP port, inside the VPN
LINK_PREF = 5180
LINK_MAX = 60
LINK_KEYS = "/etc/opsdesk-vpn/links"
LINK_SEEN_FILE = "/run/opsdesk-links.json"
LINK_ALIVE = 75  # seconds without a packet; link_knock() asks for one every 30
LINK_STEADY = 60  # seconds an exit must answer again before devices that left it go back


def link_dev(slot):
    return "%s%d" % (LINK_PREFIX, slot)


def link_ips(slot):
    """This server's and the node's address on a link (198.18.0.0/15 is never routed on the internet)."""
    base = int(ipaddress.ip_address("198.18.240.0")) + slot * 4
    return str(ipaddress.ip_address(base + 1)), str(ipaddress.ip_address(base + 2))


def active_links(st):
    """{node: link} for nodes that still exist, are enabled and offer something, with their VPN address
    ("" for a public VPN provider, which has none)."""
    now = {c["name"]: c["ip"] for c in clients() if c["enabled"]}
    return {
        name: {**ln, "ip": "" if ln.get("provider") else now[name]}
        for name, ln in sorted((st.get("links") or {}).items(), key=lambda kv: kv[1]["slot"])
        if (name in now or ln.get("provider")) and ln.get("pub") and (ln.get("exit") or ln.get("lans"))
    }


def exit_choices(st):
    """{device: its exit node}. An exit that is turned off or gone stays chosen, and blocked."""
    if not st.get("exits"):
        return {}
    known = {c["name"]: c for c in clients()}
    return {d: n for d, n in st["exits"].items() if d in known}


def exits_home(st, seen):
    """Devices whose exit does not answer and that chose to go out through this server meanwhile. They go
    back once it has answered for a while, so a shaky exit doesn't cut their connections again and again."""
    links, before, out = active_links(st), seen.get("home") or [], []
    for device, node in exit_choices(st).items():
        if device not in (st.get("exit_home") or []):
            continue
        ln = links.get(node) or {}
        steady = ln and time.time() - (seen.get(link_dev(ln["slot"])) or {}).get("up", 0) >= LINK_STEADY
        if not ln.get("exit") or link_lost(seen, ln["slot"]) or (device in before and not steady):
            out.append(device)
    return sorted(out)


def exit_ways(st, home):
    """{device: the slot of the exit it goes out through}, without the devices in `home`. The routing rules,
    the firewall and the DNS rules all follow this one list."""
    slots = {n: ln["slot"] for n, ln in (st.get("links") or {}).items()}
    return {d: slots.get(n, 0) for d, n in exit_choices(st).items() if d not in home}


def link_rules(st, home=()):
    """(filter, nat) rules that let devices use the links."""
    if not st.get("links"):
        return [], []
    links, by_name, wgnet = active_links(st), {c["name"]: c for c in clients()}, wg_subnet()
    ways, fwd, nat = exit_ways(st, home), [], []
    for ln in links.values():
        dev = link_dev(ln["slot"])
        fwd += [
            ["-A", FWD_CHAIN, "-i", IFACE, "-o", dev, "-s", wgnet, "-d", n, "-j", "ACCEPT"]
            for n in ln["lans"]
        ]
        for device, slot in ways.items():
            if slot == ln["slot"] and ln.get("exit"):
                fwd.append(
                    ["-A", FWD_CHAIN, "-i", IFACE, "-o", dev, "-s", by_name[device]["ip"], "-j", "ACCEPT"]
                )
        fwd.append(["-A", FWD_CHAIN, "-i", IFACE, "-o", dev, "-j", "DROP"])  # a device that just left it
        fwd.append(
            [
                "-A",
                FWD_CHAIN,
                "-i",
                dev,
                "-o",
                IFACE,
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ]
        )
        fwd.append(["-A", FWD_CHAIN, "-i", dev, "-j", "DROP"])
        nat.append(["-A", NAT_CHAIN, "-o", dev, "-j", "MASQUERADE"])
    return fwd, nat


# Port 53 to these stays as it is: a DNS server in a LAN, on a node or on another device keeps working.
DNS_KEEP = (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8",
    "198.18.0.0/15", "224.0.0.0/3",
)  # fmt: skip


def dns_rules(ways):
    """nat rules that give every VPN device this server's DNS, whichever public DNS server it asks, and a
    device that goes out through an exit the DNS that asks through that exit (see exit_dns_apply)."""
    vpn_ip = dns_vpn_ip()
    if not vpn_ip or not _dns_on():
        return []
    ips = {c["name"]: c["ip"] for c in clients()} if ways else {}

    def to(port, *match):
        return [
            ["-A", DNS_CHAIN, "-i", IFACE, *match, "-p", proto, "--dport", "53",
             "-j", "DNAT", "--to-destination", "%s:%d" % (vpn_ip, port)]
            for proto in ("udp", "tcp")
        ]  # fmt: skip

    own, public = [], []
    for device, slot in sorted(ways.items()):
        own += to(DNS_EXIT_PORT + slot, "-s", ips[device], "-d", vpn_ip)
        public += to(DNS_EXIT_PORT + slot, "-s", ips[device])
    keep = [["-A", DNS_CHAIN, "-d", net, "-j", "RETURN"] for net in (wg_subnet(), *DNS_KEEP)]
    return own + keep + public + to(53)


def _ip(*args, check=True):
    r = run([IP, *args], timeout=20)
    if check and r.returncode != 0:
        die("ip %s failed: %s" % (" ".join(args), r.stderr.strip()[:200]), 1)
    return r


def _ip_json(*args):
    r = _ip("-j", *args, check=False)
    try:
        return json.loads(r.stdout or "[]") if r.returncode == 0 else []
    except ValueError:
        return []


def link_key(slot):
    """This server's private key for a link, made on first use."""
    path = os.path.join(LINK_KEYS, "%d.key" % slot)
    if not os.path.exists(path):
        os.makedirs(LINK_KEYS, 0o700, exist_ok=True)
        r = run([WG, "genkey"], timeout=20)
        if r.returncode != 0:
            die("could not make a key: %s" % r.stderr.strip()[:200])
        _write_root_file(path, r.stdout.strip() + "\n")
    return _read_text(path).split("\n")[0].strip()


def _wg_stdin(args, text):
    """wg with its secret on stdin, never on a command line."""
    r = subprocess.run([WG, *args], input=text, capture_output=True, text=True, env=ENV, timeout=20)
    if r.returncode != 0:
        die("wg %s failed: %s" % (args[0], r.stderr.strip()[:200]), 1)
    return r.stdout.strip()


def link_seen():
    """{device: {"rx", "at", "up", "first"}, "home": [...]}: when a link last received something, since
    when it answers, when it was first looked at, and exits_home() as applied."""
    try:
        with open(LINK_SEEN_FILE) as f:
            saved = json.load(f)
    except OSError, ValueError:
        saved = {}
    now, out = int(time.time()), {}
    r = run([WG, "show", "all", "transfer"], timeout=20)
    for line in r.stdout.splitlines() if r.returncode == 0 else []:
        p = line.split("\t")
        if len(p) == 4 and re.fullmatch(LINK_PREFIX + r"\d+", p[0]):
            old, rx = saved.get(p[0]) or {}, int(p[2])
            at = old.get("at", 0) if old.get("rx") == rx else now if rx else 0
            up = old.get("up", 0) if at - old.get("at", 0) < LINK_ALIVE else at
            out[p[0]] = {"rx": rx, "at": at, "up": up, "first": old.get("first") or now}
    out["home"] = saved.get("home") or []
    if out != saved:
        _save_link_seen(out)
    return out


def link_knock(st):
    """Send each node one packet, so a working link always has something to answer. Keepalives are not enough:
    each one a node receives puts off its own, so an idle node can stay silent for two minutes. WireGuard
    itself answers within 10 seconds, whatever the node's firewall does with the packet."""
    for ln in active_links(st).values():
        with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, link_dev(ln["slot"]).encode())
            s.sendto(b"", (ln["ask"] if ln.get("provider") else link_ips(ln["slot"])[1], 9))


def _save_link_seen(seen):
    with contextlib.suppress(OSError):
        atomic_write_new(LINK_SEEN_FILE, json.dumps(seen), mode=0o600)


def link_alive(seen, slot):
    return time.time() - (seen.get(link_dev(slot)) or {}).get("at", 0) < LINK_ALIVE


def link_lost(seen, slot):
    """Seconds since a link should have answered; 0 while it does, and just after a start."""
    x = seen.get(link_dev(slot))
    quiet = time.time() - max(x["at"], x["first"]) if x else 0
    return int(quiet) if quiet >= LINK_ALIVE else 0


def own_networks():
    """Networks this server is on itself, links and the VPN aside. Read from its addresses: the route to a
    network may have been added by a DHCP client, and missing one here would send that LAN, and with it
    this server's own way out, through another machine."""
    out = []
    for link in _ip_json("-4", "addr", "show"):
        name = str(link.get("ifname", ""))
        if name in ("lo", IFACE) or name.startswith(LINK_PREFIX):
            continue
        for a in link.get("addr_info") or []:
            if a.get("local") and int(a.get("prefixlen", 32)) <= 30:
                out.append(ipaddress.ip_network("%s/%s" % (a["local"], a["prefixlen"]), strict=False))
    return out


def lan_carriers(st, seen):
    """{network: node that carries it, or "" when this server is on it}. The first node that answers is
    used; the one in use stays while it answers, so connections are not cut for nothing."""
    links, own, out = active_links(st), own_networks(), {}
    using = {rt.get("dst"): rt.get("dev") for rt in _ip_json("-4", "route", "show", "table", "main")}
    for net in sorted({n for ln in links.values() for n in ln["lans"]}):
        if any(ipaddress.ip_network(net).overlaps(o) for o in own):
            out[net] = ""
            continue
        offers = [n for n, ln in links.items() if net in ln["lans"]]
        up = [n for n in offers if link_alive(seen, links[n]["slot"])]
        stay = [n for n in up if using.get(net) == link_dev(links[n]["slot"])]
        out[net] = (stay or up or offers)[0]
    return out


def _provider_closed(dev):
    """INPUT: only answers come in from a provider. Its link carries every address, this server's own too."""
    return ["-i", dev, "-m", "conntrack", "--ctstate", "NEW,INVALID", "-j", "DROP"]


def _provider_link(dev, ln):
    """This server as a customer of a public VPN provider. Closed before it is up; its keys go on stdin."""
    slot = ln["slot"]
    if not rule_present("filter", "INPUT", _provider_closed(dev)):
        _ipt("filter", ["-I", "INPUT", "1", *_provider_closed(dev)], check=True)
    lines = ["[Interface]", "PrivateKey = " + link_key(slot), "ListenPort = %d" % (LINK_TABLE + slot)]
    lines += ["[Peer]", "PublicKey = " + ln["pub"]]
    psk = (_read_text(os.path.join(LINK_KEYS, "%d.key" % slot)) or "").split("\n")[1:2]
    lines += ["PresharedKey = " + k for k in psk if k]
    lines += ["AllowedIPs = 0.0.0.0/0", "Endpoint = " + ln["endpoint"], "PersistentKeepalive = 25"]
    _wg_stdin(["syncconf", dev, "/dev/stdin"], "\n".join(lines) + "\n")
    shown = _ip_json("-4", "addr", "show", "dev", dev)
    has = [a.get("local") for x in shown for a in x.get("addr_info") or []]
    if has != [ln["address"]]:  # one only: with an old one beside it, traffic could still leave from that
        _ip("-4", "addr", "flush", "dev", dev, check=False)
        _ip("-4", "addr", "add", ln["address"] + "/32", "dev", dev)


def apply_links(st):
    """Idempotently make the kernel match `links`: the links themselves and the offered LANs. A link that
    goes away leaves its devices' routing table closed, so they are not let out here."""
    have = {str(x.get("ifname")) for x in _ip_json("link", "show")}
    old = {d for d in have if re.fullmatch(LINK_PREFIX + r"\d+", d)}
    if not (st.get("links") or st.get("exits") or old):
        return
    links = active_links(st)
    keep = {link_dev(ln["slot"]) for ln in links.values()}
    for dev in old - keep:
        _ip("link", "del", dev, check=False)
        if rule_present("filter", "INPUT", _provider_closed(dev)):
            _ipt("filter", ["-D", "INPUT", *_provider_closed(dev)])
    mtu = next((int(x.get("mtu", 1420)) for x in _ip_json("link", "show") if x.get("ifname") == IFACE), 1420)
    for ln in links.values():
        dev, port = link_dev(ln["slot"]), str(LINK_TABLE + ln["slot"])
        if dev not in have:
            _ip("link", "add", dev, "type", "wireguard")
        size = max(1280, mtu - 80)  # a node's link runs inside the VPN connection it already has
        if ln.get("provider"):
            size = 1420
            _provider_link(dev, ln)
        else:
            for peer in run([WG, "show", dev, "peers"], timeout=20).stdout.split():
                if peer != ln["pub"]:
                    run([WG, "set", dev, "peer", peer, "remove"], timeout=20)
            _wg_stdin(["set", dev, "listen-port", port, "private-key", "/dev/stdin", "peer", ln["pub"],
                       "allowed-ips", "0.0.0.0/0", "endpoint", "%s:%s" % (ln["ip"], port),
                       "persistent-keepalive", "20"], link_key(ln["slot"]) + "\n")  # fmt: skip
            _ip("-4", "addr", "replace", link_ips(ln["slot"])[0] + "/30", "dev", dev)
        _ip("link", "set", dev, "mtu", str(size), "up")
        # replies come from addresses that normally live elsewhere
        with contextlib.suppress(OSError), open("/proc/sys/net/ipv4/conf/%s/rp_filter" % dev, "w") as f:
            f.write("2")
        if ln.get("exit"):
            _ip("-4", "route", "replace", "default", "dev", dev, "metric", "10", "table", port)
        else:
            _ip("-4", "route", "del", "default", "dev", dev, "table", port, check=False)
        for way in (
            ["-o", dev, "-j", "TCPMSS", "--clamp-mss-to-pmtu"],
            ["-i", dev, "-j", "TCPMSS", "--set-mss", str(size - 40)],
        ):
            rule = [*way[:2], "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", *way[2:]]
            if not rule_present("mangle", "FORWARD", rule):
                _ipt("mangle", ["-A", "FORWARD", *rule])
    route_lans(st)


def apply_exits(st, seen, home):
    """Idempotently point each device at its exit. Order matters: a device's internet is closed off before it
    is pointed at a link, so nothing leaves through this server in between."""
    choices, before = exit_choices(st), seen.get("home") or []
    if home != before:
        for d in sorted(set(home) ^ set(before)):
            to = (
                "this server, %s is not answering" % choices[d]
                if d in home
                else choices.get(d, "this server")
            )
            logging.getLogger("opsdesk.helper").warning("internet of %s now goes through %s", d, to)
            net_log("exit-route", "%s via %s" % (d, "home" if d in home else choices.get(d, "home")))
        _save_link_seen({**seen, "home": home})
    by_name = {c["name"]: c for c in clients()}
    # Closed routing tables, then who uses them.
    want, moved = {}, set()
    for device, slot in exit_ways(st, home).items():
        table = LINK_TABLE + slot
        _ip("-4", "route", "replace", "unreachable", "default", "metric", "4000", "table", str(table))
        want[("-4", by_name[device]["ip"])] = table
        if by_name[device].get("ip6"):
            _ip("-6", "route", "replace", "unreachable", "default", "metric", "4000", "table", str(table))
            want[("-6", by_name[device]["ip6"])] = table
    for fam in ("-4", "-6"):
        rules = [x for x in _ip_json(fam, "rule", "show") if x.get("priority") in (LINK_PREF, LINK_PREF + 1)]
        mine = {ip: t for (f2, ip), t in want.items() if f2 == fam}
        if mine and not any(x["priority"] == LINK_PREF for x in rules):
            _ip(fam, "rule", "add", "pref", str(LINK_PREF), "iif", IFACE, "lookup", "main",
                "suppress_prefixlength", "0")  # fmt: skip
        was = {(x.get("src"), str(x.get("table"))) for x in rules if x["priority"] == LINK_PREF + 1}
        if fam == "-4":
            moved = {ip for ip, _ in was ^ {(ip, str(table)) for ip, table in mine.items()} if ip}
        kept = set()
        for ip, table in mine.items():
            if any(x.get("src") == ip and str(x.get("table")) == str(table) for x in rules):
                kept.add((ip, str(table)))
            else:
                _ip(fam, "rule", "add", "pref", str(LINK_PREF + 1), "from", ip, "iif", IFACE,
                    "lookup", str(table))  # fmt: skip
        for x in rules:
            if x["priority"] == LINK_PREF + 1 and (x.get("src"), str(x.get("table"))) not in kept:
                _ip(fam, "rule", "del", "pref", str(LINK_PREF + 1), "from", str(x.get("src")), "iif", IFACE,
                    "lookup", str(x.get("table")), check=False)  # fmt: skip
        if not mine and rules:
            _ip(fam, "rule", "del", "pref", str(LINK_PREF), check=False)
    for ip in sorted(moved):
        _forget_connections(ip)


def route_lans(st, seen=None):
    """Point every offered LAN at the node that carries it now. Returns {network: node}."""
    carriers = lan_carriers(st, link_seen() if seen is None else seen)
    links = active_links(st)
    want = {net: link_dev(links[n]["slot"]) for net, n in carriers.items() if n}
    using = {}
    for rt in _ip_json("-4", "route", "show", "table", "main"):
        if str(rt.get("dev", "")).startswith(LINK_PREFIX) and rt.get("protocol") == "static":
            using[rt.get("dst")] = rt["dev"]
    for net, dev in want.items():
        if using.get(net) != dev:
            _ip("-4", "route", "replace", net, "dev", dev, "proto", "static")
            logging.getLogger("opsdesk.helper").warning(
                "LAN %s now goes through %s (was %s)", net, carriers[net], using.get(net, "-")
            )
            net_log("lan-route", "%s via %s" % (net, carriers[net]))
    for net in set(using) - set(want):
        _ip("-4", "route", "del", net, "dev", using[net], check=False)
    return carriers


def links_status():
    st, seen = load_net_state(), link_seen()
    links, carriers = active_links(st), lan_carriers(st, seen)
    choices, home = exit_choices(st), exits_home(st, seen)
    return {
        "nodes": [
            {
                "name": name,
                "exit": bool(ln.get("exit")),
                "provider": str(ln.get("provider") or ""),  # a public VPN, not one of your servers
                "place": str(ln.get("place") or ""),
                "lans": list(ln["lans"]),
                "alive": link_alive(seen, ln["slot"]),
                "lost": link_lost(seen, ln["slot"]),
                "devices": sorted(d for d, n in choices.items() if n == name),
            }
            for name, ln in links.items()
        ],
        "exits": choices,
        "fallback": sorted(d for d in st.get("exit_home") or [] if d in choices),  # may go out here instead
        "home": home,  # and do so now
        "dns": exit_dns_state(st, home),
        "lans": [
            {"net": net, "via": node, "nodes": [n for n, ln in links.items() if net in ln["lans"]]}
            for net, node in carriers.items()
        ],
        "own": [str(n) for n in own_networks()],
    }


def cmd_links_status(_):
    print(json.dumps(links_status()))


def cmd_links_check(_):
    """Every half minute: keep this server's own DNS running, hand a LAN over when the node that carries it
    stopped answering, and let devices that chose so go out here while their exit is down; an exit's DNS
    that stopped is started again. New device keys that were not confirmed end too."""
    _end_new_keys()
    if _dns_on() and not _dns_pid():
        log = logging.getLogger("opsdesk.helper")
        try:
            r = _dns_restart()
        except (OSError, subprocess.SubprocessError) as e:
            log.warning("the DNS service did not start: %s", e)
        else:
            if r.returncode != 0:
                why = (r.stderr or "").strip()[-300:] or "dnsmasq exited %d" % r.returncode
                log.warning("the DNS service did not start: %s", why)
    st = load_net_state()
    if st.get("links") or st.get("exits"):
        seen = link_seen()
        link_knock(st)  # the answer counts at the next look
        # A node that was off while the network was applied has no link now: only applying brings it back.
        gone = any(link_dev(ln["slot"]) not in seen for ln in active_links(st).values())
        if gone or exits_home(st, seen) != seen["home"]:
            apply_network(st)
        else:
            route_lans(st, seen)
            exit_dns_apply(st)
    print("{}")


def _link_node(name):
    if not any(c["name"] == name for c in clients()):
        die("no such client")
    return name


def _change_exits(st):
    """Save and apply a change of links or exits whole: when applying fails, the old state is put back."""
    old = load_net_state()
    try:
        save_net_state(st)
        apply_network(st)
    except BaseException:
        save_net_state(old)
        try:
            apply_network(old)
        except (Exception, SystemExit) as e:  # noqa: BLE001 - the first error is the one to report
            net_log("-", "-", "the network rules before the failed change could not be put back: %s" % e)
        raise


def cmd_link_set(args):
    """NODE JSON {"pub", "exit", "lans"}: what a node offers from now on. Offering nothing removes it."""
    if len(args) != 2:
        die("usage: link-set NODE JSON")
    name, st, new = _link_node(args[0]), load_net_state(), json.loads(args[1])
    link = (st.get("links") or {}).get(name) or die("prepare the link first")
    lans = [valid_private_cidr(n) for n in new.get("lans") or []]
    vpn = ipaddress.ip_network(wg_subnet(), strict=False)
    if any(ipaddress.ip_network(n).overlaps(vpn) for n in lans):
        die("that network is the VPN's own")
    pub = str(new.get("pub") or link["pub"])
    if (lans or new.get("exit")) and not re.fullmatch(r"[A-Za-z0-9+/]{43}=", pub):
        die("bad public key")
    link.update(pub=pub, exit=bool(new.get("exit")), lans=lans)
    if not (link["exit"] or lans):
        del st["links"][name]
    if not link["exit"]:  # the page says so before asking: its devices use this server again
        st["exits"] = {d: n for d, n in (st.get("exits") or {}).items() if n != name}
    _change_exits(st)
    if not (link["exit"] or lans):  # only now: putting the link back would have needed its key
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(LINK_KEYS, "%d.key" % link["slot"]))
    print(json.dumps(links_status()))


def _provider_name(args):
    name = args[0] if args else ""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}", name):
        die("invalid name")
    if client_exists(name):
        die("a device already has that name")
    link = (load_net_state().get("links") or {}).get(name)
    if link and not link.get("provider"):
        die("a server already has that name")
    return name


def cmd_provider_set(args):
    """NAME, JSON on stdin {"provider", "place", "key", "psk", "pub", "endpoint", "address", "ask"}: go out
    through a public VPN provider as this customer. Without "key" the saved one stays."""
    name, st, new = _provider_name(args), load_net_state(), json.loads(stdin_read(16384))
    links = st.setdefault("links", {})
    slot = (links.get(name) or {}).get("slot") or next(
        (i for i in range(1, LINK_MAX + 1) if i not in {ln["slot"] for ln in links.values()}), 0
    )
    key_re = r"[A-Za-z0-9+/]{43}="
    keys = [str(new.get(k) or "") for k in ("key", "psk")]
    if not re.fullmatch(key_re, str(new.get("pub"))) or any(k and not re.fullmatch(key_re, k) for k in keys):
        die("the provider's keys are not valid")
    if not slot or not (keys[0] or name in links):
        die("no room for another exit" if not slot else "the private key is missing")
    host, _, port = str(new.get("endpoint")).rpartition(":")
    vpn = ipaddress.ip_network(wg_subnet(), strict=False)
    try:
        ips = (host, new.get("address"), new.get("ask"))
        host, address, ask = (str(ipaddress.IPv4Address(x)) for x in ips)
    except ValueError:
        die("the provider's addresses are not valid")
    if ipaddress.ip_address(address) in vpn:
        die("the provider gives an address that this VPN already uses")
    links[name] = {
        "slot": slot, "exit": True, "lans": [], "pub": str(new["pub"]),
        "endpoint": "%s:%s" % (host, _valid_port(port)), "address": address, "ask": ask,
        "provider": str(new.get("provider") or "")[:20] or "file", "place": str(new.get("place") or "")[:60],
    }  # fmt: skip
    path = os.path.join(LINK_KEYS, "%d.key" % slot)
    before = _read_text(path)
    if keys[0]:
        os.makedirs(LINK_KEYS, 0o700, exist_ok=True)
        _write_root_file(path, "\n".join(k for k in keys if k) + "\n")
    try:
        _change_exits(st)
    except BaseException:
        if before:
            _write_root_file(path, before)
            with contextlib.suppress(Exception, SystemExit):
                apply_network(load_net_state())
        elif keys[0]:
            os.unlink(path)
        raise
    print(json.dumps(links_status()))


def cmd_provider_remove(args):
    """NAME: stop using a provider. Its devices go out through this server again."""
    name, st = _provider_name(args), load_net_state()
    link = (st.get("links") or {}).pop(name, None) or die("no such provider")
    st["exits"] = {d: n for d, n in (st.get("exits") or {}).items() if n != name}
    st["exit_home"] = [d for d in st.get("exit_home") or [] if d in st["exits"]]
    _change_exits(st)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(os.path.join(LINK_KEYS, "%d.key" % link["slot"]))
    print(json.dumps(links_status()))


def cmd_exit_set(args):
    """DEVICE [NODE [home|block]]: send this device's internet out through NODE; without one, through this
    server. The last word says what happens while NODE does not answer; left out, that stays as it is."""
    if len(args) not in (1, 2, 3) or args[2:] not in ([], ["home"], ["block"]):
        die("usage: exit-set DEVICE [NODE [home|block]]")
    device, st = _link_node(args[0]), load_net_state()
    exits = {d: n for d, n in (st.get("exits") or {}).items() if d in {c["name"] for c in clients()}}
    exits.pop(device, None)
    home = {d for d in st.get("exit_home") or [] if d in exits or (d == device and args[1:])}
    if args[2:]:
        home = home | {device} if args[2] == "home" else home - {device}
    if len(args) > 1:
        if args[1] == device:
            die("a node can't be its own exit")
        if not (active_links(st).get(args[1]) or {}).get("exit"):
            die("%s is not an exit node" % args[1])
        exits[device] = args[1]
    st["exits"], st["exit_home"] = exits, sorted(home)
    _change_exits(st)
    print(json.dumps(links_status()))


def handmade_c2c(text):
    """Indexes of the hand-made PostUp/PostDown DOCKER-USER lines in wg0.conf."""
    esc = re.escape(IFACE)
    pats = [
        re.compile(
            r"^PostUp\s*=\s*iptables\s+-I\s+DOCKER-USER\s+-i\s+%s\s+-o\s+%s\s+-j\s+ACCEPT\s*$" % (esc, esc)
        ),
        re.compile(
            r"^PostDown\s*=\s*iptables\s+-D\s+DOCKER-USER\s+-i\s+%s\s+-o\s+%s\s+-j\s+ACCEPT\s*$" % (esc, esc)
        ),
    ]
    return [i for i, ln in enumerate(text.splitlines()) if any(p.match(ln.strip()) for p in pats)]


def client_allowed_tokens(name):
    """AllowedIPs tokens of a client profile ([Peer] section only)."""
    path = os.path.join(CONFDIR, name + ".conf")
    section = None
    with open(path) as f:
        for ln in f:
            s = ln.strip()
            if s.startswith("["):
                section = s
            elif section == "[Peer]" and s.lower().startswith("allowedips"):
                return [t.strip() for t in s.split("=", 1)[1].split(",") if t.strip()]
    return []


def split_clients(st):
    """Split-tunnel clients (no 0.0.0.0/0) and whether the LAN subnet is in
    their AllowedIPs yet. Full-tunnel clients are excluded by design."""
    out = []
    try:
        cs = clients()
    except OSError, ValueError:
        return out
    for c in cs:
        try:
            toks = client_allowed_tokens(c["name"])
        except OSError:
            continue
        if "0.0.0.0/0" in toks:
            continue
        out.append({"name": c["name"], "has_lan": st["lan_subnet"] in toks, "allowed": ", ".join(toks)})
    return out


def set_client_lan(name, subnet, on):
    """Add/remove the LAN subnet in one split client's AllowedIPs (both the
    configs copy and the identical home copy), atomically."""
    if not valid_name(name):
        die("invalid client name")
    path = os.path.join(CONFDIR, name + ".conf")
    if os.path.islink(path):
        die("refusing symlink")
    with open(path) as f:
        old = f.read()
    toks = client_allowed_tokens(name)
    if "0.0.0.0/0" in toks:
        die("%s is a full-tunnel client; LAN access does not apply" % name)
    new = [t for t in toks if t != subnet]
    if on:
        new.append(subnet)
    if not new:
        die("%s: removing the LAN subnet would leave no AllowedIPs" % name)
    if new == toks:
        return False
    write_client_allowed(path, old, new)
    return True


def write_client_allowed(path, old, new):
    """Replace the AllowedIPs of a client profile's [Peer] (and of its identical home copy)."""
    lines, section, done = [], None, False
    for ln in old.splitlines():
        s = ln.strip()
        if s.startswith("["):
            section = s
        if section == "[Peer]" and not done and s.lower().startswith("allowedips"):
            ln = "AllowedIPs = " + ", ".join(new)
            done = True
        lines.append(ln)
    if not done:
        die("%s: no AllowedIPs line in [Peer]" % os.path.basename(path))
    data = "\n".join(lines) + "\n"
    atomic_write(path, data)
    sync_home_copy(path, old, data)


def cmd_client_allowed(args):
    """client-allowed NAME NET[,NET...]: make the saved profile say what the machine really uses."""
    if len(args) != 2 or not valid_name(args[0]):
        die("usage: client-allowed NAME NET[,NET...]")
    if "%" in args[1]:  # see valid_upstream
        die("bad network: an address with a % sign is not accepted")
    try:
        nets = [str(ipaddress.ip_network(t.strip(), strict=False)) for t in args[1].split(",") if t.strip()]
    except ValueError as e:
        die("bad network: %s" % e)
    if not nets:
        die("no networks given")
    path = os.path.join(CONFDIR, args[0] + ".conf")
    if os.path.islink(path) or not os.path.isfile(path):
        die("no such client")
    with open(path) as f:
        old = f.read()
    changed = client_allowed_tokens(args[0]) != nets
    if changed:
        write_client_allowed(path, old, nets)
    print(json.dumps({"changed": changed, "allowed": nets}))


def sync_home_copy(path, old, data):
    """Keep the copy in <PROFILE_HOME>/configs identical when it still matches the
    pre-edit profile."""
    name = os.path.basename(path)
    try:
        home = settings().get("install_home", "")
    except SystemExit:
        home = ""
    if home:
        hp = os.path.join(home, "configs", name)
        if os.path.isfile(hp) and not os.path.islink(hp):
            with open(hp) as f:
                if f.read() == old:
                    atomic_write(hp, data)


def parse_net_args(args):
    """Strict key=value parsing for net-apply: lan=on|off, c2c=on|off,
    lan_subnet=<cidr>, client=<name> (repeatable), clients=exact (the client=
    list is the complete set of split clients that should have the LAN subnet)."""
    updates, chosen = {}, []
    exact = False
    for a in args:
        if "=" not in a:
            die("bad net-apply argument %r (want key=value)" % a)
        k, v = a.split("=", 1)
        if k in ("lan", "c2c"):
            if v not in ("on", "off"):
                die("%s must be on or off" % k)
            updates["lan_access" if k == "lan" else "client_to_client"] = v == "on"
        elif k == "lan_subnet":
            updates["lan_subnet"] = valid_private_cidr(v)
        elif k == "client":
            if not valid_name(v):
                die("invalid client name %r" % v)
            chosen.append(v)
        elif k == "clients":
            if v != "exact":
                die("clients must be exact")
            exact = True
        else:
            die("unknown net-apply key %r" % k)
    updates["_exact_clients"] = exact
    return updates, chosen


def net_status_dict():
    st = load_net_state()
    dev = lan_dev()
    try:
        with open(os.path.join(WGDIR, IFACE + ".conf")) as f:
            wgconf = f.read()
    except OSError:
        wgconf = ""
    handmade = bool(handmade_c2c(wgconf))
    ipt = detect_iptables()
    docker = chain_exists(None, "DOCKER-USER")
    plan = rule_plan(st, dev, docker)
    c2c_applied = (
        any(a[2:] == ["-i", IFACE, "-o", IFACE, "-j", "ACCEPT"] for a in plan["filter"])
        and chain_exists(None, FWD_CHAIN)
        and rule_present(None, FWD_CHAIN, ["-i", IFACE, "-o", IFACE, "-j", "ACCEPT"])
    )
    source = "app" if c2c_applied else "wg0.conf" if handmade else "off"
    # One effective state: the summary, the toggle and the chips all read
    # client_to_client, so a hand-made wg0.conf rule counts as on here too
    # (source still says where the rule lives).
    st = {**st, "client_to_client": bool(st.get("client_to_client")) or source != "off"}
    return {
        **st,
        "iface": IFACE,
        "lan_dev": dev,
        "lan_ip": lan_ip(dev),
        "default_lan_subnet": private_lan(dev),
        "wg_subnet": wg_subnet(),
        "iptables": os.path.basename(ipt),
        "docker_user": docker,
        "fwd_chain": chain_exists(None, FWD_CHAIN),
        "nat_chain": chain_exists("nat", NAT_CHAIN),
        "c2c_in_wgconf": handmade,
        "c2c_source": source,
        "split_clients": split_clients(st),
    }


def cmd_net_status(_):
    print(json.dumps(net_status_dict()))


def cmd_net_apply(args):
    before = load_net_state()
    updates, chosen = parse_net_args(args)
    exact = updates.pop("_exact_clients")
    after = {**before, **updates}
    vpn = wg_subnet()
    if (
        updates.get("lan_subnet")
        and vpn
        and ipaddress.ip_network(updates["lan_subnet"]).overlaps(ipaddress.ip_network(vpn, strict=False))
    ):
        die("This overlaps the VPN network %s; devices could not tell them apart." % vpn)
    if "lan_subnet" not in updates and after["lan_access"] and not after["lan_subnet"]:
        after["lan_subnet"] = private_lan()
        if not after["lan_subnet"]:
            die("this server has no private network of its own, so there is no LAN to reach")
    # A new LAN subnet replaces the old one in the profiles that had it, or it would stay for good.
    old = before["lan_subnet"] if before["lan_access"] and before["lan_subnet"] != after["lan_subnet"] else ""
    had = [c["name"] for c in split_clients(before) if c["has_lan"]] if old else []
    save_net_state(after)
    # Split-client AllowedIPs rewrites follow the LAN toggle.
    changed = []
    if after["lan_access"] and exact:
        # The Network page sends every split client's wanted state: ticked = LAN subnet
        # in its AllowedIPs, unticked = not.
        for c in split_clients(after):
            if set_client_lan(c["name"], after["lan_subnet"], c["name"] in chosen):
                changed.append(c["name"])
    elif after["lan_access"]:
        for name in chosen:
            if set_client_lan(name, after["lan_subnet"], True):
                changed.append(name)
    elif "lan_access" in updates:
        for c in split_clients(after):
            if c["has_lan"] and set_client_lan(c["name"], after["lan_subnet"], False):
                changed.append(c["name"])
    for name in had:  # after the new one is in, so that AllowedIPs is never empty
        moved = bool(after["lan_access"] and not exact) and set_client_lan(name, after["lan_subnet"], True)
        if (set_client_lan(name, old, False) or moved) and name not in changed:
            changed.append(name)
    apply_network(after)
    net_log(net_summary(before), net_summary(after), "clients=%s" % (",".join(changed) or "-"))
    out = net_status_dict()
    print(
        json.dumps(
            {
                "ok": True,
                "before": net_summary(before),
                "after": net_summary(after),
                "clients_changed": changed,
                **{
                    k: out[k]
                    for k in ("lan_access", "lan_subnet", "client_to_client", "c2c_source", "split_clients")
                },
            }
        )
    )


def cmd_net_test_host(args):
    if len(args) != 2:
        die("usage: net-test-host HOST PORT")
    host_s, port_s = args
    if not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
        die("bad port %r (want 1-65535)" % port_s)
    try:
        host = ipaddress.IPv4Address(host_s)
    except ValueError:
        die("bad host %r (want an IPv4 address)" % host_s)
    st = load_net_state()
    subnet_s = st["lan_subnet"] or lan_cidr(lan_dev())
    if subnet_s:
        try:
            inside = host in ipaddress.ip_network(subnet_s, strict=False)
        except ValueError:
            inside = False
        if not inside:
            die("%s is outside the LAN subnet %s" % (host, subnet_s))
    t0 = time.monotonic()
    try:
        with socket.create_connection((str(host), int(port_s)), timeout=3):
            ms = int((time.monotonic() - t0) * 1000)
        print(
            json.dumps(
                {
                    "host": str(host),
                    "port": int(port_s),
                    "reachable": True,
                    "detail": "connected in %d ms" % ms,
                }
            )
        )
    except OSError as e:
        print(
            json.dumps(
                {"host": str(host), "port": int(port_s), "reachable": False, "detail": "unreachable: %s" % e}
            )
        )


def cmd_net_adopt_c2c(_):
    path = os.path.join(WGDIR, IFACE + ".conf")
    with open(path) as f:
        text = f.read()
    idx = handmade_c2c(text)
    if not idx:
        die("no hand-made DOCKER-USER client-to-client lines in %s" % path)
    backup = "%s.bak-%s" % (path, time.strftime("%Y%m%d-%H%M%S"))
    with open(path, "rb") as f:
        data = f.read()
    with open(backup, "wb") as f:
        f.write(data)
    os.chmod(backup, os.stat(path).st_mode & 0o7777)
    lines = [ln for i, ln in enumerate(text.splitlines()) if i not in idx]
    before = load_net_state()
    after = {**before, "client_to_client": True}
    try:
        save_net_state(after)
        apply_network(after)
        atomic_write(path, "\n".join(lines) + "\n")
        r = run([WGQUICK, "strip", IFACE])
        if r.returncode != 0:
            raise RuntimeError("wg-quick strip failed: " + (r.stderr.strip() or "exit %d" % r.returncode))
    except (RuntimeError, OSError, SystemExit) as e:  # die() inside apply_network too
        # Roll back: restore wg0.conf and the previous desired state.
        atomic_write(path, text)
        save_net_state(before)
        with contextlib.suppress(SystemExit):
            apply_network(before)
        why = getattr(e, "msg", e)
        die("adopt failed (%s); wg0.conf restored from %s" % (why, os.path.basename(backup)), 1)
    # The kernel rule the old PostUp inserted is now superseded by our chain.
    _ipt(None, ["-D", "DOCKER-USER", "-i", IFACE, "-o", IFACE, "-j", "ACCEPT"])
    net_log(net_summary(before), net_summary(after), "adopt backup=%s" % os.path.basename(backup))
    print(
        json.dumps(
            {
                "ok": True,
                "backup": os.path.basename(backup),
                "removed_lines": len(idx),
                "client_to_client": True,
                "c2c_source": "app",
            }
        )
    )


# ------------------------------------------------------------------ DNS page
DNS_TYPES = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
    "CAA": 257,
}


def _dns_question(name, qtype=1):
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split(".") if p)
    return labels + b"\x00" + qtype.to_bytes(2, "big") + b"\x00\x01"  # QCLASS IN


def _dns_name(data, off):
    """(name, offset after it), following compression pointers. Raises ValueError on a bad packet."""
    parts, after, hops = [], None, 0
    while True:
        if off >= len(data) or hops > 40:
            raise ValueError("bad name")
        n = data[off]
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                raise ValueError("bad pointer")
            after = after if after is not None else off + 2
            off, hops = ((n & 0x3F) << 8) | data[off + 1], hops + 1
        elif n:
            parts.append(data[off + 1 : off + 1 + n].decode("ascii", "replace"))
            off, hops = off + 1 + n, hops + 1
        else:
            return ".".join(parts) or ".", after if after is not None else off + 1


def _dns_value(data, off, size, rtype):
    raw, num = data[off : off + size], lambda i: int.from_bytes(data[off + i : off + i + 2], "big")
    if rtype == 1 and size == 4:
        return ".".join(str(b) for b in raw)
    if rtype == 28 and size == 16:
        return str(ipaddress.IPv6Address(raw))
    if rtype in (2, 5, 12):
        return _dns_name(data, off)[0]
    if rtype == 15:
        return "%d %s" % (num(0), _dns_name(data, off + 2)[0])
    if rtype == 33:
        return "%d %d %d %s" % (num(0), num(2), num(4), _dns_name(data, off + 6)[0])
    if rtype == 6:
        main, at = _dns_name(data, off)
        mail, at = _dns_name(data, at)
        return "%s %s serial %d" % (main, mail, int.from_bytes(data[at : at + 4], "big"))
    if rtype == 16:
        out, i = b"", 0
        while i < len(raw):
            out += raw[i + 1 : i + 1 + raw[i]]
            i += 1 + raw[i]
        return out.decode("utf-8", "replace")
    if rtype == 257 and size > 2:
        n = raw[1]
        return "%d %s %s" % (
            raw[0],
            raw[2 : 2 + n].decode("ascii", "replace"),
            raw[2 + n :].decode("ascii", "replace"),
        )
    return raw.hex()


def dns_records(data):
    """[{type, value, ttl}] from the answer section of a response."""
    names = {v: k for k, v in DNS_TYPES.items()}
    out = []
    try:
        _n, off = _dns_name(data, 12)
        off += 4
        for _ in range(int.from_bytes(data[6:8], "big")):
            _n, off = _dns_name(data, off)
            rtype, ttl = (
                int.from_bytes(data[off : off + 2], "big"),
                int.from_bytes(data[off + 4 : off + 8], "big"),
            )
            size = int.from_bytes(data[off + 8 : off + 10], "big")
            off += 10
            if off + size > len(data):
                break
            out.append(
                {
                    "type": names.get(rtype, str(rtype)),
                    "value": _dns_value(data, off, size, rtype),
                    "ttl": ttl,
                }
            )
            off += size
    except ValueError, IndexError:
        pass
    return out


def _parse_dns_response(data, qid):
    """(rcode, [A answers]) for a response packet, or None when malformed or
    not the answer to our query. Handles compression pointers in answers."""
    if len(data) < 12:
        return None
    rid, flags, _qd, ancount, _ns, _ar = (int.from_bytes(data[i : i + 2], "big") for i in range(0, 12, 2))
    if rid != qid:
        return None
    answers, off = [], 12
    # Skip the question section.
    while off < len(data) and data[off]:
        off += 1 + data[off]
    off += 5  # root byte + QTYPE + QCLASS
    if off > len(data):
        return None
    for _ in range(ancount):
        if off + 10 > len(data):
            break
        if data[off] & 0xC0 == 0xC0:
            off += 2
        else:
            while off < len(data) and data[off]:
                off += 1 + data[off]
            off += 1
        if off + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = (
            int.from_bytes(data[off + i : off + i + 2], "big") for i in (0, 2, 4, 8)
        )
        off += 10
        rdata = data[off : off + rdlen]
        off += rdlen
        if rtype == 1 and rdlen == 4 and len(rdata) == 4:
            answers.append(".".join(str(b) for b in rdata))
    return flags & 0xF, answers


RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}


def dns_self_check(server):
    """Does our own dnsmasq at `server` answer? Fast and local only (see DNS_SELF_TEST_NAME).
    The expected reply is "not found", so a reply reads "answered via UDP in 2 ms"."""
    res = dns_query(server, DNS_SELF_TEST_NAME, timeout=DNS_SELF_TIMEOUT)
    if res.get("reachable") and " via " in str(res.get("detail", "")):
        res["detail"] = "answered via " + str(res["detail"]).split(" via ", 1)[1]
    return res


def dns_query(server, name=DNS_TEST_NAME, timeout=None, rtype="A"):
    """Ask `server` (UDP 53, TCP fallback) for `name`. Always returns a dict:
    reachable means a DNS response came back (any rcode)."""
    timeout = DNS_TIMEOUT if timeout is None else timeout
    qid = int.from_bytes(os.urandom(2), "big")
    flags = 0x0100  # recursion desired
    query = qid.to_bytes(2, "big") + flags.to_bytes(2, "big") + b"\x00\x01" + b"\x00\x00\x00\x00\x00\x00"
    query += _dns_question(name, DNS_TYPES[rtype])
    detail_extra = ""
    for proto in ("udp", "tcp"):
        t0 = time.monotonic()
        try:
            if proto == "udp":
                with socket.socket(
                    socket.AF_INET6 if ":" in server else socket.AF_INET, socket.SOCK_DGRAM
                ) as s:
                    s.settimeout(timeout)
                    # Connected, like the system resolver: a closed port (service stopped) is
                    # reported at once as "connection refused" instead of waiting out the timeout.
                    s.connect((server, DNS_PORT))
                    s.send(query)
                    deadline = time.monotonic() + timeout
                    data = b""
                    while time.monotonic() < deadline:
                        data = s.recv(4096)
                        if _parse_dns_response(data, qid) is not None:
                            break
            else:
                with socket.create_connection((server, DNS_PORT), timeout=timeout) as s:
                    s.settimeout(timeout)
                    s.sendall(len(query).to_bytes(2, "big") + query)
                    raw = b""
                    while len(raw) < 2:
                        chunk = s.recv(2 - len(raw))
                        if not chunk:
                            break
                        raw += chunk
                    if len(raw) < 2:
                        raise OSError("short TCP response")
                    want = int.from_bytes(raw, "big")
                    data = b""
                    while len(data) < want:
                        chunk = s.recv(want - len(data))
                        if not chunk:
                            break
                        data += chunk
        except OSError as e:
            detail_extra = "%s: %s" % (proto, e)
            continue
        parsed = _parse_dns_response(data, qid)
        if parsed is None:
            detail_extra = "%s: malformed response" % proto
            continue
        rcode, answers = parsed
        if proto == "udp" and data[2] & 0x02:  # cut short: the whole answer only fits over TCP
            continue
        ms = int((time.monotonic() - t0) * 1000)
        what = RCODE_NAMES.get(rcode, "rcode %d" % rcode)
        detail = "%s via %s in %d ms" % (what, proto.upper(), ms)
        if answers:
            detail += ": " + ", ".join(answers)
        return {
            "server": server,
            "test_name": name,
            "reachable": True,
            "protocol": proto,
            "ms": ms,
            "rcode": rcode,
            "answers": answers,
            "records": dns_records(data),
            "detail": detail,
        }
    return {
        "server": server,
        "test_name": name,
        "reachable": False,
        "protocol": "",
        "ms": None,
        "rcode": None,
        "answers": [],
        "detail": "no answer (%s)" % (detail_extra or "timeout"),
    }


def valid_dns_server(text):
    try:
        return str(ipaddress.IPv4Address((text or "").strip()))
    except ValueError:
        die("bad DNS server %r (want an IPv4 address)" % text)
        return ""  # unreachable


def valid_dns_name(text):
    text = (text or "").strip().rstrip(".")
    if not re.fullmatch(r"^[A-Za-z0-9_.-]{1,253}$", text) or ".." in text:
        die("bad test name %r" % text)
    return text


def is_vpn_address(ip_s):
    """True when `ip_s` is this server's own VPN address (wg subnet + 1) — e.g.
    the DNS service listening on the WireGuard interface address. A query sent
    there proves something is listening on that exact address."""
    net_s, host = wg_subnet(), ipaddress.IPv4Address(ip_s)
    if not net_s:
        return False
    net = ipaddress.ip_network(net_s, strict=False)
    return host == net.network_address + 1


def client_dns_tokens(name):
    path = os.path.join(CONFDIR, name + ".conf")
    section = None
    with open(path) as f:
        for ln in f:
            s = ln.strip()
            if s.startswith("["):
                section = s
            elif section == "[Interface]" and s.lower().startswith("dns"):
                return [t.strip() for t in re.split(r"[,\s]+", s.split("=", 1)[1]) if t.strip()]
    return []


def dns_status_dict():
    sv = load_server()
    dns1, dns2 = sv.get("DNS1", ""), sv.get("DNS2", "")
    current = [d for d in (dns1, dns2) if d]
    full, split = [], []
    try:
        cs = clients()
    except OSError, ValueError:
        cs = []
    for c in cs:
        try:
            toks = client_allowed_tokens(c["name"])
            dtoks = client_dns_tokens(c["name"])
        except OSError:
            continue
        if "0.0.0.0/0" not in toks:
            split.append({"name": c["name"], "dns": dtoks})
            continue
        addrs = [t for t in dtoks if service_ip_literal(t) is not None]
        full.append({"name": c["name"], "dns": dtoks, "needs_update": bool(current) and addrs != current})
    return {
        "dns1": dns1,
        "dns2": dns2,
        "dns_servers": current,
        "wg_subnet": wg_subnet(),
        "clients": full,
        "split_clients": split,
        "split_count": len(split),
        "needs_update_count": sum(1 for c in full if c["needs_update"]),
    }


def cmd_dns_status(_):
    print(json.dumps(dns_status_dict()))


def cmd_dns_check(args):
    if len(args) < 1:
        die("usage: dns-check SERVER [NAME]")
    server = valid_dns_server(args[0])
    name = valid_dns_name(args[1]) if len(args) > 1 else DNS_TEST_NAME
    res = dns_query(server, name)
    res["vpn_address"] = is_vpn_address(server)
    if res["vpn_address"]:
        res["detail"] += " (this server's VPN address — listening there)"
    print(json.dumps(res))


def parse_dns_args(args):
    out, override = {}, False
    for a in args:
        if "=" not in a:
            die("bad dns argument %r (want key=value)" % a)
        k, v = a.split("=", 1)
        if k == "dns1":
            out["dns1"] = valid_dns_server(v)
        elif k == "dns2":
            out["dns2"] = "" if v in ("", "none", "-") else valid_dns_server(v)
        elif k == "override":
            if v not in ("on", "off"):
                die("override must be on or off")
            override = v == "on"
        elif k == "test":
            out["test"] = valid_dns_name(v)
        elif k == "client":
            if not valid_name(v):
                die("invalid client name %r" % v)
            out.setdefault("clients", []).append(v)
        elif k == "split_client":
            if not valid_name(v):
                die("invalid client name %r" % v)
            out.setdefault("split_clients", []).append(v)
        elif k == "search":
            out["search"] = valid_dns_name(v)
        else:
            die("unknown dns key %r" % k)
    return out, override


def cmd_dns_save(args):
    print(json.dumps(save_client_dns(args)))


def save_client_dns(args):
    opts, override = parse_dns_args(args)
    if "dns1" not in opts:
        die("dns1 is required")
    servers = [opts["dns1"]] + ([opts["dns2"]] if opts.get("dns2") else [])
    name = opts.get("test", DNS_TEST_NAME)
    results = []
    for srv in servers:
        r = dns_query(srv, name)
        r["vpn_address"] = is_vpn_address(srv)
        results.append(r)
    bad = [r for r in results if not r["reachable"]]
    if bad and not override:
        die(
            "refusing to save: %s did not answer for %s (%s). Tick override to save anyway."
            % (", ".join(r["server"] for r in bad), name, bad[0]["detail"])
        )
    backup = save_server({"DNS1": opts["dns1"], "DNS2": opts.get("dns2", "")})
    return {
        "ok": True,
        "dns1": opts["dns1"],
        "dns2": opts.get("dns2", ""),
        "override": override,
        "backup": backup,
        "results": results,
    }


def set_client_dns(name, tokens):
    """Set the DNS line of one client config (both copies, atomically)."""
    if not valid_name(name):
        die("invalid client name")
    path = os.path.join(CONFDIR, name + ".conf")
    if os.path.islink(path):
        die("refusing symlink")
    with open(path) as f:
        old = f.read()
    lines, section, done, address_at = [], None, False, None
    for ln in old.splitlines():
        s = ln.strip()
        if s.startswith("["):
            section = s
        key = s.split("=", 1)[0].strip().lower() if "=" in s else ""
        if section == "[Interface]" and key == "dns":
            if done:
                continue  # a second DNS line would duplicate the new one: drop the old
            lines.append("DNS = " + ", ".join(tokens))
            done = True
            continue
        lines.append(ln)
        if section == "[Interface]" and key == "address":
            address_at = len(lines) - 1
    if not done:
        if address_at is None:
            die("%s: no [Interface] Address/DNS line" % name)
        lines.insert(address_at + 1, "DNS = " + ", ".join(tokens))
    data = "\n".join(lines) + "\n"
    atomic_write(path, data)
    sync_home_copy(path, old, data)
    return True


# ------------------------------------------------------------------ client DNS lines (read-only)
def dns_bypass_dict(now=None):
    """Per-client DNS: each config's DNS line against the server's DNS setting. Read-only."""
    sv = load_server()
    dns1, dns2 = sv.get("DNS1", ""), sv.get("DNS2", "")
    current = [d for d in (dns1, dns2) if d]
    vpn_ip = dns_vpn_ip()
    try:
        cs = clients()
    except OSError, ValueError:
        cs = []
    entries, stale = [], []
    for c in cs:
        try:
            dtoks = client_dns_tokens(c["name"])
            toks = client_allowed_tokens(c["name"])
        except OSError:
            dtoks, toks = [], []
        full = "0.0.0.0/0" in toks
        addrs = [t for t in dtoks if service_ip_literal(t) is not None]
        is_stale = bool(full and current and addrs != current)
        entries.append(
            {
                "name": c["name"],
                "ip": c["ip"],
                "dns": dtoks,
                "full_tunnel": full,
                "via_server": bool(vpn_ip and vpn_ip in dtoks),
                "stale": is_stale,
            }
        )
        if is_stale:
            stale.append({"name": c["name"], "ip": c["ip"], "dns": dtoks})
    return {
        "dns1": dns1,
        "dns2": dns2,
        "dns_servers": current,
        "vpn_dns": vpn_ip,
        "clients": entries,
        "stale_clients": stale,
        "stale_count": len(stale),
    }


def cmd_dns_bypass_status(_):
    print(json.dumps(dns_bypass_dict()))


def save_client_dns_backup(names):
    """Back up the named client configs (both copies) to /var/lib/opsdesk-vpn/backups
    before a DNS rewrite. Returns the backup's file name, or "" when there is nothing
    to back up. Owner and mode are recorded from the live files."""
    todo, seen = [], set()
    try:
        home = settings().get("install_home", "")
    except SystemExit:
        home = ""
    for name in names:
        candidates = [os.path.join(CONFDIR, name + ".conf")]
        if home:
            candidates.append(os.path.join(home, "configs", name + ".conf"))
        for path in candidates:
            if path in seen or os.path.islink(path) or not os.path.isfile(path):
                continue
            seen.add(path)
            arc = name + ".conf" if path == candidates[0] else "home-" + name + ".conf"
            todo.append((arc, path))
    if not todo:
        return ""
    backup_dir()
    fname = "dns-rewrite-%s-%s.tar.gz" % (time.strftime("%Y%m%d-%H%M%S"), os.urandom(3).hex())
    path = os.path.join(BACKUP_DIR, fname)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
        for arc, src in todo:
            st = os.stat(src)
            with open(src, "rb") as f:
                data = f.read()
            ti = tarfile.TarInfo(arc)
            ti.size, ti.mode, ti.mtime = len(data), st.st_mode & 0o777, int(st.st_mtime)
            ti.uid, ti.gid = st.st_uid, st.st_gid
            tar.addfile(ti, io.BytesIO(data))
    return fname


def cmd_dns_rewrite(args):
    opts, _override = parse_dns_args(args)
    chosen = opts.get("clients", [])
    split_chosen = opts.get("split_clients", [])
    if not chosen and not split_chosen:
        die("no clients chosen")
    sv = load_server()
    current = [d for d in (sv.get("DNS1", ""), sv.get("DNS2", "")) if d]
    if not current:
        die("no DNS servers configured; set them first")
    search = opts.get("search", "")
    desired = list(current)
    if search and search not in desired:
        desired.append(search)

    def wanted(name):
        tokens = list(desired)
        if not search:
            for t in client_dns_tokens(name):
                if service_ip_literal(t) is None and t not in tokens:
                    tokens.append(t)
        return tokens

    changed, skipped = [], []
    for name in chosen:
        if "0.0.0.0/0" not in client_allowed_tokens(name):
            if name in split_chosen:
                continue  # handled below
            skipped.append(name)  # split clients have no DNS line by design unless explicitly chosen
            continue
        if client_dns_tokens(name) != wanted(name) and name not in changed:
            changed.append(name)
    for name in split_chosen:
        if client_dns_tokens(name) != wanted(name) and name not in changed:
            changed.append(name)
    # Back up both copies of every config that will change, then rewrite only its DNS line
    # (set_client_dns writes atomically, keeping owner and mode).
    backup = save_client_dns_backup(changed)
    for name in changed:
        set_client_dns(name, wanted(name))
    print(
        json.dumps(
            {
                "ok": True,
                "dns": desired,
                "clients_changed": changed,
                "skipped_split": skipped,
                "backup": backup,
            }
        )
    )


def cmd_dns_fix_stale(_):
    """Rewrite the DNS line of every full-tunnel client config that differs from the
    server's DNS setting (the Overview's "fix" button). Split-tunnel clients have no DNS
    line by design and are left alone."""
    sv = load_server()
    current = [d for d in (sv.get("DNS1", ""), sv.get("DNS2", "")) if d]
    if not current:
        die("no DNS servers configured; set them first")
    changed = []
    for c in clients():
        if "0.0.0.0/0" not in client_allowed_tokens(c["name"]):
            continue
        addrs = [t for t in client_dns_tokens(c["name"]) if service_ip_literal(t) is not None]
        if addrs != current:
            changed.append(c["name"])
    backup = save_client_dns_backup(changed)
    for name in changed:
        extra = [t for t in client_dns_tokens(name) if service_ip_literal(t) is None]
        set_client_dns(name, [*current, *[t for t in extra if t not in current]])
    print(
        json.dumps(
            {"ok": True, "dns": current, "clients_changed": changed, "skipped_split": [], "backup": backup}
        )
    )


# ------------------------------------------------------------------ this server's own DNS
RESOLV_CONF = "/etc/resolv.conf"


def parse_resolv_conf(text):
    nameservers, kept = [], []
    for ln in (text or "").splitlines():
        parts = ln.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            nameservers.append(parts[1])
        elif ln.strip():
            kept.append(ln)
    return {"nameservers": nameservers, "kept": kept}


def server_dns_dict():
    """Does this server itself resolve through its own DNS service? OK requires a loopback
    nameserver in /etc/resolv.conf and the DNS service actually answering there."""
    is_link = os.path.islink(RESOLV_CONF)
    try:
        with open(RESOLV_CONF) as f:
            parsed = parse_resolv_conf(f.read())
    except OSError:
        parsed = {"nameservers": [], "kept": []}
    answer = dns_self_check("127.0.0.1")
    answering = bool(answer.get("reachable"))
    loopback = [ns for ns in parsed["nameservers"] if ns in ("127.0.0.1", "::1")]
    via = bool(loopback and answering)
    if via:
        detail = "nameserver %s, and this server's DNS answers there" % loopback[0]
    elif not answering:
        detail = "this server's DNS is not answering at 127.0.0.1:53 (%s)" % answer.get("detail", "no answer")
    elif is_link:
        detail = (
            "%s is a symlink (managed by systemd-resolved or similar), not pointing at 127.0.0.1"
            % RESOLV_CONF
        )
    else:
        detail = "nameserver(s) %s are not this server's own DNS" % (
            ", ".join(parsed["nameservers"]) or "(none)"
        )
    return {
        "nameservers": parsed["nameservers"],
        "via_local": via,
        "dns_answering": answering,
        "dns_detail": answer.get("detail", ""),
        "symlink": is_link,
        "detail": detail,
    }


def cmd_server_dns_status(_):
    print(json.dumps(server_dns_dict()))


def cmd_server_dns_apply(_):
    """Point /etc/resolv.conf at this server's own DNS: only after it answers
    a test lookup there, with a backup in the backups dir and the old servers kept as
    comments. Rolled back automatically when the post-switch lookup fails."""
    before = server_dns_dict()
    if not before["dns_answering"]:
        die(
            "refusing: this server's DNS is not answering at 127.0.0.1:53 (%s); "
            "this server would be left unable to resolve names" % before["dns_detail"],
            1,
        )
    if os.path.islink(RESOLV_CONF):
        die(
            "refusing: %s is a symlink managed by another resolver; point that "
            "resolver at 127.0.0.1 instead" % RESOLV_CONF,
            1,
        )
    try:
        with open(RESOLV_CONF, "rb") as f:
            original = f.read()
    except OSError as e:
        die("cannot read %s: %s" % (RESOLV_CONF, e), 1)
    backup_dir()
    backup_name = "server-resolv-%s.bak" % time.strftime("%Y%m%d-%H%M%S")
    backup_path = os.path.join(BACKUP_DIR, backup_name)
    fd = os.open(backup_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(original)
    parsed = parse_resolv_conf(original.decode("utf-8", "replace"))
    lines = ["# OpsDesk VPN: this server resolves via its own DNS (opsdesk-vpn-dns).", "nameserver 127.0.0.1"]
    lines += ["# fallback (previous): nameserver %s" % ns for ns in parsed["nameservers"]]
    lines += parsed["kept"]
    atomic_write(RESOLV_CONF, "\n".join(lines) + "\n")
    after = dns_query("127.0.0.1", DNS_TEST_NAME)
    if not after.get("reachable"):
        atomic_write(RESOLV_CONF, original.decode("utf-8", "replace"))
        die(
            "rolled back: this server's DNS did not answer after the switch (%s); %s restored from %s"
            % (after.get("detail", "no answer"), RESOLV_CONF, backup_name),
            1,
        )
    print(
        json.dumps(
            {
                "ok": True,
                "nameservers": ["127.0.0.1"],
                "via_local": True,
                "backup": backup_name,
                "detail": after.get("detail", ""),
            }
        )
    )


# ------------------------------------------------------------------ internal DNS zone (served by dnsmasq)
ZONE = ""  # the internal DNS zone: chosen by the admin when turning internal names on (zone-enable zone=...)
ZONE_RE = re.compile(
    r"^(?=.{4,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z"
)
ZONE_STATE_FILE = "/var/lib/opsdesk-vpn/dns-zone.json"
CLOUDFLARE_TOKEN_FILE = "/etc/opsdesk-vpn/cloudflare.token"  # noqa: S105 (path, not a secret)
CLOUDFLARE_DIR = "/etc/opsdesk-vpn/cloudflare.d"  # one key per further domain: <domain>.token
CERT_CONF = "/etc/opsdesk-vpn/cert.conf"
CF_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,200}\Z")
CF_VERIFY_URL = "https://api.cloudflare.com/client/v4/user/tokens/verify"
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+\Z")
ACME_STATE_DIR = "/var/lib/opsdesk-vpn/acme"
CERT_META_FILE = "/var/lib/opsdesk-vpn/cert-renew.json"
SS = "/usr/bin/ss"
LEGO = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "lego")


def refresh_zone():
    """Load the configured zone from the state file (when one is saved) into ZONE.
    Installs from before the zone was configurable never saved it: recover it from the
    zone.conf they rendered, so an upgrade keeps answering the same names."""
    global ZONE
    zone = load_zone_state().get("zone")
    if not zone:
        try:
            with open(os.path.join(DNS_DIR, "zone.conf")) as f:
                m = re.search(r"^local=/([^/\s]+)/\s*$", f.read(), re.M)
            zone = m.group(1) if m else ""
        except OSError:
            zone = ""
    ZONE = zone if isinstance(zone, str) and ZONE_RE.match(zone) else ""


def persist_zone():
    """Save a zone recovered by refresh_zone (an install from before it was configurable) in
    the state file, so it no longer depends on the rendered zone.conf."""
    st = load_zone_state()
    if ZONE and st.get("zone") != ZONE:
        st["zone"] = ZONE
        save_zone_state(st)


def extra_domains():
    """Domains besides the main one: [{"zone", "devices"}]. `devices`: device names answer there too."""
    out: list = []
    for d in load_zone_state().get("extra") or []:
        z = d.get("zone") if isinstance(d, dict) else None
        if isinstance(z, str) and ZONE_RE.match(z) and z != ZONE and z not in [o["zone"] for o in out]:
            out.append({"zone": z, "devices": bool(d.get("devices"))})
    return out


def all_zones():
    """Every domain answered here, the main one first."""
    return ([ZONE] if ZONE else []) + [d["zone"] for d in extra_domains()]


def zone_of(name, zones=None):
    """The domain a name belongs to (the longest that fits), or ""."""
    fits = [z for z in (all_zones() if zones is None else zones) if name == z or name.endswith("." + z)]
    return max(fits, key=len, default="")


def require_zone():
    if not ZONE:
        die("no internal DNS zone is set; turn on internal names and choose a domain first")


def zone_fqdn(name):
    """A full name inside one of the domains; a bare label goes into the main one."""
    require_zone()
    name = (name or "").strip().lower().rstrip(".")
    zone = zone_of(name)
    if name and name == zone:
        return zone
    label = name[: -(len(zone) + 1)] if zone else name
    if not valid_name(label):
        die("invalid DNS name %r (use a single label like 'nas', or a name in one of your domains)" % name)
    return label + "." + (zone or ZONE)


def zone_label(name):
    fqdn = zone_fqdn(name)
    zone = zone_of(fqdn)
    return "@" if fqdn == zone else fqdn[: -(len(zone) + 1)]


def _ss_port53():
    ss = SS if os.path.exists(SS) else "/usr/sbin/ss"
    if not os.path.exists(ss):
        return {"ok": False, "detail": "ss not found", "owners": [], "conflict": False}
    r = run([ss, "-H", "-lnup", "sport", "=", ":53"], timeout=10)
    out = (r.stdout or "") + (r.stderr or "")
    owners = []
    for m in re.finditer(r'users:\(\("([^"]+)"', out):
        owners.append(m.group(1))
    # also catch tcp? prompt said ss -lnup (udp) but DNS can be tcp too; check both
    r2 = run([ss, "-H", "-lntp", "sport", "=", ":53"], timeout=10)
    out2 = (r2.stdout or "") + (r2.stderr or "")
    for m in re.finditer(r'users:\(\("([^"]+)"', out2):
        n = m.group(1)
        if n not in owners:
            owners.append(n)
    conflict = bool(owners) and not all(o == "dnsmasq" for o in owners)
    return {
        "ok": True,
        "owners": owners,
        "conflict": conflict,
        "detail": ", ".join(owners) if owners else "(nothing listening on port 53)",
    }


# ---------------------------------------------------------------- DNS server (dnsmasq)
# DNS for VPN clients: this server's internal names (the zone below) and ad blocking,
# answered by dnsmasq on the VPN address and 127.0.0.1 only.
# Everything is generated from OpsDesk's own state; no other program holds a copy.
DNSMASQ = "/usr/sbin/dnsmasq"
DNS_UNIT = "opsdesk-vpn-dns.service"
DNS_MAIN_CONF = "/etc/opsdesk-vpn/dnsmasq.conf"
DNS_DIR = "/var/lib/opsdesk-vpn/dns"
DNS_SETTINGS_FILE = "/var/lib/opsdesk-vpn/dns-settings.json"
ADGUARD_UNIT = "AdGuardHome.service"  # only to retire it once, on the upgrade to dnsmasq
# In the Docker image there is no unit for it: the helper runs dnsmasq itself (the image sets
# OPSDESK_VPN_DNS_PROCESS=1) and tracks it by this pid file.
DNS_PROCESS = os.environ.get("OPSDESK_VPN_DNS_PROCESS") == "1"
DNS_PIDFILE = "/run/opsdesk-vpn-dnsmasq.pid"
# Query counts: dnsmasq logs queries to a file in RAM (the unit's RuntimeDirectory, root
# only); every minute the collector counts the new lines into per-day totals and empties
# it. Names are never kept: only how many queries, and how many were blocked.
DNS_QUERY_LOG = "/run/opsdesk-vpn-dns/queries.log"
DNS_STATS_DAYS = 31
DNS_QUERY_LOG_MAX = 256 * 1024 * 1024  # a collector that stopped: drop it rather than fill RAM
DNS_DEFAULT_UPSTREAMS = ["9.9.9.9", "149.112.112.112"]  # Quad9: also refuses known malware domains
DNS_LIST_PRESETS = {
    "hagezi-pro": (
        "HaGeZi Multi PRO (ads, tracking, malware; recommended)",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt",
    ),
    "hagezi-light": (
        "HaGeZi Multi LIGHT (fewer blocks, almost never breaks a site)",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt",
    ),
    "hagezi-ultimate": (
        "HaGeZi Multi ULTIMATE (strictest; can break some sites)",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/ultimate-onlydomains.txt",
    ),
    "stevenblack": (
        "StevenBlack unified hosts (ads and malware)",
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    ),
}
DNS_LIST_MAX_BYTES = 64 * 1024 * 1024
DNS_LIST_MAX_DOMAINS = 2_000_000
DNS_MAX_LISTS = 8
DNS_MAX_ALLOW = 500
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,62}\Z")


def dns_domain(text):
    """A lower-case domain name, or "" when `text` is not one."""
    d = (text or "").strip().lower().rstrip(".")
    if d.startswith("*."):
        d = d[2:]
    return d if _DOMAIN_RE.match(d) and ".." not in d else ""


def parse_blocklist(text):
    """The domains in a blocklist, whatever its format: plain domains, hosts files
    ("0.0.0.0 ads.example"), adblock rules ("||ads.example^") or dnsmasq lines
    ("local=/ads.example/", "address=/ads.example/0.0.0.0"). Only domain names come out:
    nothing from a list is ever copied into dnsmasq's config as it is."""
    out = set()
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].split("!", 1)[0].strip()
        if not line:
            continue
        if line.startswith(("local=/", "address=/", "server=/")):
            parts = line.split("/")
            cands = parts[1:2] if len(parts) >= 3 else []
        elif line.startswith("||"):
            body = line[2:]
            if "^" not in body or "$" in body or "/" in body:
                continue
            cands = [body.split("^", 1)[0]]
        else:
            fields = line.split()
            if len(fields) >= 2:
                try:
                    ipaddress.ip_address(fields[0])
                except ValueError:
                    continue
                cands = fields[1:]
            else:
                cands = fields
        for c in cands:
            d = dns_domain(c)
            if d and d not in ("localhost", "localhost.localdomain", "local", "broadcasthost"):
                out.add(d)
        if len(out) >= DNS_LIST_MAX_DOMAINS:
            break
    return out


def dns_settings_default():
    return {
        "upstreams": list(DNS_DEFAULT_UPSTREAMS),
        "blocking": True,
        "nightly": True,  # refresh the lists every night (timer, or the container's loop)
        "lists": [DNS_LIST_PRESETS["hagezi-pro"][1]],
        "allow": [],
    }


def load_dns_settings():
    st = dns_settings_default()
    try:
        with open(DNS_SETTINGS_FILE) as f:
            saved = json.load(f)
    except OSError, ValueError:
        saved = {}
    if isinstance(saved, dict):
        for k in ("upstreams", "lists", "allow"):
            if isinstance(saved.get(k), list):
                st[k] = [str(x) for x in saved[k]]
        for k in ("blocking", "nightly"):
            if isinstance(saved.get(k), bool):
                st[k] = saved[k]
        for k in (
            "lists_updated",
            "blocked_count",
            "lists_error",
            "list_counts",
            "migrated_from_adguard",
            "paused_until",
        ):
            if k in saved:
                st[k] = saved[k]
    return st


def save_dns_settings(st):
    os.makedirs(os.path.dirname(DNS_SETTINGS_FILE), exist_ok=True)
    atomic_write_new(DNS_SETTINGS_FILE, json.dumps(st, indent=2, sort_keys=True) + "\n", mode=0o644)


def valid_upstream(text):
    """An upstream DNS server: an IP address, optionally with #port (dnsmasq's syntax)."""
    host, _, port = (text or "").strip().partition("#")
    try:
        # anything may follow "%" in an IPv6 address, new lines too, and this goes into a config file
        ip = ipaddress.ip_address("" if "%" in host else host)
    except ValueError:
        die("bad upstream DNS server %r (want an IP address, optionally #port)" % text[:60])
    if ip.is_loopback or ip.is_unspecified:
        die("upstream DNS server %s would ask this server itself" % ip)
    if port and (not port.isdigit() or not 0 < int(port) < 65536):
        die("bad port in %r" % text[:60])
    return str(ip) + ("#" + port if port else "")


def valid_list_url(text):
    url = (text or "").strip()
    if url in DNS_LIST_PRESETS:
        return DNS_LIST_PRESETS[url][1]
    if not re.fullmatch(r"^https://[A-Za-z0-9.-]{1,253}(:\d{1,5})?/[A-Za-z0-9._~%/+=&?-]{0,500}$", url):
        die("bad blocklist address %r (want an https:// address)" % url[:80])
    return url


def dns_vpn_ip():
    net = wg_subnet()
    return str(ipaddress.ip_network(net, strict=False).network_address + 1) if net else ""


def _list_cache_path(url):
    return os.path.join(DNS_DIR, "lists", hashlib.sha256(url.encode()).hexdigest()[:24] + ".txt")


# DNS for the devices that go out through an exit node. dnsmasq cannot choose its upstream by who asks, so
# each exit in use has one more: the same names and blocklist, on a port of its own, and every question to a
# public DNS server is bound to the exit's link. A link that is down means no answer, never one from here.
DNS_EXIT_PORT = 10530  # + slot, on the VPN address
DNS_EXIT_DIR = "/run/opsdesk-vpn-dns"  # with the processes, gone after a restart
DNS_EXIT_CACHE = 1000


def _dns_on():
    """Devices are given this server's DNS. It also counts as on while it is not answering: names that do not
    work are noticed, names asked somewhere else are not."""
    return DNS_PROCESS and os.path.exists(DNS_MAIN_CONF)


def exit_dns_files(slot):
    base = os.path.join(DNS_EXIT_DIR, "exit%d" % slot)
    return base + ".conf", base + ".pid"


def own_upstream(upstream):
    """A DNS server on a private address: someone's own, which looks names up from where it stands."""
    return not ipaddress.ip_address(upstream.partition("#")[0]).is_global


def exit_upstreams(ups, slot):
    """The `server=` values of an exit's DNS. A link carries IPv4 only, so a public IPv6 server is left out:
    it could only be asked from here."""
    return [
        u if own_upstream(u) else "%s@%s" % (u, link_dev(slot))
        for u in ups
        if own_upstream(u) or ":" not in u
    ]


def render_dns_main_conf(vpn_ip, st, slot=0):
    """dnsmasq's settings; with `slot`, those of the one that asks through that exit."""
    lines = [
        "# Written by OpsDesk VPN (opsdesk-vpn-helper); changes here are overwritten.",
        "# DNS for VPN clients: internal names and ad blocking. Edit them on the DNS page.",
        "port=%d" % (DNS_EXIT_PORT + slot if slot else 53),
    ]
    if not slot:
        lines.append("listen-address=127.0.0.1")
    if vpn_ip:
        lines.append("listen-address=%s" % vpn_ip)
    lines += [
        # Binds each address when it appears: the WireGuard interface may come up later.
        "bind-dynamic",
        "no-resolv",
        "no-hosts",
        "no-poll",
        "domain-needed",
        "bogus-priv",
        "stop-dns-rebind",
        "rebind-localhost-ok",
        *["rebind-domain-ok=/%s/" % z for z in all_zones()],
        # "Does not exist" for this name tells Firefox to use the system's DNS, this server, instead of
        # its own DNS over HTTPS, unless the person chose that themselves.
        "local=/use-application-dns.net/",
        "cache-size=%d" % (DNS_EXIT_CACHE if slot else 10000),
        "local-ttl=60",
        "pid-file=%s" % (exit_dns_files(slot)[1] if slot else DNS_PIDFILE if DNS_PROCESS else ""),
    ]
    lines += ["log-queries", "log-facility=%s" % DNS_QUERY_LOG]  # counted, then emptied, each minute
    ups = st.get("upstreams") or DNS_DEFAULT_UPSTREAMS
    if slot:
        ups = exit_upstreams(ups, slot)
    lines += ["server=%s" % u for u in ups]
    if len(ups) > 1:
        # Ask every upstream at once and use the first answer: one slow or lossy server
        # (Quad9's second address dropped ~12% of first tries) never makes a client wait.
        lines.append("all-servers")
    lines += [
        "conf-file=%s" % os.path.join(DNS_DIR, "zone.conf"),
        "conf-file=%s" % os.path.join(DNS_DIR, "blocklist.conf"),
    ]
    return "\n".join(lines) + "\n"


def render_zone_conf(enabled, records):
    zones = all_zones()
    out = ["# Internal names (%s), from %s." % (", ".join(zones) or "no zone set", ZONE_STATE_FILE)]
    if not enabled or not ZONE:
        return "\n".join(out + ["# The internal DNS zone is off."]) + "\n"
    out += [
        "local=/%s/" % z for z in zones
    ]  # answered here only: unknown names are NXDOMAIN, never forwarded
    by_name: dict = {}
    cnames = []
    for r in records:
        d = dns_domain(r.get("domain"))
        if not d or not zone_of(d, zones):
            continue
        if r.get("kind") == "CNAME":
            t = dns_domain(r.get("answer"))
            if t:
                cnames.append("cname=%s,%s" % (d, t))
            continue
        try:
            ip = str(ipaddress.ip_address(str(r.get("answer"))))
        except ValueError:
            continue
        by_name.setdefault(d, []).append(ip)
    for d in sorted(by_name):
        out.append("host-record=%s,%s" % (d, ",".join(sorted(set(by_name[d])))))
    return "\n".join(out + sorted(cnames)) + "\n"


DNS_PAUSE_MAX_MIN = 24 * 60


def dns_paused(st, now=None):
    """Ad blocking is paused (a timed "turn it off for a while") until this epoch second."""
    if not st.get("blocking"):
        return False
    until = st.get("paused_until") or 0
    return isinstance(until, (int, float)) and until > (time.time() if now is None else now)


def render_blocklist_conf(st, domains):
    out = ["# Ad blocking, from the lists on the DNS page (updated daily)."]
    if not st.get("blocking"):
        return "\n".join(out + ["# Ad blocking is off."]) + "\n"
    if dns_paused(st):
        return "\n".join(out + ["# Ad blocking is paused until %d." % int(st["paused_until"])]) + "\n"
    allow = {dns_domain(a) for a in st.get("allow") or []} - {""}
    zone_names = tuple(all_zones())
    blocked = []
    for d in sorted(domains):
        if d in allow or d.endswith(zone_names) or any(d.endswith("." + a) for a in allow):
            continue
        # Answered here for the name and everything below it: 0.0.0.0 / :: for A / AAAA and
        # NODATA for other types, never NXDOMAIN. Windows takes NXDOMAIN from the VPN as "ask
        # my other adapters" and waits ~11 s on their DNS servers, which a full tunnel blocks.
        blocked.append("local=/%s/\naddress=/%s/#" % (d, d))
    # An allowed name below a blocked one: ask the upstream servers for it after all.
    out += blocked + ["server=/%s/#" % a for a in sorted(allow)]
    return "\n".join(out) + "\n"


def _cached_list_domains(st):
    domains, counts = set(), {}
    for url in st.get("lists") or []:
        try:
            with open(_list_cache_path(url)) as f:
                got = {ln.strip() for ln in f if ln.strip()}
        except OSError:
            got = set()
        counts[url] = len(got)
        domains |= got
    return domains, counts


def _dns_pid(slot=0):
    """The pid of our own dnsmasq (process mode), or that of an exit, or 0. A stale pid file may name
    another process (the container shares the host's pids), so its command line must match."""
    conf, pidfile = exit_dns_files(slot) if slot else (DNS_MAIN_CONF, DNS_PIDFILE)
    try:
        with open(pidfile) as f:
            pid = int(f.read().strip() or 0)
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            cmd = f.read().split(b"\0")
    except OSError, ValueError:
        return 0
    want = ("--conf-file=%s" % conf).encode()
    return pid if cmd and cmd[0].endswith(b"dnsmasq") and want in cmd else 0


def _dns_unit_active():
    if DNS_PROCESS:
        return bool(_dns_pid())
    return run([SYSTEMCTL, "is-active", DNS_UNIT], timeout=10).stdout.strip() == "active"


def _dns_stop_process(slot=0):
    pid = _dns_pid(slot)
    if not pid:
        return
    with contextlib.suppress(OSError):
        os.kill(pid, 15)
    for _ in range(50):
        try:
            with open("/proc/%d/stat" % pid) as f:
                if f.read().rsplit(")", 1)[-1].split()[0] == "Z":
                    break  # exited; only its parent has yet to collect it
        except OSError:
            break
        time.sleep(0.1)


def _dns_restart():
    """Restart DNS with the files on disk: the unit, or (process mode) our own dnsmasq."""
    if not DNS_PROCESS:
        return run([SYSTEMCTL, "restart", DNS_UNIT], timeout=120)
    _dns_stop_process()
    return run(
        [DNSMASQ, "--conf-file=%s" % DNS_MAIN_CONF], timeout=120
    )  # it daemonises and writes the pid file


def exit_dns_apply(st=None):
    """Run one dnsmasq for each exit that a device has chosen, restart those whose settings, names, blocklist
    or link changed or that stopped, and stop the rest. One that does not start leaves its devices without
    names, which links_status() says; it is tried again every half minute."""
    st, want = load_net_state() if st is None else st, {}
    if _dns_on():
        links, settings, chosen = active_links(st), load_dns_settings(), set(exit_choices(st).values())
        # dnsmasq reads these once, and looks its link up by number: a change in either must restart it.
        stamps = [os.stat(p).st_mtime_ns if os.path.exists(p) else 0 for p in _dns_shared_files()]
        for ln in (links[n] for n in sorted(chosen & set(links)) if links[n].get("exit")):
            number = 0
            with contextlib.suppress(OSError):
                number = socket.if_nametoindex(link_dev(ln["slot"]))
            want[ln["slot"]] = render_dns_main_conf(dns_vpn_ip(), settings, ln["slot"]) + (
                "# link %d, names and blocklist %s\n" % (number, " ".join(map(str, stamps)))
            )
    with contextlib.suppress(OSError):
        for name in os.listdir(DNS_EXIT_DIR):
            m = re.fullmatch(r"exit(\d+)\.conf", name)
            if m and int(m.group(1)) not in want:
                _dns_stop_process(int(m.group(1)))
                os.unlink(os.path.join(DNS_EXIT_DIR, name))
    for slot, text in want.items():
        conf = exit_dns_files(slot)[0]
        same = _read_text(conf) == text
        if same and _dns_pid(slot):
            continue
        log = logging.getLogger("opsdesk.helper")
        if same:
            log.warning("the DNS of %s is not running: starting it", link_dev(slot))
        os.makedirs(DNS_EXIT_DIR, mode=0o700, exist_ok=True)
        _dns_stop_process(slot)
        atomic_write_new(conf, text, mode=0o644)
        try:
            r = run([DNSMASQ, "--conf-file=%s" % conf], timeout=120)  # returns once it is listening
            why = (r.stderr or "").strip()[:300] or "exit %d" % r.returncode if r.returncode else ""
        except (OSError, subprocess.TimeoutExpired) as e:
            why = str(e)
        if why:
            log.error("the DNS of %s did not start: %s", link_dev(slot), why)


def exit_dns_state(st, home):
    """{device: {"state", "servers"}} for each device that goes out through an exit: whether its DNS leaves
    there too ("ok"), or why not."""
    links, vpn_ip, out = active_links(st), dns_vpn_ip(), {}
    ups = load_dns_settings().get("upstreams") or DNS_DEFAULT_UPSTREAMS
    for device, node in exit_choices(st).items():
        ln = links.get(node) or {}
        if device in home or not ln.get("exit"):
            continue
        asks = []  # what its own config names; a public server there is answered by OpsDesk all the same
        with contextlib.suppress(OSError):
            asks = [str(ip) for ip in map(service_ip_literal, client_dns_tokens(device)) if ip]
        state, servers = "ok", []
        if not _dns_on():
            state = "off"
        elif not asks or any(a != vpn_ip and own_upstream(a) for a in asks):
            state, servers = "device", [a for a in asks if a != vpn_ip and own_upstream(a)]
        elif not _dns_pid(ln["slot"]):
            state = "down"
        elif not exit_upstreams(ups, ln["slot"]):
            state = "ipv6"
        elif any(own_upstream(u) for u in ups):
            state, servers = "own", [u for u in ups if own_upstream(u)]
        out[device] = {"state": state, "servers": servers}
    return out


def _dns_shared_files():
    return [os.path.join(DNS_DIR, n) for n in ("zone.conf", "blocklist.conf")]


def _dns_follow(first):
    """After the main DNS: the exits' DNS gets the same change. The first time, devices are sent to it."""
    if not DNS_PROCESS:
        return
    try:
        if first:
            apply_network(load_net_state())
        else:
            exit_dns_apply()
    except SystemExit:  # die() said why; the main DNS works, and links-check tries again
        logging.getLogger("opsdesk.helper").error("the DNS of the exit nodes did not follow the change")


def dns_apply(st=None, restart=True):
    """Write dnsmasq's config from OpsDesk's state, check it with `dnsmasq --test`,
    swap it in and restart the DNS unit; then check that it answers. Any failure puts
    the previous files back (and restarts on them), so DNS is never left broken."""
    st = st or load_dns_settings()
    zst = load_zone_state()
    domains, counts = _cached_list_domains(st)
    vpn_ip = dns_vpn_ip()
    files = {
        DNS_MAIN_CONF: render_dns_main_conf(vpn_ip, st),
        os.path.join(DNS_DIR, "zone.conf"): render_zone_conf(bool(zst.get("enabled")), load_zone_records()),
        os.path.join(DNS_DIR, "blocklist.conf"): render_blocklist_conf(st, domains),
    }
    os.makedirs(DNS_DIR, mode=0o755, exist_ok=True)
    os.makedirs(os.path.dirname(DNS_MAIN_CONF), mode=0o755, exist_ok=True)
    os.makedirs(os.path.dirname(DNS_QUERY_LOG), mode=0o700, exist_ok=True)  # the unit's own, or Docker
    old = {}
    for path in files:
        try:
            with open(path) as f:
                old[path] = f.read()
        except OSError:
            old[path] = None
    if restart and all(old[p] == t for p, t in files.items()) and _dns_unit_active():
        # Nothing changed and DNS is running: no restart (each upgrade re-runs setup, and a
        # needless restart is a DNS outage for every client).
        _dns_follow(False)
        return {"ok": True, "restarted": False, "unchanged": True, "blocked": _blocked_count(files)}
    for path, text in files.items():
        if old[path] != text:
            atomic_write_new(path, text, mode=0o644)

    def put_back():
        for path, text in old.items():
            if text is None:
                with contextlib.suppress(OSError):
                    os.unlink(path)
            else:
                atomic_write_new(path, text, mode=0o644)

    if os.path.exists(DNSMASQ):
        t = run([DNSMASQ, "--test", "--conf-file=%s" % DNS_MAIN_CONF], timeout=120)
        if t.returncode != 0:
            put_back()
            die("dnsmasq refused the new config: %s" % ((t.stderr or t.stdout or "").strip()[:300]))
    if not restart:
        return {"ok": True, "restarted": False, "blocked": _blocked_count(files)}
    r = _dns_restart()
    answer = _dns_wait_answering() if r.returncode == 0 else {}
    if r.returncode != 0 or not answer.get("reachable"):
        why = (r.stderr or "").strip()[:200] or answer.get("detail") or "no answer"
        put_back()
        _dns_restart()
        die("DNS did not come back with the new settings (%s); the previous settings are back" % why)
    st["blocked_count"] = _blocked_count(files)
    st["list_counts"] = counts
    save_dns_settings(st)
    _dns_follow(old[DNS_MAIN_CONF] is None)
    return {"ok": True, "restarted": True, "blocked": st["blocked_count"]}


DNS_START_WAIT = 20.0  # seconds a restarted dnsmasq gets to load its lists and answer


def _dns_wait_answering(secs=None):
    """dnsmasq reads the blocklist before it answers (about a second for 250k names):
    ask until it answers or `secs` pass."""
    deadline = time.monotonic() + (DNS_START_WAIT if secs is None else secs)
    while True:
        answer = dns_self_check("127.0.0.1")
        if answer.get("reachable") or time.monotonic() > deadline:
            return answer
        time.sleep(0.25)


def _blocked_count(files):
    text = files.get(os.path.join(DNS_DIR, "blocklist.conf"), "")
    return text.count("\nlocal=/")


def _missing_lists(st):
    return [u for u in st.get("lists") or [] if not os.path.exists(_list_cache_path(u))]


def dns_lists_update(st=None):
    """Download each blocklist (https only, size-capped), keep only the domain names, and
    cache them. A list that fails keeps its previous copy; the error is recorded."""
    st = st or load_dns_settings()
    os.makedirs(os.path.join(DNS_DIR, "lists"), mode=0o755, exist_ok=True)
    errors = []
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for url in st.get("lists") or []:
        try:
            if not url.startswith("https://"):
                raise ValueError("not an https:// address")
            req = urllib.request.Request(url, headers={"User-Agent": "opsdesk-vpn"})  # noqa: S310 - https only
            with opener.open(req, timeout=60) as resp:  # noqa: S310 - https only (valid_list_url)
                body = resp.read(DNS_LIST_MAX_BYTES + 1)
            if len(body) > DNS_LIST_MAX_BYTES:
                raise ValueError("larger than %d MiB" % (DNS_LIST_MAX_BYTES // 1024 // 1024))
            domains = parse_blocklist(body.decode("utf-8", "replace"))
            if not domains:
                raise ValueError("no domain names in it")
            atomic_write_new(_list_cache_path(url), "\n".join(sorted(domains)) + "\n", mode=0o644)
        except (OSError, ValueError) as e:
            kept = (
                "last copy kept"
                if os.path.exists(_list_cache_path(url))
                else "no copy yet, nothing blocked from it"
            )
            errors.append("%s: %s (%s)" % (url, str(e)[:120], kept))
    st["lists_updated"] = int(time.time())
    st["lists_error"] = "; ".join(errors)[:600]
    save_dns_settings(st)
    return errors


_MONTH_NAMES = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
_MONTHS = {m: i for i, m in enumerate(_MONTH_NAMES, 1)}


def _dns_line_day(line, fallback):
    """The YYYY-MM-DD of a dnsmasq log line ("Dec 14 13:33:58 dnsmasq[1]: ..."); the year is
    this one, or last year for a December line read in January."""
    m = _MONTHS.get(line[:3])
    try:
        day = int(line[4:6])
    except ValueError:
        return fallback
    if not m:
        return fallback
    now = time.localtime()
    year = now.tm_year - (1 if m > now.tm_mon else 0)
    return "%04d-%02d-%02d" % (year, m, day)


# How dnsmasq logs a blocklist answer: null addresses and NODATA now, NXDOMAIN before 2026-12-15.
DNS_BLOCKED_ANSWERS = ("NXDOMAIN", "0.0.0.0", "::", "NODATA")  # noqa: S104 (an answer, not a bind)


def count_dns_log(text, today, with_clients=False, repeats=None):
    """{day: [queries, blocked]} from dnsmasq query-log lines. Blocked = a name answered
    from configuration (a blocklist) with NXDOMAIN, a null address or NODATA; internal
    names are not blocks. With with_clients, also return {day: {client IP: [queries,
    blocked]}}; no name is ever kept. A `repeats` dict gets {(client IP, name): blocked
    answers} for this text only (for the retry warning), and is not stored."""
    out: dict = {}
    clients: dict = {}
    zones = all_zones()
    asked: dict = {}  # per process: the client of its last query, and whether that was counted as blocked
    for line in text.splitlines():
        head, sep, rest = line.partition("]: ")
        if not sep:
            continue
        pid = head.rpartition("[")[2]  # the exits' dnsmasqs write to this log too, in between each other
        client_ip, counted = asked.get(pid, ("", True))
        day = _dns_line_day(line, today)
        if rest.startswith("query["):
            out.setdefault(day, [0, 0])[0] += 1
            marker = rest.rsplit(" from ", 1)
            client_ip = marker[1].strip() if len(marker) == 2 else ""
            by_client = clients.setdefault(day, {}).setdefault(client_ip, [0, 0])
            by_client[0] += 1
            asked[pid] = (client_ip, False)
        elif rest.startswith("config ") and not counted:
            name, _, answer = rest[len("config ") :].rpartition(" is ")
            name = name.lower()
            if answer not in DNS_BLOCKED_ANSWERS or zone_of(name, zones):
                continue
            asked[pid] = (client_ip, True)  # one block per query, however many answer lines it has
            out.setdefault(day, [0, 0])[1] += 1
            if client_ip:
                by_client = clients.setdefault(day, {}).setdefault(client_ip, [0, 0])
                by_client[1] += 1
                if repeats is not None:
                    repeats[(client_ip, name)] = repeats.get((client_ip, name), 0) + 1
    return (out, clients) if with_clients else out


def _dns_stats_path():
    return os.path.join(DNS_DIR, "stats.json")


def _load_dns_stats_doc():
    try:
        with open(_dns_stats_path()) as f:
            data = json.load(f)
    except OSError, ValueError, AttributeError:
        data = {}
    days = data.get("days") if isinstance(data, dict) else {}
    clients = data.get("clients") if isinstance(data, dict) else {}
    days = {d: [int(v[0]), int(v[1])] for d, v in (days or {}).items() if isinstance(v, list) and len(v) == 2}
    clients = {
        d: {
            str(ip): [int(v[0]), int(v[1])]
            for ip, v in (by_ip or {}).items()
            if isinstance(v, list) and len(v) == 2
        }
        for d, by_ip in (clients or {}).items()
        if isinstance(by_ip, dict)
    }
    return days, clients


def load_dns_stats():
    return _load_dns_stats_doc()[0]


def load_dns_client_stats():
    """{day: {client IP: [queries, blocked]}} – numbers only, no names."""
    return _load_dns_stats_doc()[1]


DNS_RETRY_WARN = 30  # blocked answers for one name to one client within a minute


def _log_blocked_retries(repeats):
    """Warn when a client keeps asking for a blocked name: its software is retrying the
    block, or the client does not accept the answer and asks again elsewhere (Windows did
    that with NXDOMAIN, which made every lookup on it slow). Logs no names."""
    worst: dict = {}
    for (ip, _name), n in repeats.items():
        worst[ip] = max(worst.get(ip, 0), n)
    for ip, n in sorted(worst.items()):
        if n >= DNS_RETRY_WARN:
            logging.getLogger("opsdesk.helper").warning(
                "dns: client %s asked for one blocked name %d times in a minute: it is retrying the block",
                ip,
                n,
            )


def dns_stats_collect():
    """Count the queries dnsmasq logged since the last run into per-day totals, then empty
    the log. One run at a time (a lock), so a line is never counted twice."""
    os.makedirs(DNS_DIR, mode=0o755, exist_ok=True)
    with open(os.path.join(DNS_DIR, ".stats.lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            size = os.path.getsize(DNS_QUERY_LOG)
        except OSError:
            return {}
        today = time.strftime("%Y-%m-%d")
        if size > DNS_QUERY_LOG_MAX:
            os.truncate(DNS_QUERY_LOG, 0)
            return {}
        with open(DNS_QUERY_LOG, "rb") as f:
            text = f.read(size).decode("utf-8", "replace")
        os.truncate(DNS_QUERY_LOG, 0)  # dnsmasq appends: its next line starts the empty file
        repeats: dict = {}
        new, new_clients = count_dns_log(text, today, with_clients=True, repeats=repeats)
        _log_blocked_retries(repeats)
        if not new:
            return {}
        days, clients = _load_dns_stats_doc()
        for d, (q, b) in new.items():
            cur = days.get(d, [0, 0])
            days[d] = [cur[0] + q, cur[1] + b]
        for d, by_ip in new_clients.items():
            day_clients = clients.setdefault(d, {})
            for ip, (q, b) in by_ip.items():
                cur = day_clients.get(ip, [0, 0])
                day_clients[ip] = [cur[0] + q, cur[1] + b]
        keep = sorted(days)[-DNS_STATS_DAYS:]
        client_keep = {d: clients[d] for d in keep if d in clients}
        atomic_write_new(
            _dns_stats_path(),
            json.dumps({"days": {d: days[d] for d in keep}, "clients": client_keep}, sort_keys=True) + "\n",
        )
        return new


@contextlib.contextmanager
def _put_back_on_failure(load, save):
    """The saved settings are what runs: when applying them fails, put the old ones back."""
    before = load()
    try:
        yield
    except BaseException:
        save(before)
        raise


def dns_pause_expire():
    """Called every minute: once a pause runs out, blocking comes back on its own."""
    st = load_dns_settings()
    if not st.get("paused_until") or dns_paused(st):
        return False
    fd = try_flock(LOCK_FILE)  # another change is running: the next minute tries again
    if fd is None:
        return False
    try:
        with _put_back_on_failure(load_dns_settings, save_dns_settings):  # the next minute retries
            st = load_dns_settings()
            st["paused_until"] = 0
            save_dns_settings(st)
            if os.path.exists(DNS_MAIN_CONF):
                dns_apply(st)
        return True
    finally:
        os.close(fd)


def cmd_dns_pause(args):
    """dns-pause MINUTES: pause ad blocking for 1..1440 minutes; 0 resumes it now."""
    if len(args) != 1 or not args[0].isdigit():
        die("usage: dns-pause MINUTES")
    minutes = int(args[0])
    if minutes > DNS_PAUSE_MAX_MIN:
        die("a pause is at most %d minutes" % DNS_PAUSE_MAX_MIN)
    st = load_dns_settings()
    if not st["blocking"]:
        die("ad blocking is off")
    st["paused_until"] = int(time.time()) + minutes * 60 if minutes else 0
    with _put_back_on_failure(load_dns_settings, save_dns_settings):
        save_dns_settings(st)
        res = dns_apply(load_dns_settings())
    print(json.dumps({**res, "paused_until": st["paused_until"]}))


def cmd_dns_stats_collect(_):
    with contextlib.suppress(SystemExit, OSError):
        dns_pause_expire()
    new = dns_stats_collect()
    print(
        json.dumps({"ok": True, "counted": {d: {"queries": v[0], "blocked": v[1]} for d, v in new.items()}})
    )


def cmd_dns_client_stats(_):
    """Today's query counts per client IP (for the client details pane)."""
    today = time.strftime("%Y-%m-%d")
    by_ip = load_dns_client_stats().get(today, {})
    print(
        json.dumps(
            {
                "day": today,
                "clients": {ip: {"queries": v[0], "blocked": v[1]} for ip, v in by_ip.items()},
            }
        )
    )


def dns_stats_view(days=7):
    """Today and the last `days` days (oldest first), each {day, queries, blocked, pct}."""
    stats = load_dns_stats()
    now = time.time()
    out = []
    for i in range(days - 1, -1, -1):
        d = time.strftime("%Y-%m-%d", time.localtime(now - i * 86400))
        q, b = stats.get(d, [0, 0])
        out.append({"day": d, "queries": q, "blocked": b, "pct": round(100.0 * b / q, 1) if q else 0.0})
    week_q = sum(x["queries"] for x in out)
    week_b = sum(x["blocked"] for x in out)
    return {
        "today": out[-1],
        "days": out,
        "week": {
            "queries": week_q,
            "blocked": week_b,
            "pct": round(100.0 * week_b / week_q, 1) if week_q else 0.0,
        },
    }


def dns_server_dict():
    with contextlib.suppress(OSError):
        dns_stats_collect()  # the page shows counts up to now, not up to the last minute
    st = load_dns_settings()
    vpn_ip = dns_vpn_ip()
    active = _dns_unit_active()
    answer = dns_self_check(vpn_ip or "127.0.0.1") if active else {}
    port53 = _ss_port53()
    presets = [{"id": k, "label": v[0], "url": v[1]} for k, v in DNS_LIST_PRESETS.items()]
    return {
        "installed": os.path.exists(DNSMASQ),
        "configured": os.path.exists(DNS_MAIN_CONF),
        "running": active,
        "answering": bool(answer.get("reachable")),
        "detail": answer.get("detail", "") if active else "the DNS service is not running",
        "vpn_ip": vpn_ip,
        "zone": ZONE,
        "upstreams": st["upstreams"],
        "blocking": st["blocking"],
        "paused_until": int(st.get("paused_until") or 0) if dns_paused(st) else 0,
        "nightly": st["nightly"],
        "lists": st["lists"],
        "allow": st["allow"],
        "presets": presets,
        "blocked_count": int(st.get("blocked_count") or 0),
        "list_counts": st.get("list_counts") or {},
        "lists_updated": int(st.get("lists_updated") or 0),
        "lists_error": st.get("lists_error") or "",
        "port53": port53,
        "ready": active and bool(answer.get("reachable")),
        "stats": dns_stats_view(),
    }


def cmd_dns_server_status(_):
    print(json.dumps(dns_server_dict()))


def cmd_dns_server_save(_):
    """stdin: {"upstreams": [...], "blocking": bool, "lists": [...], "allow": [...]}. Validates
    everything, fetches lists that were never downloaded, then applies (rolled back on failure)."""
    try:
        req = json.loads(stdin_read(64 * 1024) or b"{}")
    except ValueError:
        die("bad JSON")
    if not isinstance(req, dict):
        die("bad JSON")
    st = load_dns_settings()
    if "upstreams" in req:
        ups = [valid_upstream(u) for u in req["upstreams"] or [] if str(u).strip()]
        if not ups:
            die("give at least one upstream DNS server")
        st["upstreams"] = list(dict.fromkeys(ups))[:6]
    if "blocking" in req:
        was = bool(st.get("blocking"))
        st["blocking"] = bool(req["blocking"])
        if not st["blocking"] or not was:
            st["paused_until"] = 0
    if "nightly" in req:
        st["nightly"] = bool(req["nightly"])
    if "lists" in req:
        lists = [valid_list_url(u) for u in req["lists"] or [] if str(u).strip()]
        if len(lists) > DNS_MAX_LISTS:
            die("at most %d blocklists" % DNS_MAX_LISTS)
        st["lists"] = list(dict.fromkeys(lists))
    if "allow" in req:
        allow = []
        for a in req["allow"] or []:
            if not str(a).strip():
                continue
            d = dns_domain(str(a))
            if not d:
                die("bad domain in the allowlist: %r" % str(a)[:80])
            allow.append(d)
        if len(allow) > DNS_MAX_ALLOW:
            die("at most %d allowed domains" % DNS_MAX_ALLOW)
        st["allow"] = sorted(set(allow))
    with _put_back_on_failure(load_dns_settings, save_dns_settings):
        save_dns_settings(st)
        missing = _missing_lists(st)
        errors = dns_lists_update(st) if (st["blocking"] and missing) else []
        res = dns_apply(load_dns_settings())
    print(json.dumps({**res, "list_errors": errors}))


def cmd_dns_lists_update(args):
    """Refresh the lists and apply. `scheduled` (the nightly timer) does nothing when the
    nightly update is switched off; nothing happens until DNS is set up or with blocking off."""
    st = load_dns_settings()
    if args[:1] == ["scheduled"] and not st["nightly"]:
        print(json.dumps({"ok": True, "skipped": True, "reason": "nightly update is off"}))
        return
    if not os.path.exists(DNS_MAIN_CONF) or not st["blocking"]:
        print(json.dumps({"ok": True, "skipped": True}))
        return
    errors = dns_lists_update(st)
    res = dns_apply(load_dns_settings())
    print(json.dumps({**res, "list_errors": errors}))


def cmd_dns_lookup(args):
    """Is a name blocked, allowed or an internal name, and what does this DNS answer?"""
    if len(args) != 1:
        die("usage: dns-lookup NAME")
    name = dns_domain(args[0])
    if not name:
        die("bad name %r" % args[0][:80])
    st = load_dns_settings()
    allow = set(st["allow"])
    parents = [".".join(name.split(".")[i:]) for i in range(len(name.split(".")) - 1)]
    allowed_by = next((p for p in parents if p in allow), "")
    blocked_by, matched = [], ""
    if st["blocking"] and not dns_paused(st) and not allowed_by:
        for url in st["lists"]:
            try:
                with open(_list_cache_path(url)) as f:
                    entries = {ln.strip() for ln in f}
            except OSError:
                continue
            hit = next((p for p in parents if p in entries), "")
            if hit:
                blocked_by.append(url)
                matched = matched or hit
    internal = bool(zone_of(name))
    answer = dns_query(dns_vpn_ip() or "127.0.0.1", name) if _dns_unit_active() else {}
    print(
        json.dumps(
            {
                "name": name,
                "internal": internal,
                "blocked": bool(blocked_by),
                "blocked_by": blocked_by,
                "matched": matched,
                "allowed_by": allowed_by,
                "answer": answer,
            }
        )
    )


def cmd_dns_setup(_):
    """Set up DNS for VPN clients (the container entrypoint runs this on start):
    write the config, enable the units, fetch the blocklists the first time. On the upgrade
    from AdGuard Home it stops and disables AdGuard (left installed; a marker lets package
    removal start it again); the internal names come from OpsDesk's own records, as before.
    If our DNS does not answer afterwards, AdGuard is started again and the error reported."""
    persist_zone()
    if not os.path.exists(DNSMASQ):
        die("dnsmasq is not installed (package dnsmasq-base)")
    st = load_dns_settings()
    first = not os.path.exists(DNS_MAIN_CONF)
    ag_active = run([SYSTEMCTL, "is-active", ADGUARD_UNIT], timeout=10).stdout.strip() == "active"
    marker = os.path.join(DNS_DIR, "adguard-stopped")
    # Fetch missing lists while the old DNS still works: this server may resolve its own
    # lookups through AdGuard, which is about to stop.
    if st["blocking"] and _missing_lists(st):
        dns_lists_update(st)
        st = load_dns_settings()
    if ag_active:
        run([SYSTEMCTL, "disable", "--now", ADGUARD_UNIT], timeout=120)
        os.makedirs(DNS_DIR, mode=0o755, exist_ok=True)
        atomic_write_new(marker, "AdGuard Home was stopped by OpsDesk VPN's switch to dnsmasq.\n")
        st["migrated_from_adguard"] = int(time.time())
        save_dns_settings(st)
    owners = [o for o in _ss_port53()["owners"] if o != "dnsmasq"]
    if owners and not _dns_unit_active():
        _dns_setup_undo(ag_active, marker)
        die("port 53 is in use by %s; stop it, then run: docker compose up -d" % ", ".join(owners))
    if not DNS_PROCESS:  # the container's entrypoint refreshes the lists instead of a timer
        run([SYSTEMCTL, "daemon-reload"], timeout=60)
        run([SYSTEMCTL, "enable", DNS_UNIT, "opsdesk-vpn-dns-lists.timer"], timeout=60)
        run([SYSTEMCTL, "start", "opsdesk-vpn-dns-lists.timer"], timeout=60)
    try:
        res = dns_apply(st)
    except SystemExit:
        _dns_setup_undo(ag_active, marker)
        raise
    # Lists still missing (no DNS before): try again now that this server's DNS answers.
    if st["blocking"] and _missing_lists(st):
        dns_lists_update(load_dns_settings())
        with contextlib.suppress(SystemExit):  # DNS already works; blocking follows tomorrow
            res = dns_apply(load_dns_settings())
    # New clients get this server's DNS (internal names, ad blocking); set once, on the
    # first setup, so a later choice on the DNS page is kept.
    vpn_ip = dns_vpn_ip()
    client_dns = ""
    if first and vpn_ip and load_server().get("DNS1") != vpn_ip:
        save_client_dns(["dns1=%s" % vpn_ip, "dns2=none", "override=on"])
        client_dns = vpn_ip
    print(json.dumps({**res, "first": first, "stopped_adguard": ag_active, "client_dns": client_dns}))


def _dns_setup_undo(ag_was_active, marker):
    if ag_was_active:
        if DNS_PROCESS:
            _dns_stop_process()
        else:
            run([SYSTEMCTL, "disable", "--now", DNS_UNIT], timeout=60)
        run([SYSTEMCTL, "enable", "--now", ADGUARD_UNIT], timeout=120)
        with contextlib.suppress(OSError):
            os.unlink(marker)


def load_zone_state():
    try:
        with open(ZONE_STATE_FILE) as f:
            st = json.load(f)
        if not isinstance(st, dict):
            return {"enabled": False, "records": []}
        st.setdefault("enabled", False)
        st.setdefault("records", [])
        return st
    except FileNotFoundError:
        return {"enabled": False, "records": []}
    except Exception as e:
        logging.getLogger("opsdesk.helper").warning(
            "DNS zone state unreadable, using empty: %s: %s", type(e).__name__, e
        )
        return {"enabled": False, "records": []}


def save_zone_state(st):
    d = os.path.dirname(ZONE_STATE_FILE)
    os.makedirs(d, exist_ok=True)
    atomic_write_new(ZONE_STATE_FILE, json.dumps(st, indent=2, sort_keys=True) + "\n", mode=0o644)


def atomic_write_new(path, content, mode=0o644):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".opsdesk-vpn-")
    try:
        with os.fdopen(fd, "w") as t:
            t.write(content)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _valid_zone_ip(text, allow_v6=False):
    try:
        ip = ipaddress.ip_address("" if "%" in (text or "") else (text or "").strip())  # see valid_upstream
    except ValueError:
        die("bad IP address %r" % text)
    if isinstance(ip, ipaddress.IPv4Address):
        if not ip.is_private:
            die("manual A records must use a private IPv4 address")
        return str(ip)
    if allow_v6 and isinstance(ip, ipaddress.IPv6Address):
        if not (ip.is_private or ip.is_link_local):
            die("manual AAAA records must use a private IPv6 address")
        return str(ip)
    die("IPv6 is not enabled" if isinstance(ip, ipaddress.IPv6Address) else "bad IP address")


def ipv6_enabled():
    return bool(SERVER.get("SUBNET6"))


def desired_zone_records():
    """This server and every device, by name, in the main domain and in those set to have them."""
    if not ZONE:
        return []
    vpn_ip = str(ipaddress.ip_network(wg_subnet(), strict=False).network_address + 1)
    hosts = [(server_label(), vpn_ip, "A"), ("opsdesk", vpn_ip, "A")]
    for c in clients():
        hosts.append((c["name"], c["ip"], "A"))
        if c.get("ip6") and ipv6_enabled():
            hosts.append((c["name"], c["ip6"], "AAAA"))
    recs = [
        {"domain": name + "." + zone, "answer": ip, "kind": kind, "source": "auto", "name": name}
        for zone in [ZONE] + [d["zone"] for d in extra_domains() if d["devices"]]
        for name, ip, kind in hosts
    ]
    # stable order
    recs.sort(key=lambda r: (r["domain"], r["kind"], r["answer"]))
    return recs


def load_zone_records():
    st = load_zone_state()
    recs = st.get("records") or []
    out = []
    for r in recs:
        if isinstance(r, dict) and r.get("domain") and r.get("answer"):
            out.append(
                {
                    "domain": str(r["domain"]).lower().rstrip("."),
                    "answer": str(r["answer"]),
                    "kind": str(r.get("kind") or "A"),
                    "source": str(r.get("source") or "manual"),
                    "name": str(r.get("name") or r["domain"]),
                }
            )
    return out


def save_zone_records(recs, enabled=None):
    st = load_zone_state()
    st["records"] = recs
    if enabled is not None:
        st["enabled"] = bool(enabled)
    save_zone_state(st)
    return st


def _same_record(a, b):
    return a["domain"].lower() == b["domain"].lower() and str(a["answer"]) == str(b["answer"])


def _require_dns_ready():
    st = dns_server_dict()
    if not st["running"]:
        die("the DNS service (%s) is not running; run: docker compose up -d" % DNS_UNIT)
    return st


def server_label():
    """This server's own name in the zone: its hostname's first label."""
    label = socket.gethostname().split(".")[0].lower()
    return label if valid_name(label) else "server"


def cmd_zone_status(_):
    dns = dns_server_dict()
    st = load_zone_state()
    recs = load_zone_records()
    desired = desired_zone_records()
    # compute drift vs desired auto records
    auto_desired = [r for r in desired]
    auto_managed = [r for r in recs if r.get("source") == "auto"]
    manual = [r for r in recs if r.get("source") != "auto"]

    def key(r):
        return (r["domain"].lower(), r.get("kind", "A"), str(r["answer"]))

    desired_keys = {key(r) for r in auto_desired}
    managed_keys = {key(r) for r in auto_managed}
    drift = {
        "add": [r for r in auto_desired if key(r) not in managed_keys],
        "remove": [r for r in auto_managed if key(r) not in desired_keys],
    }
    print(
        json.dumps(
            {
                "zone": ZONE,
                "zones": all_zones(),
                "enabled": bool(st.get("enabled")),
                "ready": dns["ready"],
                "server": dns,
                "records": recs,
                "desired_auto": auto_desired,
                "manual_records": manual,
                "drift": drift,
                "vpn_ip": dns["vpn_ip"],
            }
        )
    )


def _ensure_zone_ready_for_mutation():
    st = load_zone_state()
    if not st.get("enabled"):
        die("internal DNS zone is not enabled")
    _require_dns_ready()
    return st


def _reconcile_auto_records(force=False):
    st = load_zone_state()
    recs = load_zone_records()
    desired = desired_zone_records()
    auto_existing = [r for r in recs if r.get("source") == "auto"]
    manual = [r for r in recs if r.get("source") != "auto"]

    def key(r):
        return (r["domain"].lower(), str(r["answer"]))

    desired_keys = {key(r) for r in desired}
    existing_keys = {key(r) for r in auto_existing}
    to_add = [r for r in desired if key(r) not in existing_keys]
    to_remove = [r for r in auto_existing if key(r) not in desired_keys]
    new_recs = manual + desired
    with _put_back_on_failure(load_zone_state, save_zone_state):
        save_zone_records(new_recs, enabled=st.get("enabled"))
        if to_add or to_remove or force:
            dns_apply()
    return {"added": to_add, "removed": to_remove, "records": new_recs}


def cmd_zone_enable(args):
    zone = ""
    for a in args:
        k, _, v = a.partition("=")
        if k != "zone":
            die("unknown zone-enable key %r" % k)
        zone = v.strip().lower().rstrip(".")
    if zone and not ZONE_RE.match(zone):
        die("invalid zone %r (use a domain you control, like int.example.com)" % zone)
    st = load_zone_state()
    if st.get("enabled") and ZONE and zone and zone != ZONE:
        die("internal names are on for %s; turn them off before changing the domain" % ZONE)
    zone = zone or ZONE
    if not zone:
        die("zone-enable needs zone=<domain>")
    _require_dns_ready()
    try:
        with _put_back_on_failure(load_zone_state, save_zone_state):
            st["enabled"] = True
            st["zone"] = zone
            # it is the main one now
            st["extra"] = [d for d in st.get("extra") or [] if d.get("zone") != zone]
            save_zone_state(st)
            refresh_zone()
            result = _reconcile_auto_records(force=True)
    except BaseException:
        refresh_zone()
        raise
    print(json.dumps({"ok": True, "enabled": True, **result}))


def cmd_zone_disable(_):
    _ensure_zone_ready_for_mutation()
    with _put_back_on_failure(load_zone_state, save_zone_state):
        st = load_zone_state()
        st["enabled"] = False
        save_zone_state(st)
        dns_apply()
    print(json.dumps({"ok": True, "enabled": False}))


def cmd_zone_reconcile(_):
    _ensure_zone_ready_for_mutation()
    result = _reconcile_auto_records()
    print(json.dumps({"ok": True, **result}))


def cmd_zone_add(args):
    _ensure_zone_ready_for_mutation()
    # args: name=<label|fqdn> answer=<ip> type=A|AAAA|CNAME
    name = answer = rtype = ""
    for a in args:
        if "=" not in a:
            die("bad arg %r" % a)
        k, v = a.split("=", 1)
        if k == "name":
            name = v
        elif k == "answer":
            answer = v
        elif k == "type":
            rtype = v.upper()
        else:
            die("unknown zone-add key %r" % k)
    if not name or not answer:
        die("zone-add needs name= and answer=")
    if rtype not in ("A", "AAAA", "CNAME", ""):
        die("type must be A, AAAA, or CNAME")
    domain = zone_fqdn(name)
    if rtype == "CNAME" or (not rtype and not re.fullmatch(r"^[0-9a-fA-F:.]+$", answer)):
        rtype = "CNAME"
        # CNAME target must be inside one of the domains
        target = answer.strip().lower().rstrip(".")
        if zone_of(target):
            target_fqdn = target
        elif "." not in target:
            target_fqdn = zone_fqdn(target + "." + zone_of(domain))
        else:
            die("CNAME target must be inside %s" % " or ".join(all_zones()))
        answer = target_fqdn
    else:
        if not rtype:
            try:
                ip = ipaddress.ip_address(answer.strip())
                rtype = "AAAA" if isinstance(ip, ipaddress.IPv6Address) else "A"
            except ValueError:
                die("answer must be an IP address or a CNAME target inside the zone")
        if rtype == "AAAA" and not ipv6_enabled():
            die("AAAA records need an IPv6 network on the VPN")
        answer = _valid_zone_ip(answer, allow_v6=(rtype == "AAAA"))
    # refuse collision with auto/client records
    recs = load_zone_records()
    for r in recs:
        if r["domain"].lower() == domain.lower() and r.get("source") == "auto":
            die("OpsDesk already made %s for one of your devices. Choose another name" % domain)
        if r["domain"].lower() == domain.lower() and str(r["answer"]) == str(answer):
            die("record already exists")
    # also refuse if name collides with a client name auto record target
    label = zone_label(domain)
    if domain in {r["domain"] for r in desired_zone_records()}:
        die("OpsDesk already uses %s. Choose another name" % domain)
    recs.append({"domain": domain, "answer": answer, "kind": rtype, "source": "manual", "name": label})
    with _put_back_on_failure(load_zone_state, save_zone_state):
        save_zone_records(recs)
        dns_apply()
    print(json.dumps({"ok": True, "record": {"domain": domain, "answer": answer, "kind": rtype}}))


def cmd_zone_delete(args):
    _ensure_zone_ready_for_mutation()
    name = answer = ""
    for a in args:
        if "=" not in a:
            die("bad arg %r" % a)
        k, v = a.split("=", 1)
        if k == "name":
            name = v
        elif k == "answer":
            answer = v
        else:
            die("unknown zone-delete key %r" % k)
    if not name:
        die("zone-delete needs name=")
    domain = zone_fqdn(name)
    recs = load_zone_records()
    match = None
    for r in recs:
        if r["domain"].lower() == domain.lower() and (not answer or str(r["answer"]) == answer):
            if r.get("source") == "auto":
                die("%s is managed automatically; disable the zone or remove the client instead" % domain)
            match = r
            break
    if not match:
        die("no managed manual record found for %s" % domain)
    recs = [r for r in recs if not (_same_record(r, match) and r.get("source") != "auto")]
    with _put_back_on_failure(load_zone_state, save_zone_state):
        save_zone_records(recs)
        dns_apply()
    print(json.dumps({"ok": True, "deleted": match}))


def _cert_paths(zone=""):
    """The live certificate and key: the app's own (created on start, installed by a renewal), or a
    further domain's, which the app serves to browsers that ask for a name in it (gunicorn.conf.py)."""
    state = os.environ.get("OPSDESK_VPN_STATE", "/var/lib/opsdesk-vpn")
    if zone and zone != ZONE:
        base = os.path.join(state, "tls", "zones", zone)
        return base + ".crt", base + ".key"
    return os.path.join(state, "tls", "cert.pem"), os.path.join(state, "tls", "key.pem")


def _read_cert_info(cert_path):
    if not os.path.exists(cert_path):
        return {"present": False}
    r = run(
        [
            "/usr/bin/openssl",
            "x509",
            "-noout",
            "-subject",
            "-enddate",
            "-issuer",
            "-ext",
            "subjectAltName",
            "-in",
            cert_path,
        ],
        timeout=10,
    )
    text = (r.stdout or "") + (r.stderr or "")
    info = {"present": r.returncode == 0, "path": cert_path}
    for line in text.splitlines():
        line = line.strip()
        if line.lower().startswith("subject="):
            info["subject"] = line.split("=", 1)[1].strip()
        elif line.lower().startswith("issuer="):
            info["issuer"] = line.split("=", 1)[1].strip()
        elif line.startswith("notAfter="):
            info["not_after"] = line.split("=", 1)[1].strip()
        elif "DNS:" in line or "IP Address:" in line:
            info.setdefault("sans", line.strip())
    # expiry epoch
    r2 = run(["/usr/bin/openssl", "x509", "-noout", "-startdate", "-enddate", "-in", cert_path], timeout=10)
    out = r2.stdout or ""
    m = re.search(r"notAfter=(.+)", out)
    if m:
        info["not_after_raw"] = m.group(1).strip()
        epoch = _openssl_epoch(info["not_after_raw"])
        if epoch is not None:
            info["not_after_epoch"] = epoch
    with contextlib.suppress(OSError):
        # when this certificate was installed (Let's Encrypt backdates notBefore by an hour)
        info["installed_epoch"] = int(os.stat(cert_path).st_mtime)
    return info


def _openssl_epoch(text):
    """Parse openssl's date format ('Jun  1 00:00:00 2027 GMT') to a UTC epoch, or None."""
    try:
        dt = datetime.datetime.strptime(text, "%b %d %H:%M:%S %Y %Z")
    except ValueError:
        return None
    return int(dt.replace(tzinfo=datetime.UTC).timestamp())


def effective_last_renew(meta, installed_epoch):
    """The renewal record to show. A failure recorded before the installed certificate was written
    is history, not the current state: report the issuance instead (with a note of the old failure)."""
    if not meta or meta.get("ok") or not installed_epoch:
        return meta
    if int(meta.get("at") or 0) >= installed_epoch:
        return meta
    at = datetime.datetime.fromtimestamp(installed_epoch, datetime.UTC).astimezone()
    return {
        "ok": True,
        "detail": "certificate issued (an earlier attempt failed at %s)" % meta.get("at_iso", "?"),
        "at": installed_epoch,
        "at_iso": at.isoformat(timespec="seconds"),
    }


def cmd_cert_status(_):
    cert_path, key_path = _cert_paths()
    info = _read_cert_info(cert_path)
    meta = {}
    try:
        with open(CERT_META_FILE) as f:
            meta = json.load(f)
    except FileNotFoundError:
        meta = {}
    except Exception as e:
        logging.getLogger("opsdesk.helper").warning(
            "certificate metadata unreadable: %s: %s", type(e).__name__, e
        )
        meta = {}
    token_ok = False
    token_msg = ""  # noqa: S105
    try:
        st = os.stat(_token_path(ZONE))
        if st.st_uid != ROOT_OWNER[0] or (st.st_mode & 0o077):
            token_msg = "cloudflare token file must be root-owned and mode 0600"  # noqa: S105,E501
        else:
            token_ok = True
    except FileNotFoundError:
        token_msg = "cloudflare token file not found (%s)" % _token_path(ZONE)
    email = ""
    try:
        st = os.stat(CERT_CONF)
        if st.st_uid == ROOT_OWNER[0] and not st.st_mode & 0o077:
            kv = read_kv(CERT_CONF)
            email = kv.get("email", "")[:254]
    except FileNotFoundError:
        pass
    meta.pop("zones", None)
    installed = info.get("installed_epoch") if info.get("present") else None
    info.update(
        {
            "ok": True,
            "key_present": os.path.exists(key_path),
            "email": email,
            "token_configured": token_ok,
            "token_error": token_msg,
            "last_renew": effective_last_renew(meta, installed),
            "zone": ZONE,
            "extra": [_domain_row(d["zone"], d["devices"]) for d in extra_domains()],
        }
    )
    print(json.dumps(info))


def _cert_meta():
    try:
        with open(CERT_META_FILE) as f:
            meta = json.load(f)
        return meta if isinstance(meta, dict) else {}
    except OSError, ValueError:
        return {}


def _token_path(zone=""):
    """Where a domain's Cloudflare key is kept. The main domain's has always been cloudflare.token."""
    own = os.path.join(CLOUDFLARE_DIR, zone + ".token") if zone else ""
    return own if own and (zone != ZONE or os.path.exists(own)) else CLOUDFLARE_TOKEN_FILE


def _domain_row(zone, devices):
    cert_path, _key = _cert_paths(zone)
    info = _read_cert_info(cert_path)
    meta = _cert_meta()
    meta = meta if zone == ZONE else (meta.get("zones") or {}).get(zone) or {}
    return {
        "zone": zone,
        "main": zone == ZONE,
        "devices": devices,
        "has_key": os.path.exists(_token_path(zone)),
        "present": bool(info.get("present")),
        "self_signed": bool(info.get("present")) and info.get("subject") == info.get("issuer"),
        "issuer": info.get("issuer", ""),
        "not_after_epoch": info.get("not_after_epoch"),
        "last_renew": {k: meta[k] for k in ("ok", "detail", "at") if k in meta},
    }


def cmd_domains_status(_):
    rows = [_domain_row(ZONE, True)] if ZONE else []
    rows += [_domain_row(d["zone"], d["devices"]) for d in extra_domains()]
    names: dict = {}
    for rec in load_zone_records():
        if rec["source"] != "auto":
            z = zone_of(rec["domain"])
            names[z] = names.get(z, 0) + 1
    for row in rows:
        row["names"] = names.get(row["zone"], 0)
    print(json.dumps({"enabled": bool(load_zone_state().get("enabled")), "domains": rows}))


def _save_token(zone, token):
    os.makedirs(CLOUDFLARE_DIR, 0o700, exist_ok=True)
    path = _token_path(zone)
    _write_root_file(
        path,
        "# Cloudflare API key (Zone: Read and DNS: Edit) for %s, set on the Domains page.\n"
        "CLOUDFLARE_DNS_API_TOKEN=%s\n" % (zone, _seal(token, "cloudflare.token")),
    )


def _saved_tokens():
    """Every saved key once, to try on a new domain."""
    found: list = []
    try:
        rows = _cf_key_candidates()
    except Exception as e:  # noqa: BLE001 - no saved key to try; the caller asks for one
        logging.getLogger("opsdesk.helper").warning(
            "saved Cloudflare keys could not be read: %s: %s", type(e).__name__, str(e)[:200]
        )
        rows = []
    for row in rows:
        if row.get("error"):
            continue
        token = str(row.get("token") or "")
        if token and token not in found:
            found.append(token)
    return found


def _domain_token(zone):
    """The key for `zone`: the one on stdin, which has to work, or a saved one that does, or ""."""
    token = stdin_read(257).decode("ascii", "replace").strip()
    if token:
        if not CF_TOKEN_RE.match(token):
            die("that does not look like a Cloudflare API key (letters, digits, - and _)")
        ok, detail = cf_can_edit(token, zone)
        if not ok:
            die(detail)
        return token
    return next((t for t in _saved_tokens() if cf_can_edit(t, zone)[0]), "")


def _domain_args(args, known):
    opts = {}
    for a in args:
        k, sep, v = a.partition("=")
        if not sep or k not in known or k in opts:
            die("bad argument %r" % a[:40])
        opts[k] = v
    zone = opts.get("zone", "").strip().lower().rstrip(".")
    if not ZONE_RE.match(zone):
        die("%r is not a domain name (use one like lab.example.com)" % zone[:80])
    return zone, opts


def _known_domain(zone):
    if zone not in all_zones():
        die("%s is not one of your domains" % zone)


def cmd_domain_add(args):
    """zone=<domain> [devices=1] [nokey=1]; the Cloudflare key comes on stdin. Without one, the saved
    keys are tried. The first domain becomes the main one and turns internal names on."""
    zone, opts = _domain_args(args, ("zone", "devices", "nokey"))
    if zone in all_zones():
        die("%s is already one of your domains" % zone)
    st = load_zone_state()
    if ZONE and not st.get("enabled"):
        die("internal names are off; turn them on first")
    _require_dns_ready()
    token = "" if opts.get("nokey") == "1" else _domain_token(zone)
    if not token and opts.get("nokey") != "1":
        die("none of your saved Cloudflare keys can change %s: paste one that can" % zone)
    if token:
        _save_token(zone, token)
    try:
        with _put_back_on_failure(load_zone_state, save_zone_state):
            if ZONE:
                st["extra"] = [
                    *(st.get("extra") or []),
                    {"zone": zone, "devices": opts.get("devices") == "1"},
                ]
            else:
                st.update(zone=zone, enabled=True)
            save_zone_state(st)
            refresh_zone()
            _reconcile_auto_records(force=True)
    except BaseException:
        refresh_zone()
        raise
    print(json.dumps({"ok": True, "zone": zone, "has_key": bool(token)}))


def cmd_domain_set(args):
    """zone=<domain> devices=0|1: whether device names answer in it too."""
    zone, opts = _domain_args(args, ("zone", "devices"))
    st = load_zone_state()
    if zone not in [d["zone"] for d in extra_domains()] or opts.get("devices") not in ("0", "1"):
        die("only a further domain can be changed")
    for d in st["extra"]:
        if d.get("zone") == zone:
            d["devices"] = opts["devices"] == "1"
    with _put_back_on_failure(load_zone_state, save_zone_state):
        save_zone_state(st)
        _reconcile_auto_records(force=True)
    print(json.dumps({"ok": True, "zone": zone}))


def cmd_domain_key(args):
    """zone=<domain>; the new Cloudflare key on stdin. It is kept only when it works."""
    zone, _opts = _domain_args(args, ("zone",))
    _known_domain(zone)
    token = _domain_token(zone)
    if not token:
        die("none of your saved Cloudflare keys can change %s: paste one that can" % zone)
    _save_token(zone, token)
    print(json.dumps({"ok": True, "zone": zone}))


def cmd_domain_remove(args):
    """zone=<domain>: its names, key and certificate go too. The main one is turned off instead."""
    zone, _opts = _domain_args(args, ("zone",))
    if zone not in [d["zone"] for d in extra_domains()]:
        die("%s is not a further domain" % zone)
    zones = all_zones()
    recs = [r for r in load_zone_records() if zone_of(r["domain"], zones) != zone]
    with _put_back_on_failure(load_zone_state, save_zone_state):
        st = load_zone_state()
        st["extra"] = [d for d in st["extra"] if d.get("zone") != zone]
        st["records"] = recs
        save_zone_state(st)
        dns_apply()
    lego = os.path.join(ACME_STATE_DIR, "certificates", "_." + zone)
    gone = [*_cert_paths(zone), os.path.join(CLOUDFLARE_DIR, zone + ".token")]
    for path in gone + [lego + ext for ext in (".crt", ".key", ".json", ".issuer.crt")]:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
    meta = _cert_meta()
    if (meta.get("zones") or {}).pop(zone, None) is not None:
        atomic_write_new(CERT_META_FILE, json.dumps(meta, indent=2) + "\n", mode=0o644)
    print(json.dumps({"ok": True, "zone": zone}))


def cmd_cert_files(args):
    """zone=<domain>: its certificate and private key, to use on another machine."""
    zone, _opts = _domain_args(args, ("zone",))
    _known_domain(zone)
    cert, key = (_read_text(p) for p in _cert_paths(zone))
    if not cert or not key:
        die("%s has no certificate yet" % zone)
    print(json.dumps({"ok": True, "zone": zone, "cert": cert, "key": key}))


def _write_root_file(path, text):
    """Atomically write a root-only (0600) file under /etc/opsdesk-vpn."""
    d = os.path.dirname(path)
    os.makedirs(d, 0o755, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".opsdesk-")
    with os.fdopen(fd, "w") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(text)
    os.replace(tmp, path)


def cmd_cert_settings_save(args):
    """email=, clear_token=1. The Cloudflare API token comes on stdin
    (never on the command line); an empty stdin keeps the saved token."""
    opts = {}
    for a in args:
        k, sep, v = a.partition("=")
        if not sep or k not in ("email", "clear_token") or k in opts:
            die("bad argument %r" % a[:40])
        opts[k] = v
    email = opts.get("email", "").strip()
    if not EMAIL_RE.match(email):
        die("a valid email address is needed for Let's Encrypt")
    token = stdin_read(257).decode("ascii", "replace").strip()
    if token and not CF_TOKEN_RE.match(token):
        die("that does not look like a Cloudflare API token (letters, digits, - and _)")
    _write_root_file(CERT_CONF, "email=%s\n" % email)
    if opts.get("clear_token") == "1":
        with contextlib.suppress(FileNotFoundError):
            os.unlink(_token_path(ZONE))
    elif token:
        _write_root_file(
            _token_path(ZONE),
            "# Cloudflare API token (Zone:DNS:Edit for the zone holding %s), set from the Server page.\n"
            "CLOUDFLARE_DNS_API_TOKEN=%s\n"
            % (ZONE or "the internal DNS zone", _seal(token, "cloudflare.token")),
        )
    print(json.dumps({"ok": True, "email": email, "token_configured": os.path.exists(_token_path(ZONE))}))


def cf_verify(token):
    """Ask Cloudflare whether the token is valid and active -> (ok, detail)."""
    import urllib.error
    import urllib.request

    req = urllib.request.Request(  # noqa: S310 - fixed https URL
        CF_VERIFY_URL, headers={"Authorization": "Bearer " + token, "Accept": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310 - fixed https URL
            body = json.loads(r.read(65536).decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return False, "Cloudflare refused the token (HTTP %d)" % e.code
    except (OSError, ValueError) as e:
        return False, ("Cloudflare not reachable: %s" % e)[:200]
    if not isinstance(body, dict):
        return False, "unexpected reply from Cloudflare"
    status = (body.get("result") or {}).get("status") or ""
    if body.get("success") and status == "active":
        return True, "token is valid and active"
    return False, "token is %s" % (status or "not valid")


def _cf_api(token, method, path, body=None, limit=262144, text=False):
    """One Cloudflare API call -> (HTTP status, reply). Raises OSError when it cannot be reached.
    A reply larger than `limit` bytes is an error (`reply_cut`), never a short list. With
    `text=True` a successful reply is returned as text (the zone export)."""
    import urllib.error
    import urllib.request

    req = urllib.request.Request(  # noqa: S310 - fixed https URL
        "https://api.cloudflare.com/client/v4" + path,
        data=json.dumps(body).encode() if body is not None else None,
        method=method,
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
    )
    headers = None
    try:
        with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310 - fixed https URL
            status, headers = r.status, getattr(r, "headers", None)
            raw = r.read(limit + 1)
    except urllib.error.HTTPError as e:
        status, headers = e.code, getattr(e, "headers", None)
        raw = e.read(limit + 1)
    if len(raw) > limit:
        raise _CFError("reply_cut", "Cloudflare's reply was cut off (over %d bytes)." % limit)
    retry_after = ""
    if headers is not None:
        try:
            retry_after = str(headers.get("Retry-After") or headers.get("retry-after") or "").strip()
        except Exception:
            retry_after = ""
    if text and 200 <= status < 300:
        return status, raw.decode("utf-8", "replace")
    try:
        reply = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        reply = {}
    if not isinstance(reply, dict):
        reply = {}
    if retry_after:
        reply["_retry_after"] = retry_after
    return status, reply


def cf_can_edit(token, domain):
    """Can this key change `domain`'s records, as Let's Encrypt needs? -> (ok, detail). It adds a small
    test record and removes it again: a key can be valid and still not be allowed to."""
    labels = domain.split(".")
    try:
        found = None
        for i in range(len(labels) - 1):
            status, reply = _cf_api(token, "GET", "/zones?name=" + ".".join(labels[i:]))
            if status in (400, 401):
                return False, "Cloudflare does not accept this key"
            if reply.get("result"):
                found = reply["result"][0]
                break
        if not found:
            return False, (
                "this Cloudflare key cannot see %s: it needs Zone: Read and DNS: Edit for that domain"
                % domain
            )
        path = "/zones/%s/dns_records" % found["id"]
        record = {
            "type": "TXT",
            "name": "_opsdesk-check." + domain,
            "content": '"opsdesk-%s"' % os.urandom(6).hex(),
            "ttl": 60,
        }
        status, reply = _cf_api(token, "POST", path, record)
        if not reply.get("success"):
            why = "; ".join(str(e.get("message")) for e in reply.get("errors") or [] if isinstance(e, dict))
            return False, "this Cloudflare key can see %s but not change its records (%s)" % (
                found.get("name", domain),
                why[:120] or "HTTP %d" % status,
            )
        status, gone = _cf_api(token, "DELETE", "%s/%s" % (path, reply["result"]["id"]))
        if not gone.get("success"):
            logging.getLogger("opsdesk.helper").warning(
                "the test record %s could not be removed from Cloudflare (HTTP %s)", record["name"], status
            )
    except (OSError, KeyError, TypeError) as e:
        return False, ("Cloudflare not reachable: %s" % e)[:200]
    return True, "the key can change %s" % found.get("name", domain)


# ------------------------------------------------------------------ Cloudflare domains and records
class _CFError(OSError):
    """A Cloudflare operation failed with a stable code and a plain message."""

    def __init__(self, code, message, extra=None):
        OSError.__init__(self, message)
        self.code = code
        self.message = message
        self.extra = extra or {}

    def reply(self):
        return {"ok": False, "error": {"code": self.code, "message": self.message, **self.extra}}


CF_KEY_ID_RE = re.compile(r"^k-[0-9a-f]{8}\Z")


def _cf_key_dir():
    return os.path.join(CLOUDFLARE_DIR, "keys")


def _cf_index_path():
    return os.path.join(_cf_key_dir(), "index.json")


def _cf_key_path(key_id):
    if not isinstance(key_id, str) or not CF_KEY_ID_RE.match(key_id):
        raise _CFError("invalid_input", "That is not an account key id.")
    return os.path.join(_cf_key_dir(), key_id + ".token")


def _cf_load_index(strict=False):
    """The saved account keys. `strict` (before a write) refuses an unreadable list: writing it anew
    would drop the keys it names."""
    try:
        with open(_cf_index_path()) as f:
            data = json.load(f)
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as e:
        logging.getLogger("opsdesk.helper").warning("Cloudflare key index unreadable: %s", type(e).__name__)
        data = None
    if not isinstance(data, list):
        if strict:
            raise _CFError(
                "save_failed", "The list of Cloudflare keys cannot be read, so nothing was changed."
            )
        return []
    out = []
    for row in data:
        if not isinstance(row, dict):
            continue
        kid = row.get("id")
        if not isinstance(kid, str) or not CF_KEY_ID_RE.match(kid):
            continue
        out.append(
            {
                "id": kid,
                "label": str(row.get("label") or "")[:120],
                "added": int(row.get("added") or 0),
                "checked": int(row.get("checked") or 0),
                "status": str(row.get("status") or "ok")[:80],
            }
        )
    return out


def _cf_read_token_file(path):
    try:
        st = os.stat(path)
    except FileNotFoundError:
        raise _CFError("key_missing", "A saved Cloudflare key file is missing.") from None
    except OSError as e:
        raise _CFError("key_unreadable", "A saved Cloudflare key could not be read: %s" % str(e)[:120]) from e
    if st.st_uid != ROOT_OWNER[0] or (st.st_mode & 0o077):
        raise _CFError("key_unreadable", "A saved Cloudflare key file must be root-owned and mode 0600.")
    try:
        with open(path) as f:
            raw = f.read().strip()
    except OSError as e:
        raise _CFError("key_unreadable", "A saved Cloudflare key could not be read: %s" % str(e)[:120]) from e
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            if k.strip() in ("CLOUDFLARE_DNS_API_TOKEN", "CLOUDFLARE_API_TOKEN", "token"):
                raw = v.strip().strip('"').strip("'")
                break
        else:
            raw = line
            break
    if not raw or any(c.isspace() for c in raw):
        raise _CFError("key_unreadable", "A saved Cloudflare key file is empty or malformed.")
    if raw.startswith("enc:"):
        sb = _secretbox()
        try:
            raw = sb.unseal(raw, "cloudflare.token", STATE_DIR)
        except sb.SecretError as e:
            raise _CFError("key_unreadable", str(e)[:200]) from None
    return raw


def _cf_cert_zones():
    zones = []
    with contextlib.suppress(Exception):
        for z in all_zones():
            if z and z not in zones:
                zones.append(z)
    if ZONE and ZONE not in zones:
        zones.append(ZONE)
    try:
        for name in sorted(os.listdir(CLOUDFLARE_DIR)):
            if name.endswith(".token") and os.path.isfile(os.path.join(CLOUDFLARE_DIR, name)):
                z = name[:-6].lower()
                if z and z not in zones:
                    zones.append(z)
    except OSError:
        pass
    return zones


def _cf_account_keys():
    out = []
    for entry in _cf_load_index():
        row = {**entry, "readonly": False, "kind": "account", "token": "", "error": ""}
        try:
            row["token"] = _cf_read_token_file(_cf_key_path(entry["id"]))
        except _CFError as e:
            row["error"] = e.message
            row["status"] = e.code
        out.append(row)
    return out


def _cf_certificate_keys():
    out = []
    for zone in _cf_cert_zones():
        path = _token_path(zone)
        if not os.path.exists(path):
            continue
        row = {
            "id": "cert:" + zone,
            "label": zone,
            "added": 0,
            "checked": 0,
            "status": "ok",
            "readonly": True,
            "kind": "certificate",
            "token": "",
            "error": "",
        }
        try:
            row["token"] = _cf_read_token_file(path)
        except _CFError as e:
            row["error"] = e.message
            row["status"] = e.code
        out.append(row)
    return out


def _cf_key_candidates():
    seen = set()
    out = []
    for row in _cf_account_keys() + _cf_certificate_keys():
        token = row.get("token") or ""
        if token:
            if token in seen:
                continue
            seen.add(token)
        out.append(row)
    return out


def cmd_cert_token_test(_):
    token = _read_cloudflare_token(ZONE)
    ok, detail = cf_can_edit(token, ZONE) if ZONE else cf_verify(token)
    print(json.dumps({"ok": ok, "detail": detail}))


def _secretbox():
    """opsdesk.secretbox, imported only by the few commands that handle a saved credential."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if root not in sys.path:
        sys.path.insert(0, root)
    from opsdesk import secretbox

    return secretbox


def _seal(value, purpose):
    return _secretbox().seal(value, purpose, STATE_DIR)


def _unseal(value, purpose):
    if not value.startswith("enc:"):
        return value
    sb = _secretbox()
    try:
        return sb.unseal(value, purpose, STATE_DIR)
    except sb.SecretError as e:
        die(str(e))


def cmd_secrets_seal(_):
    """Encrypt the credentials this helper keeps under /etc/opsdesk-vpn, if still in plain text."""
    changed = []
    for path, name, purpose in ((CLOUDFLARE_TOKEN_FILE, "CLOUDFLARE_DNS_API_TOKEN", "cloudflare.token"),):
        try:
            with open(path) as f:
                text = f.read()
        except FileNotFoundError:
            continue
        m = re.search(r"^%s=[\"']?([^\s\"']+)[\"']?\s*$" % name, text, re.M)
        if m and not m.group(1).startswith("enc:"):
            _write_root_file(path, text[: m.start(1)] + _seal(m.group(1), purpose) + text[m.end(1) :])
            changed.append(os.path.basename(path))
    print(json.dumps({"sealed": changed}))


def _read_cloudflare_token(zone="", path=""):
    path = path or _token_path(zone)
    try:
        st = os.stat(path)
    except FileNotFoundError:
        die("Cloudflare token not found: %s" % path)
    if st.st_uid != ROOT_OWNER[0] or (st.st_mode & 0o077):
        die("Cloudflare token file %s must be root-owned and mode 0600" % path)
    with open(path) as f:
        raw = f.read().strip()
    # allow raw token or KEY=value
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            if k.strip() in ("CLOUDFLARE_DNS_API_TOKEN", "CLOUDFLARE_API_TOKEN", "token"):
                raw = v.strip().strip('"').strip("'")
                break
        else:
            raw = line
            break
    if not raw or any(c.isspace() for c in raw):
        die("Cloudflare token file %s is empty or malformed" % path)
    return _unseal(raw, "cloudflare.token")


def _read_cert_conf():
    conf = {"email": "admin@" + ZONE if ZONE else ""}
    path = CERT_CONF
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return conf
    if st.st_uid != ROOT_OWNER[0] or (st.st_mode & 0o077):
        die("cert config %s must be root-owned and mode 0600" % path)
    kv = read_kv(path)
    if kv.get("email"):
        conf["email"] = kv["email"]
    return conf


def cmd_cert_renew(args):
    """[zone=<domain>]: get or renew one certificate, or without it every domain's that has a key.
    lego only asks for a new one when it is due."""
    require_zone()
    if args:
        zones = [_domain_args(args, ("zone",))[0]]
        _known_domain(zones[0])
    else:
        zones = [z for z in all_zones() if os.path.exists(_token_path(z))] or [ZONE]
    done, failed = {}, []
    for zone in zones:
        try:
            done[zone] = _issue_certificate(zone)
        except DieExit as e:
            if len(zones) == 1:
                raise
            failed.append("%s: %s" % (zone, e.msg))
    if done.get(ZONE):
        _restart_app_soon()  # a further domain's certificate is picked up without a restart
    if failed:
        die("; ".join(failed)[:900])
    print(
        json.dumps(
            {"ok": True, "method": "lego", "cert": _cert_paths(zones[0])[0], "changed": any(done.values())}
        )
    )


def _issue_certificate(zone):
    """Ask Let's Encrypt for *.zone and zone, and install it. True when the certificate changed."""
    # checks the file first; the key never goes on a command line
    token = _read_cloudflare_token(zone)
    email = _read_cert_conf()["email"]
    if not re.fullmatch(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email or ""):
        die("cert email is missing/invalid; set it on the Certificate page (%s)" % CERT_CONF)
    os.makedirs(ACME_STATE_DIR, exist_ok=True)
    if not (os.path.exists(LEGO) and os.access(LEGO, os.X_OK)):
        _write_cert_meta(False, "the bundled ACME client is missing: " + LEGO, zone)
        die("the bundled ACME client is missing (%s); reinstall the opsdesk-vpn package" % LEGO)
    cmd = [LEGO, "run", "--accept-tos", "--email", email, "--dns", "cloudflare"]
    cmd += ["--domains", "*." + zone, "--domains", zone, "--path", ACME_STATE_DIR]
    # lego 5's run both issues and renews (only when due), and sleeps a random time before a renewal
    cmd.append("--no-random-sleep")
    env = {**ENV, "CLOUDFLARE_DNS_API_TOKEN": token}  # lego's _FILE form reads the file verbatim
    try:
        r = subprocess.run(
            cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, timeout=300
        )
    except subprocess.TimeoutExpired:
        _write_cert_meta(False, "Let's Encrypt took over 5 minutes", zone)
        die("certificate renewal failed: Let's Encrypt took over 5 minutes")
    if r.returncode != 0:
        _write_cert_meta(False, (r.stderr or r.stdout or "lego failed")[-1000:], zone)
        die("certificate renewal failed: " + ((r.stderr or r.stdout or "").strip()[-500:]))
    folder = os.path.join(ACME_STATE_DIR, "certificates")
    src = os.path.join(folder, "_." + zone)
    if not os.path.exists(src + ".crt") and os.path.isdir(folder):
        # lego naming can vary; the name must still be this domain's, not one that contains it
        same = [n[:-4] for n in os.listdir(folder) if n.endswith(".crt") and not n.endswith(".issuer.crt")]
        src = next((os.path.join(folder, n) for n in same if n.lstrip("_*.").replace("_", ".") == zone), src)
    if not os.path.exists(src + ".crt") or not os.path.exists(src + ".key"):
        _write_cert_meta(False, "lego ran but certificate files not found", zone)
        die("lego completed but certificate files were not found in " + ACME_STATE_DIR)
    changed = _install_cert_files(src + ".crt", src + ".key", *_cert_paths(zone))
    _write_cert_meta(True, "ok" if changed else "ok (not due; certificate unchanged)", zone)
    return changed


def _read_text(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def _install_cert_files(src_cert, src_key, dst_cert, dst_key):
    """Install the issued cert/key as the app's TLS files (key 0600). True when they changed,
    i.e. the app must restart to serve them; False when they are already in place."""
    with open(src_cert) as f:
        cert_data = f.read()
    with open(src_key) as f:
        key_data = f.read()
    # basic sanity
    if "BEGIN CERTIFICATE" not in cert_data or "PRIVATE KEY" not in key_data:
        die("issued certificate/key files look invalid")
    if _read_text(dst_cert) == cert_data and _read_text(dst_key) == key_data:
        return False
    os.makedirs(os.path.dirname(dst_cert), exist_ok=True)
    # write key then cert
    for path, data, mode in ((dst_key, key_data, 0o600), (dst_cert, cert_data, 0o644)):
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tls-")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(data)
            os.chmod(tmp, mode)
            # try to chown to opsdesk-vpn
            with contextlib.suppress(Exception):
                import pwd

                pw = pwd.getpwnam("opsdesk-vpn")
                os.chown(tmp, pw.pw_uid, pw.pw_gid)
            os.replace(tmp, path)
        except Exception:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
    return True


def _restart_app_soon():
    """Queue an app restart and return at once: the helper runs inside the app, so waiting
    for the restart would wait on itself (and a slow stop must not lose the result)."""
    try:
        run([SYSTEMCTL, "restart", "--no-block", "opsdesk-vpn.service"], timeout=15)
    except (OSError, subprocess.TimeoutExpired) as e:
        logging.getLogger("opsdesk.helper").warning(
            "queueing the app restart failed: %s: %s", type(e).__name__, e
        )


def _write_cert_meta(ok, detail, zone=""):
    meta = {
        "ok": ok,
        "detail": detail,
        "at": int(time.time()),
        "at_iso": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    try:
        os.makedirs(os.path.dirname(CERT_META_FILE), exist_ok=True)
        old = _cert_meta()
        others = old.get("zones") or {}
        if zone and zone != ZONE:
            meta = {**old, "zones": {**others, zone: meta}}
        elif others:
            meta["zones"] = others
        atomic_write_new(CERT_META_FILE, json.dumps(meta, indent=2) + "\n", mode=0o644)
    except Exception as e:
        logging.getLogger("opsdesk.helper").warning(
            "certificate metadata not saved: %s: %s", type(e).__name__, e
        )


def try_flock(path):
    """(fd or None): fd holding an exclusive non-blocking flock, or None if busy."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    return fd


CMDS = {
    "info": cmd_info,
    "list": cmd_list,
    "snapshot": cmd_snapshot,
    "add": cmd_add,
    "on": cmd_on,
    "off": cmd_off,
    "remove": cmd_remove,
    "conf": cmd_conf,
    "status": cmd_status,
    "restart": cmd_restart,
    "backup-create": cmd_backup_create,
    "secrets-seal": cmd_secrets_seal,
    "server-init": cmd_server_init,
    "server-save": cmd_server_save,
    "server-ready": cmd_server_ready,
    "server-settle": cmd_server_settle,
    "app-restart": cmd_app_restart,
    "server-settings": cmd_server_settings,
    "backup-stage": cmd_backup_stage,
    "backup-preview": cmd_backup_preview,
    "backup-restore": cmd_backup_restore,
    "backup-discard": cmd_backup_discard,
    "net-status": cmd_net_status,
    "net-apply": cmd_net_apply,
    "client-allowed": cmd_client_allowed,
    "client-settings": cmd_client_settings,
    "client-key-prepare": cmd_client_key_prepare,
    "client-key-confirm": cmd_client_key_confirm,
    "net-test-host": cmd_net_test_host,
    "net-adopt-c2c": cmd_net_adopt_c2c,
    "dns-status": cmd_dns_status,
    "dns-check": cmd_dns_check,
    "dns-save": cmd_dns_save,
    "dns-rewrite": cmd_dns_rewrite,
    "dns-bypass-status": cmd_dns_bypass_status,
    "dns-fix-stale": cmd_dns_fix_stale,
    "server-dns-status": cmd_server_dns_status,
    "server-dns-apply": cmd_server_dns_apply,
    "dns-server-status": cmd_dns_server_status,
    "dns-pause": cmd_dns_pause,
    "dns-server-save": cmd_dns_server_save,
    "dns-lists-update": cmd_dns_lists_update,
    "dns-lookup": cmd_dns_lookup,
    "dns-stats-collect": cmd_dns_stats_collect,
    "dns-client-stats": cmd_dns_client_stats,
    "dns-setup": cmd_dns_setup,
    "zone-status": cmd_zone_status,
    "zone-enable": cmd_zone_enable,
    "zone-disable": cmd_zone_disable,
    "zone-reconcile": cmd_zone_reconcile,
    "zone-add": cmd_zone_add,
    "zone-delete": cmd_zone_delete,
    "links-status": cmd_links_status,
    "links-check": cmd_links_check,
    "link-set": cmd_link_set,
    "exit-set": cmd_exit_set,
    "provider-set": cmd_provider_set,
    "provider-remove": cmd_provider_remove,
    "domains-status": cmd_domains_status,
    "domain-add": cmd_domain_add,
    "domain-set": cmd_domain_set,
    "domain-key": cmd_domain_key,
    "domain-remove": cmd_domain_remove,
    "cert-files": cmd_cert_files,
    "cert-status": cmd_cert_status,
    "cert-renew": cmd_cert_renew,
    "cert-settings-save": cmd_cert_settings_save,
    "cert-token-test": cmd_cert_token_test,
}
MUTATING = {
    "add",
    "on",
    "off",
    "remove",
    "restart",
    "net-apply",
    "client-allowed",
    "client-key-prepare",
    "client-key-confirm",
    "net-adopt-c2c",
    "dns-save",
    "dns-rewrite",
    "dns-fix-stale",
    "server-dns-apply",
    # Backups read a consistent state; restores and staged uploads change files.
    "backup-create",
    "secrets-seal",
    "server-init",
    "server-save",
    "server-settle",
    "backup-stage",
    "backup-restore",
    "backup-discard",
    "dns-server-save",
    "dns-pause",
    "dns-lists-update",
    "dns-setup",
    "zone-enable",
    "zone-disable",
    "zone-reconcile",
    "zone-add",
    "zone-delete",
    "links-check",
    "link-set",
    "exit-set",
    "provider-set",
    "provider-remove",
    "domain-add",
    "domain-set",
    "domain-key",
    "domain-remove",
    "cert-renew",
    "cert-settings-save",
}


def service_ip_literal(host):
    """The IP address object when `host` is an IP literal, else None."""
    try:
        return ipaddress.ip_address(str(host))
    except ValueError:
        return None


# ---------------------------------------------------------------- dispatch
class HelperFailed(Exception):
    """A command ended with a non-zero exit (die() or an uncaught sys.exit)."""

    def __init__(self, message, code=1):
        super().__init__(message)
        self.code = code


def dispatch(argv):
    """Run one subcommand under the lock it needs. Output goes through print/out_write."""
    if not argv or argv[0] not in CMDS:
        die("usage: opsdesk-vpn-helper {%s} [args]" % ",".join(CMDS))
    cmd, args = argv[0], argv[1:]
    refresh_zone()
    if cmd in MUTATING:
        with exclusive_lock():
            refresh_zone()  # again under the lock: another call may have changed it
            persist_zone()
            CMDS[cmd](args)
    else:
        CMDS[cmd](args)


def call(argv, stdin=b""):
    """Run a subcommand in this process (the web app is root) and return its stdout bytes.
    Raises HelperFailed with the command's stderr when it dies. Safe from several threads:
    mutating commands serialise on the flock, and each call has its own stdin/stdout/stderr."""
    cio = CallIO(stdin)
    token = _call_io.set(cio)
    try:
        dispatch(list(argv))
    except SystemExit as e:
        if e.code not in (0, None):
            code = e.code if isinstance(e.code, int) else 1
            raise HelperFailed(cio.err.getvalue().strip() or "helper failed", code) from None
    finally:
        _call_io.reset(token)
    return cio.out.getvalue()


def main():
    """Standalone entry (bin/opsdesk-vpn-helper, the update unit). In-process calls from the web
    app use dispatch() directly and the app's logging; this configures the same stderr logging."""
    if sys.argv[1:2] == ["serve"]:  # the root daemon the unprivileged web process talks to
        from opsdesk.helper_server import serve

        serve(*sys.argv[2:3])
        return
    from opsdesk.logging_setup import configure_logging

    configure_logging(system_log=True)
    try:
        dispatch(sys.argv[1:])
    except SystemExit, KeyboardInterrupt:
        raise  # die() and friends: their exit codes and messages are the protocol
    except Exception:
        logging.getLogger("opsdesk.helper").exception("helper %s failed", (sys.argv[1:2] or ["?"])[0])
        sys.exit(1)


if __name__ == "__main__":
    main()
