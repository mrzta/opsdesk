"""Root helper for opsdesk-vpn: called by the root helper daemon, in-process from a root
process, or as a CLI.

Every subcommand is fixed; client names are re-validated here, and every
external program is run with an argument list (never through a shell).
It alone changes /etc/wireguard (clients, keys, wg0.conf), all or nothing. The one
exception is restoring a backup (backup-restore), which writes the backed-up files
back atomically after taking an automatic backup, and rolls back on failure.
"""

import concurrent.futures
import contextlib
import contextvars
import datetime
import fcntl
import hashlib
import http.client
import io
import ipaddress
import json
import logging
import os
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

from opsdesk import helper_online as online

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
SYSTEMD_RUN = "/usr/bin/systemd-run"
# Patching (OS updates for managed hosts): apt tools and the files the app owns on
# the local host. The same ops run on remote hosts through opsdesk-remote.
APT_GET = "/usr/bin/apt-get"
APT_MARK = "/usr/bin/apt-mark"
APT_CACHE = "/usr/bin/apt-cache"
DPKG_QUERY = "/usr/bin/dpkg-query"
DPKG_STATUS = "/var/lib/dpkg/status"
NEEDRESTART = "/usr/sbin/needrestart"
UNATTENDED_UPGRADE = "/usr/bin/unattended-upgrade"
UNAME = "/usr/bin/uname"
OS_RELEASE = "/etc/os-release"
PATCH_APT_CONF = "/etc/apt/apt.conf.d/51opsdesk-patching"
PATCH_DROPIN_DIR = "/etc/systemd/system"
PATCH_BACKUP_DIR = "/var/backups/opsdesk-patching"
PATCH_LOCK_FILE = "/run/opsdesk-patching.lock"
PATCH_RESULT_DIR = "/var/lib/opsdesk-patching"  # how a run ended, until OpsDesk reads it
DPKG_LOCK_FILE = "/var/lib/dpkg/lock-frontend"
REBOOT_REQUIRED = "/var/run/reboot-required"
REBOOT_REQUIRED_PKGS = "/var/run/reboot-required.pkgs"
UUA_LOG = "/var/log/unattended-upgrades/unattended-upgrades.log"
BOOT_DIR = "/boot"
HANDMADE_20AUTO = "/etc/apt/apt.conf.d/20auto-upgrades"
HANDMADE_52KEEP = "/etc/apt/apt.conf.d/52upkeep"
HANDMADE_DOCKER_SH = "/usr/local/sbin/docker-update.sh"
HANDMADE_DOCKER_TIMER = "/etc/systemd/system/docker-update.timer"
STACK_MARKER = ".no-auto-update"
STACK_ROOTS = ("/srv/stacks", "/opt/stacks", "/root/stacks")
APT_CONF_DIR = "/etc/apt/apt.conf.d"
BOOT_ID_FILE = "/proc/sys/kernel/random/boot_id"
PROC_UPTIME = "/proc/uptime"
PVESH = "/usr/bin/pvesh"
PVE_JOB_DIR = "/run/opsdesk-pve"
SYS_CLASS_NET = "/sys/class/net"
APT_STOCK_UNATTENDED = "50unattended-upgrades"
DOCKER = "/usr/bin/docker"
SHUTDOWN = "/usr/sbin/shutdown"
WG_CONF_DIR = "/etc/wireguard"
PATCH_STACKS_CONF = "/etc/opsdesk-patching/stacks.json"
PATCH_DIGEST_CACHE = "/var/cache/opsdesk-patching/digests.json"
PATCH_DIGEST_TTL = 6 * 3600
PATCH_INSTALLED_CACHE = "/var/cache/opsdesk-patching/installed.json"
PATCH_INSTALLED_TTL = 86400
PATCH_INSTALLED_MAX = 5000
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


def cmd_dump(_):
    text = wg_dump_text()
    if text is None:
        r = run([WG, "show", IFACE, "dump"])
        die(r.stderr.strip() or "wg show failed", 1)
    print(json.dumps(parse_dump(text)))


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


def _proc_status():
    out = {}
    try:
        with open("/proc/self/status") as f:
            for ln in f:
                k, _, v = ln.partition(":")
                out[k] = v.strip()
    except OSError:
        pass
    return out


def posture_facts():
    """How this (root) process is confined: the container's side of the security posture."""
    st = _proc_status()

    def hexint(key):
        try:
            return int(st.get(key, ""), 16)
        except ValueError:
            return None

    bnd = hexint("CapBnd")
    try:
        with open("/proc/sys/kernel/cap_last_cap") as f:
            full = (1 << (int(f.read()) + 1)) - 1
    except OSError, ValueError:
        full = None
    ro = None
    try:
        with open("/proc/self/mounts") as f:
            for ln in f:
                parts = ln.split()
                if len(parts) > 3 and parts[1] == "/":
                    ro = "ro" in parts[3].split(",")
    except OSError:
        pass
    return {
        "container": IN_CONTAINER,
        "uid": os.geteuid(),
        "cap_bounding": bnd,
        "capabilities": bin(bnd).count("1") if bnd is not None else None,
        "privileged": bool(bnd is not None and full is not None and bnd == full),
        "no_new_privs": st.get("NoNewPrivs") == "1",
        "seccomp": st.get("Seccomp") == "2",
        "read_only_root": ro,
    }


def cmd_posture(_):
    print(json.dumps(posture_facts()))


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
STATE_FILES = ("network.json", "clients.json", "admin.json", "online.json")
# Backups made before 2.17 may carry the removed traffic map's history: accepted, never restored.
LEGACY_STATE_FILES = ("flow-history.db",)
LEGACY_STATE_MAX = 48 * 1024 * 1024
AREAS = ("wireguard", "home-configs", "state", "settings", "links", "online")
LINK_ARC_RE = re.compile(r"links/([1-9]\d?)\.key\Z")
ONLINE_SITES_ARC = "online/sites.json"
ONLINE_ARCS = (ONLINE_SITES_ARC, "state/online.json")
# Restoring a backup without these keeps the current ones (never locks you out).
NEVER_REMOVE = {"state/admin.json", "settings/opsdesk-vpn", SERVER_ARC, "state/online.json"}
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
    if arc == ONLINE_SITES_ARC:
        return os.path.join(online.SAVED, "sites.json")
    return None


def kept_on_restore(arc):
    """A restore never removes these: a backup from before they were saved must not lose them."""
    return arc in NEVER_REMOVE or arc.startswith(("links/", "online/"))


def backup_content_ok(arc, data):
    """The strict content check for the files that have one."""
    if arc.startswith("links/"):
        return bool(re.fullmatch(rb"[A-Za-z0-9+/]{43}=(\n[A-Za-z0-9+/]{43}=)?\n?", data))
    if arc in ONLINE_ARCS:
        try:
            got = json.loads(data.decode("utf-8"))
        except ValueError:
            return False
        return (
            isinstance(got, dict)
            and isinstance(got.get("enabled"), bool)
            and isinstance(got.get("sites"), list)
        )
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
        or name == ONLINE_SITES_ARC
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
    take(ONLINE_SITES_ARC, target_path(ONLINE_SITES_ARC, home))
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
    if arc.startswith(("state/", "links/", "online/")):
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
    web_files = ("state/admin.json", "state/clients.json", "state/online.json")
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
            if arc.split("/")[0] in ("wireguard", "home-configs", "links", "online"):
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


def _restored_offline(files, current):
    """(the files to restore, with public access off; whether it was on): a restore never puts
    anything online."""
    out, was_on = dict(files), False
    for arc in ONLINE_ARCS:
        f = files.get(arc) or current.get(arc)
        if not f:
            continue
        data = json.loads(f["data"])
        was_on = was_on or data["enabled"]
        if arc in current:
            was_on = was_on or json.loads(current[arc]["data"])["enabled"]
        data["enabled"] = False
        out[arc] = {"data": json.dumps(data, indent=1).encode(), "mode": f["mode"]}
    return out, was_on


def _stop_public_access():
    """Stop the public web server if it is running. False when it could not be stopped."""
    try:
        if os.path.exists(online.CADDYFILE) or _online_running():
            _online_write({"enabled": False, "sites": []})
        return not _online_running()
    except OSError, subprocess.TimeoutExpired, online.OnlineError:
        return False


def restore_files(parsed, home):
    """Write the backup, restart WireGuard (verified) and re-apply the app's firewall
    chains. Returns (health, expected, problem, notes); problem is None on success."""
    current = collect_current(home)
    files, was_on = _restored_offline(parsed["files"], current)
    notes = []
    if not _stop_public_access():
        notes.append("the public web server could not be stopped; restart the container to stop it")
    elif was_on:
        notes.append("public access is off after the restore; switch it on again on the Online page")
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
    saved = _online_saved()
    if saved["enabled"]:  # it was on before the restore began: as it was
        try:
            _online_write(saved, wait=0)
        except (OSError, KeyError, subprocess.TimeoutExpired, online.OnlineError) as e:
            logging.getLogger("opsdesk.helper").error("restore rollback: public access not restarted: %s", e)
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


BACKUP_FULL_RE = re.compile(r"^backup-full-\d{8}-\d{6}-[0-9a-f]{12}\.tar\Z")
BACKUP_FULL_MAX_AGE = 6 * 3600
HOW_TO_RESTORE_TEXT = """\
How to restore this full OpsDesk VPN backup into a fresh Docker install
=======================================================================

This archive contains:
  - etc/wireguard/          WireGuard keys, server config and device profiles
  - etc/opsdesk-vpn/        VPN server settings and domain/certificate settings
  - var/lib/opsdesk-vpn/    Admin account, settings and databases (history.db)

Steps
-----
1. On the new Linux server, install Docker and Docker Compose.
2. Put your compose.yaml (or compose.host.yaml) and .env (with HOST_IP=...) in
   a folder, for example /opt/opsdesk.
3. If your old install kept its encryption key as a Docker secret (master.key
   next to .env, used with compose.secrets.yaml), copy that same master.key
   next to .env on the new server.
4. Create the state volume (or stop OpsDesk if it was already started):
     docker compose down
     docker volume create opsdesk-state
5. Copy this archive to the new server and extract its three folders into place:
     sudo tar -xpf opsdesk-full.tar -C / etc/wireguard etc/opsdesk-vpn
     docker run --rm -v opsdesk-state:/target -v "$PWD":/backup:ro alpine \\
       sh -c 'cd /target && tar -xpf /backup/opsdesk-full.tar --strip-components=3 var/lib/opsdesk-vpn'
6. Start OpsDesk:
     docker compose up -d
7. Check the logs to confirm WireGuard, DNS and the web interface started cleanly:
     docker compose logs opsdesk
8. If this server has a new network card or IP address, open Network -> VPN server
   in OpsDesk and check the public address.
"""


def _backup_full_skip_dir(name):
    return name in ("backups", "cache", "caches", "__pycache__", "logs")


def _backup_full_skip_file(name):
    if name.startswith(("ssh-", ".opsdesk-vpn-")):
        return True
    if BACKUP_FULL_RE.match(name):
        return True
    if name.endswith((".tmp", ".log", ".db-wal", ".db-shm", ".db-journal")):
        return True
    return ".log." in name


def _sqlite_backup_to_temp(src_path):
    """Copy a SQLite database safely using the backup API into a temp file in STATE_DIR."""
    import sqlite3

    tmp_path = os.path.join(STATE_DIR, ".backup-full-db-%s.tmp" % os.urandom(6).hex())
    src_uri = "file:%s?mode=ro" % urllib.parse.quote(src_path, safe="/")
    src = None
    dst = None
    try:
        src = sqlite3.connect(src_uri, uri=True, timeout=30)
        dst = sqlite3.connect(tmp_path, timeout=30)
        src.backup(dst)
        dst.commit()
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise
    finally:
        if dst is not None:
            with contextlib.suppress(Exception):
                dst.close()
        if src is not None:
            with contextlib.suppress(Exception):
                src.close()
    return tmp_path


def _prune_backup_full_files():
    now = time.time()
    with contextlib.suppress(OSError):
        for fn in os.listdir(STATE_DIR):
            if not BACKUP_FULL_RE.match(fn):
                continue
            p = os.path.join(STATE_DIR, fn)
            with contextlib.suppress(OSError):
                st = os.lstat(p)
                if stat.S_ISREG(st.st_mode) and now - st.st_mtime > BACKUP_FULL_MAX_AGE:
                    os.unlink(p)


def cmd_backup_full(_):
    """Stream an uncompressed full backup tar to a root-owned 0640 file in STATE_DIR
    readable by the web user, and print its path as JSON."""
    _prune_backup_full_files()
    ids = web_user_owner()
    web_gid = ids[1] if ids else (os.stat(STATE_DIR).st_gid if os.path.isdir(STATE_DIR) else 0)
    name = "backup-full-%s-%s.tar" % (time.strftime("%Y%m%d-%H%M%S"), os.urandom(6).hex())
    tar_path = os.path.join(STATE_DIR, name)
    now = int(time.time())
    fd = os.open(tar_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        os.fchown(fd, ROOT_OWNER[0], web_gid)
        os.fchmod(fd, 0o640)
        with os.fdopen(fd, "wb") as out:
            fd = -1
            with tarfile.open(fileobj=out, mode="w|", format=tarfile.PAX_FORMAT) as tar:
                guide = HOW_TO_RESTORE_TEXT.encode("utf-8")
                ti = tarfile.TarInfo("HOW-TO-RESTORE.txt")
                ti.size, ti.mode, ti.mtime = len(guide), 0o644, now
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = "root"
                tar.addfile(ti, io.BytesIO(guide))

                roots = (
                    (WGDIR, "etc/wireguard"),
                    ("/etc/opsdesk-vpn", "etc/opsdesk-vpn"),
                    (STATE_DIR, "var/lib/opsdesk-vpn"),
                )
                for src_root, arc_root in roots:
                    if not os.path.isdir(src_root) or os.path.islink(src_root):
                        continue
                    for dirpath, dirnames, filenames in os.walk(src_root, followlinks=False):
                        dirnames[:] = sorted(
                            d
                            for d in dirnames
                            if not _backup_full_skip_dir(d) and not os.path.islink(os.path.join(dirpath, d))
                        )
                        rel_dir = os.path.relpath(dirpath, src_root)
                        arc_dir = arc_root if rel_dir == "." else os.path.join(arc_root, rel_dir)
                        try:
                            dst = os.lstat(dirpath)
                        except OSError:
                            continue
                        if stat.S_ISDIR(dst.st_mode):
                            dti = tarfile.TarInfo(arc_dir)
                            dti.type = tarfile.DIRTYPE
                            dti.mode = dst.st_mode & 0o7777
                            dti.uid, dti.gid = dst.st_uid, dst.st_gid
                            dti.mtime = int(dst.st_mtime)
                            tar.addfile(dti)
                        for fn in sorted(filenames):
                            if _backup_full_skip_file(fn):
                                continue
                            fp = os.path.join(dirpath, fn)
                            try:
                                fst = os.lstat(fp)
                            except OSError:
                                continue
                            if not stat.S_ISREG(fst.st_mode):
                                continue
                            arc_name = os.path.join(arc_dir, fn)
                            if fn.endswith(".db"):
                                tmp_db = _sqlite_backup_to_temp(fp)
                                try:
                                    tst = os.lstat(tmp_db)
                                    fti = tarfile.TarInfo(arc_name)
                                    fti.size = tst.st_size
                                    fti.mode = fst.st_mode & 0o7777
                                    fti.uid, fti.gid = fst.st_uid, fst.st_gid
                                    fti.mtime = int(fst.st_mtime)
                                    with open(tmp_db, "rb") as dbf:
                                        tar.addfile(fti, dbf)
                                finally:
                                    with contextlib.suppress(OSError):
                                        os.unlink(tmp_db)
                            else:
                                try:
                                    rfd = os.open(fp, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                                except OSError:
                                    continue
                                with os.fdopen(rfd, "rb") as rf:
                                    rfst = os.fstat(rf.fileno())
                                    if not stat.S_ISREG(rfst.st_mode):
                                        continue
                                    fti = tarfile.TarInfo(arc_name)
                                    fti.size = rfst.st_size
                                    fti.mode = rfst.st_mode & 0o7777
                                    fti.uid, fti.gid = rfst.st_uid, rfst.st_gid
                                    fti.mtime = int(rfst.st_mtime)
                                    tar.addfile(fti, rf)
            out.flush()
            os.fsync(out.fileno())
        size = os.lstat(tar_path).st_size
    except BaseException as e:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(tar_path)
        if isinstance(e, Exception):
            die("full backup failed: %s" % e, 1)
        raise
    print(json.dumps({"path": tar_path, "size": size}))


def cmd_backup_full_clear(args):
    """Delete a staged full backup tar created by backup-full."""
    raw = args[0] if len(args) == 1 else ""
    if raw.startswith("path="):
        raw = raw[5:]
    if not raw or os.path.dirname(raw) != STATE_DIR or not BACKUP_FULL_RE.match(os.path.basename(raw)):
        die("bad full backup path")
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        print(json.dumps({"ok": True}))
        return
    if not stat.S_ISREG(st.st_mode):
        die("refusing to remove non-regular file")
    with contextlib.suppress(FileNotFoundError):
        os.unlink(raw)
    print(json.dumps({"ok": True}))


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
    apply_links(st)
    exit_dns_apply(st)
    before = _ipt("nat", ["-S", DNS_CHAIN]).stdout
    _ipt_set_chain("nat", DNS_CHAIN, plan["dns"])
    _ipt_jumps([j for j in plan["jumps"] if j not in ready])
    if _ipt("nat", ["-S", DNS_CHAIN]).stdout != before:  # a known lookup keeps going to its old server
        for proto in ("udp", "tcp"):
            _forget_connections(wg_subnet(), "-p", proto, "--dport", "53")
    apply_exits(st, seen, home)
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
# A node is a managed server that lets VPN devices out through its own internet connection (exit) or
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


def cmd_link_prepare(args):
    """NODE: reserve a link for this node and print what its own side needs."""
    if len(args) != 1:
        die("usage: link-prepare NODE")
    name, st = _link_node(args[0]), load_net_state()
    links = st.setdefault("links", {})
    if name not in links:
        free = [i for i in range(1, LINK_MAX + 1) if i not in {ln["slot"] for ln in links.values()}]
        if not free:
            die("no room for another node")
        links[name] = {"slot": free[0], "pub": "", "exit": False, "lans": []}
        save_net_state(st)
    slot = links[name]["slot"]
    hub, node = link_ips(slot)
    print(json.dumps({
        "slot": slot, "port": LINK_TABLE + slot, "hub_ip": hub, "node_ip": node,
        "hub_pub": _wg_stdin(["pubkey"], link_key(slot) + "\n"),
        "hub_vpn_ip": str(ipaddress.ip_network(wg_subnet(), strict=False).network_address + 1),
    }))  # fmt: skip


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
# AI assistant (phase 1): provider settings and the user's own API key, root-only 0600.
AI_CONF_FILE = "/etc/opsdesk-vpn/ai.conf"  # noqa: S105 (path, not a secret)
AI_PROVIDERS = (
    "anthropic",
    "opencode",
    "openai_api",
    "gemini",
    "openrouter",
    "mistral",
    "groq",
    "deepseek",
    "xai",
    "ollama",
    "openai",
)
AI_DEFAULT_MODEL = "claude-opus-5-6"
AI_MODEL_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,200}\Z")
AI_URL_RE = re.compile(r"^https?://[^\s]{1,400}\Z")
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
    # A site put online also opens from the VPN: straight here, not out to the router and back.
    ip = dns_vpn_ip()
    if ip:
        out += ["host-record=%s,%s" % (h, ip) for h in _online_hosts() if h not in by_name]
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


CF_API_LIMIT = 262144
CF_MAX_PAGES = 100
CF_EDITABLE_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA", "NS")
CF_RECORD_FIELDS = ("type", "name", "content", "ttl", "proxied", "comment", "priority", "data")
CF_COMPARE_FIELDS = ("type", "name", "content", "ttl", "proxied", "priority", "data")
CF_PUBLIC_RECORD_FIELDS = {
    "id",
    "type",
    "name",
    "content",
    "ttl",
    "proxied",
    "proxiable",
    "comment",
    "priority",
    "data",
    "modified_on",
    "warn",
    "zone",
}
CF_ID_RE = re.compile(r"^[0-9a-f]{32}\Z")
CF_KEY_ID_RE = re.compile(r"^k-[0-9a-f]{8}\Z")
CF_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\Z")


def _cf_has_control(text):
    return any(ord(c) < 32 or 127 <= ord(c) < 160 for c in str(text))


def _cf_no_control(value, where="value"):
    if isinstance(value, str):
        if _cf_has_control(value):
            raise _CFError("invalid_input", "Control characters are not allowed in the %s." % where)
    elif isinstance(value, dict):
        for k, v in value.items():
            _cf_no_control(k, where)
            _cf_no_control(v, where)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _cf_no_control(item, where)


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


def _cf_save_index(entries):
    try:
        os.makedirs(_cf_key_dir(), 0o700, exist_ok=True)
        _write_root_file(_cf_index_path(), json.dumps(entries, indent=2, sort_keys=True) + "\n")
    except OSError as e:
        raise _CFError("save_failed", "The Cloudflare key list could not be saved: %s" % str(e)[:120]) from e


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


def _cf_write_key_file(key_id, token):
    path = _cf_key_path(key_id)
    try:
        os.makedirs(_cf_key_dir(), 0o700, exist_ok=True)
        _write_root_file(
            path,
            "# Cloudflare API key added on the Domains page.\nCLOUDFLARE_DNS_API_TOKEN=%s\n"
            % _seal(token, "cloudflare.token"),
        )
    except OSError as e:
        raise _CFError("save_failed", "The Cloudflare key could not be saved: %s" % str(e)[:120]) from e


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


def _cf_public_key(row):
    return {
        "id": row.get("id", ""),
        "label": row.get("label", ""),
        "added": int(row.get("added") or 0),
        "checked": int(row.get("checked") or 0),
        "status": row.get("status", ""),
        "readonly": bool(row.get("readonly")),
        "kind": row.get("kind", "account"),
    }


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


def _cf_call(token, method, path, body=None, text=False, full=False):
    """One Cloudflare request, returning its result or raising _CFError."""
    try:
        status, reply = _cf_api(token, method, path, body, limit=CF_API_LIMIT, text=text)
    except _CFError:
        raise
    except OSError as e:
        raise _CFError("unreachable", ("Cloudflare could not be reached: %s" % e)[:200]) from None
    if text and 200 <= status < 300:
        return reply
    data = reply if isinstance(reply, dict) else {}
    if status in (401, 403):
        raise _CFError("key_refused", "Cloudflare refused this key (HTTP %d)." % status)
    if status == 404:
        raise _CFError("not_found", "Cloudflare could not find that zone or record.")
    if status == 429:
        retry = str(data.get("_retry_after") or "").strip()[:40]
        msg = "Cloudflare is rate limiting requests; try again later."
        if retry:
            msg += " (Retry-After: %s)" % retry
        raise _CFError("rate_limited", msg, {"retry_after": retry} if retry else None)
    if status >= 400 or (200 <= status < 300 and data.get("success") is False):
        parts = []
        for item in data.get("errors") or []:
            if isinstance(item, dict) and item.get("message"):
                parts.append(str(item["message"]))
            elif isinstance(item, str):
                parts.append(item)
        why = "; ".join(parts).strip()
        why = "".join(c for c in why if not (ord(c) < 32 or 127 <= ord(c) < 160))[:200]
        if not why:
            why = "Cloudflare refused the request (HTTP %d)." % status
        raise _CFError("refused", why, {"status": status})
    if status < 200 or status >= 300:
        raise _CFError("refused", "Cloudflare refused the request (HTTP %d)." % status)
    if not isinstance(reply, dict):
        raise _CFError("refused", "Unexpected reply from Cloudflare.")
    return reply if full else reply.get("result")


def _cf_pages(token, path, per_page):
    sep = "&" if "?" in path else "?"
    out = []
    page = 1
    while True:
        if page > CF_MAX_PAGES:
            raise _CFError("page_limit", "Cloudflare has more than %d pages of results." % CF_MAX_PAGES)
        reply = _cf_call(token, "GET", "%s%sper_page=%d&page=%d" % (path, sep, per_page, page), full=True)
        if not isinstance(reply, dict):
            raise _CFError("refused", "Unexpected reply from Cloudflare.")
        result = reply.get("result")
        items = result if isinstance(result, list) else []
        info = reply.get("result_info") if isinstance(reply.get("result_info"), dict) else {}
        total_pages = info.get("total_pages")
        if total_pages is None:
            total_pages = page if len(items) < per_page else page + 1
        try:
            total_pages = int(total_pages)
        except (TypeError, ValueError) as _err:
            total_pages = page
        if total_pages > CF_MAX_PAGES:
            raise _CFError("page_limit", "Cloudflare has more than %d pages of results." % CF_MAX_PAGES)
        out.extend(x for x in items if isinstance(x, dict))
        if page >= total_pages:
            break
        page += 1
    return out


def _cf_zones_for_token(token):
    return _cf_pages(token, "/zones", 50)


def _cf_records_for_token(token, zone_id):
    return _cf_pages(token, "/zones/%s/dns_records" % zone_id, 100)


def _cf_can_edit(zone_obj):
    if not isinstance(zone_obj, dict) or "permissions" not in zone_obj:
        return None
    perms = zone_obj.get("permissions")
    if not isinstance(perms, list):
        return None
    return any(str(p) == "#dns_records:edit" for p in perms)


def _cf_zone_brief(zone_obj, can_edit, key_id):
    plan = zone_obj.get("plan")
    plan_name = plan.get("name", "") if isinstance(plan, dict) else str(plan or "")
    name = str(zone_obj.get("name") or "").lower().rstrip(".")
    internal = []
    with contextlib.suppress(Exception):
        for z in all_zones():
            if z == name or z.endswith("." + name):
                internal.append(z)
    return {
        "id": str(zone_obj.get("id") or ""),
        "name": name,
        "status": str(zone_obj.get("status") or ""),
        "plan": str(plan_name or ""),
        "keys": [key_id] if key_id else [],
        "can_edit": can_edit,
        "domains": internal,
    }


def _cf_all_zones():
    aggregated = {}
    problems = []
    for key in _cf_key_candidates():
        kid = str(key.get("id") or "")
        if key.get("error") or not key.get("token"):
            problems.append(
                {
                    "key": kid,
                    "label": str(key.get("label") or ""),
                    "code": str(key.get("status") or "key_unreadable"),
                    "message": str(key.get("error") or "A saved Cloudflare key could not be read."),
                }
            )
            continue
        try:
            zones = _cf_zones_for_token(key["token"])
        except _CFError as e:
            problems.append(
                {
                    "key": kid,
                    "label": str(key.get("label") or ""),
                    "code": e.code,
                    "message": e.message,
                }
            )
            continue
        for zone in zones:
            zid = str(zone.get("id") or "")
            if not zid:
                continue
            row = aggregated.setdefault(zid, {"zone": zone, "keys": [], "flags": []})
            if kid not in row["keys"]:
                row["keys"].append(kid)
            row["flags"].append(_cf_can_edit(zone))
    out = []
    for zid in sorted(aggregated, key=lambda i: (str(aggregated[i]["zone"].get("name") or ""), i)):
        row = aggregated[zid]
        flags = row["flags"]
        if any(f is True for f in flags):
            can_edit = True
        elif any(f is None for f in flags):
            can_edit = None
        else:
            can_edit = False
        out.append({**_cf_zone_brief(row["zone"], can_edit, ""), "keys": row["keys"]})
    return out, problems


def _cf_resolve_zone(zone_arg):
    arg = str(zone_arg or "").strip().lower().rstrip(".")
    if not arg:
        raise _CFError("invalid_input", "Choose a Cloudflare zone.")
    if _cf_has_control(arg):
        raise _CFError("invalid_input", "That is not a valid Cloudflare zone.")
    is_id = bool(CF_ID_RE.match(arg))
    if not is_id and not ZONE_RE.match(arg):
        raise _CFError("invalid_input", "That is not a valid Cloudflare zone id or name.")
    candidates = []
    problems = []
    for key in _cf_key_candidates():
        if key.get("error") or not key.get("token"):
            continue
        try:
            zones = _cf_zones_for_token(key["token"])
        except _CFError as e:
            problems.append(e)
            continue
        for zone in zones:
            zid = str(zone.get("id") or "")
            zname = str(zone.get("name") or "").lower().rstrip(".")
            if (is_id and zid == arg) or (not is_id and zname == arg):
                candidates.append((key, zone, _cf_can_edit(zone)))
                break
    if not candidates:
        if problems:
            raise problems[0]
        raise _CFError("not_found", "That Cloudflare zone is not listed by any saved key.")
    candidates.sort(key=lambda c: 0 if c[2] is True else (1 if c[2] is None else 2))
    key, zone, can_edit = candidates[0]
    return key, zone, can_edit


def _cf_public_record(rec, zone_name):
    rtype = str(rec.get("type") or "").upper()
    name = str(rec.get("name") or "").lower().rstrip(".")
    content = str(rec.get("content") or "")
    ttl = rec.get("ttl")
    if isinstance(ttl, bool) or not isinstance(ttl, int):
        ttl = 1
    comment = rec.get("comment")
    if comment is not None:
        comment = str(comment)
    priority = rec.get("priority")
    if isinstance(priority, bool) or not isinstance(priority, int):
        priority = None
    data = rec.get("data") if isinstance(rec.get("data"), dict) else None
    out = {
        "id": str(rec.get("id") or ""),
        "type": rtype,
        "name": name,
        "content": content,
        "ttl": ttl,
        "proxied": bool(rec.get("proxied")) if "proxied" in rec else False,
        "proxiable": bool(rec.get("proxiable")) if "proxiable" in rec else rtype in ("A", "AAAA", "CNAME"),
        "comment": comment,
        "priority": priority,
        "data": data,
        "modified_on": str(rec.get("modified_on") or ""),
    }
    out["warn"] = _cf_record_warn(out, zone_name)
    return out


def _cf_opsdesk_names():
    names = set()
    with contextlib.suppress(Exception):
        for z in all_zones():
            z = str(z).lower().rstrip(".")
            if not z:
                continue
            names.add(z)
            names.add("opsdesk." + z)
            names.add(server_label() + "." + z)
    host = str(SERVER.get("HOST") or "").strip().lower()
    if host:
        host = host[1:].split("]", 1)[0] if host.startswith("[") else host.split(":", 1)[0]
        names.add(host.strip("."))
    return names


def _cf_record_warn(rec, zone_name):
    warns = []
    name = str(rec.get("name") or "").lower().rstrip(".")
    rtype = str(rec.get("type") or "").upper()
    content = str(rec.get("content") or "").lower()
    zone_name = str(zone_name or "").lower().rstrip(".")
    if name == zone_name:
        warns.append("root")
    mail = rtype == "MX"
    if rtype == "TXT" and ("v=spf1" in content or "v=dmarc1" in content or "v=dkim1" in content):
        mail = True
    if name.startswith("_dmarc.") or "._domainkey." in name or name.startswith("_domainkey."):
        mail = True
    if mail:
        warns.append("mail")
    if rtype == "NS":
        warns.append("ns")
    if name.startswith("*."):
        warns.append("wildcard")
    if name in _cf_opsdesk_names():
        warns.append("opsdesk")
    return warns


def _cf_norm_name(name, zone_name):
    if not isinstance(name, str):
        raise _CFError("invalid_input", "A record name must be text.")
    value = name.strip().lower().rstrip(".")
    if not value or _cf_has_control(value):
        raise _CFError("invalid_input", "That is not a valid record name.")
    zone = str(zone_name or "").lower().rstrip(".")
    if value != zone and not value.endswith("." + zone):
        raise _CFError("invalid_input", "The record name must be inside %s." % zone)
    labels = value.split(".")
    for i, label in enumerate(labels):
        if label == "*":
            if i != 0:
                raise _CFError("invalid_input", "A wildcard is only allowed as the first label.")
            continue
        if not CF_LABEL_RE.match(label):
            raise _CFError("invalid_input", "That is not a valid record name.")
    return value


def _cf_validate_record_fields(record, zone_name):
    if not isinstance(record, dict):
        raise _CFError("invalid_input", "A record must be an object.")
    unknown = sorted(set(record) - set(CF_RECORD_FIELDS))
    if unknown:
        raise _CFError("invalid_input", "Unknown record field(s): %s" % ", ".join(unknown))
    _cf_no_control(record, "record")
    out = {}
    if "type" in record:
        if not isinstance(record["type"], str):
            raise _CFError("invalid_input", "The record type must be text.")
        rtype = record["type"].strip().upper()
        if rtype not in CF_EDITABLE_TYPES:
            raise _CFError(
                "not_editable", "Records of type %s cannot be changed here." % (rtype or "unknown")
            )
        out["type"] = rtype
    if "name" in record:
        out["name"] = _cf_norm_name(record["name"], zone_name)
    if "content" in record:
        if not isinstance(record["content"], str):
            raise _CFError("invalid_input", "The record content must be text.")
        out["content"] = record["content"]
    if "ttl" in record:
        ttl = record["ttl"]
        if isinstance(ttl, bool) or not isinstance(ttl, int):
            raise _CFError("invalid_input", "TTL must be a whole number.")
        if not (ttl == 1 or 60 <= ttl <= 86400):
            raise _CFError("invalid_input", "TTL must be 1 (auto) or from 60 to 86400.")
        out["ttl"] = ttl
    if "proxied" in record:
        if not isinstance(record["proxied"], bool):
            raise _CFError("invalid_input", "proxied must be true or false.")
        out["proxied"] = record["proxied"]
    if "comment" in record:
        comment = record["comment"]
        if comment is None:
            comment = ""
        if not isinstance(comment, str):
            raise _CFError("invalid_input", "A comment must be text.")
        out["comment"] = comment
    if "priority" in record:
        priority = record["priority"]
        if priority is None:
            out["priority"] = None
        else:
            if isinstance(priority, bool) or not isinstance(priority, int):
                raise _CFError("invalid_input", "Priority must be a whole number.")
            if not 0 <= priority <= 65535:
                raise _CFError("invalid_input", "Priority must be from 0 to 65535.")
            out["priority"] = priority
    if "data" in record:
        data = record["data"]
        if data is not None and not isinstance(data, dict):
            raise _CFError("invalid_input", "Record data must be an object.")
        out["data"] = data
    return out


def _cf_check_target(target, zone_name):
    rtype = str(target.get("type") or "").upper()
    if rtype not in CF_EDITABLE_TYPES:
        raise _CFError("not_editable", "That record type cannot be changed here.")
    target["type"] = rtype
    target["name"] = _cf_norm_name(target.get("name"), zone_name)
    content = target.get("content")
    if content is None:
        content = ""
    if not isinstance(content, str):
        raise _CFError("invalid_input", "A record needs content.")
    if rtype not in ("SRV", "CAA") and not content:
        raise _CFError("invalid_input", "A record needs content.")
    if _cf_has_control(content):
        raise _CFError("invalid_input", "Control characters are not allowed in the record content.")
    target["content"] = content
    if rtype in ("A", "AAAA"):
        text = content.strip()
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            raise _CFError(
                "invalid_input",
                "%s records need an %s address." % (rtype, "IPv4" if rtype == "A" else "IPv6"),
            ) from None
        if rtype == "A" and not isinstance(ip, ipaddress.IPv4Address):
            raise _CFError("invalid_input", "A records need an IPv4 address.")
        if rtype == "AAAA" and not isinstance(ip, ipaddress.IPv6Address):
            raise _CFError("invalid_input", "AAAA records need an IPv6 address.")
        target["content"] = str(ip)
    if rtype == "TXT" and len(content) > 2048:
        raise _CFError("invalid_input", "A TXT record can be at most 2048 characters.")
    data = target.get("data")
    if rtype in ("SRV", "CAA"):
        if not isinstance(data, dict) or not data:
            raise _CFError("invalid_input", "%s records need data." % rtype)
        _cf_no_control(data, "record data")
        for key in ("priority", "weight", "port", "flags"):
            if key in data:
                value = data[key]
                if isinstance(value, bool) or not isinstance(value, int):
                    raise _CFError("invalid_input", "Record data numbers must be whole numbers.")
                if key == "flags" and not 0 <= value <= 255:
                    raise _CFError("invalid_input", "CAA flags must be from 0 to 255.")
                if key != "flags" and not 0 <= value <= 65535:
                    raise _CFError("invalid_input", "Record data numbers must be from 0 to 65535.")
    elif data is not None:
        raise _CFError("invalid_input", "Only SRV and CAA records use data.")
    if rtype == "MX":
        priority = target.get("priority")
        if isinstance(priority, bool) or not isinstance(priority, int):
            raise _CFError("invalid_input", "MX records need a priority from 0 to 65535.")
        if not 0 <= priority <= 65535:
            raise _CFError("invalid_input", "MX records need a priority from 0 to 65535.")
    elif target.get("priority") is not None:
        priority = target.get("priority")
        if isinstance(priority, bool) or not isinstance(priority, int) or not 0 <= priority <= 65535:
            raise _CFError("invalid_input", "Priority must be from 0 to 65535.")
    ttl = target.get("ttl", 1)
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not (ttl == 1 or 60 <= ttl <= 86400):
        raise _CFError("invalid_input", "TTL must be 1 (auto) or from 60 to 86400.")
    proxied = bool(target.get("proxied", False))
    if proxied:
        if rtype not in ("A", "AAAA", "CNAME"):
            raise _CFError("invalid_input", "Only A, AAAA and CNAME records can be proxied.")
        if ttl != 1:
            raise _CFError("invalid_input", "Proxied records must use automatic TTL (1).")
    return target


def _cf_create_payload(parsed):
    payload = {"type": parsed["type"], "name": parsed["name"], "ttl": parsed.get("ttl", 1)}
    if parsed["type"] in ("SRV", "CAA"):  # Cloudflare builds their content and priority from `data`
        parsed = {**parsed, "priority": None}
    else:
        payload["content"] = parsed["content"]
    if "proxied" in parsed:
        payload["proxied"] = parsed["proxied"]
    elif parsed["type"] in ("A", "AAAA", "CNAME"):
        payload["proxied"] = False
    if "comment" in parsed and parsed["comment"] != "":
        payload["comment"] = parsed["comment"]
    elif "comment" in parsed:
        payload["comment"] = ""
    if parsed.get("priority") is not None:
        payload["priority"] = parsed["priority"]
    if parsed.get("data") is not None:
        payload["data"] = parsed["data"]
    return payload


def _cf_check_before(before):
    if not isinstance(before, dict):
        raise _CFError("invalid_input", "before must be the record as it was read.")
    unknown = sorted(set(before) - CF_PUBLIC_RECORD_FIELDS)
    if unknown:
        raise _CFError("invalid_input", "Unknown record field(s) in before: %s" % ", ".join(unknown))
    _cf_no_control(before, "before record")


def _cf_compare_value(field, value):
    if field == "type":
        return str(value or "").upper()
    if field == "name":
        return str(value or "").strip().lower().rstrip(".")
    if field == "content":
        return str(value or "")
    if field == "ttl":
        if isinstance(value, bool) or not isinstance(value, int):
            return value
        return value
    if field == "proxied":
        return bool(value) if value is not None else False
    if field == "priority":
        if isinstance(value, bool):
            return value
        return value if isinstance(value, int) else None
    if field == "data":
        return value if isinstance(value, dict) else ({} if value is None else value)
    return value


def _cf_compare_present(present, before):
    differing = []
    for field in CF_COMPARE_FIELDS:
        a = _cf_compare_value(field, present.get(field))
        b = _cf_compare_value(field, before.get(field))
        if a != b:
            differing.append(field)
    return differing


def _cf_core_fields(rec):
    out = {}
    for field in CF_RECORD_FIELDS:
        if field in rec:
            out[field] = rec.get(field)
    return out


def _cf_full_record(rec):
    return {k: v for k, v in rec.items() if k != "_retry_after"}


def _cf_history_path():
    return os.path.join(STATE_DIR, "cloudflare-history.json")


def _cf_load_history():
    try:
        with open(_cf_history_path()) as f:
            data = json.load(f)
    except (FileNotFoundError, OSError, ValueError) as _err:
        return []
    return data if isinstance(data, list) else []


def _cf_save_history(entries):
    try:
        os.makedirs(STATE_DIR, 0o700, exist_ok=True)
        atomic_write_new(
            _cf_history_path(),
            json.dumps(entries[:200], indent=1, sort_keys=True) + "\n",
            mode=0o600,
        )
    except Exception as e:
        raise _CFError("save_failed", "The change history could not be saved: %s" % str(e)[:120]) from None


def _cf_prepare_changes(changes, zone_name, raw_records):
    if not isinstance(changes, list) or not (1 <= len(changes) <= 100):
        raise _CFError("invalid_input", "Give from 1 to 100 changes.")
    raw_by_id = {}
    present_by_id = {}
    for raw in raw_records:
        rid = str(raw.get("id") or "")
        if not CF_ID_RE.match(rid):
            continue
        raw_by_id[rid] = raw
        present_by_id[rid] = _cf_public_record(raw, zone_name)
    sim = {rid: dict(rec) for rid, rec in present_by_id.items()}
    normalized = []
    before_records = {}
    deletes = []
    patches = []
    posts = []
    post_records = []
    touched = set()
    for index, change in enumerate(changes, 1):
        if not isinstance(change, dict):
            raise _CFError("invalid_input", "Change %d must be an object." % index)
        unknown = sorted(set(change) - {"do", "id", "before", "record"})
        if unknown:
            raise _CFError("invalid_input", "Unknown field(s) in change %d: %s" % (index, ", ".join(unknown)))
        _cf_no_control(change, "change")
        action = change.get("do")
        if action not in ("create", "update", "delete"):
            raise _CFError("invalid_input", "Change %d must be create, update or delete." % index)
        if action == "create":
            if "id" in change or "before" in change:
                raise _CFError("invalid_input", "A new record does not take an id or before.")
            parsed = _cf_validate_record_fields(change.get("record"), zone_name)
            if not all(k in parsed for k in ("type", "name")):
                raise _CFError("invalid_input", "A new record needs type and name.")
            if parsed["type"] not in ("SRV", "CAA") and "content" not in parsed:
                raise _CFError("invalid_input", "A new record needs type, name and content.")
            target = {
                "type": parsed["type"],
                "name": parsed["name"],
                "content": parsed.get("content", ""),
                "ttl": parsed.get("ttl", 1),
                "proxied": parsed.get("proxied", False),
                "comment": parsed.get("comment", ""),
                "priority": parsed.get("priority"),
                "data": parsed.get("data"),
            }
            _cf_check_target(target, zone_name)
            payload = _cf_create_payload({**parsed, **target})
            if parsed.get("comment") is not None:
                payload["comment"] = parsed["comment"]
            if target["type"] not in ("A", "AAAA", "CNAME"):
                payload.pop("proxied", None)
            posts.append(payload)
            temp_id = "new-%d" % index
            sim[temp_id] = {
                **target,
                "id": temp_id,
                "proxiable": target["type"] in ("A", "AAAA", "CNAME"),
                "comment": target.get("comment") or "",
                "modified_on": "",
                "warn": [],
            }
            touched.add(target["name"])
            normalized.append({"do": "create", "record": _cf_core_fields(payload)})
            post_records.append({"type": target["type"], "name": target["name"]})
            continue
        rid = change.get("id")
        if not isinstance(rid, str) or not CF_ID_RE.match(rid):
            raise _CFError("invalid_input", "A record id must be 32 lowercase hex characters.")
        present = present_by_id.get(rid)
        if present is None:
            raise _CFError("not_found", "That record is not in the zone any more.")
        if str(present.get("type") or "").upper() not in CF_EDITABLE_TYPES:
            raise _CFError("not_editable", "Records of type %s cannot be changed here." % present.get("type"))
        before = change.get("before")
        _cf_check_before(before)
        if _cf_compare_present(present, before):
            raise _CFError(
                "changed",
                "That record changed since it was read; nothing was changed.",
                {"record": present},
            )
        if action == "delete":
            if "record" in change:
                raise _CFError("invalid_input", "A deleted record does not take a new record.")
            before_records[rid] = _cf_full_record(raw_by_id[rid])
            deletes.append({"id": rid})
            sim.pop(rid, None)
            touched.add(present["name"])
            normalized.append({"do": "delete", "id": rid})
            continue
        if "record" not in change:
            raise _CFError("invalid_input", "An update needs the new record.")
        parsed = _cf_validate_record_fields(change.get("record"), zone_name)
        target = {field: present.get(field) for field in CF_RECORD_FIELDS}
        target["comment"] = present.get("comment") or ""
        target["ttl"] = present.get("ttl", 1)
        target["proxied"] = bool(present.get("proxied"))
        target["priority"] = present.get("priority")
        target["data"] = present.get("data")
        for key, value in parsed.items():
            target[key] = value
        _cf_check_target(target, zone_name)
        patch = {}
        for field in parsed:
            desired = target[field]
            current = present.get(field)
            if field in ("name", "type", "content"):
                if desired != current:
                    patch[field] = desired
            elif field == "comment":
                if (desired or "") != (current or ""):
                    patch[field] = desired or ""
            elif field == "proxied":
                if bool(desired) != bool(current):
                    patch[field] = bool(desired)
            elif field in ("ttl", "priority", "data") and desired != current:
                patch[field] = desired
        before_records[rid] = _cf_full_record(raw_by_id[rid])
        if patch:
            patches.append({"id": rid, **patch})
        new_sim = dict(present)
        new_sim.update({field: target[field] for field in CF_RECORD_FIELDS})
        sim[rid] = new_sim
        touched.add(present["name"])
        touched.add(target["name"])
        normalized.append({"do": "update", "id": rid, "record": patch})
    for name in touched:
        members = [r for r in sim.values() if str(r.get("name") or "") == name]
        if len(members) > 1 and any(str(r.get("type") or "").upper() == "CNAME" for r in members):
            raise _CFError("invalid_input", "A CNAME cannot share its name with other records (%s)." % name)
    if not (deletes or patches or posts):
        raise _CFError("invalid_input", "Nothing is different, so nothing was sent.")
    body = {"deletes": deletes, "patches": patches, "posts": posts}
    return normalized, before_records, body, post_records


def _cf_extract_posted_ids(batch_result, after_by_id, old_ids):
    ids = []
    found = batch_result
    if isinstance(found, dict):
        if isinstance(found.get("posted"), list):
            for rec in found["posted"]:
                if isinstance(rec, dict) and rec.get("id"):
                    ids.append(str(rec["id"]))
        elif isinstance(found.get("result"), dict) and isinstance(found["result"].get("posts"), list):
            for rec in found["result"]["posts"]:
                if isinstance(rec, dict) and rec.get("id"):
                    ids.append(str(rec["id"]))
    if ids:
        return ids
    return [rid for rid in after_by_id if rid not in old_ids]


def _cf_change_summary(normalized, before_records, after_by_id, created_ids):
    rows = []
    post_i = 0
    for change in normalized:
        action = change["do"]
        rid = str(change.get("id") or "")
        if action == "create":
            new_id = created_ids[post_i] if post_i < len(created_ids) else ""
            post_i += 1
            rec = after_by_id.get(new_id) or {}
            if not rec:
                rec = change.get("record") or {}
            row = {"do": "create", "id": new_id, "type": rec.get("type", ""), "name": rec.get("name", "")}
        elif action == "update":
            rec = after_by_id.get(rid) or before_records.get(rid) or {}
            row = {"do": "update", "id": rid, "type": rec.get("type", ""), "name": rec.get("name", "")}
        else:
            rec = before_records.get(rid) or {}
            row = {"do": "delete", "id": rid, "type": rec.get("type", ""), "name": rec.get("name", "")}
        rows.append(row)
    return rows


def _cf_apply_change(zone_arg, changes, undo_of=None):
    key, zone_obj, can_edit = _cf_resolve_zone(zone_arg)
    if key.get("error") or not key.get("token"):
        raise _CFError("key_refused", "No saved Cloudflare key can be used for that zone.")
    token = key["token"]
    zid = str(zone_obj.get("id") or "")
    zname = str(zone_obj.get("name") or "").lower().rstrip(".")
    if not CF_ID_RE.match(zid):
        raise _CFError("not_found", "Cloudflare did not give a valid zone id.")
    raw_records = _cf_records_for_token(token, zid)
    raw_by_id = {str(r.get("id") or ""): r for r in raw_records if isinstance(r, dict)}
    old_ids = set(raw_by_id)
    normalized, before_records, body, post_records = _cf_prepare_changes(changes, zname, raw_records)
    now = int(time.time())
    entry = {
        "id": "ch-" + os.urandom(6).hex(),
        "at": now,
        "zone": zid,
        "zone_name": zname,
        "status": "pending",
        "changes": normalized,
        "before_records": before_records,
        "undo_of": undo_of or "",
        "undone": False,
    }
    history = _cf_load_history()
    history.insert(0, entry)
    history = history[:200]
    _cf_save_history(history)  # saving fails: nothing is sent
    try:
        batch_result = _cf_call(token, "POST", "/zones/%s/dns_records/batch" % zid, body)
    except _CFError as e:
        if e.code == "key_refused":
            e = _CFError(e.code, "This Cloudflare key may not change %s. It needs DNS: Edit for it." % zname)
        if e.code in ("unreachable", "reply_cut"):
            entry["status"] = "unknown"
            entry["error"] = e.code
            entry["message"] = e.message
            with contextlib.suppress(_CFError):
                _cf_save_history(history)
            raise _CFError(
                e.code,
                e.message + " The change may have been made; check the records.",
                e.extra,
            ) from None
        history = [row for row in history if row.get("id") != entry["id"]]
        with contextlib.suppress(_CFError):
            _cf_save_history(history)
        raise e from None
    try:
        after_raw = _cf_records_for_token(token, zid)
    except _CFError as e:
        entry["status"] = "unknown"
        entry["error"] = e.code
        entry["message"] = e.message
        with contextlib.suppress(_CFError):
            _cf_save_history(history)
        raise _CFError(
            "outcome_unknown",
            "Cloudflare accepted the change but its new records could not be read: %s" % e.message,
        ) from None
    after_by_id = {
        str(r.get("id") or ""): _cf_public_record(r, zname)
        for r in after_raw
        if isinstance(r, dict) and r.get("id")
    }
    created_ids = _cf_extract_posted_ids(batch_result, after_by_id, old_ids)
    if len(created_ids) < len(post_records):
        leftovers = [rid for rid in after_by_id if rid not in old_ids and rid not in created_ids]
        created_ids.extend(leftovers)
    applied = []
    post_i = 0
    result_records = []
    for change in normalized:
        action = change["do"]
        if action == "create":
            new_id = created_ids[post_i] if post_i < len(created_ids) else ""
            post_i += 1
            after = after_by_id.get(new_id) or {}
            applied.append({"do": "create", "id": new_id, "record": _cf_core_fields(after)})
            if after:
                result_records.append(after)
        elif action == "update":
            rid = change["id"]
            before = _cf_core_fields(_cf_full_record(before_records[rid]))
            after = after_by_id.get(rid) or {}
            applied.append({"do": "update", "id": rid, "before": before, "after": _cf_core_fields(after)})
            if after:
                result_records.append(after)
        else:
            rid = change["id"]
            before = _cf_core_fields(_cf_full_record(before_records[rid]))
            applied.append({"do": "delete", "id": rid, "before": before})
    entry["status"] = "ok"
    entry["applied"] = applied
    if undo_of:
        for row in history:
            if row.get("id") == undo_of:
                row["undone"] = True
                row["undo_id"] = entry["id"]
                row["undone_at"] = int(time.time())
    try:
        _cf_save_history(history)
    except _CFError as e:
        logging.getLogger("opsdesk.helper").warning(
            "Cloudflare history not saved after a change: %s", e.message
        )
    zone_brief = _cf_zone_brief(zone_obj, can_edit, key.get("id", ""))
    return {
        "ok": True,
        "id": entry["id"],
        "zone": zone_brief,
        "status": "ok",
        "records": result_records,
        "changes": _cf_change_summary(normalized, before_records, after_by_id, created_ids),
    }


def _cf_opts(args, allowed, positional=None):
    opts = {}
    for arg in args:
        if "=" not in arg:
            if positional and positional not in opts:
                opts[positional] = arg
                continue
            raise _CFError("invalid_input", "Bad argument %r." % str(arg)[:60])
        key, value = arg.split("=", 1)
        if key not in allowed or key in opts:
            raise _CFError("invalid_input", "Bad argument %r." % str(arg)[:60])
        opts[key] = value
    return opts


def _cf_validate_label(label):
    text = str(label or "").strip()
    if not text or len(text) > 80 or _cf_has_control(text):
        raise _CFError("invalid_input", "Give the key a short label without control characters.")
    return text


def cmd_cf_keys(args):
    _cf_opts(args, ())
    rows = [_cf_public_key(row) for row in _cf_account_keys() + _cf_certificate_keys()]
    print(json.dumps({"ok": True, "keys": rows}))


def cmd_cf_key_add(args):
    opts = _cf_opts(args, ("label",))
    label = _cf_validate_label(opts.get("label"))
    token = stdin_read(257).decode("ascii", "replace").strip()
    if not token or not CF_TOKEN_RE.match(token):
        raise _CFError("invalid_input", "That does not look like a Cloudflare API key.")
    entries = _cf_load_index(strict=True)
    existing = {row.get("token") for row in _cf_account_keys() + _cf_certificate_keys() if row.get("token")}
    if token in existing:
        raise _CFError("invalid_input", "That Cloudflare key is already saved.")
    zones = _cf_zones_for_token(token)
    if not zones:
        raise _CFError("invalid_input", "That key cannot reach any Cloudflare zone, so it was not saved.")
    import secrets

    existing_ids = {entry["id"] for entry in entries}
    kid = "k-" + secrets.token_hex(4)
    while kid in existing_ids:
        kid = "k-" + secrets.token_hex(4)
    now = int(time.time())
    _cf_write_key_file(kid, token)
    row = {"id": kid, "label": label, "added": now, "checked": now, "status": "ok"}
    entries.append(row)
    try:
        _cf_save_index(entries)
    except _CFError:
        with contextlib.suppress(OSError):
            os.unlink(_cf_key_path(kid))
        raise
    print(json.dumps({"ok": True, "key": _cf_public_key({**row, "readonly": False, "kind": "account"})}))


def cmd_cf_key_rename(args):
    opts = _cf_opts(args, ("id", "label"))
    kid = str(opts.get("id") or "")
    label = _cf_validate_label(opts.get("label"))
    if kid.startswith("cert:"):
        raise _CFError("invalid_input", "Certificate keys are read-only and cannot be changed here.")
    if not CF_KEY_ID_RE.match(kid):
        raise _CFError("invalid_input", "That is not an account key id.")
    entries = _cf_load_index(strict=True)
    found = None
    for entry in entries:
        if entry["id"] == kid:
            entry["label"] = label
            found = entry
            break
    if found is None:
        raise _CFError("not_found", "That Cloudflare key is not there.")
    _cf_save_index(entries)
    print(json.dumps({"ok": True, "key": _cf_public_key({**found, "readonly": False, "kind": "account"})}))


def cmd_cf_key_remove(args):
    opts = _cf_opts(args, ("id",))
    kid = str(opts.get("id") or "")
    if kid.startswith("cert:"):
        raise _CFError("invalid_input", "Certificate keys are read-only and cannot be removed here.")
    if not CF_KEY_ID_RE.match(kid):
        raise _CFError("invalid_input", "That is not an account key id.")
    entries = _cf_load_index(strict=True)
    left = [entry for entry in entries if entry["id"] != kid]
    if len(left) == len(entries):
        raise _CFError("not_found", "That Cloudflare key is not there.")
    _cf_save_index(left)
    with contextlib.suppress(OSError):
        os.unlink(_cf_key_path(kid))
    print(json.dumps({"ok": True, "id": kid, "removed": True}))


def cmd_cf_zones(args):
    _cf_opts(args, ())
    zones, problems = _cf_all_zones()
    print(json.dumps({"ok": True, "zones": zones, "problems": problems}))


def cmd_cf_records(args):
    opts = _cf_opts(args, ("zone",), "zone")
    zone_arg = opts.get("zone")
    key, zone_obj, can_edit = _cf_resolve_zone(zone_arg)
    zid = str(zone_obj.get("id") or "")
    zname = str(zone_obj.get("name") or "").lower().rstrip(".")
    records = [_cf_public_record(rec, zname) for rec in _cf_records_for_token(key["token"], zid)]
    print(
        json.dumps(
            {
                "ok": True,
                "zone": _cf_zone_brief(zone_obj, can_edit, key.get("id", "")),
                "records": records,
            }
        )
    )


def _cf_change_input(args):
    opts = {}
    positional = None
    for arg in args:
        if "=" not in arg:
            if positional is None:
                positional = arg
                continue
            raise _CFError("invalid_input", "Bad argument %r." % str(arg)[:60])
        key, value = arg.split("=", 1)
        if key not in ("zone", "changes") or key in opts:
            raise _CFError("invalid_input", "Bad argument %r." % str(arg)[:60])
        opts[key] = value
    if positional is not None:
        if "zone" in opts:
            raise _CFError("invalid_input", "Give the zone once.")
        opts["zone"] = positional
    raw = stdin_read(1024 * 1024).decode("utf-8", "replace").strip()
    payload = None
    if raw:
        try:
            payload = json.loads(raw)
        except ValueError:
            raise _CFError("invalid_input", "The changes must be valid JSON.") from None
    changes = None
    if isinstance(payload, list):
        changes = payload
    elif isinstance(payload, dict):
        unknown = sorted(set(payload) - {"zone", "changes"})
        if unknown:
            raise _CFError("invalid_input", "Unknown field(s): %s" % ", ".join(unknown))
        if "zone" in payload:
            if "zone" in opts:
                raise _CFError("invalid_input", "Give the zone once.")
            opts["zone"] = str(payload["zone"])
        if "changes" in payload:
            changes = payload["changes"]
    elif payload is not None:
        raise _CFError("invalid_input", "The changes must be a list or an object.")
    if "changes" in opts:
        if changes is not None:
            raise _CFError("invalid_input", "Give the changes once.")
        try:
            changes = json.loads(opts["changes"])
        except ValueError:
            raise _CFError("invalid_input", "The changes must be valid JSON.") from None
    if changes is None:
        raise _CFError("invalid_input", "Give from 1 to 100 changes.")
    if not opts.get("zone"):
        raise _CFError("invalid_input", "Choose a Cloudflare zone.")
    return opts["zone"], changes


def cmd_cf_change(args):
    zone_arg, changes = _cf_change_input(args)
    result = _cf_apply_change(zone_arg, changes)
    print(json.dumps(result))


def _cf_history_changes(entry):
    """Plain rows with the type and name of every changed record, also for old history entries."""
    applied = entry.get("applied") or []
    rows = []
    for item in applied:
        if not isinstance(item, dict):
            continue
        do = item.get("do")
        if do == "update":
            rec = item.get("after") or item.get("before") or {}
        elif do == "delete":
            rec = item.get("before") or {}
        else:
            rec = item.get("record") or item.get("after") or {}
        rec = rec if isinstance(rec, dict) else {}
        rows.append(
            {
                "do": str(do or ""),
                "id": str(item.get("id") or ""),
                "type": str(rec.get("type") or ""),
                "name": str(rec.get("name") or ""),
            }
        )
    if rows:
        return rows
    out = []
    for change in entry.get("changes") or []:
        if not isinstance(change, dict):
            continue
        rec = change.get("record") if isinstance(change.get("record"), dict) else {}
        out.append(
            {
                "do": str(change.get("do") or ""),
                "id": str(change.get("id") or ""),
                "type": str(rec.get("type") or ""),
                "name": str(rec.get("name") or ""),
            }
        )
    return out


def cmd_cf_history(args):
    opts = _cf_opts(args, ("zone",), "zone")
    key, zone_obj, can_edit = _cf_resolve_zone(opts.get("zone"))
    zid = str(zone_obj.get("id") or "")
    rows = []
    for entry in _cf_load_history():
        if entry.get("zone") != zid:
            continue
        rows.append(
            {
                "id": entry.get("id", ""),
                "at": int(entry.get("at") or 0),
                "zone": zid,
                "zone_name": entry.get("zone_name", ""),
                "status": entry.get("status", ""),
                "undone": bool(entry.get("undone")),
                "undo_of": entry.get("undo_of", ""),
                "changes": _cf_history_changes(entry),
            }
        )
        if len(rows) >= 20:
            break
    print(
        json.dumps(
            {
                "ok": True,
                "zone": _cf_zone_brief(zone_obj, can_edit, key.get("id", "")),
                "history": rows,
            }
        )
    )


def cmd_cf_undo(args):
    opts = _cf_opts(args, ("zone", "change"))
    zone_arg = opts.get("zone")
    change_id = str(opts.get("change") or "")
    if not change_id:
        raise _CFError("invalid_input", "Choose a change to undo.")
    key, zone_obj, can_edit = _cf_resolve_zone(zone_arg)
    zid = str(zone_obj.get("id") or "")
    history = _cf_load_history()
    entry = next((row for row in history if row.get("id") == change_id), None)
    if entry is None:
        raise _CFError("not_found", "That change is not in the history.")
    if entry.get("zone") != zid:
        raise _CFError("invalid_input", "That change belongs to another zone.")
    if entry.get("status") != "ok":
        raise _CFError(
            "invalid_input", "That change cannot be undone (its outcome is %s)." % entry.get("status")
        )
    if entry.get("undone"):
        raise _CFError("invalid_input", "That change has already been undone.")
    applied = entry.get("applied") or []
    if not applied:
        raise _CFError("invalid_input", "That change has nothing to undo.")
    reverse = []
    for item in applied:
        action = item.get("do")
        if action == "create":
            rid = str(item.get("id") or "")
            after = item.get("record") or {}
            if not rid or not after:
                raise _CFError("invalid_input", "The created record is no longer known.")
            reverse.append({"do": "delete", "id": rid, "before": after})
        elif action == "update":
            rid = str(item.get("id") or "")
            before = item.get("before") or {}
            after = item.get("after") or {}
            if not rid or not before or not after:
                raise _CFError("invalid_input", "That update cannot be reversed.")
            record = {field: before[field] for field in CF_RECORD_FIELDS if field in before}
            reverse.append({"do": "update", "id": rid, "before": after, "record": record})
        elif action == "delete":
            before = item.get("before") or {}
            if not before:
                raise _CFError("invalid_input", "The deleted record is no longer known.")
            record = {field: before[field] for field in CF_RECORD_FIELDS if field in before}
            reverse.append({"do": "create", "record": record})
        else:
            raise _CFError("invalid_input", "That change cannot be reversed.")
    result = _cf_apply_change(zone_arg, reverse, undo_of=change_id)
    print(json.dumps(result))


def cmd_cf_export(args):
    opts = _cf_opts(args, ("zone",), "zone")
    key, zone_obj, can_edit = _cf_resolve_zone(opts.get("zone"))
    zid = str(zone_obj.get("id") or "")
    text = _cf_call(key["token"], "GET", "/zones/%s/dns_records/export" % zid, text=True)
    if not isinstance(text, str):
        text = str(text or "")
    print(
        json.dumps(
            {
                "ok": True,
                "zone": _cf_zone_brief(zone_obj, can_edit, key.get("id", "")),
                "text": text,
            }
        )
    )


def _cf_command(fn):
    def wrapped(args):
        try:
            fn(args)
        except _CFError as e:
            print(json.dumps(e.reply()))

    wrapped.__name__ = fn.__name__
    return wrapped


cmd_cf_keys = _cf_command(cmd_cf_keys)
cmd_cf_key_add = _cf_command(cmd_cf_key_add)
cmd_cf_key_rename = _cf_command(cmd_cf_key_rename)
cmd_cf_key_remove = _cf_command(cmd_cf_key_remove)
cmd_cf_zones = _cf_command(cmd_cf_zones)
cmd_cf_records = _cf_command(cmd_cf_records)
cmd_cf_change = _cf_command(cmd_cf_change)
cmd_cf_history = _cf_command(cmd_cf_history)
cmd_cf_undo = _cf_command(cmd_cf_undo)
cmd_cf_export = _cf_command(cmd_cf_export)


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
    for path, name, purpose in (
        (AI_CONF_FILE, "api_key", "ai.api_key"),
        (CLOUDFLARE_TOKEN_FILE, "CLOUDFLARE_DNS_API_TOKEN", "cloudflare.token"),
    ):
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


def _ai_read_conf():
    """The AI assistant settings file (root-owned 0600), or empty when not set up yet."""
    try:
        st = os.stat(AI_CONF_FILE)
    except FileNotFoundError:
        return {}
    if st.st_uid != ROOT_OWNER[0] or (st.st_mode & 0o077):
        die("AI settings file %s must be root-owned and mode 0600" % AI_CONF_FILE)
    return read_kv(AI_CONF_FILE)


def _ai_public(conf):
    provider = conf.get("provider") or "anthropic"
    if provider not in AI_PROVIDERS:
        provider = "anthropic"
    key = _unseal(conf.get("api_key") or "", "ai.api_key")
    try:
        budget = int(conf.get("token_budget") or 400000)
    except ValueError:
        budget = 400000
    audit_model = conf.get("audit_model") or (AI_DEFAULT_MODEL if provider == "anthropic" else "")
    nightly_model = conf.get("nightly_model") or audit_model
    return {
        "provider": provider,
        "base_url": conf.get("base_url") or "",
        "audit_model": audit_model,
        "nightly_model": nightly_model,
        "nightly": (conf.get("nightly") or "off") == "on",
        "token_budget": budget,
        "key_set": bool(key),
        "key_last4": key[-4:] if len(key) > 4 else "",
    }


def cmd_ai_settings_get(_):
    """Settings for the settings page: never includes the key, only whether one is saved and its last 4."""
    print(json.dumps(_ai_public(_ai_read_conf())))


def cmd_ai_api_key(_):
    """The saved key for the server-side provider adapter only (never sent to the browser or logged)."""
    conf = _ai_read_conf()
    key = _unseal(conf.get("api_key") or "", "ai.api_key")
    if not key:
        die("AI API key not saved")
    print(json.dumps({"key": key}))


def _ai_clean_key(raw):
    key = raw.strip()
    if not key:
        return ""
    if len(key) > 512 or any(c.isspace() or not c.isprintable() for c in key):
        die("that does not look like an API key (no spaces or control characters)")
    return key


def cmd_ai_settings_save(args):
    """Update ai.conf. Non-secret values as arguments; the API key comes on stdin
    (an empty stdin keeps the saved key; clear_key=1 removes it)."""
    opts = {}
    allowed = {"provider", "base_url", "audit_model", "nightly_model", "nightly", "token_budget", "clear_key"}
    for a in args:
        k, sep, v = a.partition("=")
        if not sep or k not in allowed or k in opts:
            die("bad argument %r" % a[:40])
        opts[k] = v
    conf = _ai_read_conf()
    if "clear_key" in opts and opts["clear_key"] not in ("0", "1"):
        die("bad clear_key value")
    if "provider" in opts:
        if opts["provider"] not in AI_PROVIDERS:
            die("unknown AI provider %r" % opts["provider"][:30])
        conf["provider"] = opts["provider"]
    provider = conf.get("provider") or "anthropic"
    if "base_url" in opts:
        url = opts["base_url"].strip().rstrip("/")
        if url and (not AI_URL_RE.match(url) or ".." in url):
            die("base URL must be an http(s) address")
        conf["base_url"] = url
    for key in ("audit_model", "nightly_model"):
        if key in opts:
            model = opts[key].strip()
            if model and not AI_MODEL_RE.match(model):
                die("model names may only use letters, digits, '.', '_', '-', ':' and '/'")
            conf[key] = model
    if "nightly" in opts:
        if opts["nightly"] not in ("on", "off"):
            die("nightly must be on or off")
        conf["nightly"] = opts["nightly"]
    if "token_budget" in opts:
        raw = opts["token_budget"].strip()
        if not raw.isdigit():
            die("token budget must be a whole number")
        budget = int(raw)
        if not 1 <= budget <= 100_000_000:
            die("token budget out of range")
        conf["token_budget"] = str(budget)
    key = _ai_clean_key(stdin_read(513).decode("utf-8", "replace"))
    if opts.get("clear_key") == "1":
        conf.pop("api_key", None)
    elif key:
        conf["api_key"] = key
    conf.setdefault("provider", provider)
    if not conf.get("audit_model") and provider == "anthropic":
        conf["audit_model"] = AI_DEFAULT_MODEL
    if not conf.get("nightly_model"):
        conf["nightly_model"] = conf.get("audit_model") or ""
    lines = [
        "# OpsDesk VPN AI assistant settings (root-only; the key never leaves the server).",
        "provider=%s" % conf.get("provider", "anthropic"),
        "base_url=%s" % conf.get("base_url", ""),
        "audit_model=%s" % conf.get("audit_model", ""),
        "nightly_model=%s" % conf.get("nightly_model", ""),
        "nightly=%s" % conf.get("nightly", "off"),
        "token_budget=%s" % conf.get("token_budget", "400000"),
    ]
    if conf.get("api_key"):
        lines.append("api_key=%s" % _seal(conf["api_key"], "ai.api_key"))
    _write_root_file(AI_CONF_FILE, "\n".join(lines) + "\n")
    print(json.dumps({"ok": True, **_ai_public(conf)}))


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


def _issue_certificate(zone, token="", dest=None):
    """Ask Let's Encrypt for *.zone and zone, and install it. True when the certificate changed.
    A domain of a site online brings its own token and place."""
    # checks the file first; the key never goes on a command line
    token = token or _read_cloudflare_token(zone)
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
    changed = _install_cert_files(src + ".crt", src + ".key", *(dest or _cert_paths(zone)))
    _write_cert_meta(True, "ok" if changed else "ok (not due; certificate unchanged)", zone)
    return changed


# ---------------------------------------------------------------- sites online (Caddy)
def _online_saved():
    """What was last applied, or nothing online. A damaged file counts as off: never open by accident."""
    try:
        with open(os.path.join(online.SAVED, "sites.json")) as f:
            got = json.load(f)
        if (
            isinstance(got, dict)
            and isinstance(got.get("enabled"), bool)
            and isinstance(got.get("sites"), list)
        ):
            return got
    except OSError, ValueError:
        pass
    return {"enabled": False, "sites": []}


def _online_hosts():
    saved = _online_saved()
    return sorted(str(s["host"]) for s in saved["sites"]) if saved["enabled"] else []


def _online_cert_paths(zone):
    """The certificate for sites in this domain: an internal domain's own, or one kept for sites online."""
    if zone in all_zones():
        return _cert_paths(zone)
    base = os.path.join(online.SAVED, "certs", zone)
    return base + ".crt", base + ".key"


def _online_zones():
    """Domains with a certificate that browsers accept and that is not out of date."""
    zones = set(all_zones())
    with contextlib.suppress(OSError):
        zones |= {n[:-4] for n in os.listdir(os.path.join(online.SAVED, "certs")) if n.endswith(".crt")}
    good = []
    for zone in sorted(zones):
        info = _read_cert_info(_online_cert_paths(zone)[0])
        if (
            info.get("present")
            and info.get("subject") != info.get("issuer")
            and (info.get("not_after_epoch") or 0) > time.time()
            and os.path.isfile(_online_cert_paths(zone)[1])
        ):
            good.append(zone)
    return good


def _online_own_addresses():
    out = set(re.findall(r" inet ([0-9.]+)", (run([IP, "-4", "-o", "addr", "show"]).stdout or "")))
    for env in ("OPSDESK_HOST_IP", "OPSDESK_WEB_IP"):
        value = os.environ.get(env, "").strip()
        if value:
            out.add(value.split("/")[0])
    try:
        r = run([IP, "-4", "route", "show", "default"])
        out |= set(re.findall(r"via ([0-9.]+)", r.stdout or ""))
    except OSError, subprocess.SubprocessError:
        pass
    # the container's own address(es) already come from "ip addr"; the gateway above covers bridge mode
    return out


def _online_owner():
    import pwd

    pw = pwd.getpwnam("opsdesk-online")
    return pw.pw_uid, pw.pw_gid


def _online_write(wanted, wait=10):
    """Write what Caddy reads (configuration and certificates) into /run, and make it take effect.
    A site without a usable certificate is left out, so that the others work; returns their names."""
    if not wanted["enabled"]:
        with contextlib.suppress(OSError):
            os.unlink(online.CADDYFILE)
        _online_caddy("stop", "--address", online.ADMIN)
        shutil.rmtree(os.path.join(online.RUN, "certs"), ignore_errors=True)
        return []
    zones = _online_zones()
    left_out = [str(s["host"]) for s in wanted["sites"] if not online.zone_for(s["host"], zones)]
    sites = [s for s in wanted["sites"] if s["host"] not in left_out]
    if left_out:
        logging.getLogger("opsdesk.helper").warning(
            "sites online: no certificate, so left out: %s", ", ".join(left_out)[:600]
        )
    uid, gid = _online_owner()
    for folder in (online.RUN, online.RUN + "/certs", online.RUN + "/home", os.path.dirname(online.LOG)):
        os.makedirs(folder, mode=0o700, exist_ok=True)
        os.chown(folder, uid, gid)
    for zone in {online.zone_for(s["host"], zones) for s in sites}:
        for src, ext in zip(_online_cert_paths(zone), (".crt", ".key"), strict=True):
            with open(src) as f:
                text = f.read()
            dst = os.path.join(online.RUN, "certs", zone + ext)
            atomic_write_new(dst, text, 0o600)
            os.chown(dst, uid, gid)
    new = online.CADDYFILE + ".new"
    atomic_write_new(new, online.render(sites, zones), 0o600)
    os.chown(new, uid, gid)
    r = _online_caddy("validate", "--config", new, "--adapter", "caddyfile")
    if r.returncode != 0:
        os.unlink(new)
        raise online.OnlineError("refused", "Caddy refused the settings: " + _online_why(r))
    running = _online_running()
    os.replace(new, online.CADDYFILE)
    if running:  # docker/online.sh starts it when it is not running
        r = _online_caddy(
            "reload",
            "--config",
            online.CADDYFILE,
            "--adapter",
            "caddyfile",
            "--address",
            online.ADMIN,
            "--force",
        )
        if r.returncode != 0:
            raise online.OnlineError("refused", "Caddy did not take the settings: " + _online_why(r))
        return left_out
    until = time.monotonic() + wait
    while time.monotonic() < until:
        if _online_running():
            return left_out
        time.sleep(0.25)
    if not wait:
        return left_out
    raise online.OnlineError("not_running", "The public web server did not start; see the container's log.")


def _online_why(r):
    return (r.stderr or r.stdout or "").strip().splitlines()[-1:][0][-300:] if (r.stderr or r.stdout) else "?"


def _online_caddy(*args):
    """Run a caddy command as Caddy's own user, never as root."""
    caddy = os.path.join(os.path.dirname(LEGO), "caddy")
    drop = [
        "setpriv",
        "--reuid=opsdesk-online",
        "--regid=opsdesk-online",
        "--clear-groups",
        "--inh-caps=-all",
    ]
    drop += ["--bounding-set=-all", "--no-new-privs"]
    home = online.RUN + "/home"
    env = {"PATH": "/usr/bin:/bin", "HOME": home, "XDG_DATA_HOME": home, "XDG_CONFIG_HOME": home}
    return subprocess.run(
        [*drop, caddy, *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, timeout=40
    )


def _online_running():
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(1)
        try:
            s.connect(online.ADMIN.removeprefix("unix/"))
            return True
        except OSError:
            return False


def _online_command(fn):
    def wrapped(args):
        try:
            out = {"ok": True, **fn(args)}
        except (online.OnlineError, _CFError) as e:
            out = e.reply()
        except (OSError, KeyError, subprocess.TimeoutExpired) as e:
            logging.getLogger("opsdesk.helper").warning("sites online: %s: %s", type(e).__name__, e)
            failed = online.OnlineError(
                "failed", "The public web server could not be set up: %s" % str(e)[:200]
            )
            out = failed.reply()
        print(json.dumps(out))
        if _call_io.get() is None and (out.get("ok") is False or out.get("failed")):
            raise SystemExit(1)

    return wrapped


def _online_save(wanted):
    os.makedirs(online.SAVED, mode=0o700, exist_ok=True)
    atomic_write_new(os.path.join(online.SAVED, "sites.json"), json.dumps(wanted, indent=1), 0o600)


@_online_command
def cmd_online_apply(_args):
    """JSON on stdin {"enabled", "sites"}: open exactly these sites, or none. What does not work is
    taken back, so the sites that were online stay online."""
    raw = stdin_read(256 * 1024).decode("utf-8", "replace")
    web_port = int(os.environ.get("OPSDESK_VPN_PORT", "8090"))
    wanted = online.parse(raw, _online_own_addresses(), web_port)
    before = _online_saved()
    try:
        left_out = _online_write(wanted)
        _online_save(wanted)
    except online.OnlineError, OSError, subprocess.TimeoutExpired:
        with contextlib.suppress(online.OnlineError, OSError, subprocess.TimeoutExpired):
            _online_write(before)
        raise
    if DNS_PROCESS and _dns_unit_active():
        try:
            dns_apply()  # the names open from the VPN too; the sites are online either way
        except SystemExit as e:
            logging.getLogger("opsdesk.helper").warning("internal names of sites online: %s", e)
    return {"running": wanted["enabled"], "left_out": left_out}


@_online_command
def cmd_online_start(_args):
    """When the container starts: public access is as it was left. Only writes the files; docker/online.sh
    starts Caddy when they are there."""
    saved = _online_saved()
    if not saved["enabled"]:
        return {"running": False}
    own, web_port = _online_own_addresses(), int(os.environ.get("OPSDESK_VPN_PORT", "8090"))
    wanted = online.parse(json.dumps(saved), own, web_port)
    return {"running": True, "left_out": _online_write(wanted, wait=0)}


@_online_command
def cmd_online_status(_args):
    saved, problems = _online_saved(), []
    running = _online_running()
    if saved["enabled"] and not running:
        problems.append("The public web server is not running. OpsDesk keeps trying to start it.")
    if published_port():
        problems.append("Docker must pass on TCP port %d: add it under ports in compose.yaml." % online.PORT)
    hosts = {str(s["host"]) for s in saved["sites"]}
    seen = online.visitors(online.LOG, time.time(), hosts)
    zones, host = _online_zones(), SERVER.get("HOST", "")
    return {
        "running": running,
        "problems": problems,
        "port": online.PORT,
        "public_host": host,
        "zones": zones,
        **seen,
    }


def _online_issue(zone):
    """Get or renew the certificate for a domain that is not an internal one. True when it changed."""
    key, zone_obj, _can_edit = _cf_resolve_zone(zone)
    if str(zone_obj.get("name") or "").lower() != zone:
        raise _CFError("not_found", "%s is not a domain in your Cloudflare account." % zone)
    dest = _online_cert_paths(zone)
    os.makedirs(os.path.dirname(dest[0]), mode=0o700, exist_ok=True)
    try:
        return _issue_certificate(zone, key["token"], dest)
    except DieExit as e:
        raise online.OnlineError("certificate_failed", str(e.msg)[:400]) from None


@_online_command
def cmd_online_cert(args):
    zone = str(_cf_opts(args, ("zone",)).get("zone") or "").lower()
    if not zone or not ZONE_RE.match(zone):
        raise _CFError("invalid_input", "Choose a domain.")
    if zone in _online_zones():
        return {"changed": False}
    if zone in all_zones():
        raise online.OnlineError(
            "no_certificate", "Get the certificate for %s on the Domains page first." % zone
        )
    return {"changed": _online_issue(zone)}


@_online_command
def cmd_online_renew(_args):
    """Twice a day (docker/jobs.sh): renew the domains of sites online that are due, and serve what is new."""
    saved = _online_saved()
    own, failed = set(all_zones()), []
    for zone in sorted({str(s["host"]).partition(".")[2] for s in saved["sites"]} - own):
        try:
            _online_issue(zone)
        except (_CFError, online.OnlineError) as e:
            failed.append("%s: %s" % (zone, e.message))
    left_out = _online_write(saved) if saved["enabled"] else []
    if failed:
        err_write("sites online: " + "; ".join(failed)[:900] + "\n")
    return {"failed": failed, "left_out": left_out}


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
    "dump": cmd_dump,
    "snapshot": cmd_snapshot,
    "add": cmd_add,
    "on": cmd_on,
    "off": cmd_off,
    "remove": cmd_remove,
    "conf": cmd_conf,
    "status": cmd_status,
    "restart": cmd_restart,
    "backup-create": cmd_backup_create,
    "backup-full": cmd_backup_full,
    "backup-full-clear": cmd_backup_full_clear,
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
    "link-prepare": cmd_link_prepare,
    "link-set": cmd_link_set,
    "exit-set": cmd_exit_set,
    "provider-set": cmd_provider_set,
    "provider-remove": cmd_provider_remove,
    "domains-status": cmd_domains_status,
    "domain-add": cmd_domain_add,
    "domain-set": cmd_domain_set,
    "domain-key": cmd_domain_key,
    "domain-remove": cmd_domain_remove,
    "cf-keys": cmd_cf_keys,
    "cf-key-add": cmd_cf_key_add,
    "cf-key-rename": cmd_cf_key_rename,
    "cf-key-remove": cmd_cf_key_remove,
    "cf-zones": cmd_cf_zones,
    "cf-records": cmd_cf_records,
    "cf-change": cmd_cf_change,
    "cf-history": cmd_cf_history,
    "cf-undo": cmd_cf_undo,
    "cf-export": cmd_cf_export,
    "cert-files": cmd_cert_files,
    "cert-status": cmd_cert_status,
    "cert-renew": cmd_cert_renew,
    "online-start": cmd_online_start,
    "online-apply": cmd_online_apply,
    "online-status": cmd_online_status,
    "online-cert": cmd_online_cert,
    "online-renew": cmd_online_renew,
    "cert-settings-save": cmd_cert_settings_save,
    "cert-token-test": cmd_cert_token_test,
    "ai-settings-get": cmd_ai_settings_get,
    "ai-settings-save": cmd_ai_settings_save,
    "ai-api-key": cmd_ai_api_key,
    "posture": cmd_posture,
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
    "backup-full",
    "backup-full-clear",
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
    "link-prepare",
    "link-set",
    "exit-set",
    "provider-set",
    "provider-remove",
    "domain-add",
    "domain-set",
    "domain-key",
    "domain-remove",
    "cf-key-add",
    "cf-key-rename",
    "cf-key-remove",
    "cf-change",
    "cf-undo",
    "cert-renew",
    "online-start",
    "online-apply",
    "online-cert",
    "online-renew",
    "cert-settings-save",
    "ai-settings-save",
}


# ---------------------------------------------------------------- service checks
# Small reachability/status checks for services on the VPN or LAN ("Services" page).
# Targets outside the VPN subnet and the LAN are refused unless the check is marked
# external. The helper resolves the target itself, checks every resolved address, and
# connects to that address (never through a shell).
SERVICE_HOST_RE = re.compile(
    r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$"
)
SERVICE_TIMEOUT_SECS = 5.0


def service_ip_literal(host):
    """The IP address object when `host` is an IP literal, else None."""
    try:
        return ipaddress.ip_address(str(host))
    except ValueError:
        return None


def service_valid_host(text):
    host = (text or "").strip().rstrip(".").lower()
    if not host or len(host) > 253:
        die("bad target %r (want an IP address or host name)" % str(text)[:80])
    if service_ip_literal(host) is not None:
        return host
    if ".." in host or not SERVICE_HOST_RE.match(host):
        die("bad target %r (want an IP address or host name)" % str(text)[:80])
    return host


def service_outside(addresses):
    """Whether any of these addresses is out on the internet."""
    return any(ipaddress.ip_address(str(a).split("%", 1)[0]).is_global for a in addresses)


SERVICE_FIELDS = {
    "type": "", "host": "", "port": 0, "path": "/", "expect": 0, "text": "", "insecure": False,
    "record": "A", "server": "", "answer": "",
}  # fmt: skip


def parse_service_check(raw):
    """One check, from JSON: {type: tcp|http|https|ping|dns, host, ...}. Dies on anything odd."""
    try:
        got = json.loads(raw or "{}")
    except ValueError:
        got = None
    if not isinstance(got, dict) or set(got) - set(SERVICE_FIELDS):
        die("bad service check")
    c = {**SERVICE_FIELDS, **got}
    if any(not isinstance(c[k], type(v)) for k, v in SERVICE_FIELDS.items()):
        die("bad service check")
    if c["type"] not in ("tcp", "http", "https", "ping", "dns"):
        die("bad check type %r" % c["type"][:20])
    c["host"] = service_valid_host(c["host"])
    if c["type"] in ("tcp", "http", "https") and not 1 <= c["port"] <= 65535:
        die("bad port %r (want 1-65535)" % c["port"])
    if c["expect"] and not 100 <= c["expect"] <= 599:
        die("expected status must be 100-599")
    if not re.fullmatch(r"/[!-~]{0,500}", c["path"]):
        die("bad path in the address")
    if len(c["text"]) > 200 or len(c["answer"]) > 200:
        die("the text to look for is too long")
    if c["record"] not in DNS_TYPES:
        die("bad DNS record type %r" % c["record"][:20])
    if c["server"] and service_ip_literal(c["server"]) is None:
        die("the DNS server must be an IP address")
    return c


def service_resolve(host, port):
    """getaddrinfo tuples for host, stream sockets only. Raises OSError/UnicodeError.
    Our own DNS is asked first: it is what devices on the VPN use, and it knows the internal names."""
    if service_ip_literal(host) is None and _dns_unit_active():
        own = dns_query(dns_vpn_ip() or "127.0.0.1", host, timeout=DNS_SELF_TIMEOUT).get("answers") or []
        if own:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port)) for a in own]
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


def _service_connect(infos, deadline):
    """Try each resolved address until one connects. Returns (sock, error_text)."""
    last = ""
    for family, socktype, proto, _canon, sockaddr in infos:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            last = last or "timed out"
            break
        sock = socket.socket(family, socktype, proto)
        sock.settimeout(remaining)
        try:
            sock.connect(sockaddr)
            return sock, ""
        except OSError as e:
            last = e.strerror or str(e) or type(e).__name__
            sock.close()
    return None, (last or "connection failed").lower()


def _icmp_sum(data):
    data += b"\0" * (len(data) % 2)
    n = sum(int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data), 2))
    while n >> 16:
        n = (n & 0xFFFF) + (n >> 16)
    return (~n & 0xFFFF).to_bytes(2, "big")


def service_ping(address, timeout=SERVICE_TIMEOUT_SECS):
    """Milliseconds until `address` answers a ping, or None."""
    v6 = ":" in address
    ident, body = os.urandom(4), b"opsdesk-ping"
    head = b"\x80\0" if v6 else b"\x08\0"  # echo request
    packet = head + (b"\0\0" if v6 else _icmp_sum(head + b"\0\0" + ident + body)) + ident + body
    kind = (socket.AF_INET6, socket.SOCK_RAW, 58) if v6 else (socket.AF_INET, socket.SOCK_RAW, 1)
    with socket.socket(*kind) as s:
        t0 = time.monotonic()
        s.sendto(packet, (address, 0))
        while (left := t0 + timeout - time.monotonic()) > 0:
            s.settimeout(left)
            try:
                data, who = s.recvfrom(2048)
            except TimeoutError:
                break
            got = data if v6 else data[(data[0] & 15) * 4 :]
            if who[0].split("%")[0] == address and got[0] == (129 if v6 else 0) and got[4:8] == ident:
                return max(1, round((time.monotonic() - t0) * 1000))
    return None


def _service_web(c, infos, deadline):
    host, port, tls = c["host"], c["port"], c["type"] == "https"
    named = ("[%s]" % host if ":" in host else host) + (":%d" % port if port != (443 if tls else 80) else "")
    t0 = time.monotonic()
    sock, err = _service_connect(infos, deadline)
    if sock is None:
        return {"detail": err}
    end = 0
    try:
        sock.settimeout(max(0.1, deadline - time.monotonic()))
        if tls:
            ctx = ssl._create_unverified_context() if c["insecure"] else ssl.create_default_context()  # noqa: S323
            sock = ctx.wrap_socket(sock, server_hostname=host)
            with contextlib.suppress(KeyError, ValueError):
                end = int(ssl.cert_time_to_seconds((sock.getpeercert() or {})["notAfter"]))
        conn = http.client.HTTPConnection(host, port)
        conn.sock = sock
        conn.request(
            "GET", c["path"], headers={"Host": named, "User-Agent": "OpsDesk-check", "Accept": "*/*"}
        )
        resp = conn.getresponse()
        page = resp.read(300_000 if c["text"] else 1024).decode("utf-8", "replace")
        status = int(resp.status)
    except ssl.SSLCertVerificationError as e:
        why = str(e.verify_message or e)
        if "self-signed" in why or "unable to get local issuer" in why:
            why = "its certificate is not from a known authority (accept its own certificate to allow that)"
        return {"detail": "certificate problem: %s" % why}
    except (OSError, http.client.HTTPException, ValueError) as e:
        return {"detail": ("timed out" if isinstance(e, TimeoutError) else str(e) or type(e).__name__)[:200]}
    finally:
        sock.close()
    ms = round((time.monotonic() - t0) * 1000)
    ok = status == c["expect"] if c["expect"] else status < 400
    detail = "HTTP %d in %d ms" % (status, ms)
    if not ok and c["expect"]:
        detail += ", expected %d" % c["expect"]
    if ok and c["text"] and c["text"].lower() not in page.lower():
        ok, detail = False, 'the page does not contain "%s"' % c["text"]
        if 300 <= status < 400:
            detail = "it sends you on to %s: use that address" % str(resp.headers.get("Location"))[:120]
    return {"ok": ok, "status": status, "ms": ms, "detail": detail, "cert_end": end}


def _service_dns(c):
    server = c["server"] or (dns_vpn_ip() if _dns_unit_active() else "") or DNS_DEFAULT_UPSTREAMS[0]
    got = dns_query(server, dns_ptr_name(c["host"]) if c["record"] == "PTR" else c["host"], rtype=c["record"])
    if not got.get("reachable"):
        return {"detail": "%s does not answer" % server}
    values = [r["value"] for r in got["records"] if r["type"] == c["record"]]
    said = ", ".join(values)[:200]
    if not values:
        why = {3: "no such name", 0: "no %s record" % c["record"]}.get(got["rcode"], "the DNS server failed")
        return {"ms": got["ms"], "detail": "%s, says %s" % (why, server)}
    if c["answer"] and c["answer"].lower().rstrip(".") not in [v.lower().rstrip(".") for v in values]:
        return {"ms": got["ms"], "detail": "it is %s, expected %s" % (said, c["answer"])}
    return {"ok": True, "ms": got["ms"], "detail": said}


def dns_ptr_name(host):
    ip = service_ip_literal(host)
    return ip.reverse_pointer if ip else host


def service_check_result(c):
    """Run one check. A service that is down is a result, not an exception."""
    out = {"ok": False, "status": 0, "ms": 0, "detail": "", "outside": False, "cert_end": 0}
    if c["type"] == "dns":
        return {**out, **_service_dns(c)}
    try:
        infos = service_resolve(c["host"], c["port"])
    except OSError, UnicodeError:
        return {**out, "detail": "%s is not a name DNS knows" % c["host"]}
    out["outside"] = service_outside([i[4][0] for i in infos])
    deadline = time.monotonic() + SERVICE_TIMEOUT_SECS
    if c["type"] == "ping":
        ms = service_ping(infos[0][4][0])
        return {
            **out,
            "ok": bool(ms),
            "ms": ms or 0,
            "detail": "answers in %d ms" % ms if ms else "no answer to a ping",
        }
    if c["type"] == "tcp":
        t0 = time.monotonic()
        sock, err = _service_connect(infos, deadline)
        if sock is None:
            return {**out, "detail": err}
        sock.close()
        ms = max(1, round((time.monotonic() - t0) * 1000))
        return {**out, "ok": True, "ms": ms, "detail": "connected in %d ms" % ms}
    return {**out, **_service_web(c, infos, deadline)}


def cmd_service_check(_):
    print(json.dumps(service_check_result(parse_service_check(stdin_read(1 << 16)))))


def cmd_dns_ask(_):
    """Ask several DNS servers the same question at once: {name, type, servers: [IP, ...]}."""
    try:
        req = json.loads(stdin_read(1 << 16) or "{}")
    except ValueError:
        die("bad DNS question")
    rtype, name = str(req.get("type") or "A"), service_valid_host(str(req.get("name") or ""))
    if rtype not in DNS_TYPES:
        die("bad DNS record type %r" % rtype[:20])
    if rtype == "PTR":
        name = dns_ptr_name(name)
    elif service_ip_literal(name) is not None:
        die("that is an address: choose PTR to find its name")
    asked = []
    own = dns_vpn_ip() if _dns_unit_active() else ""
    ups = [u.split("#")[0].split("@")[0] for u in load_dns_settings()["upstreams"]] if own else []
    wanted = [(own, "This VPN's DNS"), *((u, "Its upstream") for u in ups)]
    wanted += [(str(x), "") for x in req.get("servers") or []]
    for server, who in wanted:
        if server and service_ip_literal(server) is None:
            die("%r is not the IP address of a DNS server" % server[:60])
        if server and server not in [a["server"] for a in asked]:
            asked.append({"server": server, "who": who})
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        got = list(pool.map(lambda a: dns_query(a["server"], name, rtype=rtype), asked[:12]))
    rows = []
    for a, g in zip(asked, got, strict=False):
        ok = bool(g.get("reachable"))
        said = RCODE_NAMES.get(g.get("rcode"), "") if ok else str(g.get("detail") or "no answer")
        found = {"rcode": g.get("rcode"), "records": g.get("records") or []}
        rows.append({**a, "ok": ok, "ms": g.get("ms") or 0, "said": said, **found})
    print(json.dumps({"name": name, "type": rtype, "rows": rows}))


CMDS["dns-ask"] = cmd_dns_ask
CMDS["service-check"] = cmd_service_check


# ---------------------------------------------------------------- patching
# OS/container patching for managed hosts (docs/PATCHING.md). The pure parsers and
# policy rendering live here, with the other parse_* helpers; opsdesk.services.patching
# re-exports them for the web layer. Phase 2 runs these ops on the local host only.

PATCH_ENGINE_PACKAGES = {
    "docker-ce",
    "docker-ce-cli",
    "containerd.io",
    "docker-buildx-plugin",
    "docker-compose-plugin",
    "docker.io",
}
PATCH_WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_INST_RE = re.compile(r"^Inst\s+(\S+)(?:\s+\[([^\]]+)\])?\s+\(([^)]+)\)")
_REMV_RE = re.compile(r"^Remv\s+(\S+)(?:\s+\[([^\]]+)\])?")


def patch_is_security(origin, distro=""):
    """Security detection from the apt origin text, distro-specific in effect:
    Debian-Security / *-security pockets are security; -updates and the release
    pocket are not."""
    o = (origin or "").lower()
    if "security.debian.org" in o or "security.ubuntu.com" in o or "debian-security" in o:
        return True
    return bool(re.search(r"(^|[\s:/-])[\w.+-]*-security([\s\[]|$)", o))


def patch_changelog_url(name, distro=""):
    if distro == "debian":
        return "https://tracker.debian.org/pkg/%s" % name
    return ""  # Ubuntu: the source package is not in the Inst line; never guess


def patch_parse_simulation(text, distro=""):
    """Parse `apt-get -s dist-upgrade` output: Inst (install/upgrade), Conf
    (ignored) and Remv (removal) lines. Returns {packages, removals} where a
    package is {name, current, new, security, origin, changelog}."""
    packages, removals = [], []
    for line in (text or "").splitlines():
        m = _INST_RE.match(line)
        if m:
            name, current, inner = m.group(1), m.group(2) or "", m.group(3)
            tokens = inner.split()
            new = tokens[0] if tokens else ""
            origin_tokens = [t for t in tokens[1:] if not (t.startswith("[") or t.endswith("]"))]
            origin = " ".join(origin_tokens)
            packages.append(
                {
                    "name": name,
                    "current": current,
                    "new": new,
                    "security": patch_is_security(origin, distro),
                    "origin": origin,
                    "changelog": patch_changelog_url(name, distro),
                }
            )
            continue
        m = _REMV_RE.match(line)
        if m:
            removals.append({"name": m.group(1), "current": m.group(2) or ""})
    return {"packages": packages, "removals": removals}


def patch_parse_holds(text):
    return [ln.strip() for ln in (text or "").splitlines() if ln.strip()]


def patch_parse_reboot_pkgs(text):
    return [ln.strip() for ln in (text or "").splitlines() if ln.strip()]


def _patch_deb_order(ch):
    if ch == "~":
        return -1
    if not ch:
        return 0
    if ch.isdigit():
        return 0
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _patch_deb_part_cmp(a, b):
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        while (i < la and not a[i].isdigit()) or (j < lb and not b[j].isdigit()):
            ac = _patch_deb_order(a[i] if i < la else "")
            bc = _patch_deb_order(b[j] if j < lb else "")
            if ac != bc:
                return -1 if ac < bc else 1
            if i < la:
                i += 1
            if j < lb:
                j += 1
        while i < la and a[i] == "0":
            i += 1
        while j < lb and b[j] == "0":
            j += 1
        si, sj = i, j
        while i < la and a[i].isdigit():
            i += 1
        while j < lb and b[j].isdigit():
            j += 1
        sa, sb = a[si:i], b[sj:j]
        if len(sa) != len(sb):
            return 1 if len(sa) > len(sb) else -1
        if sa != sb:
            return 1 if sa > sb else -1
    return 0


def _patch_deb_cmp(a, b):
    """Compare two Debian versions like dpkg: epoch, upstream, then Debian revision."""

    def split(v):
        text = str(v or "").strip()
        epoch = 0
        if ":" in text:
            head, rest = text.split(":", 1)
            if head.isdigit():
                epoch, text = int(head), rest
        if "-" in text:
            upstream, revision = text.rsplit("-", 1)
        else:
            upstream, revision = text, "0"
        return epoch, upstream, revision

    ea, ua, ra = split(a)
    eb, ub, rb = split(b)
    if ea != eb:
        return 1 if ea > eb else -1
    part = _patch_deb_part_cmp(ua, ub)
    if part:
        return part
    return _patch_deb_part_cmp(ra, rb)


def patch_is_kernel_source(source):
    name = str(source or "")
    return name == "linux" or name.startswith(
        ("linux-", "linux_", "proxmox-kernel", "pve-kernel", "raspberrypi-kernel", "linux-raspi")
    )


def patch_parse_dpkg_query(text, limit=PATCH_INSTALLED_MAX):
    """`dpkg-query -W` lines -> sorted unique [source, version] pairs, one per source.

    Accepts the 4-field form (binary, db status, source, source version) and the
    older 3-field form (binary, version, source). Only really installed packages
    count; with several versions of one source the oldest counts, except kernels.
    """
    chosen: dict[str, str] = {}
    lines = 0
    for line in (text or "").splitlines():
        if lines >= limit:
            break
        lines += 1
        parts = line.split("\t")
        if len(parts) >= 4:
            binary, status, source, version = (x.strip() for x in parts[:4])
            if status.lower() != "installed":
                continue
        elif len(parts) == 3:
            binary, version, source = (x.strip() for x in parts)
        else:
            continue
        if not source:
            source = binary
        if not re.fullmatch(r"[a-z0-9][a-z0-9+._-]{0,119}", binary):
            continue
        if not re.fullmatch(r"[a-z0-9][a-z0-9+._-]{0,119}", source):
            continue
        if not re.fullmatch(r"[0-9A-Za-z.+:~_-]{1,120}", version):
            continue
        old = chosen.get(source)
        if old is None:
            chosen[source] = version
            continue
        cmp = _patch_deb_cmp(version, old)
        if (patch_is_kernel_source(source) and cmp > 0) or (not patch_is_kernel_source(source) and cmp < 0):
            chosen[source] = version
    return [[src, chosen[src]] for src in sorted(chosen)]


def _patch_installed_digest(packages):
    blob = json.dumps(packages, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()[:16]


def patch_installed_packages(now=None, force=False):
    """Installed source packages and versions, cached until dpkg's status changes or a day."""
    now = int(time.time() if now is None else now)
    status_mtime = 0
    status_stamp = 0
    with contextlib.suppress(OSError):
        st = os.stat(DPKG_STATUS)
        status_mtime = int(st.st_mtime)
        status_stamp = int(st.st_mtime_ns)
    try:
        with open(PATCH_INSTALLED_CACHE) as f:
            cached = json.load(f)
        if (
            not force
            and isinstance(cached, dict)
            and int(cached.get("at") or 0) > 0
            and 0 <= now - int(cached.get("at") or 0) < PATCH_INSTALLED_TTL
            and int(cached.get("status_stamp") or cached.get("status_mtime") or 0) == status_stamp
            and isinstance(cached.get("packages"), list)
            and cached.get("digest")
        ):
            return cached
    except OSError, ValueError, TypeError:
        pass
    try:
        r = run(
            [
                DPKG_QUERY,
                "-W",
                "-f=${Package}\t${db:Status-Status}\t${source:Package}\t${source:Version}\n",
            ],
            timeout=120,
        )
    except OSError, subprocess.TimeoutExpired:
        return {"at": 0, "packages": [], "truncated": False, "error": "dpkg-query failed"}
    if r.returncode != 0:
        return {
            "at": 0,
            "packages": [],
            "truncated": False,
            "error": (r.stderr or "dpkg-query failed").strip()[:200],
        }
    rows = (r.stdout or "").splitlines()
    truncated = len(rows) > PATCH_INSTALLED_MAX
    packages = patch_parse_dpkg_query("\n".join(rows[:PATCH_INSTALLED_MAX]))
    out = {
        "at": now,
        "status_mtime": status_mtime,
        "status_stamp": status_stamp,
        "digest": _patch_installed_digest(packages),
        "packages": packages,
        "truncated": truncated,
        "error": "",
    }
    try:
        os.makedirs(os.path.dirname(PATCH_INSTALLED_CACHE), exist_ok=True)
        _patch_atomic_write(PATCH_INSTALLED_CACHE, json.dumps(out, separators=(",", ":")))
    except OSError:
        pass
    return out


def patch_installed_for_payload(now=None, have_digest=None):
    """The installed list for patch-status.

    The full list is sent when OpsDesk says it holds a different digest (or none
    at all: new install, restored database, moved host), even if this server's
    own sent-digest cache is unchanged. Without a request digest (older OpsDesk
    or a read-only probe) the server's cache avoids sending it twice.
    """
    rec = patch_installed_packages(now)
    out = {
        "at": int(rec.get("at") or 0),
        "status_mtime": int(rec.get("status_mtime") or 0),
    }
    if rec.get("error"):
        out.update(digest="", error=str(rec.get("error") or ""))
        return out
    digest = str(rec.get("digest") or "")
    out["digest"] = digest
    if rec.get("truncated"):
        out["truncated"] = True
    cache: dict = {}
    with contextlib.suppress(OSError, ValueError, TypeError):
        with open(PATCH_INSTALLED_CACHE) as f:
            loaded = json.load(f)
        if isinstance(loaded, dict):
            cache = loaded
    need_full = str(have_digest) != digest if have_digest is not None else cache.get("sent_digest") != digest
    if need_full:
        out["packages"] = rec.get("packages") or []
        cache.update(rec)
        cache["sent_digest"] = digest
        try:
            os.makedirs(os.path.dirname(PATCH_INSTALLED_CACHE), exist_ok=True)
            _patch_atomic_write(PATCH_INSTALLED_CACHE, json.dumps(cache, separators=(",", ":")))
        except OSError:
            pass
    else:
        out["unchanged"] = True
    return out


def _patch_version_key(ver):
    parts = []
    for piece in re.split(r"(\d+)", str(ver)):
        parts.append((0, int(piece)) if piece.isdigit() else (1, piece))
    return parts


def patch_newest_kernel(names):
    """Newest installed kernel version from vmlinuz-*/linux-image-* names ('' if none)."""
    vers = []
    for n in names or []:
        v = str(n)
        for pre in ("vmlinuz-", "linux-image-"):
            if v.startswith(pre):
                v = v[len(pre) :]
                break
        else:
            continue  # not a kernel image name
        if v:
            vers.append(v)
    return max(vers, key=_patch_version_key) if vers else ""


def patch_kernel_older(running, newest):
    """True when the running kernel release is older than the newest installed one."""
    if not running or not newest or running == newest:
        return False
    return _patch_version_key(running) < _patch_version_key(newest)


# What a package update is likely to disturb. Names only; the web layer renders these.
_PATCH_RISK_REASONS = {
    "kernel": "a new kernel only takes effect after a reboot",
    "libc": "the C library: most services need a restart, and a reboot is the clean way",
    "ssh": "the SSH server: a bad update can lock you out of a host you only reach over SSH",
    "docker": "the container engine: every container restarts, protected stacks included",
    "wireguard": "WireGuard: tunnels can drop while it is replaced",
}
_PATCH_KERNEL_RE = re.compile(
    r"^(linux-image-|linux-generic|linux-virtual|linux-aws|linux-kvm|linux-oem|proxmox-kernel-|pve-kernel-|raspberrypi-kernel)"
)


def patch_package_risks(name):
    """Risk keys for one package name: [{key, label, reason}], most serious first."""
    n = str(name or "")
    keys = []
    if _PATCH_KERNEL_RE.match(n):
        keys.append("kernel")
    if n in ("libc6", "libc-bin"):
        keys.append("libc")
    if n == "openssh-server":
        keys.append("ssh")
    if n in ("docker-ce", "docker.io", "containerd.io", "containerd"):
        keys.append("docker")
    if n in ("wireguard", "wireguard-tools", "wireguard-dkms"):
        keys.append("wireguard")
    return [{"key": k, "label": k if k != "ssh" else "SSH", "reason": _PATCH_RISK_REASONS[k]} for k in keys]


def patch_parse_needrestart(text):
    """`needrestart -b` output -> {kernel:{running,expected,status}, services, containers, sessions}.
    status: unknown | current | abi (compatible update waiting) | newer (version update waiting)."""
    out = {
        "kernel": {"running": "", "expected": "", "status": "unknown"},
        "services": [],
        "containers": [],
        "sessions": 0,
    }
    ksta = {"1": "current", "2": "abi", "3": "newer"}
    for line in (text or "").splitlines():
        key, sep, val = line.partition(":")
        val = val.strip()
        if not sep or not key.startswith("NEEDRESTART-"):
            continue
        key = key[len("NEEDRESTART-") :]
        if key == "KCUR":
            out["kernel"]["running"] = val
        elif key == "KEXP":
            out["kernel"]["expected"] = val
        elif key == "KSTA":
            out["kernel"]["status"] = ksta.get(val, "unknown")
        elif key == "SVC" and val and val not in out["services"]:
            out["services"].append(val)
        elif key == "CONT" and val:
            kind, _sp, cname = val.partition(" ")
            out["containers"].append({"kind": kind, "name": cname.strip()})
        elif key == "SESS":
            out["sessions"] += 1
    return out


def patch_parse_apt_sources(text):
    """`apt-cache show` stanzas -> {binary name: source package}. No Source: means the same name."""
    out = {}
    name = src = ""
    for line in (text or "").splitlines() + [""]:
        if not line.strip():
            if name:
                out[name] = src or name
            name = src = ""
        elif line.startswith("Package:"):
            name = line.split(":", 1)[1].strip()
        elif line.startswith("Source:"):
            src = line.split(":", 1)[1].split("(")[0].strip()
    return out


def _patch_package_sources(names):
    out = {}
    names = [n for n in names if re.fullmatch(r"^[a-z0-9][a-z0-9+._-]*$", n)][:400]
    for i in range(0, len(names), 100):
        try:
            r = run([APT_CACHE, "show", "--no-all-versions"] + names[i : i + 100], timeout=60)
        except OSError, subprocess.TimeoutExpired:
            break
        out.update(patch_parse_apt_sources(r.stdout))
    return out


def _patch_restarts():
    """What still needs restarting or rebooting right now. Prefers needrestart; without it
    only the reboot-required flag is known and the service list is reported as unavailable."""
    pkgs = patch_parse_reboot_pkgs(_patch_read_text(REBOOT_REQUIRED_PKGS) or "")
    out = {
        "source": "reboot-required",
        "services_known": False,
        "kernel": {"running": "", "expected": "", "status": "unknown"},
        "services": [],
        "containers": [],
        "sessions": 0,
        "reboot_required": bool(pkgs or os.path.exists(REBOOT_REQUIRED)),
        "reboot_packages": pkgs,
    }
    try:
        r = run([NEEDRESTART, "-b", "-r", "l"], timeout=120)
    except OSError, subprocess.TimeoutExpired:
        return out
    if r.returncode != 0 or "NEEDRESTART-" not in (r.stdout or ""):
        return out
    out.update(patch_parse_needrestart(r.stdout))
    out["source"] = "needrestart"
    out["services_known"] = True
    if out["kernel"]["status"] in ("abi", "newer"):
        out["reboot_required"] = True
    return out


def patch_parse_uua_log(text):
    """Summary of the last unattended-upgrades run from its log: {finished_at,
    result: ok|failed, packages_changed}. ''/{} when nothing parses."""
    started = None
    last = {}
    for line in (text or "").splitlines():
        m = re.match(r"(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})", line)
        if not m:
            continue
        try:
            ts = int(time.mktime(time.strptime("%s %s" % (m.group(1), m.group(2)), "%Y-%m-%d %H:%M:%S")))
        except ValueError:
            continue
        if "Starting unattended upgrades" in line:
            started = ts
            last = {}
        elif "All packages are up-to-date" in line or "No packages found that can be upgraded" in line:
            n = last.get("packages_changed", 0) if last.pop("_pending", False) else 0
            last = {"finished_at": ts, "result": "ok", "packages_changed": n}
        elif "Packages that will be upgraded:" in line:
            tail = line.split("Packages that will be upgraded:", 1)[-1]
            last = {
                "finished_at": ts,
                "result": "ok",
                "packages_changed": len(tail.split()),
                "_pending": True,
            }
        elif ("ERROR" in line or "Failed" in line) and (started is not None or last):
            last.update({"finished_at": ts, "result": "failed"})
            last.pop("_pending", None)
    last.pop("_pending", None)
    return last


def patch_dryrun_digest(packages, removals):
    canon = sorted((p["name"], p.get("current", ""), p.get("new", "")) for p in packages or [])
    rem = sorted(r["name"] for r in removals or [])
    return hashlib.sha256(json.dumps([canon, rem], separators=(",", ":")).encode()).hexdigest()


def patch_filter_mode(sim, mode):
    pkgs = sim["packages"]
    if mode == "security":
        pkgs = [p for p in pkgs if p.get("security")]
    return pkgs


def patch_default_policy():
    return {
        "name": "Default",
        "os_updates": "all",
        "window": {"start": "03:00", "end": "05:00"},
        "auto_reboot": "never",
        "excluded_packages": [],
        "notify": {
            "mode": "alerts",
            "topic": "",
            "summary": False,
            "security_stale_days": 3,
            "reboot_stale_days": 7,
            "reboot_debt_days": 14,
        },
        "stacks": {
            "mode": "auto",
            "interval_hours": 4,
            "root": "/srv/stacks",
            "protected": [],
            "per_stack": {},
        },
    }


def _patch_time_ok(v):
    return bool(re.fullmatch(r"^([01]\d|2[0-3]):[0-5]\d$", str(v or "")))


def patch_validate_policy(raw):
    """Validate/normalise a policy dict (docs/PATCHING.md §2.1). Raises ValueError
    with a user-facing message. Returns a fresh normalised dict."""
    if not isinstance(raw, dict):
        raise ValueError("Policy must be an object")
    p = patch_default_policy()
    p.update({k: raw[k] for k in raw if k in p})
    name = str(p.get("name") or "Default").strip()[:60]
    if not name:
        raise ValueError("Policy needs a name")
    p["name"] = name
    if p["os_updates"] not in ("off", "security", "all"):
        raise ValueError("OS updates must be off, security or all")
    win = p.get("window") or {}
    start, end = str(win.get("start") or ""), str(win.get("end") or "")
    if not _patch_time_ok(start) or not _patch_time_ok(end):
        raise ValueError("Window times must be HH:MM")
    if not start < end:
        raise ValueError("Window start must be before its end")
    p["window"] = {"start": start, "end": end}
    ar = str(p.get("auto_reboot") or "never")
    if ar == "weekday":
        raise ValueError("Choose a weekday for the automatic reboot")
    if ar.startswith("weekday:") and ar.split(":", 1)[1] not in PATCH_WEEKDAYS:
        raise ValueError("Automatic reboot weekday is not a weekday")
    if ar not in ("never", "window") and not ar.startswith("weekday:"):
        raise ValueError("Automatic reboot must be never, window or weekday")
    p["auto_reboot"] = ar
    excl = []
    for item in p.get("excluded_packages") or []:
        n = str(item).strip()
        if n and n not in excl:
            excl.append(n)
    for n in excl:
        if not re.fullmatch(r"^[a-z0-9][a-z0-9+._-]*$", n):
            raise ValueError("Excluded package name is not valid: %s" % n)
    p["excluded_packages"] = excl
    notify = dict(p.get("notify") or {})
    mode = notify.get("mode") or "alerts"
    if mode not in ("alerts", "topic", "none"):
        raise ValueError("Notify mode must be alerts, a topic, or none")
    topic = str(notify.get("topic") or "").strip()
    if mode == "topic" and (not topic or not re.fullmatch(r"^[A-Za-z0-9._-]{1,64}$", topic)):
        raise ValueError("A notify topic is required")

    def _days(k, default):
        try:
            v = int(notify.get(k, default))
        except TypeError, ValueError:
            raise ValueError("Notify thresholds must be whole days") from None
        if not 0 <= v <= 365:
            raise ValueError("Notify thresholds must be 0-365 days")
        return v

    p["notify"] = {
        "mode": mode,
        "topic": topic,
        "summary": bool(notify.get("summary")),
        "security_stale_days": _days("security_stale_days", 3),
        "reboot_stale_days": _days("reboot_stale_days", 7),
        "reboot_debt_days": _days("reboot_debt_days", 14),
    }
    stacks = raw.get("stacks") if isinstance(raw.get("stacks"), dict) else {}
    base_stacks = {
        "mode": "auto",
        "interval_hours": 4,
        "root": "/srv/stacks",
        "protected": [],
        "per_stack": {},
        "rollback": True,
    }
    if stacks:
        protected = [str(s) for s in stacks.get("protected") or []]
        for s in protected:
            if not s.startswith("/") or ".." in s.split("/"):
                raise ValueError("Protected stack must be an absolute path: %s" % s)
        try:
            hours = int(stacks.get("interval_hours", stacks.get("interval", 4)))
        except TypeError, ValueError:
            raise ValueError("Stack interval must be whole hours") from None
        if not 0 <= hours <= 24:
            raise ValueError("Stack interval must be 0-24 hours")
        mode = str(stacks.get("mode") or "auto")
        if mode not in STACK_MODES:
            raise ValueError("Stack mode must be auto, notify, manual or off")
        root = str(stacks.get("root") or "/srv/stacks")
        if not root.startswith("/") or ".." in root.split("/"):
            raise ValueError("Stack root must be an absolute path")
        per_stack = {}
        for path, m in (stacks.get("per_stack") or {}).items():
            if m not in STACK_MODES or not str(path).startswith("/"):
                raise ValueError("Per-stack mode is not valid for %s" % path)
            per_stack[str(path)] = m
        base_stacks.update(
            {
                "mode": mode,
                "interval_hours": hours,
                "root": root,
                "protected": protected,
                "per_stack": per_stack,
                "rollback": stacks.get("rollback") is not False,
            }
        )
    p["stacks"] = base_stacks
    return p


def patch_render_apt_conf(policy, distro="debian"):
    p = patch_validate_policy(policy)
    lines = [
        "// Generated by OpsDesk VPN from the patching policy. Do not edit by hand.",
        'Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";',
        'Unattended-Upgrade::Remove-Unused-Dependencies "true";',
        'Unattended-Upgrade::AutocleanInterval "7";',
    ]
    mode = p["os_updates"]
    # Without these apt's daily job installs nothing, whatever the origins say. This file is read
    # after 20auto-upgrades, so it also turns a hand-made "1" off.
    if mode != "off":
        lines.append('APT::Periodic::Update-Package-Lists "1";')
    lines.append('APT::Periodic::Unattended-Upgrade "%d";' % (mode != "off"))
    if mode != "off":
        if distro == "ubuntu":
            entries = ['"origin=Ubuntu,codename=${distro_codename}-security"']
            if mode == "all":
                entries += [
                    '"origin=Ubuntu,codename=${distro_codename}"',
                    '"origin=Ubuntu,codename=${distro_codename}-updates"',
                ]
        else:
            entries = ['"origin=Debian,codename=${distro_codename}-security,label=Debian-Security"']
            if mode == "all":
                entries += [
                    '"origin=Debian,codename=${distro_codename},label=Debian"',
                    '"origin=Debian,codename=${distro_codename}-updates,label=Debian"',
                ]
        lines.append("Unattended-Upgrade::Origins-Pattern {")
        lines += ["\t%s;" % e for e in entries]
        lines.append("};")
    if p["excluded_packages"] and mode != "off":
        lines.append("Unattended-Upgrade::Package-Blacklist {")
        lines += ['\t"%s";' % n for n in p["excluded_packages"]]
        lines.append("};")
    ar = p["auto_reboot"]
    if ar == "window":
        lines.append('Unattended-Upgrade::Automatic-Reboot "true";')
        lines.append('Unattended-Upgrade::Automatic-Reboot-Time "%s";' % p["window"]["start"])
    else:  # never, or weekday (the app schedules those itself, phase 5)
        lines.append('Unattended-Upgrade::Automatic-Reboot "false";')
    lines.append('Unattended-Upgrade::Automatic-Reboot-WithUsers "false";')
    return "\n".join(lines) + "\n"


def patch_render_timer_dropin(policy):
    p = patch_validate_policy(policy)
    start = p["window"]["start"]
    sh, sm = (int(x) for x in start.split(":"))
    eh, em = (int(x) for x in p["window"]["end"].split(":"))
    span_min = (eh * 60 + em) - (sh * 60 + sm)
    if span_min <= 0:
        span_min += 24 * 60
    delay = ("%dh" % (span_min // 60)) if span_min % 60 == 0 else ("%dmin" % span_min)
    return (
        "# Generated by OpsDesk VPN from the patching policy window.\n"
        "[Timer]\nOnCalendar=\nOnCalendar=*-*-* %s:00\nRandomizedDelaySec=%s\n" % (start, delay)
    )


def _patch_apt_assignments(text):
    """{key: [values]} from an apt.conf fragment: `Key "value";` scalars and
    `Key { "a"; "b"; }` blocks."""
    out = {}
    # apt.conf comments: whole-line // or #, and // after a statement.
    text = "\n".join(
        re.sub(r";\s*//.*$", ";", ln)
        for ln in (text or "").splitlines()
        if not ln.lstrip().startswith(("//", "#"))
    )
    for m in re.finditer(r'([A-Za-z0-9_:.-]+)\s*"([^"]*)"\s*;', text or ""):
        out.setdefault(m.group(1), []).append(m.group(2))
    # A block ends at its own closing "};" line: entries may contain ${...} braces.
    for m in re.finditer(r"([A-Za-z0-9_:.-]+)\s*\{(.+?)^\s*\};", text or "", re.S | re.M):
        out.setdefault(m.group(1), []).extend(re.findall(r'"([^"]*)"', m.group(2)))
    # Single-line blocks (hand-written one-liners): Key { "a"; "b"; };
    for m in re.finditer(r"([A-Za-z0-9_:.-]+)\s*\{([^\n{}]*)\}", text or ""):
        vals = re.findall(r'"([^"]*)"', m.group(2))
        if vals and m.group(1) not in out:
            out[m.group(1)] = vals
    return out


def patch_handmade_apt_extras(files):
    """Hand-made apt.conf.d files (52-59, not OpsDesk's own or 52upkeep) that change which
    origins unattended-upgrades installs. They are adopted (backed up and removed) too."""
    out = []
    for path, text in sorted((files or {}).items()):
        name = os.path.basename(path)
        if text is None or path in (HANDMADE_20AUTO, HANDMADE_52KEEP, PATCH_APT_CONF):
            continue
        if re.match(r"5[2-9]", name) and re.search(
            r"Unattended-Upgrade::(Origins-Pattern|Allowed-Origins)", text
        ):
            out.append(path)
    return out


def _patch_apt_extra_paths():
    try:
        names = sorted(os.listdir(APT_CONF_DIR))
    except OSError:
        return []
    return [
        os.path.join(APT_CONF_DIR, n)
        for n in names
        if n == APT_STOCK_UNATTENDED
        or (re.match(r"5[2-9]", n) and not n.endswith((".dpkg-old", ".dpkg-dist", ".bak")))
    ]


def patch_parse_handmade(files, markers=()):
    """Convert the hand-made update files on a host into a suggested policy
    (docs/PATCHING.md §6). `files` maps path -> text (None/absent = not present).
    Returns {present, files_present, policy (partial), notes}."""
    files = files or {}
    present = sorted(
        p for p, t in files.items() if t is not None and os.path.basename(p) != APT_STOCK_UNATTENDED
    )
    notes = []
    policy = {}
    a20 = _patch_apt_assignments(files.get(HANDMADE_20AUTO) or "")
    a52 = _patch_apt_assignments(files.get(HANDMADE_52KEEP) or "")
    # Which updates install is decided by every apt.conf.d file together: the
    # stock 50unattended-upgrades plus any hand-made 5x override (e.g. origin=*).
    extras = patch_handmade_apt_extras(files)
    stock = [p for p in files if os.path.basename(p) == APT_STOCK_UNATTENDED and files[p] is not None]
    origins = []
    for path in [HANDMADE_20AUTO, *stock, *extras]:
        assigns = _patch_apt_assignments(files.get(path) or "")
        for key in ("Unattended-Upgrade::Origins-Pattern", "Unattended-Upgrade::Allowed-Origins"):
            origins += assigns.get(key, [])
    upd = (a20.get("APT::Periodic::Unattended-Upgrade") or a20.get("Unattended-Upgrade") or [""])[0]
    if HANDMADE_20AUTO in present:
        if upd == "0" or not origins:
            policy["os_updates"] = "off"
        elif any(
            o.strip() in ("origin=*", "*")
            or "-updates" in o
            or ("${distro_codename}" in o and "security" not in o.lower())
            or ("label=Debian" in o and "Security" not in o)
            for o in origins
        ):
            policy["os_updates"] = "all"
        else:
            policy["os_updates"] = "security"
    reboot = (a20.get("Unattended-Upgrade::Automatic-Reboot") or [""])[0].lower()
    if reboot:
        if reboot == "true":
            policy["auto_reboot"] = "window"
            t = (a20.get("Unattended-Upgrade::Automatic-Reboot-Time") or [""])[0]
            if _patch_time_ok(t):
                policy["window"] = {"start": t, "end": "05:00" if t < "05:00" else "23:59"}
                notes.append("Automatic reboot time %s became the window start" % t)
        else:
            policy["auto_reboot"] = "never"
    blacklist = a20.get("Unattended-Upgrade::Package-Blacklist", []) + a52.get(
        "Unattended-Upgrade::Package-Blacklist", []
    )
    if blacklist:
        policy["excluded_packages"] = blacklist
    for key, want in (
        ("Unattended-Upgrade::AutocleanInterval", "7"),
        ("Unattended-Upgrade::Remove-Unused-Kernel-Packages", "true"),
        ("Unattended-Upgrade::Remove-Unused-Dependencies", "true"),
    ):
        for src, assigns in ((HANDMADE_52KEEP, a52), (HANDMADE_20AUTO, a20)):
            for v in assigns.get(key, []):
                if v.lower() != want:
                    notes.append(
                        "%s sets %s to %s; the app writes %s — change the policy after adopting if you"
                        " disagree" % (src.rsplit("/", 1)[-1], key.split("::")[-1], v, want)
                    )
    stacks = {}
    script = files.get(HANDMADE_DOCKER_SH) or ""
    if script:
        m = re.search(r'(?:ROOT|STACKS?|DIR)\w*\s*=\s*"?([^"\s;]+)', script) or re.search(
            r"(/srv/stacks|/opt/stacks|/root/stacks|/opt/docker|/root/docker)", script
        )
        root = m.group(1) if m else "/srv/stacks"
        dflt = re.fullmatch(r"\$\{\w+:?-([^}]*)\}", root)  # ${VAR:-/opt/docker} -> its default
        if dflt:
            root = dflt.group(1)
        stacks["root"] = root
        if not m:
            notes.append("Could not read the stack root from docker-update.sh; assumed /srv/stacks")
        timer = files.get(HANDMADE_DOCKER_TIMER) or ""
        mh = re.search(r"OnUnitActiveSec\s*=\s*(\d+)\s*h", timer) or re.search(
            r"OnCalendar\s*=\s*(?:\S+\s+)?\d{1,2}/(\d+):", timer
        )
        stacks["interval_hours"] = int(mh.group(1)) if mh else 4
        notes.append(
            "docker-update.sh/timer convert to the app's stack timer: root %s, every %s h"
            % (stacks.get("root", "/srv/stacks"), stacks.get("interval_hours", 4))
        )
    if markers:
        stacks["protected"] = sorted(str(mk) for mk in markers)
    if stacks:
        policy["stacks"] = stacks
    return {"present": bool(present or markers), "files_present": present, "policy": policy, "notes": notes}


def _patch_read_text(path, cap=65536):
    try:
        with open(path, errors="replace") as f:
            return f.read(cap)
    except OSError:
        return None


def _patch_distro():
    kv = read_kv(OS_RELEASE)
    return (kv.get("ID") or "").strip().lower(), kv


def _patch_atomic_write(path, text, mode=0o644):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".opsdesk-patch-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _patch_backup(paths):
    """Copy files being replaced to PATCH_BACKUP_DIR/<timestamp>/ (flattened)."""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dest = os.path.join(PATCH_BACKUP_DIR, stamp)
    done = []
    for p in paths:
        if os.path.exists(p):
            os.makedirs(dest, exist_ok=True)
            target = os.path.join(dest, p.replace("/", "_").lstrip("_"))
            with open(p, "rb") as f:
                data = f.read()
            with open(target, "wb") as f:
                f.write(data)
            done.append(target)
    return dest if done else ""


def _patch_systemctl_best_effort(*args):
    try:
        r = run([SYSTEMCTL, *args], timeout=60)
        return bool(r.returncode == 0)
    except Exception:  # noqa: BLE001 - recorded by the caller, never fatal here
        return False


def _patch_simulation_now(excluded):
    """apt-get -s after apt-get update, with exclusions held for the simulation
    only (so a dry run is exactly what a run would do). Holds are restored."""
    distro, _ = _patch_distro()
    before = set()
    r = run([APT_MARK, "showhold"], timeout=60)
    if r.returncode == 0:
        before = set(patch_parse_holds(r.stdout))
    held_now = [n for n in (excluded or []) if n not in before]
    try:
        for n in held_now:
            run([APT_MARK, "hold", n], timeout=60)
        r = run([APT_GET, "-s", "dist-upgrade"], timeout=300)
        if r.returncode != 0:
            die("apt simulation failed: %s" % (r.stderr or r.stdout).strip()[-300:])
        return patch_parse_simulation(r.stdout, distro)
    finally:
        for n in held_now:
            run([APT_MARK, "unhold", n], timeout=60)
    return {"packages": [], "removals": []}  # unreachable; die() above exits


def _patch_free_mb(path):
    try:
        return shutil.disk_usage(path).free // (1024 * 1024)
    except OSError:
        return -1


def _patch_booted_at():
    try:
        with open(PROC_UPTIME) as f:
            return int(time.time() - float(f.read().split()[0]))
    except OSError, ValueError, IndexError:
        return 0


def _patch_separate_fs(path, other):
    """True when path is its own filesystem (a /boot partition), not a folder on other."""
    try:
        return os.stat(path).st_dev != os.stat(other).st_dev
    except OSError:
        return False


def _patch_total_mb(path):
    try:
        return shutil.disk_usage(path).total // (1024 * 1024)
    except OSError:
        return -1


PATCH_APT_STAMP = "/run/opsdesk-apt-update"  # its age: when OpsDesk last refreshed the package lists
PATCH_LISTS_MAX_AGE = 3 * 3600
# In the Docker image, apt and the kernel's files here are the container's, not the server's.
PATCH_IN_CONTAINER = (
    os.environ.get("OPSDESK_VPN_CONTAINER") == "1" or os.environ.get("OPSDESK_VPN_DNS_PROCESS") == "1"
)
PATCH_CONTAINER_REASON = (
    "OpsDesk runs in Docker here and cannot update the server underneath. To manage its updates, "
    'add it with Add device, "This server".'
)


def _patch_fresh_lists():
    """Refresh the package lists when ours are over 3 hours old: a check against old lists reports
    "no updates" for a server that has some. The error when that failed, else ""."""
    with contextlib.suppress(OSError):
        if 0 <= time.time() - os.stat(PATCH_APT_STAMP).st_mtime < PATCH_LISTS_MAX_AGE:
            return ""
    try:
        r = _patch_apt_update(timeout=180)
    except (OSError, subprocess.SubprocessError, SystemExit) as e:
        return "package lists not refreshed: %s" % type(e).__name__
    if r.returncode != 0:
        return "package lists not refreshed: %s" % (r.stderr or "").strip()[-200:]
    return ""


def _patch_tz_name(value):
    name = str(value or "").strip().lstrip(":")
    if "/zoneinfo/" in name:
        name = name.split("/zoneinfo/", 1)[1]
    if not name or len(name) > 64 or name.startswith("/"):
        return ""
    allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_+-/"
    return name if all(ch in allowed for ch in name) else ""


def _patch_timezone_name():
    """The host's IANA time zone for DST-correct windows, or "" when unknown."""
    name = _patch_tz_name(os.environ.get("TZ") or "")
    if name:
        return name
    with contextlib.suppress(OSError):
        with open("/etc/timezone") as f:
            name = _patch_tz_name(f.read().strip())
        if name:
            return name
    return _patch_tz_name(os.path.realpath("/etc/localtime"))


def _patch_status_payload(have_digest=None):
    distro, kv = _patch_distro()
    supported = distro in ("debian", "ubuntu") and not PATCH_IN_CONTAINER
    reason = "not Debian or Ubuntu (%s)" % (distro or "unknown")
    if PATCH_IN_CONTAINER:
        reason = PATCH_CONTAINER_REASON
    payload = {
        "schema": 1,
        "host": {
            "hostname": (kv.get("PRETTY_HOSTNAME") or ""),
            "os": distro,
            "os_version": kv.get("VERSION") or kv.get("VERSION_ID") or "",
            "codename": kv.get("VERSION_CODENAME") or "",
            "kernel_running": "",
            "kernel_installed_newest": "",
            "kernel_installed_at": 0,
            "kernel_reboot_needed": False,
            # boot_id changes on every boot: lets OpsDesk notice reboots it didn't start.
            "boot_id": (_patch_read_text(BOOT_ID_FILE) or "").strip(),
            "booted_at": _patch_booted_at(),
            # The host's own offset from UTC: policy windows are the HOST's local
            # time, which differs from the app server's for remote hosts.
            "utc_offset_secs": int(time.localtime().tm_gmtoff),
            # Its IANA zone name, so windows stay right across a DST change.
            "timezone": _patch_timezone_name(),
        },
        "collected_at": int(time.time()),
        "supported": supported,
        "unsupported_reason": "" if supported else reason,
        "pending": {"total": 0, "security": 0, "packages": [], "removals": []},
        "holds": [],
        "reboot": {"required": False, "since": 0, "packages": []},
        "last_auto_run": {},
        "space": {
            "root_free_mb": _patch_free_mb("/"),
            "boot_free_mb": _patch_free_mb(BOOT_DIR),
            "root_total_mb": _patch_total_mb("/"),
            "boot_total_mb": _patch_total_mb(BOOT_DIR),
            "boot_separate": _patch_separate_fs(BOOT_DIR, "/"),
        },
        "next_scheduled": {},
        "handmade": {"present": False, "files": []},
        "stacks": [],
        "python": _python_versions(),
    }
    r = run([UNAME, "-r"], timeout=30)
    running = r.stdout.strip() if r.returncode == 0 else ""
    newest = ""
    with contextlib.suppress(OSError):
        newest = patch_newest_kernel(os.listdir(BOOT_DIR))
    payload["host"]["kernel_running"] = running
    payload["host"]["kernel_installed_newest"] = newest
    payload["host"]["kernel_reboot_needed"] = bool(running and newest and running != newest)
    if newest:
        with contextlib.suppress(OSError):
            payload["host"]["kernel_installed_at"] = int(
                os.stat(os.path.join(BOOT_DIR, "vmlinuz-" + newest)).st_mtime
            )
    if supported:
        if stale := _patch_fresh_lists():
            payload["apt_error"] = stale
        try:
            sim = _patch_simulation_now([])
        except SystemExit:
            sim = {"packages": [], "removals": []}
            payload["apt_error"] = "apt simulation failed"
        pkgs = sim["packages"]
        sources = _patch_package_sources([p["name"] for p in pkgs])
        for p in pkgs:
            if sources.get(p["name"], p["name"]) != p["name"]:
                p["source"] = sources[p["name"]]
        payload["pending"] = {
            "total": len(pkgs),
            "security": sum(1 for p in pkgs if p.get("security")),
            "packages": pkgs,
            "removals": sim["removals"],
        }
        with contextlib.suppress(Exception):  # best effort: an old/failed dpkg leaves only waiting packages
            payload["installed"] = patch_installed_for_payload(have_digest=have_digest)
    r = run([APT_MARK, "showhold"], timeout=60) if supported else None
    if r is not None and r.returncode == 0:
        payload["holds"] = [{"name": n, "permanent": True} for n in patch_parse_holds(r.stdout)]
    pkgs_text = _patch_read_text(REBOOT_REQUIRED_PKGS) or ""
    reboot_pkgs = patch_parse_reboot_pkgs(pkgs_text)
    flag_path = REBOOT_REQUIRED_PKGS if os.path.exists(REBOOT_REQUIRED_PKGS) else REBOOT_REQUIRED
    required = bool(reboot_pkgs or os.path.exists(REBOOT_REQUIRED))
    since = 0
    if required and os.path.exists(flag_path):
        try:
            since = int(os.stat(flag_path).st_mtime)
        except OSError:
            since = 0
    payload["reboot"] = {"required": required, "since": since, "packages": reboot_pkgs}
    with contextlib.suppress(Exception):  # best effort: services/containers still on old code
        payload["restarts"] = _patch_restarts()
    log_text = _patch_read_text(UUA_LOG, cap=1 << 20) or ""
    payload["last_auto_run"] = patch_parse_uua_log(log_text)
    handmade_files = [p for p in (HANDMADE_20AUTO, HANDMADE_52KEEP, HANDMADE_DOCKER_SH) if os.path.exists(p)]
    payload["handmade"] = {"present": bool(handmade_files), "files": handmade_files}
    with contextlib.suppress(Exception):  # stacks are best-effort in a status read
        payload["stacks"] = _patch_stacks_status({})["stacks"]
    r = run(
        [SYSTEMCTL, "list-timers", "--no-pager", "apt-daily-upgrade.timer", "opsdesk-stack-update.timer"],
        timeout=30,
    )
    if r.returncode == 0:
        timers = patch_parse_list_timers(r.stdout)
        payload["next_scheduled"] = {
            "os": timers.get("apt-daily-upgrade.timer", 0),
            "stacks": timers.get("opsdesk-stack-update.timer", 0),
        }
    with contextlib.suppress(Exception):  # best effort: a drive problem must not hide the updates
        payload["drives"] = drives_status()
    with contextlib.suppress(Exception):  # best effort: security facts stay small and optional
        payload["security"] = security_status()
    with contextlib.suppress(Exception):  # the access watch's own 10 s budget
        if isinstance(payload.get("security"), dict):
            payload["security"]["access"] = host_access(time.monotonic() + 10.0)
    payload["host"]["macs"] = patch_host_macs()
    payload["host"]["proxmox"] = os.path.exists(PVESH)
    try:
        with open(os.path.abspath(__file__), "rb") as f:
            payload["script_sha256"] = hashlib.sha256(f.read()).hexdigest()
    except OSError:
        payload["script_sha256"] = ""
    return payload


# ---------------------------------------------------------------- live host metrics
METRICS_SERVICES = ("nginx", "postgresql", "php8.2-fpm", "php8.3-fpm", "docker", "cron", "ssh")
METRICS_SKIP_FS = ("tmpfs", "devtmpfs", "overlay", "squashfs", "proc", "sysfs", "cgroup", "cgroup2")


def _metrics_cpu():
    def read():
        with open("/proc/stat") as f:
            parts = f.readline().split()
        vals = [int(x) for x in parts[1:9]]
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        return sum(vals), idle

    total_a, idle_a = read()
    time.sleep(1.0)
    total_b, idle_b = read()
    dt, di = total_b - total_a, idle_b - idle_a
    return round(max(0.0, min(100.0, 100.0 * (dt - di) / dt)), 1) if dt > 0 else 0.0


def _metrics_mem():
    kv = {}
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                key, _, rest = line.partition(":")
                kv[key] = int(rest.strip().split()[0]) * 1024
    except OSError, ValueError, IndexError:
        pass
    total = kv.get("MemTotal", 0)
    avail = kv.get("MemAvailable", kv.get("MemFree", 0))
    used = max(0, total - avail)
    return {"total": total, "used": used, "pct": round(100.0 * used / total, 1) if total else 0.0}


def _disk_mounts():
    """Every real mounted filesystem with its size, used and free bytes."""
    mounts = []
    try:
        with open("/proc/mounts") as f:
            lines = f.readlines()
    except OSError:
        lines = []
    for line in lines:
        parts = line.split()
        if len(parts) < 3 or parts[2] in METRICS_SKIP_FS or not parts[1].startswith("/"):
            continue
        if parts[0].startswith(("proc", "sysfs", "devtmpfs", "tmpfs", "overlay", "squashfs")):
            continue
        try:
            st = os.statvfs(parts[1])
        except OSError:
            continue
        total = st.f_blocks * st.f_frsize
        free = st.f_bavail * st.f_frsize
        if not total:
            continue
        used = total - free
        mounts.append(
            {
                "mount": parts[1],
                "device": parts[0],
                "total": total,
                "used": used,
                "free": free,
                "pct": round(100.0 * used / total, 1),
            }
        )
    if not any(m["mount"] == "/" for m in mounts):
        # "/" on overlay (containers) is skipped above, but it is still the root disk
        try:
            st = os.statvfs("/")
            total, free = st.f_blocks * st.f_frsize, st.f_bavail * st.f_frsize
        except OSError:
            total = free = 0
        used = total - free
        pct = round(100.0 * used / total, 1) if total else 0.0
        mounts.insert(0, {"mount": "/", "device": "", "total": total, "used": used, "free": free, "pct": pct})
    return mounts


def _metrics_disk():
    mounts = _disk_mounts()
    root = next(m for m in mounts if m["mount"] == "/")
    worst = max(mounts, key=lambda m: m["pct"])
    return {"root": root, "worst": worst, "mounts": mounts[:12]}


def _metrics_services(extra=()):
    units = list(METRICS_SERVICES)
    for u in extra or ():
        u = str(u).strip().removesuffix(".service")
        if re.fullmatch(r"^[A-Za-z0-9][A-Za-z0-9@_.-]{0,63}$", u):
            units.append(u)
    if not os.path.isdir("/run/systemd/system"):
        return [{"name": u, "state": "unknown"} for u in list(dict.fromkeys(units))[:12]]
    with contextlib.suppress(Exception):
        r = run([SYSTEMCTL, "list-unit-files", "--type=service", "--no-legend", "--no-pager"], timeout=5)
        names = [ln.split()[0] for ln in (r.stdout or "").splitlines() if ln.split()]
        units += [
            n
            for n in names
            if re.fullmatch(r"^(nginx|postgresql|php[0-9.]+-fpm|docker|cron|ssh|wg-quick@.+?)\.service$", n)
        ]
    with contextlib.suppress(Exception):
        r = run(
            [SYSTEMCTL, "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "wg-quick@*"],
            timeout=5,
        )
        units += [
            ln.split()[0]
            for ln in (r.stdout or "").splitlines()
            if ln.split() and ln.split()[0].startswith("wg-quick@") and ln.split()[0].endswith(".service")
        ]
    names = [(u if u.endswith(".service") else u + ".service") for u in list(dict.fromkeys(units))[:12]]
    states = {}
    with contextlib.suppress(Exception):
        r = run([SYSTEMCTL, "is-active", *names], timeout=5)
        lines = (r.stdout or "").strip().splitlines()
        states = {
            n: (lines[i].strip() if i < len(lines) and lines[i].strip() else "inactive")
            for i, n in enumerate(names)
        }
    out = [{"name": n.removesuffix(".service"), "state": states.get(n, "unknown")} for n in names]
    out.sort(key=lambda s: (s["state"] != "failed", s["state"] == "active", s["name"]))
    return out


def _process_ticks():
    """{(pid, start): (name, CPU ticks so far, memory)}. The start time tells a reused pid apart."""
    page = 4096
    with contextlib.suppress(Exception):
        page = int(os.sysconf("SC_PAGE_SIZE")) or 4096
    out = {}
    try:
        pids = [n for n in os.listdir("/proc") if n.isdigit()]
    except OSError:
        pids = []
    for pid in pids:
        with contextlib.suppress(OSError, ValueError, IndexError):
            with open("/proc/%s/stat" % pid, errors="replace") as f:
                stat = f.read()
            end = stat.rfind(")")
            fields = stat[end + 2 :].split()
            name = "".join(c for c in stat[stat.find("(") + 1 : end] if c.isprintable()).strip()[:80]
            ticks = int(fields[11]) + int(fields[12])
            out[(pid, fields[19])] = (name or "?", ticks, int(fields[21]) * page)
    return out


def _process_app(pid):
    """The name of the Docker container a program runs in, or ""."""
    with contextlib.suppress(OSError, ValueError, AttributeError):
        with open("/proc/%s/cgroup" % pid) as f:
            m = re.search(r"docker[-/]([0-9a-f]{64})", f.read())
        if m:
            root = "/var/lib/docker"
            with contextlib.suppress(OSError, ValueError), open("/etc/docker/daemon.json") as f:
                root = str(json.load(f).get("data-root") or root)
            with open("%s/containers/%s/config.v2.json" % (root, m.group(1))) as f:
                return str(json.load(f).get("Name") or "").strip("/")[:80]
    return ""


def _metrics_processes(before, secs, cpu_count):
    """The programs using the most of the whole machine now: CPU between `before` and this moment.
    The biggest by CPU come first, then the biggest by memory."""
    hz = 100
    with contextlib.suppress(Exception):
        hz = int(os.sysconf("SC_CLK_TCK")) or 100
    whole = max(0.01, secs) * hz * max(1, cpu_count)
    rows = []
    for key, (name, ticks, mem) in _process_ticks().items():
        if key[0] == str(os.getpid()):
            continue  # this measurement itself
        used = max(0, ticks - before[key][1]) if key in before else ticks
        rows.append((min(100.0, 100.0 * used / whole), mem, name, key[0]))
    rows.sort(key=lambda r: (-r[0], -r[1], r[2]))
    top = rows[:5]
    top += sorted(rows[5:], key=lambda r: -r[1])[:3]
    out = []
    for cpu, mem, name, pid in top:
        row = {"name": name, "cpu": round(cpu, 1), "mem": mem}
        app = _process_app(pid)
        if app:
            row["app"] = app
        out.append(row)
    return out


def metrics_payload(extra_services=()):
    """Live host metrics for the Machines pages (stdlib only, names and numbers only)."""
    cpu_count = os.cpu_count() or 1
    try:
        with open("/proc/loadavg") as f:
            load = [float(x) for x in f.read().split()[:3]]
    except OSError, ValueError:
        load = [0.0, 0.0, 0.0]
    try:
        with open("/proc/uptime") as f:
            uptime = int(float(f.read().split()[0]))
    except OSError, ValueError, IndexError:
        uptime = 0
    hostname = ""
    try:
        import socket

        hostname = socket.gethostname()[:120]
    except OSError:
        pass
    distro = ""
    if not PATCH_IN_CONTAINER:  # there the file names the image's system, not the server's
        with contextlib.suppress(OSError):
            distro = read_kv("/etc/os-release").get("PRETTY_NAME", "")[:120]
    mem = _metrics_mem()
    ticks, began = _process_ticks(), time.monotonic()
    cpu = _metrics_cpu()  # takes a second: the programs are measured over the same one
    processes = _metrics_processes(ticks, time.monotonic() - began, cpu_count)
    return {
        "schema": 1,
        "ts": int(time.time()),
        "host": {
            "name": hostname,
            "os": distro,
            "vcpus": cpu_count,
            "ram_total": mem["total"],
            "uptime": uptime,
        },
        "cpu": cpu,
        "mem": mem,
        "disk": _metrics_disk(),
        "load": {"one": load[0], "five": load[1], "fifteen": load[2]},
        "processes": processes,
        "services": _metrics_services(extra_services),
    }


# ---------------------------------------------------------------- drives and pools
DRIVES_SEEN = "/run/opsdesk-drives.json"  # last readings, for a drive that sleeps now
DRIVES_PATH = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin"
DRIVES_VIRTUAL = re.compile(r"qemu|vmware|virtual|vbox|virtio|msft|xen|amazon elastic|google", re.I)


def _drives_tool(name):
    return shutil.which(name, path=DRIVES_PATH)


def _drives_sys(dev, name):
    return (_patch_read_text("/sys/block/%s/%s" % (dev, name)) or "").strip()


def drives_list():
    """Whole disks this machine has: name, model, size, kind, and whether they are made up by a hypervisor."""
    out = []
    try:
        names = sorted(os.listdir("/sys/block"))
    except OSError:
        return out
    for dev in names:
        if not re.fullmatch(r"sd[a-z]+|nvme\d+n\d+|vd[a-z]+|xvd[a-z]+|hd[a-z]+", dev):
            continue
        size = _drives_sys(dev, "size")
        if not size.isdigit() or not int(size) or _drives_sys(dev, "removable") == "1":
            continue
        model = " ".join((_drives_sys(dev, "device/vendor") + " " + _drives_sys(dev, "device/model")).split())
        virtual = dev[0] in "vx" or bool(DRIVES_VIRTUAL.search(model))
        kind = (
            "NVMe"
            if dev.startswith("nvme")
            else "HDD"
            if _drives_sys(dev, "queue/rotational") == "1"
            else "SSD"
        )
        out.append({
            "dev": dev, "model": re.sub(r"^ATA ", "", model)[:60], "size": int(size) * 512,
            "kind": "virtual" if virtual else kind,
        })  # fmt: skip
    return out[:40]


def drive_judge(d, j, was_hot=False):
    """Fill a drive in from smartctl's JSON: temperature, hours, life left, and what is wrong with it.
    `tone` is ok, warn (look at it) or bad (replace it)."""
    bad, warn = [], []
    d["model"] = str(j.get("model_name") or d["model"])[:60]
    d["temp"] = (j.get("temperature") or {}).get("current")
    d["hours"] = (j.get("power_on_time") or {}).get("hours")
    used = (j.get("endurance_used") or {}).get("current_percent")
    passed = (j.get("smart_status") or {}).get("passed")
    if passed is False:
        bad.append("the drive itself reports that it is failing")
    raw = {}
    for a in (j.get("ata_smart_attributes") or {}).get("table") or []:
        # vendors pack other counters in the high bytes: the count is the low 32 bits
        raw[a.get("id")] = int((a.get("raw") or {}).get("value") or 0) & 0xFFFFFFFF
        if a.get("when_failed") == "now":
            bad.append("%s is below the maker's limit" % str(a.get("name")).replace("_", " ").lower())
    for ident, text in (
        (197, "%d sectors can't be read reliably"),
        (198, "%d sectors can't be read at all"),
        (5, "%d damaged sectors were replaced by spares"),
        (187, "%d reads failed for good"),
    ):
        if raw.get(ident):
            warn.append(text % raw[ident])
    nv = j.get("nvme_smart_health_information_log") or {}
    if nv:
        used = nv.get("percentage_used", used)
        flags = int(nv.get("critical_warning") or 0)
        for bit, text in ((1, "it is out of spare space"), (4, "it is no longer reliable"),
                          (8, "it became read-only"), (16, "its backup power failed")):  # fmt: skip
            if flags & bit:
                bad.append(text)
        if nv.get("media_errors"):
            warn.append("%d errors reading or writing" % int(nv["media_errors"]))
    if used is not None:
        d["life"] = max(0, 100 - int(used))
        if d["life"] <= 10:
            warn.append("%d%% of its rated life is left" % d["life"])
    limit = {"HDD": 55, "SSD": 70}.get(d["kind"], 80)
    d["hot"] = bool(d["temp"] and int(d["temp"]) >= (limit - 5 if was_hot else limit))
    if d["hot"]:
        warn.append("it is hot: %d °C" % int(d["temp"]))
    d["problems"] = bad + warn
    d["tone"] = "bad" if bad else "warn" if warn else "ok" if passed or nv or raw else "unknown"
    return d


def drives_status():
    """Every drive's health, and the state of RAID arrays and ZFS or btrfs pools. Reading does not wake a
    drive that sleeps: its last readings are shown."""
    tool, drives = _drives_tool("smartctl"), drives_list()
    try:
        seen = dict(json.loads(_patch_read_text(DRIVES_SEEN, cap=1 << 20) or "{}"))
    except ValueError:
        seen = {}
    for d in drives:
        d.update({"tone": "unknown", "problems": []})
        if d["kind"] == "virtual" or not tool:
            continue
        try:
            r = run([tool, "-n", "standby", "-i", "-H", "-A", "-j", "/dev/" + d["dev"]], timeout=20)
            j = json.loads(r.stdout or "{}")
        except subprocess.TimeoutExpired:
            d.update(tone="warn", problems=["it did not answer within 20 seconds"])
            continue
        except ValueError:
            j = {}
        said = " ".join(str(m.get("string")) for m in (j.get("smartctl") or {}).get("messages") or [])
        key = "%s %s" % (d["dev"], d["size"])
        data = (
            j.get("smart_status")
            or j.get("ata_smart_attributes")
            or j.get("nvme_smart_health_information_log")
        )
        resting = "STANDBY" in said.upper() or "SLEEP" in said.upper()
        if resting or (not data and r.returncode & 2 and key in seen):
            d.update(seen.get(key) or {}, dev=d["dev"], asleep=True)
        elif data:
            seen[key] = dict(drive_judge(d, j, (seen.get(key) or {}).get("hot")))
        elif said:
            d["note"] = said[:160]
    if tool and drives:
        with contextlib.suppress(OSError), open(DRIVES_SEEN, "w") as f:
            json.dump(seen, f)
    return {"tool": bool(tool), "drives": drives, "pools": pools_status()}


def parse_mdstat(text):
    """RAID arrays in /proc/mdstat: which lack a disk, and how far a rebuild is."""
    out = []
    for m in re.finditer(r"^(md\S+) : (\S+)(?: \(\S+\))? (raid\d+|linear)?(.*(?:\n[ \t]+.*)*)", text, re.M):
        name, state, level, rest = m.groups()
        slots = re.search(r"\[([U_]+)\]", rest)
        doing = re.search(r"(recovery|resync|reshape|check)\s*=\s*([\d.]+)%", rest)
        missing = slots.group(1).count("_") if slots else 0
        detail = "%d of %d disks missing" % (missing, len(slots.group(1))) if missing else "All disks in use"
        if doing:
            detail += ", %s %s%%" % (
                "rebuilding" if doing.group(1) == "recovery" else doing.group(1),
                doing.group(2),
            )
        out.append({
            "name": name, "type": level or "RAID", "detail": detail,
            "tone": "bad" if missing or state != "active" else "ok",
        })  # fmt: skip
    return out


def parse_zpools(text):
    """`zpool list -H -o name,health,capacity`."""
    out = []
    for line in text.splitlines():
        p = line.split("\t")
        if len(p) >= 2:
            fine = p[1] == "ONLINE"
            what = (
                "All disks in use"
                if fine
                else {"DEGRADED": "A disk is missing or failing"}.get(p[1], p[1].lower())
            )
            full = ", %s full" % p[2] if len(p) > 2 and p[2].endswith("%") else ""
            out.append({"name": p[0], "type": "ZFS", "detail": what + full, "tone": "ok" if fine else "bad"})
    return out


def parse_btrfs_errors(text):
    """`btrfs device stats MOUNT`: how many errors its disks have had."""
    return sum(int(m) for m in re.findall(r"_errs\s+(\d+)\s*$", text, re.M))


def _pool_run(argv):
    """A pool command's output, or None: one that hangs on a dead disk must not hold up the rest."""
    try:
        r = run(argv, timeout=20)
    except subprocess.TimeoutExpired:
        return None
    return r.stdout if r.returncode == 0 else None


def pools_status():
    out = parse_mdstat(_patch_read_text("/proc/mdstat") or "")
    zpool = _drives_tool("zpool")
    if zpool:
        zfs = parse_zpools(_pool_run([zpool, "list", "-H", "-o", "name,health,capacity"]) or "")
        for p in zfs:  # errors that did not take a disk out
            if p["tone"] == "ok":
                text = _pool_run([zpool, "status", "-x", p["name"]])
                if text and "is healthy" not in text:
                    m = re.search(r"status: (.+?)(?:\n\s*action:|\n\s*\n|$)", text, re.S)
                    p.update(tone="warn", detail=" ".join(m.group(1).split())[:200] if m else "It has errors")
        out += zfs
    btrfs, done = _drives_tool("btrfs"), set()
    for line in (_patch_read_text("/proc/mounts") or "").splitlines() if btrfs else []:
        p = line.split()
        if len(p) > 2 and p[2] == "btrfs" and p[0] not in done:
            done.add(p[0])
            errors = parse_btrfs_errors(_pool_run([btrfs, "device", "stats", p[1]]) or "")
            out.append({
                "name": p[1], "type": "btrfs", "tone": "warn" if errors else "ok",
                "detail": "%d errors on its disks" % errors if errors else "No errors",
            })  # fmt: skip
    return out[:20]


PYTHON_DIR = "/opt/opsdesk/python"
PYTHON_LINKS = "/usr/local/bin"
PYTHON_SOURCE = "https://github.com/astral-sh/python-build-standalone/releases/download/"


def _python_versions():
    """{system, latest, supported}: the distribution's own Python and the one OpsDesk keeps beside it."""
    system = ""
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        r = run(["/usr/bin/python3", "-V"], timeout=20)
        system = (r.stdout or "").strip().rpartition(" ")[2] if r.returncode == 0 else ""
    done = []
    with contextlib.suppress(OSError):
        for name in os.listdir(PYTHON_DIR):
            text = _patch_read_text(os.path.join(PYTHON_DIR, name, "OPSDESK_VERSION")) or ""
            if re.fullmatch(r"\d+\.\d+\.\d+", text.strip()):
                done.append(text.strip())
    done.sort(key=lambda v: [int(x) for x in v.split(".")])
    machine = os.uname().machine
    loader = {"x86_64": "/lib64/ld-linux-x86-64.so.2", "aarch64": "/lib/ld-linux-aarch64.so.1"}.get(machine)
    ok = bool(loader and os.path.exists(loader)) and not PATCH_IN_CONTAINER
    return {"system": system, "latest": done[-1] if done else "", "supported": ok}


def _python_download(url, sha256, path):
    import urllib.request

    digest, size = hashlib.sha256(), 0
    with urllib.request.urlopen(url, timeout=60) as r, open(path, "wb") as f:  # noqa: S310 - checked https URL
        while chunk := r.read(1 << 20):
            size += len(chunk)
            if size > 300 << 20:
                die("the Python download is larger than expected")
            digest.update(chunk)
            f.write(chunk)
    if digest.hexdigest() != sha256:
        die("the Python download does not match its checksum, so it was not used")


def cmd_holds_release(_):
    """Nothing stays held back from updates: release every apt hold. Packages the update plan leaves
    out are only held during a run, under the same lock, so a run is never disturbed."""
    if not os.path.exists(APT_MARK):
        die("this system has no apt")
    with _patch_host_lock():
        r = run([APT_MARK, "showhold"], timeout=60)
        names = patch_parse_holds(r.stdout) if r.returncode == 0 else []
        if names:
            r = run([APT_MARK, "unhold", *names], timeout=60)
            if r.returncode != 0:
                die("the holds could not be released: %s" % (r.stderr or r.stdout or "").strip()[-200:])
    print(json.dumps({"ok": True, "released": names}))


def cmd_python_latest(_):
    """Install or update the latest stable Python beside the system's own, as pythonX.Y in
    /usr/local/bin. /usr/bin/python3 belongs to the distribution (apt needs it): never touched."""
    try:
        req = json.loads(stdin_read(1 << 16).decode("utf-8", "replace") or "{}")
        version = str(req.get("version") or "")
        build = (req.get("builds") or {}).get(os.uname().machine) or {}
    except ValueError, AttributeError:
        die("bad Python request")
    url, sha256 = str(build.get("url") or ""), str(build.get("sha256") or "")
    have = _python_versions()
    if not have["supported"] or not build:
        die("there is no ready-made Python for this system")
    if not re.fullmatch(r"\d+\.\d+\.\d+", version) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
        die("bad Python request")
    if not url.startswith(PYTHON_SOURCE):
        die("Python may only come from %s" % PYTHON_SOURCE)
    minor = version.rpartition(".")[0]
    home, link = os.path.join(PYTHON_DIR, minor), os.path.join(PYTHON_LINKS, "python" + minor)
    target = os.path.join(home, "bin", "python" + minor)
    if os.path.lexists(link) and (not os.path.islink(link) or os.readlink(link) != target):
        die("%s is already there and is not OpsDesk's, so it was left alone" % link)
    with _patch_host_lock():
        os.makedirs(PYTHON_DIR, mode=0o755, exist_ok=True)
        if shutil.disk_usage(PYTHON_DIR).free < 600 << 20:
            die("not enough free space for Python (600 MB needed)")
        tmp = tempfile.mkdtemp(prefix=".new-", dir=PYTHON_DIR)
        old = tmp + "-old"
        try:
            archive, new = os.path.join(tmp, "python.tar.gz"), os.path.join(tmp, "python")
            _python_download(url, sha256, archive)
            r = run(["tar", "-xzf", archive, "-C", tmp, "--no-same-owner"], timeout=300)
            if r.returncode != 0:
                die("Python could not be unpacked: %s" % (r.stderr or "").strip()[-200:])
            exe = os.path.join(new, "bin", "python" + minor)
            r = run([exe, "-I", "-c", "import ssl, sqlite3, sys; print(sys.version.split()[0])"], timeout=60)
            if r.returncode != 0 or r.stdout.strip() != version:
                die("the new Python does not run here: %s" % (r.stderr or r.stdout or "").strip()[-200:])
            with open(os.path.join(new, "OPSDESK_VERSION"), "w") as f:
                f.write(version + "\n")
            os.chmod(new, 0o755)  # noqa: S103 - programs every user may run
            if os.path.lexists(home):
                os.rename(home, old)
            try:
                os.rename(new, home)
            except OSError:
                if os.path.lexists(old):
                    os.rename(old, home)
                raise
            if not os.path.lexists(link):
                os.symlink(target, link)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
            shutil.rmtree(old, ignore_errors=True)
    print(json.dumps({"ok": True, "version": version, "command": "python" + minor}))


def cmd_drives_setup(_):
    """Install the program that reads a drive's own health report (Debian and Ubuntu)."""
    if _drives_tool("smartctl"):
        print(json.dumps({"ok": True, "already": True}))
        return
    distro, _kv = _patch_distro()
    if distro not in ("debian", "ubuntu") or PATCH_IN_CONTAINER:
        die("OpsDesk can only install smartmontools on Debian and Ubuntu. Install it there yourself.")
    _patch_apt_update()
    r = run([APT_GET, "install", "-y", "--no-install-recommends", "smartmontools"], timeout=300)
    if r.returncode != 0 or not _drives_tool("smartctl"):
        die("smartmontools was not installed: %s" % (r.stderr or r.stdout or "").strip()[-300:])
    print(json.dumps({"ok": True, "already": False}))


def cmd_metrics(args):
    extra = []
    for a in args or ():
        if a.startswith("services="):
            extra = [x.strip() for x in a[len("services=") :].split(",") if x.strip()]
    print(json.dumps(metrics_payload(extra), sort_keys=True))


def cmd_patch_status(_):
    have_digest = None
    try:
        raw = stdin_read(16 * 1024).decode("utf-8", "replace")
        data = json.loads(raw) if raw.strip() else {}
        if isinstance(data, dict) and isinstance(data.get("installed_digest"), str):
            have_digest = data["installed_digest"]
    except ValueError, UnicodeError:
        have_digest = None
    print(json.dumps(_patch_status_payload(have_digest)))


_PATCH_APT_LOCK_WAIT = 90
_PATCH_APT_LOCK_MARKERS = ("Could not get lock", "Unable to lock", "held by process")


def _patch_apt_update(timeout=600):
    """apt-get update, waiting out a lock held by another package tool (apt-daily, a
    concurrent dry-run, a previous run). apt has no lock timeout for the lists lock, so
    retry while the error names one instead of failing the user's install immediately."""
    deadline = time.monotonic() + _PATCH_APT_LOCK_WAIT
    while True:
        r = run([APT_GET, "update"], timeout=timeout)
        if r.returncode == 0:
            with contextlib.suppress(OSError), open(PATCH_APT_STAMP, "w"):
                pass
            return r
        text = (r.stderr or "") + (r.stdout or "")
        if any(m in text for m in _PATCH_APT_LOCK_MARKERS) and time.monotonic() < deadline:
            time.sleep(2)
            continue
        return r


def cmd_patch_refresh(_):
    if PATCH_IN_CONTAINER:  # the image has no apt; the status says why and how to manage the server
        print(json.dumps({"ok": True}))
        return
    r = _patch_apt_update()
    if r.returncode != 0:
        die("apt-get update failed: %s" % (r.stderr or "").strip()[-300:])
    print(json.dumps({"ok": True}))


def _patch_policy_from_stdin():
    raw = stdin_read(1 << 20).decode("utf-8", "replace")
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        die("patching policy is not valid JSON")
    try:
        return patch_validate_policy(data)
    except ValueError as e:
        die(str(e))


def _patch_write_policy(policy):
    distro, _kv = _patch_distro()
    dropins = [
        os.path.join(PATCH_DROPIN_DIR, t + ".d", "51opsdesk-patching.conf")
        for t in ("apt-daily.timer", "apt-daily-upgrade.timer")
    ]
    # Container stacks targets are decided up front so the backup below
    # covers every file this apply replaces (apt conf, drop-ins, stack units).
    stacks_policy = policy.get("stacks") or {}
    stack_units = [
        os.path.join(PATCH_DROPIN_DIR, "opsdesk-stack-update.service"),
        os.path.join(PATCH_DROPIN_DIR, "opsdesk-stack-update.timer"),
    ]
    targets = [PATCH_APT_CONF] + dropins + ([PATCH_STACKS_CONF] + stack_units if stacks_policy else [])
    written, removed = [], []
    backup_dir = _patch_backup(targets)
    _patch_atomic_write(PATCH_APT_CONF, patch_render_apt_conf(policy, distro))
    written.append(PATCH_APT_CONF)
    if policy["os_updates"] == "off":
        for p in dropins:
            if os.path.exists(p):
                os.unlink(p)
                removed.append(p)
    else:
        text = patch_render_timer_dropin(policy)
        for p in dropins:
            _patch_atomic_write(p, text)
            written.append(p)
    # Container stacks (phase 4): rendered policy + app-owned update units.
    if stacks_policy:
        _patch_atomic_write(PATCH_STACKS_CONF, json.dumps(stacks_policy, indent=1, sort_keys=True) + "\n")
        written.append(PATCH_STACKS_CONF)
        if patch_stacks_timer_needed(stacks_policy):
            _patch_install_script()
            svc_text, timer_text = patch_render_stack_units(policy)
            _patch_atomic_write(stack_units[0], svc_text)
            _patch_atomic_write(stack_units[1], timer_text)
            written += stack_units
        else:
            for p in stack_units:
                if os.path.exists(p):
                    os.unlink(p)
                    removed.append(p)
    notes = []
    if policy["os_updates"] != "off" and not os.path.exists(UNATTENDED_UPGRADE):
        # apt's nightly timer does nothing without this package: the policy would look active and
        # never install anything.
        r = subprocess.run(
            [APT_GET, "-y", "--no-remove", "--no-install-recommends", "install", "unattended-upgrades"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env={**ENV, "DEBIAN_FRONTEND": "noninteractive"},
            timeout=600,
        )
        if r.returncode != 0 or not os.path.exists(UNATTENDED_UPGRADE):
            notes.append(
                "automatic updates will not run: unattended-upgrades could not be installed: %s"
                % ((r.stderr or r.stdout or "").strip()[-200:] or "unknown error")
            )
    if not _patch_systemctl_best_effort("daemon-reload"):
        notes.append("systemctl daemon-reload failed (files are written; timers pick them up next start)")
    _patch_systemctl_best_effort("restart", "apt-daily-upgrade.timer")
    if (
        stacks_policy
        and patch_stacks_timer_needed(stacks_policy)
        and not _patch_systemctl_best_effort("enable", "--now", "opsdesk-stack-update.timer")
    ):
        notes.append("could not enable opsdesk-stack-update.timer (units are written)")
    return {"ok": True, "written": written, "removed": removed, "backup_dir": backup_dir, "notes": notes}


def cmd_patch_policy_apply(_):
    if PATCH_IN_CONTAINER:
        die(PATCH_CONTAINER_REASON)
    print(json.dumps(_patch_write_policy(_patch_policy_from_stdin())))


def _patch_detect_payload():
    files = {}
    for p in (HANDMADE_20AUTO, HANDMADE_52KEEP, HANDMADE_DOCKER_SH, HANDMADE_DOCKER_TIMER):
        files[p] = _patch_read_text(p)
    for p in _patch_apt_extra_paths():
        files.setdefault(p, _patch_read_text(p))
    markers = []
    for root in STACK_ROOTS:
        try:
            entries = sorted(os.listdir(root))
        except OSError:
            continue
        for e in entries:
            if os.path.exists(os.path.join(root, e, STACK_MARKER)):
                markers.append(os.path.join(root, e))
    return {"files": files, "markers": markers}


def cmd_patch_detect(_):
    print(json.dumps(_patch_detect_payload()))


def cmd_patch_adopt(_):
    if PATCH_IN_CONTAINER:
        die(PATCH_CONTAINER_REASON)
    policy = _patch_policy_from_stdin()
    os_files = [p for p in (HANDMADE_20AUTO, HANDMADE_52KEEP) if os.path.exists(p)]
    os_files += patch_handmade_apt_extras({p: _patch_read_text(p) for p in _patch_apt_extra_paths()})
    docker_files = [p for p in (HANDMADE_DOCKER_SH, HANDMADE_DOCKER_TIMER) if os.path.exists(p)]
    # Adopting containers is part of adopt now (phase 4): the converted policy
    # carries the stacks settings, and the app's own timer replaces the old one.
    replaced = os_files + (docker_files if (policy.get("stacks") or {}).get("mode") else [])
    backup_dir = _patch_backup(replaced)
    if docker_files and (policy.get("stacks") or {}).get("mode"):
        _patch_systemctl_best_effort("disable", "--now", "docker-update.timer")
    result = _patch_write_policy(policy)
    removed = []
    for p in replaced:
        with contextlib.suppress(OSError):
            os.unlink(p)
            removed.append(p)
    result["removed"] = result.get("removed", []) + removed
    result["backup_dir"] = backup_dir or result.get("backup_dir", "")
    if docker_files and (policy.get("stacks") or {}).get("mode"):
        result["docker_timer_note"] = (
            "docker-update.timer disabled and its files removed; opsdesk-stack-update.timer installed"
        )
    elif docker_files:
        result["docker_timer_note"] = (
            "docker-update.timer left running (no stacks policy in the adopted policy)"
        )
    else:
        result["docker_timer_note"] = "no hand-made container automation found"
    print(json.dumps(result))


def cmd_patch_dryrun(args):
    mode = args[0] if args else ""
    if mode not in ("security", "all"):
        die("patch dry-run mode must be security or all")
    data = {}
    raw = stdin_read(1 << 16).decode("utf-8", "replace")
    if raw.strip():
        with contextlib.suppress(ValueError):
            data = json.loads(raw)
    excluded = data.get("excluded_packages") or []
    if PATCH_IN_CONTAINER:
        die(PATCH_CONTAINER_REASON)
    r = _patch_apt_update()
    if r.returncode != 0:
        die("apt-get update failed: %s" % (r.stderr or "").strip()[-300:])
    sim = _patch_simulation_now(excluded)
    pkgs = patch_filter_mode(sim, mode)
    sources = _patch_package_sources([p["name"] for p in pkgs])
    for p in pkgs:
        if sources.get(p["name"], p["name"]) != p["name"]:
            p["source"] = sources[p["name"]]
    print(
        json.dumps(
            {
                "mode": mode,
                "restarts": _patch_restarts(),
                "packages": pkgs,
                "removals": sim["removals"],
                "total": len(pkgs),
                "security_count": sum(1 for p in pkgs if p.get("security")),
                "digest": patch_dryrun_digest(pkgs, sim["removals"]),
                "free_root_mb": _patch_free_mb("/"),
                "free_boot_mb": _patch_free_mb(BOOT_DIR),
                "checked_at": int(time.time()),
            }
        )
    )


def patch_notes_since(text, current):
    """The part of a package's changelog that is newer than the installed version."""
    out = []
    for line in (text or "").splitlines():
        m = re.match(r"^\S+ \(([^)]+)\) ", line)
        if m and current and m.group(1) == current:
            break
        if line.strip() and not line.startswith(" -- "):
            out.append(line.rstrip())
    return "\n".join(out)[:1800]


def cmd_update_notes(_):
    """What changes in the waiting packages and where the images come from. Read-only: apt fetches the
    changelogs from the distribution, nothing is installed."""
    req = _patch_input_json()
    left, notes, sources, failed = time.monotonic() + 60, [], set(), 0
    wanted = [p for p in req.get("packages") or [] if isinstance(p, dict)][:40]
    names = [str(p.get("name") or "") for p in wanted]
    names = [n for n in names if re.fullmatch(r"[a-z0-9][a-z0-9.+-]{1,80}", n)]
    by_name = {str(p.get("name")): str(p.get("current") or "") for p in wanted}
    source_of = _patch_package_sources(names) if names else {}
    for name in names:
        source = source_of.get(name, name)
        if source in sources or len(notes) >= 14 or failed >= 3 or time.monotonic() > left:
            continue
        sources.add(source)
        try:
            r = run([APT_GET, "changelog", "-qq", name], timeout=12)
        except subprocess.TimeoutExpired:
            failed += 1
            continue
        if r.returncode == 0 and r.stdout.strip():
            notes.append({"package": name, "changes": patch_notes_since(r.stdout, by_name[name])})
        else:
            failed += 1
    images = []
    for image in [str(i) for i in req.get("images") or []][:20]:
        if not os.path.exists(DOCKER) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,250}", image):
            continue
        r = run([DOCKER, "image", "inspect", "-f", "{{json .Config.Labels}}", image], timeout=20)
        labels = {}
        with contextlib.suppress(ValueError):
            labels = (json.loads(r.stdout) if r.returncode == 0 else {}) or {}
        pre = "org.opencontainers.image."
        images.append({
            "image": image,
            "source": str(labels.get(pre + "source") or "")[:200],
            "version": str(labels.get(pre + "version") or "")[:80],
        })  # fmt: skip
    print(json.dumps({"packages": notes, "unread": len(set(source_of.get(n, n) for n in names)) - len(notes),
                      "images": images}))  # fmt: skip


def _patch_dpkg_locked():
    try:
        fd = os.open(DPKG_LOCK_FILE, os.O_RDWR)
    except OSError:
        return False
    try:
        try:
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return True
        with contextlib.suppress(OSError):
            fcntl.lockf(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


PATCH_LOCK_WAIT = 0  # seconds to wait for another change; opsdesk-remote raises it
_PATCH_LOCK_HELD = threading.local()


@contextlib.contextmanager
def _patch_host_lock():
    """The one lock for changes on this host. Taking it again inside it is fine."""
    if getattr(_PATCH_LOCK_HELD, "yes", False):
        yield
        return
    fd = os.open(PATCH_LOCK_FILE, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        deadline = time.monotonic() + PATCH_LOCK_WAIT
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    die("this server is busy with another change; try again when it has finished")
                time.sleep(0.5)
        _PATCH_LOCK_HELD.yes = True
        try:
            yield
        finally:
            _PATCH_LOCK_HELD.yes = False
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def _patch_auto_marks():
    r = run([APT_MARK, "showauto"], timeout=60)
    return set((r.stdout or "").split()) if r.returncode == 0 else set()


PATCH_RESULT_ID = re.compile(r"[a-f0-9]{16,64}")


def _patch_result_store(result_id, data):
    """Keep how a run ended in a root-only file, under the id OpsDesk gave. Only the newest is kept."""
    if not result_id:
        return
    try:
        os.makedirs(PATCH_RESULT_DIR, mode=0o700, exist_ok=True)
        os.chmod(PATCH_RESULT_DIR, 0o700)
        for name in os.listdir(PATCH_RESULT_DIR):
            os.unlink(os.path.join(PATCH_RESULT_DIR, name))
        _patch_atomic_write(os.path.join(PATCH_RESULT_DIR, result_id + ".json"), json.dumps(data), 0o600)
    except OSError as e:
        with contextlib.suppress(OSError):
            err_write("the run's result could not be kept: %s\n" % e)


@contextlib.contextmanager
def _patch_keep_failure(result_id):
    try:
        yield
    except BaseException as e:
        _patch_result_store(result_id, {"ok": False, "error": str(e)[:2000]})
        raise


def _patch_answer(result_id, result):
    """Store first, print second: OpsDesk may be gone, and a dead stdout must not matter."""
    _patch_result_store(result_id, {"ok": True, "result": result})
    with contextlib.suppress(OSError):
        print(json.dumps(result), flush=True)


def cmd_patch_result(_):
    """How the run with this id ended, or that a run is still going. Reads only."""
    result_id = str(_patch_input_json().get("id") or "")
    if not PATCH_RESULT_ID.fullmatch(result_id):
        die("not a run id")
    running, found = False, None
    with contextlib.suppress(OSError):
        fd = os.open(PATCH_LOCK_FILE, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            running = True
        finally:
            os.close(fd)
    path = os.path.join(PATCH_RESULT_DIR, result_id + ".json")
    with contextlib.suppress(OSError, ValueError), open(path) as f:
        found = json.load(f)
    print(json.dumps({"running": running, "result": found}))


def cmd_patch_run(args):
    mode = args[0] if args else ""
    if mode not in ("security", "all"):
        die("patch run mode must be security or all")
    raw = stdin_read(1 << 16).decode("utf-8", "replace")
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        die("patch run request is not valid JSON")
    expected = str(data.get("digest") or "")
    excluded = data.get("excluded_packages") or []
    if PATCH_IN_CONTAINER:
        die(PATCH_CONTAINER_REASON)
    result_id = str(data.get("result_id") or "")
    if not PATCH_RESULT_ID.fullmatch(result_id):
        result_id = ""
    if result_id:
        # OpsDesk may go away in the middle (this run can restart Docker): carry on without it.
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    with _patch_host_lock(), _patch_keep_failure(result_id):
        if _patch_dpkg_locked():
            die("dpkg is locked (another package operation is running); try again later")
        if _patch_free_mb("/") < 512:
            die("not enough free space on / for an update run")
        r = _patch_apt_update()
        if r.returncode != 0:
            die("apt-get update failed: %s" % (r.stderr or "").strip()[-300:])
        before = set()
        rh = run([APT_MARK, "showhold"], timeout=60)
        if rh.returncode == 0:
            before = set(patch_parse_holds(rh.stdout))
        held_now = [n for n in excluded if n not in before]
        started = time.monotonic()
        try:
            for n in held_now:
                run([APT_MARK, "hold", n], timeout=60)
            r = run([APT_GET, "-s", "dist-upgrade"], timeout=300)
            if r.returncode != 0:
                die("apt simulation failed")
            distro, _kv = _patch_distro()
            sim = patch_parse_simulation(r.stdout, distro)
            plan = patch_filter_mode(sim, mode)
            digest = patch_dryrun_digest(plan, sim["removals"])
            if not expected or digest != expected:
                die("dryrun_changed: the update plan changed since you confirmed it; review the new dry run")
            engine = [p["name"] for p in plan if p["name"] in PATCH_ENGINE_PACKAGES]
            if engine and not data.get("engine_ack"):
                die(
                    "engine consent required: %s are Docker engine packages; confirm explicitly"
                    % ", ".join(engine)
                )
            health_before = _patch_health_snapshot()
            env = dict(ENV)
            env["DEBIAN_FRONTEND"] = "noninteractive"
            auto_marks = None
            if mode == "security":
                # Exactly the versions that were confirmed. Never unattended-upgrade: it installs what
                # the host's own settings allow, which may be every update.
                if not plan:
                    die("there are no security updates to install; nothing was changed")
                exact = ["%s=%s" % (p["name"], p["new"]) for p in plan]
                r = run([APT_GET, "-s", "--no-remove", "install", *exact], timeout=300)
                if r.returncode != 0:
                    die("apt could not plan these security updates; nothing was installed")
                extra = {p["name"] for p in patch_parse_simulation(r.stdout, distro)["packages"]}
                extra -= {p["name"] for p in plan}
                if extra:  # apt would pull in something nobody confirmed
                    die(
                        "nothing was installed: these security updates also need %s, which is not in the "
                        "plan you confirmed; install all updates instead" % ", ".join(sorted(extra))
                    )
                auto_marks = _patch_auto_marks()
                argv = [
                    APT_GET,
                    "-y",
                    "--no-remove",
                    "-o",
                    "Dpkg::Options::=--force-confdef",
                    "-o",
                    "Dpkg::Options::=--force-confold",
                    "install",
                    *exact,
                ]
            else:
                argv = [
                    APT_GET,
                    "-y",
                    "-o",
                    "Dpkg::Options::=--force-confdef",
                    "-o",
                    "Dpkg::Options::=--force-confold",
                    "dist-upgrade",
                ]
            r = subprocess.run(
                argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, timeout=1800, cwd="/"
            )
            excerpt = ((r.stdout or "") + (r.stderr or "")).strip()[-4000:]
            if auto_marks is not None:
                # Naming a package marks it as wanted by hand: put back what apt may remove later.
                back = [p["name"] for p in plan if p["name"] in auto_marks or not p.get("current")]
                if back:
                    run([APT_MARK, "auto", *back], timeout=60)
            if r.returncode != 0:
                die("update run failed: %s" % excerpt[-500:])
            health_after = _patch_health_snapshot()
            _patch_answer(
                result_id,
                {
                    "ok": True,
                    "mode": mode,
                    "changed": [p["name"] for p in plan],
                    "removals": [x["name"] for x in sim["removals"]],
                    "duration_secs": int(time.monotonic() - started),
                    "excerpt": excerpt,
                    "restarts": _patch_restarts(),
                    "pre_post": {
                        "before": health_before,
                        "after": health_after,
                        "regressions": patch_health_regressions(health_before, health_after),
                    },
                },
            )
        finally:
            for n in held_now:
                run([APT_MARK, "unhold", n], timeout=60)


def patch_parse_list_timers(text):
    """`systemctl list-timers` output -> {unit: next_epoch} from NEXT column lines."""
    out = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0] not in ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"):
            continue
        unit = next((p for p in parts if p.endswith(".timer")), "")
        if not unit:
            continue
        try:
            ts = int(time.mktime(time.strptime(parts[1] + " " + parts[2], "%Y-%m-%d %H:%M:%S")))
        except ValueError:
            continue
        out[unit] = ts
    return out


def patch_parse_compose_ls(text):
    """`docker compose ls --format json` -> [{name, status, config_file}]."""
    try:
        data = json.loads(text or "null")
    except ValueError:
        return []
    out = []
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        cfg = str(item.get("ConfigFiles") or "").split(",")[0].strip()
        out.append(
            {"name": str(item.get("Name") or ""), "status": str(item.get("Status") or ""), "config_file": cfg}
        )
    return out


def patch_parse_compose_ps(text):
    """`docker compose ps --format json` (one JSON object per line, or array)."""
    text = (text or "").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
        return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else [data]
    except ValueError:
        out = []
        for line in text.splitlines():
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if isinstance(d, dict):
                out.append(d)
        return out


def patch_parse_imagetools_digest(text):
    """`docker buildx imagetools inspect` output -> manifest digest ('' if none)."""
    m = re.search(r"(?m)^Digest:\s*(sha256:[0-9a-f]{64})", text or "")
    return m.group(1) if m else ""


def patch_stack_is_aio(images):
    for i in images or []:
        s = str(i).lower()
        if "mastercontainer" in s and ("nextcloud" in s or "aio" in s):
            return True
    return False


def patch_health_regressions(before, after):
    """New failures between two health snapshots {failed_units, unhealthy_containers}."""
    b, a = before or {}, after or {}
    return {
        "units": sorted(set(a.get("failed_units") or []) - set(b.get("failed_units") or [])),
        "containers": sorted(
            set(a.get("unhealthy_containers") or []) - set(b.get("unhealthy_containers") or [])
        ),
    }


def patch_parse_failed_units(text):
    out = []
    for line in (text or "").splitlines():
        parts = line.split()
        if parts and parts[0] not in ("UNIT", "●"):
            out.append(parts[0])
        elif parts and parts[0] == "●" and len(parts) > 1:
            out.append(parts[1])
    return out


def _patch_remote_script_path():
    """Where opsdesk-remote lives here: the package copy on the server, the
    installed copy on a managed host."""
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (
        os.path.normpath(os.path.join(here, "..", "bin", "opsdesk-remote")),
        "/usr/local/lib/opsdesk/opsdesk-remote",
        "/usr/lib/opsdesk-vpn/bin/opsdesk-remote",
    ):
        if os.path.exists(cand):
            return cand
    return "/usr/local/lib/opsdesk/opsdesk-remote"


def _patch_install_script():
    """Agentless hosts run this script from a stream. The stack timer needs a file, so write
    one copy of the streamed source (the only thing ever left on such a host)."""
    src = globals().get("OPSDESK_SOURCE")
    if not src:
        return
    path = "/usr/local/lib/opsdesk/opsdesk-remote"
    with contextlib.suppress(OSError), open(path, "rb") as f:
        if f.read() == src:
            return
    _patch_atomic_write(path, src.decode("utf-8"), mode=0o755)


STACK_MODES = ("auto", "notify", "manual", "off")
# auto: the timer pulls and recreates. notify: the timer only checks the registry
# (shown on the host page and as an Overview finding). manual/off: the timer skips it;
# "Update now" still works for manual.
STACK_SETTLE_SECONDS = 60


def patch_stacks_timer_needed(stacks_policy):
    """The stack timer runs when anything is auto or notify (policy default or per stack)."""
    modes = [stacks_policy.get("mode") or "auto", *(stacks_policy.get("per_stack") or {}).values()]
    return any(m in ("auto", "notify") for m in modes)


def patch_stack_trouble(ps_text):
    """(bad, starting) from `docker compose ps --all --format json` (an array or one object
    per line): container names that are crashed/unhealthy, and whether any is still starting.
    One-shot containers that exited 0 are fine."""
    text = (ps_text or "").strip()
    rows = []
    try:
        data = json.loads(text) if text else []
        rows = data if isinstance(data, list) else [data]
    except ValueError:
        for line in text.splitlines():
            with contextlib.suppress(ValueError):
                rows.append(json.loads(line))
    bad, starting = [], False
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("Name") or row.get("Service") or "?")
        state = str(row.get("State") or "").lower()
        health = str(row.get("Health") or "").lower()
        if health == "starting":
            starting = True
        elif (
            health == "unhealthy"
            or state in ("restarting", "dead")
            or (state == "exited" and int(row.get("ExitCode") or 0) != 0)
        ):
            bad.append(name)
    return sorted(bad), starting


def _patch_stack_bad_now(cfg):
    r = run([DOCKER, "compose", "-f", cfg, "ps", "--all", "--format", "json"], timeout=60)
    if r.returncode != 0:
        return [], False
    return patch_stack_trouble(r.stdout)


def _patch_stack_settle(cfg, seconds):
    """Containers that are still bad after the stack had `seconds` to come up."""
    start = time.monotonic()
    while True:
        bad, starting = _patch_stack_bad_now(cfg)
        waited = time.monotonic() - start
        if not bad and not starting:
            return []
        if waited >= seconds or (bad and not starting and waited >= 15):
            return bad
        time.sleep(5)


def _patch_image_id(image):
    r = run([DOCKER, "image", "inspect", "-f", "{{.Id}}", image], timeout=60)
    return r.stdout.strip() if r.returncode == 0 else ""


def patch_render_stack_units(policy, script_path=None):
    """(service_text, timer_text) for opsdesk-stack-update from the stacks policy."""
    p = patch_validate_policy(policy)
    hours = int((p.get("stacks") or {}).get("interval_hours") or 4)
    service = (
        "[Unit]\nDescription=OpsDesk VPN container stack updates\n"
        "After=docker.service\n\n"
        f"[Service]\nType=oneshot\nExecStart={script_path or _patch_remote_script_path()} --timer\n"
    )
    timer = (
        "[Unit]\nDescription=OpsDesk VPN container stack updates\n\n[Timer]\n"
        "OnUnitActiveSec=%dh\nRandomizedDelaySec=10min\nPersistent=true\nUnit=opsdesk-stack-update.service\n\n"
        "[Install]\nWantedBy=timers.target\n" % hours
    )
    return service, timer


def _patch_health_snapshot():
    failed = []
    r = run([SYSTEMCTL, "--failed", "--no-legend", "--plain"], timeout=60)
    if r.returncode == 0:
        failed = patch_parse_failed_units(r.stdout)
    unhealthy = []
    if not os.path.exists(DOCKER):
        return {"failed_units": failed, "unhealthy_containers": unhealthy}
    r = run([DOCKER, "ps", "--format", "{{.Names}} {{.Status}}"], timeout=60)
    if r.returncode == 0:
        for line in r.stdout.splitlines():
            name, _, status = line.partition(" ")
            if "(unhealthy)" in status or status.startswith(("Exited", "Restarting", "Dead")):
                unhealthy.append(name)
    return {"failed_units": failed, "unhealthy_containers": unhealthy}


def _patch_digest_cache():
    try:
        with open(PATCH_DIGEST_CACHE) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:  # noqa: BLE001 - a bad cache is just a cache miss
        return {}


def _patch_registry_digest(image, cache, local=""):
    """The registry's digest. A remembered answer counts only for the image that was installed when it
    was asked: after an update the old answer would call the new image outdated."""
    hit = cache.get(image) or {}
    now = int(time.time())
    same = local in (hit.get("local"), hit.get("digest"))
    if same and hit.get("digest") and now - int(hit.get("checked_at") or 0) < PATCH_DIGEST_TTL:
        return hit["digest"], int(hit["checked_at"])
    r = run([DOCKER, "buildx", "imagetools", "inspect", image], timeout=120)
    digest = patch_parse_imagetools_digest(r.stdout) if r.returncode == 0 else ""
    if digest:
        cache[image] = {"digest": digest, "checked_at": now, "local": local}
        try:
            os.makedirs(os.path.dirname(PATCH_DIGEST_CACHE), exist_ok=True)
            with open(PATCH_DIGEST_CACHE, "w") as f:
                f.write(json.dumps(cache, indent=1, sort_keys=True) + "\n")
        except OSError:
            pass
    return digest, now


def _patch_local_digest(image):
    r = run([DOCKER, "image", "inspect", "-f", '{{join .RepoDigests ","}}', image], timeout=60)
    if r.returncode != 0:
        return ""
    for part in r.stdout.strip().split(","):
        if "@sha256:" in part:
            return "sha256:" + part.rsplit("@sha256:", 1)[-1].strip()
    return ""


def _patch_compose_file(stack_dir, known=""):
    if known and os.path.exists(known):
        return known
    for name in ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"):
        cand = os.path.join(stack_dir, name)
        if os.path.exists(cand):
            return cand
    return ""


def _patch_stacks_status(stacks_policy):
    if not os.path.exists(DOCKER):
        return {"stacks": []}
    stacks_policy = stacks_policy or {}
    protected_list = list(stacks_policy.get("protected") or [])
    per_stack = stacks_policy.get("per_stack") or {}
    mode_default = stacks_policy.get("mode") or "auto"
    cache = _patch_digest_cache()
    stacks = []
    seen = set()
    r = run([DOCKER, "compose", "ls", "--all", "--format", "json"], timeout=60)
    discovered, running = [], set()
    if r.returncode == 0:
        for item in patch_parse_compose_ls(r.stdout):
            cfg = item.get("config_file") or ""
            if cfg:
                discovered.append((os.path.dirname(cfg), cfg))
                if re.search(r"running|restarting", item.get("status") or ""):
                    running.add(os.path.realpath(os.path.dirname(cfg)))
    # A project taken down is not listed at all: the folders under the stack roots are looked at too.
    for root in STACK_ROOTS:
        try:
            for entry in sorted(os.listdir(root)):
                d = os.path.join(root, entry)
                if os.path.isdir(d):
                    f = _patch_compose_file(d)
                    if f:
                        discovered.append((d, f))
        except OSError:
            continue
    for stack_dir, cfg in discovered:
        real = os.path.realpath(stack_dir)
        if real in seen:
            continue
        seen.add(real)
        images = []
        ri = run([DOCKER, "compose", "-f", cfg, "config", "--images"], timeout=120)
        names = (
            [ln.strip() for ln in (ri.stdout or "").splitlines() if ln.strip()] if ri.returncode == 0 else []
        )
        for img in names:
            local = _patch_local_digest(img)
            remote, checked = _patch_registry_digest(img, cache, local)
            images.append(
                {
                    "name": img,
                    "local_digest": local,
                    "registry_digest": remote,
                    "update_available": bool(local and remote and local != remote),
                    "checked_at": checked,
                }
            )
        marker = os.path.exists(os.path.join(stack_dir, STACK_MARKER))
        image_names = [i["name"] for i in images]
        if patch_stack_is_aio(image_names):
            protected, reason = True, "Nextcloud AIO mastercontainer detected"
        elif marker:
            protected, reason = True, ".no-auto-update marker present"
        elif stack_dir in protected_list:
            protected, reason = True, "marked protected in policy"
        else:
            protected, reason = False, ""
        stacks.append(
            {
                "path": stack_dir,
                "protected": protected,
                "protection_reason": reason,
                "no_auto_update_marker": marker,
                "mode": "off" if protected else per_stack.get(stack_dir, mode_default),
                "images": images,
                "last_run": {},
                "stopped": r.returncode == 0 and real not in running,
            }
        )
    return {"stacks": stacks}


def _patch_input_json():
    raw = stdin_read(1 << 20).decode("utf-8", "replace")
    try:
        data = json.loads(raw or "{}")
        return data if isinstance(data, dict) else {}
    except ValueError:
        die("patching request is not valid JSON")


# ---------------------------------------------------------------- containers
CONTAINER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
CONTAINER_LABELS = (
    "com.docker.compose.project",
    "com.docker.compose.service",
    "org.opencontainers.image.title",
)
CONTAINER_LOG_BYTES = 400_000


def open_ports(ports):
    """The TCP ports other machines can reach: not those published on this machine's loopback only."""
    found = re.findall(r"(?:^|, )(?:(\S+):)?(\d+)->\d+/tcp", ports)
    return sorted({int(port) for addr, port in found if not addr.startswith(("127.", "[::1]", "::1"))})


def parse_containers(text):
    """`docker ps --all` rows (see containers_list) as the page shows them."""
    out = []
    for line in text.splitlines():
        p = line.split("\t")
        if len(p) < 9:
            continue
        name, image, state, status, ports, created, stack, service, title = p[:9]
        code = re.match(r"Exited \((\d+)\)", status)
        if "(unhealthy)" in status or state in ("restarting", "dead"):
            tone, word = "bad", "unhealthy" if state == "running" else state
        elif state == "running":
            tone, word = "ok", "starting" if "(health: starting)" in status else "running"
        elif code and int(code.group(1)) not in (0, 130, 137, 143):  # stopped by nobody: it crashed
            tone, word = "bad", "crashed"
        else:
            tone, word = "idle", "paused" if state == "paused" else "stopped"
        published = set(re.findall(r"(?:^|[ :])(\d+(?:-\d+)?)->", ports))
        published = sorted(published, key=lambda x: int(x.split("-")[0]))
        out.append({
            "name": name, "image": image, "state": state, "status": status, "tone": tone, "word": word,
            "ports": published,
            "open": open_ports(ports),
            "created": created, "stack": stack, "service": service, "own": title == "OpsDesk VPN",
        })  # fmt: skip
    return out


def containers_list(stats=False):
    if not os.path.exists(DOCKER):
        return {"docker": False, "containers": []}
    fields = ["{{.Names}}", "{{.Image}}", "{{.State}}", "{{.Status}}", "{{.Ports}}", "{{.CreatedAt}}"]
    fields += ['{{.Label "%s"}}' % x for x in CONTAINER_LABELS]
    r = run([DOCKER, "ps", "--all", "--format", "\t".join(fields)], timeout=30)
    if r.returncode != 0:
        die("Docker did not answer: %s" % (r.stderr or r.stdout or "no reason given").strip()[-300:])
    rows = parse_containers(r.stdout)
    if stats and any(c["state"] == "running" for c in rows):
        r = run(
            [DOCKER, "stats", "--no-stream", "--format", "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}"], timeout=30
        )
        used = {p[0]: p[1:] for p in (line.split("\t") for line in r.stdout.splitlines()) if len(p) == 3}
        for c in rows:
            if c["name"] in used:
                c["cpu"], c["mem"] = used[c["name"]][0], used[c["name"]][1].split(" / ")[0]
    return {"docker": True, "containers": rows}


def _container_named(req):
    name = str(req.get("name") or "")
    if not CONTAINER_NAME.fullmatch(name):
        die("not a container name")
    found = next((c for c in containers_list()["containers"] if c["name"] == name), None)
    if not found:
        die("There is no container called %s here any more." % name)
    return found


def cmd_containers(_):
    print(json.dumps(containers_list(bool(_patch_input_json().get("stats")))))


def container_log_lines(raw, since=""):
    """[[time, text], ...] from `docker logs --timestamps`, newer than `since`, without colour codes."""
    out = []
    for line in raw.decode("utf-8", "replace").splitlines():
        when, _, text = line.partition(" ")
        if not re.fullmatch(r"\d{4}-\d\d-\d\dT[\d:.]+Z", when):
            when, text = "", line
        elif when <= since:
            continue
        text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|[\x00-\x08\x0b-\x1f\x7f]", "", text)
        out.append([when, text[:4000]])
    return out


def cmd_container_logs(_):
    req = _patch_input_json()
    c = _container_named(req)
    since = str(req.get("since") or "")
    if since and not re.fullmatch(r"\d{4}-\d\d-\d\dT[\d:.]+Z", since):
        die("not a time")
    lines = max(1, min(2000, int(req.get("lines") or 200)))
    argv = [DOCKER, "logs", "--timestamps", "--tail", str(lines)] + (["--since", since] if since else [])
    proc = subprocess.Popen(
        [*argv, c["name"]], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        env=ENV, cwd="/",
    )  # fmt: skip

    def _kill():
        with contextlib.suppress(OSError):
            proc.kill()

    raw, total = b"", 0  # only the end is kept: a line can be as long as a program likes
    stop = threading.Timer(30, _kill)
    stop.start()
    try:
        assert proc.stdout is not None  # noqa: S101 - opened with stdout=PIPE
        try:
            while chunk := proc.stdout.read(65536):
                total += len(chunk)
                raw = (raw + chunk)[-CONTAINER_LOG_BYTES:]
        finally:
            proc.stdout.close()
        code = proc.wait()
    except BaseException:
        _kill()
        with contextlib.suppress(OSError):
            proc.wait(timeout=5)
        raise
    finally:
        stop.cancel()
    if code != 0:
        why = "it took too long" if code < 0 else raw.decode("utf-8", "replace").strip()[-300:]
        die("Docker could not read the log: %s" % why)
    cut = total > CONTAINER_LOG_BYTES
    if cut:
        raw = raw.partition(b"\n")[2]
    print(json.dumps({"container": c, "lines": container_log_lines(raw, since), "cut": cut}))


def cmd_container_act(_):
    req = _patch_input_json()
    act = str(req.get("act") or "")
    if act not in ("start", "stop", "restart"):
        die("not something a container can do")
    c = _container_named(req)
    if c["own"]:
        die("This is OpsDesk itself: stopping it here would cut the connection that starts it again.")
    r = run([DOCKER, act, c["name"]], timeout=120)
    if r.returncode != 0:
        die("Docker could not %s it: %s" % (act, (r.stderr or r.stdout).strip()[-300:]))
    if act != "stop":
        time.sleep(3)  # a container that crashes on start is gone again by now
    print(json.dumps({"container": _container_named(req)}))


# ---------------------------------------------------------------- stacks made by OpsDesk
# One folder per stack under STACK_ROOTS[0]: compose.yaml, an optional .env, and STACK_OWNED, which
# marks it as ours: nothing without it is ever changed or removed. Every file is root's alone, and
# what the env file holds is blanked out of everything sent back.
STACK_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")
STACK_OWNED = ".opsdesk-stack"
STACK_COMPOSE_MAX = 64 * 1024
STACK_ENV_MAX = 16 * 1024
STACK_SECRET_KEY = re.compile(r"(?i)pass|pwd|secret|token|key|cred|auth|dsn|url")
STACK_GUARDED_PORTS = (80, 443)
STACK_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
STACK_VALUE_MAX = 4096
STACK_SET_MAX = 100
# One env file line as Compose reads it, and the two kinds of quoted value (they may span lines).
_STACK_ENV_LINE = re.compile(r"[ \t]*(?:export[ \t]+)?([A-Za-z_][\w.-]*)[ \t]*(?:[=:]|$)")
_STACK_QUOTED = {
    "'": re.compile(r"(?s)'((?:\\.|[^'\\])*)'"),
    '"': re.compile(r'(?s)"((?:\\.|[^"\\])*)"'),
}


def _stack_env_entries(env):
    """[(name or "", text, value)] in file order. The texts joined are the file."""
    out, at = [], 0
    while at < len(env):
        end = env.find("\n", at) + 1 or len(env)
        line = env[at:end].rstrip("\r\n")
        name, value = "", ""
        m = _STACK_ENV_LINE.match(line)
        if m:
            name = m.group(1)
            start = at + m.end()
            start += len(env[start:end]) - len(env[start:end].lstrip(" \t"))
            quote = env[start : start + 1]
            q = _STACK_QUOTED[quote].match(env, start) if quote in _STACK_QUOTED else None
            if q:
                value = q.group(1)
                value = re.sub(r'\\([\\"$])', r"\1", value) if quote == '"' else value.replace("\\'", "'")
                end = env.find("\n", q.end()) + 1 or len(env)
            elif quote in _STACK_QUOTED:
                value = env[start + 1 : end].strip()
            else:
                value = env[start:end].split(" #")[0].strip()
        out.append((name, env[at:end], value))
        at = end
    return out


def _stack_env_line(name, value):
    """NAME=value as Compose reads it back unchanged: literal in ' ', else escaped in " "."""
    if "'" not in value and "\\" not in value:
        return "%s='%s'\n" % (name, value)
    return '%s="%s"\n' % (name, re.sub(r'([\\"$])', r"\\\1", value))


def stack_env_asked(values, unset):
    """The settings to set and to remove, checked. A refusal never repeats a value."""
    values, unset = values or {}, unset or []
    if not isinstance(values, dict) or not isinstance(unset, list):
        raise ValueError("The settings to change were not understood.")
    if len(values) + len(unset) > STACK_SET_MAX:
        raise ValueError("Change at most %d settings at once." % STACK_SET_MAX)
    for name in [*values, *unset]:
        if not isinstance(name, str) or not STACK_ENV_NAME.fullmatch(name):
            raise ValueError("A setting name is letters, numbers and _, and does not start with a number.")
        if name.startswith("COMPOSE_"):
            raise ValueError("The env file must not set anything that starts with COMPOSE_.")
    for name, value in values.items():
        if not isinstance(value, str):
            raise ValueError("The value of %s must be text." % name)
        if any(c in value for c in "\r\n\0"):
            raise ValueError("The value of %s has a line break. An env file holds one line per value." % name)
        try:
            size = len(value.encode())
        except UnicodeError:
            raise ValueError("The value of %s is not plain text." % name) from None
        if size > STACK_VALUE_MAX:
            raise ValueError("The value of %s is too long (at most 4 KiB)." % name)
    return values, set(unset)


def stack_env_merge(env, values, unset):
    """The env file with `values` set and `unset` removed; every other line stays as it was."""
    if not values and not unset:
        return env
    out, done = [], set()
    for name, text, _ in _stack_env_entries(env):
        if name in unset:
            continue
        if name in values:
            if name not in done:
                out.append(_stack_env_line(name, values[name]))
            done.add(name)
        else:
            out.append(text if text.endswith("\n") else text + "\n")
    out += [_stack_env_line(n, v) for n, v in values.items() if n not in done]
    return "".join(out)


def stack_env_names(env):
    return list(dict.fromkeys(name for name, _, _ in _stack_env_entries(env) if name))


def _stack_secrets(env, compose):
    """(for reports, for messages): the values to blank. Reports keep ordinary settings such as a
    folder or a port readable; messages from Docker lose every value of the env file."""
    named, every = set(), set()
    for key, _, value in _stack_env_entries(env):
        if not key:
            continue
        if len(value) >= 4:
            every.add(value)
        if len(value) >= 3 and STACK_SECRET_KEY.search(key):
            named.add(value)
    for key, value in re.findall(r"(?m)^\s*(?:-\s*)?[\"']?([A-Za-z_]\w*)\s*[:=][ \t]*(.+)$", compose):
        value = value.strip().strip("\"'")
        if len(value) >= 3 and STACK_SECRET_KEY.search(key) and not value.startswith(("$", "[", "{", "/")):
            named.add(value)
    return named, named | every


def _stack_blank(text, values):
    for value in sorted(values, key=len, reverse=True):
        text = text.replace(value, "***")
    return text


def _stack_argv(name, folder, files=""):
    """docker compose for one stack. `files` is where its files are now, when that is not `folder`."""
    files = files or folder
    argv = [DOCKER, "compose", "-p", name, "--project-directory", folder]
    argv += ["-f", os.path.join(files, "compose.yaml")]
    env = os.path.join(files, ".env")
    return argv + (["--env-file", env] if os.path.exists(env) else [])


def _stack_write(path, text):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".new-")  # mode 0600
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def _stack_read(path):
    try:
        with open(path) as f:
            return f.read()
    except FileNotFoundError:
        return ""


def _stack_put(folder, compose, env):
    _stack_write(os.path.join(folder, "compose.yaml"), compose)
    if env:
        _stack_write(os.path.join(folder, ".env"), env)
    else:
        with contextlib.suppress(FileNotFoundError):
            os.remove(os.path.join(folder, ".env"))


def stack_risks(config, folder):
    """Every risky setting of a resolved compose file (`config --format json`), in plain words."""
    found = []
    inside = os.path.realpath(folder) + os.sep

    def host_path(who, source, what="the folder"):
        real = os.path.realpath(str(source))
        if real in ("/", "/var", "/run", "/var/run") or re.search(r"(docker|containerd)\.sock", real):
            found.append("%s can use the Docker socket (%s): it controls the whole server." % (who, source))
        elif not real.startswith(inside):
            found.append("%s can use %s %s of this server." % (who, what, source))

    for service, s in sorted((config.get("services") or {}).items()):
        who = "Service %s" % service
        hooks = [*(s.get("post_start") or []), *(s.get("pre_stop") or [])]
        if s.get("privileged") or any(h.get("privileged") for h in hooks):
            found.append("%s runs privileged: it has full control of this server." % who)
        if s.get("use_api_socket"):
            found.append("%s can use the Docker socket: it controls the whole server." % who)
        for key, words in (
            ("network_mode", "network"),
            ("pid", "process list"),
            ("ipc", "shared memory"),
            ("uts", "host name"),
            ("userns_mode", "users"),
            ("cgroup", "control groups"),
        ):
            value = str(s.get(key) or "")
            if value == "host":
                found.append("%s uses this server's own %s." % (who, words))
            elif value.startswith("container:"):
                found.append("%s shares the %s of the container %s." % (who, words, value[10:]))
        if s.get("cap_add"):
            found.append("%s is given extra powers: %s." % (who, ", ".join(sorted(map(str, s["cap_add"])))))
        for d in s.get("devices") or []:
            d = d.get("source") if isinstance(d, dict) else str(d).split(":")[0]
            found.append("%s can use the device %s of this server." % (who, d))
        reserved = (((s.get("deploy") or {}).get("resources") or {}).get("reservations") or {}).get("devices")
        if s.get("device_cgroup_rules") or s.get("gpus") or reserved:
            found.append("%s is given access to hardware of this server." % who)
        if any("unconfined" in str(o) or "disable" in str(o) for o in s.get("security_opt") or []):
            found.append("%s has a security protection switched off." % who)
        if s.get("cgroup_parent"):
            found.append("%s chooses its own control group on this server." % who)
        for other in s.get("volumes_from") or []:
            if str(other).startswith("container:"):
                found.append("%s uses the folders of the container %s." % (who, str(other)[10:]))
        if s.get("external_links"):
            found.append("%s connects to containers outside this stack." % who)
        for v in s.get("volumes") or []:
            if v.get("type") == "bind":
                host_path(who, v.get("source") or "/")
        for e in s.get("env_file") or []:
            path = e.get("path") if isinstance(e, dict) else e
            if "$" in str(path) or not os.path.realpath(str(path)).startswith(inside):
                found.append("%s reads the file %s of this server." % (who, path))
    project = str(config.get("name") or "")
    for kind, word in (("volumes", "volume"), ("networks", "network")):
        for key, v in sorted((config.get(kind) or {}).items()):
            v = v or {}
            name = str(v.get("name") or "")
            if v.get("external") or (name and name != "%s_%s" % (project, key)):
                text = "The stack uses the %s %s, which may belong to something else."
                found.append(text % (word, name or key))
            device = (v.get("driver_opts") or {}).get("device")
            if kind == "volumes" and device:
                found.append("The volume %s is taken from %s." % (key, device))
    for kind in ("secrets", "configs"):
        for key, v in sorted((config.get(kind) or {}).items()):
            if (v or {}).get("file"):
                host_path("The %s %s" % (kind[:-1], key), v["file"], "the file")
    return list(dict.fromkeys(found))


def _stack_published(config):
    """{(port, "tcp"|"udp")} of the guarded ports that the file asks for."""
    out = set()
    for s in (config.get("services") or {}).values():
        for p in s.get("ports") or []:
            low, _, high = str(p.get("published") or "").partition("-")
            if low.isdigit():
                top = int(high) if high.isdigit() else int(low)
                proto = str(p.get("protocol") or "tcp")
                out |= {(port, proto) for port in STACK_GUARDED_PORTS if int(low) <= port <= top}
    return out


def _stack_port_busy(port, proto):
    import errno
    import socket

    kind = socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM
    for family, address in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):  # noqa: S104 (a probe)
        try:
            with socket.socket(family, kind) as s:
                if family == socket.AF_INET6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                s.bind((address, port))
        except OSError as e:
            if e.errno == errno.EADDRINUSE:
                return True
    return False


def _stack_port_problems(config, name):
    wanted = _stack_published(config)
    if not wanted:
        return []
    r = run([DOCKER, "ps", "--format", '{{.Label "com.docker.compose.project"}}\t{{.Ports}}'], timeout=30)
    if r.returncode != 0:
        die("Docker did not say which ports are in use.")
    ours, others = set(), set()
    for line in r.stdout.splitlines():
        project, _, ports = line.partition("\t")
        for low, high, proto in re.findall(r":(\d+)(?:-(\d+))?->[\d-]+/(tcp|udp)", ports):
            for port in STACK_GUARDED_PORTS:
                if int(low) <= port <= int(high or low):
                    (ours if project == name else others).add((port, proto))
    return [
        "Port %d is already used by something else on this server." % port
        for port, proto in sorted(wanted)
        if (port, proto) in others or ((port, proto) not in ours and _stack_port_busy(port, proto))
    ]


def _stack_config(name, folder, files):
    """The file as Compose understands it, with paths as they will be in `folder`."""
    argv = _stack_argv(name, folder, files)
    r = run([*argv, "config", "--format", "json"], timeout=120)
    if r.returncode != 0:
        said = (r.stderr or r.stdout).replace(files, folder).strip()
        env = _stack_read(os.path.join(files, ".env"))
        secrets = _stack_secrets(env, _stack_read(os.path.join(files, "compose.yaml")))[1]
        die("Compose cannot read this file: %s" % _stack_blank(said, secrets)[-600:])
    config = json.loads(r.stdout.replace(files, folder))
    # env_file entries are gone from the resolved form; without interpolation they are still there.
    r = run([*argv, "config", "--no-interpolate", "--format", "json"], timeout=120)
    if r.returncode == 0:
        raw = json.loads(r.stdout.replace(files, folder) or "{}").get("services") or {}
        for service, s in (config.get("services") or {}).items():
            s["env_file"] = (raw.get(service) or {}).get("env_file")
    return config


def stack_check(name, compose, env, hide=()):
    """Read the file on this server without keeping or starting anything. `hide`: more values to blank."""
    if not compose.strip() or len(compose) > STACK_COMPOSE_MAX or len(env) > STACK_ENV_MAX:
        die("The compose file is empty, or it or the env file is too large.")
    if re.search(r"(?m)^[\"']?name[\"']?\s*:", compose):
        die("Remove the top line 'name:' from the file: the stack's own name is used.")
    if re.search(r"(?m)^\s*(export\s+)?COMPOSE_", env):
        die("The env file must not set anything that starts with COMPOSE_.")
    named = _stack_secrets(env, compose)[0] | set(hide)
    root = STACK_ROOTS[0]
    os.makedirs(root, mode=0o755, exist_ok=True)
    folder = os.path.join(root, name)
    stage = tempfile.mkdtemp(prefix=".stage-", dir=root)
    try:
        _stack_put(stage, compose, env)
        config = _stack_config(name, folder, stage)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    services = []
    for service, s in sorted((config.get("services") or {}).items()):
        if s.get("build") or s.get("provider") or not s.get("image"):
            die("Service %s must name a ready-made image: OpsDesk does not build images here." % service)
        ports = []
        for p in s.get("ports") or []:
            text = "%s/%s" % (p.get("target"), p.get("protocol") or "tcp")
            if p.get("published"):
                text = "%s->%s" % (p["published"], text)
            ports.append(_stack_blank(text, named))
        services.append({"name": service, "image": _stack_blank(str(s["image"]), named), "ports": ports})
    if not services:
        die("The file has no services.")
    return {
        "services": services,
        "images": sorted({s["image"] for s in services}),
        "risks": [_stack_blank(x, named) for x in stack_risks(config, folder)],
        "problems": _stack_port_problems(config, name),
    }


def _stack_refusal(found, accepted, allowed=()):
    """What stops this file, if anything: a port, or risks that were not accepted word for word."""
    if found["problems"]:
        return {"refused": "ports", "problems": found["problems"], "risks": found["risks"]}
    if not set(found["risks"]) <= set(allowed) and set(found["risks"]) != set(accepted):
        return {"refused": "risks", "problems": [], "risks": found["risks"]}
    return None


def _stack_containers(name, folder):
    r = run([*_stack_argv(name, folder), "ps", "--all", "--format", "json"], timeout=60)
    rows = patch_parse_compose_ps(r.stdout) if r.returncode == 0 else []
    keys = ("Name", "Service", "State", "Status")
    return [{k.lower(): str(x.get(k) or "") for k in keys} for x in rows]


def _stack_up(name, folder, blank):
    """Start it and watch it for a moment: {started, reason, output, containers}."""
    argv = _stack_argv(name, folder)
    reason, output = "", ""
    try:
        r = run([*argv, "up", "-d", "--remove-orphans"], timeout=900)
        output = (r.stderr or "") + (r.stdout or "")
        if r.returncode != 0:
            lines = output.strip().splitlines()
            reason = lines[-1] if lines else "Docker could not start it."
    except subprocess.TimeoutExpired:
        reason = "It was not started after 15 minutes."
    if not reason:
        started = time.monotonic()
        while True:
            time.sleep(3)  # a container that crashes on start is gone again by now
            r = run([*argv, "ps", "--all", "--format", "json"], timeout=60)
            bad, starting = patch_stack_trouble(r.stdout)
            waited = time.monotonic() - started
            if (not bad and not starting) or waited >= STACK_SETTLE_SECONDS or (bad and waited >= 15):
                break
        if bad:
            reason = "Not running well: %s. Their logs may say why." % ", ".join(bad)
    return {
        "started": not reason,
        "reason": _stack_blank(reason, blank)[-600:],
        "output": _stack_blank(output, blank).strip()[-2000:],
        "containers": _stack_containers(name, folder),
    }


def _stack_folder(name):
    folder = os.path.join(STACK_ROOTS[0], name)
    if os.path.islink(folder) or not os.path.isfile(os.path.join(folder, STACK_OWNED)):
        die("OpsDesk has no stack called %s on this server." % name)
    return folder


def _stack_accepted(folder):
    try:
        return list(json.loads(_stack_read(os.path.join(folder, STACK_OWNED))).get("risks") or [])
    except ValueError:
        return []


def _stack_taken(name):
    """Why a new stack cannot have this name; "" when it can."""
    folder = os.path.join(STACK_ROOTS[0], name)
    if os.path.lexists(folder):
        return "There is already a folder %s. Choose another name." % folder
    ls = run([DOCKER, "compose", "ls", "--all", "--format", "json"], timeout=60)
    label = "label=com.docker.compose.project=" + name
    ps = run([DOCKER, "ps", "--all", "--quiet", "--filter", label], timeout=30)
    if ls.returncode != 0 or ps.returncode != 0:
        die("Docker did not answer.")
    if ps.stdout.strip() or name in [x["name"] for x in patch_parse_compose_ls(ls.stdout)]:
        return "A stack called %s already exists on this server." % name
    return ""


def _stack_list():
    stacks = []
    root = STACK_ROOTS[0]
    for name in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        folder = os.path.join(root, name)
        if STACK_NAME.fullmatch(name) and os.path.isfile(os.path.join(folder, STACK_OWNED)):
            containers = _stack_containers(name, folder)
            stacks.append({"name": name, "folder": folder, "containers": containers})
    return {"stacks": stacks}


def _stack_create(name, compose, env, accepted):
    taken = _stack_taken(name)
    if taken:
        die(taken)
    found = stack_check(name, compose, env)
    refusal = _stack_refusal(found, accepted)
    if refusal:
        return refusal
    folder = os.path.join(STACK_ROOTS[0], name)
    try:
        os.mkdir(folder, 0o700)  # fails if it appeared meanwhile: nothing is ever written over
    except FileExistsError:
        die("There is already a folder %s. Choose another name." % folder)
    _stack_put(folder, compose, env)
    _stack_write(os.path.join(folder, STACK_OWNED), json.dumps({"risks": found["risks"]}))
    return {"folder": folder, **_stack_up(name, folder, _stack_secrets(env, compose)[1])}


def _stack_change(name, folder, compose, env, values, unset, accepted):
    old = _stack_read(os.path.join(folder, "compose.yaml"))
    old_env = _stack_read(os.path.join(folder, ".env"))
    compose = compose or old  # empty: only settings change
    env = stack_env_merge(old_env if env is None else str(env), values, unset)
    found = stack_check(name, compose, env)
    refusal = _stack_refusal(found, accepted)
    if refusal:
        return refusal
    # A container that keeps restarting is running too: the new file has to reach it.
    running = any(c["state"] in ("running", "restarting") for c in _stack_containers(name, folder))
    marker = os.path.join(folder, STACK_OWNED)
    old_risks = _stack_accepted(folder)
    _stack_put(folder, compose, env)
    _stack_write(marker, json.dumps({"risks": found["risks"]}))
    if not running:
        containers = _stack_containers(name, folder)
        return {"started": False, "reason": "", "output": "", "restored": False, "containers": containers}
    out = _stack_up(name, folder, _stack_secrets(env, compose)[1] | _stack_secrets(old_env, old)[1])
    if not out["started"]:  # it ran before: put back what ran
        _stack_put(folder, old, old_env)
        _stack_write(marker, json.dumps({"risks": old_risks}))
        out["containers"] = _stack_up(name, folder, _stack_secrets(old_env, old)[1])["containers"]
    return {**out, "restored": not out["started"]}


def _stack_remove(name, folder, volumes, blank):
    containers = _stack_containers(name, folder)
    down = ["down", "--remove-orphans"] + (["--volumes"] if volumes else [])
    r = run([*_stack_argv(name, folder), *down], timeout=600)
    if r.returncode != 0:  # a file Compose cannot read any more: go by the containers' labels
        r = run([DOCKER, "compose", "-p", name, *down], timeout=600)
    if r.returncode != 0:
        die("Docker could not remove it: %s" % _stack_blank(r.stderr or r.stdout, blank).strip()[-600:])
    if volumes:
        shutil.rmtree(folder)
    else:  # data the stack kept in its folder stays, like its volumes
        for leaf in ("compose.yaml", ".env", STACK_OWNED):
            with contextlib.suppress(FileNotFoundError):
                os.remove(os.path.join(folder, leaf))
        with contextlib.suppress(OSError):
            os.rmdir(folder)
    return {"containers": containers, "kept_folder": folder if os.path.isdir(folder) else ""}


@contextlib.contextmanager
def _stack_lock(name):
    """One change to a stack at a time: a failed one that puts back what ran must not undo another.
    Each stack has its own lock."""
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("%s.stack-%s" % (PATCH_LOCK_FILE, name), flags, 0o600)  # beside it, in /run
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            die("Another change to %s is still running. Try again when it is done." % name)
        yield
    finally:
        os.close(fd)


def stack_do(req):
    do = str(req.get("do") or "")
    if do == "list":
        return _stack_list()
    name = str(req.get("name") or "")
    if not STACK_NAME.fullmatch(name):
        die("A stack name is up to 40 small letters, numbers, - or _, and starts with a letter or number.")
    compose, env = str(req.get("compose") or ""), req.get("env")
    accepted = [str(x) for x in req.get("accepted") or []]
    try:
        values, unset = stack_env_asked(req.get("env_set"), req.get("env_unset"))
    except ValueError as e:
        die(str(e))
    if do == "check":
        base, hide = str(env or ""), set()
        here = os.path.join(STACK_ROOTS[0], name)
        if env is None and os.path.isfile(os.path.join(here, STACK_OWNED)):
            # A change that keeps the env file is checked with it, and nothing of it is shown.
            base = _stack_read(os.path.join(here, ".env"))
            hide = _stack_secrets(base, "")[1]
        found = stack_check(name, compose, stack_env_merge(base, values, unset), hide)
        return {**found, "exists": bool(_stack_taken(name))}
    changes = do in ("create", "change", "start", "stop", "remove")
    with _stack_lock(name) if changes else contextlib.nullcontext():
        return _stack_act(do, name, req, compose, env, values, unset, accepted)


def _stack_act(do, name, req, compose, env, values, unset, accepted):
    if do == "create":
        return _stack_create(name, compose, stack_env_merge(str(env or ""), values, unset), accepted)
    folder = _stack_folder(name)
    if do == "change":
        return _stack_change(name, folder, compose, env, values, unset, accepted)
    old = _stack_read(os.path.join(folder, "compose.yaml"))
    old_env = _stack_read(os.path.join(folder, ".env"))
    blank = _stack_secrets(old_env, old)[1]
    if do == "get":
        keys = stack_env_names(old_env)
        containers = _stack_containers(name, folder)
        return {"folder": folder, "compose": old, "env_keys": keys, "containers": containers}
    if do == "start":
        # Read it again: a file edited on the server, or a link made since, may ask for more now.
        refusal = _stack_refusal(stack_check(name, old, old_env), accepted, _stack_accepted(folder))
        return refusal or _stack_up(name, folder, blank)
    if do == "stop":
        r = run([*_stack_argv(name, folder), "stop"], timeout=300)
        if r.returncode != 0:
            die("Docker could not stop it: %s" % _stack_blank(r.stderr or r.stdout, blank).strip()[-600:])
        return {"containers": _stack_containers(name, folder)}
    if do == "remove":
        return _stack_remove(name, folder, bool(req.get("volumes")), blank)
    die("not something a stack can do")


def cmd_stack(_):
    if not os.path.exists(DOCKER):
        die("There is no Docker on this server.")
    print(json.dumps(stack_do(_patch_input_json())))


# ---------------------------------------------------------------- fixes for the self-healing rules
def _docker_disk():
    """(mount point, percent full) of the file system that holds Docker's images."""
    at = run([DOCKER, "info", "--format", "{{.DockerRootDir}}"], timeout=30).stdout.strip() or "/"
    r = run(["df", "-P", "-k", at], timeout=20)
    f = r.stdout.splitlines()[-1].split() if r.returncode == 0 and r.stdout else []
    if len(f) < 6:
        die("this server did not say how full its disk is")
    used, free = int(f[2]), int(f[3])
    return " ".join(f[5:]), round(100.0 * used / max(1, used + free), 1)


def _old_images():
    """[(id, bytes)] of images no container uses. One that was built here and still has a name is kept,
    because it can't be downloaded again, and so is one that arrived in the last day: it may be about to
    be used."""
    r = run([DOCKER, "ps", "--all", "--quiet", "--no-trunc"], timeout=30)
    ids = r.stdout.split()
    used = set()
    if ids:
        used = set(run([DOCKER, "inspect", "--format", "{{.Image}}", *ids], timeout=60).stdout.split())
    have = sorted(set(run([DOCKER, "image", "ls", "--quiet", "--no-trunc"], timeout=30).stdout.split()))
    out = []
    if have:
        new = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - 86400))
        for line in run(
            [DOCKER, "image", "inspect", "--format", "{{json .}}", *have], timeout=60
        ).stdout.splitlines():
            image = json.loads(line)
            ours = image.get("RepoTags") and not image.get("RepoDigests")
            fresh = str((image.get("Metadata") or {}).get("LastTagTime") or "") > new
            if image["Id"] not in used and not ours and not fresh:
                out.append((image["Id"], int(image.get("Size") or 0)))
    return out


def cmd_docker_clean(_):
    """Remove Docker images that nothing uses, and the leftovers of builds. {"look": true} only counts."""
    if not os.path.exists(DOCKER):
        die("There is no Docker on this server.")
    look = bool(_patch_input_json().get("look"))
    old, (mount, before) = _old_images(), _docker_disk()
    out = {
        "mount": mount,
        "before": before,
        "pct": before,
        "images": len(old),
        "bytes": sum(b for _, b in old),
    }
    if not look:
        gone = [i for i, _ in old if run([DOCKER, "image", "rm", "--force", i], timeout=120).returncode == 0]
        run([DOCKER, "builder", "prune", "--force", "--filter", "until=168h"], timeout=300)
        out.update(images=len(gone), pct=_docker_disk()[1])
    print(json.dumps(out))


UNIT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9@_.-]{0,63}")


def cmd_unit_restart(_):
    unit = str(_patch_input_json().get("name") or "").removesuffix(".service")
    if not UNIT_NAME.fullmatch(unit) or unit.startswith("wg-quick@"):
        die("not a service that can be restarted here")
    run([SYSTEMCTL, "reset-failed", unit + ".service"], timeout=20)
    r = run([SYSTEMCTL, "restart", unit + ".service"], timeout=120)
    if r.returncode != 0:
        die("%s did not start: %s" % (unit, (r.stderr or r.stdout).strip()[-300:]))
    time.sleep(3)
    print(json.dumps({"state": run([SYSTEMCTL, "is-active", unit + ".service"], timeout=20).stdout.strip()}))


def cmd_stacks_status(_):
    print(json.dumps(_patch_stacks_status(_patch_input_json().get("stacks") or {})))


def cmd_stacks_update(_):
    req = _patch_input_json()
    protected_list = set(req.get("protected") or [])
    status = _patch_stacks_status(
        {
            "protected": sorted(protected_list),
            "mode": req.get("mode") or "auto",
            "per_stack": req.get("per_stack") or {},
        }
    )
    targets = req.get("targets") or []
    scheduled = bool(req.get("scheduled"))
    rollback = req.get("rollback") is not False
    settle = int(req.get("settle_seconds", STACK_SETTLE_SECONDS))
    results = []
    pulled_any = False
    for st in status["stacks"]:
        path = st["path"]
        if targets and path not in targets:
            continue
        if st["protected"] or path in protected_list:
            results.append(
                {
                    "path": path,
                    "result": "skipped_protected",
                    "reason": st.get("protection_reason") or "protected",
                }
            )
            continue
        if scheduled and st["mode"] != "auto":
            if st["mode"] == "notify":
                waiting = [i["name"] for i in st["images"] if i.get("update_available")]
                results.append(
                    {"path": path, "result": "update_available" if waiting else "current", "images": waiting}
                )
            continue
        if st.get("stopped"):  # an update must never start what was stopped on purpose
            results.append(
                {"path": path, "result": "unchanged", "reason": "the stack is stopped, so it was left alone"}
            )
            continue
        cfg = _patch_compose_file(path)
        if not cfg:
            results.append({"path": path, "result": "failed", "reason": "no compose file"})
            continue
        before = {i["name"]: i["local_digest"] for i in st["images"]}
        old_ids = {n: _patch_image_id(n) for n in before}
        bad_before = set(_patch_stack_bad_now(cfg)[0]) if rollback else set()
        r = run([DOCKER, "compose", "-f", cfg, "pull"], timeout=900)
        excerpt = ((r.stdout or "") + (r.stderr or "")).strip()[-2000:]
        if r.returncode != 0:
            results.append(
                {"path": path, "result": "failed", "reason": "docker compose pull failed", "excerpt": excerpt}
            )
            continue
        pulled_any = True
        ri = run([DOCKER, "compose", "-f", cfg, "config", "--images"], timeout=120)
        names = (
            [ln.strip() for ln in (ri.stdout or "").splitlines() if ln.strip()]
            if ri.returncode == 0
            else list(before)
        )
        changed = []
        for img in names:
            now_d = _patch_local_digest(img)
            if now_d and (not before.get(img) or now_d != before[img]):
                changed.append(img)
        outcome = "unchanged"
        if changed:
            ru = run([DOCKER, "compose", "-f", cfg, "up", "-d"], timeout=900)
            excerpt = ((ru.stdout or "") + (ru.stderr or "")).strip()[-2000:]
            if ru.returncode != 0:
                # The pull moved the tags but the containers were not recreated: put the old
                # tags back so the update is still offered and a retry runs `up -d` again.
                for img in changed:
                    if old_ids.get(img):
                        run([DOCKER, "tag", old_ids[img], img], timeout=60)
                if rollback and any(old_ids.get(img) for img in changed):
                    run([DOCKER, "compose", "-f", cfg, "up", "-d"], timeout=900)
                results.append(
                    {
                        "path": path,
                        "result": "failed",
                        "reason": "docker compose up -d failed",
                        "changed_images": changed,
                        "excerpt": excerpt,
                    }
                )
                continue
            outcome = "updated"
            broken = sorted(set(_patch_stack_settle(cfg, settle)) - bad_before) if rollback else []
            if broken:
                for img in changed:
                    if old_ids.get(img):
                        run([DOCKER, "tag", old_ids[img], img], timeout=60)
                run([DOCKER, "compose", "-f", cfg, "up", "-d"], timeout=900)
                results.append(
                    {
                        "path": path,
                        "result": "rolled_back",
                        "reason": "not healthy after the update: %s; previous images restored"
                        % ", ".join(broken),
                        "changed_images": changed,
                        "excerpt": excerpt,
                    }
                )
                continue
        results.append({"path": path, "result": outcome, "changed_images": changed, "excerpt": excerpt})
    if pulled_any and not any(x["result"] == "rolled_back" for x in results):
        run([DOCKER, "image", "prune", "-f"], timeout=300)
    ok = all(x["result"] not in ("failed", "rolled_back") for x in results)
    print(json.dumps({"ok": ok, "stacks": results}))


def cmd_patch_reboot(_):
    # Reboot 5 s after answering, so the reply reaches OpsDesk before the connection drops.
    if os.path.exists(SYSTEMD_RUN):
        r = run(
            [SYSTEMD_RUN, "--unit=opsdesk-patching-reboot-now", "--on-active=5", SYSTEMCTL, "reboot"],
            timeout=60,
        )
        if r.returncode == 0:
            print(json.dumps({"ok": True, "scheduled": False, "delay_secs": 5}))
            return
    r = run([SYSTEMCTL, "reboot"], timeout=60)
    if r.returncode != 0:
        die("reboot failed: %s" % (r.stderr or "").strip()[-300:])
    print(json.dumps({"ok": True, "scheduled": False}))


def cmd_patch_schedule_reboot(_):
    req = _patch_input_json()
    try:
        at = int(req.get("at") or 0)
    except TypeError, ValueError:
        die("scheduled reboot needs an epoch time")
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(at))
    r = run(
        [SYSTEMD_RUN, "--unit=opsdesk-patching-reboot", "--on-calendar=" + when, SHUTDOWN, "-r", "now"],
        timeout=60,
    )
    if r.returncode != 0:
        die("could not schedule the reboot: %s" % (r.stderr or "").strip()[-300:])
    print(json.dumps({"ok": True, "scheduled": True, "at": at}))


def cmd_patch_cancel_reboot(_):
    _patch_systemctl_best_effort("stop", "opsdesk-patching-reboot.timer")
    print(json.dumps({"ok": True}))


# ---------------------------------------------------------------- proxmox
# Snapshot before patching (docs/PATCHING.md §10). These ops run on a Proxmox VE host
# through opsdesk-remote: list its guests, and create, roll back or delete snapshots.
# Rollback and delete only ever touch a snapshot named opsdesk-pre-* that carries the
# OpsDesk description, so snapshots made by anyone else are never changed.
PVE_SNAP_MARK = "Taken by OpsDesk VPN before patching"
PVE_SNAP_MANUAL_MARK = "Taken by OpsDesk VPN by hand"
PVE_OURS_MARK = "Taken by OpsDesk VPN"
PVE_SNAP_RE = re.compile(r"^opsdesk-(pre|manual)-[0-9]{8}-[0-9]{4}$")
PVE_STORAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
PVE_POWER = ("start", "shutdown", "reboot", "stop", "suspend", "resume", "reset")
PVE_NODE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,62})$")
PVE_MAC_RE = re.compile(r"\b([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\b")
PVE_DISK_RE = re.compile(r"^(?:scsi|virtio|sata|ide|efidisk|tpmstate|mp)[0-9]+$|^rootfs$")
PVE_NAME_RE = re.compile(
    r"^(?=.{1,64}$)[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$"
)
PVE_ISO_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.iso$")
PVE_VOLID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*:[A-Za-z0-9_./:+@~=-]{1,250}$")
PVE_TAG_RE = re.compile(r"^[a-z0-9_][a-z0-9_+.-]*$")
PVE_JOB_RE = re.compile(r"^[0-9a-f]{16}$")
PVE_DO = (
    "create_ct",
    "create_vm",
    "clone",
    "restore",
    "delete",
    "appliance",
    "iso",
    "backup_delete",
)
# Storage types whose volumes Proxmox can snapshot (dir-like storage only for qcow2).
PVE_SNAP_STORAGE = ("lvmthin", "zfspool", "rbd", "btrfs", "zfs")
PVE_FILE_STORAGE = ("dir", "nfs", "cifs", "glusterfs", "cephfs")
PVE_TASK_TIMEOUT = 900


def patch_host_macs(root=None):
    """MAC addresses of this host's network interfaces (matched against Proxmox guests)."""
    root = root or SYS_CLASS_NET
    out = []
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return out
    for name in names:
        if name == "lo" or name.startswith(("veth", "docker", "br-", "wg", "tap", "fwbr", "fwpr", "fwln")):
            continue
        mac = (_patch_read_text(os.path.join(root, name, "address"), cap=64) or "").strip().upper()
        if PVE_MAC_RE.fullmatch(mac) and mac != "00:00:00:00:00:00" and mac not in out:
            out.append(mac)
    return out[:32]


def pve_guest_macs(config):
    """MACs from a guest's netN lines (qemu: virtio=MAC,...; lxc: ...,hwaddr=MAC,...)."""
    out = []
    for key in sorted(config or {}):
        if re.match(r"^net[0-9]+$", key):
            for mac in PVE_MAC_RE.findall(str(config[key])):
                if mac.upper() not in out:
                    out.append(mac.upper())
    return out


def pve_snapshot_blockers(kind, config, storages):
    """Why Proxmox cannot snapshot this guest ([] when it can). storages: {id: type}."""
    out = []
    for key in sorted(config or {}):
        if not PVE_DISK_RE.match(key):
            continue
        value = str(config[key])
        if "media=cdrom" in value:
            continue
        volid = value.split(",", 1)[0]
        if volid in ("none", "cdrom") or not volid:
            continue
        if volid.startswith("/"):
            out.append("%s is a passed-through disk" % key)
            continue
        store = volid.split(":", 1)[0]
        stype = storages.get(store, "")
        if stype in PVE_SNAP_STORAGE:
            continue
        if stype in PVE_FILE_STORAGE and kind == "qemu" and volid.endswith(".qcow2"):
            continue
        if not stype:
            out.append("%s is on storage %s, which this host does not list" % (key, store))
        else:
            out.append("%s is on %s storage %s, which cannot take snapshots" % (key, stype, store))
    return out


def pve_snapshot_is_ours(row):
    """Made by OpsDesk: the name pattern *and* the description mark (patching or by hand)."""
    return bool(PVE_SNAP_RE.match(str(row.get("name") or ""))) and str(
        row.get("description") or ""
    ).startswith(PVE_OURS_MARK)


def pve_parse_snapshots(rows):
    """OpsDesk's snapshots of a guest, and how many others exist (never touched)."""
    ours, others = [], 0
    for r in rows or []:
        name = str(r.get("name") or "")
        if name == "current":
            continue
        if pve_snapshot_is_ours(r):
            desc = str(r.get("description") or "")
            ours.append(
                {
                    "name": name,
                    "snaptime": int(r.get("snaptime") or 0),
                    "vmstate": bool(r.get("vmstate")),
                    "kind": "manual" if name.startswith("opsdesk-manual-") else "pre",
                    "note": desc.split(":", 1)[1].strip()[:80] if ":" in desc else "",
                }
            )
        else:
            others += 1
    return ours, others


def pve_list_snapshots(rows):
    """Every snapshot of a guest for display (newest first); `ours` says which OpsDesk may touch."""
    out = []
    for r in rows or []:
        if str(r.get("name") or "") == "current":
            continue
        out.append(
            {
                "name": str(r.get("name") or ""),
                "snaptime": int(r.get("snaptime") or 0),
                "vmstate": bool(r.get("vmstate")),
                "description": str(r.get("description") or "")[:200],
                "ours": pve_snapshot_is_ours(r),
            }
        )
    return sorted(out, key=lambda x: -x["snaptime"])


def pve_parse_stats(resources, node_status=None, tasks=None):
    """One /cluster/resources call (plus node status and the task list) as the live view."""
    nodes, storages, guests = [], [], []
    for r in resources or []:
        t = r.get("type")
        if t == "node":
            st = (node_status or {}).get(str(r.get("node") or "")) or {}
            mem = st.get("memory") or {}
            nodes.append(
                {
                    "node": str(r.get("node") or ""),
                    "status": str(r.get("status") or ""),
                    "cpu": float(r.get("cpu") or 0),
                    "maxcpu": int(r.get("maxcpu") or 0),
                    "mem": int(mem.get("used") or r.get("mem") or 0),
                    "maxmem": int(mem.get("total") or r.get("maxmem") or 0),
                    "disk": int(r.get("disk") or 0),
                    "maxdisk": int(r.get("maxdisk") or 0),
                    "uptime": int(st.get("uptime") or r.get("uptime") or 0),
                    "loadavg": [str(x) for x in (st.get("loadavg") or [])][:3],
                    "pveversion": str(st.get("pveversion") or ""),
                    "cpu_model": str((st.get("cpuinfo") or {}).get("model") or ""),
                }
            )
        elif t == "storage":
            storages.append(
                {
                    "node": str(r.get("node") or ""),
                    "storage": str(r.get("storage") or ""),
                    "type": str(r.get("plugintype") or ""),
                    "content": str(r.get("content") or ""),
                    "status": str(r.get("status") or ""),
                    "shared": bool(r.get("shared")),
                    "used": int(r.get("disk") or 0),
                    "total": int(r.get("maxdisk") or 0),
                }
            )
        elif t in ("qemu", "lxc") and not r.get("template"):
            guests.append(
                {
                    "node": str(r.get("node") or ""),
                    "kind": t,
                    "vmid": int(r.get("vmid") or 0),
                    "name": str(r.get("name") or ""),
                    "status": str(r.get("status") or ""),
                    "cpu": float(r.get("cpu") or 0),
                    "maxcpu": int(r.get("maxcpu") or 0),
                    "mem": int(r.get("mem") or 0),
                    "maxmem": int(r.get("maxmem") or 0),
                    "disk": int(r.get("disk") or 0),
                    "maxdisk": int(r.get("maxdisk") or 0),
                    "netin": int(r.get("netin") or 0),
                    "netout": int(r.get("netout") or 0),
                    "uptime": int(r.get("uptime") or 0),
                    "tags": str(r.get("tags") or ""),
                    "lock": str(r.get("lock") or ""),
                }
            )
    running = [
        {
            "type": str(t.get("type") or ""),
            "id": str(t.get("id") or ""),
            "node": str(t.get("node") or ""),
            "starttime": int(t.get("starttime") or 0),
        }
        for t in tasks or []
        if not t.get("endtime")
        and t.get("type") in ("vzdump", "qmsnapshot", "vzsnapshot", "qmrollback", "vzrollback")
    ]
    return {
        "nodes": nodes,
        "storages": storages,
        "guests": sorted(guests, key=lambda g: g["vmid"]),
        "running": running,
    }


def pve_parse_backups(content_by_storage, jobs=None):
    """{vmid: {last, size, count, storage, notes}} and which guests a backup job covers."""
    by_vmid = {}
    for storage, rows in (content_by_storage or {}).items():
        for b in rows or []:
            try:
                vmid = int(b.get("vmid") or 0)
            except TypeError, ValueError:
                continue
            ctime = int(b.get("ctime") or 0)
            cur = by_vmid.setdefault(
                str(vmid), {"last": 0, "size": 0, "count": 0, "storage": "", "notes": ""}
            )
            cur["count"] += 1
            if ctime > cur["last"]:
                cur.update(
                    last=ctime,
                    size=int(b.get("size") or 0),
                    storage=storage,
                    notes=str(b.get("notes") or "")[:80],
                )
    covered, all_jobs = {}, []
    for j in jobs or []:
        if not j.get("enabled", 1) or j.get("type", "vzdump") != "vzdump":
            continue
        job = {
            "schedule": str(j.get("schedule") or ""),
            "storage": str(j.get("storage") or ""),
            "next_run": int(j.get("next-run") or 0),
            "all": bool(j.get("all")),
            "vmids": [x for x in str(j.get("vmid") or "").split(",") if x.strip()],
            "keep": str((j.get("prune-backups") or {}).get("keep-last") or ""),
        }
        all_jobs.append(job)
        for v in job["vmids"]:
            covered[v.strip()] = job
    return {"by_vmid": by_vmid, "jobs": all_jobs, "covered": covered}


def _pve_backup_storages(node):
    return [
        str(s.get("storage"))
        for s in _pve_call("get", "/nodes/%s/storage" % node, "--content", "backup") or []
        if s.get("active", 1) and PVE_STORAGE_RE.match(str(s.get("storage") or ""))
    ]


def _pve_call(verb, path, *opts, timeout=120):
    r = run([PVESH, verb, path, *opts, "--output-format", "json"], timeout=timeout)
    if r.returncode != 0:
        die("pvesh %s %s failed: %s" % (verb, path, (r.stderr or r.stdout or "").strip()[-300:]))
    try:
        return json.loads(r.stdout or "null")
    except ValueError:
        return (r.stdout or "").strip()


def _pve_wait(node, upid, timeout=PVE_TASK_TIMEOUT):
    """Wait for a Proxmox task (UPID) to stop; die with its exit status unless OK."""
    if not isinstance(upid, str) or not upid.startswith("UPID:"):
        return
    deadline = time.time() + timeout
    while True:
        st = _pve_call("get", "/nodes/%s/tasks/%s/status" % (node, upid), timeout=60) or {}
        if st.get("status") == "stopped":
            if str(st.get("exitstatus") or "") != "OK":
                die("Proxmox task failed: %s" % str(st.get("exitstatus") or "unknown")[:300])
            return
        if time.time() > deadline:
            die("Proxmox task still running after %d s: %s" % (timeout, upid))
        time.sleep(2)


def _pve_guest_path(req):
    node = str(req.get("node") or "")
    kind = str(req.get("kind") or "")
    if not PVE_NODE_RE.match(node):
        die("invalid Proxmox node name")
    if kind not in ("qemu", "lxc"):
        die("guest kind must be qemu or lxc")
    vmid = _pve_int(req, "vmid", 100, 999999999, required=True)
    return node, kind, vmid, "/nodes/%s/%s/%d" % (node, kind, vmid)


def _pve_snap_name(req):
    name = str(req.get("name") or "")
    if not PVE_SNAP_RE.match(name):
        die("snapshot name must look like opsdesk-pre-YYYYMMDD-HHMM or opsdesk-manual-YYYYMMDD-HHMM")
    return name


def _pve_require_ours(path, name):
    ours, _ = pve_parse_snapshots(_pve_call("get", path + "/snapshot"))
    if name not in [s["name"] for s in ours]:
        die("snapshot %s was not made by OpsDesk (or no longer exists); it is left alone" % name)


def cmd_pve_guests(_):
    if not os.path.exists(PVESH):
        print(json.dumps({"proxmox": False, "guests": []}))
        return
    version = _pve_call("get", "/version") or {}
    storages = {}
    guests = []
    for r in _pve_call("get", "/cluster/resources", "--type", "vm") or []:
        if r.get("template") or r.get("type") not in ("qemu", "lxc"):
            continue
        node, kind, vmid = str(r.get("node") or ""), r["type"], int(r.get("vmid") or 0)
        if not PVE_NODE_RE.match(node) or vmid < 100:
            continue
        if node not in storages:
            storages[node] = {
                str(s.get("storage")): str(s.get("type") or "")
                for s in _pve_call("get", "/nodes/%s/storage" % node) or []
            }
        path = "/nodes/%s/%s/%d" % (node, kind, vmid)
        config = _pve_call("get", path + "/config") or {}
        snap_rows = _pve_call("get", path + "/snapshot")
        ours, others = pve_parse_snapshots(snap_rows)
        guests.append(
            {
                "node": node,
                "kind": kind,
                "vmid": vmid,
                "name": str(r.get("name") or config.get("name") or config.get("hostname") or ""),
                "status": str(r.get("status") or ""),
                "macs": pve_guest_macs(config),
                "blockers": pve_snapshot_blockers(kind, config, storages[node]),
                "snapshots": ours,
                "other_snapshots": others,
                "all_snapshots": pve_list_snapshots(snap_rows)[:30],
            }
        )
    content = {}
    for node in storages:
        for st in _pve_backup_storages(node):
            try:
                content[st] = _pve_call(
                    "get", "/nodes/%s/storage/%s/content" % (node, st), "--content", "backup"
                )
            except SystemExit:  # one unreadable storage must not hide the rest
                content[st] = []
    try:
        jobs = _pve_call("get", "/cluster/backup") or []
    except SystemExit:
        jobs = []
    print(
        json.dumps(
            {
                "proxmox": True,
                "version": str(version.get("version") or ""),
                "guests": guests,
                "backups": pve_parse_backups(content, jobs),
                "backup_storages": sorted(content),
            }
        )
    )


def cmd_pve_stats(_):
    """The light, live view: one resources call, each node's status and running tasks."""
    if not os.path.exists(PVESH):
        print(json.dumps({"proxmox": False}))
        return
    resources = _pve_call("get", "/cluster/resources") or []
    status = {}
    for r in resources:
        if (
            r.get("type") == "node"
            and r.get("status") == "online"
            and PVE_NODE_RE.match(str(r.get("node") or ""))
        ):
            status[r["node"]] = _pve_call("get", "/nodes/%s/status" % r["node"]) or {}
    try:
        tasks = _pve_call("get", "/cluster/tasks") or []
    except SystemExit:
        tasks = []
    out = pve_parse_stats(resources, status, tasks)
    out["proxmox"] = True
    out["collected_at"] = int(time.time())
    print(json.dumps(out))


def cmd_pve_snapshot(_):
    req = _patch_input_json()
    _pve_reject_dash(req)
    _pve_check_keys(req, {"node", "kind", "vmid", "name", "note", "vmstate"})
    node, kind, vmid, path = _pve_guest_path(req)
    name = _pve_snap_name(req)
    desc = PVE_SNAP_MARK
    if name.startswith("opsdesk-manual-"):
        note = re.sub(r"[^\w .,:/()+-]", "", str(req.get("note") or ""))[:80].strip()
        desc = PVE_SNAP_MANUAL_MARK + (": " + note if note else "")
    opts = ["--snapname", name, "--description", desc]
    if req.get("vmstate") and kind == "qemu":
        opts += ["--vmstate", "1"]
    with _patch_host_lock():
        _pve_wait(node, _pve_call("create", path + "/snapshot", *opts, timeout=PVE_TASK_TIMEOUT))
    print(json.dumps({"ok": True, "name": name, "node": node, "kind": kind, "vmid": vmid}))


def cmd_pve_snapshot_delete(_):
    req = _patch_input_json()
    _pve_reject_dash(req)
    _pve_check_keys(req, {"node", "kind", "vmid", "name"})
    node, kind, vmid, path = _pve_guest_path(req)
    name = _pve_snap_name(req)
    with _patch_host_lock():
        _pve_require_ours(path, name)
        _pve_wait(node, _pve_call("delete", path + "/snapshot/" + name, timeout=PVE_TASK_TIMEOUT))
    print(json.dumps({"ok": True, "name": name}))


def cmd_pve_rollback(_):
    """Roll a guest back to an OpsDesk snapshot and start it again. Runs detached on the
    Proxmox host (systemd-run), because the guest may be the server asking for it: the
    rollback stops it, and the SSH session with it."""
    req = _patch_input_json()
    _pve_reject_dash(req)
    _pve_check_keys(req, {"node", "kind", "vmid", "name"})
    node, kind, vmid, path = _pve_guest_path(req)
    name = _pve_snap_name(req)
    with _patch_host_lock():
        _pve_require_ours(path, name)
        unit = "opsdesk-pve-rollback-%d" % vmid
        argv = [
            SYSTEMD_RUN,
            "--unit=" + unit,
            "--collect",
            PVESH,
            "create",
            path + "/snapshot/" + name + "/rollback",
        ]
        argv += ["--start", "1"]
        r = run(argv, timeout=60)
        if r.returncode != 0:
            die("could not start the rollback: %s" % (r.stderr or "").strip()[-300:])
    print(json.dumps({"ok": True, "name": name, "unit": unit}))


def cmd_pve_power(_):
    """Start, shut down, reboot or stop a guest. `detach`: run it under systemd-run and answer
    at once (the guest is the server asking, so the SSH session would die with it)."""
    req = _patch_input_json()
    _pve_reject_dash(req)
    _pve_check_keys(req, {"node", "kind", "vmid", "action", "detach"})
    node, kind, vmid, path = _pve_guest_path(req)
    action = str(req.get("action") or "")
    if action not in PVE_POWER:
        die("power action must be one of: %s" % ", ".join(PVE_POWER))
    if action in ("suspend", "resume", "reset") and kind != "qemu":
        die("%s is only available for virtual machines" % action)
    argv = [PVESH, "create", path + "/status/" + action]
    if req.get("detach"):
        unit = "opsdesk-pve-power-%d" % vmid
        r = run([SYSTEMD_RUN, "--unit=" + unit, "--collect", *argv], timeout=60)
        if r.returncode != 0:
            die("could not start %s: %s" % (action, (r.stderr or "").strip()[-300:]))
        print(json.dumps({"ok": True, "action": action, "detached": True}))
        return
    _pve_wait(node, _pve_call("create", path + "/status/" + action, timeout=300), timeout=300)
    print(json.dumps({"ok": True, "action": action, "detached": False}))


def cmd_pve_backup(_):
    """vzdump one guest to a backup storage, detached (a backup can take hours); the live
    view shows it as a running task, and the next guest listing shows the result."""
    req = _patch_input_json()
    _pve_reject_dash(req)
    _pve_check_keys(req, {"node", "kind", "vmid", "storage", "mode"})
    node, kind, vmid, _path = _pve_guest_path(req)
    storage = str(req.get("storage") or "")
    if storage not in _pve_backup_storages(node):
        die("storage %s does not take backups on %s" % (storage or "(none)", node))
    mode = str(req.get("mode") or "snapshot")
    if mode not in ("snapshot", "suspend", "stop"):
        die("backup mode must be snapshot, suspend or stop")
    argv = [PVESH, "create", "/nodes/%s/vzdump" % node, "--vmid", str(vmid), "--storage", storage]
    argv += ["--mode", mode, "--compress", "zstd", "--notes-template", "{{guestname}} (OpsDesk)"]
    unit = "opsdesk-pve-backup-%d" % vmid
    r = run([SYSTEMD_RUN, "--unit=" + unit, "--collect", *argv], timeout=60)
    if r.returncode != 0:
        die("could not start the backup: %s" % (r.stderr or "").strip()[-300:])
    print(json.dumps({"ok": True, "storage": storage, "unit": unit}))


def _pve_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return bool(value)
    text = str(value or "").strip().lower()
    if text in ("1", "true", "yes", "on", "enabled"):
        return True
    if text in ("", "0", "false", "no", "off", "disabled"):
        return False
    for part in text.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip() == "enabled":
                return v.strip().lower() in ("1", "true", "yes", "on")
    return False


def _pve_int_value(value, default=0):
    try:
        if isinstance(value, bool):
            return default
        return int(value)
    except TypeError, ValueError:
        return default


def _pve_size_bytes(value):
    text = str(value or "").strip()
    if not text:
        return 0
    m = re.match(r"^([0-9]+(?:\.[0-9]+)?)([KMGT]?)i?B?$", text, re.I)
    if not m:
        try:
            return int(text)
        except ValueError:
            return 0
    mult = {"": 1, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}[m.group(2).upper()]
    return int(float(m.group(1)) * mult)


def _pve_disk_parts(value):
    parts = [p.strip() for p in str(value or "").split(",")]
    volid = parts[0] if parts else ""
    opts = {}
    for part in parts[1:]:
        if "=" in part:
            k, v = part.split("=", 1)
            opts[k.strip()] = v.strip()
        elif part:
            opts[part.strip()] = ""
    return volid, opts


def pve_parse_disks(kind, config):
    """Disks and mounts from a guest config (qemu disks/cdroms, lxc rootfs and mpN mounts)."""
    out = []
    for key in sorted((config or {}).keys()):
        if not PVE_DISK_RE.match(str(key)):
            continue
        volid, opts = _pve_disk_parts(config.get(key))
        cdrom = opts.get("media", "").lower() == "cdrom" or volid == "cdrom"
        passthrough = volid.startswith("/")
        storage = "" if passthrough or ":" not in volid else volid.split(":", 1)[0]
        if storage == "none":
            storage = ""
        size = _pve_size_bytes(opts.get("size"))
        resizable = not cdrom and not passthrough and not str(key).startswith(("efidisk", "tpmstate"))
        out.append(
            {
                "key": str(key),
                "volid": volid,
                "size": size,
                "storage": storage,
                "passthrough": passthrough,
                "cdrom": cdrom,
                "resizable": resizable,
            }
        )
    return out


PVE_NET_MODELS = (
    "virtio",
    "e1000",
    "e1000e",
    "rtl8139",
    "vmxnet3",
    "igb",
    "ne2k_pci",
    "ne2k_isa",
    "pcnet",
)


def _pve_net_parts(line):
    opts, model, first = {}, "", ""
    known = (
        "bridge",
        "firewall",
        "tag",
        "trunks",
        "mtu",
        "rate",
        "queues",
        "link_down",
        "macaddr",
        "hwaddr",
        "model",
        "type",
        "name",
        "ip",
        "ip6",
        "gw",
        "gw6",
        "vlan",
    )
    for i, raw in enumerate(str(line or "").split(",")):
        raw = raw.strip()
        if not raw:
            continue
        if "=" in raw:
            k, v = raw.split("=", 1)
            k, v = k.strip(), v.strip()
            opts[k] = v
            if i == 0 and not model and k not in known and PVE_MAC_RE.match(v or ""):
                model = k
        elif i == 0:
            first = raw
    if not model:
        for tok in str(line or "").split(","):
            tok = tok.strip().split("=", 1)[0]
            if tok in PVE_NET_MODELS:
                model = tok
                break
    return opts, model or first


def pve_parse_nets(kind, config):
    """Network interfaces from a guest config, preserving MAC and model."""
    out = []
    keys = [k for k in (config or {}) if re.match(r"^net[0-9]+$", str(k))]
    for key in sorted(keys, key=lambda x: int(str(x)[3:])):
        line = str(config.get(key) or "")
        opts, model = _pve_net_parts(line)
        if kind == "lxc":
            model = opts.get("type") or opts.get("model") or "veth"
        else:
            model = model or opts.get("model") or ""
        macs = PVE_MAC_RE.findall(line)
        mac = opts.get("hwaddr") or opts.get("macaddr") or (macs[0] if macs else "")
        vlan = _pve_int_value(opts.get("tag", opts.get("vlan")), 0)
        out.append(
            {
                "key": str(key),
                "model": model,
                "mac": str(mac),
                "bridge": str(opts.get("bridge") or ""),
                "vlan": vlan,
                "ip": str(opts.get("ip") or ""),
                "gw": str(opts.get("gw") or ""),
                "firewall": _pve_bool(opts.get("firewall")),
            }
        )
    return out


def pve_parse_ips(kind, reply):
    """Addresses reported by a guest (lxc interfaces or qemu guest agent); loopback/link-local out."""
    import ipaddress

    out = []

    def add(value):
        text = str(value or "").strip()
        if not text:
            return
        try:
            ip = ipaddress.ip_interface(text).ip
        except ValueError:
            return
        if ip.is_loopback or ip.is_link_local:
            return
        s = str(ip)
        if s not in out:
            out.append(s)

    rows = reply
    if isinstance(reply, dict):
        if "result" in reply:
            rows = reply.get("result")
        elif "ip-addresses" in reply:
            rows = [reply]
        else:
            rows = list(reply.values())
    if not isinstance(rows, list):
        return out
    for row in rows:
        if isinstance(row, dict):
            ips = row.get("ip-addresses")
            if isinstance(ips, list):
                for item in ips:
                    if not isinstance(item, dict):
                        continue
                    kind_ = str(item.get("ip-address-type") or "").lower()
                    if kind_ not in ("", "ipv4", "ipv6"):
                        continue
                    add(item.get("ip-address"))
            for field in ("inet", "inet6", "ip", "address"):
                val = row.get(field)
                if isinstance(val, str):
                    parts = val.split()
                    add(parts[0] if parts else val)
                elif isinstance(val, list):
                    for item in val:
                        add(item)
        elif isinstance(row, str):
            for m in re.finditer(
                r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]+)?|[0-9A-Fa-f:]{2,}(?:/[0-9]+)?", row
            ):
                add(m.group(0))
    return out


def _pve_reject_dash(value):
    if isinstance(value, str):
        if value.startswith("-"):
            die("no value may start with '-'")
    elif isinstance(value, dict):
        for v in value.values():
            _pve_reject_dash(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _pve_reject_dash(v)


def _pve_check_keys(req, allowed):
    for key in req:
        if key not in allowed:
            die("unknown key in request: %s" % key)


def _pve_int(req, key, lo, hi, default=None, required=False):
    if key not in req or req.get(key) is None:
        if required:
            die("%s is required" % key)
        return default
    value = req.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        die("%s must be a whole number" % key)
    if not lo <= value <= hi:
        die("%s must be between %d and %d" % (key, lo, hi))
    return value


def _pve_bool_field(req, key, default=False):
    if key not in req or req.get(key) is None:
        return default
    value = req.get(key)
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    die("%s must be yes or no" % key)


def _pve_str(req, key, required=False, default="", maxlen=4096):
    value = req.get(key)
    if value is None:
        if required:
            die("%s is required" % key)
        return default
    if not isinstance(value, str):
        die("%s must be text" % key)
    if len(value) > maxlen:
        die("%s is too long" % key)
    if required and not value.strip():
        die("%s is required" % key)
    return value


def _pve_name(value, what="name"):
    text = str(value or "")
    if not PVE_NAME_RE.fullmatch(text):
        die(
            "%s may only use letters, digits, dots and hyphens, and must start and end with a letter or digit"
            % what
        )
    return text


def _pve_volid(value, what="volume id"):
    text = str(value or "")
    if ".." in text or not PVE_VOLID_RE.fullmatch(text):
        die("invalid %s" % what)
    return text


def _pve_tags(value):
    if value is None:
        return ""
    if isinstance(value, str):
        parts = value.split(";")
    elif isinstance(value, (list, tuple)):
        parts = [str(x) for x in value]
    else:
        die("tags must be text separated by ';'")
    out = []
    for part in parts:
        tag = part.strip()
        if not tag:
            continue
        if not PVE_TAG_RE.fullmatch(tag):
            die("each tag must use lower-case letters, digits and _ + . -")
        if tag not in out:
            out.append(tag)
    return ";".join(out)


def _pve_ip(value):
    import ipaddress

    text = str(value or "").strip()
    if text == "dhcp":
        return "dhcp"
    if "/" not in text:
        die("IP address must be 'dhcp' or an IPv4 address with prefix")
    try:
        return str(ipaddress.IPv4Interface(text))
    except ValueError:
        die("IP address must be 'dhcp' or an IPv4 address with prefix")
    return ""


def _pve_gw(value):
    import ipaddress

    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        die("gateway must be an IPv4 address")
    return ""


def _pve_ssh_keys(value):
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        lines = [str(x) for x in value]
    elif isinstance(value, str):
        lines = value.splitlines()
    else:
        die("SSH keys must be text")
    out = []
    for line in lines:
        text = line.strip()
        if not text:
            continue
        if not text.startswith(("ssh-ed25519", "ssh-rsa", "ecdsa-", "sk-")):
            die("SSH key lines must start with ssh-ed25519, ssh-rsa, ecdsa- or sk-")
        if len(text) > 4096:
            die("an SSH key line is too long")
        out.append(text)
    return "\n".join(out)


def _pve_require_storage(node, storage, content=None):
    rows = _pve_call("get", "/nodes/%s/storage" % node) or []
    row = None
    for s in rows if isinstance(rows, list) else []:
        if isinstance(s, dict) and str(s.get("storage") or "") == storage:
            row = s
            break
    if row is None:
        die("storage %s does not exist on %s" % (storage, node))
    if not row.get("active", 1) or not row.get("enabled", 1):
        die("storage %s is not active on %s" % (storage, node))
    if content:
        contents = [c.strip() for c in str(row.get("content") or "").split(",") if c.strip()]
        if content not in contents:
            die("storage %s does not take %s on %s" % (storage, content, node))
    return row


def _pve_storage_content(node, storage, content):
    rows = _pve_call("get", "/nodes/%s/storage/%s/content" % (node, storage), "--content", content)
    out = {}
    for r in rows if isinstance(rows, list) else []:
        if isinstance(r, dict) and r.get("volid"):
            out[str(r.get("volid"))] = r
    return out


def _pve_require_volid(node, storage, content, volid, what="volume"):
    _pve_require_storage(node, storage, content)
    items = _pve_storage_content(node, storage, content)
    if volid not in items:
        die("%s %s is not in storage %s's %s content" % (what, volid, storage, content))
    return items[volid]


def _pve_volid_storage(volid):
    return volid.split(":", 1)[0] if ":" in volid else ""


def _pve_guest_config(node, kind, vmid, path):
    cfg = _pve_call("get", path + "/config") or {}
    return cfg if isinstance(cfg, dict) else {}


def _pve_guest_status(node, kind, vmid, path):
    status = ""
    try:
        st = _pve_call("get", path + "/status/current") or {}
        if isinstance(st, dict):
            status = str(st.get("status") or "")
    except SystemExit:
        status = ""
    if not status:
        try:
            rows = _pve_call("get", "/cluster/resources", "--type", "vm") or []
            for r in rows if isinstance(rows, list) else []:
                if (
                    isinstance(r, dict)
                    and r.get("type") == kind
                    and _pve_int_value(r.get("vmid"), 0) == int(vmid)
                    and str(r.get("node") or "") == node
                ):
                    status = str(r.get("status") or "")
                    break
        except SystemExit:
            status = ""
    return status


def _pve_vm_ids(node=None):
    rows = _pve_call("get", "/cluster/resources", "--type", "vm") or []
    out = {}
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict):
            continue
        vid = _pve_int_value(r.get("vmid"), 0)
        if vid >= 100:
            out[vid] = r
    return out


def _pve_bridges(node):
    rows = _pve_call("get", "/nodes/%s/network" % node) or []
    out = []
    for r in rows if isinstance(rows, list) else []:
        if isinstance(r, dict) and str(r.get("type") or "") in ("bridge", "OVSBridge"):
            name = str(r.get("iface") or "")
            if name and name not in out:
                out.append(name)
    return out


def _pve_node_rights(req):
    node = _pve_str(req, "node", required=True, maxlen=64)
    if not PVE_NODE_RE.fullmatch(node):
        die("invalid Proxmox node name")
    return node


def cmd_pve_guest(_):
    req = _patch_input_json()
    _pve_reject_dash(req)
    _pve_check_keys(req, {"node", "kind", "vmid"})
    node, kind, vmid, path = _pve_guest_path(req)
    config = _pve_guest_config(node, kind, vmid, path)
    for secret in ("cipassword", "sshkeys", "env", "ssh-public-keys"):
        config.pop(secret, None)
    try:
        pending_rows = _pve_call("get", path + "/pending") or []
    except SystemExit:
        pending_rows = []
    pending = []
    for row in pending_rows if isinstance(pending_rows, list) else []:
        if not isinstance(row, dict):
            continue
        if "pending" in row or "delete" in row:
            key = str(row.get("key") or row.get("name") or "")
            if key and key not in pending:
                pending.append(key)
    status = _pve_guest_status(node, kind, vmid, path)
    ips = []
    if status == "running":
        try:
            if kind == "lxc":
                reply = _pve_call("get", path + "/interfaces") or []
            else:
                reply = _pve_call("get", path + "/agent/network-get-interfaces") or {}
            ips = pve_parse_ips(kind, reply)
        except SystemExit:
            ips = []
    try:
        storage_rows = _pve_call("get", "/nodes/%s/storage" % node) or []
    except SystemExit:
        storage_rows = []
    storages = (
        {str(s.get("storage")): str(s.get("type") or "") for s in storage_rows if isinstance(s, dict)}
        if isinstance(storage_rows, list)
        else {}
    )
    try:
        snap_rows = _pve_call("get", path + "/snapshot") or []
    except SystemExit:
        snap_rows = []
    print(
        json.dumps(
            {
                "config": config,
                "pending": pending,
                "ips": ips,
                "agent": _pve_bool(config.get("agent")),
                "disks": pve_parse_disks(kind, config),
                "nets": pve_parse_nets(kind, config),
                "blockers": pve_snapshot_blockers(kind, config, storages),
                "snapshots": pve_list_snapshots(snap_rows),
                "protection": _pve_bool(config.get("protection")),
                "lock": str(config.get("lock") or ""),
                "digest": str(config.get("digest") or ""),
            }
        )
    )


def _pve_content_name(row, volid):
    name = str(row.get("name") or "")
    if not name and "/" in volid:
        name = volid.rsplit("/", 1)[1]
    if not name and ":" in volid:
        name = volid.split(":", 1)[1]
    return name


def cmd_pve_options(_):
    req = _patch_input_json()
    _pve_reject_dash(req)
    _pve_check_keys(req, {"node"})
    node = _pve_node_rights(req)
    nextraw = _pve_call("get", "/cluster/nextid")
    if isinstance(nextraw, dict):
        nextraw = nextraw.get("nextid")
    nextid = _pve_int_value(nextraw, 100)
    used = sorted(set(_pve_vm_ids(node).keys()))
    bridges = sorted(_pve_bridges(node))
    storage_rows = _pve_call("get", "/nodes/%s/storage" % node) or []
    storages, templates, isos = [], [], []
    for s in storage_rows if isinstance(storage_rows, list) else []:
        if not isinstance(s, dict) or not s.get("active", 1):
            continue
        name = str(s.get("storage") or "")
        contents = [c.strip() for c in str(s.get("content") or "").split(",") if c.strip()]
        storages.append(
            {
                "storage": name,
                "type": str(s.get("type") or ""),
                "content": contents,
                "used": _pve_int_value(s.get("used"), 0),
                "total": _pve_int_value(s.get("total"), 0),
                "avail": _pve_int_value(s.get("avail"), 0),
            }
        )
        for content, bucket in (("vztmpl", templates), ("iso", isos)):
            if content not in contents:
                continue
            try:
                rows = (
                    _pve_call("get", "/nodes/%s/storage/%s/content" % (node, name), "--content", content)
                    or []
                )
            except SystemExit:
                rows = []
            for r in rows if isinstance(rows, list) else []:
                if not isinstance(r, dict):
                    continue
                volid = str(r.get("volid") or "")
                if not volid:
                    continue
                bucket.append(
                    {
                        "volid": volid,
                        "name": _pve_content_name(r, volid),
                        "size": _pve_int_value(r.get("size"), 0),
                    }
                )
    status = _pve_call("get", "/nodes/%s/status" % node) or {}
    if not isinstance(status, dict):
        status = {}
    cpuinfo = status.get("cpuinfo") or {}
    mem = status.get("memory") or {}
    cores = _pve_int_value(cpuinfo.get("cpus") or cpuinfo.get("cores"), 0)
    memory = _pve_int_value(mem.get("total"), 0)
    templates.sort(key=lambda x: x["volid"].lower())
    isos.sort(key=lambda x: x["volid"].lower())
    storages.sort(key=lambda x: x["storage"])
    print(
        json.dumps(
            {
                "nextid": nextid,
                "used_ids": used,
                "bridges": bridges,
                "storages": storages,
                "templates": templates,
                "isos": isos,
                "cores": cores,
                "memory": memory,
            }
        )
    )


def cmd_pve_content(_):
    req = _patch_input_json()
    _pve_reject_dash(req)
    _pve_check_keys(req, {"node", "storage", "content"})
    node = _pve_node_rights(req)
    storage = _pve_str(req, "storage", required=True, maxlen=64)
    if not PVE_STORAGE_RE.fullmatch(storage):
        die("invalid storage name")
    content = _pve_str(req, "content", required=True, maxlen=16)
    if content not in ("backup", "iso", "vztmpl"):
        die("content must be backup, iso or vztmpl")
    rows = _pve_call("get", "/nodes/%s/storage/%s/content" % (node, storage), "--content", content) or []
    items = []
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict):
            continue
        volid = str(r.get("volid") or "")
        items.append(
            {
                "volid": volid,
                "name": _pve_content_name(r, volid),
                "size": _pve_int_value(r.get("size"), 0),
                "ctime": _pve_int_value(r.get("ctime"), 0),
                "vmid": _pve_int_value(r.get("vmid"), 0),
                "notes": str(r.get("notes") or ""),
                "protected": _pve_bool(r.get("protected")),
            }
        )
    print(json.dumps({"items": items}))


def cmd_pve_appliances(_):
    req = _patch_input_json()
    _pve_reject_dash(req)
    _pve_check_keys(req, {"node"})
    node = _pve_node_rights(req)
    rows = _pve_call("get", "/nodes/%s/aplinfo" % node) or []
    items = []
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict) or str(r.get("type") or "") != "lxc":
            continue
        items.append(
            {
                "template": str(r.get("template") or "")[:120],
                "os": str(r.get("os") or "")[:120],
                "version": str(r.get("version") or "")[:120],
                "headline": str(r.get("headline") or "")[:120],
                "section": str(r.get("section") or "")[:120],
            }
        )
        if len(items) >= 400:
            break
    print(json.dumps({"items": items}))


def cmd_pve_tasks(_):
    req = _patch_input_json()
    _pve_reject_dash(req)
    _pve_check_keys(req, {"node", "vmid"})
    node = _pve_node_rights(req)
    vmid = _pve_int(req, "vmid", 100, 999999999, default=None)
    opts = ["--source", "all", "--limit", "50"]
    if vmid is not None:
        opts += ["--vmid", str(vmid)]
    rows = _pve_call("get", "/nodes/%s/tasks" % node, *opts) or []
    tasks = []
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict):
            continue
        starttime = _pve_int_value(r.get("starttime"), 0)
        endtime = _pve_int_value(r.get("endtime"), 0)
        tasks.append(
            {
                "upid": str(r.get("upid") or ""),
                "type": str(r.get("type") or ""),
                "id": str(r.get("id") or ""),
                "user": str(r.get("user") or ""),
                "starttime": starttime,
                "endtime": endtime,
                "status": "" if not endtime else str(r.get("status") or ""),
            }
        )
    tasks.sort(key=lambda t: (-t["starttime"], t["upid"]))
    print(json.dumps({"tasks": tasks[:50]}))


def _pve_task_upid(node, upid):
    pattern = (
        r"^UPID:"
        + re.escape(node)
        + r":[0-9A-F]{8}:[0-9A-F]{8,9}:[0-9A-F]{8}:[A-Za-z0-9_]+:[^:\s/]*:[^:\s/]+:$"
    )
    if not isinstance(upid, str) or not re.fullmatch(pattern, upid):
        die("invalid Proxmox task id")
    return upid


def cmd_pve_task_log(_):
    req = _patch_input_json()
    _pve_reject_dash(req)
    _pve_check_keys(req, {"node", "upid"})
    node = _pve_node_rights(req)
    upid = _pve_task_upid(node, req.get("upid"))
    rows = (
        _pve_call(
            "get",
            "/nodes/%s/tasks/%s/log" % (node, upid),
            "--start",
            "0",
            "--limit",
            "5000",
        )
        or []
    )
    lines = []
    for r in rows if isinstance(rows, list) else []:
        text = str(r.get("t") or r.get("line") or r.get("text") or "") if isinstance(r, dict) else str(r)
        lines.extend(text.splitlines())
    st = _pve_call("get", "/nodes/%s/tasks/%s/status" % (node, upid)) or {}
    if not isinstance(st, dict):
        st = {}
    running = str(st.get("status") or "") != "stopped"
    status = "running" if running else str(st.get("exitstatus") or "stopped")
    print(json.dumps({"lines": lines[-400:], "running": running, "status": status}))


def _pve_build_net0(kind, req):
    bridge = _pve_str(req, "bridge", required=True, maxlen=64)
    if not PVE_STORAGE_RE.fullmatch(bridge):
        die("invalid bridge name")
    vlan = _pve_int(req, "vlan", 1, 4094, default=0)
    ip = _pve_ip(req.get("ip")) if req.get("ip") not in (None, "") else ""
    gw = _pve_gw(req.get("gw")) if req.get("gw") not in (None, "") else ""
    if kind == "lxc":
        parts = ["name=eth0", "bridge=" + bridge]
        if vlan:
            parts.append("tag=%d" % vlan)
        if ip:
            parts.append("ip=" + ip)
        if gw:
            parts.append("gw=" + gw)
        if _pve_bool_field(req, "firewall", True):
            parts.append("firewall=1")
        return ",".join(parts)
    parts = ["virtio", "bridge=" + bridge]
    if vlan:
        parts.append("tag=%d" % vlan)
    parts.append("firewall=1")
    return ",".join(parts)


def _pve_build_rootfs_size(req, key="disk_gb"):
    if key in req:
        return _pve_int(req, key, 1, 16384, required=True)
    if "rootfs_gb" in req:
        return _pve_int(req, "rootfs_gb", 1, 16384, required=True)
    die("disk_gb is required")
    return 0


PVE_DO_KEYS = {
    "create_ct": {
        "node",
        "do",
        "vmid",
        "ostemplate",
        "hostname",
        "cores",
        "memory",
        "swap",
        "storage",
        "disk_gb",
        "rootfs_gb",
        "bridge",
        "vlan",
        "ip",
        "gw",
        "firewall",
        "unprivileged",
        "nesting",
        "features",
        "onboot",
        "start",
        "ssh_keys",
        "ssh_public_keys",
        "ssh-public-keys",
        "nameserver",
    },
    "create_vm": {
        "node",
        "do",
        "vmid",
        "name",
        "ostype",
        "cores",
        "cpu",
        "memory",
        "storage",
        "disk_gb",
        "bridge",
        "vlan",
        "iso",
        "iso_volid",
        "uefi",
        "tpm",
        "onboot",
        "start",
    },
    "clone": {"node", "do", "kind", "vmid", "newid", "name", "hostname", "storage"},
    "restore": {
        "node",
        "do",
        "kind",
        "vmid",
        "volid",
        "archive",
        "storage",
        "unique",
        "overwrite",
        "name",
    },
    "delete": {"node", "do", "kind", "vmid", "name"},
    "appliance": {"node", "do", "storage", "template"},
    "iso": {"node", "do", "storage", "url", "filename"},
    "backup_delete": {"node", "do", "storage", "volid"},
}


def pve_do_argv(req):
    """Build (argv, label) for one detached Proxmox change; validates every field."""
    if not isinstance(req, dict):
        die("request must be an object")
    _pve_reject_dash(req)
    do = str(req.get("do") or "")
    if do not in PVE_DO:
        die("unknown Proxmox action")
    _pve_check_keys(req, PVE_DO_KEYS[do])
    node = _pve_node_rights(req)
    if do == "create_ct":
        vmid = _pve_int(req, "vmid", 100, 999999999, required=True)
        hostname = _pve_name(_pve_str(req, "hostname", required=True, maxlen=64), "hostname")
        ostemplate = _pve_volid(_pve_str(req, "ostemplate", required=True, maxlen=260))
        storage = _pve_str(req, "storage", required=True, maxlen=64)
        if not PVE_STORAGE_RE.fullmatch(storage):
            die("invalid storage name")
        disk_gb = _pve_build_rootfs_size(req)
        cores = _pve_int(req, "cores", 1, 256, default=1)
        memory = _pve_int(req, "memory", 16, 4194304, default=512)
        swap = _pve_int(req, "swap", 0, 4194304, default=512)
        net0 = _pve_build_net0("lxc", req)
        unprivileged = _pve_bool_field(req, "unprivileged", True)
        nesting = _pve_bool_field(req, "nesting", False)
        if "features" in req:
            features = req.get("features")
            if isinstance(features, bool):
                nesting = nesting or features
            elif isinstance(features, str) and "nesting=1" in features:
                nesting = True
            elif features not in (None, "", False):
                die("unsupported features option")
        onboot = _pve_bool_field(req, "onboot", False)
        start = _pve_bool_field(req, "start", False)
        keys = ""
        for k in ("ssh_keys", "ssh_public_keys", "ssh-public-keys"):
            if req.get(k) not in (None, ""):
                keys = _pve_ssh_keys(req.get(k))
                break
        nameserver = _pve_str(req, "nameserver", default="", maxlen=256)
        argv = [
            PVESH,
            "create",
            "/nodes/%s/lxc" % node,
            "--vmid",
            str(vmid),
            "--ostemplate",
            ostemplate,
            "--hostname",
            hostname,
            "--cores",
            str(cores),
            "--memory",
            str(memory),
            "--swap",
            str(swap),
            "--rootfs",
            "%s:%d" % (storage, disk_gb),
            "--net0",
            net0,
            "--unprivileged",
            "1" if unprivileged else "0",
            "--onboot",
            "1" if onboot else "0",
            "--start",
            "1" if start else "0",
        ]
        if nesting:
            argv += ["--features", "nesting=1"]
        if keys:
            argv += ["--ssh-public-keys", keys]
        if nameserver:
            argv += ["--nameserver", nameserver]
        return argv, "Create container %s (%d)" % (hostname, vmid)
    if do == "create_vm":
        vmid = _pve_int(req, "vmid", 100, 999999999, required=True)
        name = _pve_name(_pve_str(req, "name", required=True, maxlen=64), "name")
        ostype = _pve_str(req, "ostype", required=True, maxlen=32)
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$", ostype):
            die("invalid guest type")
        cores = _pve_int(req, "cores", 1, 256, default=1)
        memory = _pve_int(req, "memory", 16, 4194304, default=1024)
        cpu = _pve_str(req, "cpu", default="x86-64-v2-AES", maxlen=64)
        if cpu not in ("x86-64-v2-AES", "host"):
            die("CPU type must be x86-64-v2-AES or host")
        storage = _pve_str(req, "storage", required=True, maxlen=64)
        if not PVE_STORAGE_RE.fullmatch(storage):
            die("invalid storage name")
        disk_gb = _pve_build_rootfs_size(req)
        net0 = "virtio,bridge=" + _pve_str(req, "bridge", required=True, maxlen=64)
        if not PVE_STORAGE_RE.fullmatch(net0.split("bridge=", 1)[1]):
            die("invalid bridge name")
        vlan = _pve_int(req, "vlan", 1, 4094, default=0)
        if vlan:
            net0 += ",tag=%d" % vlan
        net0 += ",firewall=1"
        iso = ""
        for k in ("iso", "iso_volid"):
            if req.get(k) not in (None, ""):
                iso = _pve_volid(_pve_str(req, k, maxlen=260))
                break
        uefi = _pve_bool_field(req, "uefi", False)
        tpm = _pve_bool_field(req, "tpm", False)
        onboot = _pve_bool_field(req, "onboot", False)
        start = _pve_bool_field(req, "start", False)
        argv = [
            PVESH,
            "create",
            "/nodes/%s/qemu" % node,
            "--vmid",
            str(vmid),
            "--name",
            name,
            "--ostype",
            ostype,
            "--cores",
            str(cores),
            "--sockets",
            "1",
            "--cpu",
            cpu,
            "--memory",
            str(memory),
            "--scsihw",
            "virtio-scsi-single",
            "--scsi0",
            "%s:%d,discard=on,iothread=1" % (storage, disk_gb),
            "--net0",
            net0,
            "--agent",
            "enabled=1",
            "--onboot",
            "1" if onboot else "0",
            "--start",
            "1" if start else "0",
        ]
        if iso:
            argv += ["--ide2", iso + ",media=cdrom"]
            boot = "order=scsi0;ide2;net0"
        else:
            boot = "order=scsi0;net0"
        argv += ["--boot", boot]
        if uefi:
            argv += [
                "--bios",
                "ovmf",
                "--efidisk0",
                "%s:1,efitype=4m,pre-enrolled-keys=1" % storage,
                "--machine",
                "q35",
            ]
        if tpm:
            argv += ["--tpmstate0", "%s:1,version=v2.0" % storage]
        return argv, "Create VM %s (%d)" % (name, vmid)
    if do == "clone":
        src_node, kind, vmid, path = _pve_guest_path(req)
        newid = _pve_int(req, "newid", 100, 999999999, required=True)
        if newid == vmid:
            die("the new guest id must be different from the source")
        name = ""
        if req.get("name") not in (None, ""):
            name = _pve_str(req, "name", maxlen=64)
        if not name and req.get("hostname") not in (None, ""):
            name = _pve_str(req, "hostname", maxlen=64)
        if name:
            name = _pve_name(name, "name")
        storage = _pve_str(req, "storage", default="", maxlen=64)
        if storage and not PVE_STORAGE_RE.fullmatch(storage):
            die("invalid storage name")
        argv = [PVESH, "create", path + "/clone", "--newid", str(newid), "--full", "1"]
        if name:
            argv += ["--hostname" if kind == "lxc" else "--name", name]
        if storage:
            argv += ["--storage", storage]
        return argv, "Clone %s %d to %d" % (kind, vmid, newid)
    if do == "restore":
        _pve_guest_path(req)
        node, kind, vmid = str(req.get("node")), str(req.get("kind")), int(req.get("vmid"))
        volid = ""
        for k in ("volid", "archive"):
            if req.get(k) not in (None, ""):
                volid = _pve_volid(_pve_str(req, k, required=True, maxlen=260))
                break
        if not volid:
            die("volid is required")
        storage = _pve_str(req, "storage", required=True, maxlen=64)
        if not PVE_STORAGE_RE.fullmatch(storage):
            die("invalid storage name")
        unique = _pve_bool_field(req, "unique", False)
        overwrite = _pve_bool_field(req, "overwrite", False)
        name = req.get("name")
        if name not in (None, ""):
            name = _pve_name(_pve_str(req, "name", maxlen=64), "name")
        if overwrite and not name:
            die("name is required to overwrite a guest")
        argv = [
            PVESH,
            "create",
            "/nodes/%s/%s" % (node, kind),
            "--vmid",
            str(vmid),
        ]
        if kind == "lxc":
            argv += ["--ostemplate", volid, "--restore", "1"]
        else:
            argv += ["--archive", volid]
        argv += ["--storage", storage, "--unique", "1" if unique else "0"]
        if overwrite:
            argv += ["--force", "1"]
        return argv, "Restore %s %d from %s" % (kind, vmid, volid)
    if do == "delete":
        _pve_guest_path(req)
        name = _pve_name(_pve_str(req, "name", required=True, maxlen=64), "name")
        return (
            [
                PVESH,
                "delete",
                "/nodes/%s/%s/%d" % (str(req.get("node")), str(req.get("kind")), int(req.get("vmid"))),
                "--purge",
                "1",
                "--destroy-unreferenced-disks",
                "0",
            ],
            "Delete %s %s (%d)" % (str(req.get("kind")), name, int(req.get("vmid"))),
        )
    if do == "appliance":
        storage = _pve_str(req, "storage", required=True, maxlen=64)
        if not PVE_STORAGE_RE.fullmatch(storage):
            die("invalid storage name")
        template = _pve_str(req, "template", required=True, maxlen=200)
        if ":" in template:
            template = _pve_volid(template, "template")
        elif not re.match(r"^[A-Za-z0-9][A-Za-z0-9._+_-]{0,199}$", template):
            die("invalid appliance template")
        return (
            [PVESH, "create", "/nodes/%s/aplinfo" % node, "--storage", storage, "--template", template],
            "Download appliance %s" % template,
        )
    if do == "iso":
        storage = _pve_str(req, "storage", required=True, maxlen=64)
        if not PVE_STORAGE_RE.fullmatch(storage):
            die("invalid storage name")
        import urllib.parse

        url = _pve_str(req, "url", required=True, maxlen=2048).strip()
        try:
            parsed = urllib.parse.urlparse(url)
        except ValueError:
            die("ISO address must be an https URL")
        if parsed.scheme.lower() != "https" or not parsed.netloc or any(c.isspace() for c in url):
            die("ISO address must be an https URL")
        filename = _pve_str(req, "filename", required=True, maxlen=200)
        if not PVE_ISO_NAME_RE.fullmatch(filename):
            die("ISO file name must end in .iso and use letters, digits, . _ -")
        return (
            [
                PVESH,
                "create",
                "/nodes/%s/storage/%s/download-url" % (node, storage),
                "--url",
                url,
                "--filename",
                filename,
                "--content",
                "iso",
                "--verify-certificates",
                "1",
            ],
            "Download ISO %s" % filename,
        )
    if do == "backup_delete":
        storage = _pve_str(req, "storage", required=True, maxlen=64)
        if not PVE_STORAGE_RE.fullmatch(storage):
            die("invalid storage name")
        volid = _pve_volid(_pve_str(req, "volid", required=True, maxlen=260))
        after = volid.split(":", 1)[1] if ":" in volid else ""
        if "backup/vzdump-" not in volid and not after.startswith("backup/"):
            die("only backup volumes can be deleted here")
        return (
            [PVESH, "delete", "/nodes/%s/storage/%s/content/%s" % (node, storage, volid)],
            "Delete backup %s" % volid,
        )
    die("unknown Proxmox action")
    return [], ""


def _pve_check_do_guards(req):
    do = str(req.get("do") or "")
    node = str(req.get("node") or "")
    if do in ("create_ct", "create_vm"):
        vmid = int(req.get("vmid"))
        if vmid in _pve_vm_ids():
            die("guest id %d is already in use" % vmid)
        storage = str(req.get("storage") or "")
        _pve_require_storage(node, storage, "rootdir" if do == "create_ct" else "images")
        bridge = str(req.get("bridge") or "")
        if bridge not in _pve_bridges(node):
            die("bridge %s is not on %s" % (bridge, node))
        if do == "create_ct":
            ostemplate = str(req.get("ostemplate") or "")
            src = _pve_volid_storage(ostemplate)
            _pve_require_volid(node, src, "vztmpl", ostemplate, "template")
        else:
            iso = str(req.get("iso") or req.get("iso_volid") or "")
            if iso:
                src = _pve_volid_storage(iso)
                _pve_require_volid(node, src, "iso", iso, "ISO")
    elif do == "clone":
        kind = str(req.get("kind") or "")
        vmid = int(req.get("vmid"))
        resources = _pve_vm_ids()
        src = resources.get(vmid)
        if src is None or src.get("type") != kind or str(src.get("node") or "") != node:
            die("the source guest %d does not exist on %s" % (vmid, node))
        newid = int(req.get("newid"))
        if newid in resources:
            die("guest id %d is already in use" % newid)
        storage = str(req.get("storage") or "")
        if storage:
            _pve_require_storage(node, storage, "rootdir" if kind == "lxc" else "images")
    elif do == "restore":
        kind = str(req.get("kind") or "")
        vmid = int(req.get("vmid"))
        resources = _pve_vm_ids()
        overwrite = _pve_bool(req.get("overwrite"))
        if overwrite:
            row = resources.get(vmid)
            if row is None or row.get("type") != kind or str(row.get("node") or "") != node:
                die("guest %d does not exist on %s" % (vmid, node))
            path = "/nodes/%s/%s/%d" % (node, kind, vmid)
            if str(row.get("status") or "") != "stopped":
                die("guest %d must be stopped before it is restored over" % vmid)
            cfg = _pve_guest_config(node, kind, vmid, path)
            if cfg.get("lock"):
                die("guest %d is locked; wait for the task or unlock it in Proxmox" % vmid)
            if _pve_bool(cfg.get("protection")):
                die("guest %d is protected; turn protection off in Proxmox first" % vmid)
            cur = str(cfg.get("name") or cfg.get("hostname") or "")
            if not cur or str(req.get("name") or "") != cur:
                die("the guest name does not match the guest being overwritten")
        elif vmid in resources:
            die("guest id %d is already in use" % vmid)
        volid = str(req.get("volid") or req.get("archive") or "")
        src = _pve_volid_storage(volid)
        _pve_require_volid(node, src, "backup", volid, "backup")
        storage = str(req.get("storage") or "")
        _pve_require_storage(node, storage, "rootdir" if kind == "lxc" else "images")
    elif do == "delete":
        kind = str(req.get("kind") or "")
        vmid = int(req.get("vmid"))
        resources = _pve_vm_ids()
        row = resources.get(vmid)
        if row is None or row.get("type") != kind or str(row.get("node") or "") != node:
            die("guest %d does not exist on %s" % (vmid, node))
        if str(row.get("status") or "") != "stopped":
            die("guest %d must be stopped before it is deleted" % vmid)
        path = "/nodes/%s/%s/%d" % (node, kind, vmid)
        cfg = _pve_guest_config(node, kind, vmid, path)
        if cfg.get("lock"):
            die("guest %d is locked; wait for the task or unlock it in Proxmox" % vmid)
        if _pve_bool(cfg.get("protection")):
            die("guest %d is protected; turn protection off in Proxmox first" % vmid)
        cur = str(cfg.get("name") or cfg.get("hostname") or "")
        if not cur or str(req.get("name") or "") != cur:
            die("the guest name does not match the guest being deleted")
    elif do == "appliance":
        storage = str(req.get("storage") or "")
        _pve_require_storage(node, storage, "vztmpl")
        template = str(req.get("template") or "")
        if ":" in template:
            src = _pve_volid_storage(template)
            _pve_require_volid(node, src, "vztmpl", template, "template")
    elif do == "iso":
        storage = str(req.get("storage") or "")
        _pve_require_storage(node, storage, "iso")
    elif do == "backup_delete":
        storage = str(req.get("storage") or "")
        volid = str(req.get("volid") or "")
        st_row = _pve_require_storage(node, storage, "backup")
        row = _pve_require_volid(node, storage, "backup", volid, "backup")
        if "backup/vzdump-" not in volid:
            after = volid.split(":", 1)[1] if ":" in volid else ""
            if str(st_row.get("type") or "").lower() != "pbs" or not after.startswith("backup/"):
                die("only backup volumes can be deleted here")
        if _pve_bool(row.get("protected")):
            die("backup %s is protected; turn protection off in Proxmox first" % volid)


def _pve_clean_jobs():
    try:
        names = os.listdir(PVE_JOB_DIR)
    except OSError:
        return
    cutoff = time.time() - 86400
    for name in names:
        path = os.path.join(PVE_JOB_DIR, name)
        try:
            if os.path.isfile(path) and os.path.getmtime(path) < cutoff:
                os.unlink(path)
        except OSError:
            pass


def cmd_pve_do(_):
    req = _patch_input_json()
    extra = accept = None
    if req.get("do") in ("create_ct", "create_vm"):
        extra, accept = req.pop("extra", None), req.pop("accept", None)
    argv, label = pve_do_argv(req)
    _pve_check_do_guards(req)

    def launch():
        full = argv
        if extra:
            _pve_reject_dash(extra)
            schema = pve_load_schema(_pve_api)
            full = pve_merge_argv(argv, pve_create_extra(schema, dict(req, accept=accept), extra))
        return {"ok": True, "job": _pve_start_job(full, label)}

    print(json.dumps(pve_answer(launch)))


def _pve_job_lines(path):
    try:
        with open(path + ".log", "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 400_000))
            data = f.read(400_000).decode("utf-8", "replace")
    except OSError:
        return []
    lines = data.splitlines()
    return lines[1:] if size > 400_000 else lines


def _pve_job_failed_detail(lines, exit_code):
    for line in reversed(lines):
        text = line.strip()
        if text.startswith("TASK ERROR:"):
            return text
    for line in reversed(lines):
        text = line.strip()
        if text:
            return text
    if exit_code:
        return "The task failed (exit %d)" % exit_code
    return "The task failed"


def cmd_pve_job(_):
    req = _patch_input_json()
    _pve_check_keys(req, {"job"})
    job = _pve_str(req, "job", required=True, maxlen=32)
    if not PVE_JOB_RE.fullmatch(job):
        die("invalid job id")
    path = os.path.join(PVE_JOB_DIR, job)
    lines = _pve_job_lines(path)
    state = ""
    detail = ""
    exit_path = path + ".exit"
    task_error = next(
        (line.strip() for line in reversed(lines) if line.strip().startswith("TASK ERROR:")), ""
    )
    useful = [line.strip() for line in lines if line.strip()]
    if os.path.exists(exit_path):
        try:
            with open(exit_path, encoding="utf-8", errors="replace") as f:
                code = int((f.read() or "1").strip() or "1")
        except OSError, ValueError:
            code = 1
        if code != 0 or task_error:
            state = "failed"
            detail = task_error or _pve_job_failed_detail(lines, code)
        else:
            state = "done"
            detail = useful[-1] if useful else ""
    elif task_error:
        state = "failed"
        detail = task_error
    else:
        active = ""
        try:
            r = run([SYSTEMCTL, "is-active", "opsdesk-pve-" + job], timeout=10)
            active = (r.stdout or "").strip()
        except OSError, subprocess.SubprocessError:
            active = ""
        if active in ("active", "activating") or os.path.exists(exit_path):
            state = "running"  # also when it ended just now: the next look reads how
            detail = useful[-1] if useful else ""
        else:
            state = "gone"
            detail = useful[-1] if useful else ""
    print(json.dumps({"state": state, "lines": lines[-40:], "detail": detail}))


def pve_edit_net(kind, line, change):
    """Change bridge/vlan/ip/gw of one netN config line, keeping MAC, model and all other options."""
    if kind not in ("qemu", "lxc"):
        die("guest kind must be qemu or lxc")
    if not isinstance(change, dict):
        die("net change must be an object")
    _pve_check_keys(change, {"key", "bridge", "vlan", "ip", "gw"})
    text = str(line or "")
    opts = []
    for raw in text.split(","):
        part = raw.strip()
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
            opts.append([k.strip(), v.strip()])
        else:
            opts.append([part, None])
    if "bridge" in change:
        bridge = _pve_str(change, "bridge", required=True, maxlen=64)
        if not PVE_STORAGE_RE.fullmatch(bridge):
            die("invalid bridge name")
        found = False
        for pair in opts:
            if pair[0] == "bridge":
                pair[1] = bridge
                found = True
        if not found:
            opts.append(["bridge", bridge])
    if "vlan" in change:
        vlan = _pve_int(change, "vlan", 0, 4094, required=True)  # 0: no VLAN
        opts = [p for p in opts if p[0] not in ("tag", "vlan")]
        if vlan:
            opts.append(["tag", str(vlan)])
    if "ip" in change:
        raw_ip = change.get("ip")
        opts = [p for p in opts if p[0] != "ip"]
        if raw_ip not in (None, ""):
            opts.append(["ip", _pve_ip(raw_ip)])
    if "gw" in change:
        raw_gw = change.get("gw")
        opts = [p for p in opts if p[0] != "gw"]
        if raw_gw not in (None, ""):
            opts.append(["gw", _pve_gw(raw_gw)])
    return ",".join(k if v is None else "%s=%s" % (k, v) for k, v in opts)


def _pve_set_int_field(req, key, lo, hi, set_map, flag=None):
    value = _pve_int(req, key, lo, hi, required=False)
    if value is not None:
        set_map.append((flag or key, str(value)))
    return value


def cmd_pve_set(_):
    req = _patch_input_json()
    _pve_reject_dash(req)
    _pve_check_keys(req, {"node", "kind", "vmid", "digest", "set"})
    node, kind, vmid, path = _pve_guest_path(req)
    digest = _pve_str(req, "digest", required=True, maxlen=128)
    if any(c.isspace() for c in digest):
        die("invalid configuration digest")
    changes = req.get("set")
    if not isinstance(changes, dict) or not changes:
        die("no settings to change")
    _pve_reject_dash(changes)
    allowed = {
        "name",
        "cores",
        "memory",
        "balloon",
        "swap",
        "onboot",
        "description",
        "tags",
        "protection",
        "agent",
        "cdrom",
        "net",
    }
    _pve_check_keys(changes, allowed)
    cfg = _pve_guest_config(node, kind, vmid, path)
    opts = []
    delete_fields = []
    if "name" in changes:
        name = _pve_name(_pve_str(changes, "name", required=True, maxlen=64), "name")
        opts += ["--hostname" if kind == "lxc" else "--name", name]
    memory = None
    if "cores" in changes:
        value = _pve_int(changes, "cores", 1, 256, required=True)
        opts += ["--cores", str(value)]
    if "memory" in changes:
        memory = _pve_int(changes, "memory", 16, 4194304, required=True)
        opts += ["--memory", str(memory)]
    if "balloon" in changes:
        if kind != "qemu":
            die("balloon memory is only available for virtual machines")
        value = _pve_int(changes, "balloon", 0, 4194304, required=True)
        opts += ["--balloon", str(value)]
    if "swap" in changes:
        if kind != "lxc":
            die("swap is only available for containers")
        value = _pve_int(changes, "swap", 0, 4194304, required=True)
        opts += ["--swap", str(value)]
    if "memory" in changes or "balloon" in changes:
        mem_val = memory if memory is not None else _pve_int_value(cfg.get("memory"), 0)
        bal_val = (
            _pve_int(changes, "balloon", 0, 4194304, required=True)
            if "balloon" in changes
            else _pve_int_value(cfg.get("balloon"), 0)
        )
        if bal_val > mem_val:
            die("balloon memory cannot be more than memory")
    if "onboot" in changes:
        opts += ["--onboot", "1" if _pve_bool_field(changes, "onboot") else "0"]
    if "protection" in changes:
        opts += ["--protection", "1" if _pve_bool_field(changes, "protection") else "0"]
    if "agent" in changes:
        if kind != "qemu":
            die("the guest agent setting is only available for virtual machines")
        opts += ["--agent", "1" if _pve_bool_field(changes, "agent") else "0"]
    if "description" in changes:
        desc = changes.get("description")
        if not isinstance(desc, str):
            die("description must be text")
        if len(desc) > 8000:
            die("description is too long")
        if desc.strip():
            opts += ["--description", desc]
        else:
            delete_fields.append("description")
    if "tags" in changes:
        tags = _pve_tags(changes.get("tags"))
        if tags:
            opts += ["--tags", tags]
        else:
            delete_fields.append("tags")
    if "cdrom" in changes:
        if kind != "qemu":
            die("CD drives are only available for virtual machines")
        cdrom = _pve_str(changes, "cdrom", required=True, maxlen=260).strip()
        if cdrom != "none":
            cdrom = _pve_volid(cdrom, "ISO volume")
            val = cdrom + ",media=cdrom"
        else:
            val = "none,media=cdrom"
        target = ""
        for key in sorted(cfg):
            if PVE_DISK_RE.match(str(key)) and "media=cdrom" in str(cfg.get(key) or ""):
                target = str(key)
                break
        if not target:
            if "ide2" in cfg:
                die("the guest has no CD drive and ide2 is already in use")
            target = "ide2"
        opts += ["--" + target, val]
    if "net" in changes:
        net = changes.get("net")
        if not isinstance(net, dict):
            die("net change must be an object")
        _pve_reject_dash(net)
        net_key = _pve_str(net, "key", required=True, maxlen=16)
        if not re.match(r"^net[0-9]+$", net_key):
            die("invalid network interface name")
        if net_key not in cfg:
            die("network interface %s is not in the guest's configuration" % net_key)
        _pve_check_keys(net, {"key", "bridge", "vlan", "ip", "gw"})
        line = pve_edit_net(kind, str(cfg.get(net_key) or ""), net)
        opts += ["--" + net_key, line]
    if delete_fields:
        opts += ["--delete", ",".join(delete_fields)]
    if not opts:
        die("no settings to change")
    res = _pve_call("set", path + "/config", "--digest", digest, *opts, timeout=120)
    _pve_wait(node, res, timeout=300)
    print(json.dumps({"ok": True, "node": node, "kind": kind, "vmid": vmid}))


def cmd_pve_resize(_):
    req = _patch_input_json()
    _pve_reject_dash(req)
    _pve_check_keys(req, {"node", "kind", "vmid", "disk", "add_gb"})
    node, kind, vmid, path = _pve_guest_path(req)
    disk = _pve_str(req, "disk", required=True, maxlen=32)
    if not PVE_DISK_RE.fullmatch(disk):
        die("invalid disk name")
    add_gb = _pve_int(req, "add_gb", 1, 16384, required=True)
    cfg = _pve_guest_config(node, kind, vmid, path)
    disks = {d["key"]: d for d in pve_parse_disks(kind, cfg)}
    if disk not in disks:
        die("disk %s is not in the guest's configuration" % disk)
    if not disks[disk]["resizable"]:
        die("disk %s cannot be resized here" % disk)
    res = _pve_call("set", path + "/resize", "--disk", disk, "--size", "+%dG" % add_gb, timeout=300)
    _pve_wait(node, res, timeout=PVE_TASK_TIMEOUT)
    print(json.dumps({"ok": True, "node": node, "kind": kind, "vmid": vmid, "disk": disk}))


# ---------------------------------------------------------------- Proxmox settings (docs/PROXMOX.md)
# Forms built from the host's own API description (apidoc.js), and every write checked against it here.
# Proxmox refuses root nothing, so these checks are the only guard. All I/O goes through an `api(verb,
# path, params)` function, so the demo runs the very same checks against its own state.

PVE_APIDOC = "/usr/share/pve-docs/api-viewer/apidoc.js"
PVE_PERL = "/usr/bin/perl"
# pvesh with its arguments read from stdin, so that a password is never in a process's argument list.
PVE_PERL_PVESH = (
    "use PVE::CLI::pvesh; @ARGV = split(/\\0/, do { local $/; <STDIN> }, -1);"
    " PVE::CLI::pvesh->run_cli_handler();"
)
PVE_SECRET_KEYS = ("cipassword", "password", "env")
PVE_SECRET_SET = "(set)"  # noqa: S105 - what is shown, and accepted back, in place of a secret
PVE_SCHEMA_FORMAT = 1

_PVE_N = r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}"
_PVE_G = r"/nodes/%s/(?:qemu|lxc)/[1-9][0-9]{2,8}" % _PVE_N
_PVE_Q = r"/nodes/%s/qemu/[1-9][0-9]{2,8}" % _PVE_N
_PVE_L = r"/nodes/%s/lxc/[1-9][0-9]{2,8}" % _PVE_N
_PVE_W = r"[A-Za-z][A-Za-z0-9_-]{1,63}"  # snapshot, alias and IP set names
# The only method and path pairs the settings commands may call.
PVE_ALLOWED = (
    ("get", r"/version|/nodes|/cluster/resources"),
    ("get", r"/nodes/%s/(?:network|storage|hardware/usb|hardware/pci|capabilities/qemu/cpu)" % _PVE_N),
    ("get", r"/nodes/%s/storage/[A-Za-z][A-Za-z0-9_.-]{0,63}/content" % _PVE_N),
    ("get", _PVE_G + r"/(?:config|pending|snapshot|firewall/(?:options|rules|aliases|ipset|log))"),
    ("get", _PVE_G + r"/firewall/ipset/" + _PVE_W),
    ("set", _PVE_G + r"/(?:config|firewall/options)"),
    ("set", _PVE_G + r"/snapshot/%s/config" % _PVE_W),
    ("set", _PVE_Q + r"/cloudinit"),
    ("set", _PVE_G + r"/firewall/(?:rules/[0-9]{1,4}|aliases/%s)" % _PVE_W),
    ("create", _PVE_G + r"/(?:template|migrate|firewall/(?:rules|aliases|ipset))"),
    ("create", _PVE_G + r"/firewall/ipset/" + _PVE_W),
    ("create", _PVE_Q + r"/move_disk"),
    ("create", _PVE_L + r"/move_volume"),
    ("delete", _PVE_G + r"/firewall/(?:rules/[0-9]{1,4}|aliases/%s|ipset/%s)" % (_PVE_W, _PVE_W)),
    ("delete", _PVE_G + r"/firewall/ipset/%s/[0-9A-Za-z.:_-]{1,64}(?:%%2F[0-9]{1,3})?" % _PVE_W),
)

PVE_GROUPS = {
    "general": "name hostname description tags ostype arch template protection pool vmid ha-managed",
    "cpu": "cores sockets vcpus cpu cpulimit cpuunits numa affinity",
    "memory": "memory balloon shares swap hugepages keephugepages allow-ksm",
    "disk": "rootfs mp unused scsi virtio sata ide efidisk0 tpmstate0 cdrom storage",
    "network": "net",
    "dns": "nameserver searchdomain",
    "options": "onboot startup boot bootdisk agent hotplug acpi kvm bios machine tablet localtime startdate"
    " reboot watchdog features unprivileged cmode timezone entrypoint env start freeze smbios1 vmgenid"
    " migrate_speed migrate_downtime autostart tdf ostemplate",
    "cloudinit": "citype ciuser cipassword ciupgrade cicustom ipconfig sshkeys ssh-public-keys password",
    "display": "vga spice_enhancements keyboard console tty",
    "devices": "scsihw hostpci usb serial parallel audio0 rng0 dev virtiofs ivshmem amd-sev intel-tdx",
}
PVE_INDEX_COUNT = {
    "net": 32, "ipconfig": 32, "scsi": 31, "virtio": 16, "ide": 4, "sata": 6, "unused": 256, "mp": 256,
    "usb": 14, "hostpci": 16, "serial": 4, "parallel": 3, "numa": 8, "dev": 256, "virtiofs": 10,
}  # fmt: skip
_PVE_RUNS = "It can run a program on the Proxmox server itself."
_PVE_INTERNAL = "Proxmox uses it internally."
PVE_LOCKED = {
    "hookscript": _PVE_RUNS,
    "args": _PVE_RUNS,
    "cicustom": "It takes files from the Proxmox server, which OpsDesk does not manage.",
    "vmstatestorage": "OpsDesk leaves where the memory of snapshots goes to Proxmox.",
    "lock": "Proxmox sets this itself while it works on a guest.",
    "skiplock": "It would override a lock that protects the guest.",
    "revert": "It would throw changes away without showing them.",
    "force": "It would overwrite without asking.",
    "delete": _PVE_INTERNAL,
    "digest": _PVE_INTERNAL,
    "vmstate": _PVE_INTERNAL,
    "runningmachine": _PVE_INTERNAL,
    "runningcpu": _PVE_INTERNAL,
    "parent": _PVE_INTERNAL,
    "snaptime": _PVE_INTERNAL,
    "meta": _PVE_INTERNAL,
    "background_delay": _PVE_INTERNAL,
    "archive": "Restoring a backup has its own screen.",
    "restore": "Restoring a backup has its own screen.",
    "unique": "Restoring a backup has its own screen.",
    "live-restore": "Restoring a backup has its own screen.",
    "ignore-unpack-errors": "Restoring a backup has its own screen.",
    "template": "Turning a guest into a template is an action of its own.",
    "unused": "A disk that is not attached is handled with the disk actions.",
    "env": "It can hold passwords, so OpsDesk does not show or change it.",
}
PVE_LOCKED_CONFIG = {"unprivileged": "Proxmox cannot safely change this on an existing container."}
PVE_LOCKED_CREATE = {"vmid": "Set by the guest id field.", "ostemplate": "Set by the template field."}

PVE_DISK_KEY = re.compile(r"^(?:rootfs|cdrom|efidisk0|tpmstate0|(?:scsi|sata|virtio|ide|mp|unused)[0-9]+)$")
PVE_SCHEMA_PATHS = {
    "config": ("PUT", "/{vmid}/config"),
    "create": ("POST", ""),
    "migrate": ("POST", "/{vmid}/migrate"),
    "fw_options": ("PUT", "/{vmid}/firewall/options"),
    "rule_add": ("POST", "/{vmid}/firewall/rules"),
    "rule_change": ("PUT", "/{vmid}/firewall/rules/{pos}"),
    "alias_add": ("POST", "/{vmid}/firewall/aliases"),
    "alias_change": ("PUT", "/{vmid}/firewall/aliases/{name}"),
    "ipset_add": ("POST", "/{vmid}/firewall/ipset"),
    "entry_add": ("POST", "/{vmid}/firewall/ipset/{name}"),
}
PVE_PROP_KEEP = (
    "type", "description", "default", "minimum", "maximum", "maxLength", "minLength", "pattern",
    "enum", "optional", "default_key", "alias", "keyAlias",
)  # fmt: skip


class _PveRefused(Exception):
    """A request OpsDesk will not pass on: answered as {"ok": false, "code", "message"}."""

    def __init__(self, message, code="invalid_input", risks=None):
        super().__init__(message)
        self.code = code
        self.risks = risks or []


def pve_answer(fn):
    try:
        return fn()
    except _PveRefused as e:
        return {"ok": False, "code": e.code, "message": str(e), "risks": e.risks}


def pve_allowed(verb, path):
    if not any(v == verb and re.fullmatch(pattern, path) for v, pattern in PVE_ALLOWED):
        raise _PveRefused("OpsDesk does not make this Proxmox call: %s %s" % (verb, path), "not_allowed")


# ---- the description


def _pve_trim_prop(prop):
    out = {k: prop[k] for k in PVE_PROP_KEEP if k in prop}
    if "description" in out:
        out["description"] = str(out["description"])[:400]
    fmt = prop.get("format")
    if isinstance(fmt, dict):
        out["format"] = {str(k): _pve_trim_prop(v) for k, v in fmt.items() if isinstance(v, dict)}
    elif isinstance(fmt, str):
        out["format"] = fmt
    return out


def pve_trim_schema(tree):
    """The parts of the apiSchema tree the forms and checks use: {kind: {name: {key: property}}}."""
    by_path = {}
    stack = list(tree)
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            by_path[str(node.get("path") or "")] = node.get("info") or {}
            stack.extend(node.get("children") or [])
    out = {}
    for kind in ("qemu", "lxc"):
        base = "/nodes/{node}/%s" % kind
        out[kind] = {}
        for name, (method, tail) in PVE_SCHEMA_PATHS.items():
            info = (by_path.get(base + tail) or {}).get(method) or {}
            props = (info.get("parameters") or {}).get("properties") or {}
            out[kind][name] = {str(k): _pve_trim_prop(v) for k, v in props.items()}
        if not out[kind]["config"]:
            raise _PveRefused(
                "This Proxmox server's API description does not say what a guest's settings are.", "no_schema"
            )
    return out


def pve_read_apidoc(path):
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read(40 << 20)
        start = text.index("[", text.index("apiSchema"))
        tree = json.JSONDecoder().raw_decode(text, start)[0]
    except (OSError, ValueError) as e:
        raise _PveRefused(
            "OpsDesk cannot read this Proxmox server's API description (%s), so it cannot build the settings"
            " forms. Is the package pve-docs installed?" % path,
            "no_schema",
        ) from e
    return pve_trim_schema(tree)


def pve_load_schema(api):
    """The trimmed description with the Proxmox version, kept until apidoc.js changes."""
    try:
        st = os.stat(PVE_APIDOC)
        stamp = "%d-%d-%d" % (PVE_SCHEMA_FORMAT, st.st_mtime_ns, st.st_size)
    except OSError:
        stamp = ""
    cache = os.path.join(PVE_JOB_DIR, "schema.json")
    with contextlib.suppress(OSError, ValueError), open(cache, encoding="utf-8") as f:
        kept = json.load(f)
        if stamp and kept.get("stamp") == stamp:
            return kept
    out = {"stamp": stamp, "kinds": pve_read_apidoc(PVE_APIDOC)}
    out["version"] = str((api("get", "/version") or {}).get("version") or "")
    with contextlib.suppress(OSError):
        os.makedirs(PVE_JOB_DIR, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=PVE_JOB_DIR)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(out, f)
        os.replace(tmp, cache)
    return out


def _pve_base_key(key, props):
    """(property name, base, index) of a settings key; net3 is net[n]."""
    if key in props:
        return key, key, None
    m = re.fullmatch(r"([a-z_-]+?)(0|[1-9][0-9]{0,2})", key)
    if m and m.group(1) + "[n]" in props and int(m.group(2)) < PVE_INDEX_COUNT.get(m.group(1), 256):
        return m.group(1) + "[n]", m.group(1), int(m.group(2))
    return "", key, None


def _pve_pattern(pattern):
    """A Perl pattern from the description as one Python reads, or "" when it cannot."""
    text = str(pattern or "").replace("(?^i:", "(?i:").replace("(?^:", "(?:").replace("\\z", "\\Z")
    try:
        re.compile(text)
    except re.error:
        return ""
    return text


def _pve_number(value):
    try:
        number = float(value)
    except TypeError, ValueError:
        return None
    return int(number) if number == int(number) else number


def _pve_group(base):
    for group, keys in PVE_GROUPS.items():
        if base in keys.split():
            return group
    return "other"


def _pve_locked(base, where):
    extra = PVE_LOCKED_CREATE if where == "create" else PVE_LOCKED_CONFIG
    return PVE_LOCKED.get(base) or extra.get(base, "")


def pve_field(name, prop, where="config", part=False):
    """One property of the description as the Field the screens build a form from."""
    indexed = name.endswith("[n]")
    key = name[:-3] if indexed else name
    fmt = prop.get("format")
    parts = []
    default_part = ""
    if isinstance(fmt, dict):
        parts = [pve_field(k, v, where, True) for k, v in fmt.items() if "alias" not in v]
        default_part = next((k for k, v in fmt.items() if v.get("default_key")), "")
    kind = str(prop.get("type") or "string")
    if prop.get("enum"):
        kind = "enum"
    elif parts:
        kind = "parts"
    elif kind not in ("string", "integer", "number", "boolean"):
        kind = "string"
    return {
        "key": key,
        "indexed": indexed,
        "count": PVE_INDEX_COUNT.get(key, 256) if indexed else 1,
        "type": kind,
        "help": str(prop.get("description") or ""),
        "default": prop.get("default"),
        "min": _pve_number(prop.get("minimum")),
        "max": _pve_number(prop.get("maximum")),
        "max_length": _pve_number(prop.get("maxLength")),
        "pattern": _pve_pattern(prop.get("pattern")),
        "format": fmt if isinstance(fmt, str) else "",
        "choices": [str(x) for x in prop.get("enum") or []],
        "required": not prop.get("optional"),
        "parts": parts,
        "default_part": default_part,
        "group": "" if part else _pve_group(key),
        "locked": "" if part else _pve_locked(key, where),
    }


def _pve_fields(props, where, skip=()):
    return [pve_field(k, v, where) for k, v in props.items() if k not in skip]


def _pve_own_field(key, kind="string", required=True):
    prop = {"type": kind}
    if not required:
        prop["optional"] = 1
    return pve_field(key, prop)


def _pve_action_fields(schema, kind):
    s = schema["kinds"][kind]
    hidden = ("node", "vmid", "digest", "delete")

    def of(name, skip=()):
        return [dict(f, locked="") for f in _pve_fields(s[name], "action", hidden + tuple(skip))]

    disk = _pve_own_field("disk")
    actions = [
        ("move_volume", [disk, _pve_own_field("storage"), _pve_own_field("delete", "boolean", False)]),
        ("volume_remove", [disk]),
        ("template", []),
        ("migrate", of("migrate", ("force", "skip-config-check", "migration_network", "migration_type"))),
        ("snapshot_note", [_pve_own_field("name"), _pve_own_field("description", required=False)]),
        ("firewall_options", of("fw_options")),
        ("firewall_rule_add", of("rule_add")),
        ("firewall_rule_change", of("rule_change")),
        ("firewall_rule_remove", [_pve_own_field("pos", "integer")]),
        ("firewall_alias_add", of("alias_add")),
        ("firewall_alias_change", of("alias_change")),
        ("firewall_alias_remove", [_pve_own_field("name")]),
        ("firewall_ipset_add", of("ipset_add", ("rename",))),
        ("firewall_ipset_remove", [_pve_own_field("name")]),
        ("firewall_ipset_entry_add", of("entry_add")),
        ("firewall_ipset_entry_remove", [_pve_own_field("name"), _pve_own_field("cidr")]),
    ]
    if kind == "qemu":
        actions.insert(5, ("cloudinit_regenerate", []))
    return [{"id": a, "params": p} for a, p in actions]


def pve_schema_run(schema, kind):
    if kind not in ("qemu", "lxc"):
        raise _PveRefused("The guest kind must be qemu or lxc.")
    s = schema["kinds"][kind]
    return {
        "version": schema.get("version") or "",
        "config": _pve_fields(s["config"], "config", ("node", "vmid", "digest", "delete")),
        "create": _pve_fields(s["create"], "create", ("node",)),
        "actions": _pve_action_fields(schema, kind),
    }


# ---- values


def pve_split_value(value, fmt):
    """The parts of "virtio=MAC,bridge=vmbr0" as {part: value}, aliases resolved."""
    default = next((k for k, v in fmt.items() if v.get("default_key")), "")
    out = {}
    for chunk in str(value).split(","):
        if not chunk:
            continue
        name, sep, text = chunk.partition("=")
        if not sep:
            name, text = default, chunk
        alias = fmt.get(name) or {}
        if alias.get("keyAlias") and alias.get("alias"):
            pairs = [(alias["keyAlias"], name), (alias["alias"], text)]
        else:
            pairs = [(alias.get("alias") or name, text)]
        for k, v in pairs:
            if not k or k in out:
                raise _PveRefused("A value names the same part twice, or a part without a name.")
            out[k] = v
    return out


def pve_join_value(parts, fmt):
    default = next((k for k, v in fmt.items() if v.get("default_key")), "")
    rest = dict(parts)
    out = []
    # qemu's net: model and MAC address are written as one "virtio=MAC"
    for name, prop in fmt.items():
        target, by = prop.get("alias"), prop.get("keyAlias")
        if by and target and rest.get(by) == name and target in rest:
            out.append("%s=%s" % (name, rest.pop(target)))
            del rest[by]
            break
    if default in rest:
        out.insert(0, rest.pop(default))
    out += ["%s=%s" % (k, v) for k, v in rest.items()]
    return ",".join(out)


def _pve_check_scalar(label, prop, value, multiline=False):
    """One value against one property: the text Proxmox gets, or a refusal naming only the setting."""
    kind = prop.get("type") or "string"
    if kind == "boolean":
        if value in (True, 1, "1"):
            return "1"
        if value in (False, 0, "0"):
            return "0"
        raise _PveRefused("%s must be yes or no." % label)
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise _PveRefused("%s has the wrong type." % label)
    text = str(value)
    if text.startswith("-"):
        raise _PveRefused("%s may not start with '-'." % label)
    if "\x00" in text or (not multiline and ("\n" in text or "\r" in text)):
        raise _PveRefused("%s has characters that are not allowed." % label)
    if len(text) > 8192:
        raise _PveRefused("%s is too long." % label)
    if kind in ("integer", "number"):
        if not re.fullmatch(r"[0-9]+" if kind == "integer" else r"[0-9]+(?:\.[0-9]+)?", text):
            raise _PveRefused("%s must be a %snumber." % (label, "whole " if kind == "integer" else ""))
        low, high = _pve_number(prop.get("minimum")), _pve_number(prop.get("maximum"))
        if (low is not None and float(text) < low) or (high is not None and float(text) > high):
            raise _PveRefused("%s is outside what Proxmox allows." % label)
        return text
    if prop.get("enum") and text not in [str(x) for x in prop["enum"]]:
        raise _PveRefused("%s is not one of the choices." % label)
    longest, shortest = _pve_number(prop.get("maxLength")), _pve_number(prop.get("minLength"))
    if (longest is not None and len(text) > longest) or (shortest is not None and len(text) < shortest):
        raise _PveRefused("%s has a length Proxmox does not allow." % label)
    pattern = _pve_pattern(prop.get("pattern"))
    if pattern and not re.fullmatch(pattern, text):
        raise _PveRefused("%s is not written the way Proxmox expects." % label)
    return text


def pve_check_value(key, prop, value, current=None):
    """A value of a setting (text, number, yes/no or {part: value}) as the text for Proxmox."""
    fmt = prop.get("format")
    if not isinstance(fmt, dict):
        if isinstance(value, dict):
            raise _PveRefused("%s is not made of parts." % key)
        multiline = key in ("description", "sshkeys", "ssh-public-keys")
        return _pve_check_scalar(key, prop, value, multiline)
    old = pve_split_value(current, fmt) if current else {}
    if isinstance(value, str):
        if value.startswith("-"):
            raise _PveRefused("%s may not start with '-'." % key)
        value = pve_split_value(value, fmt)
    if not isinstance(value, dict) or not value:
        raise _PveRefused("%s needs a value." % key)
    default = next((k for k, v in fmt.items() if v.get("default_key")), "")
    parts = {}
    for name, part in value.items():
        if part is None or part == "":
            continue  # an emptied part is left out
        label = "%s (%s)" % (key, name if re.fullmatch(r"[A-Za-z0-9_-]{1,40}", str(name)) else "?")
        unchanged = name in old and str(part) == old[name]  # a part we do not know stays as it is
        if not unchanged:
            prop_ = fmt.get(name)
            if prop_ is None or "alias" in prop_:
                raise _PveRefused("%s is not a part of this setting." % label)
            part = _pve_check_scalar(label, prop_, part)
        text = str(part)
        if "," in text or "\n" in text or text != text.strip() or (name == default and "=" in text):
            raise _PveRefused("%s has characters that are not allowed." % label)
        if text:
            parts[name] = text
    out = pve_join_value(parts, fmt)
    if not out or out.startswith("-"):
        raise _PveRefused("%s needs a value." % key)
    return out


def _pve_loose_parts(value):
    """(volume, {name: value}) of a disk-like value, without needing its description."""
    volume, parts = "", {}
    for chunk in str(value).split(","):
        name, sep, text = chunk.partition("=")
        if not sep:
            volume = volume or name
        elif name in ("file", "volume", "path"):
            volume = text
        else:
            parts[name] = text
    return volume, parts


def pve_value_risks(base, key, value, current):
    """Plain warnings for one new value (`value` is None when the setting is removed)."""
    if base == "protection":
        if _pve_bool(current) and not _pve_bool(value):
            return ["Switching off protection lets this guest and its disks be deleted."]
        return []
    if value is None:
        return []
    volume, parts = _pve_loose_parts(value)
    if PVE_DISK_KEY.match(key) and (volume.startswith("/") or volume == "cdrom"):
        if volume.startswith("/dev/") or volume == "cdrom":
            return ["%s hands a device of the Proxmox server itself to this guest." % key]
        return [
            "%s mounts a folder of the Proxmox server itself: the guest can read and change what is in it."
            % key
        ]
    if (
        base in ("hostpci", "dev", "virtiofs")
        or (base == "usb" and value.split(",")[0] not in ("spice", "host=spice"))
        or (base in ("serial", "parallel") and value.startswith("/"))
    ):
        return ["%s passes a device or folder of the Proxmox server through to this guest." % key]
    if base == "unprivileged" and not _pve_bool(value):
        return ["A privileged container's root user is root on the Proxmox server too if it breaks out."]
    if base == "features":
        risky = [n for n in ("mount", "mknod", "force_rw_sys") if parts.get(n) not in (None, "", "0")]
        if risky:
            return [
                "The features %s weaken the wall between the container and the Proxmox server."
                % ", ".join(risky)
            ]
    return []


def _pve_refuse_reach(key, value, vmid, config):
    """Never: reading a file of the host by import, or taking another guest's disk."""
    volume, parts = _pve_loose_parts(value)
    if parts.get("import-from", "").startswith("/"):
        raise _PveRefused("%s may only import from a storage, not from a path on the Proxmox server." % key)
    m = re.match(r"^[^:/]+:(?:[0-9]+/)?(?:vm|subvol|base)-([0-9]+)-", volume)
    used = [_pve_loose_parts(v)[0] for v in (config or {}).values()]
    if PVE_DISK_KEY.match(key) and m and int(m.group(1)) != vmid and volume not in used:
        raise _PveRefused("%s names a disk that belongs to guest %s." % (key, m.group(1)))


def pve_check_changes(props, where, changes, config, vmid):
    """(params for Proxmox, warnings) for {key: value} against the description of `where`."""
    params, risks = {}, []
    if not isinstance(changes, dict):
        raise _PveRefused("The settings must be an object.")
    for key, value in changes.items():
        name, base, _index = _pve_base_key(str(key), props)
        if not name:
            raise _PveRefused("This Proxmox version has no setting %s." % str(key)[:40])
        why = _pve_locked(base, where)
        if why:
            raise _PveRefused("%s cannot be set here. %s" % (key, why), "locked")
        current = config.get(key)
        current = None if current is None else str(current)
        if key in PVE_SECRET_KEYS and value == PVE_SECRET_SET:
            continue
        text = pve_check_value(key, props[name], value, current)
        _pve_refuse_reach(key, text, vmid, config)
        risks += pve_value_risks(base, key, text, current)
        if props[name].get("format") == "urlencoded":
            import urllib.parse

            text = urllib.parse.quote(text, safe="")
        params[key] = text
    return params, risks


def _pve_accept(risks, accept):
    missing = [r for r in risks if r not in (accept if isinstance(accept, list) else [])]
    if missing:
        raise _PveRefused("Accept the warnings first.", "risks_not_accepted", risks)


# ---- reading


def _pve_shown(key, value, props):
    if key in PVE_SECRET_KEYS:
        return PVE_SECRET_SET
    if isinstance(value, bool):
        return "1" if value else "0"
    name = _pve_base_key(key, props)[0]
    if name and props[name].get("format") == "urlencoded":
        import urllib.parse

        return urllib.parse.unquote(str(value))
    return str(value)


def _pve_waiting(api, path):
    rows = api("get", path + "/pending") or []
    return [r for r in rows if isinstance(r, dict) and ("pending" in r or r.get("delete"))]


def pve_config_run(api, schema, req):
    _node, kind, _vmid, path = _pve_guest_path(req)
    props = schema["kinds"][kind]["config"]
    config = api("get", path + "/config", {"current": "1"}) or {}
    values, parts = {}, {}
    for key, value in config.items():
        if key == "digest" or key == "lxc":
            continue
        values[key] = _pve_shown(key, value, props)
        name = _pve_base_key(key, props)[0]
        fmt = props[name].get("format") if name else None
        if isinstance(fmt, dict) and key not in PVE_SECRET_KEYS:
            with contextlib.suppress(_PveRefused):
                parts[key] = pve_split_value(values[key], fmt)
    pending = []
    for row in _pve_waiting(api, path):
        key = str(row.get("key") or "")
        now, later = row.get("value"), row.get("pending")
        pending.append(
            {
                "key": key,
                "value": "" if now is None else _pve_shown(key, now, props),
                "next": "" if later is None else _pve_shown(key, later, props),
                "removed": bool(row.get("delete")),
            }
        )
    return {"digest": str(config.get("digest") or ""), "values": values, "parts": parts, "pending": pending}


def pve_config_set_run(api, schema, req):
    _pve_check_keys(req, {"node", "kind", "vmid", "digest", "set", "remove", "accept"})
    _node, kind, vmid, path = _pve_guest_path(req)
    props = schema["kinds"][kind]["config"]
    digest = str(req.get("digest") or "")
    if not re.fullmatch(r"[0-9a-fA-F]{1,64}", digest):
        raise _PveRefused("The configuration digest is missing.")
    changes, remove = req.get("set") or {}, req.get("remove") or []
    if not isinstance(remove, list) or not (changes or remove):
        raise _PveRefused("There is nothing to change.")
    config = api("get", path + "/config") or {}
    changed = _PveRefused("The configuration was changed meanwhile. Load it again.", "changed")
    if str(config.get("digest") or "") != digest:
        raise changed
    params, risks = pve_check_changes(props, "config", changes, config, vmid)
    for key in remove:
        name, base, _index = _pve_base_key(str(key), props)
        if not name or key not in config or key in params:
            raise _PveRefused("%s is not a setting that can be removed." % str(key)[:40])
        if base == "rootfs" or (_pve_locked(base, "config") and base != "env"):
            raise _PveRefused("%s cannot be removed here." % key, "locked")
        risks += pve_value_risks(base, key, None, str(config[key]))
    _pve_accept(risks, req.get("accept"))
    if not (params or remove):
        raise _PveRefused("There is nothing to change.")
    params["digest"] = digest
    if remove:
        params["delete"] = ",".join(remove)
    try:
        api("set", path + "/config", params)
    except SystemExit:
        if str((api("get", path + "/config") or {}).get("digest") or "") != digest:
            # Either someone else's change, or ours stopped half way: say to look again.
            raise _PveRefused(
                "Proxmox reported an error and the configuration is not what it was. Load it again.",
                "changed",
            ) from None
        raise
    names = sorted(set(params) - {"digest", "delete"}) + sorted(remove)
    restart = sorted({str(r.get("key") or "") for r in _pve_waiting(api, path)} & set(names))
    return {"ok": True, "changed": names, "restart": restart}


def pve_firewall_run(api, req):
    _pve_check_keys(req, {"node", "kind", "vmid"})
    path = _pve_guest_path(req)[3] + "/firewall"
    ipsets = []
    for s in api("get", path + "/ipset") or []:
        name = str(s.get("name") or "")
        if re.fullmatch(_PVE_W, name):
            entries = api("get", path + "/ipset/" + name) or []
            ipsets.append(dict(s, entries=entries))
    try:
        rows = api("get", path + "/log", {"limit": "5000"}) or []
    except SystemExit:
        rows = []
    return {
        "options": api("get", path + "/options") or {},
        "rules": api("get", path + "/rules") or [],
        "aliases": api("get", path + "/aliases") or [],
        "ipsets": ipsets,
        "log": [str(r.get("t") or "") for r in rows if isinstance(r, dict)][-50:],
    }


def pve_choices_run(api, req):
    _pve_check_keys(req, {"node"})
    node = _pve_node_rights(req)
    base = "/nodes/" + node

    def rows(path, params=None):
        try:
            got = api("get", path, params) or []
        except SystemExit:  # one list Proxmox cannot give must not hide the others
            return []
        return [r for r in got if isinstance(r, dict)]

    storages, isos, templates = [], [], []
    for s in rows(base + "/storage"):
        name = str(s.get("storage") or "")
        if not s.get("active", 1) or not PVE_STORAGE_RE.fullmatch(name):
            continue
        content = [c.strip() for c in str(s.get("content") or "").split(",") if c.strip()]
        storages.append(
            {
                "storage": name,
                "type": str(s.get("type") or ""),
                "content": content,
                "avail": _pve_int_value(s.get("avail"), 0),
                "total": _pve_int_value(s.get("total"), 0),
                "shared": bool(s.get("shared")),
            }
        )
        for wanted, bucket in (("iso", isos), ("vztmpl", templates)):
            if wanted in content:
                for r in rows(base + "/storage/%s/content" % name, {"content": wanted}):
                    volid = str(r.get("volid") or "")
                    bucket.append(
                        {"volid": volid, "name": _pve_content_name(r, volid), "size": r.get("size") or 0}
                    )
    usb = [
        {
            "id": "%s:%s" % (r.get("vendid"), r.get("prodid")),
            "port": "%s-%s" % (r.get("busnum"), r.get("usbpath") or r.get("port")),
            "name": " ".join(str(r.get(k) or "") for k in ("manufacturer", "product")).strip(),
        }
        for r in rows(base + "/hardware/usb")
    ]
    pci = [
        {
            "id": str(r.get("id") or ""),
            "name": " ".join(str(r.get(k) or "") for k in ("vendor_name", "device_name")).strip(),
            "group": _pve_int_value(r.get("iommugroup"), -1),
        }
        for r in rows(base + "/hardware/pci")
    ]
    return {
        "bridges": sorted(
            str(r.get("iface")) for r in rows(base + "/network") if r.get("type") in ("bridge", "OVSBridge")
        ),
        "storages": storages,
        "nodes": sorted(str(r.get("node")) for r in rows("/nodes")),
        "isos": isos,
        "templates": templates,
        "usb": usb,
        "pci": pci,
        "cpus": sorted(str(r.get("name")) for r in rows(base + "/capabilities/qemu/cpu")),
    }


# ---- actions

PVE_LONG_ACTIONS = ("move_volume", "migrate", "template")


def _pve_params(fields_props, given, required=()):
    """Every parameter of an action against its description."""
    out = {}
    for key, value in given.items():
        prop = fields_props.get(key)
        if prop is None or key in ("node", "vmid", "force", "skiplock"):
            raise _PveRefused("This action has no parameter %s." % str(key)[:40])
        out[key] = pve_check_value(key, prop, value)
    for key in required:
        if key not in out:
            raise _PveRefused("%s is required." % key)
    return out


def _pve_word(value, what):
    text = str(value or "")
    if not re.fullmatch(_PVE_W, text) or text == "current":
        raise _PveRefused("That is not a valid %s name." % what)
    return text


def _pve_confirm(req, config, vmid):
    name = str(config.get("name") or config.get("hostname") or vmid)
    if str(req.get("confirm") or "") != name:
        raise _PveRefused("Type the guest name exactly to confirm.", "confirmation_mismatch")


def pve_action_run(api, schema, req, start):
    """`start(verb, path, params)` runs a long change detached and returns its job id."""
    _pve_check_keys(req, {"node", "kind", "vmid", "action", "params", "confirm"})
    node, kind, vmid, path = _pve_guest_path(req)
    s = schema["kinds"][kind]
    action = str(req.get("action") or "")
    given = req.get("params") or {}
    if not isinstance(given, dict):
        raise _PveRefused("The parameters must be an object.")
    given = dict(given)
    if action not in [a["id"] for a in _pve_action_fields(schema, kind)]:
        raise _PveRefused("Unknown action for this kind of guest.")
    config = api("get", path + "/config") or {}

    def done(names, job=""):
        return {"ok": True, "action": action, "changed": sorted(names), "job": job}

    if action in ("move_volume", "volume_remove"):
        disk = str(given.pop("disk", ""))
        if not PVE_DISK_KEY.match(disk) or disk not in config:
            raise _PveRefused("That disk is not in the guest's configuration.")
        if action == "volume_remove":
            if set(given) or disk == "rootfs":
                raise _PveRefused("The root disk cannot be removed.")
            unused = disk.startswith("unused")
            if unused:
                _pve_confirm(req, config, vmid)
                if _pve_bool(config.get("protection")):
                    raise _PveRefused("This guest is protected; switch protection off first.")
            api("set", path + "/config", {"delete": disk})
            return done([disk])
        storage = str(given.pop("storage", ""))
        delete = _pve_bool(given.pop("delete", False))
        if given or not PVE_STORAGE_RE.fullmatch(storage):
            raise _PveRefused("Choose the storage to move to.")
        if delete:
            _pve_confirm(req, config, vmid)
        params = {"disk" if kind == "qemu" else "volume": disk, "storage": storage}
        if delete:
            params["delete"] = "1"
        where = "/move_disk" if kind == "qemu" else "/move_volume"
        return done([disk], start("create", path + where, params))
    if action == "template":
        if given:
            raise _PveRefused("This action has no parameters.")
        _pve_confirm(req, config, vmid)
        if _pve_bool(config.get("protection")):
            raise _PveRefused("This guest is protected; switch protection off first.")
        return done([], start("create", path + "/template", {}))
    if action == "migrate":
        params = _pve_params(s["migrate"], given, ("target",))
        nodes = [str(r.get("node")) for r in api("get", "/nodes") or []]
        if params["target"] == node or params["target"] not in nodes:
            raise _PveRefused("Choose another server of the cluster to move to.")
        return done(params, start("create", path + "/migrate", params))
    if action == "cloudinit_regenerate":
        if given:
            raise _PveRefused("This action has no parameters.")
        api("set", path + "/cloudinit", {})
        return done([])
    if action == "snapshot_note":
        name = _pve_word(given.pop("name", ""), "snapshot")
        note = _pve_check_scalar("description", {}, given.pop("description", ""), True)
        if given:
            raise _PveRefused("This action has no other parameters.")
        row = next((r for r in api("get", path + "/snapshot") or [] if r.get("name") == name), None)
        if row is None:
            raise _PveRefused("That snapshot does not exist.")
        # The description is how OpsDesk knows its own snapshots: keep that mark, and never add it.
        if pve_snapshot_is_ours(row):
            mark = PVE_SNAP_MANUAL_MARK if name.startswith("opsdesk-manual-") else PVE_SNAP_MARK
            if not note.startswith(PVE_OURS_MARK):
                note = mark + (": " + note if note else "")
        elif note.startswith(PVE_OURS_MARK):
            raise _PveRefused("A note may not start the way OpsDesk marks its own snapshots.")
        api("set", path + "/snapshot/%s/config" % name, {"description": note})
        return done(["description"])
    return _pve_firewall_action(api, s, req, config, vmid, path + "/firewall", action, given, done)


def _pve_firewall_action(api, s, req, config, vmid, path, action, given, done):
    if action.endswith("_remove"):
        _pve_confirm(req, config, vmid)
    digest = given.pop("digest", None)
    extra = {}
    if digest is not None:
        extra["digest"] = _pve_check_scalar("digest", {"pattern": "[0-9a-fA-F]{1,64}"}, digest)
    remove = []
    if action in ("firewall_options", "firewall_rule_change"):
        remove = given.pop("remove", [])
        props = s["fw_options" if action == "firewall_options" else "rule_change"]
        if not isinstance(remove, list) or any(k not in props or k in ("node", "vmid") for k in remove):
            raise _PveRefused("Only settings of this form can be removed.")
        if remove:
            extra["delete"] = ",".join(remove)
    if action == "firewall_options":
        params = _pve_params(s["fw_options"], given)
        if not (params or remove):
            raise _PveRefused("There is nothing to change.")
        api("set", path + "/options", dict(params, **extra))
        return done(list(params) + remove)
    if action == "firewall_rule_add":
        params = _pve_params(s["rule_add"], given, ("type", "action"))
        api("create", path + "/rules", dict(params, **extra))
        return done(params)
    if action in ("firewall_rule_change", "firewall_rule_remove"):
        pos = _pve_check_scalar("pos", {"type": "integer", "maximum": 9999}, given.pop("pos", None))
        if action == "firewall_rule_remove":
            if given:
                raise _PveRefused("This action has no other parameters.")
            api("delete", path + "/rules/" + pos, extra)
            return done(["pos"])
        params = _pve_params(s["rule_change"], given)
        api("set", path + "/rules/" + pos, dict(params, **extra))
        return done(list(params) + remove)
    if action == "firewall_alias_add":
        params = _pve_params(s["alias_add"], given, ("name", "cidr"))
        _pve_word(params["name"], "alias")
        api("create", path + "/aliases", dict(params, **extra))
        return done(params)
    if action == "firewall_ipset_add":
        params = _pve_params(s["ipset_add"], given, ("name",))
        _pve_word(params["name"], "IP set")
        if "rename" in params:
            raise _PveRefused("An IP set cannot be renamed here.")
        api("create", path + "/ipset", dict(params, **extra))
        return done(params)
    name = _pve_word(given.pop("name", ""), "alias or IP set")
    if action == "firewall_alias_change":
        params = _pve_params(s["alias_change"], given, ("cidr",))
        api("set", path + "/aliases/" + name, dict(params, **extra))
        return done(params)
    if action == "firewall_ipset_entry_add":
        params = _pve_params(s["entry_add"], given, ("cidr",))
        api("create", path + "/ipset/" + name, dict(params, **extra))
        return done(params)
    if action == "firewall_ipset_entry_remove":
        cidr = str(given.pop("cidr", ""))
        if given or not re.fullmatch(r"[0-9A-Za-z.:_-]{1,64}(?:/[0-9]{1,3})?", cidr) or ".." in cidr:
            raise _PveRefused("That is not an entry of an IP set.")
        api("delete", path + "/ipset/%s/%s" % (name, cidr.replace("/", "%2F")), extra)
        return done(["cidr"])
    if given:
        raise _PveRefused("This action has no other parameters.")
    where = "/aliases/" if action == "firewall_alias_remove" else "/ipset/"
    api("delete", path + where + name, extra)
    return done(["name"])


def pve_create_extra(schema, req, extra):
    """(params, warnings are accepted) for `extra` of a creation, checked like any setting."""
    kind = "lxc" if req.get("do") == "create_ct" else "qemu"
    props = schema["kinds"][kind]["create"]
    vmid = _pve_int(req, "vmid", 100, 999999999, required=True)
    params, risks = pve_check_changes(props, "create", extra, {}, vmid)
    _pve_accept(risks, req.get("accept"))
    return params


def pve_merge_argv(argv, params):
    """argv with each of `params` set, in place of what the plain form said."""
    out = list(argv)
    for key, value in params.items():
        flag = "--" + key
        if flag in out:
            out[out.index(flag) + 1] = value
        else:
            out += [flag, value]
    return out


# ---- on the host


def _pve_stdin_argv(argv):
    """(command, stdin) for a pvesh call that carries a secret."""
    return [PVE_PERL, "-e", PVE_PERL_PVESH], "\0".join(argv[1:])


def _pve_argv(verb, path, params):
    pve_allowed(verb, path)
    argv = [PVESH, verb, path]
    for key, value in (params or {}).items():
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,40}", key):
            raise _PveRefused("That is not a valid setting name.")
        argv += ["--" + key, str(value)]
    return argv


def _pve_api(verb, path, params=None):
    argv = _pve_argv(verb, path, params) + ["--output-format", "json"]
    secrets = [str(v) for k, v in (params or {}).items() if k in PVE_SECRET_KEYS]
    if secrets:
        command, text = _pve_stdin_argv(argv)
        rc, out, err = _mounts_cmd(command, timeout=300, input_text=text)
    else:
        r = run(argv, timeout=300)
        rc, out, err = r.returncode, r.stdout, r.stderr
    if rc != 0:
        message = (err or out or "").strip()[-300:]
        for secret in secrets:
            message = message.replace(secret, "***")
        die("pvesh %s %s failed: %s" % (verb, path, message))
    try:
        result = json.loads(out or "null")
    except ValueError:
        result = (out or "").strip()
    if verb != "get" and isinstance(result, str) and result.startswith("UPID:"):
        _pve_wait(path.split("/")[2], result, timeout=300)
    return result


def _pve_start_job(argv, label):
    """Run one long change under systemd-run, its log and exit code in PVE_JOB_DIR."""
    try:
        os.makedirs(PVE_JOB_DIR, mode=0o700, exist_ok=True)
        os.chmod(PVE_JOB_DIR, 0o700)
    except OSError as e:
        die("cannot prepare the job folder: %s" % e)
    _pve_clean_jobs()
    job = os.urandom(8).hex()
    base = os.path.join(PVE_JOB_DIR, job)
    script = 'umask 077; "$@" >"$0.log" 2>&1; echo $? >"$0.exit"'
    secret = any("--" + k in argv for k in PVE_SECRET_KEYS)
    if secret:
        argv, text = _pve_stdin_argv(argv)
        with os.fdopen(os.open(base + ".in", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(text)
        script = 'umask 077; "$@" <"$0.in" >"$0.log" 2>&1; echo $? >"$0.exit"; rm -f "$0.in"'
    unit = "opsdesk-pve-" + job
    r = run([SYSTEMD_RUN, "--unit=" + unit, "--collect", "/bin/sh", "-c", script, base, *argv], timeout=60)
    if r.returncode != 0:
        with contextlib.suppress(OSError):
            os.unlink(base + ".in")
        die("could not start %s: %s" % (label.lower(), (r.stderr or "").strip()[-300:]))
    return job


def _pve_settings_cmd(fn, dashes=True):
    req = _patch_input_json()
    if dashes:
        _pve_reject_dash(req)
    print(json.dumps(pve_answer(lambda: fn(req))))


def cmd_pve_schema(_):
    def fn(req):
        _pve_check_keys(req, {"kind"})
        return pve_schema_run(pve_load_schema(_pve_api), str(req.get("kind") or ""))

    _pve_settings_cmd(fn)


def cmd_pve_config(_):
    def fn(req):
        _pve_check_keys(req, {"node", "kind", "vmid"})
        return pve_config_run(_pve_api, pve_load_schema(_pve_api), req)

    _pve_settings_cmd(fn)


def cmd_pve_config_set(_):
    _pve_settings_cmd(lambda req: pve_config_set_run(_pve_api, pve_load_schema(_pve_api), req))


def cmd_pve_action(_):
    def start(verb, path, params):
        return _pve_start_job(_pve_argv(verb, path, params), "the change")

    _pve_settings_cmd(lambda req: pve_action_run(_pve_api, pve_load_schema(_pve_api), req, start))


def cmd_pve_firewall(_):
    _pve_settings_cmd(lambda req: pve_firewall_run(_pve_api, req))


def cmd_pve_choices(_):
    _pve_settings_cmd(lambda req: pve_choices_run(_pve_api, req))


# ---------------------------------------------------------------- mounts
# Cross-host folder shares (docs/MOUNTS.md). These ops run on managed hosts
# through opsdesk-remote and on this server in-process. Read-only here:
# browsing a folder and reporting the facts a mount plan needs.
MOUNTS_FINDMNT = "/usr/bin/findmnt"
MOUNTS_ACCOUNTS = "/etc/passwd"
MOUNTS_BROWSE_MAX_DEPTH = 4
MOUNTS_BROWSE_MAX_DIRS = 300
MOUNTS_SIZE_CAP = 2000  # entries read per folder when sizing: a picker must stay fast

# Never offered as a source: the same list as opsdesk/mounts.py (the page shows
# the friendly refusal; the helper refuses again).
MOUNTS_SYSTEM_PATHS = ("/", "/etc", "/boot", "/proc", "/sys", "/dev", "/root", "/var/lib/opsdesk-vpn")


MOUNTS_CONTAINER_REASON = (
    "OpsDesk runs in Docker here, and a folder mounted in the container would not exist on the server "
    'itself. Add the server as a managed server over SSH (Add device, "Server by hand") and mount '
    "between the managed servers: the mount is then made on the real machines."
)


def _mounts_request():
    if PATCH_IN_CONTAINER:
        die(MOUNTS_CONTAINER_REASON)
    raw = stdin_read(1 << 20).decode("utf-8", "replace")
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        die("mount request is not valid JSON")
    if not isinstance(data, dict):
        die("mount request must be an object")
    return data


def _mounts_path(value, what="folder"):
    text = str(value or "").strip()
    if not text.startswith("/") or len(text) > 4096 or "\x00" in text or "\n" in text:
        die("invalid %s" % what)
    parts = [p for p in text.split("/") if p not in ("", ".")]
    if ".." in parts:
        die("invalid %s" % what)
    return "/" + "/".join(parts)


def _mounts_under(path, parent):
    return path == parent or path.startswith(parent.rstrip("/") + "/")


def _mounts_source_path(value):
    path = _mounts_path(value, "source folder")
    if path == "/" or any(p != "/" and _mounts_under(path, p) for p in MOUNTS_SYSTEM_PATHS):
        die("%s is a system path and cannot be shared" % path)
    return path


def _mounts_real_refusal(path, source):
    """Why a folder on this machine is refused for where it really leads, or "". A symlink on the
    way, also above a folder that does not exist yet, must not reach a system folder; one to a data
    disk is fine."""
    real = os.path.realpath(path)
    if source:
        bad = real == "/" or any(p != "/" and _mounts_under(real, p) for p in MOUNTS_SYSTEM_PATHS)
    else:
        bad = real in MOUNTS_TOP_LEVEL_DESTS or any(_mounts_under(real, p) for p in MOUNTS_SYSTEM_DESTS)
        bad = bad or any(_mounts_under(real, os.path.realpath(p)) for p in MOUNTS_PROTECTED_DESTS)
    if not bad:
        return ""
    return "%s really is %s, a system or protected folder, so it cannot be %s" % (
        path,
        real,
        "shared" if source else "mounted over",
    )


def _mounts_dir_size(path):
    """(bytes, entries) of a folder, reading at most MOUNTS_SIZE_CAP entries: a
    picker must stay fast on a multi-TB media folder, so the size is a sample."""
    total = count = 0
    for dirpath, dirnames, filenames in os.walk(path):
        for fn in filenames:
            count += 1
            with contextlib.suppress(OSError):
                total += os.lstat(os.path.join(dirpath, fn)).st_size
            if count >= MOUNTS_SIZE_CAP:
                return total, count
        for d in list(dirnames):
            if os.path.islink(os.path.join(dirpath, d)):
                dirnames.remove(d)
    return total, count


def cmd_mount_browse(_):
    """Directories below a path, at most 4 levels and 300 rows, each with a size. With depth 1,
    only the folders right inside it and no sizes, so a picker opens at once."""
    req = _mounts_request()
    path = _mounts_path(req.get("path"), "folder")
    flat = req.get("depth") == 1
    max_depth = 0 if flat else MOUNTS_BROWSE_MAX_DEPTH
    if not os.path.isdir(path) or os.path.islink(path):
        die("no such folder: %s" % path)
    base_depth = path.rstrip("/").count("/")
    rows = []
    for dirpath, dirnames, _files in os.walk(path):
        depth = dirpath.rstrip("/").count("/") - base_depth
        if depth > max_depth:
            dirnames[:] = []
            continue
        dirnames.sort()
        for d in list(dirnames):
            full = os.path.join(dirpath, d)
            if os.path.islink(full):
                dirnames.remove(d)
                continue
            size, entries = (0, 0) if flat else _mounts_dir_size(full)
            rows.append({"path": full, "dir": True, "size": size, "entries": entries})
            if len(rows) >= MOUNTS_BROWSE_MAX_DIRS:
                print(json.dumps({"path": path, "dirs": rows, "truncated": True}))
                return
    print(json.dumps({"path": path, "dirs": rows, "truncated": False}))


def cmd_mount_facts(_):
    """What a plan needs to know about one folder on this host: does it exist, is it
    empty, is it already a mount point; plus the users, WireGuard interfaces and
    whether a firewall is active here."""
    path = _mounts_path(_mounts_request().get("path"), "folder")
    exists = os.path.isdir(path) and not os.path.islink(path)
    empty = True
    if exists:
        with contextlib.suppress(OSError), os.scandir(path) as it:
            empty = next(it, None) is None
    is_mountpoint = False
    if exists and os.path.exists(MOUNTS_FINDMNT):
        r = run([MOUNTS_FINDMNT, "-rn", "-o", "TARGET", "--", path], timeout=10)
        is_mountpoint = r.returncode == 0 and path in [ln.strip() for ln in r.stdout.splitlines()]
    users = []
    with contextlib.suppress(OSError), open(MOUNTS_ACCOUNTS) as f:
        for ln in f:
            p = ln.split(":")
            if len(p) >= 6 and p[2].isdigit() and p[3].isdigit() and int(p[2]) != 0:
                users.append({"name": p[0], "uid": int(p[2]), "gid": int(p[3]), "home": p[5]})
    # Regular accounts first (uid >= 1000), then service accounts (plex, www-data, ...).
    users.sort(key=lambda u: (u["uid"] < 1000, u["uid"]))
    users = users[:200]
    # Only names defined in this section (or the remote header): the same code runs
    # on managed hosts through opsdesk-remote, where IP/detect_iptables do not exist.
    wg_ifaces, wg_units = [], []
    rc, out, _err = _mounts_cmd(["ip", "-o", "link", "show", "type", "wireguard"], timeout=10)
    if rc == 0:
        for ln in out.splitlines():
            if ":" in ln:
                wg_ifaces.append(ln.split(":", 2)[1].strip().split("@")[0])
    for iface in wg_ifaces:
        if _mounts_unit_exists("wg-quick@%s.service" % iface):
            wg_units.append(iface)
    fw = _mounts_firewall_kind()
    drives = _disk_mounts()
    holding = [d["mount"] for d in drives if _mounts_under(path, d["mount"])]
    drive = max(holding, key=len) if holding else ""
    owner = ""
    if exists:
        owner = _mounts_owner_name(path)
    print(
        json.dumps(
            {
                "path": path,
                "exists": exists,
                "empty": empty,
                "is_mountpoint": is_mountpoint,
                "users": users,
                "wg_ifaces": wg_ifaces,
                "wg_units": wg_units,
                "firewall": bool(fw),
                "firewall_kind": fw,
                "owner": owner,
                "drives": drives,
                "drive": drive,
            }
        )
    )


# Applying, checking and removing a mount (docs/MOUNTS.md, "Apply order and
# rollback"). Every op re-validates its input and builds each line it writes
# itself; the app's plan is for the review page, never trusted as text here.
# Names that end up on disk derive from the mount id alone, so Remove deletes
# exactly what Apply made. Packages are installed when missing and never removed.
MOUNTS_EXPORTS_DIR = "/etc/exports.d"
MOUNTS_SMB_CONF = "/etc/samba/smb.conf"
MOUNTS_SMB_DIR = "/etc/samba/opsdesk.d"
MOUNTS_CRED_DIR = "/etc/opsdesk-mounts"
MOUNTS_FSTAB = "/etc/fstab"
MOUNTS_BACKUP_DIR = "/var/backups"
MOUNTS_FSTAB_KEEP = 10
MOUNTS_UNIT_DIR = "/etc/systemd/system"
MOUNTS_ID_RE = re.compile(r"^m-[0-9a-f]{8}\Z")
MOUNTS_UNIT_RE = re.compile(r"^wg-quick@[A-Za-z0-9_.-]{1,15}\.service\Z")
MOUNTS_USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}\Z")
# Folders that must never be mounted over, from OPSDESK_VPN_MOUNT_PROTECTED (colon-separated) on the
# machine that mounts. Empty by default: a folder that already has files or is already a mount point is
# refused anyway, so /mnt/data can be a destination.
MOUNTS_PROTECTED_DESTS = tuple(
    p for p in os.environ.get("OPSDESK_VPN_MOUNT_PROTECTED", "").split(":") if p.startswith("/")
)
MOUNTS_SYSTEM_DESTS = tuple(p for p in MOUNTS_SYSTEM_PATHS if p != "/") + (
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/var/lib/dpkg",
)
MOUNTS_TOP_LEVEL_DESTS = ("/", "/var", "/run", "/tmp", "/home", "/srv", "/mnt", "/opt", "/media")  # noqa: S108 - refused paths
MOUNTS_REAL_FSTYPES = ("nfs4", "nfs", "cifs", "smb3")
MOUNTS_PORTS = {"nfs": 2049, "cifs": 445}
MOUNTS_PACKAGES = {
    "nfs": (("nfs-kernel-server",), ("nfs-common",)),
    "cifs": (("samba",), ("cifs-utils",)),
}
MOUNTS_ENV_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


class _MountsStepError(Exception):
    """One apply/remove step failed; the message says which and why."""


def _mounts_cmd(argv, timeout=120, input_text=None, env_extra=None):
    """(returncode, stdout, stderr) of a command; a missing binary or a timeout is a
    result, not an exception, so every caller reports it the same way."""
    env = {"PATH": MOUNTS_ENV_PATH, "LANG": "C.UTF-8", "TERM": "dumb"}
    env.update(env_extra or {})
    try:
        r = subprocess.run(
            argv,
            input=input_text if input_text is not None else "",
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
            cwd="/",
        )
    except FileNotFoundError:
        return 127, "", "%s is not installed" % argv[0]
    except subprocess.TimeoutExpired:
        return 124, "", "%s did not finish within %d s" % (argv[0], timeout)
    return r.returncode, r.stdout, r.stderr


def _mounts_must(argv, what, timeout=120, input_text=None, env_extra=None):
    rc, out, err = _mounts_cmd(argv, timeout=timeout, input_text=input_text, env_extra=env_extra)
    if rc != 0:
        raise _MountsStepError(
            "%s failed: %s" % (what, (err.strip() or out.strip() or "exit %d" % rc)[-400:])
        )
    return out


def _mounts_unit_exists(unit):
    rc, out, _err = _mounts_cmd(["systemctl", "list-unit-files", "--no-legend", unit], timeout=15)
    if rc == 0 and out.strip():
        return True
    # A template instance (wg-quick@wg0.service) is listed only once enabled; the
    # template itself existing is enough for systemd to start it.
    if "@" in unit:
        tpl = unit.split("@", 1)[0] + "@.service"
        rc, out, _err = _mounts_cmd(["systemctl", "list-unit-files", "--no-legend", tpl], timeout=15)
        return rc == 0 and bool(out.strip())
    return False


def _mounts_firewall_kind():
    """ "ufw" when ufw is active, "iptables" when INPUT drops by default (policy or a
    final catch-all DROP/REJECT), else "": no rule is needed then."""
    rc, out, _err = _mounts_cmd(["ufw", "status"], timeout=15)
    if rc == 0 and "Status: active" in out:
        return "ufw"
    rc, out, _err = _mounts_cmd(["iptables", "-S", "INPUT"], timeout=15)
    if rc != 0:
        return ""
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    if lines and lines[0] in ("-P INPUT DROP", "-P INPUT REJECT"):
        return "iptables"
    if lines and re.match(r"^-A INPUT -j (DROP|REJECT)\b", lines[-1]):
        return "iptables"
    return ""


def _mounts_owner_name(path):
    import pwd

    try:
        return pwd.getpwuid(os.stat(path).st_uid).pw_name
    except OSError, KeyError:
        return ""


def _mounts_id(value):
    text = str(value or "")
    if not MOUNTS_ID_RE.match(text):
        die("invalid mount id")
    return text


def _mounts_ip(value, what="address"):
    import ipaddress

    try:
        return str(ipaddress.ip_address(str(value or "").strip()))
    except ValueError:
        die("invalid %s" % what)
    return ""  # unreachable; die() raises


def _mounts_choice(value, allowed, what):
    if value not in allowed:
        die("invalid %s" % what)
    return value


def _mounts_id_number(value, what):
    if value is None or value == "":
        return None
    try:
        n = int(value)
    except TypeError, ValueError:
        die("invalid %s" % what)
        return None
    if not 0 <= n < 2**32:
        die("invalid %s" % what)
    return n


def _mounts_dest_path(value):
    path = _mounts_path(value, "destination folder")
    if any(_mounts_under(path, p) for p in MOUNTS_PROTECTED_DESTS):
        die("%s is protected (it holds live data) and must never be mounted over" % path)
    if path in MOUNTS_TOP_LEVEL_DESTS or any(_mounts_under(path, p) for p in MOUNTS_SYSTEM_DESTS):
        die("%s is a system folder; mount into a folder of its own, such as /mnt/media" % path)
    return path


def _mounts_vpn_unit(value):
    text = str(value or "")
    if text and not MOUNTS_UNIT_RE.match(text):
        die("invalid WireGuard unit")
    return text


# -- the lines a mount writes: same output as opsdesk/mounts.py (tests compare them)
def mounts_export_line(path, dest_ip, access, uid=None, gid=None):
    opts = [access, "sync", "no_subtree_check", "root_squash"]
    if uid is not None:
        opts += ["all_squash", "anonuid=%d" % uid, "anongid=%d" % (uid if gid is None else gid)]
    return "%s %s(%s)" % (path, dest_ip, ",".join(opts))


def mounts_smb_block(mount_id, path, dest_ip, access, force_user=""):
    name = "opsdesk-" + mount_id
    return (
        "[%s]\n"
        "   path = %s\n"
        "   browseable = no\n"
        "   read only = %s\n"
        "   hosts allow = %s\n"
        "   hosts deny = 0.0.0.0/0\n"
        "   valid users = %s\n"
        % (name, path, "yes" if access == "ro" else "no", dest_ip, name)
        + ("   force user = %s\n" % force_user if force_user else "")
    )


def mounts_fstab_line(protocol, source_ip, source, dest, access, vpn_unit="", cred="", uid=0, gid=0):
    """The destination's fstab line. `source` is the exported path (NFS) or the share
    name (Samba)."""
    requires = ["x-systemd.requires=" + vpn_unit] if vpn_unit else []
    tail = ["x-systemd.automount", "x-systemd.mount-timeout=20", *requires, access]
    if protocol == "nfs":
        opts = ["_netdev", "nofail", "noatime", *tail]
        return "%s:%s %s nfs4 %s 0 0" % (source_ip, source, dest, ",".join(opts))
    opts = ["_netdev", "nofail", "credentials=" + cred, "uid=%d" % uid, "gid=%d" % gid, "vers=3.1.1", *tail]
    return "//%s/%s %s cifs %s 0 0" % (source_ip, source, dest, ",".join(opts))


def mounts_block_find(text, mount_id):
    begin, end = "# BEGIN opsdesk-mount " + mount_id, "# END opsdesk-mount " + mount_id
    lines = text.splitlines(keepends=True)
    begins = [i for i, ln in enumerate(lines) if ln.strip() == begin]
    ends = [i for i, ln in enumerate(lines) if ln.strip() == end]
    if not begins and not ends:
        return None
    if len(begins) != 1 or len(ends) != 1 or ends[0] < begins[0]:
        raise _MountsStepError("the OpsDesk block for %s is damaged; fix it by hand" % mount_id)
    return begins[0], ends[0] + 1


def mounts_block_set(text, mount_id, body):
    """Insert, replace (body) or remove (body None) one marked block; every other line
    stays byte for byte."""
    found = mounts_block_find(text, mount_id)
    lines = text.splitlines(keepends=True)
    block = []
    if body is not None:
        block = [
            "# BEGIN opsdesk-mount %s\n" % mount_id,
            body.rstrip("\n") + "\n",
            "# END opsdesk-mount %s\n" % mount_id,
        ]
    if found is None:
        if not block:
            return text
        if text and not text.endswith("\n"):
            text += "\n"
        return text + "".join(block)
    start, end = found
    return "".join(lines[:start] + block + lines[end:])


# -- files
def _mounts_read(path):
    try:
        with open(path) as f:
            return f.read()
    except FileNotFoundError:
        return ""
    except OSError as e:
        raise _MountsStepError("could not read %s: %s" % (path, e)) from None


def _mounts_write(path, text, mode=0o644):
    d = os.path.dirname(path) or "/"
    try:
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".opsdesk-")
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except OSError as e:
        raise _MountsStepError("could not write %s: %s" % (path, e)) from None


def _mounts_unlink(path):
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)


def _mounts_backup(path):
    """Copy a file to MOUNTS_BACKUP_DIR/opsdesk-<name>-<time> (0600, newest 10 kept)."""
    base = "opsdesk-" + os.path.basename(path) + "-"
    try:
        os.makedirs(MOUNTS_BACKUP_DIR, exist_ok=True)
        dst = os.path.join(MOUNTS_BACKUP_DIR, base + time.strftime("%Y%m%d-%H%M%S"))
        n = 1
        while os.path.exists(dst):
            n += 1
            dst = os.path.join(MOUNTS_BACKUP_DIR, base + time.strftime("%Y%m%d-%H%M%S") + "-%d" % n)
        shutil.copy2(path, dst)
        os.chmod(dst, 0o600)
        old = sorted(f for f in os.listdir(MOUNTS_BACKUP_DIR) if f.startswith(base))
        for f in old[:-MOUNTS_FSTAB_KEEP]:
            _mounts_unlink(os.path.join(MOUNTS_BACKUP_DIR, f))
    except OSError as e:
        raise _MountsStepError("could not back up %s: %s" % (path, e)) from None
    return dst


def _mounts_packages(pkgs, steps):
    """Install the packages that are missing; returns the ones installed."""
    missing = []
    for p in pkgs:
        rc, out, _err = _mounts_cmd(["dpkg-query", "-W", "-f=${Status}", p], timeout=30)
        if rc != 0 or "install ok installed" not in out:
            missing.append(p)
    if not missing:
        return []
    env = {"DEBIAN_FRONTEND": "noninteractive"}
    wait = ["-o", "DPkg::Lock::Timeout=300"]  # another install may be running, as on a new server
    argv = ["apt-get", "install", "-y", "-q", *wait, "-o", "Dpkg::Options::=--force-confold", *missing]
    rc, _out, _err = _mounts_cmd(argv, timeout=900, env_extra=env)
    if rc != 0:  # a stale package index is the usual cause: refresh once and retry
        _mounts_must(["apt-get", "update", "-q", *wait], "apt-get update", timeout=600, env_extra=env)
        _mounts_must(argv, "installing " + ", ".join(missing), timeout=900, env_extra=env)
    steps.append("installed " + ", ".join(missing))
    return missing


# -- a file server this app installs answers on the VPN address only. One that was already here is the
#    owner's own setup and stays as it is.
MOUNTS_NOT_NEEDED = {"rpcbind": ("rpcbind.service", "rpcbind.socket"), "nfs-common": ("rpc-statd.service",)}


def _mounts_installed(pkg):
    rc, out, _err = _mounts_cmd(["dpkg-query", "-W", "-f=${Status}", pkg], timeout=30)
    return rc == 0 and "install ok installed" in out


def _mounts_no_rpc(steps):
    """NFS 4 needs neither rpcbind nor statd, which would listen on every address: masked before the
    packages bring them, unless they are in use here already."""
    units = [u for pkg, names in MOUNTS_NOT_NEEDED.items() if not _mounts_installed(pkg) for u in names]
    if units:
        _mounts_must(["systemctl", "mask", *units], "switching off " + ", ".join(units))
        steps.append("switched off " + ", ".join(units))


def _mounts_own_address(dest_ip):
    """(address, interface) this server uses towards the destination."""
    out = _mounts_must(["ip", "-4", "-o", "route", "get", dest_ip], "finding the VPN address", timeout=10)
    found = re.search(r"\bdev (\S+).*?\bsrc ([0-9.]+)", out)
    if not found:
        raise _MountsStepError("could not find this server's address on the VPN")
    return _mounts_ip(found[2]), found[1]


def _mounts_after_vpn(service, dev, more=""):
    """The service starts after the VPN, or its address is not there yet to listen on."""
    unit = "wg-quick@%s.service" % dev
    order = "[Unit]\nWants=%s\nAfter=%s\n" % (unit, unit) if MOUNTS_UNIT_RE.match(unit) else ""
    if order or more:
        path = os.path.join(MOUNTS_UNIT_DIR, service + ".d", "opsdesk-vpn.conf")
        _mounts_write(path, "# OpsDesk VPN: shares are for the VPN only.\n" + order + more)


def _mounts_nfs_vpn_only(dest_ip, steps):
    ip, dev = _mounts_own_address(dest_ip)
    _mounts_no_rpc(steps)
    conf = os.path.join(os.path.dirname(MOUNTS_EXPORTS_DIR), "nfs.conf.d", "opsdesk-vpn-only.conf")
    _mounts_write(
        conf, "# OpsDesk VPN: shares are for the VPN only.\n[nfsd]\nhost=%s\nvers3=n\nvers4=y\n" % ip
    )
    _mounts_after_vpn("nfs-server.service", dev)
    # mountd opens ports for NFS 2 and 3 on every address, also when the server itself speaks only 4.
    only4 = "[Service]\nExecStart=\nExecStart=/usr/sbin/rpc.mountd -N 2 -N 3\n"
    _mounts_after_vpn("nfs-mountd.service", "", only4)
    _mounts_must(["systemctl", "daemon-reload"], "systemctl daemon-reload")
    steps.append("the NFS server listens on %s only" % ip)


def _mounts_smb_vpn_only(dest_ip, steps):
    ip, dev = _mounts_own_address(dest_ip)
    text = _mounts_read(MOUNTS_SMB_CONF)
    only = "   interfaces = 127.0.0.1 %s\n   bind interfaces only = yes\n   disable netbios = yes\n" % ip
    new, n = re.subn(
        r"(?im)^\[global\][^\n]*\n", lambda m: m[0] + "   # OpsDesk VPN: the VPN only\n" + only, text, count=1
    )
    _mounts_backup(MOUNTS_SMB_CONF)
    _mounts_write(MOUNTS_SMB_CONF, new if n else "[global]\n" + only + text)
    _mounts_after_vpn("smbd.service", dev)
    _mounts_must(["systemctl", "daemon-reload"], "systemctl daemon-reload")
    _mounts_cmd(["systemctl", "disable", "--now", "nmbd"])
    _mounts_must(["systemctl", "restart", "smbd"], "restarting Samba")
    steps.append("Samba listens on %s only" % ip)


# -- firewall on the source: one rule per mount, removable by its tag
def _mounts_fw_rule(mount_id, ip, port):
    return ["-s", ip, "-p", "tcp", "--dport", str(port), "-m", "comment", "--comment",
            "opsdesk-mount-" + mount_id, "-j", "ACCEPT"]  # fmt: skip


def _mounts_fw_unit(mount_id):
    return "opsdesk-mount-%s-fw.service" % mount_id


def _mounts_fw_add(mount_id, kind, ip, port):
    if kind == "ufw":
        _mounts_must(
            ["ufw", "allow", "from", ip, "to", "any", "port", str(port), "proto", "tcp",
             "comment", "opsdesk-mount-" + mount_id],
            "ufw allow",
        )  # fmt: skip
        return
    # iptables: a tiny oneshot unit re-adds the rule at every boot (nothing on the
    # host has to save the whole ruleset) and its stop removes it again.
    rule = " ".join(_mounts_fw_rule(mount_id, ip, port))
    unit = (
        "[Unit]\n"
        "Description=OpsDesk VPN mount %s: allow tcp/%d from %s\n"
        "After=network-pre.target netfilter-persistent.service docker.service\n"
        "\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
        "ExecStart=/bin/sh -c 'iptables -C INPUT %s 2>/dev/null || iptables -I INPUT %s'\n"
        "ExecStop=/bin/sh -c 'while iptables -D INPUT %s 2>/dev/null; do :; done'\n"
        "\n[Install]\nWantedBy=multi-user.target\n" % (mount_id, port, ip, rule, rule, rule)
    )
    _mounts_write(os.path.join(MOUNTS_UNIT_DIR, _mounts_fw_unit(mount_id)), unit)
    _mounts_must(["systemctl", "daemon-reload"], "systemctl daemon-reload")
    _mounts_must(["systemctl", "enable", "--now", _mounts_fw_unit(mount_id)], "adding the firewall rule")


def _mounts_fw_remove(mount_id, fw, notes):
    kind = (fw or {}).get("kind") or ""
    if kind == "ufw":
        ip = _mounts_ip(fw.get("ip"))
        port = _mounts_id_number(fw.get("port"), "port")
        rc, _out, err = _mounts_cmd(
            ["ufw", "delete", "allow", "from", ip, "to", "any", "port", str(port), "proto", "tcp"]
        )
        if rc != 0:
            notes.append("ufw rule for %s:%s not removed: %s" % (ip, port, err.strip()[-200:]))
    unit = os.path.join(MOUNTS_UNIT_DIR, _mounts_fw_unit(mount_id))
    if os.path.exists(unit):
        _mounts_cmd(["systemctl", "disable", "--now", _mounts_fw_unit(mount_id)])
        _mounts_unlink(unit)
        _mounts_cmd(["systemctl", "daemon-reload"])


# -- the source side
def _mounts_smb_paths(mount_id):
    return os.path.join(MOUNTS_SMB_DIR, "opsdesk-%s.conf" % mount_id), "opsdesk-" + mount_id


def _mounts_undo_source(mount_id, protocol, fw, notes):
    """Undo everything Apply can make on the source for this id. Safe to repeat."""
    if protocol == "nfs":
        exports = os.path.join(MOUNTS_EXPORTS_DIR, "opsdesk-%s.exports" % mount_id)
        if os.path.exists(exports):
            _mounts_unlink(exports)
            rc, _out, err = _mounts_cmd(["exportfs", "-ra"])
            if rc != 0:
                notes.append("exportfs -ra: " + err.strip()[-200:])
    else:
        conf, user = _mounts_smb_paths(mount_id)
        try:
            text = _mounts_read(MOUNTS_SMB_CONF)
            new = mounts_block_set(text, mount_id, None)
            if new != text:
                _mounts_write(MOUNTS_SMB_CONF, new)
        except _MountsStepError as e:
            notes.append(str(e))
        _mounts_unlink(conf)
        _mounts_cmd(["smbpasswd", "-x", user])
        rc, _out, _err = _mounts_cmd(["id", "-u", user], timeout=10)
        if rc == 0:
            _mounts_cmd(["userdel", user])
        _mounts_cmd(["systemctl", "reload", "smbd"])
    _mounts_fw_remove(mount_id, fw, notes)


def cmd_mount_apply_source(_):
    """Share a folder with one destination VPN address (NFS export or Samba share),
    opening the firewall for that address only when a firewall is active."""
    req = _mounts_request()
    mount_id = _mounts_id(req.get("id"))
    protocol = _mounts_choice(req.get("protocol"), ("nfs", "cifs"), "protocol")
    access = _mounts_choice(req.get("access"), ("ro", "rw"), "access")
    path = _mounts_source_path(req.get("path"))
    dest_ip = _mounts_ip(req.get("dest_ip"), "destination address")
    uid = _mounts_id_number(req.get("uid"), "owner uid")
    gid = _mounts_id_number(req.get("gid"), "owner gid")
    if not os.path.isdir(path) or os.path.islink(path):
        die("no such folder: %s" % path)
    if why := _mounts_real_refusal(path, True):
        die(why)
    steps, notes, out = [], [], {"ok": True}
    meta = {"protocol": protocol, "packages": [], "firewall": {}, "lines": []}
    try:
        fresh = not _mounts_installed(MOUNTS_PACKAGES[protocol][0][0])
        if fresh and protocol == "nfs":  # before it is installed: Debian starts it at once
            _mounts_nfs_vpn_only(dest_ip, steps)
        meta["packages"] = _mounts_packages(MOUNTS_PACKAGES[protocol][0], steps)
        if fresh and protocol == "cifs":
            _mounts_smb_vpn_only(dest_ip, steps)
        if why := _mounts_real_refusal(path, True):  # again, right before it is shared
            raise _MountsStepError(why)
        if protocol == "nfs":
            line = mounts_export_line(path, dest_ip, access, uid, gid)
            exports = os.path.join(MOUNTS_EXPORTS_DIR, "opsdesk-%s.exports" % mount_id)
            _mounts_write(exports, "# OpsDesk VPN mount %s (removed with the mount)\n%s\n" % (mount_id, line))
            meta["lines"] = [line]
            steps.append("wrote " + exports)
            _mounts_must(["systemctl", "enable", "--now", "nfs-server"], "starting the NFS server")
            _mounts_must(["exportfs", "-ra"], "exportfs -ra")
            steps.append("exported to " + dest_ip)
        else:
            conf, user = _mounts_smb_paths(mount_id)
            owner = _mounts_owner_name(path)
            if owner and not MOUNTS_USER_RE.match(owner):
                owner = ""
            rc, _o, _e = _mounts_cmd(["id", "-u", user], timeout=10)
            if rc != 0:
                argv = ["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", user]
                _mounts_must(argv, "creating the share user")
            password = os.urandom(20).hex()
            _mounts_must(["smbpasswd", "-s", "-a", user], "setting the share password",
                         input_text="%s\n%s\n" % (password, password))  # fmt: skip
            block = mounts_smb_block(mount_id, path, dest_ip, access, owner)
            _mounts_write(conf, "# OpsDesk VPN mount %s (removed with the mount)\n%s" % (mount_id, block))
            text = _mounts_read(MOUNTS_SMB_CONF)
            _mounts_backup(MOUNTS_SMB_CONF)
            _mounts_write(MOUNTS_SMB_CONF, mounts_block_set(text, mount_id, "include = " + conf))
            meta["lines"] = block.splitlines()
            steps.append("wrote " + conf)
            _mounts_must(["testparm", "-s"], "checking the Samba configuration", timeout=60)
            _mounts_must(["systemctl", "enable", "--now", "smbd"], "starting Samba")
            _mounts_must(["systemctl", "reload", "smbd"], "reloading Samba")
            out["smb_user"], out["smb_password"] = user, password  # handed to the destination only
            steps.append("shared as " + user)
        kind = _mounts_firewall_kind()
        if kind:
            port = MOUNTS_PORTS[protocol]
            _mounts_fw_add(mount_id, kind, dest_ip, port)
            meta["firewall"] = {"kind": kind, "ip": dest_ip, "port": port}
            steps.append("firewall (%s): allowed tcp/%d from %s" % (kind, port, dest_ip))
    except _MountsStepError as e:
        _mounts_undo_source(mount_id, protocol, meta["firewall"], notes)
        die("%s. Undone on this server%s." % (e, (" (" + "; ".join(notes) + ")") if notes else ""))
    out.update(meta=meta, steps=steps)
    print(json.dumps(out))


def cmd_mount_remove_source(_):
    req = _mounts_request()
    mount_id = _mounts_id(req.get("id"))
    protocol = _mounts_choice(req.get("protocol"), ("nfs", "cifs"), "protocol")
    fw = req.get("firewall") if isinstance(req.get("firewall"), dict) else {}
    if fw and fw.get("kind") not in ("ufw", "iptables"):
        die("invalid firewall record")
    notes = []
    _mounts_undo_source(mount_id, protocol, fw, notes)
    print(json.dumps({"ok": True, "notes": notes}))


# -- the destination side
def _mounts_automount_unit(path):
    rc, out, _err = _mounts_cmd(["systemd-escape", "-p", "--suffix=automount", path], timeout=10)
    return out.strip() if rc == 0 else ""


def _mounts_findmnt(path):
    """Filesystems mounted exactly at path: [(source, fstype)], automount (autofs) included."""
    rc, out, _err = _mounts_cmd(["findmnt", "-rn", "-o", "SOURCE,FSTYPE", "-M", path], timeout=15)
    rows = []
    if rc == 0:
        for ln in out.splitlines():
            parts = ln.split()
            if len(parts) >= 2:
                rows.append((parts[0], parts[1]))
    return rows


def _mounts_state(path):
    """(state, detail, latency_ms): touch the folder (this also triggers an automount),
    then look at what is mounted there."""
    t0 = time.monotonic()
    rc, _out, err = _mounts_cmd(["timeout", "15", "stat", "-c", "%i", path + "/."], timeout=20)
    ms = int((time.monotonic() - t0) * 1000)
    rows = _mounts_findmnt(path)
    real = [r for r in rows if r[1] in MOUNTS_REAL_FSTYPES]
    if real and rc == 0:
        return "mounted", "%s (%s), answered in %d ms" % (real[0][0], real[0][1], ms), ms
    if real:
        why = "timed out" if rc == 124 else (err.strip()[-200:] or "exit %d" % rc)
        return "stale", "mounted but not answering: %s" % why, ms
    if any(r[1] == "autofs" for r in rows):
        why = err.strip()[-200:] or "the source did not answer"
        return "error", "waiting to mount on first use, but mounting failed: %s" % why, ms
    return "unmounted", "not mounted", ms


def _mounts_undo_dest(mount_id, path, meta, notes):
    unit = meta.get("unit") or _mounts_automount_unit(path)
    if unit:
        _mounts_cmd(["systemctl", "stop", unit], timeout=60)
    if any(r[1] in MOUNTS_REAL_FSTYPES for r in _mounts_findmnt(path)):
        rc, _out, err = _mounts_cmd(["umount", path], timeout=60)
        if rc != 0:  # busy: detach now, the kernel finishes when the last user lets go
            rc, _out, err = _mounts_cmd(["umount", "-l", path], timeout=60)
            if rc != 0:
                notes.append("could not unmount %s: %s" % (path, err.strip()[-200:]))
            else:
                notes.append("%s was busy: detached (lazy unmount)" % path)
    try:
        text = _mounts_read(MOUNTS_FSTAB)
        new = mounts_block_set(text, mount_id, None)
        if new != text:
            _mounts_backup(MOUNTS_FSTAB)
            _mounts_write(MOUNTS_FSTAB, new)
            _mounts_cmd(["systemctl", "daemon-reload"], timeout=60)
    except _MountsStepError as e:
        notes.append(str(e))
    _mounts_unlink(os.path.join(MOUNTS_CRED_DIR, mount_id + ".cred"))
    if meta.get("created_dir"):
        try:
            os.rmdir(path)  # only ever an empty folder: data is never deleted
        except OSError:
            notes.append("left %s in place (not empty)" % path)


def cmd_mount_apply_dest(_):
    """Mount a share from the source: packages, mount point, credentials (Samba), the
    fstab block (permanent) or a one-off mount, then a check that it answers."""
    req = _mounts_request()
    mount_id = _mounts_id(req.get("id"))
    protocol = _mounts_choice(req.get("protocol"), ("nfs", "cifs"), "protocol")
    access = _mounts_choice(req.get("access"), ("ro", "rw"), "access")
    source_ip = _mounts_ip(req.get("source_ip"), "source address")
    path = _mounts_dest_path(req.get("dest_path"))
    vpn_unit = _mounts_vpn_unit(req.get("vpn_unit"))
    permanent = bool(req.get("permanent"))
    uid = _mounts_id_number(req.get("uid"), "owner uid") or 0
    gid = _mounts_id_number(req.get("gid"), "owner gid") or 0
    password = ""
    if protocol == "nfs":
        source = _mounts_source_path(req.get("source_path"))
    else:
        source = "opsdesk-" + mount_id
        user, password = str(req.get("smb_user") or ""), str(req.get("smb_password") or "")
        if user != source or not re.fullmatch(r"^[a-z0-9]{16,64}$", password):
            die("invalid share credentials")
    if why := _mounts_real_refusal(path, False):
        die(why)
    exists = os.path.isdir(path) and not os.path.islink(path)
    if os.path.lexists(path) and not exists:
        die("%s exists and is not a folder" % path)
    if exists and any(r[1] != "autofs" for r in _mounts_findmnt(path)):
        die("%s is already a mount point; choose another folder" % path)
    if exists and not req.get("overwrite_ok"):
        with contextlib.suppress(OSError), os.scandir(path) as it:
            if next(it, None) is not None:
                die("%s is not empty; tick the box to mount over it" % path)
    steps, notes = [], []
    cred = os.path.join(MOUNTS_CRED_DIR, mount_id + ".cred") if protocol == "cifs" else ""
    meta = {"protocol": protocol, "packages": [], "created_dir": False, "permanent": permanent,
            "unit": "", "fstab": "", "fstab_line": "", "credentials": cred}  # fmt: skip
    try:
        if protocol == "nfs":
            _mounts_no_rpc(steps)
        meta["packages"] = _mounts_packages(MOUNTS_PACKAGES[protocol][1], steps)
        if not exists:
            try:
                os.makedirs(path, 0o755)
            except OSError as e:
                raise _MountsStepError("could not create %s: %s" % (path, e)) from None
            meta["created_dir"] = True
            steps.append("created " + path)
        if cred:
            os.makedirs(MOUNTS_CRED_DIR, 0o700, exist_ok=True)
            _mounts_write(cred, "username=%s\npassword=%s\n" % (source, password), mode=0o600)
            steps.append("wrote " + cred)
        line = mounts_fstab_line(protocol, source_ip, source, path, access, vpn_unit, cred, uid, gid)
        meta["fstab_line"] = line
        if why := _mounts_real_refusal(path, False):  # again, right before it is mounted
            raise _MountsStepError(why)
        if permanent:
            fd, tab = tempfile.mkstemp(prefix=".opsdesk-tab-")
            with os.fdopen(fd, "w") as f:
                f.write(line + "\n")
            try:
                rc, out, err = _mounts_cmd(["findmnt", "--verify", "--tab-file", tab], timeout=30)
            finally:
                _mounts_unlink(tab)
            if rc != 0 and "unrecognized option" not in err:
                raise _MountsStepError(
                    "the fstab line does not verify: %s" % (out.strip() or err.strip())[-300:]
                )
            text = _mounts_read(MOUNTS_FSTAB)
            _mounts_backup(MOUNTS_FSTAB)
            _mounts_write(MOUNTS_FSTAB, mounts_block_set(text, mount_id, line))
            meta["fstab"] = "# BEGIN opsdesk-mount %s\n%s\n# END opsdesk-mount %s" % (
                mount_id,
                line,
                mount_id,
            )
            steps.append("added the mount to /etc/fstab")
            _mounts_must(["systemctl", "daemon-reload"], "systemctl daemon-reload", timeout=60)
            meta["unit"] = _mounts_automount_unit(path)
            if not meta["unit"]:
                raise _MountsStepError("systemd-escape could not name the automount unit")
            _mounts_must(["systemctl", "start", meta["unit"]], "starting " + meta["unit"], timeout=60)
        else:
            fields = line.split()
            opts = ",".join(
                o for o in fields[3].split(",") if not o.startswith("x-systemd.") and o != "nofail"
            )
            _mounts_must(["mount", "-t", fields[2], "-o", opts, fields[0], path], "mounting", timeout=60)
        state, detail, ms = _mounts_state(path)
        if state != "mounted":
            raise _MountsStepError("the mount does not answer: %s" % detail)
        steps.append("mounted: " + detail)
    except _MountsStepError as e:
        _mounts_undo_dest(mount_id, path, meta, notes)
        die("%s. Undone on this server%s." % (e, (" (" + "; ".join(notes) + ")") if notes else ""))
    print(json.dumps({"ok": True, "meta": meta, "steps": steps, "state": state, "detail": detail,
                      "latency_ms": ms}))  # fmt: skip


def cmd_mount_check(_):
    req = _mounts_request()
    _mounts_id(req.get("id"))
    path = _mounts_dest_path(req.get("dest_path"))
    state, detail, ms = _mounts_state(path)
    print(json.dumps({"state": state, "detail": detail, "latency_ms": ms, "checked_at": int(time.time())}))


def cmd_vpn_route(_):
    """Send one more private network through this machine's OpsDesk VPN, or stop. Only that route
    changes: everything else, public services included, keeps its own way in and out."""
    import ipaddress as ipa

    req = _patch_input_json()
    try:
        net = ipa.ip_network(str(req.get("subnet") or ""))
        me = ipa.ip_address(str(req.get("vpn_ip") or ""))
    except ValueError:
        die("bad network or address")
    if net.version != 4 or not net.is_private or not 8 <= net.prefixlen <= 30:
        die("only a private IPv4 network can be routed through the VPN")
    on = req.get("on") is True
    r = run(["ip", "-j", "-4", "addr"], timeout=20)
    if r.returncode != 0:
        die("could not read this machine's addresses: %s" % r.stderr.strip()[:200])
    iface, clash = "", ""
    for link in json.loads(r.stdout or "[]"):
        for a in link.get("addr_info") or []:
            if a.get("local") == str(me):
                iface = link["ifname"]
            elif a.get("local") and ipa.ip_interface("%s/%s" % (a["local"], a["prefixlen"])).network.overlaps(
                net
            ):
                clash = "%s (%s)" % (a["local"], link["ifname"])
    if not iface:
        die("no VPN interface here has the address %s" % me)
    if on and clash:
        die("this machine is already on that network itself, as %s, so it needs no route to it" % clash)
    path = os.path.join(WG_CONF_DIR, iface + ".conf")
    if os.path.islink(path) or not os.path.isfile(path):
        die("%s is not set up by wg-quick, so its routes can't be changed from here" % iface)
    with open(path) as f:
        old = f.read()
    # The [Peer] that carries the VPN itself, in case there are others.
    lines, at, section, tokens, pub, cur = old.splitlines(), -1, False, [], "", {}
    for i, ln in enumerate([*lines, "["]):
        s = ln.strip()
        if s.startswith("["):
            if cur.get("tokens") and at < 0:
                with contextlib.suppress(ValueError):
                    if any(me in ipa.ip_network(t, strict=False) for t in cur["tokens"]):
                        at, tokens, pub = cur["line"], cur["tokens"], cur.get("pub", "")
            cur, section = {}, s.lower() == "[peer]"
        elif section and "=" in s:
            k, v = (x.strip() for x in s.split("#", 1)[0].split("=", 1))
            if k.lower() == "allowedips" and "line" not in cur:
                cur.update(line=i, tokens=[t.strip() for t in v.split(",") if t.strip()])
            elif k.lower() == "publickey":
                cur["pub"] = v
    if at < 0 or not pub:
        die("%s has no peer for the VPN" % path)
    everything = "0.0.0.0/0" in tokens
    new = [t for t in tokens if t != str(net)]
    if on and not any(
        ipa.ip_network(t, strict=False).version == 4 and net.subnet_of(ipa.ip_network(t, strict=False))
        for t in new
    ):
        new.append(str(net))
    changed = new != tokens
    if changed:
        lines[at] = "AllowedIPs = " + ", ".join(new)
        st = os.stat(path)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".opsdesk-")
        with os.fdopen(fd, "w") as t:
            t.write("\n".join(lines) + "\n")
        os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, st.st_mode & 0o7777)
        os.replace(tmp, path)
    # The running tunnel, without restarting it: this very connection runs through it.
    steps = [["wg", "set", iface, "peer", pub, "allowed-ips", ",".join(new)]]
    if not everything:
        steps.append(["ip", "-4", "route", "replace" if on else "del", str(net), "dev", iface])
    for argv in steps:
        r = run(argv, timeout=20)
        if r.returncode != 0 and not (argv[0] == "ip" and not on):
            if changed:
                with open(path, "w") as f:
                    f.write(old)
                run(["wg", "set", iface, "peer", pub, "allowed-ips", ",".join(tokens)], timeout=20)
            die("%s failed: %s" % (" ".join(argv[:3]), r.stderr.strip()[:200]))
    print(json.dumps({"iface": iface, "allowed": new, "changed": changed, "everything": everything}))


LINK_CONF = "opsdesk-link"


def _link_facts(vpn_ip):
    """(the VPN's interface, this machine's way to the internet, the private networks it is on)."""
    import ipaddress as ipa

    def ask(*args):
        r = run(["ip", "-j", "-4", *args], timeout=20)
        return json.loads(r.stdout or "[]") if r.returncode == 0 else []

    links = ask("addr")
    vpn = ""
    for link in links:
        if any(a.get("local") == vpn_ip for a in link.get("addr_info") or []):
            vpn = link["ifname"]
    wan = str((ask("route", "get", "1.1.1.1") or [{}])[0].get("dev") or "")
    lans = []
    for link in links:
        for a in link.get("addr_info") or []:
            if link["ifname"] == wan != vpn and a.get("local"):
                net = ipa.ip_network("%s/%s" % (a["local"], a["prefixlen"]), strict=False)
                if net.is_private and 8 <= net.prefixlen <= 30 and str(net) not in lans:
                    lans.append(str(net))
    return vpn, wan, lans


def cmd_vpn_link(_):
    """Let VPN devices out through this machine's internet connection, or into its LAN, or stop. An
    extra WireGuard link inside the VPN; this machine's own traffic and services are not touched."""
    import ipaddress as ipa

    req = _patch_input_json()
    vpn_ip = str(req.get("vpn_ip") or "")
    vpn, wan, lans = _link_facts(vpn_ip)
    if not vpn:
        die("no VPN interface here has the address %s" % vpn_ip[:40])
    path, unit = os.path.join(WG_CONF_DIR, LINK_CONF + ".conf"), "wg-quick@%s.service" % LINK_CONF
    facts = {"wan": wan, "lans": lans, "exit_ok": bool(wan) and wan != vpn}
    if req.get("facts") is True:
        print(json.dumps(facts))
        return
    offer = [str(ipa.ip_network(str(n))) for n in req.get("lans") or []]
    old = ""
    if os.path.isfile(path) and not os.path.islink(path):
        with open(path) as f:
            old = f.read()
    if not (offer or req.get("exit") is True):
        run(["systemctl", "disable", "--now", unit], timeout=60)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        print(json.dumps({**facts, "pub": ""}))
        return
    if req.get("exit") is True and not facts["exit_ok"]:
        die("this machine sends its own internet traffic through the VPN, so it can't be an exit node")
    for n in offer:
        if n not in lans:
            die("this machine is not on %s (it is on %s)" % (n, ", ".join(lans) or "no private network"))
    need = [("wg-quick", "wireguard-tools"), ("iptables", "iptables"), ("sysctl", "procps")]
    missing = [pkg for cmd, pkg in need if not shutil.which(cmd)]
    if missing:  # a bare Debian 13 has no iptables or sysctl
        try:
            _mounts_packages(missing, [])
        except _MountsStepError as e:
            die("this machine needs %s: %s" % (" and ".join(missing), e))
    hub_ip, node_ip, hub_vpn = (
        str(ipa.ip_address(str(req.get(k)))) for k in ("hub_ip", "node_ip", "hub_vpn_ip")
    )
    port, hub_pub = int(req.get("port") or 0), str(req.get("hub_pub") or "")
    if not 51900 < port < 52000 or not re.fullmatch(r"[A-Za-z0-9+/]{43}=", hub_pub):
        die("bad link settings")
    m = re.search(r"(?m)^PrivateKey = (\S+)$", old)
    key = m.group(1) if m else run(["wg", "genkey"], timeout=20).stdout.strip()
    pub = subprocess.run(
        ["wg", "pubkey"], input=key + "\n", capture_output=True, text=True, timeout=20
    ).stdout.strip()
    if not key or not pub:
        die("could not make a WireGuard key")
    mtu = 1340
    with contextlib.suppress(OSError, ValueError), open("/sys/class/net/%s/mtu" % vpn) as f:
        mtu = max(1280, int(f.read()) - 80)
    # Its own chain, so it can be taken out whole. The order: offered networks; services this machine
    # publishes itself (its own rules decide); no other private network; then the internet.
    ch, ipt = "OPSDESK-LINK", "iptables -w"
    chain = ["-d %s -j ACCEPT" % n for n in offer]
    chain.append("-m conntrack --ctstate DNAT -j RETURN")
    chain += [
        "-d %s -j DROP" % n
        for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10")
    ]
    chain += ["! -o %s -j ACCEPT" % vpn] if req.get("exit") is True else []
    chain.append("-j DROP")
    tail = [
        ("filter", "FORWARD", "-i %%i -j %s" % ch),
        ("filter", "FORWARD", "-o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"),
        ("nat", "POSTROUTING", "-s %s ! -o %%i -j MASQUERADE" % hub_ip),
    ]
    up = ["sysctl -qw net.ipv4.ip_forward=1", "%s -N %s 2>/dev/null || %s -F %s" % (ipt, ch, ipt, ch)]
    up += ["%s -A %s %s" % (ipt, ch, x) for x in chain]
    up += ["%s -t %s -I %s 1 %s" % (ipt, t, c, x) for t, c, x in tail]
    down = ["%s -t %s -D %s %s || true" % (ipt, t, c, x) for t, c, x in tail]
    down += ["%s -F %s || true" % (ipt, ch), "%s -X %s || true" % (ipt, ch)]
    conf = (
        "# Written by OpsDesk VPN (Network, Exit nodes). Changes made here are overwritten.\n"
        "[Interface]\nPrivateKey = %s\nAddress = %s/30\nListenPort = %d\nMTU = %d\nTable = off\n"
        % (key, node_ip, port, mtu)
        + "".join("PostUp = %s\n" % x for x in up)
        + "".join("PostDown = %s\n" % x for x in down)
        + "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\nEndpoint = %s:%d\nPersistentKeepalive = 20\n"
        % (hub_pub, hub_ip, hub_vpn, port)
    )  # fmt: skip

    def write(text):
        fd, tmp = tempfile.mkstemp(dir=WG_CONF_DIR, prefix=".opsdesk-")
        with os.fdopen(fd, "w") as t:
            os.fchmod(t.fileno(), 0o600)
            t.write(text)
        os.replace(tmp, path)

    if conf != old or run(["systemctl", "is-active", unit], timeout=20).returncode != 0:
        run(["systemctl", "stop", unit], timeout=60)  # with the rules it was started with
        write(conf)
        r = run(["systemctl", "enable", unit], timeout=60)
        r = run(["systemctl", "start", unit], timeout=60) if r.returncode == 0 else r
        if r.returncode != 0:
            why = run(["journalctl", "-u", unit, "-n", "5", "-o", "cat", "--no-pager"], timeout=20).stdout
            run(["systemctl", "disable", "--now", unit], timeout=60)
            if old:
                write(old)
                run(["systemctl", "enable", "--now", unit], timeout=60)
            else:
                os.unlink(path)
            die("the link did not start: %s" % (why.strip() or r.stderr.strip())[-400:])
    print(json.dumps({**facts, "pub": pub}))


# ---------------------------------------------------------------- the home network
LAN_MOST = 1024  # addresses; a bigger network is not looked at
LAN_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")


def _lan_ip_json(*args):
    r = run(["ip", "-j", "-4", *args], timeout=20)
    try:
        return json.loads(r.stdout or "[]") if r.returncode == 0 else []
    except ValueError:
        return []


# A rented server in one of these has a private address, but its neighbours are other people's servers.
RENTED = ("amazon ec2", "google compute", "oraclecloud", "digitalocean", "hetzner", "vultr", "linode",
          "akamai", "scaleway", "upcloud", "alibaba cloud", "7783-7084-3265-9085-8269-3286-77")  # fmt: skip


def _home_net():
    """The private network this machine's way to the internet is on, or None: a rented server's network
    is the internet, and a container with a network of its own can't see its neighbours."""
    import ipaddress as ipa

    bridged = globals().get("host_interface")  # only the helper in OpsDesk's own container has it
    if bridged and bridged():
        return None
    dmi = ("sys_vendor", "product_name", "board_vendor", "chassis_asset_tag")
    made = " ".join(_patch_read_text("/sys/class/dmi/id/" + x, 200) or "" for x in dmi).lower()
    if any(x in made for x in RENTED):
        return None
    route = next(
        (r for r in _lan_ip_json("route", "show", "default") if r.get("dev") and r.get("gateway")), None
    )
    link = next(iter(_lan_ip_json("addr", "show", "dev", route["dev"])), {}) if route else {}
    mac = (
        str(next(iter(_lan_ip_json("link", "show", "dev", route["dev"])), {}).get("address") or "")
        if route
        else ""
    )
    near = _lan_ip_json("neigh", "show", "dev", route["dev"]) if route else []
    gw_mac = next((str(r.get("lladdr") or "").lower() for r in near if r.get("dst") == route["gateway"]), "")
    for a in link.get("addr_info") or []:
        me = ipa.ip_interface("%s/%s" % (a.get("local"), a.get("prefixlen")))
        home = [ipa.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
        if (
            a.get("scope") == "global"
            and any(me.network.subnet_of(h) for h in home)
            and me.network.prefixlen <= 30
        ):
            return {"dev": route["dev"], "ip": str(me.ip), "mac": mac.lower(), "cidr": str(me.network),
                    "gateway": str(route["gateway"]), "gw_mac": gw_mac}  # fmt: skip
    return None


def _ptr_query(ip, qid):
    name = "".join("%c%s" % (len(p), p) for p in ip.split(".")[::-1] + ["in-addr", "arpa"])
    return (
        qid.to_bytes(2, "big")
        + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        + name.encode()
        + b"\x00\x00\x0c\x00\x01"
    )


def _lan_dns_name(data, at):
    """(name, the byte after it) from a DNS message, following its pointers a few times at most."""
    parts, after, hops = [], 0, 0
    while hops < 12 and at < len(data):
        n = data[at]
        if n >= 0xC0:
            after, hops = after or at + 2, hops + 1
            at = int.from_bytes(data[at : at + 2], "big") & 0x3FFF
        elif n:
            parts.append(data[at + 1 : at + 1 + n].decode("utf-8", "replace"))
            at += 1 + n
        else:
            return parts, after or at + 1
    return [], after or len(data)


def _ptr_answer(data):
    """The name in the answer to a _ptr_query, or ""."""
    if len(data) < 12 or data[3] & 15 or not int.from_bytes(data[6:8], "big"):
        return ""
    at = 12
    for _ in range(int.from_bytes(data[4:6], "big")):
        at = _lan_dns_name(data, at)[1] + 4
    for _ in range(int.from_bytes(data[6:8], "big")):
        at = _lan_dns_name(data, at)[1]
        kind, size = int.from_bytes(data[at : at + 2], "big"), int.from_bytes(data[at + 8 : at + 10], "big")
        if kind == 12:
            # The first part is the device's own name; what it says is only ever shown as text.
            first = (_lan_dns_name(data, at + 10)[0] or [""])[0]
            return re.sub(r"[^\w .()'-]", "", first).strip()[:40]
        at += 10 + size
    return ""


def _lan_names(ips, gateway):
    """What the router's DNS and the devices themselves (mDNS) say they are called."""
    import select
    import socket

    names = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setblocking(False)
        for i, ip in enumerate(ips):
            for to in ((gateway, 53), (ip, 5353)):
                with contextlib.suppress(OSError):
                    s.sendto(_ptr_query(ip, i + 1), to)
        end = time.monotonic() + 1.5
        while time.monotonic() < end and select.select([s], [], [], max(0, end - time.monotonic()))[0]:
            with contextlib.suppress(OSError, IndexError):
                data, who = s.recvfrom(2048)
                i = int.from_bytes(data[:2], "big") - 1
                # A device can only name itself; the router can name them all.
                if 0 <= i < len(ips) and who[0] in (gateway, ips[i]):
                    said = _ptr_answer(data)
                    if said and (who[0] != gateway or ips[i] not in names):
                        names[ips[i]] = said
    return names


def cmd_lan_scan(_):
    """Which private network this machine is on and, with {"look": true}, what answers there now: one empty
    packet to every address makes the kernel ask who has it (ARP), and its table says who answered.
    {"only": [address]} asks for just those."""
    import ipaddress as ipa
    import socket

    req, net = _patch_input_json(), _home_net()
    out = {"net": net, "devices": []}
    if net and (req.get("look") or req.get("only")):
        lan = ipa.ip_network(net["cidr"])
        if lan.num_addresses > LAN_MOST:
            die("%s has more than %d addresses" % (lan, LAN_MOST))
        only = [str(x) for x in req.get("only") or []]
        ips = [str(x) for x in lan.hosts() if str(x) != net["ip"] and (not only or str(x) in only)]
        want, here, end = set(ips), {}, time.monotonic() + 10
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setblocking(False)

            def knock(some):
                for n, ip in enumerate(some):
                    with contextlib.suppress(OSError):
                        s.sendto(b"", (ip, 9))
                    if n % 64 == 63:
                        time.sleep(0.05)

            knock(ips)
            while True:  # an address the kernel knew from before is asked again, which takes some seconds
                time.sleep(0.5)
                rows = {
                    r["dst"]: r
                    for r in _lan_ip_json("neigh", "show", "dev", net["dev"])
                    if r.get("dst") in want
                }
                state = {ip: set(r.get("state") or []) for ip, r in rows.items()}
                for ip, r in rows.items():  # who answered counts, also when its entry gets old meanwhile
                    mac = str(r.get("lladdr") or "").lower()
                    if state[ip] & {"REACHABLE", "PERMANENT"} and LAN_MAC.fullmatch(mac):
                        here[ip] = mac
                late = {ip for ip in rows if ip not in here}
                if time.monotonic() > end or not any(
                    state[ip] & {"INCOMPLETE", "DELAY", "PROBE", "STALE"} for ip in late
                ):
                    break
                knock([ip for ip in late if "STALE" in state[ip]])
        names = {} if only else _lan_names(list(here), net["gateway"])
        out["devices"] = [{"ip": ip, "mac": mac, "name": names.get(ip, "")} for ip, mac in here.items()]
    print(json.dumps(out))


def cmd_lan_wake(_):
    """Send the packet that wakes a sleeping computer (Wake-on-LAN) to this machine's own network."""
    import ipaddress as ipa
    import socket

    mac, net = str(_patch_input_json().get("mac") or "").lower(), _home_net()
    if not LAN_MAC.fullmatch(mac):
        die("that is not a hardware address")
    if not net:
        die("this machine is not on a home network")
    packet = b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.bind((net["ip"], 0))
        for _i in range(3):
            for port in (9, 7):
                s.sendto(packet, (str(ipa.ip_network(net["cidr"]).broadcast_address), port))
            time.sleep(0.1)
    print(json.dumps({"sent": True, "net": net}))


def cmd_mount_remount(_):
    """After the source rebooted: leave a working mount alone; a stale one is detached
    (lazy unmount) and mounted again through its automount unit or fstab line."""
    req = _mounts_request()
    _mounts_id(req.get("id"))
    path = _mounts_dest_path(req.get("dest_path"))
    state, detail, _ms = _mounts_state(path)
    if state == "mounted":
        print(json.dumps({"state": state, "detail": detail, "remounted": False}))
        return
    if any(r[1] in MOUNTS_REAL_FSTYPES for r in _mounts_findmnt(path)):
        _mounts_cmd(["umount", "-l", path], timeout=60)
    if why := _mounts_real_refusal(path, False):  # looked at once nothing stale is mounted there
        die(why)
    unit = _mounts_automount_unit(path)
    if unit and _mounts_unit_exists(unit):
        _mounts_cmd(["systemctl", "restart", unit], timeout=60)
    else:
        _mounts_cmd(["mount", path], timeout=60)
    state, detail, _ms = _mounts_state(path)
    print(json.dumps({"state": state, "detail": detail, "remounted": True}))


def cmd_mount_remove_dest(_):
    req = _mounts_request()
    mount_id = _mounts_id(req.get("id"))
    path = _mounts_dest_path(req.get("dest_path"))
    meta = {"created_dir": bool(req.get("created_dir")), "unit": ""}
    notes = []
    _mounts_undo_dest(mount_id, path, meta, notes)
    print(json.dumps({"ok": True, "notes": notes}))


# ---------------------------------------------------------------- security check-up
# Read-only look at sign-in, accounts, ports, firewall, NFS helper, Docker, automatic updates
# and blocking tools (docs/PATCHING.md 1.3). Each part stands alone and shares a 15 s budget;
# a missing tool is unknown, never fine. Output holds names, numbers and plain text only.
SEC_SSHD_CONFIG = "/etc/ssh/sshd_config"
SEC_SSH_CONF_DIR = "/etc/ssh/sshd_config.d"
SEC_SSH_CONF = "/etc/ssh/sshd_config.d/00-opsdesk.conf"
SEC_SSH_MARKER = "# OpsDesk VPN: managed SSH sign-in settings"
SEC_SSH_UNDO_FILE = "/run/opsdesk-ssh-undo.json"
SEC_FW_MARKER = "# Written by OpsDesk VPN (Security). Changes made here are overwritten."
SEC_FW_CONF = "/etc/opsdesk-firewall.nft"
SEC_FW_UNIT = "opsdesk-firewall.service"
SEC_FW_UNIT_FILE = "/etc/systemd/system/opsdesk-firewall.service"
SEC_FW_UNDO = "opsdesk-firewall-undo"
SEC_F2B_CONF = "/etc/fail2ban/jail.d/opsdesk.local"
SEC_ACCOUNTS_FILE = "/etc/passwd"
SEC_SHADOW_FILE = "/etc/shadow"
SEC_MOUNTS = "/proc/mounts"
SEC_FSTAB = "/etc/fstab"
SEC_BUDGET_SECS = 15.0
SEC_NON_LOGIN_SHELLS = (
    "",
    "/bin/false",
    "/bin/sync",
    "/sbin/nologin",
    "/usr/sbin/nologin",
    "/usr/sbin/false",
    "/sbin/halt",
    "/sbin/shutdown",
    "/usr/sbin/halt",
    "/usr/sbin/shutdown",
)
SEC_BAN_NETS = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)
SEC_PRIVATE_NETS = (
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "fe80::/10",
    "::1/128",
)


def _sec_clean_text(value, limit=120):
    import unicodedata

    text = str(value if value is not None else "")
    out = []
    for ch in text:
        if ch in "\t\r\n":
            out.append(" ")
        elif unicodedata.category(ch).startswith("C"):
            continue
        else:
            out.append(ch)
    return " ".join("".join(out).split())[:limit]


def _sec_epoch(value):
    """A timestamp (number, numeric text or ISO text) as epoch seconds, or 0."""
    if isinstance(value, bool) or value is None:
        return 0
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip()
    if not text:
        return 0
    if text.isdigit():
        return int(text)
    try:
        iso = text[:-1] + "+00:00" if text.endswith("Z") else text
        return int(datetime.datetime.fromisoformat(iso).timestamp())
    except ValueError, OSError:
        return 0


def _sec_duration(value):
    text = str(value or "").strip().lower()
    m = re.fullmatch(r"(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)(?:\.\d+)?s)?", text)
    if not m or not any(m.groups()):
        return 0
    return int(m.group(1) or 0) * 3600 + int(m.group(2) or 0) * 60 + int(m.group(3) or 0)


def _sec_which(name):
    try:
        return shutil.which(name, path=ENV.get("PATH", "")) or ""
    except Exception:  # noqa: BLE001 - a broken PATH is simply a missing tool
        return ""


def _sec_timeout(deadline, cap=6.0):
    left = deadline - time.monotonic()
    if left <= 0.05:
        return 0.0
    return max(0.05, min(cap, left))


def _sec_cmd(argv, deadline, cap=6.0):
    """(returncode, stdout, stderr); (None, '', '') when it could not run or timed out."""
    timeout = _sec_timeout(deadline, cap)
    if timeout <= 0:
        return None, "", ""
    try:
        r = run(argv, timeout=timeout)
        return r.returncode, r.stdout or "", r.stderr or ""
    except Exception:  # noqa: BLE001 - missing tool, timeout or OS error: unknown
        return None, "", ""


def _sec_ports(deadline):
    """Listening TCP/UDP ports without loopback; None when ss is missing or failed."""
    tool = _sec_which("ss")
    if not tool:
        return None
    rc, text, _err = _sec_cmd([tool, "-H", "-lntup"], deadline, cap=4.0)
    if rc != 0:
        return None
    rows, seen = [], set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        if proto.startswith("tcp"):
            proto = "tcp"
        elif proto.startswith("udp"):
            proto = "udp"
        else:
            continue
        local = parts[4]
        if ":" not in local:
            continue
        host, _, port_s = local.rpartition(":")
        if not port_s.isdigit():
            continue
        port = int(port_s)
        if not 1 <= port <= 65535:
            continue
        host = host.strip("[]").split("%", 1)[0]
        low = host.lower()
        if low.startswith("127.") or low in ("::1", "localhost", "::ffff:127.0.0.1"):
            continue
        if not host:
            host = "*"
        all_addr = host in ("0.0.0.0", "::", "*")  # noqa: S104 - comparing, not binding
        procs = re.findall(r'\("([^"]+)"', " ".join(parts[5:]))
        program = ",".join(dict.fromkeys(_sec_clean_text(p, 40) for p in procs if p))[:80]
        key = (host, port, proto, program)
        if key in seen:
            continue
        seen.add(key)
        rows.append(
            {
                "address": host,
                "port": port,
                "proto": proto,
                "program": program,
                "all_addresses": all_addr,
            }
        )
    rows.sort(key=lambda r: (r["port"], r["proto"], r["address"]))
    return rows[:150]


def _sec_passwd_entries():
    try:
        with open(SEC_ACCOUNTS_FILE, errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return None
    out = []
    for ln in lines:
        p = ln.rstrip("\n").split(":")
        if len(p) >= 7:
            out.append({"name": p[0], "pw": p[1], "uid": p[2], "gid": p[3], "home": p[5], "shell": p[6]})
    return out


def _sec_shadow_map():
    try:
        with open(SEC_SHADOW_FILE, errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return None  # unreadable: passwords kept there are unknown, not absent
    out = {}
    for ln in lines:
        p = ln.rstrip("\n").split(":")
        if len(p) >= 2:
            out[p[0]] = p[1]
    return out


def _sec_usable_password(pw):
    return bool(pw) and pw not in ("*", "!", "x", "X", "!!", "!*", "*!") and not pw.startswith(("!", "*"))


def _sec_has_authorized_key(home):
    if not home or not home.startswith("/"):
        return False
    for rel in (".ssh/authorized_keys", ".ssh/authorized_keys2"):
        try:
            with open(os.path.join(home, rel), errors="replace") as f:
                for ln in f:
                    s = ln.strip()
                    if s and not s.startswith("#"):
                        return True
        except OSError:
            continue
    return False


def _sec_accounts_info():
    """(accounts summary, names that only have a password) or (None, [])."""
    entries = _sec_passwd_entries()
    if entries is None:
        return None, []
    shadow = _sec_shadow_map()
    if shadow is None:
        if any(acc["pw"] in ("x", "X") for acc in entries):
            return None, []  # the passwords are in the shadow file we could not read
        shadow = {}
    extra, empty, password_only = [], [], []
    for acc in entries:
        name = acc["name"]
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", name or ""):
            continue
        if acc["uid"].isdigit() and int(acc["uid"]) == 0 and name != "root":
            extra.append(name)
        if name in shadow:
            pw = shadow[name]
            known = True
        elif acc["pw"] in ("x", "X"):
            pw, known = "", False
        else:
            pw, known = acc["pw"], True
        if known and pw == "":
            empty.append(name)
        if (
            known
            and _sec_usable_password(pw)
            and acc["shell"] not in SEC_NON_LOGIN_SHELLS
            and not _sec_has_authorized_key(acc["home"])
        ):
            password_only.append(name)
    accounts = {
        "extra_uid0": sorted(set(extra))[:50],
        "empty_passwords": sorted(set(empty))[:50],
    }
    return accounts, sorted(set(password_only))[:50]


def _sec_sshd_t(deadline):
    sshd = _sec_which("sshd")
    if not sshd:
        return None
    rc, text, _err = _sec_cmd([sshd, "-T"], deadline, cap=4.0)
    if rc != 0 or not text.strip():
        return None
    vals = {}
    for ln in text.splitlines():
        parts = ln.strip().split(None, 1)
        if len(parts) == 2:
            vals[parts[0].lower()] = parts[1].strip().lower()
    port_s = vals.get("port", "")
    return {
        "port": int(port_s) if port_s.isdigit() else None,
        "password": vals.get("passwordauthentication") == "yes"
        or vals.get("kbdinteractiveauthentication") == "yes",
        "root": _sec_clean_text(vals.get("permitrootlogin", ""), 32),
    }


def _sec_ssh_status(deadline, password_only):
    ssh = _sec_sshd_t(deadline)
    if ssh is None:
        return None
    ssh["password_only"] = list(password_only or [])
    return ssh


def _sec_firewall(deadline):
    any_ran = False
    if _sec_fw_state():
        return "opsdesk"
    ufw = _sec_which("ufw")
    if ufw:
        rc, out, _err = _sec_cmd([ufw, "status"], deadline, cap=3.0)
        if rc == 0:
            any_ran = True
            if "Status: active" in out:
                return "ufw"
    fwd = _sec_which("firewall-cmd")
    if fwd:
        rc, out, _err = _sec_cmd([fwd, "--state"], deadline, cap=3.0)
        if rc is not None:
            any_ran = True
            if rc == 0 and "running" in out.lower():
                return "firewalld"
    for name in ("iptables", "iptables-legacy"):
        ipt = _sec_which(name)
        if not ipt:
            continue
        rc, out, _err = _sec_cmd([ipt, "-S", "INPUT"], deadline, cap=3.0)
        if rc != 0:
            continue
        any_ran = True
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        if lines and lines[0] in ("-P INPUT DROP", "-P INPUT REJECT"):
            return "rules"
        if lines and re.match(r"^-A INPUT -j (DROP|REJECT)(\s|$)", lines[-1]):
            return "rules"
    nft = _sec_which("nft")
    if nft:
        rc, out, _err = _sec_cmd([nft, "list", "chain", "inet", "filter", "input"], deadline, cap=3.0)
        if rc is not None:
            any_ran = True
            if rc == 0 and re.search(r"\bpolicy\s+drop\b", out, re.I):
                return "rules"
    return "none" if any_ran else "unknown"


def _sec_rpcbind(deadline, ports):
    active = None
    if ports is not None:
        active = any(int(p.get("port") or 0) == 111 for p in ports)
    if active is None:
        sc = _sec_which("systemctl")
        if sc:
            rc, out, _err = _sec_cmd([sc, "is-active", "rpcbind.service"], deadline, cap=2.0)
            if rc is not None:
                active = out.strip().splitlines()[0] == "active" if out.strip() else False
    try:
        with open(SEC_MOUNTS, errors="replace") as f:
            for ln in f:
                p = ln.split()
                if len(p) >= 3 and p[2].startswith("nfs"):
                    return {"active": active, "needed": True}
    except FileNotFoundError:
        unread = False  # no mount table at all: nothing is mounted over NFS
    except OSError:
        unread = True  # there but unreadable: "not needed" below would be a guess
    else:
        unread = False
    try:
        with open(SEC_FSTAB, errors="replace") as f:
            for ln in f:
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                p = s.split()
                if len(p) >= 3 and p[2] in ("nfs", "nfs4"):
                    return {"active": active, "needed": True}
    except OSError:
        pass  # no fstab is normal (containers); /proc/mounts above is what counts
    sc = _sec_which("systemctl")
    if sc:
        for unit in ("nfs-server.service", "nfs-kernel-server.service"):
            rc, out, _err = _sec_cmd([sc, "is-active", unit], deadline, cap=2.0)
            if rc is not None and out.strip().splitlines()[:1] == ["active"]:
                return {"active": active, "needed": True}
    rpcinfo = _sec_which("rpcinfo")
    if not rpcinfo:
        return {"active": active, "needed": "unknown"}
    rc, out, _err = _sec_cmd([rpcinfo, "-p"], deadline, cap=4.0)
    if rc != 0:
        return {"active": active, "needed": "unknown"}
    programs = []
    for ln in out.splitlines():
        p = ln.split()
        if len(p) >= 2 and p[0].isdigit():
            programs.append(int(p[0]))
    needed = bool(programs and any(n != 100000 for n in programs))
    if not needed and unread:
        return {"active": active, "needed": "unknown"}  # NFS mounts could not be listed
    return {"active": active, "needed": needed}


def _sec_auto_updates():
    """True/False when apt auto-updates can be read here, None when this host is not apt-managed."""
    try:
        distro, _kv = _patch_distro()
    except Exception:  # noqa: BLE001
        return None
    if PATCH_IN_CONTAINER or distro not in ("debian", "ubuntu"):
        return None
    try:
        files = _patch_detect_payload().get("files") or {}
        parsed = patch_parse_handmade(files)
    except Exception:  # noqa: BLE001
        return None
    own = _patch_read_text(PATCH_APT_CONF)
    if own is None:
        mode = (parsed.get("policy") or {}).get("os_updates")
        if mode is None or mode == "off":
            return False
    else:  # OpsDesk's own policy has the last word; without origins it says off
        said = _patch_apt_assignments(own)
        hand = _patch_apt_assignments(files.get(HANDMADE_20AUTO) or "")
        key = "APT::Periodic::Unattended-Upgrade"
        periodic = (said.get(key) or hand.get(key) or ["0"])[-1]
        if not said.get("Unattended-Upgrade::Origins-Pattern") or periodic == "0":
            return False
    return bool(os.path.exists(UNATTENDED_UPGRADE) or _sec_which("unattended-upgrade"))


def _sec_fail2ban(deadline):
    client = _sec_which("fail2ban-client")
    sc = _sec_which("systemctl")
    active = None
    if sc:
        rc, out, _err = _sec_cmd([sc, "is-active", "fail2ban"], deadline, cap=2.0)
        if rc is not None:
            state = out.strip().splitlines()[0] if out.strip() else ""
            if state:
                active = state == "active"
            elif rc != 0:
                active = False
    if active is None and client:
        rc, out, _err = _sec_cmd([client, "ping"], deadline, cap=2.0)
        if rc is not None:
            active = rc == 0
            if rc == 0 and "pong" not in out.lower():
                active = True
    if active is None:
        return {"active": None, "jails": [], "banned": None}
    if not active:
        return {"active": False, "jails": [], "banned": 0}
    if not client:
        return {"active": True, "jails": [], "banned": None}
    rc, out, _err = _sec_cmd([client, "status"], deadline, cap=3.0)
    jails = []
    if rc == 0:
        for ln in out.splitlines():
            if "Jail list:" in ln:
                tail = ln.split("Jail list:", 1)[1]
                jails = [
                    _sec_clean_text(j, 60)
                    for j in tail.split(",")
                    if j.strip() and re.fullmatch(r"[A-Za-z0-9_.-]{1,60}", j.strip())
                ]
    banned, known = 0, True
    for jail in jails[:20]:
        rc2, out2, _err2 = _sec_cmd([client, "status", jail], deadline, cap=2.0)
        if rc2 != 0:
            known = False
            continue
        m = re.search(r"Currently banned:\s*(\d+)", out2)
        if m:
            banned += int(m.group(1))
        else:
            known = False
    return {"active": True, "jails": jails[:20], "banned": banned if known else None}


def _sec_docker_info(deadline):
    out = {"api_open": None, "risky": [], "running": [], "available": False}
    docker = _sec_which("docker")
    if not docker:
        return out
    rc, text, _err = _sec_cmd([docker, "ps", "--format", "{{.Names}}\t{{.Image}}"], deadline, cap=5.0)
    if rc != 0:
        return out
    out["available"] = True
    rows = []
    for raw_ln in text.splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith("CONTAINER ID"):
            continue
        name, image = "", ""
        if ln.startswith("{"):
            try:
                obj = json.loads(ln)
            except ValueError:
                obj = None
            if isinstance(obj, dict):
                name = str(obj.get("Names") or obj.get("Name") or obj.get("name") or "")
                image = str(obj.get("Image") or obj.get("image") or "")
        elif "\t" in ln:
            name, image = ln.split("\t", 1)
        else:
            parts = ln.split()
            if len(parts) >= 2:
                name, image = parts[0], parts[1]
        name, image = _sec_clean_text(name, 80), _sec_clean_text(image, 160)
        if name:
            rows.append((name, image))
    rows = rows[:80]
    out["running"] = [{"name": n, "image": img} for n, img in rows]
    if rows:
        rc, text2, _err2 = _sec_cmd([docker, "inspect", *[n for n, _ in rows]], deadline, cap=5.0)
        if rc == 0:
            try:
                items = json.loads(text2)
            except ValueError:
                items = []
            if isinstance(items, dict):
                items = [items]
            if isinstance(items, list):
                for it in items:
                    if not isinstance(it, dict):
                        continue
                    name = _sec_clean_text(str(it.get("Name") or "").lstrip("/"), 80)
                    hc = it.get("HostConfig") if isinstance(it.get("HostConfig"), dict) else {}
                    privileged = bool(hc.get("Privileged"))
                    socket = False
                    for mount in it.get("Mounts") or []:
                        if not isinstance(mount, dict):
                            continue
                        src = str(mount.get("Source") or "")
                        dst = str(mount.get("Destination") or "")
                        if "docker.sock" in src or "docker.sock" in dst:
                            socket = True
                    for bind in hc.get("Binds") or []:
                        if "docker.sock" in str(bind):
                            socket = True
                    if name and (privileged or socket):
                        out["risky"].append(name)
    out["risky"] = sorted(dict.fromkeys(out["risky"]))[:50]
    return out


def _sec_crowdsec_prefix(deadline, docker_info=None):
    """(argv prefix ending at cscli, mode) or (None, '') when CrowdSec is absent."""
    cscli = _sec_which("cscli")
    if cscli:
        return [cscli], "native"
    if docker_info is None:
        docker_info = _sec_docker_info(deadline)
    docker = _sec_which("docker")
    if not docker:
        return None, ""
    for c in docker_info.get("running") or []:
        image = str(c.get("image") or "")
        repo = image.split("@", 1)[0]
        if ":" in repo:
            repo = repo.rsplit(":", 1)[0]
        if re.search(r"(^|/)crowdsec$", repo):
            return [docker, "exec", c["name"], "cscli"], "container:" + c["name"]
    return None, ""


def _sec_dict(value):
    return value if isinstance(value, dict) else {}


def _sec_count(value):
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0


def _sec_metrics_facts(data, now):
    """Watched logs, blocklist size and dropped packets from `cscli metrics -o json`:
    acquisition {source: {reads, parsed}}, decisions {reason: {origin: {action: n}}} and
    bouncers {name: {origin: {dropped: {packet: n}}}}. An absent section stays None."""
    out = {"watching": [], "community": None, "dropped_packets": None}
    data = _sec_dict(data)
    if isinstance(data.get("decisions"), dict):
        out["community"] = 0
        for origins in data["decisions"].values():
            for origin, actions in _sec_dict(origins).items():
                if origin == "CAPI" or str(origin).startswith("lists"):
                    out["community"] += sum(_sec_count(n) for n in _sec_dict(actions).values())
    if _sec_dict(data.get("bouncers")):
        out["dropped_packets"] = 0
        for origins in data["bouncers"].values():
            for row in _sec_dict(origins).values():
                dropped = _sec_dict(_sec_dict(row).get("dropped"))
                out["dropped_packets"] += _sec_count(dropped.get("packet") or dropped.get("packets"))
    for key, row in _sec_dict(data.get("acquisition")).items():
        kind, _, source = str(key).partition(":")
        if not kind or not source or not isinstance(row, dict):
            continue
        last, problem = 0, False
        if kind == "file" and source.startswith("/"):
            try:
                last = int(os.stat(source).st_mtime)
                problem = now - last > 7 * 86400
            except OSError:
                problem = True
        elif kind == "journalctl":
            source = source.removeprefix("journalctl-") if hasattr(source, "removeprefix") else source
        out["watching"].append(
            {
                "source": _sec_clean_text(source, 160),
                "lines_read": _sec_count(row.get("reads")),
                "last_written": last,
                "problem": problem,
            }
        )
    out["watching"] = out["watching"][:20]
    return out


def _sec_crowdsec_bouncers(prefix, deadline, now):
    rc, text, _err = _sec_cmd([*prefix, "bouncers", "list", "-o", "json"], deadline, cap=5.0)
    if rc != 0:
        return None
    try:
        data = json.loads(text or "[]")
    except ValueError:
        return None
    rows = data if isinstance(data, list) else data.get("bouncers") if isinstance(data, dict) else []
    out = []
    if isinstance(rows, list):
        for d in rows[:20]:
            if not isinstance(d, dict):
                continue
            name = _sec_clean_text(d.get("name") or d.get("bouncer") or "", 80)
            last = _sec_epoch(d.get("last_pull") or d.get("last_pull_at") or d.get("last_activity") or "")
            if d.get("revoked"):
                continue
            kind = _sec_clean_text("%s %s" % (d.get("type") or "", name), 160).lower()
            out.append({"name": name, "last_pull": last or 0, "kind": kind})
    return out


def _sec_bouncer_running(name, deadline):
    sc = _sec_which("systemctl")
    if not sc:
        return None
    units = []
    if name:
        units.append(name if "." in name else name + ".service")
    units += [
        "crowdsec-firewall-bouncer.service",
        "cs-firewall-bouncer.service",
    ]
    seen = set()
    for unit in units:
        if unit in seen:
            continue
        seen.add(unit)
        rc, out, _err = _sec_cmd([sc, "is-active", unit], deadline, cap=1.5)
        if rc is None:
            return None
        if out.strip().splitlines()[:1] == ["active"]:
            return True
    return False


def _sec_blocker(bouncers, deadline, now):
    """What applies CrowdSec's decisions: the firewall bouncer, else whichever other one
    (a web server's, say) is registered; that one counts as running while it asks for news."""
    if not bouncers:
        return {"name": "", "running": False, "last_pull": 0, "stale": False}
    pick = next((b for b in bouncers if "firewall" in b["kind"]), None)
    other = pick is None
    pick = pick or max(bouncers, key=lambda b: b["last_pull"])
    last = int(pick["last_pull"] or 0)
    stale = not last or now - last > 300
    running = (not stale) if other else _sec_bouncer_running(pick["name"], deadline)
    return {"name": pick["name"], "running": running, "last_pull": last, "stale": stale}


def _sec_crowdsec_running(prefix, deadline):
    sc = _sec_which("systemctl")
    if sc:
        for unit in ("crowdsec.service", "crowdsec"):
            rc, out, _err = _sec_cmd([sc, "is-active", unit], deadline, cap=2.0)
            if rc is None:
                return None
            state = out.strip().splitlines()[0] if out.strip() else ""
            if state == "active":
                return True
            if state in ("inactive", "failed", "deactivating", "activating"):
                return False
        return False
    rc, out, _err = _sec_cmd([*prefix, "lapi", "status"], deadline, cap=3.0)
    if rc is None:
        return None
    return rc == 0


def _sec_bans_from(data, now):
    """The active bans in `cscli decisions list -o json`: a list of alerts, each with its
    decisions; `duration` is the time left. Bare decisions are taken as well."""
    out, seen = [], set()
    for a in (data if isinstance(data, list) else [])[:1000]:
        if not isinstance(a, dict):
            continue
        src = _sec_dict(a.get("source"))
        rows = a.get("decisions") if isinstance(a.get("decisions"), list) else [a]
        for d in rows:
            if not isinstance(d, dict) or str(d.get("type") or "ban").lower() != "ban" or d.get("simulated"):
                continue
            left = _sec_duration(d.get("duration"))
            if not d.get("value") or str(d.get("duration") or "").startswith("-"):
                continue
            row = {
                "ip": _sec_clean_text(d["value"], 64),
                "scope": _sec_clean_text(d.get("scope") or "Ip", 32),
                "reason": _sec_clean_text(d.get("scenario") or a.get("scenario"), 120),
                "origin": _sec_clean_text(d.get("origin"), 60),
                "until": now + left if left else 0,
                "country": _sec_clean_text(src.get("cn"), 64),
                "network": _sec_clean_text(src.get("as_name"), 120),
            }
            key = (row["ip"], row["reason"], row["origin"])
            if key not in seen:
                seen.add(key)
                out.append(row)
    return out[:200]


def _sec_alert_targets(ev):
    candidate = ""
    if not isinstance(ev, dict):
        return ""
    meta = ev.get("meta")
    keys = ("http_path", "http_uri", "uri", "path", "request_uri", "url", "http_request")
    if isinstance(meta, dict):
        for k in keys:
            if k in meta:
                candidate = meta.get(k)
                break
    elif isinstance(meta, list):
        for m in meta:
            if isinstance(m, dict) and str(m.get("key") or "").lower() in keys:
                candidate = m.get("value") or ""
                break
    if not candidate:
        for k in keys:
            if ev.get(k):
                candidate = ev.get(k)
                break
    return _sec_clean_text(candidate, 120)


def _sec_alerts_from(data, now):
    if isinstance(data, dict):
        rows = data.get("alerts") or data.get("items") or data.get("data") or []
    elif isinstance(data, list):
        rows = data
    else:
        rows = []
    out = []
    if not isinstance(rows, list):
        return out
    for a in rows[:100]:
        if not isinstance(a, dict):
            continue
        src = a.get("source") if isinstance(a.get("source"), dict) else {}
        ip = src.get("ip") or src.get("value") or a.get("ip") or a.get("ip_text") or ""
        reason = a.get("scenario") or a.get("reason") or a.get("scenario_name") or ""
        at = _sec_epoch(
            a.get("created_at") or a.get("start_at") or a.get("stop_at") or a.get("time") or a.get("at") or ""
        )
        evs = a.get("events") if isinstance(a.get("events"), list) else []
        if not at and evs:
            at = _sec_epoch(
                evs[0].get("timestamp") or evs[0].get("time") or evs[0].get("created_at") or ""
                if isinstance(evs[0], dict)
                else ""
            )
        country = src.get("cn") or src.get("country") or a.get("country") or ""
        network = src.get("as_name") or a.get("as_name") or ""
        count = a.get("events_count")
        if count is None:
            count = len(evs)
        try:
            count = int(count)
        except TypeError, ValueError:
            count = 0
        targets = []
        for ev in evs:
            if len(targets) >= 5:
                break
            path = _sec_alert_targets(ev)
            if path and path not in targets:
                targets.append(path[:120])
        aid = a.get("id")
        out.append(
            {
                "id": aid if isinstance(aid, int) and not isinstance(aid, bool) else _sec_clean_text(aid, 40),
                "ip": _sec_clean_text(ip, 64),
                "reason": _sec_clean_text(reason, 120),
                "at": int(at or 0),
                "country": _sec_clean_text(country, 64),
                "network": _sec_clean_text(network, 120),
                "events": count,
                "banned": bool(a.get("decisions")),
                "targets": targets[:5],
            }
        )
    return out


def _sec_ban_days(data, now):
    """How many addresses were banned here in the last 24 hours and in the 24 before, and where the
    recent ones are based. The community's shared list is not in it."""
    day, before = {}, set()
    for a in data if isinstance(data, list) else []:
        if not isinstance(a, dict) or not a.get("decisions"):
            continue
        src = _sec_dict(a.get("source"))
        ip, age = (
            _sec_clean_text(src.get("ip") or src.get("value"), 64),
            now - _sec_epoch(a.get("created_at")),
        )
        if not ip or age < -3600:  # an hour of clock difference is fine
            continue
        if age < 86400:
            day[ip] = _sec_clean_text(src.get("cn"), 2)
        elif age < 2 * 86400:
            before.add(ip)
    countries = {}
    for cn in day.values():
        countries[cn] = countries.get(cn, 0) + 1
    rows = sorted(countries.items(), key=lambda kv: (-kv[1], kv[0]))
    return {
        "day": len(day),
        "before": len(before),
        "countries": [{"country": k, "count": v} for k, v in rows],
    }


def _sec_totals(alerts):
    days, reasons = {}, {}
    for a in alerts:
        ts = int(a.get("at") or 0)
        day = time.strftime("%Y-%m-%d", time.gmtime(ts)) if ts else "unknown"
        days[day] = days.get(day, 0) + 1
        r = str(a.get("reason") or "unknown")
        reasons[r] = reasons.get(r, 0) + 1
    return {
        "days": [{"day": k, "count": v} for k, v in sorted(days.items())],
        "reasons": [
            {"reason": k, "count": v} for k, v in sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))[:20]
        ],
    }


def _sec_crowdsec_collect(deadline, full=False, docker_info=None, prefix=None, mode=""):
    if not prefix:
        prefix, mode = _sec_crowdsec_prefix(deadline, docker_info)
    if not prefix:
        return None
    now = int(time.time())
    version = ""
    rc, text, _err = _sec_cmd([*prefix, "version"], deadline, cap=4.0)
    if rc == 0:
        for ln in text.splitlines():
            if "sha" in ln.lower() or "git" in ln.lower():
                continue
            m = re.search(r"(?:version:\s*|v)([A-Za-z0-9._+-]+)", ln, re.I)
            if m:
                version = _sec_clean_text(m.group(1), 40)
                break
        if not version:
            first = text.splitlines()[0] if text.splitlines() else ""
            version = _sec_clean_text(first, 40)
    running = True if mode.startswith("container:") else _sec_crowdsec_running(prefix, deadline)
    metrics = None
    rc, out, _err = _sec_cmd([*prefix, "metrics", "-o", "json"], deadline, cap=6.0)
    if rc == 0:
        try:
            metrics = json.loads(out or "{}")
        except ValueError:
            metrics = None
    mf = _sec_metrics_facts(metrics, now) if isinstance(metrics, dict) else _sec_metrics_facts({}, now)
    bouncers = _sec_crowdsec_bouncers(prefix, deadline, now)
    blocker = _sec_blocker(bouncers, deadline, now)
    rc, out, _err = _sec_cmd([*prefix, "decisions", "list", "-o", "json"], deadline, cap=6.0)
    own_bans, bans = None, []
    if rc == 0:
        try:
            bans = _sec_bans_from(json.loads(out or "[]"), now)
            own_bans = len(bans)
        except ValueError:
            own_bans = None
    summary = {
        "version": version,
        "running": running,
        "blocker": blocker,
        "own_bans": own_bans,
        "community": mf.get("community"),
        "dropped_packets": mf.get("dropped_packets"),
        "watching": mf.get("watching") or [],
    }
    if not full:
        return summary
    alerts = []
    rc, out, _err = _sec_cmd([*prefix, "alerts", "list", "-o", "json", "-l", "100"], deadline, cap=6.0)
    if rc == 0:
        try:
            alerts = _sec_alerts_from(json.loads(out or "[]"), now)
        except ValueError:
            alerts = []
    ban_days = None
    argv = [*prefix, "alerts", "list", "--since", "48h", "-l", "0", "-o", "json"]
    rc, out, _err = _sec_cmd(argv, deadline, cap=10.0)
    if rc == 0:
        with contextlib.suppress(ValueError):
            ban_days = _sec_ban_days(json.loads(out or "[]"), now)
    return {
        **summary,
        "ban_days": ban_days,
        "present": True,
        "bans": bans,
        "alerts": alerts,
        "totals": _sec_totals(alerts),
        "checked_at": now,
    }


def _sec_public_address(deadline):
    ipb = _sec_which("ip")
    if not ipb:
        return None
    rc, text, _err = _sec_cmd([ipb, "-o", "addr", "show"], deadline, cap=3.0)
    if rc != 0:
        return None
    addrs = re.findall(r"\binet6?\s+([0-9A-Fa-f:.]+)/\d+", text)
    if not addrs:
        return False
    nets = [ipaddress.ip_network(s) for s in SEC_PRIVATE_NETS]
    for raw in addrs:
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if addr.is_loopback or addr.is_link_local:
            continue
        if any(n.version == addr.version and addr in n for n in nets):
            continue
        return True
    return False


ACCESS_SYSTEMD_UNIT_DIRS = (
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
)
ACCESS_GROUP_FILE = "/etc/group"
ACCESS_SUDOERS = "/etc/sudoers"
ACCESS_SUDOERS_DIR = "/etc/sudoers.d"
ACCESS_CRON_FILES = ("/etc/crontab", "/etc/anacrontab")
ACCESS_CRON_DIRS = (
    "/etc/cron.d",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
)
ACCESS_CRON_SPOOL_DIRS = ("/var/spool/cron/crontabs", "/var/spool/cron")
ACCESS_AT_DIRS = ("/var/spool/cron/atjobs", "/var/spool/at")
ACCESS_PROFILE_DIR = "/etc/profile.d"
ACCESS_LD_SO_PRELOAD = "/etc/ld.so.preload"
ACCESS_UDEV_DIR = "/etc/udev/rules.d"
ACCESS_PAM_DIR = "/etc/pam.d"
ACCESS_APT_DIR = "/etc/apt"
ACCESS_RESOLV = "/etc/resolv.conf"
ACCESS_HOSTS = "/etc/hosts"
ACCESS_SYS_NET = "/sys/class/net"
ACCESS_VIRTIO_PORTS = "/dev/virtio-ports"
ACCESS_CPU_CMD = "/proc/cmdline"
ACCESS_GRUB_FILES = ("/boot/grub/grub.cfg", "/boot/grub2/grub.cfg")
ACCESS_GRUB_DEFAULT = "/etc/default/grub"
ACCESS_PROC_MODULES = "/proc/modules"
ACCESS_KERNEL_TAINT = "/proc/sys/kernel/tainted"
ACCESS_DPKG_INFO = "/var/lib/dpkg/info"
ACCESS_MAX_ITEMS = 250  # in one group
ACCESS_VERIFY_PKGS = (
    "openssh-server",
    "sudo",
    "login",
    "passwd",
    "libpam0g",
    "libpam-modules",
    "libpam-runtime",
    "systemd",
)
ACCESS_USUAL_PROGRAMS = frozenset(
    {
        "ssh",
        "sshd",
        "wg",
        "wg-quick",
        "systemd-resolved",
        "systemd-networkd",
        "chronyd",
        "ntpd",
        "dhclient",
        "dhcpcd",
        "unattended-upgrade",
        "apt",
        "apt-get",
        "packagekitd",
        "snapd",
        "cupsd",
    }
)
ACCESS_PROVIDER_TOOLS = (
    (
        "qemu-guest-agent",
        "QEMU guest agent",
        ("qemu-guest-agent.service",),
        ("/usr/sbin/qemu-ga", "/usr/bin/qemu-ga", "/usr/libexec/qemu-ga"),
    ),
    (
        "open-vm-tools",
        "VMware tools",
        ("open-vm-tools.service", "vmtoolsd.service"),
        ("/usr/bin/vmtoolsd", "/usr/sbin/vmtoolsd", "/etc/vmware-tools"),
    ),
    (
        "hyperv-daemons",
        "Hyper-V guest daemons",
        (
            "hv-kvp-daemon.service",
            "hv_kvp_daemon.service",
            "hv-vss-daemon.service",
            "hv_vss_daemon.service",
            "hv-fcopy-daemon.service",
            "hv_fcopy_daemon.service",
        ),
        (
            "/usr/sbin/hv_kvp_daemon",
            "/usr/bin/hv_kvp_daemon",
            "/usr/sbin/hv_vss_daemon",
            "/usr/bin/hv_vss_daemon",
            "/usr/sbin/hv_fcopy_daemon",
            "/usr/bin/hv_fcopy_daemon",
        ),
    ),
    (
        "waagent",
        "Windows Azure Linux agent",
        ("walinuxagent.service", "waagent.service"),
        ("/usr/sbin/waagent", "/usr/bin/waagent", "/var/lib/waagent"),
    ),
    (
        "google-guest-agent",
        "Google guest agent",
        ("google-guest-agent.service", "google-startup-scripts.service"),
        ("/usr/bin/google_guest_agent",),
    ),
    (
        "google-osconfig-agent",
        "Google OS config agent",
        ("google-osconfig-agent.service",),
        ("/usr/bin/google_osconfig_agent",),
    ),
    (
        "amazon-ssm-agent",
        "Amazon SSM agent",
        ("amazon-ssm-agent.service",),
        ("/usr/bin/amazon-ssm-agent", "/snap/amazon-ssm-agent/current/amazon-ssm-agent"),
    ),
    (
        "oracle-cloud-agent",
        "Oracle Cloud agent",
        ("oracle-cloud-agent.service", "oracle-cloud-agent-updater.service"),
        ("/usr/bin/oracle-cloud-agent", "/var/lib/oracle-cloud-agent"),
    ),
)


def _access_clean(value, limit=160):
    return _sec_clean_text(value, limit)


def _access_item(group, ident, label, detail, risk, volatile=False):
    item = {
        "group": _access_clean(group, 24),
        "id": _access_clean(ident, 220),
        "label": _access_clean(label, 160),
        "detail": _access_clean(detail, 320),
        "risk": risk if risk in ("provider", "check", "info") else "info",
    }
    if volatile:
        item["volatile"] = True
    return item


def _access_read_lines(path):
    try:
        with open(path, errors="replace") as f:
            return f.read(1 << 20).splitlines()
    except OSError as e:
        if e.errno in (2, 20):  # missing, or not a directory/file
            return []
        raise


def _access_listdir(path):
    try:
        return sorted(os.listdir(path))
    except OSError as e:
        if e.errno in (2, 20):
            return []
        raise


def _access_hash(text, n=12):
    return hashlib.sha256(str(text).encode("utf-8", "replace")).hexdigest()[:n]


def _access_key_fingerprints(b64):
    import base64

    raw = str(b64 or "").strip()
    if not raw:
        return "", ""
    try:
        pad = "=" * ((4 - len(raw) % 4) % 4)
        blob = base64.b64decode(raw + pad, validate=False)
    except Exception:  # noqa: BLE001 - a broken public key line is simply skipped
        return "", ""
    if not blob:
        return "", ""
    digest = hashlib.sha256(blob).digest()
    fp = "SHA256:" + base64.b64encode(digest).rstrip(b"=").decode("ascii")
    return fp, digest.hex()[:16]


def _access_split_ssh_line(line):
    tokens, cur, quote, esc = [], [], False, False
    for ch in str(line).strip():
        if esc:
            cur.append(ch)
            esc = False
            continue
        if ch == "\\" and quote:
            esc = True
            cur.append(ch)
            continue
        if ch == '"':
            quote = not quote
            cur.append(ch)
            continue
        if ch.isspace() and not quote:
            if cur:
                tokens.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        tokens.append("".join(cur))
    return tokens


_ACCESS_KEY_TYPE = re.compile(r"^(ssh-|ecdsa-sha2-|sk-(ssh-|ecdsa-))")


def _access_parse_key_line(line):
    tokens = _access_split_ssh_line(line)
    idx = next((i for i, t in enumerate(tokens) if _ACCESS_KEY_TYPE.match(t)), None)
    if idx is None or idx + 1 >= len(tokens):
        return None
    fp, hexid = _access_key_fingerprints(tokens[idx + 1])
    if not fp:
        return None
    return {
        "type": tokens[idx],
        "fingerprint": fp,
        "fingerprint_hex": hexid,
        "comment": " ".join(tokens[idx + 2 :]),
        "options": " ".join(tokens[:idx]),
    }


def _access_key_detail(key):
    parts = ["type %s" % key["type"], "fingerprint %s" % key["fingerprint"]]
    parts.append("comment %s" % (key["comment"] or "(none)"))
    if key["options"]:
        parts.append("options %s" % key["options"])
    return "; ".join(parts)


def _access_find_unit(unit):
    for d in ACCESS_SYSTEMD_UNIT_DIRS:
        path = os.path.join(d, unit)
        if os.path.lexists(path):
            return path
    return ""


def _access_unit_active(unit, deadline):
    sc = _sec_which("systemctl")
    if not sc:
        return None
    rc, out, _err = _sec_cmd([sc, "is-active", unit], deadline, cap=1.5)
    if rc is None:
        return None
    state = out.strip().splitlines()[0].strip() if out.strip() else ""
    if not state:
        return False
    return state in ("active", "activating", "reloading")


def _access_units_active(units, deadline):
    any_query, active = False, False
    for unit in units:
        got = _access_unit_active(unit, deadline)
        if got is not None:
            any_query = True
        if got:
            active = True
    if active:
        return True
    return False if any_query else None


def _access_units_enabled(units, deadline):
    sc = _sec_which("systemctl")
    if not sc:
        return None
    enabled = []
    for unit in units:
        rc, out, _err = _sec_cmd([sc, "is-enabled", unit], deadline, cap=1.5)
        if rc is None:
            return None
        state = out.strip().splitlines()[0].strip() if out.strip() else ""
        if state.startswith("enabled"):
            enabled.append(unit)
    return enabled


def _access_provider_detail(active, extra=""):
    if active is True:
        text = "Running"
    elif active is False:
        text = "Installed, not running"
    else:
        text = "Installed, state unknown"
    return "%s; %s" % (text, extra) if extra else text


def _access_cloud_datasource():
    for path in ("/run/cloud-init/instance-data.json", "/var/lib/cloud/data/status.json"):
        try:
            with open(path, errors="replace") as f:
                data = json.load(f)
        except OSError, ValueError:
            continue
        if not isinstance(data, dict):
            continue
        candidates = [
            data.get("datasource"),
            (data.get("v1") or {}).get("datasource") if isinstance(data.get("v1"), dict) else "",
            (data.get("ds") or {}).get("meta_data", {}).get("datasource")
            if isinstance(data.get("ds"), dict) and isinstance(data.get("ds", {}).get("meta_data"), dict)
            else "",
        ]
        for value in candidates:
            if value:
                return _access_clean(value, 80)
    for path in ("/var/lib/cloud/instance/datasource", "/etc/cloud/cloud.cfg.d/99-datasource.cfg"):
        lines = _access_read_lines(path)
        for line in lines:
            text = line.strip()
            if text and not text.startswith("#"):
                return _access_clean(text.split()[0], 80)
    return "unknown"


def _access_provider(deadline):
    items, bad = [], False
    cloud_units = (
        "cloud-init.service",
        "cloud-init-local.service",
        "cloud-config.service",
        "cloud-final.service",
    )
    cloud_present = (
        any(_access_find_unit(u) for u in cloud_units)
        or os.path.isdir("/etc/cloud")
        or bool(_sec_which("cloud-init"))
        or os.path.lexists("/usr/bin/cloud-init")
    )
    if cloud_present:
        active = _access_units_active(cloud_units, deadline)
        enabled = _access_units_enabled(cloud_units, deadline)
        if enabled is None:
            enabled_text = "enabled: unknown"
        elif enabled:
            enabled_text = "enabled: yes (%s)" % ", ".join(enabled[:4])
        else:
            enabled_text = "enabled: no"
        extra = "%s; datasource: %s" % (enabled_text, _access_cloud_datasource())
        items.append(
            _access_item(
                "provider",
                "provider:cloud-init",
                "cloud-init",
                _access_provider_detail(active, extra),
                "provider",
            )
        )
    for tool_id, label, units, paths in ACCESS_PROVIDER_TOOLS:
        present = any(_access_find_unit(u) for u in units)
        if not present:
            present = any(os.path.lexists(p) or bool(_sec_which(os.path.basename(p))) for p in paths)
        if not present:
            continue
        active = _access_units_active(units, deadline) if units else None
        items.append(
            _access_item(
                "provider",
                "provider:%s" % tool_id,
                label,
                _access_provider_detail(active, "units: %s" % ", ".join(units) if units else ""),
                "provider",
            )
        )
    qemu_agent = any(it.get("id") == "provider:qemu-guest-agent" for it in items)
    try:
        if os.path.isdir(ACCESS_VIRTIO_PORTS):
            for name in _access_listdir(ACCESS_VIRTIO_PORTS):
                if not name or name.startswith("."):
                    continue
                if qemu_agent and name.lower().startswith("org.qemu.guest_agent"):
                    continue
                items.append(
                    _access_item(
                        "provider",
                        "provider:virtio:%s" % name,
                        "Virtio serial port %s" % name,
                        "Running; host channel %s" % os.path.join(ACCESS_VIRTIO_PORTS, name),
                        "provider",
                    )
                )
    except OSError:
        bad = True
    return items, bad


def _access_console(deadline):
    items, bad = [], False
    try:
        cmdline = ""
        with open(ACCESS_CPU_CMD, errors="replace") as f:
            cmdline = f.read(4096)
    except OSError:
        raise
    for part in cmdline.split():
        opening = (
            part.startswith("init=")
            or part == "single"
            or part.startswith("systemd.debug-shell")
            or part.startswith("console=ttyS")
            or part.startswith("console=/dev/ttyS")
        )
        if not opening:
            continue
        ident = "console:cmdline:%s" % _access_hash(part)
        items.append(
            _access_item(
                "console",
                ident,
                "Boot command line opens a way in",
                part[:120],
                "check",
            )
        )
    debug_unit = "debug-shell.service"
    debug_present = bool(_access_find_unit(debug_unit))
    debug_active = _access_unit_active(debug_unit, deadline)
    debug_enabled = _access_units_enabled([debug_unit], deadline)
    if debug_present or debug_active or debug_enabled:
        state = "active" if debug_active else "not running"
        state += ", enabled" if debug_enabled else ", not enabled"
        items.append(
            _access_item(
                "console",
                "console:debug-shell",
                "Debug shell service",
                "%s; %s" % (debug_unit, state),
                "check",
            )
        )
    try:
        gettys = set()
        for d in (
            "/etc/systemd/system/getty.target.wants",
            "/etc/systemd/system/serial-getty.target.wants",
            "/etc/systemd/system",
        ):
            for name in _access_listdir(d):
                if re.match(r"^serial-getty@[^./]+\.service$", name):
                    gettys.add(name)
        sc = _sec_which("systemctl")
        if sc:
            rc, out, _err = _sec_cmd(
                [sc, "list-unit-files", "serial-getty@*", "--no-legend", "--no-pager"],
                deadline,
                cap=2.0,
            )
            if rc == 0:
                for line in out.splitlines():
                    parts = line.split()
                    if (
                        len(parts) >= 2
                        and re.match(r"^serial-getty@[^./]+\.service$", parts[0])
                        and (parts[1].startswith("enabled") or parts[1] in ("static", "generated"))
                    ):
                        gettys.add(parts[0])
        for unit in sorted(gettys):
            tty = unit.split("@", 1)[1].rsplit(".service", 1)[0]
            items.append(
                _access_item(
                    "console",
                    "console:serial-getty:%s" % tty,
                    "Serial console login on %s" % tty,
                    "serial-getty@%s.service" % tty,
                    "check",
                )
            )
    except OSError:
        bad = True
    autologin_files = []
    for d in ("/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"):
        for name in _access_listdir(d):
            if re.match(r"^(getty|serial-getty)@.*\.service$", name):
                autologin_files.append(os.path.join(d, name))
            elif re.match(r"^(getty|serial-getty)@.*\.service\.d$", name):
                base = os.path.join(d, name)
                for conf in _access_listdir(base):
                    if conf.endswith(".conf"):
                        autologin_files.append(os.path.join(base, conf))
            elif name in ("getty@.service", "serial-getty@.service") or name in (
                "getty@.service.d",
                "serial-getty@.service.d",
            ):
                if name.endswith(".d"):
                    base = os.path.join(d, name)
                    for conf in _access_listdir(base):
                        if conf.endswith(".conf"):
                            autologin_files.append(os.path.join(base, conf))
                else:
                    autologin_files.append(os.path.join(d, name))
    for path in sorted(set(autologin_files)):
        try:
            lines = _access_read_lines(path)
        except OSError:
            bad = True
            continue
        unit = os.path.basename(path).split(".d", 1)[0]
        for line in lines:
            text = line.strip()
            if not text.startswith("ExecStart="):
                continue
            exec_line = text.split("=", 1)[1].strip()
            if "--autologin" not in exec_line and not re.search(r"(?:^|\s)-a(?:\s|$)", exec_line):
                continue
            toks = exec_line.split()
            prog = toks[0].lstrip("-") if toks else ""
            user = ""
            for i, tok in enumerate(toks):
                if tok.startswith("--autologin="):
                    user = tok.split("=", 1)[1]
                elif tok in ("--autologin", "-a") and i + 1 < len(toks):
                    user = toks[i + 1]
            items.append(
                _access_item(
                    "console",
                    "console:autologin:%s:%s" % (unit, _access_hash(path + exec_line)),
                    "Automatic sign-in on %s" % unit,
                    "ExecStart runs %s for user %s; file %s" % (prog, user or "unknown", path),
                    "check",
                )
            )
    grub_present = any(os.path.exists(p) for p in ACCESS_GRUB_FILES) or os.path.exists(ACCESS_GRUB_DEFAULT)
    if grub_present:
        has_password = False
        readable = False
        grub_files = list(ACCESS_GRUB_FILES)
        for name in _access_listdir("/etc/grub.d"):
            if re.match(r"^[0-9][0-9]_", name):
                grub_files.append(os.path.join("/etc/grub.d", name))
        for path in grub_files:
            try:
                lines = _access_read_lines(path)
                readable = readable or bool(lines) or os.path.exists(path)
            except OSError:
                bad = True
                continue
            for line in lines:
                text = line.strip().lower()
                if text.startswith("#"):
                    continue
                if "password_pbkdf2" in text or re.match(r"^(set\s+)?password\s", text):
                    has_password = True
                    break
            if has_password:
                break
        if readable and not has_password:
            items.append(
                _access_item(
                    "console",
                    "console:grub-no-password",
                    "Boot menu has no password",
                    "The GRUB boot menu can be changed from the console without a password.",
                    "info",
                )
            )
    return items, bad


def _access_keys(deadline):
    items, bad = [], False
    entries = _sec_passwd_entries()
    if entries is None:
        raise OSError("cannot read the account list")
    for acc in entries:
        name = acc["name"]
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", name or ""):
            continue
        if acc["shell"] in SEC_NON_LOGIN_SHELLS or not acc["home"].startswith("/"):
            continue
        for rel in (".ssh/authorized_keys", ".ssh/authorized_keys2"):
            path = os.path.join(acc["home"], rel)
            if not os.path.exists(path):
                continue
            try:
                lines = _access_read_lines(path)
            except OSError:
                bad = True
                continue
            for line in lines:
                text = line.strip()
                if not text or text.startswith("#"):
                    continue
                key = _access_parse_key_line(text)
                if not key:
                    continue
                items.append(
                    _access_item(
                        "keys",
                        "keys:%s:%s" % (name, key["fingerprint_hex"]),
                        "SSH key for %s" % name,
                        "%s; %s" % (_access_key_detail(key), path),
                        "check",
                    )
                )
    settings = {}
    sshd = _sec_which("sshd")
    if sshd:
        rc, out, _err = _sec_cmd([sshd, "-T"], deadline, cap=3.0)
        if rc == 0 and out.strip():
            for line in out.splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) == 2:
                    settings[parts[0].lower()] = parts[1].strip()
    if not settings:
        paths = [SEC_SSHD_CONFIG]
        paths += [
            os.path.join(SEC_SSH_CONF_DIR, n)
            for n in _access_listdir(SEC_SSH_CONF_DIR)
            if n.endswith(".conf")
        ]
        for path in paths:
            try:
                lines = _access_read_lines(path)
            except OSError:
                bad = True
                continue
            for line in lines:
                text = line.split("#", 1)[0].strip()
                if not text:
                    continue
                parts = text.split(None, 1)
                if len(parts) == 2:
                    settings[parts[0].lower()] = parts[1].strip()
    cmd = settings.get("authorizedkeyscommand", "").strip()
    if cmd and cmd.lower() != "none":
        prog = cmd.split()[0]
        user = settings.get("authorizedkeyscommanduser", "")
        items.append(
            _access_item(
                "keys",
                "keys:authorizedkeyscommand",
                "SSH asks a program which keys are allowed",
                "AuthorizedKeysCommand %s; user %s" % (prog, user or "(not set)"),
                "check",
            )
        )
    akf = settings.get("authorizedkeysfile", "")
    if akf:
        for token in akf.split():
            outside = (token.startswith("/") and "%h" not in token) or ".." in token
            if outside:
                items.append(
                    _access_item(
                        "keys",
                        "keys:authorizedkeysfile:%s" % _access_hash(token),
                        "SSH keys are read from outside the home folder",
                        "AuthorizedKeysFile %s" % token,
                        "check",
                    )
                )
    ca = settings.get("trustedusercakeys", "").strip()
    if ca and ca.lower() != "none":
        ca_path = ca.split()[0]
        ca_lines = []
        try:
            ca_lines = _access_read_lines(ca_path)
        except OSError:
            bad = True
        found = False
        for line in ca_lines:
            text = line.strip()
            if not text or text.startswith("#"):
                continue
            key = _access_parse_key_line(text)
            if key:
                found = True
                items.append(
                    _access_item(
                        "keys",
                        "keys:trustedca:%s" % key["fingerprint_hex"],
                        "Trusted SSH certificate authority",
                        "%s; TrustedUserCAKeys %s" % (_access_key_detail(key), ca_path),
                        "check",
                    )
                )
        if not found:
            items.append(
                _access_item(
                    "keys",
                    "keys:trustedusercakeys",
                    "SSH trusts keys signed by a central authority",
                    "TrustedUserCAKeys %s" % ca_path,
                    "check",
                )
            )
    return items, bad


def _access_accounts(deadline):
    items, bad = [], False
    entries = _sec_passwd_entries()
    if entries is None:
        raise OSError("cannot read the account list")
    uid_by_name = {}
    gid_by_name = {}
    for acc in entries:
        name = acc["name"]
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", name or ""):
            continue
        uid, gid = acc.get("uid", ""), acc.get("gid", "")
        uid_by_name[name] = uid
        gid_by_name[name] = gid
        if acc["shell"] not in SEC_NON_LOGIN_SHELLS:
            items.append(
                _access_item(
                    "accounts",
                    "account:%s" % name,
                    "Account %s can sign in" % name,
                    "home %s; shell %s" % (acc["home"] or "-", acc["shell"] or "-"),
                    "check" if uid == "0" else "info",
                )
            )
        if uid == "0":
            items.append(
                _access_item(
                    "accounts",
                    "uid0:%s" % name,
                    "Administrator account %s (user id 0)" % name,
                    "This account has full administrator rights.",
                    "check",
                )
            )
    try:
        group_lines = _access_read_lines(ACCESS_GROUP_FILE)
    except OSError:
        group_lines = []
        bad = True
    privileged = ("sudo", "wheel", "admin", "docker", "lxd")
    for line in group_lines:
        parts = line.strip().split(":")
        if len(parts) < 4 or parts[0] not in privileged:
            continue
        group, gid, members = parts[0], parts[2], [m for m in parts[3].split(",") if m]
        for name in uid_by_name:
            if gid_by_name.get(name) == gid and name not in members:
                members.append(name)
        for name in sorted(set(members)):
            meaning = (
                "can run commands as the administrator"
                if group in ("sudo", "wheel", "admin")
                else "can control containers and become administrator"
            )
            items.append(
                _access_item(
                    "accounts",
                    "account-group:%s:%s" % (group, name),
                    "Account %s is in the %s group" % (name, group),
                    "Members of %s %s." % (group, meaning),
                    "check",
                )
            )
    sudo_files = [ACCESS_SUDOERS]
    for name in _access_listdir(ACCESS_SUDOERS_DIR):
        if name.endswith("~") or "." in name:
            continue
        sudo_files.append(os.path.join(ACCESS_SUDOERS_DIR, name))
    seen = set()
    for path in sudo_files:
        if not os.path.exists(path):
            continue
        try:
            lines = _access_read_lines(path)
        except OSError:
            bad = True
            continue
        for line in lines:
            text = line.strip()
            if not text or text.startswith("#") or "NOPASSWD" not in text:
                continue
            ident = "sudoers:%s:%s" % (path, _access_hash(text))
            if ident in seen:
                continue
            seen.add(ident)
            items.append(
                _access_item(
                    "accounts",
                    ident,
                    "Password-free administrator command",
                    "%s: %s" % (path, text[:200]),
                    "check",
                )
            )
    return items, bad


def _access_dpkg_owned(paths, deadline, tool="dpkg"):
    """(set of owned paths, ok). One command for every path."""
    paths = [p for p in dict.fromkeys(paths) if p]
    if not paths:
        return set(), True
    dpkg = _sec_which("dpkg")
    if dpkg:
        alias = {p[4:]: p for p in paths if p.startswith(("/usr/lib/", "/usr/bin/", "/usr/sbin/"))}
        rc, out, _err = _sec_cmd([dpkg, "-S", "--", *paths, *alias], deadline, cap=6.0)
        if rc is None:
            return set(), False
        owned = set()
        for line in out.splitlines():
            if ": " not in line:
                continue
            _pkg, rest = line.split(": ", 1)
            for part in rest.split(", "):
                part = part.strip()
                if part.startswith("/"):
                    owned.add(alias.get(part, part))
        return owned, True
    rpm = _sec_which("rpm")
    if rpm:
        rc, out, _err = _sec_cmd([rpm, "-qf", *paths], deadline, cap=6.0)
        if rc is None:
            return set(), False
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        if rc == 0 and len(lines) >= len(paths):
            return set(paths), True
        return set(), True
    return set(), False


def _access_shipped(deadline):
    """{path: md5} of the settings files as their packages ship them ({} when not known)."""
    query = _sec_which("dpkg-query")
    if not query:
        return {}
    rc, out, _err = _sec_cmd([query, "-W", "-f", "${Conffiles}\n"], deadline, cap=4.0)
    rows = [line.split() for line in out.splitlines()] if rc == 0 else []
    return {p[0]: p[1] for p in rows if len(p) >= 2 and p[0].startswith("/")}


def _access_file(path, shipped):
    """(risk, suffix for the id): a file as its package ships it is only information and keeps its id;
    any other is known by its content, so that a change to it is a new item. Snap rewrites its own files at
    every refresh, and a link into /usr belongs to the package it points to."""
    if re.search(r"/(70-)?snap\.[^/]+\.(rules|service|socket|timer)$", path):
        return "info", ""
    if os.path.islink(path) and os.path.realpath(path).startswith("/usr/"):
        return "info", ""
    try:
        with open(path, "rb") as f:
            data = f.read(1 << 20)
    except OSError:
        return "check", ""
    if shipped.get(path) == hashlib.md5(data, usedforsecurity=False).hexdigest():
        return "info", ""
    return "check", ":" + hashlib.sha256(data).hexdigest()[:12]


def _access_services(deadline):
    items, bad = [], False
    sc = _sec_which("systemctl")
    if not sc:
        return [], True
    rc, out, _err = _sec_cmd(
        [sc, "list-unit-files", "--type=service", "--type=socket", "--no-legend", "--no-pager"],
        deadline,
        cap=4.0,
    )
    if rc is None or rc != 0:
        return [], True
    units = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        unit, state = parts[0], parts[1]
        if not unit.endswith((".service", ".socket")):
            continue
        if not (state.startswith("enabled") or state == "linked"):
            continue
        units.append((unit, state))
    paths = []
    unit_paths = {}
    for unit, _state in units:
        path = _access_find_unit(unit)
        unit_paths[unit] = path
        if path and not path.startswith("/etc/systemd/system/"):
            paths.append(path)
    owned, ok = _access_dpkg_owned(paths, deadline)
    if not ok:
        bad = True
    for unit, state in units:
        path = unit_paths.get(unit, "")
        in_etc = bool(path.startswith("/etc/systemd/system/"))
        if not path:
            items.append(
                _access_item(
                    "services",
                    "services:%s" % unit,
                    "Enabled %s" % unit,
                    "Enabled (%s); unit file not found" % state,
                    "check",
                )
            )
            continue
        if in_etc or path not in owned:
            why = "in /etc/systemd/system" if in_etc else "not owned by a package"
            kind = "socket" if unit.endswith(".socket") else "service"
            items.append(
                _access_item(
                    "services",
                    "services:%s%s" % (unit, "" if unit.startswith("opsdesk") else _access_file(path, {})[1]),
                    "Enabled %s %s" % (kind, unit),
                    "Enabled (%s); %s (%s)" % (state, path, why),
                    _access_file(path, {})[0],
                )
            )
    return items, bad


def _access_cron_program(command):
    """The first program a command line really runs: names only, arguments can hold passwords."""
    for step in re.split(r"&&|\|\||[;|{}()]", str(command or "")):
        tokens = [t for t in step.split() if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t)]
        while tokens and tokens[0] in ("exec", "env", "nice", "sudo", "!"):
            tokens.pop(0)
        if tokens and tokens[0] not in ("cd", "test", "[", "command", "true", "umask", "if", "then", "fi"):
            return _access_clean(tokens[0], 140)
    return ""


def _access_cron_file_lines(path, with_user):
    """Like _access_cron_lines but keeps the whole remainder when split() stops early."""
    lines = _access_read_lines(path)
    out = []
    for line in lines:
        text = line.strip()
        if not text or text.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", text):
            continue
        if text.startswith("@"):
            parts = text.split(None, 2 if with_user else 1)
            if len(parts) < (3 if with_user else 2):
                continue
            if with_user:
                schedule, user, cmd = parts[0], parts[1], parts[2]
            else:
                schedule, user, cmd = parts[0], "", parts[1]
        else:
            if with_user:
                m = re.match(r"^\s*(\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(\S+)\s+(.+)$", text)
                if not m:
                    continue
                schedule, user, cmd = m.group(1), m.group(2), m.group(3)
            else:
                m = re.match(r"^\s*(\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(.+)$", text)
                if not m:
                    continue
                schedule, user, cmd = m.group(1), "", m.group(2)
        prog = _access_cron_program(cmd)
        if prog:
            out.append((schedule, user, prog, _access_hash("|".join((schedule, user, cmd)))))
    return out


def _access_jobs(deadline):
    items, bad = [], False
    shipped = _access_shipped(deadline)
    for path in ACCESS_CRON_FILES:
        if not os.path.exists(path):
            continue
        try:
            with_user = path not in ("/etc/anacrontab",)
            if path == "/etc/anacrontab":
                lines = _access_read_lines(path)
                rows = []
                for line in lines:
                    text = line.strip()
                    if not text or text.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", text):
                        continue
                    parts = text.split(None, 3)
                    if len(parts) == 4:
                        prog = _access_cron_program(parts[3])
                        if prog:
                            rows.append((" ".join(parts[:3]), "", prog, _access_hash(text)))
            else:
                rows = _access_cron_file_lines(path, with_user)
        except OSError:
            bad = True
            continue
        for schedule, user, prog, mark in rows:
            items.append(
                _access_item(
                    "jobs",
                    "jobs:cron:%s:%s" % (path, mark),
                    "Scheduled command in %s" % path,
                    "%s%s: %s" % (schedule, (" as %s" % user) if user else "", prog),
                    _access_file(path, shipped)[0],
                )
            )
    for d in ACCESS_CRON_DIRS:
        if not os.path.isdir(d):
            continue
        try:
            names = _access_listdir(d)
        except OSError:
            bad = True
            continue
        for name in names:
            if name.startswith("."):
                continue
            path = os.path.join(d, name)
            if not os.path.isfile(path):
                continue
            if d == "/etc/cron.d":
                try:
                    rows = _access_cron_file_lines(path, True)
                except OSError:
                    bad = True
                    continue
                for schedule, user, prog, mark in rows:
                    items.append(
                        _access_item(
                            "jobs",
                            "jobs:cron:%s:%s" % (path, mark),
                            "Scheduled command in %s" % path,
                            "%s as %s: %s" % (schedule, user, prog),
                            _access_file(path, shipped)[0],
                        )
                    )
            else:
                risk, mark = _access_file(path, shipped)
                items.append(
                    _access_item(
                        "jobs",
                        "jobs:cronfile:%s%s" % (path, mark),
                        "Scheduled script %s" % name,
                        "%s runs on a schedule" % path,
                        risk,
                    )
                )
    for d in ACCESS_CRON_SPOOL_DIRS:
        if not os.path.isdir(d):
            continue
        try:
            names = _access_listdir(d)
        except OSError:
            bad = True
            continue
        for name in names:
            if name.startswith("."):
                continue
            path = os.path.join(d, name)
            if not os.path.isfile(path):
                continue
            try:
                rows = _access_cron_file_lines(path, False)
            except OSError:
                bad = True
                continue
            for schedule, _user, prog, mark in rows:
                items.append(
                    _access_item(
                        "jobs",
                        "jobs:usercron:%s:%s" % (name, mark),
                        "Scheduled command for %s" % name,
                        "%s: %s" % (schedule, prog),
                        "check",
                    )
                )
    # Timers whose unit file is not owned by a package.
    timers, timer_paths = [], []
    sc = _sec_which("systemctl")
    if sc:
        rc, out, _err = _sec_cmd(
            [sc, "list-unit-files", "--type=timer", "--no-legend", "--no-pager"], deadline, cap=3.0
        )
        if rc == 0:
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0].endswith(".timer"):
                    timers.append((parts[0], parts[1]))
        else:
            bad = True
    else:
        bad = True
    for unit, _state in timers:
        path = _access_find_unit(unit)
        if path and not path.startswith("/etc/systemd/system/"):
            timer_paths.append(path)
    owned, ok = _access_dpkg_owned(timer_paths, deadline)
    if not ok:
        bad = True
    for unit, _state in timers:
        path = _access_find_unit(unit)
        in_etc = bool(path.startswith("/etc/systemd/system/"))
        if path and (in_etc or path not in owned):
            why = "in /etc/systemd/system" if in_etc else "not owned by a package"
            items.append(
                _access_item(
                    "jobs",
                    "jobs:timer:%s" % unit,
                    "Timer %s" % unit,
                    "%s (%s)" % (path, why),
                    "check",
                )
            )
    for d in ACCESS_AT_DIRS:
        if not os.path.isdir(d):
            continue
        try:
            names = _access_listdir(d)
        except OSError:
            bad = True
            continue
        for name in names:
            if name.startswith("."):
                continue
            path = os.path.join(d, name)
            if not os.path.isfile(path):
                continue
            try:
                lines = _access_read_lines(path)
                st = os.stat(path)
            except OSError:
                bad = True
                continue
            prog = ""
            for line in lines:
                text = line.strip()
                if not text or text.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", text):
                    continue
                if text.startswith("cd ") or text.startswith("umask "):
                    continue
                prog = _access_cron_program(text)
                if prog:
                    break
            if prog:
                items.append(
                    _access_item(
                        "jobs",
                        "jobs:at:%d:%s" % (st.st_uid, _access_hash(prog)),
                        "Scheduled one-time job (at)",
                        "at job for uid %d: %s" % (st.st_uid, prog),
                        "check",
                    )
                )
    for path in ("/etc/rc.local", "/etc/rc.d/rc.local"):
        if os.path.exists(path):
            items.append(
                _access_item(
                    "jobs",
                    "jobs:rc-local:%s%s" % (path, _access_file(path, {})[1]),
                    "Start-up script %s" % path,
                    path,
                    "check",
                )
            )
    try:
        for name in _access_listdir(ACCESS_PROFILE_DIR):
            path = os.path.join(ACCESS_PROFILE_DIR, name)
            if os.path.isfile(path):
                risk, mark = _access_file(path, shipped)
                items.append(
                    _access_item(
                        "jobs",
                        "jobs:profile:%s%s" % (path, mark),
                        "Shell start-up script %s" % name,
                        path,
                        risk,
                    )
                )
    except OSError:
        bad = True
    try:
        for line in _access_read_lines(ACCESS_LD_SO_PRELOAD):
            text = line.split("#", 1)[0].strip()
            for lib in text.split():
                items.append(
                    _access_item(
                        "jobs",
                        "jobs:ldpreload:%s" % lib,
                        "Preloaded library %s" % lib,
                        ACCESS_LD_SO_PRELOAD,
                        "check",
                    )
                )
    except OSError:
        bad = True
    try:
        for name in _access_listdir(ACCESS_UDEV_DIR):
            if not name.endswith(".rules"):
                continue
            path = os.path.join(ACCESS_UDEV_DIR, name)
            if not os.path.isfile(path):
                continue
            try:
                lines = _access_read_lines(path)
            except OSError:
                bad = True
                continue
            for line in lines:
                text = line.strip()
                if (
                    not text
                    or text.startswith("#")
                    or "RUN+=" not in text
                    and not re.search(r"RUN\{[^}]*\}\+=", text)
                ):
                    continue
                m = re.search(r"RUN(?:\{[^}]*\})?\+=\"?([^\"]*)", text)
                prog = ""
                if m:
                    prog = _access_cron_program(m.group(1))
                items.append(
                    _access_item(
                        "jobs",
                        "jobs:udev:%s:%s" % (path, _access_hash(text)),
                        "Device rule runs a program",
                        "%s: %s" % (path, prog or "RUN+="),
                        _access_file(path, shipped)[0],
                    )
                )
    except OSError:
        bad = True
    try:
        for name in _access_listdir(ACCESS_PAM_DIR):
            path = os.path.join(ACCESS_PAM_DIR, name)
            if not os.path.isfile(path):
                continue
            try:
                lines = _access_read_lines(path)
            except OSError:
                bad = True
                continue
            for line in lines:
                text = line.split("#", 1)[0].strip()
                if not text or "pam_exec" not in text:
                    continue
                tokens = text.split()
                if not any(t.endswith("pam_exec.so") for t in tokens):
                    continue
                prog = next((t for t in tokens if t.startswith("/")), "pam_exec.so")
                items.append(
                    _access_item(
                        "jobs",
                        "jobs:pam:%s:%s" % (path, _access_hash(text)),
                        "Sign-in check runs an external program",
                        "%s: %s" % (path, prog),
                        "check",
                    )
                )
    except OSError:
        bad = True
    return items, bad


def _access_modules(deadline):
    items = []
    try:
        lines = _access_read_lines(ACCESS_PROC_MODULES)
        if not os.path.exists(ACCESS_PROC_MODULES):
            raise OSError("no module list")
        with open(ACCESS_KERNEL_TAINT, errors="replace") as f:
            taint_text = f.read().strip()
    except OSError:
        raise
    for line in lines:
        parts = line.split()
        if not parts:
            continue
        name = parts[0]
        taint = ""
        path = os.path.join("/sys/module", name, "taint")
        try:
            with open(path, errors="replace") as f:
                taint = f.read().strip()
        except FileNotFoundError:
            continue
        except OSError:
            continue
        if "O" in taint or "E" in taint:
            what = []
            if "O" in taint:
                what.append("out-of-tree")
            if "E" in taint:
                what.append("unsigned")
            items.append(
                _access_item(
                    "modules",
                    "modules:%s" % name,
                    "Kernel module %s is %s" % (name, " and ".join(what)),
                    "taint %s: %s" % (taint, ", ".join(what)),
                    "check",
                )
            )
    try:
        taint_num = int(taint_text or "0")
    except ValueError:
        taint_num = 0
    if taint_num:
        flags = []
        bit_names = (  # only what says that foreign code runs in the kernel, not warnings and crashes
            (0, "proprietary module"),
            (1, "module loaded by force"),
            (8, "ACPI table replaced"),
            (12, "out-of-tree module"),
            (13, "unsigned module"),
            (15, "live patch"),
        )
        for bit, label in bit_names:
            if taint_num & (1 << bit):
                flags.append(label)
        detail = "taint %d: %s" % (taint_num, ", ".join(flags))
    if taint_num and flags:
        items.append(
            _access_item(
                "modules",
                "modules:taint",
                "The kernel runs code from outside the distribution",
                detail,
                "check",
            )
        )
    return items, False


def _access_uri_host(uri):
    text = re.sub(r"(?i)^([a-z][a-z0-9+.-]*://)[^/@\s]*@", r"\1", str(uri or "").strip())
    m = re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://([^/]+)", text)
    if m:
        return text, m.group(1)
    return text, text.rstrip("/")


def _access_sources(deadline):
    items, bad = [], False
    if not os.path.isdir(ACCESS_APT_DIR):
        return [], False
    try:
        sources_files = []
        sources_file = os.path.join(ACCESS_APT_DIR, "sources.list")
        if os.path.exists(sources_file):
            sources_files.append((sources_file, "list"))
        d = os.path.join(ACCESS_APT_DIR, "sources.list.d")
        for name in _access_listdir(d):
            path = os.path.join(d, name)
            if name.endswith(".list"):
                sources_files.append((path, "list"))
            elif name.endswith(".sources"):
                sources_files.append((path, "sources"))
    except OSError:
        return [], True
    for path, kind in sources_files:
        try:
            lines = _access_read_lines(path)
        except OSError:
            bad = True
            continue
        if kind == "list":
            for line in lines:
                text = line.split("#", 1)[0].strip()
                if not text:
                    continue
                tokens = text.split()
                if not tokens or tokens[0] not in ("deb", "deb-src"):
                    continue
                i = 1
                while i < len(tokens) and tokens[i].startswith("["):
                    if "]" in tokens[i]:
                        i += 1
                        break
                    i += 1
                if i + 2 >= len(tokens):
                    continue
                uri = tokens[i]
                suite = tokens[i + 1]
                comps = " ".join(tokens[i + 2 :])
                safe_uri, host = _access_uri_host(uri)
                items.append(
                    _access_item(
                        "sources",
                        "sources:apt:%s" % _access_hash(path + "|" + uri + "|" + suite),
                        "Software source %s (%s)" % (host, suite),
                        "%s %s %s %s" % (tokens[0], safe_uri, suite, comps),
                        "check",
                    )
                )
        else:
            block = []
            blocks = []
            for line in lines + [""]:
                if not line.strip():
                    if block:
                        blocks.append(block)
                        block = []
                    continue
                if line[:1].isspace() and block:
                    last = block[-1]
                    block[-1] = (last[0], last[1] + " " + line.strip())
                elif ":" in line:
                    k, v = line.split(":", 1)
                    block.append((k.strip().lower(), v.strip()))
            for block in blocks:
                fields = dict(block)
                types = fields.get("types", "deb").split()
                uris = fields.get("uris", "").split()
                suites = fields.get("suites", "").split()
                comps = fields.get("components", "")
                for uri in uris:
                    safe_uri, host = _access_uri_host(uri)
                    for suite in suites:
                        items.append(
                            _access_item(
                                "sources",
                                "sources:apt:%s" % _access_hash(path + "|" + uri + "|" + suite),
                                "Software source %s (%s)" % (host, suite),
                                "%s %s %s %s" % (" ".join(types), safe_uri, suite, comps),
                                "check",
                            )
                        )
    key_files = []
    trusted = os.path.join(ACCESS_APT_DIR, "trusted.gpg")
    if os.path.isfile(trusted):
        key_files.append(trusted)
    for sub in ("trusted.gpg.d", "keyrings"):
        d = os.path.join(ACCESS_APT_DIR, sub)
        try:
            for name in _access_listdir(d):
                path = os.path.join(d, name)
                if os.path.isfile(path):
                    key_files.append(path)
        except OSError:
            bad = True
    for path in key_files:
        items.append(
            _access_item(
                "sources",
                "sources:keyring:%s" % path,
                "Software signing key file %s" % os.path.basename(path),
                path,
                "check",
            )
        )
    proxy_files = [os.path.join(ACCESS_APT_DIR, "apt.conf")]
    d = os.path.join(ACCESS_APT_DIR, "apt.conf.d")
    try:
        for name in _access_listdir(d):
            if not name.startswith("."):
                path = os.path.join(d, name)
                if os.path.isfile(path):
                    proxy_files.append(path)
    except OSError:
        bad = True
    for path in proxy_files:
        if not os.path.exists(path):
            continue
        try:
            lines = _access_read_lines(path)
        except OSError:
            bad = True
            continue
        for line in lines:
            text = line.split("//", 1)[0] if "//" not in line else line
            m = re.match(
                r'^\s*(Acquire::(?:http|https|ftp)::Proxy(?:::[^;\s]+)?)\s+"?([^";]+)"?\s*;',
                text,
            )
            if not m:
                continue
            key, val = m.group(1), m.group(2).strip()
            safe = re.sub(r"(?i)(://)[^/@\s]*@", r"\1", val)
            if not safe or safe.lower() in ("false", "direct", "none"):
                continue
            items.append(
                _access_item(
                    "sources",
                    "sources:proxy:%s:%s" % (key, _access_hash(key + "|" + safe)),
                    "Software downloads go through a proxy",
                    "%s: %s; %s" % (key, safe, path),
                    "check",
                )
            )
    return items, bad


def _access_network(deadline):
    items, bad = [], False
    ss = _sec_which("ss")
    if not ss:
        bad = True
    else:
        rc, text, _err = _sec_cmd([ss, "-H", "-lntup"], deadline, cap=4.0)
        if rc != 0:
            bad = True
        else:
            seen = set()
            for line in text.splitlines():
                parts = line.split()
                if len(parts) < 5:
                    continue
                proto = parts[0].lower()
                if proto.startswith("tcp"):
                    proto = "tcp"
                elif proto.startswith("udp"):
                    proto = "udp"
                else:
                    continue
                local = parts[4]
                if ":" not in local:
                    continue
                _host, _, port_s = local.rpartition(":")
                if not port_s.isdigit():
                    continue
                port = int(port_s)
                if not 1 <= port <= 65535:
                    continue
                procs = re.findall(r'\("([^"]+)"', " ".join(parts[5:]))
                program = ",".join(dict.fromkeys(_access_clean(p, 60) for p in procs if p))[:120] or "unknown"
                if port < 32768:
                    ident = "network:listen:%s:%s:%d" % (program, proto, port)
                else:
                    ident = "network:listen:%s:%s:high port" % (program, proto)
                if ident in seen:
                    continue
                seen.add(ident)
                items.append(
                    _access_item(
                        "network",
                        ident,
                        "Port %d (%s) is open: %s" % (port, proto, program),
                        "%s listens on port %d (%s)" % (program, port, proto),
                        "info",
                        volatile=port >= 32768,
                    )
                )
        rc, text, _err = _sec_cmd([ss, "-H", "-tpn", "state", "established"], deadline, cap=4.0)
        if rc != 0:
            bad = True
        else:
            seen = set()
            for line in text.splitlines():
                parts = line.split()
                if len(parts) < 5:
                    continue
                procs = re.findall(r'\("([^"]+)"', " ".join(parts))
                if not procs:
                    continue
                program = _access_clean(procs[0], 60)
                if program.lower() in ACCESS_USUAL_PROGRAMS:
                    continue
                addresses = []
                for tok in parts:
                    if tok.startswith("users:"):
                        break
                    m = re.match(r"^(.+):(\d+)$", tok)
                    if m:
                        addresses.append((m.group(1).strip("[]"), int(m.group(2))))
                if len(addresses) < 2:
                    continue
                remote_ip, remote_port = addresses[-1]
                try:
                    ip = ipaddress.ip_address(remote_ip.split("%", 1)[0])
                except ValueError:
                    continue
                if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
                    ip = ip.ipv4_mapped
                if ip.version == 4:
                    net = str(ipaddress.ip_network("%s/24" % ip, strict=False))
                else:
                    net = str(ipaddress.ip_network("%s/48" % ip, strict=False))
                ident = "network:out:%s:%s:%d" % (program, net, remote_port)
                if ident in seen:
                    continue
                seen.add(ident)
                items.append(
                    _access_item(
                        "network",
                        ident,
                        "Program connects out: %s" % program,
                        "%s connects to %s port %d" % (program, net, remote_port),
                        "info",
                        volatile=True,
                    )
                )
    try:
        dns_lines = _access_read_lines(ACCESS_RESOLV)
        for line in dns_lines:
            text = line.split("#", 1)[0].strip()
            if not text:
                continue
            parts = text.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                addr = parts[1]
                items.append(
                    _access_item(
                        "network",
                        "network:dns:%s" % addr,
                        "DNS server %s" % addr,
                        "%s nameserver %s" % (ACCESS_RESOLV, addr),
                        "info",
                    )
                )
    except OSError:
        bad = True
    try:
        for line in _access_read_lines(ACCESS_HOSTS):
            text = line.split("#", 1)[0].strip()
            if not text:
                continue
            parts = text.split()
            if len(parts) < 2:
                continue
            ip = parts[0]
            names = parts[1:]
            local_names = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
            own = {"localhost", os.uname().nodename.split(".")[0]}
            if ip.startswith("127.") and any(n.split(".")[0] in own for n in names):
                continue  # this machine's own name
            if ip.startswith(("fe00::", "ff0")) and all(n.startswith("ip6-") for n in names):
                continue  # in every /etc/hosts
            if ip in ("127.0.0.1", "::1") and all(n in local_names for n in names):
                continue
            items.append(
                _access_item(
                    "network",
                    "network:hosts:%s" % _access_hash(ip + "|" + " ".join(names)),
                    "Name in /etc/hosts: %s" % names[0],
                    "%s %s" % (ip, " ".join(names)),
                    "check",
                )
            )
    except OSError:
        bad = True
    proxy_files = ["/etc/environment", "/etc/profile", "/etc/wgetrc", "/etc/curlrc"]
    try:
        for name in _access_listdir(ACCESS_PROFILE_DIR):
            path = os.path.join(ACCESS_PROFILE_DIR, name)
            if os.path.isfile(path):
                proxy_files.append(path)
    except OSError:
        bad = True
    for path in proxy_files:
        if not os.path.exists(path):
            continue
        try:
            lines = _access_read_lines(path)
        except OSError:
            bad = True
            continue
        for line in lines:
            text = line.strip()
            if not text or text.startswith("#"):
                continue
            m = re.match(
                r"^(?:export\s+)?(http_proxy|https_proxy|ftp_proxy|all_proxy|HTTP_PROXY|HTTPS_PROXY|FTP_PROXY|ALL_PROXY)\s*=\s*(.+)$",
                text,
            )
            if not m:
                continue
            key, val = m.group(1), m.group(2).strip().strip("\"'")
            safe = re.sub(r"(?i)(://)[^/@\s]*@", r"\1", val)
            safe = re.sub(r"^[^/\s@]+@", "", safe)
            if not safe:
                continue
            items.append(
                _access_item(
                    "network",
                    "network:http-proxy:%s" % _access_hash(key + "|" + safe),
                    "Web proxy set for programs",
                    "%s=%s; %s" % (key, safe, path),
                    "check",
                )
            )
    try:
        for name in _access_listdir(ACCESS_SYS_NET):
            is_tunnel = (
                name.startswith(("wg", "tun", "tap"))
                or name == "opsdesk-link"
                or os.path.isdir(os.path.join(ACCESS_SYS_NET, name, "wireguard"))
            )
            if not is_tunnel:
                continue
            items.append(
                _access_item(
                    "network",
                    "network:tunnel:%s" % name,
                    "Tunnel interface %s" % name,
                    "Network interface %s" % name,
                    "info",
                )
            )
    except OSError:
        bad = True
    return items, bad


def _access_walk_suid(deadline):
    found = []
    seen = set()
    visited = 0
    stack = [("/usr", 0), ("/opt", 0), ("/usr/local", 0)]
    while stack:
        root, depth = stack.pop()
        if root in seen or depth > 8:
            continue
        seen.add(root)
        if time.monotonic() > deadline or visited > 30000 or len(found) >= 1500:
            break
        try:
            it = os.scandir(root)
        except OSError as e:
            if e.errno in (2, 20):
                continue
            continue
        with it:
            for entry in it:
                visited += 1
                if visited > 30000 or len(found) >= 1500:
                    break
                if time.monotonic() > deadline:
                    break
                try:
                    if entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name in ("share", "doc", "man", "locale", "icons", "node_modules", ".cache"):
                            continue
                        stack.append((entry.path, depth + 1))
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if st.st_mode & 0o6000:
                    found.append((entry.path, st.st_mode))
    return found


def _access_files(deadline):
    items, bad = [], False
    dpkg = _sec_which("dpkg")
    if not dpkg:
        return [], True
    suid = _access_walk_suid(deadline)
    paths = [p for p, _mode in suid]
    owned, ok = _access_dpkg_owned(paths, deadline)
    if not ok:
        bad = True
    for path, mode in suid:
        if path in owned:
            continue
        flags = []
        if mode & 0o4000:
            flags.append("set-user-id")
        if mode & 0o2000:
            flags.append("set-group-id")
        items.append(
            _access_item(
                "files",
                "files:suid:%s" % path,
                "%s program %s" % (" and ".join(flags), path),
                "%s is not owned by a package (%s)" % (path, ", ".join(flags)),
                "check",
            )
        )
    info_names = []
    try:
        info_names = _access_listdir(ACCESS_DPKG_INFO)
    except OSError:
        bad = True
    installed = []
    for pkg in ACCESS_VERIFY_PKGS:
        if any(name.startswith(pkg + ".") or name.startswith(pkg + ":") for name in info_names):
            installed.append(pkg)
    if installed:
        rc, out, _err = _sec_cmd([dpkg, "--verify", *installed], deadline, cap=8.0)
        if rc is None:
            bad = True
        else:
            for line in out.splitlines():
                parts = line.split()
                if not parts:
                    continue
                path = next((p for p in reversed(parts) if p.startswith("/")), "")
                if not path or path.startswith(("/usr/share/doc/", "/usr/share/man/", "/usr/share/locale/")):
                    continue  # small images leave manuals out
                status = parts[0]
                items.append(
                    _access_item(
                        "files",
                        "files:pkg-verify:%s" % path,
                        "Changed package file %s" % path,
                        "%s: %s" % (status, path),
                        "check",
                    )
                )
    return items, bad


def host_access(deadline):
    """Every way into this server, for the ongoing watch (read-only, stdlib only).
    One 10 s budget (the caller passes its deadline), each group on its own try.
    Output is names and plain facts only: never key material, passwords or tokens."""
    if PATCH_IN_CONTAINER:
        return None
    if deadline is None:
        deadline = time.monotonic() + 10.0
    items, unknown = [], []
    groups = (
        ("provider", _access_provider),
        ("console", _access_console),
        ("keys", _access_keys),
        ("accounts", _access_accounts),
        ("services", _access_services),
        ("jobs", _access_jobs),
        ("modules", _access_modules),
        ("sources", _access_sources),
        ("network", _access_network),
        ("files", _access_files),
    )
    for group, fn in groups:
        if time.monotonic() > deadline:
            unknown.append(group)
            continue
        try:
            rows, bad = fn(deadline)
            if not isinstance(rows, list):
                rows = []
            items.extend(rows)
            if bad:
                unknown.append(group)
        except Exception:  # noqa: BLE001 - one unreadable group is unknown, never empty
            unknown.append(group)
    out, seen, count = [], set(), {}
    for item in items:
        group = item["group"]
        if (group, item["id"]) in seen:
            continue
        seen.add((group, item["id"]))
        count[group] = count.get(group, 0) + 1
        if count[group] > ACCESS_MAX_ITEMS:  # a cut list must not look complete
            unknown.append(group)
            continue
        out.append(item)
    out.sort(key=lambda x: (str(x.get("group") or ""), str(x.get("id") or "")))
    found = {"items": out, "unknown": sorted(set(unknown))}
    removed = [i for i in _sec_host_tool_state_read() if i in SEC_HOST_TOOL_SPECS]
    if removed:  # taken off by OpsDesk, so the page can offer to install them again
        found["removed"] = [SEC_HOST_TOOL_SPECS[i]["name"] for i in sorted(removed)]
    return found


def security_status():
    """The host's security posture for the normal server check: small, read-only, every part
    on its own try, one 15 s budget. None/unknown fields mean a tool was missing."""
    deadline = time.monotonic() + SEC_BUDGET_SECS
    out = {
        "ssh": None,
        "accounts": None,
        "ports": None,
        "firewall": "unknown",
        "rpcbind": {"active": None, "needed": "unknown"},
        "docker": {"api_open": None, "risky": [], "containers_known": False},
        "auto_updates": None,
        "fail2ban": {"active": None, "jails": [], "banned": None},
        "crowdsec": None,
        "public_address": None,
    }
    errors = []

    def part(name, fn, fallback):
        # Each part stands alone: a failure keeps its "unknown" value and is named in out["errors"],
        # so the server can tell "could not check" from "checked and fine".
        try:
            return fn()
        except Exception as e:  # noqa: BLE001
            errors.append("%s: %s" % (name, type(e).__name__))
            return fallback

    ports = part("ports", lambda: _sec_ports(deadline), None)
    out["ports"] = ports
    accounts, password_only = part("accounts", _sec_accounts_info, (None, []))
    out["accounts"] = accounts
    out["ssh"] = part("ssh", lambda: _sec_ssh_status(deadline, password_only), None)
    out["firewall"] = part("firewall", lambda: _sec_firewall(deadline), "unknown")
    if out["firewall"] != "unknown":
        out["firewall_ports"] = part("firewall", lambda: _sec_fw_state().get("ports", []), [])
    out["rpcbind"] = part("rpcbind", lambda: _sec_rpcbind(deadline, ports), out["rpcbind"])
    docker_info = part("docker", lambda: _sec_docker_info(deadline), None)
    if docker_info is not None:
        api_open = None
        if ports is not None:
            api_open = any(p.get("proto") == "tcp" and int(p.get("port") or 0) in (2375, 2376) for p in ports)
        risky_names = docker_info.get("risky") or []
        out["docker"] = {
            "api_open": api_open,
            "risky": risky_names,
            "containers": list(risky_names),
            "containers_known": bool(docker_info.get("available")),
        }
    else:
        out["docker"] = {"api_open": None, "risky": [], "containers": [], "containers_known": False}
    out["auto_updates"] = part("auto_updates", _sec_auto_updates, None)
    out["fail2ban"] = part(
        "fail2ban", lambda: {**_sec_fail2ban(deadline), "ours": _sec_f2b_ours()}, out["fail2ban"]
    )
    out["crowdsec"] = part(
        "crowdsec", lambda: _sec_crowdsec_collect(deadline, full=False, docker_info=docker_info), None
    )
    out["public_address"] = part("public_address", lambda: _sec_public_address(deadline), None)
    if errors:
        out["errors"] = errors
    return out


def _sec_request_json():
    raw = stdin_read(1 << 16).decode("utf-8", "replace")
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        die("bad security request")
    if not isinstance(data, dict):
        die("bad security request")
    return data


def _sec_ip(value):
    text = str(value or "").strip()
    if not text or "/" in text or "%" in text:
        die("a single IP address is required")
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        die("that is not an IP address")
    return getattr(ip, "ipv4_mapped", None) or ip


def _sec_own_addresses():
    out = {"127.0.0.1", "::1"}
    ipb = _sec_which("ip")
    if ipb:
        rc, text, _err = _sec_cmd([ipb, "-o", "addr", "show"], time.monotonic() + 3.0, cap=3.0)
        if rc == 0:
            for raw in re.findall(r"\binet6?\s+([0-9A-Fa-f:.]+)/\d+", text):
                with contextlib.suppress(ValueError):
                    out.add(str(ipaddress.ip_address(raw)))
    return out


def _sec_vpn_endpoints():
    """Public addresses this server's WireGuard peers were last seen at."""
    wg = _sec_which("wg")
    if not wg:
        return set()
    rc, text, _err = _sec_cmd([wg, "show", "all", "endpoints"], time.monotonic() + 3.0, cap=3.0)
    out = set()
    for ln in text.splitlines() if rc == 0 else []:
        host = ln.split()[-1].rpartition(":")[0].strip("[]") if ln.split() else ""
        with contextlib.suppress(ValueError):
            out.add(str(ipaddress.ip_address(host)))
    return out


def _sec_ban_refusal(ip):
    for s in SEC_BAN_NETS:
        net = ipaddress.ip_network(s)
        if net.version == ip.version and ip in net:
            return "loopback, private, link-local, CGNAT and unspecified addresses cannot be banned"
    if str(ip) in _sec_own_addresses():
        return "the server's own address cannot be banned"
    if str(ip) in _sec_vpn_endpoints():
        return "one of your VPN devices connects from that address right now"
    return ""


def cmd_sec_crowdsec(_):
    deadline = time.monotonic() + SEC_BUDGET_SECS
    docker_info = _sec_docker_info(deadline)
    prefix, mode = _sec_crowdsec_prefix(deadline, docker_info)
    if not prefix:
        print(json.dumps({"present": False}))
        return
    full = _sec_crowdsec_collect(deadline, full=True, docker_info=docker_info, prefix=prefix, mode=mode)
    print(json.dumps({"present": True, **(full or {})}))


def cmd_sec_lookup(_):
    req = _sec_request_json()
    ip = _sec_ip(req.get("ip"))
    deadline = time.monotonic() + SEC_BUDGET_SECS
    prefix, _mode = _sec_crowdsec_prefix(deadline)
    if not prefix:
        print(json.dumps({"ip": str(ip), "blocked": None, "present": False, "decisions": []}))
        return
    rc, out, _err = _sec_cmd(
        [*prefix, "decisions", "list", "--ip", str(ip), "-a", "-o", "json"], deadline, cap=6.0
    )
    if rc != 0:
        die("CrowdSec could not look up that address")
    try:
        data = json.loads(out or "[]")
    except ValueError:
        die("CrowdSec gave an unreadable answer")
    bans = _sec_bans_from(data, int(time.time()))
    print(json.dumps({"ip": str(ip), "blocked": bool(bans), "present": True, "decisions": bans}))


def cmd_sec_unban(_):
    req = _sec_request_json()
    ip = _sec_ip(req.get("ip"))
    with _patch_host_lock():
        deadline = time.monotonic() + SEC_BUDGET_SECS
        prefix, _mode = _sec_crowdsec_prefix(deadline)
        if not prefix:
            die("CrowdSec is not installed on this server")
        rc, _out, _err = _sec_cmd([*prefix, "decisions", "delete", "--ip", str(ip)], deadline, cap=10.0)
        if rc != 0:
            die("CrowdSec could not remove a block for that address")
    print(json.dumps({"ok": True, "ip": str(ip)}))


def cmd_sec_ban(_):
    req = _sec_request_json()
    ip = _sec_ip(req.get("ip"))
    try:
        hours = int(req.get("hours", 24))
    except TypeError, ValueError:
        die("hours must be a whole number from 1 to 720")
    if not 1 <= hours <= 720:
        die("hours must be a whole number from 1 to 720")
    reason = _sec_clean_text(req.get("reason") or "Blocked from OpsDesk", 120) or "Blocked from OpsDesk"
    with _patch_host_lock():
        refusal = _sec_ban_refusal(ip)
        if refusal:
            die("refusing to ban %s: %s" % (ip, refusal))
        deadline = time.monotonic() + SEC_BUDGET_SECS
        prefix, _mode = _sec_crowdsec_prefix(deadline)
        if not prefix:
            die("CrowdSec is not installed on this server")
        rc, _out, _err = _sec_cmd(
            [*prefix, "decisions", "add", "--ip", str(ip), "--duration", "%dh" % hours, "--reason", reason],
            deadline,
            cap=10.0,
        )
        if rc != 0:
            die("CrowdSec could not add that ban")
    print(json.dumps({"ok": True, "ip": str(ip), "hours": hours, "reason": reason}))


def _sec_signin_account():
    import pwd

    try:
        ent = pwd.getpwuid(os.geteuid())
        return ent.pw_name, ent.pw_dir or ("/root" if ent.pw_uid == 0 else "")
    except KeyError, OSError:
        return "", ""


def _sec_sshd_includes_dir():
    text = _patch_read_text(SEC_SSHD_CONFIG, cap=1 << 20)
    if text is None:
        return False
    for ln in text.splitlines():
        s = ln.split("#", 1)[0].strip()
        if not re.match(r"(?i)^include\s+", s):
            continue
        rest = s.split(None, 1)
        if len(rest) > 1 and any(
            SEC_SSH_CONF_DIR in tok or "sshd_config.d" in tok for tok in rest[1].split()
        ):
            return True
    return False


def _sec_ssh_conf_marker_ok():
    if os.path.islink(SEC_SSH_CONF):
        return False
    text = _patch_read_text(SEC_SSH_CONF)
    if text is None:
        return not os.path.lexists(SEC_SSH_CONF)
    first = text.splitlines()[0].strip() if text.splitlines() else ""
    return first == SEC_SSH_MARKER


def _sec_fix_ssh_refusals():
    """The reasons ssh_keys_only may not be applied here (also used by check)."""
    account, home = _sec_signin_account()
    has_key = bool(account and home and _sec_has_authorized_key(home))
    include_ok = _sec_sshd_includes_dir()
    marker_ok = _sec_ssh_conf_marker_ok()
    sshd_found = bool(_sec_which("sshd"))
    allowed, reasons = True, []
    if not account or not has_key:
        allowed = False
        reasons.append(
            "The account OpsDesk signs in with (%s) has no SSH key in authorized_keys; "
            "turning off passwords could lock you out." % (account or "unknown")
        )
    if not include_ok:
        allowed = False
        reasons.append(
            "sshd_config does not include %s, so a drop-in file there would be ignored." % SEC_SSH_CONF_DIR
        )
    if not marker_ok:
        allowed = False
        reasons.append(
            "A different %s already exists; OpsDesk will not overwrite a file it did not write."
            % SEC_SSH_CONF
        )
    if not sshd_found:
        allowed = False
        reasons.append("sshd was not found, so the SSH settings could not be checked.")
    return {
        "allowed": allowed,
        "reason": " ".join(reasons),
        "account": account,
        "has_key": has_key,
        "include_ok": include_ok,
        "marker_ok": marker_ok,
        "sshd_found": sshd_found,
    }


def _sec_fix_ssh_check():
    deadline = time.monotonic() + SEC_BUDGET_SECS
    info = _sec_fix_ssh_refusals()
    sshd = _sec_sshd_t(deadline) if info["sshd_found"] else None
    try:
        accounts, password_only = _sec_accounts_info()
    except Exception:  # noqa: BLE001 - reported below as "could not be read"
        accounts, password_only = None, []
    allowed = bool(info["allowed"]) and sshd is not None
    reason = str(info["reason"] or "")
    if accounts is None:
        # Unknown is not "nobody": without the account list we cannot say who would be locked out.
        allowed = False
        reason = (reason + " " if reason else "") + (
            "The user accounts could not be read, so OpsDesk cannot tell who would be locked out."
        )
    if sshd is None and not reason:
        reason = "sshd did not report its settings, so the SSH change could not be tested."
    changes = []
    if sshd is None or sshd.get("password") is not False:
        changes.append("Turn off password sign-in over SSH")
    return {
        "ok": True,
        "what": "ssh_keys_only",
        "step": "check",
        "allowed": allowed,
        "reason": reason,
        "changes": changes,
        "password_only": list(password_only or []),
        "account": info["account"],
        "has_key": info["has_key"],
        "include_ok": info["include_ok"],
        "marker_ok": info["marker_ok"],
        "current_password": sshd.get("password") if sshd else None,
    }


def _sec_ssh_reload(deadline):
    if not _sec_which("systemctl"):
        return False
    for unit in ("ssh", "sshd"):
        rc, _out, _err = _sec_cmd([SYSTEMCTL, "reload", unit], deadline, cap=10.0)
        if rc == 0:
            return True
    return False


def _sec_ssh_cancel_unit(unit):
    if not unit or not _sec_which("systemctl"):
        return not unit
    if _patch_systemctl_best_effort("stop", unit + ".timer", unit + ".service"):
        return True
    # Both units are transient: once the timer stops, systemd forgets the service, and "stop" then answers
    # that it is not loaded although the undo is cancelled. What counts is that neither can still run.
    try:
        r = run([SYSTEMCTL, "is-active", unit + ".timer", unit + ".service"], timeout=10)
    except Exception:  # noqa: BLE001 - unknown is not cancelled
        return False
    states = (r.stdout or "").split()
    return len(states) == 2 and all(s in ("inactive", "unknown") for s in states)


def _sec_ssh_undo_state():
    text = _patch_read_text(SEC_SSH_UNDO_FILE)
    if not text:
        return {}
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _sec_ssh_cleanup(unit):
    notes = []
    with contextlib.suppress(OSError):
        os.unlink(SEC_SSH_CONF)
    deadline = time.monotonic() + 5.0
    if _sec_ssh_reload(deadline):
        notes.append("reloaded SSH")
    else:
        notes.append("could not reload SSH")
    if unit and _sec_ssh_cancel_unit(unit):
        notes.append("cancelled the undo timer")
    elif unit:
        notes.append("could not cancel the undo timer")
    with contextlib.suppress(OSError):
        os.unlink(SEC_SSH_UNDO_FILE)
    return "; " + ", ".join(notes) if notes else ""


def _sec_fix_ssh_apply():
    info = _sec_fix_ssh_refusals()
    if not info["allowed"]:
        die(info["reason"] or "not safe to turn off password sign-in")
    if os.path.lexists(SEC_SSH_CONF):  # a failed second run would remove the first one's settings
        die("OpsDesk already changed the SSH sign-in settings on this server; undo that first")
    import secrets

    unit = "opsdesk-ssh-undo-" + secrets.token_hex(6)
    text = (
        SEC_SSH_MARKER
        + "\n# Generated by OpsDesk VPN. Removed automatically after three minutes unless kept.\n"
        + "# %s\n" % unit
        + "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
    )
    try:
        _patch_atomic_write(SEC_SSH_CONF, text, 0o600)
    except OSError as e:
        die("could not write %s: %s" % (SEC_SSH_CONF, e))
    try:
        deadline = time.monotonic() + SEC_BUDGET_SECS
        sshd = _sec_which("sshd")
        if not sshd:
            raise RuntimeError("sshd was not found")
        rc, _out, _err = _sec_cmd([sshd, "-t"], deadline, cap=8.0)
        if rc != 0:
            raise RuntimeError("sshd refused the new settings")
        # Only the file this run wrote: a timer left over from an earlier one does nothing.
        undo_code = "grep -qF %s %s || exit 0; rm -f %s; systemctl reload ssh || systemctl reload sshd" % (
            unit,
            SEC_SSH_CONF,
            SEC_SSH_CONF,
        )
        rc, _out, _err = _sec_cmd(
            [SYSTEMD_RUN, "--on-active=180", "--unit=" + unit, "--collect",
             "/bin/sh", "-c", undo_code],
            deadline,
            cap=8.0,
        )  # fmt: skip
        if rc != 0:
            unit = ""
            raise RuntimeError("could not arm the automatic undo timer")
        _patch_atomic_write(
            SEC_SSH_UNDO_FILE,
            json.dumps({"unit": unit, "created": int(time.time()), "conf": SEC_SSH_CONF}) + "\n",
            0o600,
        )
        if not _sec_ssh_reload(deadline):
            raise RuntimeError("could not reload the SSH service")
        confirmed = _sec_sshd_t(deadline)
        if not confirmed or confirmed.get("password") is not False:
            raise RuntimeError("sshd did not confirm that password sign-in is off")
        return {
            "ok": True,
            "what": "ssh_keys_only",
            "step": "apply",
            "applied": True,
            "unit": unit,
            "message": "Password sign-in is off; the change stays unless it is undone within 3 minutes.",
        }
    except Exception as e:  # noqa: BLE001 - every failure restores SSH and reports it
        notes = _sec_ssh_cleanup(unit)
        die("could not apply the SSH change (%s); removed it again%s" % (_sec_clean_text(e, 160), notes))


def _sec_fix_ssh_keep():
    state = _sec_ssh_undo_state()
    unit = str(state.get("unit") or "")
    if unit and not _sec_ssh_cancel_unit(unit):
        die("could not cancel the automatic undo timer")
    if not os.path.lexists(SEC_SSH_CONF):  # the timer was faster
        die("the SSH change was already undone automatically, so there is nothing to keep")
    with contextlib.suppress(OSError):
        os.unlink(SEC_SSH_UNDO_FILE)
    return {
        "ok": True,
        "what": "ssh_keys_only",
        "step": "keep",
        "kept": True,
        "message": "The SSH change is kept.",
    }


def _sec_fix_ssh_undo():
    if os.path.lexists(SEC_SSH_CONF) and not _sec_ssh_conf_marker_ok():
        die("refusing to remove a %s that OpsDesk did not write" % SEC_SSH_CONF)
    state = _sec_ssh_undo_state()
    unit = str(state.get("unit") or "")
    cancelled = not unit or _sec_ssh_cancel_unit(unit)
    with contextlib.suppress(OSError):
        os.unlink(SEC_SSH_CONF)
    deadline = time.monotonic() + 10.0
    if not _sec_ssh_reload(deadline):
        die("removed the SSH drop-in but could not reload SSH")
    if not cancelled:  # keep the record: a live timer is never forgotten
        die(
            "password sign-in settings are back as they were, but the automatic undo timer could not be "
            "cancelled; try Undo again in three minutes"
        )
    with contextlib.suppress(OSError):
        os.unlink(SEC_SSH_UNDO_FILE)
    return {
        "ok": True,
        "what": "ssh_keys_only",
        "step": "undo",
        "undone": True,
        "message": "Password sign-in settings are back as they were.",
    }


def _sec_fix_rpcbind_check():
    deadline = time.monotonic() + SEC_BUDGET_SECS
    ports = _sec_ports(deadline)
    rpc = _sec_rpcbind(deadline, ports)
    needed = rpc.get("needed")
    allowed = needed is False
    reason = ""
    if not allowed:
        reason = "NFS or another service needs rpcbind, or it could not be confirmed that nothing needs it."
    changes = []
    if rpc.get("active") is not False:
        changes.append("Turn off rpcbind and close port 111")
    return {
        "ok": True,
        "what": "rpcbind_off",
        "step": "check",
        "allowed": allowed,
        "reason": reason,
        "changes": changes,
        "active": rpc.get("active"),
        "needed": needed,
    }


def _sec_fix_rpcbind_apply():
    info = _sec_fix_rpcbind_check()
    if not info["allowed"]:
        die(info["reason"] or "refusing to stop rpcbind")
    rc, _out, _err = _sec_cmd(
        [SYSTEMCTL, "disable", "--now", "rpcbind.socket", "rpcbind.service"],
        time.monotonic() + 20.0,
        cap=20.0,
    )
    if rc != 0:
        die("could not stop rpcbind")
    deadline = time.monotonic() + SEC_BUDGET_SECS
    ports = _sec_ports(deadline)
    if ports is None:
        die("could not confirm that port 111 is closed (ss did not answer)")
    if any(int(p.get("port") or 0) == 111 for p in ports):
        die("port 111 is still answering after stopping rpcbind")
    return {
        "ok": True,
        "what": "rpcbind_off",
        "step": "apply",
        "applied": True,
        "message": "rpcbind is off and port 111 is closed.",
    }


def _sec_fix_rpcbind_undo():
    rc, _out, _err = _sec_cmd(
        [SYSTEMCTL, "enable", "--now", "rpcbind.socket", "rpcbind.service"],
        time.monotonic() + 20.0,
        cap=20.0,
    )
    if rc != 0:
        die("could not turn rpcbind back on")
    return {
        "ok": True,
        "what": "rpcbind_off",
        "step": "undo",
        "undone": True,
        "message": "rpcbind is back on.",
    }


# -- host tools: fixed packages and units only
SEC_HOST_TOOL_STATE = "/var/lib/opsdesk-vpn/security-host-tools.json"
SEC_HOST_TOOL_SPECS = {
    "qemu-guest-agent": {
        "name": "QEMU guest agent",
        "packages": ("qemu-guest-agent",),
        "units": ("qemu-guest-agent.service",),
        "processes": ("qemu-ga", "qemu-ga.exe"),
    },
    "open-vm-tools": {
        "name": "VMware tools",
        "packages": ("open-vm-tools", "open-vm-tools-desktop"),
        "units": ("open-vm-tools.service", "vmtoolsd.service"),
        "processes": ("vmtoolsd",),
    },
    "hyperv-daemons": {
        "name": "Hyper-V guest daemons",
        "packages": ("hyperv-daemons",),
        "units": (
            "hv-kvp-daemon.service",
            "hv_kvp_daemon.service",
            "hv-vss-daemon.service",
            "hv_vss_daemon.service",
            "hv-fcopy-daemon.service",
            "hv_fcopy_daemon.service",
        ),
        "processes": ("hv_kvp_daemon", "hv_vss_daemon", "hv_fcopy_daemon"),
    },
    "waagent": {
        "name": "Windows Azure Linux agent",
        "packages": ("walinuxagent",),
        "units": ("walinuxagent.service", "waagent.service"),
        "processes": ("waagent",),
    },
    "google-guest-agent": {
        "name": "Google guest agent",
        "packages": ("google-guest-agent",),
        "units": ("google-guest-agent.service", "google-startup-scripts.service"),
        "processes": ("google_guest_agent",),
    },
    "google-osconfig-agent": {
        "name": "Google OS config agent",
        "packages": ("google-osconfig-agent",),
        "units": ("google-osconfig-agent.service",),
        "processes": ("google_osconfig_agent",),
    },
    "amazon-ssm-agent": {
        "name": "Amazon SSM agent",
        "packages": ("amazon-ssm-agent",),
        "units": ("amazon-ssm-agent.service",),
        "processes": ("amazon-ssm-agent",),
    },
    "oracle-cloud-agent": {
        "name": "Oracle Cloud agent",
        "packages": ("oracle-cloud-agent",),
        "units": ("oracle-cloud-agent.service", "oracle-cloud-agent-updater.service"),
        "processes": ("oracle-cloud-agent",),
    },
}
SEC_HOST_PROTECTED_PACKAGES = frozenset(
    {
        "openssh-client",
        "openssh-server",
        "ssh",
        "ssh-server",
        "network-manager",
        "systemd-networkd",
        "ifupdown",
        "netplan.io",
        "cloud-init",
    }
)


def _sec_host_tool_package_installed(package):
    dpkg = _sec_which("dpkg-query")
    if not dpkg:
        return False
    rc, out, _err = _sec_cmd([dpkg, "-W", "-f=${Status}", package], time.monotonic() + 10.0, cap=10.0)
    return rc == 0 and "install ok installed" in out.lower()


def _sec_host_tool_unit_states(units):
    state = {}
    for unit in units:
        active = _sec_cmd([SYSTEMCTL, "is-active", unit], time.monotonic() + 5.0, cap=5.0)
        enabled = _sec_cmd([SYSTEMCTL, "is-enabled", unit], time.monotonic() + 5.0, cap=5.0)
        enabled_text = enabled[1].strip().splitlines()[0].strip() if enabled[1].strip() else ""
        active_exists = active[0] == 0
        enabled_exists = enabled[0] == 0
        if not active_exists and not enabled_exists:
            continue
        state[unit] = {
            "active": active[0] == 0,
            "enabled": enabled[0] == 0 and enabled_text.startswith(("enabled", "linked")),
            "masked": enabled[0] == 0 and enabled_text.startswith("masked"),
        }
    return state


def _sec_host_tool_unit_exists(unit):
    active_rc, _active_out, _active_err = _sec_cmd(
        [SYSTEMCTL, "is-active", unit], time.monotonic() + 5.0, cap=5.0
    )
    enabled_rc, _enabled_out, _enabled_err = _sec_cmd(
        [SYSTEMCTL, "is-enabled", unit], time.monotonic() + 5.0, cap=5.0
    )
    return active_rc == 0 or enabled_rc == 0


def _sec_host_tool_unit_gone(unit):
    active_rc, _active_out, _active_err = _sec_cmd(
        [SYSTEMCTL, "is-active", unit], time.monotonic() + 5.0, cap=5.0
    )
    enabled_rc, enabled_out, _enabled_err = _sec_cmd(
        [SYSTEMCTL, "is-enabled", unit], time.monotonic() + 5.0, cap=5.0
    )
    masked = enabled_rc == 0 and enabled_out.strip().splitlines()[0].strip().startswith("masked")
    return active_rc != 0 and (masked or enabled_rc != 0)


def _sec_host_tool_processes_gone(spec):
    names = tuple(x.lower() for x in spec.get("processes") or ())
    if not names:
        return True
    try:
        pids = os.listdir("/proc")
    except OSError:
        return None
    for pid in pids:
        if not pid.isdigit():
            continue
        try:
            with open("/proc/" + pid + "/cmdline", "rb") as stream:
                raw = stream.read(4096)
        except OSError:
            continue
        argv = [x for x in raw.split(b"\0") if x]
        if argv:
            base = os.path.basename(argv[0].decode("utf-8", "replace")).lower()
            if base in names:
                return False
        try:
            with open("/proc/" + pid + "/comm", errors="replace") as stream:
                comm = os.path.basename(stream.read().strip()).lower()
            if comm in names:
                return False
        except OSError:
            continue
    return True


def _sec_host_tool_ids(req):
    raw = str(req.get("tool") or req.get("tool_id") or "")
    what = str(req.get("what") or "")
    if what.startswith("host_tools_remove:"):
        raw = what.split(":", 1)[1]
    if raw.startswith("provider:"):
        raw = raw.split(":", 1)[1]
    if raw or what.startswith("host_tools_remove:"):
        if raw not in SEC_HOST_TOOL_SPECS:
            die("unknown host tool")  # never fall back to every tool that is running
        return [raw]
    return []


def _sec_host_tool_active_ids():
    items, _bad = _access_provider(time.monotonic() + SEC_BUDGET_SECS)
    out = []
    for item in items:
        ident = str(item.get("id") or "")
        if not ident.startswith("provider:"):
            continue
        tool = ident.split(":", 1)[1]
        spec = SEC_HOST_TOOL_SPECS.get(tool)
        if not spec:
            continue
        states = _sec_host_tool_unit_states(spec["units"])
        if any(unit_state.get("active") for unit_state in states.values()):
            out.append(tool)
    return out


def _sec_host_tool_remove_wait(packages, stopped=None, masked=None):
    deadline = time.monotonic() + 90.0
    while True:
        r = run([APT_GET, "-y", "remove", *packages], timeout=600)
        if r.returncode == 0:
            return
        text = ((r.stderr or "") + "\n" + (r.stdout or "")).lower()
        if any(mark.lower() in text for mark in _PATCH_APT_LOCK_MARKERS) and time.monotonic() < deadline:
            time.sleep(2)
            continue
        die(
            "Stopped and disabled: %s. Masked: %s. Package removal failed: %s"
            % (
                ", ".join(stopped or []) or "none",
                ", ".join(masked or []) or "none",
                ((r.stderr or r.stdout or "").strip()[-400:] or "unknown apt error"),
            )
        )


def _sec_host_tool_check(req):
    ids = _sec_host_tool_ids(req)
    if not ids:
        ids = _sec_host_tool_active_ids()
    if not ids:
        return {
            "ok": True,
            "allowed": False,
            "reason": "No host tool is active here.",
            "changes": [],
        }
    all_changes = []
    all_packages = []
    for ident in ids:
        spec = SEC_HOST_TOOL_SPECS[ident]
        packages = tuple(p for p in spec["packages"] if _sec_host_tool_package_installed(p))
        all_packages.extend(packages)
        all_changes.append("Remove %s" % spec["name"])
        if spec["units"]:
            all_changes.append("Stop and mask: %s" % ", ".join(spec["units"]))
        if packages:
            all_changes.append(
                "Remove package%s: %s" % ("" if len(packages) == 1 else "s", ", ".join(packages))
            )
        else:
            all_changes.append(
                "No Debian/Ubuntu package is fixed for this tool; stop, disable and mask its units"
            )

    removals = []
    fixed = frozenset(all_packages)
    if all_packages:
        r = run([APT_GET, "-s", "remove", *fixed], timeout=60)
        if r.returncode != 0:
            return {
                "ok": True,
                "allowed": False,
                "reason": "apt could not preview package removal: %s"
                % ((r.stderr or r.stdout or "").strip()[-400:] or "unknown apt error"),
                "changes": all_changes,
            }
        sim = patch_parse_simulation(r.stdout or "")
        removals = [str(x.get("name") or "") for x in sim.get("removals") or [] if x.get("name")]
    other = sorted(set(removals) - fixed - SEC_HOST_PROTECTED_PACKAGES)
    if other:
        return {
            "ok": True,
            "allowed": False,
            "reason": "apt would also remove other packages: %s" % ", ".join(other),
            "changes": all_changes,
        }
    protected = sorted(set(removals) & SEC_HOST_PROTECTED_PACKAGES)
    if protected:
        return {
            "ok": True,
            "allowed": False,
            "reason": "apt would also remove network or SSH packages: %s" % ", ".join(protected),
            "changes": all_changes,
        }
    all_changes.append(
        "Then verify the package, process and units are gone. The provider can still reach disk and memory "
        "from outside. Nothing inside this server can prevent that."
    )
    return {
        "ok": True,
        "allowed": True,
        "reason": "",
        "changes": all_changes,
        "tools": ids,
        "removals": removals,
    }


def _sec_host_tool_state_read():
    try:
        data = json.loads(_patch_read_text(SEC_HOST_TOOL_STATE) or "{}")
        return data if isinstance(data, dict) else {}
    except OSError, ValueError:
        return {}


def _sec_host_tool_state_write(state):
    os.makedirs(os.path.dirname(SEC_HOST_TOOL_STATE), exist_ok=True)
    _patch_atomic_write(SEC_HOST_TOOL_STATE, json.dumps(state, indent=1, sort_keys=True) + "\n", 0o600)


def _sec_host_tool_apply(req):
    info = _sec_host_tool_check(req)
    if not info["allowed"]:
        die(info["reason"] or "This host tool is not safe to remove.")
    ids = list(info["tools"])
    state = _sec_host_tool_state_read()
    for ident in ids:
        if ident in state:
            continue
        spec = SEC_HOST_TOOL_SPECS[ident]
        state[ident] = {
            "units": _sec_host_tool_unit_states(spec["units"]),
            "packages": [p for p in spec["packages"] if _sec_host_tool_package_installed(p)],
            "masked": [],
        }
    _sec_host_tool_state_write(state)
    stopped = []
    masked = []
    for ident in ids:
        spec = SEC_HOST_TOOL_SPECS[ident]
        existing = [unit for unit in spec["units"] if _sec_host_tool_unit_exists(unit)]
        if existing:
            rc, _out, _err = _sec_cmd(
                [SYSTEMCTL, "disable", "--now", *existing],
                time.monotonic() + 30.0,
                cap=30.0,
            )
            if rc != 0:
                die(
                    "Stopped and disabled %s before a later step failed: %s"
                    % (", ".join(stopped) if stopped else "no units", spec["name"])
                )
            stopped.extend(existing)
            rc, _out, _err = _sec_cmd(
                [SYSTEMCTL, "mask", *existing],
                time.monotonic() + 30.0,
                cap=30.0,
            )
            if rc != 0:
                die(
                    "Stopped and disabled %s; package removal and masking are not finished."
                    % ", ".join(stopped)
                )
            masked.extend(existing)
            before = state.setdefault(ident, {})
            before["masked"] = sorted(set(before.get("masked") or []) | set(existing))
    _sec_host_tool_state_write(state)

    packages = sorted(
        {
            p
            for ident in ids
            for p in SEC_HOST_TOOL_SPECS[ident]["packages"]
            if _sec_host_tool_package_installed(p)
        }
    )
    if packages:
        _sec_host_tool_remove_wait(packages, stopped, masked)

    deadline = time.monotonic() + 5.0
    while True:
        process_gone = all(_sec_host_tool_processes_gone(SEC_HOST_TOOL_SPECS[i]) for i in ids)
        if process_gone or time.monotonic() >= deadline:
            break
        time.sleep(0.1)

    gone = []
    for ident in ids:
        spec = SEC_HOST_TOOL_SPECS[ident]
        package_gone = all(not _sec_host_tool_package_installed(p) for p in spec["packages"])
        process_gone = _sec_host_tool_processes_gone(spec)
        existing = [u for u in spec["units"] if u in (state.get(ident, {}).get("units") or {})]
        unit_gone = all(_sec_host_tool_unit_gone(u) for u in existing) if existing else True
        if package_gone and process_gone is not False and unit_gone:
            gone.append(spec["name"])
    if len(gone) != len(ids):
        pending = [
            SEC_HOST_TOOL_SPECS[ident]["name"]
            for ident in ids
            if SEC_HOST_TOOL_SPECS[ident]["name"] not in gone
        ]
        die(
            "host tool removal is partly complete; package, process or unit still present: %s"
            % ", ".join(pending)
        )
    names = ", ".join(gone)
    return "Removed %s. Package, process and unit checks are gone." % names


def _sec_host_tool_undo(req):
    state = _sec_host_tool_state_read()
    ids = _sec_host_tool_ids(req)
    if not ids:
        ids = list(state.keys())
    ids = [i for i in ids if i in state]
    if not ids:
        return "No host tool removal needs undoing."
    restored = []
    for ident in ids:
        if ident not in SEC_HOST_TOOL_SPECS:
            continue
        spec = SEC_HOST_TOOL_SPECS[ident]
        before = state.get(ident) or {}
        masked = [u for u in (before.get("masked") or []) if u in spec["units"]]
        if masked:
            rc, _out, _err = _sec_cmd(
                [SYSTEMCTL, "unmask", *masked],
                time.monotonic() + 30.0,
                cap=30.0,
            )
            if rc != 0:
                die("could not unmask %s units" % spec["name"])
        packages = list(before.get("packages") or [])
        if packages:
            try:
                _mounts_packages(packages, [])
            except _MountsStepError as e:
                die("could not install %s again: %s" % (spec["name"], e))
        for unit, unit_state in (before.get("units") or {}).items():
            if unit_state.get("enabled"):
                _sec_cmd([SYSTEMCTL, "enable", unit], time.monotonic() + 30.0, cap=30.0)
            if unit_state.get("active"):
                _sec_cmd([SYSTEMCTL, "start", unit], time.monotonic() + 30.0, cap=30.0)
        state.pop(ident, None)
        restored.append(spec["name"])
    _sec_host_tool_state_write(state)
    return "Installed again: %s. Previous enabled/running unit state is restored." % ", ".join(restored)


def _sec_fix_auto_updates_check(_req):
    if PATCH_IN_CONTAINER:
        allowed = False
        reason = "OpsDesk's container has no Debian/Ubuntu package manager for this server."
    else:
        distro, _kv = _patch_distro()
        allowed = distro in ("debian", "ubuntu")
        reason = "This server is not Debian or Ubuntu." if not allowed else ""
    return {
        "ok": True,
        "allowed": allowed,
        "reason": reason,
        "changes": []
        if not allowed
        else [
            "Install unattended-upgrades if the package is missing",
            "Turn on automatic updates for security fixes only",
            "Leave reboot times, excluded packages and containers as they are "
            "(a server with no update policy yet never reboots by itself)",
        ],
    }


# The lines of 51opsdesk-patching that say whether, and which, updates install by themselves.
_SEC_OS_UPDATE_LINES = re.compile(
    r"(?m)^(?:APT::Periodic::[^\n]*\n|Unattended-Upgrade::Origins-Pattern \{\n(?:\t[^\n]*\n)*\};\n)"
)


def _sec_set_os_updates(mode):
    """Automatic OS updates for security fixes only, or off. Nothing else of this server's policy
    changes: exclusions, reboot, update window and container stacks stay, and no timer is added."""
    distro, _kv = _patch_distro()
    text = patch_render_apt_conf({"os_updates": mode, "auto_reboot": "never"}, distro)
    old = _patch_read_text(PATCH_APT_CONF)
    if old is not None:
        kept = _SEC_OS_UPDATE_LINES.sub("", old).rstrip("\n")
        text = kept + "\n" + "".join(_SEC_OS_UPDATE_LINES.findall(text))
    try:
        _patch_backup([PATCH_APT_CONF])
        _patch_atomic_write(PATCH_APT_CONF, text)
    except OSError as e:
        die("the update settings could not be written: %s" % e)
    _patch_systemctl_best_effort("restart", "apt-daily-upgrade.timer")


def _sec_fix_auto_updates_apply(_req):
    info = _sec_fix_auto_updates_check(_req)
    if not info["allowed"]:
        die(info["reason"])
    if not os.path.exists(UNATTENDED_UPGRADE):
        try:
            _mounts_packages(["unattended-upgrades"], [])
        except _MountsStepError as e:
            die("unattended-upgrades could not be installed: %s" % e)
    if not os.path.exists(UNATTENDED_UPGRADE):
        die("unattended-upgrades could not be installed")
    _sec_set_os_updates("security")
    return "Security-only unattended upgrades are on."


def _sec_fix_auto_updates_undo(_req):
    if PATCH_IN_CONTAINER:
        die("OpsDesk's container does not manage this server's update policy.")
    _sec_set_os_updates("off")
    return "Automatic security updates are off again."


# -- the firewall and fail2ban fixes
def _sec_f2b_ours():
    return (_patch_read_text(SEC_F2B_CONF) or "").startswith(SEC_FW_MARKER)


def _sec_fw_state():
    """What OpsDesk's own firewall lets in, or {} when it is not on."""
    nft = _sec_which("nft")
    if not nft or _sec_cmd([nft, "list", "table", "inet", "opsdesk"], time.monotonic() + 4)[0] != 0:
        return {}
    m = re.search(r"(?m)^# allowed: (.*)$", _patch_read_text(SEC_FW_CONF) or "")
    return {"ports": m.group(1).split() if m else []}


def _sec_fw_ports(ssh_ports):
    """["22/tcp", ...]: what answers from outside now, always with SSH; None when it can't be read."""
    rows = _sec_ports(time.monotonic() + 5)
    if rows is None:
        return None
    have = {(int(r["port"]), r["proto"]) for r in rows} | {(p, "tcp") for p in ssh_ports}
    return ["%d/%s" % x for x in sorted(have)]


def _sec_fw_ssh_ports():
    ports = set()
    sshd = _sec_which("sshd")
    if sshd:
        _rc, out, _err = _sec_cmd([sshd, "-T"], time.monotonic() + 5)
        ports |= {int(x) for x in re.findall(r"(?mi)^port (\d+)$", out)}
    here = os.environ.get("SSH_CONNECTION", "").split()
    if len(here) == 4 and here[3].isdigit():
        ports.add(int(here[3]))
    return ports


def _sec_blocking_on(deadline):
    if _sec_fail2ban(deadline).get("active"):
        return True
    rc, _out, _err = _sec_cmd([SYSTEMCTL, "is-active", "crowdsec"], deadline, cap=3.0)
    return rc == 0


def _sec_vpn_net(req):
    try:
        return str(ipaddress.ip_network(str(req.get("vpn") or "")))
    except ValueError:
        die("the VPN's network is missing from the request")


def _sec_fix_f2b_check(_req):
    on = _sec_blocking_on(time.monotonic() + SEC_BUDGET_SECS)
    reason = "OpsDesk's own container has no SSH server to protect." if PATCH_IN_CONTAINER else ""
    if not reason and not _sec_fw_ssh_ports():
        reason = "No SSH server settings were found here, so there is nothing for fail2ban to watch."
    changes = [] if on else [
        "Install fail2ban and block an address for an hour after 5 failed SSH sign-ins in 10 minutes, "
        "longer each time it comes back",
        "Block an address on every port for a week when it keeps coming back",
        "Never block your VPN or OpsDesk",
    ]  # fmt: skip
    return {"ok": True, "allowed": not reason, "reason": reason, "changes": changes}


def _sec_f2b_remove():
    m = re.search(r"(?m)^# was: (\w+)$", _patch_read_text(SEC_F2B_CONF) or "")
    os.unlink(SEC_F2B_CONF)
    verb = ["restart", "fail2ban"] if m and m.group(1) == "active" else ["disable", "--now", "fail2ban"]
    run([SYSTEMCTL, *verb], timeout=60)


def _sec_fix_f2b_apply(req):
    info = _sec_fix_f2b_check(req)
    if not info["allowed"]:
        die(info["reason"])
    if not info["changes"]:
        return "Repeated wrong sign-ins are already blocked here."
    if os.path.lexists(SEC_F2B_CONF) and not _sec_f2b_ours():
        die("a different %s already exists; OpsDesk will not overwrite it" % SEC_F2B_CONF)
    friends = ["127.0.0.0/8", "::1", _sec_vpn_net(req)]
    here = os.environ.get("SSH_CONNECTION", "").split()
    if here and here[0] not in friends:
        friends.append(str(_sec_ip(here[0])))
    # Looked at before installing, which may start it: an undo leaves it as it was.
    was = "active" if _sec_fail2ban(time.monotonic() + 5).get("active") else "off"
    try:
        _mounts_packages(["fail2ban", "python3-systemd", "nftables"], [])
    except _MountsStepError as e:
        die("fail2ban could not be installed: %s" % e)
    text = (
        SEC_FW_MARKER + "\n# was: %s\n"
        "[DEFAULT]\nignoreip = %s\nbantime = 1h\nfindtime = 10m\nmaxretry = 5\nbantime.increment = true\n"
        "banaction = nftables\nbanaction_allports = nftables[type=allports]\n\n"
        "[sshd]\nenabled = true\nbackend = systemd\nport = %s\n\n"
        "[recidive]\nenabled = true\nbackend = auto\nlogpath = /var/log/fail2ban.log\n"
        "bantime = 1w\nfindtime = 1d\n"
        % (was, " ".join(friends), ",".join(str(p) for p in sorted(_sec_fw_ssh_ports())))
    )
    _patch_atomic_write(SEC_F2B_CONF, text, 0o644)
    with open("/var/log/fail2ban.log", "a"):  # the second jail reads it from the start
        pass
    run([SYSTEMCTL, "enable", "fail2ban"], timeout=60)
    run([SYSTEMCTL, "restart", "fail2ban"], timeout=60)
    jails = []
    for _ in range(15):
        jails = _sec_fail2ban(time.monotonic() + 5).get("jails") or []
        if {"sshd", "recidive"} <= set(jails):
            return "fail2ban is on. Repeated wrong SSH sign-ins are now blocked."
        time.sleep(1)
    why = run(["journalctl", "-u", "fail2ban", "-n", "4", "-o", "cat", "--no-pager"], timeout=20).stdout
    _sec_f2b_remove()
    die("fail2ban did not start, so it was turned off again: %s" % _sec_clean_text(why, 240))


def _sec_fix_f2b_undo():
    if not _sec_f2b_ours():
        die("fail2ban was not set up by OpsDesk here, so there is nothing to undo")
    _sec_f2b_remove()
    return "fail2ban is off again."


def _sec_fw_refusal():
    if PATCH_IN_CONTAINER:
        return "This is OpsDesk's own container. Set a firewall on the server it runs on."
    if shutil.which("pveversion"):
        return "This is a Proxmox server. Use Proxmox's own firewall, which knows its cluster and guests."
    for unit in ("nfs-server", "k3s", "k3s-agent", "kubelet"):
        if _sec_cmd([SYSTEMCTL, "is-active", unit], time.monotonic() + 3)[0] == 0:
            return "%s runs here and uses ports that change, so OpsDesk can't choose safely." % unit
    kind = _sec_firewall(time.monotonic() + 8)
    if kind not in ("none", "opsdesk", "unknown"):
        return "Another firewall is already on here (%s)." % kind
    return ""


def _sec_port_words(ports):
    return ", ".join("%s (%s)" % tuple(p.split("/")) for p in ports)


def _sec_fix_fw_check(req):
    reason = _sec_fw_refusal()
    ssh = _sec_fw_ssh_ports()
    if not reason and not ssh:
        reason = "The SSH port could not be read, so a firewall could lock OpsDesk out."
    ports = _sec_fw_ports(ssh)
    if not reason and ports is None:
        reason = "The open ports could not be read (ss did not answer)."
    now, changes = _sec_fw_state(), []
    if not reason:
        new = [p for p in ports if p not in now.get("ports", [])]
        if now:
            changes = ["Also let in: %s" % _sec_port_words(new)] if new else []
        else:
            changes = [
                "Turn on a firewall that lets in only what answers today: %s" % _sec_port_words(ports),
                "Keep the VPN, Docker's own ports, ping and this server's outgoing traffic as they are",
                "Test a new connection, and turn the firewall off again by itself if that fails",
            ]
            changes += _sec_fix_f2b_check(req)["changes"]
    return {"ok": True, "allowed": not reason, "reason": reason, "changes": changes, "ports": ports or []}


def _sec_fw_text(ports, vpn_dev, home):
    def of(proto):
        return ", ".join(p.split("/")[0] for p in ports if p.endswith("/" + proto))

    rules = [
        "ct state established,related accept",
        'iifname { "lo", "%s", "opsdesk-*", "docker*", "br-*", "virbr*", "lxc*", "podman*" } accept'
        % vpn_dev,
        "meta l4proto { icmp, ipv6-icmp, igmp } accept",
        "udp dport { 68, 546 } accept",
    ]
    rules += ["ip saddr %s accept" % home] if home else []
    rules += ["%s dport { %s } accept" % (x, of(x)) for x in ("tcp", "udp") if of(x)]
    return (
        SEC_FW_MARKER
        + "\n# Only traffic to this server itself; forwarded traffic (Docker, an exit node) is not touched.\n"
        "# allowed: %s\ntable inet opsdesk\ndelete table inet opsdesk\n"
        "table inet opsdesk {\n  chain input {\n    type filter hook input priority 10; policy drop;\n"
        "%s  }\n}\n" % (" ".join(ports), "".join("    %s\n" % r for r in rules))
    )


def _sec_fw_off():
    run([SYSTEMCTL, "disable", "--now", SEC_FW_UNIT], timeout=30)
    nft = _sec_which("nft")
    if nft:
        run([nft, "delete", "table", "inet", "opsdesk"], timeout=20)
    for path in (SEC_FW_CONF, SEC_FW_UNIT_FILE):
        for one in (path, path + ".before"):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(one)
    run([SYSTEMCTL, "daemon-reload"], timeout=30)


def _sec_fw_put_back(before, was_on):
    """The firewall as it was before this change. The automatic undo stays armed if that fails."""
    if not was_on:
        run([SYSTEMCTL, "disable", "--now", SEC_FW_UNIT], timeout=30)
        nft = _sec_which("nft")
        if nft:
            run([nft, "delete", "table", "inet", "opsdesk"], timeout=20)
    for path, text in before.items():
        if text is None:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
        else:
            _patch_atomic_write(path, text, 0o600 if path == SEC_FW_CONF else 0o644)
    run([SYSTEMCTL, "daemon-reload"], timeout=30)
    if was_on and run([SYSTEMCTL, "restart", SEC_FW_UNIT], timeout=30).returncode != 0:
        return
    run([SYSTEMCTL, "stop", SEC_FW_UNDO + ".timer"], timeout=20)


def _sec_fw_undo_code(before, was_on, brought_f2b):
    """What the automatic undo runs: the same as _sec_fw_put_back, as shell commands."""
    steps = [] if was_on else ["systemctl disable --now %s" % SEC_FW_UNIT]
    for path, text in before.items():
        steps.append("rm -f %s" % path if text is None else "cp -p %s.before %s" % (path, path))
    steps.append("systemctl daemon-reload")
    if was_on:
        steps.append("systemctl restart %s" % SEC_FW_UNIT)
    if brought_f2b:
        was_active = re.search(r"(?m)^# was: active$", _patch_read_text(SEC_F2B_CONF) or "")
        steps.append("rm -f %s" % SEC_F2B_CONF)
        steps.append("systemctl %s fail2ban" % ("restart" if was_active else "disable --now"))
    return "; ".join(steps)


def _sec_fix_fw_apply(req):
    info = _sec_fix_fw_check(req)
    if not info["allowed"]:
        die(info["reason"])
    if not info["changes"]:
        return "The firewall already lets in everything that answers here."
    was_on = bool(_sec_fw_state())
    vpn = ipaddress.ip_network(_sec_vpn_net(req))
    links = _lan_ip_json("addr", "show")
    dev = next(
        (x["ifname"] for x in links for a in x.get("addr_info") or []
         if a.get("local") and ipaddress.ip_address(a["local"]) in vpn),
        "",
    )  # fmt: skip
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", dev):
        die("this server's VPN connection was not found, so a firewall could lock OpsDesk out")
    if run([SYSTEMCTL, "is-active", SEC_FW_UNDO + ".timer"], timeout=20).stdout.strip() == "active":
        die("the last firewall change is still being tested; try again in three minutes")
    try:
        _mounts_packages(["nftables"], [])
    except _MountsStepError as e:
        die("nftables could not be installed: %s" % e)
    nft = _sec_which("nft")
    text = _sec_fw_text(info["ports"], dev, (_home_net() or {}).get("cidr") or "")
    # Tested under another name first: the working file is only replaced by rules nft accepts.
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(SEC_FW_CONF), prefix=".opsdesk-firewall-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        r = run([nft, "-c", "-f", tmp], timeout=20)
    finally:
        os.unlink(tmp)
    if r.returncode != 0:
        die("the firewall rules were refused, nothing changed: %s" % _sec_clean_text(r.stderr, 200))
    had_f2b = _sec_f2b_ours()
    if not was_on:
        try:
            _sec_fix_f2b_apply(req)  # first: it can take a while, and nothing is closed yet
        except BaseException:
            if not had_f2b and _sec_f2b_ours():
                _sec_f2b_remove()
            raise
    brought_f2b = not had_f2b and _sec_f2b_ours()
    before = {p: _patch_read_text(p) for p in (SEC_FW_CONF, SEC_FW_UNIT_FILE)}
    try:
        for path, old in before.items():
            if old is not None:
                _patch_atomic_write(path + ".before", old, 0o600 if path == SEC_FW_CONF else 0o644)
        _patch_atomic_write(SEC_FW_CONF, text, 0o600)
        _patch_atomic_write(
            SEC_FW_UNIT_FILE,
            SEC_FW_MARKER + "\n[Unit]\nDescription=OpsDesk VPN: firewall\nAfter=nftables.service\n\n"
            "[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=%s -f %s\n"
            "ExecStop=%s delete table inet opsdesk\n\n[Install]\nWantedBy=multi-user.target\n"
            % (nft, SEC_FW_CONF, nft),
            0o644,
        )
        run([SYSTEMCTL, "daemon-reload"], timeout=30)
        run([SYSTEMCTL, "stop", SEC_FW_UNDO + ".timer", SEC_FW_UNDO + ".service"], timeout=20)
        # The way back is armed before anything is closed.
        r = run(
            [SYSTEMD_RUN, "--on-active=180", "--unit=" + SEC_FW_UNDO, "--collect", "/bin/sh", "-c",
             _sec_fw_undo_code(before, was_on, brought_f2b)],
            timeout=20,
        )  # fmt: skip
        if r.returncode != 0:
            die("could not arm the automatic undo, so the firewall was left as it was")
        run([SYSTEMCTL, "enable", SEC_FW_UNIT], timeout=30)
        r = run([SYSTEMCTL, "restart", SEC_FW_UNIT], timeout=30)
        if r.returncode != 0 or not _sec_fw_state():
            die("the firewall did not start, so it was put back as it was")
    except BaseException:
        _sec_fw_put_back(before, was_on)
        if brought_f2b:
            _sec_f2b_remove()
        raise
    return "The firewall is on and lets in %s." % _sec_port_words(info["ports"])


def _sec_fix_fw_keep():
    r = run([SYSTEMCTL, "stop", SEC_FW_UNDO + ".timer"], timeout=20)
    if not _sec_fw_state():
        die("the firewall was already turned off again automatically, so there is nothing to keep")
    if r.returncode != 0:
        die("could not cancel the automatic undo")
    for path in (SEC_FW_CONF, SEC_FW_UNIT_FILE):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path + ".before")
    return "The firewall is kept."


def _sec_fix_fw_undo():
    if not _sec_fw_state() and not os.path.exists(SEC_FW_CONF):
        die("OpsDesk's firewall is not on here")
    run([SYSTEMCTL, "stop", SEC_FW_UNDO + ".timer"], timeout=20)
    _sec_fw_off()
    if _sec_f2b_ours():
        _sec_f2b_remove()
        return "The firewall and fail2ban are off again."
    return "The firewall is off again."


def _sec_fix_new(req, what, step):
    fw = what == "firewall_on"
    if step == "check":
        return (_sec_fix_fw_check if fw else _sec_fix_f2b_check)(req)
    if step == "apply":
        message = (_sec_fix_fw_apply if fw else _sec_fix_f2b_apply)(req)
    elif step == "undo":
        message = (_sec_fix_fw_undo if fw else _sec_fix_f2b_undo)()
    else:
        message = _sec_fix_fw_keep() if fw else "Nothing to keep."
    return {"ok": True, "message": message}


def cmd_sec_fix(_):
    req = _sec_request_json()
    what, step = str(req.get("what") or ""), str(req.get("step") or "")
    host_tool_what = what == "host_tools_remove" or what.startswith("host_tools_remove:")
    if (
        what
        not in (
            "ssh_keys_only",
            "rpcbind_off",
            "firewall_on",
            "fail2ban_on",
            "security_auto_updates",
        )
        and not host_tool_what
    ):
        die("unknown security fix")
    if step not in ("check", "apply", "keep", "undo"):
        die("fix step must be check, apply, keep or undo")
    if what == "security_auto_updates":
        with contextlib.nullcontext() if step == "check" else _patch_host_lock():
            if step == "check":
                print(json.dumps(_sec_fix_auto_updates_check(req)))
            elif step == "apply":
                print(
                    json.dumps(
                        {"ok": True, "what": what, "step": step, "message": _sec_fix_auto_updates_apply(req)}
                    )
                )
            elif step == "undo":
                print(
                    json.dumps(
                        {"ok": True, "what": what, "step": step, "message": _sec_fix_auto_updates_undo(req)}
                    )
                )
            else:
                print(
                    json.dumps(
                        {
                            "ok": True,
                            "what": what,
                            "step": "keep",
                            "kept": True,
                            "message": "Security automatic update settings are kept.",
                        }
                    )
                )
        return
    if host_tool_what:
        with contextlib.nullcontext() if step == "check" else _patch_host_lock():
            if step == "check":
                print(json.dumps(_sec_host_tool_check(req)))
            elif step == "apply":
                print(
                    json.dumps(
                        {
                            "ok": True,
                            "what": what,
                            "step": step,
                            "applied": True,
                            "message": _sec_host_tool_apply(req),
                        }
                    )
                )
            elif step == "undo":
                print(
                    json.dumps(
                        {
                            "ok": True,
                            "what": what,
                            "step": step,
                            "undone": True,
                            "message": _sec_host_tool_undo(req),
                        }
                    )
                )
            else:
                print(
                    json.dumps(
                        {
                            "ok": True,
                            "what": what,
                            "step": "keep",
                            "kept": True,
                            "message": "Host tool removal is kept.",
                        }
                    )
                )
        return
    if what in ("firewall_on", "fail2ban_on"):
        with contextlib.nullcontext() if step == "check" else _patch_host_lock():
            print(json.dumps({"what": what, "step": step, **_sec_fix_new(req, what, step)}))
        return
    if what == "rpcbind_off":
        if step == "check":
            print(json.dumps(_sec_fix_rpcbind_check()))
            return
        with _patch_host_lock():
            if step == "apply":
                print(json.dumps(_sec_fix_rpcbind_apply()))
            elif step == "undo":
                print(json.dumps(_sec_fix_rpcbind_undo()))
            else:
                print(
                    json.dumps(
                        {
                            "ok": True,
                            "what": what,
                            "step": "keep",
                            "kept": True,
                            "message": "Nothing to keep for rpcbind.",
                        }
                    )
                )
        return
    if step == "check":
        print(json.dumps(_sec_fix_ssh_check()))
        return
    with _patch_host_lock():
        if step == "apply":
            print(json.dumps(_sec_fix_ssh_apply()))
        elif step == "keep":
            print(json.dumps(_sec_fix_ssh_keep()))
        else:
            print(json.dumps(_sec_fix_ssh_undo()))


CMDS.update(
    {
        "patch-status": cmd_patch_status,
        "metrics": cmd_metrics,
        "drives-setup": cmd_drives_setup,
        "python-latest": cmd_python_latest,
        "holds-release": cmd_holds_release,
        "patch-dryrun": cmd_patch_dryrun,
        "patch-run": cmd_patch_run,
        "patch-result": cmd_patch_result,
        "patch-refresh": cmd_patch_refresh,
        "patch-policy-apply": cmd_patch_policy_apply,
        "patch-detect": cmd_patch_detect,
        "patch-adopt": cmd_patch_adopt,
        "stacks-status": cmd_stacks_status,
        "containers": cmd_containers,
        "update-notes": cmd_update_notes,
        "container-logs": cmd_container_logs,
        "container-act": cmd_container_act,
        "stack": cmd_stack,
        "docker-clean": cmd_docker_clean,
        "unit-restart": cmd_unit_restart,
        "stacks-update": cmd_stacks_update,
        "patch-reboot": cmd_patch_reboot,
        "patch-schedule-reboot": cmd_patch_schedule_reboot,
        "patch-cancel-reboot": cmd_patch_cancel_reboot,
        "pve-guests": cmd_pve_guests,
        "pve-snapshot": cmd_pve_snapshot,
        "pve-snapshot-delete": cmd_pve_snapshot_delete,
        "pve-rollback": cmd_pve_rollback,
        "pve-stats": cmd_pve_stats,
        "pve-power": cmd_pve_power,
        "pve-backup": cmd_pve_backup,
        "pve-guest": cmd_pve_guest,
        "pve-options": cmd_pve_options,
        "pve-content": cmd_pve_content,
        "pve-appliances": cmd_pve_appliances,
        "pve-tasks": cmd_pve_tasks,
        "pve-task-log": cmd_pve_task_log,
        "pve-do": cmd_pve_do,
        "pve-job": cmd_pve_job,
        "pve-set": cmd_pve_set,
        "pve-resize": cmd_pve_resize,
        "pve-schema": cmd_pve_schema,
        "pve-config": cmd_pve_config,
        "pve-config-set": cmd_pve_config_set,
        "pve-action": cmd_pve_action,
        "pve-firewall": cmd_pve_firewall,
        "pve-choices": cmd_pve_choices,
        "mount-browse": cmd_mount_browse,
        "mount-facts": cmd_mount_facts,
        "mount-apply-source": cmd_mount_apply_source,
        "mount-apply-dest": cmd_mount_apply_dest,
        "mount-check": cmd_mount_check,
        "mount-remount": cmd_mount_remount,
        "vpn-route": cmd_vpn_route,
        "vpn-link": cmd_vpn_link,
        "lan-scan": cmd_lan_scan,
        "lan-wake": cmd_lan_wake,
        "mount-remove-source": cmd_mount_remove_source,
        "mount-remove-dest": cmd_mount_remove_dest,
        "sec-crowdsec": cmd_sec_crowdsec,
        "sec-lookup": cmd_sec_lookup,
        "sec-unban": cmd_sec_unban,
        "sec-ban": cmd_sec_ban,
        "sec-fix": cmd_sec_fix,
    }
)
MUTATING.update(
    {
        "patch-dryrun",
        "patch-run",
        "patch-refresh",
        "patch-policy-apply",
        "patch-adopt",
        "stacks-update",
        "patch-reboot",
        "patch-schedule-reboot",
        "patch-cancel-reboot",
        "mount-apply-source",
        "mount-apply-dest",
        "mount-remove-source",
        "mount-remove-dest",
        "pve-snapshot",
        "pve-snapshot-delete",
        "pve-rollback",
        "pve-power",
        "pve-backup",
        "pve-do",
        "pve-set",
        "pve-resize",
        "pve-config-set",
        "pve-action",
        "vpn-route",
        "vpn-link",
        "mount-remount",
        "sec-unban",
        "sec-ban",
        "sec-fix",
    }
)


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
