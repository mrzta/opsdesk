"""Fake system for development and tests: stand-ins for `wg`, `systemctl`,
`ip` and `qrencode`.

Nothing here touches the real system. Everything lives under one sandbox directory
(OPSDESK_VPN_FAKE_ROOT, default ./.fake), laid out like an OpsDesk server:

  <root>/etc/wireguard/wg0.conf, configs/clients.txt, configs/*.conf
  <root>/etc/opsdesk-vpn/server.conf
  <root>/home/pi/configs/*.conf
  <root>/state.json            simulated runtime: handshakes, traffic, service state
  <root>/bin/<tool>            tiny wrappers that run this module as that tool

The real root helper (bin/opsdesk-vpn-helper) is pointed at these paths by
devtools/fake_helper.py, so its parsing and validation run unchanged.

  python3 devtools/fakesys.py seed [--root DIR] [--force] [--no-ipv6]
"""

from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve()
IFACE = "wg0"
NET = ipaddress.ip_network("10.8.0.0/24")
# Default IPv6 ULA prefix: a client's IPv6 address is this prefix plus its IPv4 address as two
# hex quartets: 10.8.0.2 -> fd11:5ee:bad:c0de::a08:2.
NET6, PREFIX6 = "fd11:5ee:bad:c0de::", 64
SERVER_IP = "10.8.0.1"
LAN_DEV, LAN_IP = "eth0", "192.168.1.10"
PORT = 51820
HOST = "vpn.example.net"  # RFC 2606 example domain: obviously not a real server
TOOLS = (
    "wg",
    "systemctl",
    "ip",
    "qrencode",
    "iptables",
    "wg-quick",
    "apt-cache",
    "needrestart",
    "tar",
)

# Fake Gitea release feed for the Updates page (1.5). The sandbox starts on
# 1.4.0; 1.5.0 installs cleanly, 1.6.0 is a pre-release whose health check
# fails (so the demo can show a rollback when pre-releases are included).
FAKE_RELEASES: list[dict[str, Any]] = [
    {
        "tag_name": "v1.4.0",
        "name": "OpsDesk VPN v1.4.0",
        "body": "Activity history and alerts.",
        "published_at": "2026-12-10T10:00:00Z",
        "prerelease": False,
        "draft": False,
        "assets": [],
    },
    {
        "tag_name": "v1.5.0",
        "name": "OpsDesk VPN v1.5.0",
        "body": "Release checks and Docker updates.",
        "published_at": "2026-12-12T10:00:00Z",
        "prerelease": False,
        "draft": False,
        "assets": [],
    },
    {
        "tag_name": "v1.6.0",
        "name": "OpsDesk VPN v1.6.0 (pre-release)",
        "body": "Demo pre-release.",
        "published_at": "2026-12-12T11:00:00Z",
        "prerelease": True,
        "draft": False,
        "assets": [],
    },
]


def fake_host_metrics(name, now, local_name="this server", app=False):
    """Believable `metrics` payload for the fake backend (demo and tests).

    uk-vps has a CPU spike with a hot PHP process; nas has a nearly full root disk;
    office-pc is a pretend Windows PC; other hosts are healthy. Unreachable hosts
    (oldpi) are handled by the caller.
    """
    import math as _math

    label = (name or "").lower()
    seed = int.from_bytes(__import__("hashlib").sha256(label.encode()).digest()[:2], "big")
    wave = 6 * _math.sin((int(now) + seed) / 70.0)
    if app or "office-pc" in label:
        cpu, mem_pct, load = round(14.0 + wave * 0.5, 1), 46.0, 1.2
        procs = [
            {"name": "Teams.exe", "cpu": 12.0, "mem": 610_000_000},
            {"name": "OUTLOOK.EXE", "cpu": 5.0, "mem": 380_000_000},
            {"name": "explorer", "cpu": 2.0, "mem": 120_000_000},
        ]
        mounts = [
            {
                "mount": "C:\\",
                "device": "C:",
                "total": 512_000_000_000,
                "used": 214_000_000_000,
                "free": 298_000_000_000,
                "pct": 41.8,
            },
            {
                "mount": "D:\\",
                "device": "D:",
                "total": 2_000_000_000_000,
                "used": 1_200_000_000_000,
                "free": 800_000_000_000,
                "pct": 60.0,
            },
        ]
        hostname, os_name, vcpus, ram = "OFFICE-PC", "Windows 11 Pro", 8, 16_000_000_000
        services: list[dict[str, Any]] = []
        return {
            "schema": 1,
            "ts": int(now),
            "host": {"name": hostname, "os": os_name, "vcpus": vcpus, "ram_total": ram,
                     "uptime": 3 * 86400},
            "cpu": round(max(0.0, min(100.0, cpu)), 1),
            "mem": {"used": int(ram * mem_pct / 100.0), "total": ram, "pct": round(mem_pct, 1)},
            "disk": {
                "root": mounts[0],
                "worst": max(mounts, key=lambda m: float(str(m["pct"]))),
                "mounts": mounts,
            },
            "load": {"one": round(load, 2), "five": round(load * 0.9, 2), "fifteen": round(load * 0.8, 2)},
            "processes": procs,
            "services": services,
            "network": [{"name": "Ethernet", "rx": 1_200_000_000, "tx": 310_000_000, "up": True}],
            "temperature": [{"name": "CPU", "celsius": 48.5}],
        }  # fmt: skip
    if "uk-vps" in label:
        cpu, mem_pct, load = round(93.0 + wave * 0.2, 1), 61.0, 3.8
        procs = [
            {"name": "reindex.php", "cpu": 72.0, "mem": 420_000_000, "app": "nextcloud"},
            {"name": "php-fpm", "cpu": 11.0, "mem": 180_000_000},
            {"name": "nginx", "cpu": 3.0, "mem": 40_000_000},
        ]
        mounts = [
            {
                "mount": "/",
                "device": "/dev/vda2",
                "total": 200_000_000_000,
                "used": 104_000_000_000,
                "free": 96_000_000_000,
                "pct": 52.0,
            }
        ]
        hostname, os_name, vcpus, ram = "uk-vps", "Debian 13 (trixie)", 4, 8_000_000_000
        services = [
            {"name": "nginx", "state": "active"},
            {"name": "docker", "state": "active"},
            {"name": "ssh", "state": "active"},
        ]
    elif "nas" in label:
        cpu, mem_pct, load = round(22.0 + wave, 1), 48.0, 0.9
        procs = [
            {"name": "smbd", "cpu": 12.0, "mem": 210_000_000},
            {"name": "dockerd", "cpu": 5.0, "mem": 140_000_000},
            {"name": "rsync", "cpu": 3.0, "mem": 30_000_000},
        ]
        mounts = [
            {
                "mount": "/",
                "device": "/dev/sda2",
                "total": 200_000_000_000,
                "used": 186_000_000_000,
                "free": 14_000_000_000,
                "pct": 93.0,
            },
            {
                "mount": "/srv/data",
                "device": "/dev/sdb1",
                "total": 8_000_000_000_000,
                "used": 3_100_000_000_000,
                "free": 4_900_000_000_000,
                "pct": 39.0,
            },
        ]
        hostname, os_name, vcpus, ram = "nas", "Debian 13 (trixie)", 4, 8_000_000_000
        services = [
            {"name": "nginx", "state": "active"},
            {"name": "docker", "state": "active"},
            {"name": "ssh", "state": "active"},
        ]
    else:
        cpu, mem_pct, load = round(18.0 + wave, 1), 42.0, 0.7
        procs = [
            {"name": "python3", "cpu": 6.0, "mem": 90_000_000},
            {"name": "nginx", "cpu": 4.0, "mem": 40_000_000},
            {"name": "wg", "cpu": 1.0, "mem": 12_000_000},
        ]
        mounts = [
            {
                "mount": "/",
                "device": "/dev/vda2",
                "total": 152_000_000_000,
                "used": 58_000_000_000,
                "free": 94_000_000_000,
                "pct": 38.0,
            }
        ]
        hostname = local_name if name in ("", "local") else name
        os_name, vcpus, ram = "Debian 13 (trixie)", 4, 8_000_000_000
        services = [
            {"name": "nginx", "state": "active"},
            {"name": "docker", "state": "active"},
            {"name": "ssh", "state": "active"},
            {"name": "wg-quick@wg0", "state": "active"},
        ]
    return {
        "schema": 1,
        "ts": int(now),
        "host": {"name": hostname, "os": os_name, "vcpus": vcpus, "ram_total": ram, "uptime": 5 * 86400},
        "cpu": round(max(0.0, min(100.0, cpu)), 1),
        "mem": {"used": int(ram * mem_pct / 100.0), "total": ram, "pct": round(mem_pct, 1)},
        "disk": {
            "root": mounts[0],
            "worst": max(mounts, key=lambda m: float(str(m["pct"]))),
            "mounts": mounts,
        },
        "load": {"one": round(load, 2), "five": round(load * 0.9, 2), "fifteen": round(load * 0.8, 2)},
        "processes": procs,
        "services": services,
    }


# Seven peers covering every state the UI has to show, both tunnel types and (by default)
# IPv6 on. Addresses are from the documentation ranges (RFC 5737 / RFC 3849) or the default
# ULA prefix, never real hosts.
#   kind: active (handshakes every ~2 min, traffic flowing), idle (last handshake long ago),
#         never (never connected), disabled (switched off)
SEED_PEERS = [
    # name,       kind,       endpoint,                     rx/s,  tx/s,  rx base,        tx base,       profile
    ("phone", "active", "[2001:db8:41::7]:51744", 9_000, 2_100, 1_842_000_000, 312_000_000, "full"),
    ("laptop", "active", "198.51.100.7:40213", 48_000, 7_500, 9_310_000_000, 1_204_000_000, "full"),
    ("router", "active", "198.51.100.7:51820", 1_200, 1_100, 402_000_000, 388_000_000, "split"),
    ("nas", "active", "192.168.1.50:51820", 210_000, 3_000, 61_900_000_000, 740_000_000, "split"),
    ("tablet", "idle", "203.0.113.99:1024", 0, 0, 220_400_000, 31_800_000, "full"),
    ("office-pc", "disabled", "", 0, 0, 0, 0, "full"),
    ("old-phone", "never", "", 0, 0, 0, 0, "full"),
    ("tv", "active", "198.51.100.7:55000", 30_000, 4_000, 520_000_000, 92_000_000, "full"),
    ("camera", "flapping", "203.0.113.50:41800", 20_000, 2_000, 120_000_000, 20_000_000, "full"),
]


# ------------------------------------------------------------------ sandbox + state
def root_dir(root: str | os.PathLike[str] | None = None) -> Path:
    return Path(root or os.environ.get("OPSDESK_VPN_FAKE_ROOT") or HERE.parent.parent / ".fake").resolve()


class Sandbox:
    def __init__(self, root: str | os.PathLike[str] | None = None):
        self.root = root_dir(root)
        self.wg = self.root / "etc" / "wireguard"
        self.configs = self.wg / "configs"
        self.wgconf = self.wg / (IFACE + ".conf")
        self.clients_txt = self.configs / "clients.txt"
        self.server_conf = self.root / "etc" / "opsdesk-vpn" / "server.conf"
        self.home = self.root / "home" / "pi"
        self.bin = self.root / "bin"
        self.state_file = self.root / "state.json"

    @contextlib.contextmanager
    def state(self):
        """Read-modify-write state.json under an exclusive lock."""
        self.root.mkdir(parents=True, exist_ok=True)
        with open(self.root / ".state.lock", "w") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX)
            st = json.loads(self.state_file.read_text()) if self.state_file.exists() else {}
            yield st
            tmp = self.state_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(st, indent=1))
            os.replace(tmp, self.state_file)


def key() -> str:
    """A WireGuard-shaped key (32 random bytes, base64). Not a usable curve25519 pair."""
    return base64.b64encode(secrets.token_bytes(32)).decode()


def ip_dec(ip: str) -> int:
    return int(ipaddress.ip_address(ip))


def ip6_of(ip: str) -> str:
    """The IPv6 address for this IPv4 address (IPv4 in hex)."""
    h = "%08x" % ip_dec(ip)
    return str(ipaddress.IPv6Address(f"{NET6}{h[:4].lstrip('0')}:{h[4:].lstrip('0')}"))


# ------------------------------------------------------------------ seeding
def seed(root=None, force=False, now=None, ipv6=True) -> Path:
    sb = Sandbox(root)
    if sb.state_file.exists() and not force:
        return sb.root
    now = int(now or time.time())
    for d in (sb.configs, sb.server_conf.parent, sb.home / "configs", sb.bin):
        d.mkdir(parents=True, exist_ok=True)
    net6 = f"{NET6}/{PREFIX6}" if ipv6 else ""
    sb.server_conf.write_text(
        f"INTERFACE={IFACE}\nPORT={PORT}\nHOST={HOST}\nSUBNET={NET}\nSUBNET6={net6}\n"
        f"LAN_INTERFACE={LAN_DEV}\nMTU=1420\nDNS1=10.8.0.1\nDNS2=\nKEEPALIVE=\n"
        f'CLIENT_ALLOWED_IPS="0.0.0.0/0, ::0/0"\nPROFILE_HOME={sb.home}\n'
    )
    priv, pub = key(), key()
    sb.wgconf.write_text(
        f"[Interface]\nPrivateKey = {priv}\nAddress = {SERVER_IP}/{NET.prefixlen}\nMTU = 1420\nListenPort = {PORT}\n"
        # Hand-made client-to-client rule, as on homeserver before the app owned it:
        # wg-quick runs PostUp at interface start, after Docker's chains exist.
        f"PostUp = iptables -I DOCKER-USER -i {IFACE} -o {IFACE} -j ACCEPT\n"
        f"PostDown = iptables -D DOCKER-USER -i {IFACE} -o {IFACE} -j ACCEPT\n"
    )
    sb.clients_txt.write_text("")
    for f in sb.configs.glob("*.conf"):
        f.unlink()
    for f in (sb.home / "configs").glob("*.conf"):
        f.unlink()
    with sb.state() as st:
        st.clear()
        st.update(
            {
                "fake": True,
                "installed_version": "1.4.0",
                "health_fail": False,
                "server_pub": pub,
                "wg_active": True,
                "ipv6": ipv6,
                "started": now - 5 * 86400 - 3 * 3600,  # interface up 5 d 3 h
                "dns_active": True,
                "peers": {},
                # Simulated iptables state (per table), mimicking homeserver:
                # Docker's FORWARD jumps, the forward/NAT rules, and the
                # hand-made client-to-client rule PostUp inserted in DOCKER-USER.
                "chains": {
                    "filter/FORWARD": [["-j", "DOCKER-USER"], ["-j", "DOCKER-FORWARD"]],
                    "filter/DOCKER-USER": [["-i", IFACE, "-o", IFACE, "-j", "ACCEPT"]],
                    "filter/DOCKER-FORWARD": [],
                    "nat/POSTROUTING": [["-s", str(NET), "-o", LAN_DEV, "-j", "MASQUERADE"]],
                },
            }
        )
    for i, (name, kind, endpoint, rrx, rtx, brx, btx, profile) in enumerate(SEED_PEERS):
        created = now - ((300 if name == "old-phone" else 60 - i * 7) * 86400)
        pk = add_client(sb, name, created=created, profile=profile)
        with sb.state() as st:
            p = st["peers"][pk]
            p.update({"endpoint": endpoint, "rate_rx": rrx, "rate_tx": rtx, "base_rx": brx, "base_tx": btx})
            if kind == "active":
                p["active"] = True
                p["phase"] = i * 17
            elif kind == "flapping":
                p["flapping"] = True
            elif kind == "idle":
                p["last_hs"] = now - 3 * 86400 - 4 * 3600
            elif kind == "disabled":
                p["last_hs"] = now - 9 * 86400
                p["endpoint"] = "198.51.100.200:61002"
        if kind == "disabled":
            set_disabled(sb, name, True)
    # App metadata for the demo: every device type, notes/owners, and one temporary
    # client expiring tomorrow. Tests keep their own state dir; run-fake.sh points
    # OPSDESK_VPN_STATE at <fake root>/app-state.
    state_dir = Path(os.environ.get("OPSDESK_VPN_STATE") or (sb.root / "app-state"))
    state_dir.mkdir(parents=True, exist_ok=True)
    pubs = {c["name"]: c["pubkey"] for c in clients(sb)}
    demo_meta = {
        "phone": ("full", "full", "phone", "Everyday phone", "Alex", 0),
        "laptop": ("full", "full", "laptop", "Work laptop", "Alex", 0),
        "router": ("split", "split", "router", "Home gateway", "Home", 0),
        "nas": ("split", "split", "server", "Backups and media", "Home", 0),
        "tablet": ("full", "full", "tablet", "Kitchen tablet", "Alex", now + 86400),
        "office-pc": ("full", "full", "desktop", "Reception PC", "Office", 0),
        "old-phone": ("full", "full", "phone", "Old spare", "Alex", 0),
        "tv": ("full", "full", "tv", "Living room TV", "Home", 0),
        "camera": ("full", "full", "other", "Front door camera", "Home", 0),
    }
    meta_entries = {}
    for name, (profile, tunnel, dtype, note, owner, expires) in demo_meta.items():
        if name not in pubs:
            continue
        meta_entries[name] = {
            "tunnel": tunnel,
            "source": "added" if tunnel == profile else "set",
            "pubkey": pubs[name],
            "updated": now,
            "type": dtype,
            "type_source": "set",
            "note": note,
            "owner": owner,
            "expires_at": expires,
            "expired_at": 0,
        }
    demo_places = {
        "198.51.100.7": "Home",
        "192.168.1.50": "Home",
        "203.0.113.99": "Mobile network",
        "203.0.113.50": "Office",
        "198.51.100.200": "Office",
        "2001:db8:41::7": "Mobile network",
    }
    meta_path = state_dir / "clients.json"
    meta_path.write_text(
        json.dumps({"version": 1, "clients": meta_entries, "places": demo_places}, indent=1, sort_keys=True)
    )
    with contextlib.suppress(OSError):
        meta_path.chmod(0o600)
    # DNS for VPN clients (dnsmasq): configured, so the DNS page shows it running ("Update
    # lists now" fills the demo blocklist). The tablet's config still points at public DNS
    # (the stale-DNS finding).
    (sb.root / "etc" / "opsdesk-vpn").mkdir(parents=True, exist_ok=True)
    (sb.root / "etc" / "opsdesk-vpn" / "dnsmasq.conf").write_text("# demo\n")
    (sb.root / "etc" / "resolv.conf").write_text("nameserver 1.1.1.1\nnameserver 9.9.9.9\n")
    for _d in (sb.configs, sb.home / "configs"):
        _tablet = _d / "tablet.conf"
        if _tablet.exists():
            _tablet.write_text(
                _tablet.read_text().replace(f"DNS = {SERVER_IP}", "DNS = 94.140.14.14, 94.140.15.15")
            )
    # Fake binaries the helper calls directly.
    for name, content in {
        "dnsmasq": "#!/bin/sh\nexit 0\n",
        "ss": "#!/bin/sh\necho 'users:((\"dnsmasq\",pid=1,fd=1))'\n",
        # A test certificate for the last --domains value, from a made-up authority, named as lego does.
        "lego": "#!/bin/sh\n"
        "while [ $# -gt 0 ]; do case $1 in --domains) d=$2;; --path) p=$2;; esac; shift; done\n"
        '[ -n "$d" ] && [ -n "$p" ] || exit 0\n'
        'c="$p/certificates"; mkdir -p "$c"\n'
        'new() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 90 "$@"; }\n'
        '[ -f "$p/demo.crt" ] || new -subj "/CN=Demo CA" -out "$p/demo.crt" -keyout "$p/demo.key"\n'
        'new -CA "$p/demo.crt" -CAkey "$p/demo.key" -subj "/CN=$d" -addext "subjectAltName=DNS:$d,DNS:*.$d" '
        '-out "$c/_.$d.crt" -keyout "$c/_.$d.key"\n',
        "certbot": "#!/bin/sh\nexit 0\n",
    }.items():
        p = sb.bin / name
        p.write_text(content)
        p.chmod(0o755)

    write_wrappers(sb)
    return sb.root


def write_wrappers(sb: Sandbox) -> None:
    sb.bin.mkdir(parents=True, exist_ok=True)
    for tool in TOOLS:
        w = sb.bin / tool
        w.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I "{HERE}" --root "{sb.root}" {tool} "$@"\n')
        w.chmod(0o755)


# ------------------------------------------------------------------ WireGuard files
BLOCK_RE = r"^(?:#\[disabled\] )?### begin {n} ###\n(?:.*\n)*?(?:#\[disabled\] )?### end {n} ###\n"


def blocks(text: str):
    """(name, disabled, body-lines) for every client block in wg0.conf."""
    out = []
    for m in re.finditer(
        r"^(#\[disabled\] )?### begin (\S+) ###\n((?:.*\n)*?)(?:#\[disabled\] )?### end \2 ###$", text, re.M
    ):
        body = [ln.removeprefix("#[disabled] ") for ln in m.group(3).splitlines()]
        out.append((m.group(2), bool(m.group(1)), body))
    return out


def clients(sb: Sandbox):
    out = []
    for ln in sb.clients_txt.read_text().splitlines():
        p = ln.split()
        if len(p) >= 4:
            out.append({"name": p[0], "pubkey": p[1], "created": int(p[2]), "ipdec": int(p[3])})
    return out


def add_client(sb: Sandbox, name: str, created=None, profile="full") -> str:
    if any(c["name"] == name for c in clients(sb)):
        raise SystemExit(f"::: A client with this name ({name}) already exists")
    used = {c["ipdec"] for c in clients(sb)}
    ip = next(
        (str(h) for h in NET.hosts() if str(h) != SERVER_IP and ip_dec(str(h)) not in used),
        None,
    )
    if not ip:
        raise SystemExit("::: No free IP address left in the VPN subnet")
    priv, pub, psk = key(), key(), key()
    created = int(created or time.time())
    with sb.state() as st:
        server_pub = st["server_pub"]
        v6 = ip6_of(ip) if st.get("ipv6") else ""
        st["peers"][pub] = {
            "name": name,
            "endpoint": "",
            "base_rx": 0,
            "base_tx": 0,
            "rate_rx": 0,
            "rate_tx": 0,
        }
    allowed = f"{ip}/32" + (f",{v6}/128" if v6 else "")
    with open(sb.wgconf, "a") as f:
        f.write(
            f"### begin {name} ###\n[Peer]\nPublicKey = {pub}\nPresharedKey = {psk}\n"
            f"AllowedIPs = {allowed}\n### end {name} ###\n"
        )
    with open(sb.clients_txt, "a") as f:  # IPv4 only; IPv6 is derived
        f.write(f"{name} {pub} {created} {ip_dec(ip)}\n")
    address = f"{ip}/{NET.prefixlen}" + (f",{v6}/{PREFIX6}" if v6 else "")
    conf = (
        f"[Interface]\nPrivateKey = {priv}\nAddress = {address}\nDNS = {SERVER_IP}\n\n"
        f"[Peer]\nPublicKey = {server_pub}\nPresharedKey = {psk}\nEndpoint = {HOST}:{PORT}\n"
        "AllowedIPs = 0.0.0.0/0, ::0/0\n"
    )
    if profile == "split":
        conf = conf.replace(f"DNS = {SERVER_IP}\n", "").replace(
            f"Endpoint = {HOST}:{PORT}\nAllowedIPs = 0.0.0.0/0, ::0/0\n",
            f"Endpoint = {LAN_IP}:{PORT}\nAllowedIPs = {NET}\nPersistentKeepalive = 25\n",
        )
    for d in (sb.configs, sb.home / "configs"):
        (d / f"{name}.conf").write_text(conf)
        (d / f"{name}.conf").chmod(0o600)
    return pub


def set_disabled(sb: Sandbox, name: str, disabled: bool) -> None:
    text = sb.wgconf.read_text()
    m = re.search(BLOCK_RE.format(n=re.escape(name)), text, re.M)
    if not m:
        raise SystemExit(f"::: {name} does not exist")
    lines = [ln.removeprefix("#[disabled] ") for ln in m.group(0).splitlines()]
    if disabled:
        lines = ["#[disabled] " + ln for ln in lines]
    sb.wgconf.write_text(text[: m.start()] + "\n".join(lines) + "\n" + text[m.end() :])


# ------------------------------------------------------------------ tools
def peer_runtime(p: dict, st: dict, now: int):
    """(handshake, rx, tx) for a peer right now, with counters reset at interface start."""
    up = max(0, now - st["started"])
    if p.get("flapping"):
        # Comes online for 2 minutes and goes offline for 3, on a 5-minute cycle, so the
        # demo shows state changes every few minutes.
        cycle = now % 300
        hs = now - (cycle % 115) if cycle < 120 else now - 250
        return hs, p["base_rx"] + p["rate_rx"] * up, p["base_tx"] + p["rate_tx"] * up
    if p.get("active"):
        hs = now - (now + p.get("phase", 0)) % 115  # WireGuard rekeys about every 2 minutes
        return hs, p["base_rx"] + p["rate_rx"] * up, p["base_tx"] + p["rate_tx"] * up
    hs = p.get("last_hs", 0)
    if hs and hs < st["started"]:  # handshake before the last restart: the kernel forgot it
        return 0, 0, 0
    return hs, p["base_rx"], p["base_tx"]


def tool_wg(sb: Sandbox, args):
    if args[:1] in (["genkey"], ["genpsk"]):
        print(key())
        return
    if args[:1] == ["pubkey"]:  # not the real curve: a stable stand-in made from the private key
        print(base64.b64encode(hashlib.sha256(sys.stdin.read().strip().encode()).digest()).decode())
        return
    if args[:2] == ["syncconf", IFACE]:
        with sb.state() as st:  # peers the kernel would now know, forgetting those gone
            now_on = {
                dict(ln.split(" = ", 1) for ln in b if " = " in ln)["PublicKey"]: n
                for n, _, b in blocks(sb.wgconf.read_text())
            }
            for pub, n in now_on.items():
                st["peers"].setdefault(
                    pub, {"name": n, "endpoint": "", "base_rx": 0, "base_tx": 0, "rate_rx": 0, "rate_tx": 0}
                )
            for pub in [p for p in st["peers"] if p not in now_on]:
                del st["peers"][pub]
        return
    if args[:1] != ["show"] or len(args) < 3 or args[2] != "dump":
        raise SystemExit("fake wg only simulates: wg show <iface> dump")
    if args[1] != IFACE:
        raise SystemExit(f"Unable to access interface: No such device ({args[1]})")
    with sb.state() as st:
        if not st.get("wg_active"):
            sys.stderr.write(f"Unable to access interface {IFACE}: No such device\n")
            raise SystemExit(1)
        now = int(time.time())
        priv = re.search(r"^PrivateKey = (\S+)", sb.wgconf.read_text(), re.M)
        print(f"{priv.group(1) if priv else key()}\t{st['server_pub']}\t{PORT}\toff")
        for name, disabled, body in blocks(sb.wgconf.read_text()):
            if disabled:
                continue
            kv = dict(ln.split(" = ", 1) for ln in body if " = " in ln)
            p = st["peers"].get(kv["PublicKey"], {})
            hs, rx, tx = peer_runtime(p, st, now) if p else (0, 0, 0)
            endpoint = p.get("endpoint") if hs else ""
            keepalive = "25" if name in ("router", "nas") else "off"
            print(
                "\t".join(
                    [
                        kv["PublicKey"],
                        kv.get("PresharedKey", "(none)"),
                        endpoint or "(none)",
                        kv["AllowedIPs"],
                        str(hs),
                        str(rx),
                        str(tx),
                        keepalive,
                    ]
                )
            )


def systemd_time(ts: int) -> str:
    return time.strftime("%a %Y-%m-%d %H:%M:%S %Z", time.localtime(ts))


def tool_systemctl(sb: Sandbox, args):
    verb = args[0] if args else ""
    unit = next((a for a in args[1:] if not a.startswith("-")), "")
    with sb.state() as st:
        is_wg = unit == f"wg-quick@{IFACE}"
        is_dns = unit == "opsdesk-vpn-dns.service"
        if is_wg:
            active = bool(st.get("wg_active"))
        elif is_dns:
            active = bool(st.get("dns_active", True))
        else:
            active = False
        if verb == "is-active":
            print("active" if active else "inactive")
            if not active:
                raise SystemExit(3)
        elif verb == "show" and is_wg:
            print(f"ActiveState={'active' if active else 'inactive'}")
            print(f"SubState={'exited' if active else 'dead'}")
            print(f"ActiveEnterTimestamp={systemd_time(st['started']) if active else ''}")
            print("Result=success")
        elif verb in ("restart", "start") and is_wg:
            st["wg_active"] = True
            st["started"] = int(time.time())
            for p in st["peers"].values():  # counters reset with the interface
                p["base_rx"] = p["base_tx"] = 0
        elif verb in ("restart", "start") and is_dns:
            st["dns_active"] = True
        elif verb == "stop" and is_wg:
            st["wg_active"] = False
        elif verb == "stop" and is_dns:
            st["dns_active"] = False
        elif verb in ("enable", "disable", "daemon-reload", "start", "stop"):
            return
        else:
            raise SystemExit(f"fake systemctl does not simulate: {' '.join(args)}")


def tool_ip(sb: Sandbox, args):
    if "dev" in args and args[args.index("dev") + 1] == LAN_DEV:
        print(
            f"2: {LAN_DEV}    inet {LAN_IP}/24 brd 192.168.1.255 scope global {LAN_DEV}\\       valid_lft forever"
        )


def tool_iptables(sb: Sandbox, args):
    """Fake iptables: just enough of `-N/-F/-A/-I/-D/-C/-S` over state.json
    chains, keyed "<table>/<chain>". No real firewall is touched."""
    table = "filter"
    if args[:1] == ["-t"]:
        table, args = args[1], args[2:]
    if not args:
        raise SystemExit("fake iptables: no command")
    verb, rest = args[0], args[1:]
    with sb.state() as st:
        chains = st.setdefault(
            "chains", {"filter/FORWARD": [], "filter/DOCKER-USER": [], "nat/POSTROUTING": []}
        )
        chains.setdefault("nat/PREROUTING", [])

        def key(chain):
            return "%s/%s" % (table, chain)

        def fail(msg):
            sys.stderr.write("iptables: %s\n" % msg)
            raise SystemExit(1)

        if verb == "-N":
            if key(rest[0]) in chains:
                fail("Chain already exists")
            chains[key(rest[0])] = []
        elif verb == "-F":
            if key(rest[0]) not in chains:
                fail("No chain/target/match by that name")
            chains[key(rest[0])] = []
        elif verb == "-A":
            if key(rest[0]) not in chains:
                fail("No chain/target/match by that name")
            chains[key(rest[0])].append(rest[1:])
        elif verb == "-I":
            if key(rest[0]) not in chains:
                fail("No chain/target/match by that name")
            tail = rest[1:]
            pos = 1
            if tail and tail[0].isdigit():
                pos, tail = int(tail[0]), tail[1:]
            lst = chains[key(rest[0])]
            lst.insert(min(max(pos - 1, 0), len(lst)), tail)
        elif verb == "-D" and len(rest) == 2 and rest[1].isdigit():
            if not 0 < int(rest[1]) <= len(chains.get(key(rest[0]), [])):
                fail("Index of deletion too big")
            del chains[key(rest[0])][int(rest[1]) - 1]
        elif verb == "-D":
            if key(rest[0]) not in chains or rest[1:] not in chains[key(rest[0])]:
                fail("Bad rule (does a matching rule exist in that chain?)")
            chains[key(rest[0])].remove(rest[1:])
        elif verb == "-C":
            if key(rest[0]) not in chains or rest[1:] not in chains[key(rest[0])]:
                raise SystemExit(1)
        elif verb == "-S":
            if rest:  # one chain
                if key(rest[0]) not in chains:
                    fail("No chain/target/match by that name")
                print("-N %s" % rest[0])
                for rule in chains[key(rest[0])]:
                    print("-A %s %s" % (rest[0], " ".join(rule)))
            else:
                for k, rules in sorted(chains.items()):
                    if not k.startswith(table + "/"):
                        continue
                    name = k.split("/", 1)[1]
                    print("-N %s" % name)
                    for rule in rules:
                        print("-A %s %s" % (name, " ".join(rule)))
        else:
            fail("fake iptables does not simulate %s" % verb)


def tool_wgquick(sb: Sandbox, args):
    """Fake wg-quick: only `strip <iface>` (print the config without PostUp/Down)."""
    if args[:1] != ["strip"] or len(args) < 2 or args[1] != IFACE or not sb.wgconf.exists():
        sys.stderr.write("fake wg-quick: cannot strip %s\n" % " ".join(args))
        raise SystemExit(1)
    for ln in sb.wgconf.read_text().splitlines():
        if not ln.startswith(("PostUp", "PostDown")):
            print(ln)


FAKE_APT_SOURCES = {"libc6": "glibc", "libssl3t64": "openssl", "openssh-server": "openssh", "openssl": ""}


def tool_apt_cache(sb: Sandbox, args):
    """`apt-cache show --no-all-versions NAME…`: Package/Source stanzas for the demo packages."""
    if args[:1] != ["show"]:
        raise SystemExit(f"fake apt-cache does not simulate: {' '.join(args)}")
    for name in (a for a in args[1:] if not a.startswith("-")):
        if name not in FAKE_APT_SOURCES:
            sys.stderr.write("E: No packages found\n")
            continue
        src = FAKE_APT_SOURCES[name]
        print(f"Package: {name}")
        if src:
            print(f"Source: {src} (1.0-1)")
        print("Version: 1.0-1\n")


def tool_needrestart(sb: Sandbox, args):
    """`needrestart -b`: batch output with one outdated service and a current kernel."""
    if "-b" not in args:
        raise SystemExit(f"fake needrestart does not simulate: {' '.join(args)}")
    print("NEEDRESTART-VER: 3.6\nNEEDRESTART-KCUR: 6.12.38\nNEEDRESTART-KEXP: 6.12.38\nNEEDRESTART-KSTA: 1")
    print("NEEDRESTART-SVC: ssh.service")


def tool_tar(sb: Sandbox, args):  # noqa: ARG001 - the demo never extracts into /
    return


def tool_qrencode(sb: Sandbox, args):
    """Used only where the real qrencode is missing: a labelled placeholder, not a scannable code."""
    sys.stdin.read()
    sys.stdout.write(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><rect width="100" height="100" fill="#fff"/>'
        '<text x="50" y="54" font-size="9" text-anchor="middle" font-family="sans-serif">fake QR</text></svg>'
    )


# ------------------------------------------------------------------ demo ad blocking
DEMO_BLOCKED = ("ads.example.com", "tracker.example.net", "telemetry.example.org", "doubleclick.example")


def opt(args, *names):
    for n in names:
        if n in args:
            return args[args.index(n) + 1]
    return None


def main(argv):
    root = None
    if argv[:1] == ["--root"]:
        root, argv = argv[1], argv[2:]
    if not argv:
        raise SystemExit(__doc__)
    tool, args = argv[0], argv[1:]
    if tool == "seed":
        r = seed(
            opt(args, "--root") or root,
            force="--force" in args,
            ipv6="--no-ipv6" not in args,
        )
        print(f"fake WireGuard server ready in {r}")
        return
    sb = Sandbox(root)
    handlers = {
        "wg": tool_wg,
        "systemctl": tool_systemctl,
        "ip": tool_ip,
        "qrencode": tool_qrencode,
        "iptables": tool_iptables,
        "wg-quick": tool_wgquick,
        "apt-cache": tool_apt_cache,
        "needrestart": tool_needrestart,
        "tar": tool_tar,
    }
    if tool not in handlers:
        raise SystemExit(f"unknown tool {tool}")
    handlers[tool](sb, args)


if __name__ == "__main__":
    main(sys.argv[1:])
