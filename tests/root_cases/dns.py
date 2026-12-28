"""DNS as the devices see it, the DNS this server asks itself, and the internal names."""

import contextlib
import io
import json
import os
import re
import shutil
import socket
import subprocess
import tarfile
import threading
import time
import types

import pytest
from root_stubs import others
from root_tools import Both

from root_cases.dnsserver import unread

# Questions are answered by Answers, below. This only has to be found running, and to check a configuration.
START = (
    "import subprocess, sys; n = subprocess.DEVNULL; "
    'p = subprocess.Popen(["dnsmasq", "-c", "import time; time.sleep(120)", *sys.argv[2:]], '
    "executable=sys.executable, stdin=n, stdout=n, stderr=n); "
    'open(sys.argv[1], "w").write(str(p.pid))'
)
TOOLS = {
    "ss": "#!/bin/sh\necho 'users:((\"dnsmasq\",pid=1,fd=1))'\n",
    "dnsmasq": f"""#!/bin/sh
case "$*" in *--test*)
  [ ! -e "@ROOT@/refuse" ] || {{ echo "bad option" >&2; exit 1; }}
  exit 0 ;;
esac
exec "@PYTHON@" -c '{START}' "@ROOT@/run/opsdesk-vpn-dnsmasq.pid" "$@"
""",
}

# Neither the web part nor an app reads these, so the new helper leaves them out.
UNREAD = {
    "dns-status": ("dns_servers", "wg_subnet", "split_count"),
    "dns-bypass-status": (
        "dns1",
        "dns2",
        "vpn_dns",
        "stale_clients",
        "stale_count",
        "clients ip",
        "clients stale",
    ),
    "dns-check": ("vpn_address",),  # the detail says it
    "dns-save": ("override", "results"),
    "server-dns-status": ("dns_answering", "dns_detail", "symlink"),
    "server-dns-apply": ("nameservers", "via_local", "detail"),
    "zone-status": ("desired_auto", "manual_records"),
    "zone-enable": ("records",),
    "zone-reconcile": ("records",),
}


def old(h, root):
    others(h, "dns")
    unread(h)
    dispatch, query, names, save, system = (
        h.dispatch, h.dns_query, h.desired_zone_records, h.save_zone_state, vars(os)
    )  # fmt: skip

    def without_unread(argv):
        def answer(text):
            told = json.loads(text)
            for field in UNREAD.get(argv[0], ()):
                *inside, key = field.split()
                for part in told[inside[0]] if inside else [told]:
                    del part[key]
            h.out_write(json.dumps(told).encode())

        h.print = answer
        dispatch(argv)

    def plainly(*args, **more):
        """Python puts the number of an error before it, and a capital."""
        got = query(*args, **more)
        got["detail"] = re.sub(r"\[Errno \d+\] (\w)", lambda m: m[1].lower(), got["detail"])
        return got

    def small():
        """The old one made a name's letters small when it read the file, the new one before it writes it."""
        return sorted(
            ({**r, "domain": r["domain"].lower()} for r in names()),
            key=lambda r: (r["domain"], r["kind"], r["answer"]),
        )

    h.dispatch, h.dns_query, h.desired_zone_records = without_unread, plainly, small
    # An empty list of further domains is not written.
    h.save_zone_state = lambda st: save({k: v for k, v in st.items() if k != "extra" or v})
    # The backup's name ends in as many random digits as that of any other backup.
    h.os = types.ModuleType("os")
    vars(h.os).update(system, urandom=lambda n: os.urandom(4 if n == 3 else n))


# ---- a DNS server with good and bad answers


def dns_name(text: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in text.split(".") if p) + b"\0"


ASKED = b"\xc0\x0c"  # "the name in the question"


def rr(kind: int, data: bytes, name: bytes = ASKED, size: int | None = None) -> bytes:
    length = len(data) if size is None else size
    return name + kind.to_bytes(2, "big") + b"\0\1\0\0\1\x2c" + length.to_bytes(2, "big") + data


A = rr(1, bytes([192, 0, 2, 7]))
ALL = [
    A,
    rr(1, bytes([192, 0, 2, 8]), dns_name("other.example.net")),
    rr(28, bytes.fromhex("20010db8" + "00" * 11 + "01")),
    rr(5, b"\3www" + ASKED),
    rr(2, dns_name("ns.example.net")),
    rr(12, dns_name("")),
    rr(15, b"\0\x0a\4mail" + ASKED),
    rr(33, b"\0\1\0\2\x01\xbb\3sip" + ASKED),
    rr(6, b"\2ns" + ASKED + b"\4root" + ASKED + (2026122801).to_bytes(4, "big") + b"\0" * 16),
    rr(16, b"\5v=abc\0\3 de"),
    rr(16, "\x06gr\u00fc\u00df".encode()),
    rr(257, b"\0\5issueca.example"),
    rr(99, b"\1\2\3"),
    rr(1, b"\1\2\3"),  # an address of three bytes
]
# First label of the name: (code, records, how many it says there are).
REPLIES: dict[str, tuple[int, list[bytes], int]] = {
    "all": (0, ALL, len(ALL)),
    "none": (0, [], 0),
    "opsdesk-dns-check": (3, [], 0),
    "servfail": (2, [], 0),
    "refused": (5, [], 0),
    "odd": (4, [], 0),
    "fewer": (0, [A], 9),  # than it says
    "past": (0, [A, rr(1, b"\1\2\3\4", size=4000)], 2),  # an address that ends after the message
    "ends": (0, [A, ASKED + b"\0\1"], 2),
    "caa": (0, [rr(257, b"\0")], 1),
}


class Answers:
    """A DNS server on 127.0.0.1, over UDP and TCP. Its port is .env. only: the one name it looks up."""

    def __init__(self, only: str = ""):
        self.only = only
        while True:
            self.tcp, self.udp = socket.socket(), socket.socket(type=socket.SOCK_DGRAM)
            self.tcp.bind(("127.0.0.1", 0))
            try:
                self.udp.bind(self.tcp.getsockname())
                break
            except OSError:
                self.close()
        self.tcp.listen()
        self.env = {"SANDBOX_DNS_PORT": str(self.tcp.getsockname()[1])}
        for serve in (self.serve_udp, self.serve_tcp):
            threading.Thread(target=serve, daemon=True).start()

    def close(self) -> None:
        for s in (self.tcp, self.udp):
            with contextlib.suppress(OSError):
                s.shutdown(socket.SHUT_RDWR)
            s.close()

    def reply(self, query: bytes, over_tcp: bool) -> list[bytes]:
        asked = query[12:].split(b"\0", 1)[0]
        first = asked[1 : 1 + asked[0]].decode()
        code, records, count = REPLIES.get(first, (0, [A], 1))
        flags, id = 0x8180 | code, query[:2]
        if not over_tcp and (first in ("cut", "gone", "half") or self.only not in ("", first)):
            flags, records, count = flags | 0x0200, [], 0  # cut short: ask again over TCP
        whole = id + flags.to_bytes(2, "big") + b"\0\1" + count.to_bytes(2, "big") + b"\0\0\0\0" + query[12:]
        whole += b"".join(records)
        other = bytes([id[0] ^ 1, id[1]]) + whole[2:]
        if over_tcp and self.only not in ("", first):
            return []
        return {
            "stray": [b"", other, whole[:11], whole],  # the right one is the last
            "wrong": [other],
            "gone": [] if over_tcp else [whole],
            "broken": [whole[:20]],
            "silent": [],
        }.get(first, [whole])

    def serve_udp(self) -> None:
        with contextlib.suppress(OSError):
            while True:
                query, who = self.udp.recvfrom(4096)
                if not query:  # closed
                    return
                for message in self.reply(query, False):
                    self.udp.sendto(message, who)

    def serve_tcp(self) -> None:
        with contextlib.suppress(OSError):
            while True:
                conn, _ = self.tcp.accept()
                with conn, contextlib.suppress(OSError):
                    query = conn.recv(4096)[2:]
                    messages = self.reply(query, True)
                    half = b"\4half" in query
                    for message in messages:
                        conn.sendall((len(message) + 500 * half).to_bytes(2, "big") + message)


@contextlib.contextmanager
def dns(both: Both, only: str = ""):
    """DNS runs on this server, and answers. Gives the environment that says where."""
    answers = Answers(only)
    pids = [side.dir / "run" / "opsdesk-vpn-dnsmasq.pid" for side in (both.old, both.new)]
    try:
        for side in (both.old, both.new):
            conf = side.dir / "etc" / "opsdesk-vpn" / "dnsmasq.conf"
            subprocess.run([side.dir / "bin" / "dnsmasq", f"--conf-file={conf}"], check=True)
            side.calls()
        yield answers.env
    finally:
        answers.close()
        for pid in pids:
            subprocess.run(["kill", pid.read_text()], check=False)
            pid.unlink()


def edit(both: Both, rel: str, was: str, now: str) -> None:
    for side in (both.old, both.new):
        path = side.dir / rel
        text = path.read_text()
        assert re.search(was, text), f"{was} is not in {rel}"
        path.write_text(re.sub(was, now, text))


def given(both: Both, dns1: str, dns2: str = "") -> None:
    edit(both, "etc/opsdesk-vpn/server.conf", r"DNS1=.*\nDNS2=.*", f"DNS1={dns1}\nDNS2={dns2}")


def profile(name: str) -> str:
    return f"etc/wireguard/configs/{name}.conf"


def misused(both: Both, was: str, now: str, *argv: str, **env: str) -> None:
    """Both refuse, each in its own words: nothing but a root shell can ask for this."""
    for side, words in ((both.old, was), (both.new, now)):
        ok, _, why = side.ask(argv, b"", env)
        assert not ok and why == words, (side.name, why)


def saved_profiles(both: Both) -> None:
    """The profiles as they were before a change. The old helper saved those that change, the new one all."""
    found: list[dict[str, list[tuple]]] = []
    for side in (both.old, both.new):
        found.append({})
        for path in sorted((side.dir / "state" / "backups").glob("dns-rewrite-*")):
            assert path.stat().st_mode & 0o777 == 0o600
            with tarfile.open(fileobj=io.BytesIO(path.read_bytes()), mode="r:gz") as tar:
                for m in tar:
                    file = tar.extractfile(m)
                    assert file
                    text = side.plain(file.read().decode())
                    at = "home-configs/" if m.name.startswith("home-") else "wireguard/configs/"
                    name = at + m.name.removeprefix("home-") if side is both.old else m.name
                    found[-1].setdefault(name, []).append((m.mode, m.type, text))
            path.unlink()
    assert found[0] and all(found[1].get(name) == was for name, was in found[0].items())


# ---- the scenarios


def profiles(both: Both) -> None:
    both.ask("dns-status")
    both.ask("dns-bypass-status")
    edit(both, profile("phone"), "DNS = .*", "DNS = 10.8.0.1, home.example")  # a search domain
    edit(both, profile("laptop"), "DNS = .*", "dns=10.8.0.1,9.9.9.9  fd00::1")
    edit(both, profile("tv"), "DNS = .*\n", "")
    edit(both, profile("nas"), "(?m)^Address = .*", r"\g<0>\nDNS = 192.168.1.1")
    both.remove(profile("camera"))
    both.ask("dns-status")
    both.ask("dns-bypass-status")
    given(both, "9.9.9.9", "10.8.0.1")
    both.ask("dns-status")
    both.ask("dns-bypass-status")
    given(both, "")
    both.ask("dns-status")
    both.ask("dns-bypass-status")
    both.remove("etc/wireguard/configs/clients.txt")
    both.ask("dns-status")
    both.ask("dns-bypass-status")
    both.ask("dns-fix-stale")
    given(both, "9.9.9.9")
    both.ask("dns-fix-stale")


def no_vpn_yet(both: Both) -> None:
    for name in ("opsdesk-vpn/server.conf", "wireguard/configs/clients.txt", "wireguard/wg0.conf"):
        both.remove("etc/" + name)
    for command in ("dns-status", "dns-bypass-status", "dns-fix-stale", "zone-status"):
        both.ask(command)


def check(both: Both) -> None:
    with dns(both) as env:
        for name in (*REPLIES, "stray", "cut", "gone", "half", "wrong", "broken", ".EXAMPLE.com.", "a_b"):
            both.ask("dns-check", "127.0.0.1", name + ".example.com" * (name.isalpha()), **env)
        both.ask("dns-check", " 127.0.0.1 ", **env)
        both.ask("dns-check", "127.0.0.2", **env)  # nobody there
        both.ask("dns-check", "127.0.0.2", "all.example.com", **env)
        edit(both, "etc/opsdesk-vpn/server.conf", "(?m)^SUBNET=.*", "SUBNET=127.0.0.0/24")
        both.ask("dns-check", "127.0.0.1", **env)
        both.ask("dns-check", "127.0.0.1", "silent.example.com", **env)
    for bad in ((), ("::1",), ("dns.example",), ("",), ("1.2.3",), ("1.2.3.4\n5",)):
        both.ask("dns-check", *bad)
    for name in ("", "a..b", "a b", "x;y"):
        both.ask("dns-check", "127.0.0.1", name)
    was, now = (f"bad test name '{'a' * n}'" for n in (254, 80))  # a long one is cut in the message
    misused(both, was, now, "dns-check", "127.0.0.1", "a" * 254)


def save(both: Both) -> None:
    with dns(both) as env:
        both.ask("dns-save", "dns1=127.0.0.1", "dns2=none", "override=off", "test=example.com", **env)
        both.ask("dns-status")
        both.ask("dns-save", "dns1=127.0.0.1", "dns2=127.0.0.1", **env)
        both.ask("dns-save", "dns1=127.0.0.1", "dns2=-", "test=servfail.example.com", **env)
        both.ask("dns-save", "dns1=127.0.0.1", "dns2=127.0.0.2", **env)
        both.ask("dns-save", "dns1=127.0.0.2", "dns2=127.0.0.3", "test=none.example.com", **env)
        both.ask("dns-save", "dns1=127.0.0.2", "dns2=127.0.0.1", "override=on", "test=example.com", **env)
        both.ask("dns-save", "dns1=127.0.0.1", "dns2=", **env)
        for bad in (
            ("dns2=127.0.0.1",),
            ("dns1=",),
            ("dns1=dns.example",),
            ("dns1=127.0.0.1", "dns2=fd00::1"),
            ("dns1=127.0.0.1", "override=yes"),
            ("dns1=127.0.0.1", "test=a..b"),
        ):
            both.ask("dns-save", *bad, **env)
        misused(both, "unknown dns key 'x'", "bad argument 'x=1'", "dns-save", "dns1=127.0.0.1", "x=1", **env)
    edit(both, "etc/opsdesk-vpn/server.conf", "MTU=.*", "MTU=$(id)")
    with dns(both) as env:
        both.ask("dns-save", "dns1=127.0.0.1", **env)


def rewrite(both: Both) -> None:
    both.ask("dns-rewrite", "client=phone")  # has it already
    both.ask("dns-rewrite", "client=tablet", "client=phone", "client=nas", "client=tablet")
    both.ask("dns-rewrite", "client=nas")
    saved_profiles(both)
    both.ask(
        "dns-rewrite",
        "search=home.example",
        "client=phone",
        "client=nas",
        "split_client=nas",
        "split_client=router",
    )
    both.ask("dns-rewrite", "search=home.example.", "client=phone")
    saved_profiles(both)
    given(both, "9.9.9.9", "149.112.112.112")
    edit(both, "home/pi/configs/laptop.conf", "DNS = .*", "DNS = 1.1.1.1")  # that copy is somebody's own now
    edit(both, profile("tv"), "DNS = .*", "DNS = 10.8.0.1\nDNS = 1.1.1.1")
    edit(both, profile("old-phone"), "DNS = .*\n", "")
    both.remove("home/pi/configs/camera.conf")
    both.ask("dns-rewrite", *(f"client={n}" for n in ("phone", "laptop", "camera", "tv", "old-phone")))
    saved_profiles(both)
    both.ask("dns-rewrite", "search=other.example", "client=phone")  # instead of the one before
    saved_profiles(both)
    for bad in (
        (),
        ("search=home.example",),
        ("client=../x",),
        ("split_client=",),
        ("client=phone", "search=a b"),
        ("x=1",),
        ("client=nobody",),
        ("split_client=nobody",),
    ):
        both.ask("dns-rewrite", *bad)
    misused(
        both, "bad dns argument 'phone' (want key=value)", "unknown dns key 'phone'", "dns-rewrite", "phone"
    )
    given(both, "")
    both.ask("dns-rewrite", "client=phone")


def rewrite_a_link(both: Both) -> None:
    """A profile that is a link to somewhere else is never written through."""
    for side in (both.old, both.new):
        path = side.dir / profile("tablet")
        path.rename(side.dir / "elsewhere")
        path.symlink_to("../../../elsewhere")
    now = f"refusing <root>/{profile('tablet')}: not a plain file"
    misused(both, "refusing symlink", now, "dns-rewrite", "client=tablet")
    saved_profiles(both)  # the copy in PROFILE_HOME


def backups_elsewhere(both: Both) -> None:
    for side in (both.old, both.new):
        (side.dir / "state" / "backups").symlink_to("/tmp")
    both.ask("dns-rewrite", "client=tablet")


def fix_stale(both: Both) -> None:
    edit(both, profile("phone"), "DNS = .*", "DNS = home.example, 10.8.0.1")
    edit(both, profile("laptop"), "DNS = .*", "DNS = 1.1.1.1, home.example, fd00::1")
    both.ask("dns-fix-stale")
    saved_profiles(both)
    both.ask("dns-fix-stale")
    both.remove(profile("camera"))
    both.ask("dns-fix-stale")


def own_dns(both: Both) -> None:
    both.ask("server-dns-status", SANDBOX_DNS_PORT="1")
    both.ask("server-dns-apply", SANDBOX_DNS_PORT="1")
    with dns(both, "opsdesk-dns-check") as env:
        both.ask("server-dns-status", **env)
        both.ask("server-dns-apply", **env)  # looks nothing up: taken back
    mine = "# mine\n\n search  home.example\nnameserver 1.1.1.1 # one\nnameserver\noptions ndots:1"
    both.write("etc/resolv.conf", mine, 0o640)
    time.sleep(1.1)  # the old one cannot save two copies in one second
    with dns(both) as env:
        both.ask("server-dns-apply", **env)
        both.ask("server-dns-status", **env)
        both.write("etc/resolv.conf", "nameserver 9.9.9.9\nnameserver ::1\nnameserver 127.0.0.1\n")
        both.ask("server-dns-status", **env)
        both.write("etc/resolv.conf", "")
        both.ask("server-dns-status", **env)
        both.remove("etc/resolv.conf")
        both.ask("server-dns-status", **env)
        path = "<root>/etc/resolv.conf"
        was = f"cannot read {path}: [Errno 2] No such file or directory: '{path}'"
        misused(both, was, "helper failed: ", "server-dns-apply", **env)


def own_dns_in_docker(both: Both) -> None:
    """Docker mounts resolv.conf. The old helper replaces it, which cannot be done: it never worked."""
    files = [side.dir / "etc" / "resolv.conf" for side in (both.old, both.new)]
    mounted = []
    try:
        for path in files:
            shutil.copy(path, path.with_name("mounted"))
            r = subprocess.run(["mount", "--bind", path.with_name("mounted"), path], check=False)
            if r.returncode:
                pytest.skip("cannot mount here")
            mounted.append(path)
        with dns(both) as env:
            assert both.old.ask(("server-dns-apply",), b"", env)[::2] == (False, "helper failed: ")
            assert both.new.ask(("server-dns-apply",), b"", env)[0]
        assert "\nnameserver 1.1.1.1\n" in "\n" + files[0].read_text()
        assert files[1].read_text().splitlines()[1:] == [
            "nameserver 127.0.0.1",
            "# fallback (previous): nameserver 1.1.1.1",
            "# fallback (previous): nameserver 9.9.9.9",
        ]
    finally:
        for path in mounted:
            subprocess.run(["umount", path], check=True)
    for path in files:  # one is changed, one is not, and that one left a file behind
        for left in (path.with_name("mounted"), *path.parent.glob(".opsdesk*")):
            left.unlink()


def names(both: Both) -> None:
    with dns(both) as env:

        def ask(*argv: str) -> None:
            both.ask(*argv, **env)

        for bad in ("zone-disable", "zone-reconcile", "zone-add", "zone-delete", "zone-enable"):
            ask(bad)  # not on, and no domain yet
        ask("zone-status")
        for bad in ("not a domain", "nodots", "-a.example", "a.b", "x" * 64 + ".example", "a.example/"):
            ask("zone-enable", f"zone={bad}")
        misused(both, "unknown zone-enable key 'x'", "bad argument 'x=1'", "zone-enable", "x=1", **env)
        ask("zone-enable", "zone= Home.Example.ORG. ")
        ask("zone-status")
        ask("zone-enable")
        ask("zone-enable", "zone=home.example.org")
        ask("zone-enable", "zone=other.example.org")
        ask("zone-reconcile")
        ask("zone-add", "name=printer", "answer=192.168.1.9")
        ask("zone-reconcile")  # puts them in order
        # One device goes and one comes, whose name has a capital.
        edit(both, "etc/wireguard/configs/clients.txt", r"(?m)^tv (.*) (\d+)$", r"TV-2 \1 168296500")
        ask("zone-status")
        ask("zone-reconcile")
        ask("zone-status")
        edit(both, "etc/opsdesk-vpn/server.conf", "SUBNET6=.*", "SUBNET6=")
        ask("zone-reconcile")
        ask("zone-disable")
        ask("zone-status")
        ask("zone-disable")
        ask("zone-enable", "zone=other.example.org")
        ask("zone-status")
        both.remove("etc/wireguard/configs/clients.txt")
        for command in ("zone-status", "zone-reconcile", "zone-enable"):
            ask(command)


ZONES = {
    "enabled": True,
    "zone": "home.example",
    "records": [],
    "extra": [{"zone": "lab.home.example", "devices": True}, {"zone": "other.example", "devices": False}],
}


def names_by_hand(both: Both) -> None:
    both.write("state/dns-zone.json", json.dumps(ZONES), 0o644)
    with dns(both) as env:

        def ask(*argv: str) -> None:
            both.ask(*argv, **env)

        def add(name: str, answer: str, kind: str | None = None) -> None:
            ask("zone-add", f"name={name}", f"answer={answer}", *([] if kind is None else [f"type={kind}"]))

        ask("zone-reconcile")
        for name, answer, *kind in (
            ("printer", "192.168.1.9"),
            (" Files.Home.Example. ", "10.8.0.9", "a"),
            ("files", "10.8.0.10", "A"),  # a second address
            ("home.example", "10.8.0.1"),  # the domain itself
            ("printer.lab.home.example", "169.254.1.1", ""),
            ("v6", "fd00::5"),
            ("v6", "FE80::0:5", "AAAA"),
            ("v6", "::ffff:10.0.0.1", "AAAA"),
            ("mixed", "10.0.0.1", "AAAA"),
            ("web", "files"),
            ("web2", "Files.home.example.", "CNAME"),
            ("web3.other.example", "files", "CNAME"),
            ("web4", "lab.home.example"),
        ):
            add(name, answer, *kind)
        ask("zone-status")
        for name, answer, *kind in (
            ("", "10.0.0.1"),
            ("x", ""),
            ("x", "10.0.0.1", "TXT"),
            ("a.elsewhere.example", "10.0.0.1"),
            ("a-name-that-is-too-long", "10.0.0.1"),
            ("server", "10.0.0.1"),
            ("12", "10.0.0.1"),
            ("x", "9.9.9.9"),
            ("x", "100.64.1.1"),
            ("x", "2620:fe::fe"),
            ("x", "::ffff:9.9.9.9"),
            ("x", "fd00::5", "A"),
            ("x", "fe80::1%eth0", "AAAA"),
            ("x", "nas", "A"),
            ("x", "10.0.0"),
            ("x", "cafe"),
            ("x", "www.elsewhere.example"),
            ("x", "a b", "CNAME"),
            ("phone", "10.0.0.1"),
            ("phone.lab.home.example", "10.0.0.1"),
            ("opsdesk", "10.0.0.1"),
            ("printer", "192.168.1.9"),
        ):
            add(name, answer, *kind)
        misused(both, "bad arg 'x'", "bad argument 'x'", "zone-add", "x", **env)
        misused(both, "unknown zone-add key 'x'", "bad argument 'x=1'", "zone-add", "x=1", **env)
        misused(both, "bad arg 'x'", "bad argument 'x'", "zone-delete", "x", **env)
        misused(both, "unknown zone-delete key 'x'", "bad argument 'x=1'", "zone-delete", "x=1", **env)
        edit(both, "etc/wireguard/configs/clients.txt", "(?m)^tv ", "new-tv ")
        add("new-tv", "10.0.0.1")  # is a device's, though not saved yet
        edit(both, "etc/opsdesk-vpn/server.conf", "SUBNET6=.*", "SUBNET6=")
        add("x", "fd00::5")
        for gone in (
            ("name=files", "answer=10.8.0.10"),
            ("name=files.home.example",),
            ("name=files",),
            ("name=printer", "answer=10.0.0.1"),
            ("name=phone",),
            ("name=",),
            (),
            ("name=a.elsewhere.example",),
            ("name=home.example",),
            ("name=web",),
        ):
            ask("zone-delete", *gone)
        both.write("refuse", "")  # dnsmasq does not take the change: everything as before
        add("late", "10.0.0.1")
        ask("zone-delete", "name=printer")
        ask("zone-reconcile")
        ask("zone-disable")
        ask("zone-enable")
        ask("zone-status")


def names_without_dns(both: Both) -> None:
    both.remove("etc/opsdesk-vpn/dnsmasq.conf")
    both.ask("zone-status")
    both.ask("zone-enable", "zone=home.example")
    both.write("state/dns-zone.json", json.dumps(ZONES), 0o644)
    both.ask("zone-status")
    for command in ("zone-enable", "zone-disable", "zone-reconcile", "zone-add", "zone-delete"):
        both.ask(command)


def names_from_before(both: Both) -> None:
    """The domain was only in dnsmasq's configuration once; and a file that cannot be read."""
    both.write("state/dns/zone.conf", "# Internal names\nlocal=/old.example.net/\n", 0o644)
    both.write("state/dns-zone.json", '{"enabled": true, "records": []}', 0o644)
    with dns(both) as env:
        both.ask("zone-status", **env)
        both.ask("zone-reconcile", **env)
        both.write("state/dns-zone.json", "{", 0o644)
        both.ask("zone-status", **env)
        both.ask("zone-enable", **env)
        both.write("state/dns-zone.json", "[]", 0o644)
        both.write("state/dns/zone.conf", "", 0o644)
        both.ask("zone-status", **env)
        both.write("state/dns-zone.json", '{"enabled": true, "records": []}', 0o644)
        both.ask("zone-add", "name=x", "answer=10.0.0.1", **env)
        both.ask("zone-delete", "name=x", **env)


SCENARIOS = {
    "the profiles' DNS": profiles,
    "no VPN yet": no_vpn_yet,
    "ask a server": check,
    "save the DNS of new devices": save,
    "rewrite profiles": rewrite,
    "rewrite a profile that is a link": rewrite_a_link,
    "a backup folder that is a link": backups_elsewhere,
    "fix the old ones": fix_stale,
    "this server's own DNS": own_dns,
    "this server's own DNS in Docker": own_dns_in_docker,
    "internal names": names,
    "names added by hand": names_by_hand,
    "names while DNS does not run": names_without_dns,
    "names from an old version": names_from_before,
}
