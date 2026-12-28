"""The DNS server for the devices, with the real dnsmasq. Each side has a server of its own: a network
namespace, with one more for the internet and one for what is behind the exit's link. A question that leaves
is heard in one of them."""

import contextlib
import fcntl
import functools
import http.client
import http.server
import json
import os
import re
import signal
import socket
import socketserver
import subprocess
import threading
import time
import urllib.request
from collections.abc import Callable
from typing import Any

from root_stubs import others
from root_tools import Both, Side, key

HAGEZI = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/"
PRO, LIGHT = HAGEZI + "pro-onlydomains.txt", HAGEZI + "light-onlydomains.txt"
WEB = "http://127.0.0.1:8080"
NOWHERE = "0.0.0.0"  # noqa: S104 - what a blocked name is answered with
CONF, SETTINGS = "etc/opsdesk-vpn/dnsmasq.conf", "state/dns-settings.json"
QUAD9 = ["9.9.9.9", "149.112.112.112"]
DEFAULTS = {
    "upstreams": QUAD9, "blocking": True, "nightly": True, "lists": [PRO], "allow": [], "paused_until": 0,
    "blocked_count": 0, "list_counts": {}, "lists_updated": 0, "lists_error": "",
}  # fmt: skip

TOOLS = {
    # run/refuse: "test" or "start", and what in its settings makes dnsmasq refuse.
    "dnsmasq": """#!/bin/sh
if [ -e @ROOT@/run/refuse ]; then
  read -r how what < @ROOT@/run/refuse
  case "$how $1" in "test --test" | "start --conf"*)
    ! grep -qe "$what" "${*##*--conf-file=}" || { echo "dnsmasq: this one is refused" >&2; exit 1; } ;;
  esac
fi
exec dnsmasq "$@"
""",
    "ss": '#!/bin/sh\nexec ss "$@"\n',
}


def unread(h):
    """Take away what neither the web interface nor the apps nor the jobs read. The new helper lacks it. It also
    names a program that listens on several addresses once."""
    full, say, listening = h.dns_server_dict, h.print, h._ss_port53
    dropped = {"first", "stopped_adguard", "client_dns", "reason", "counted"}

    def server():
        doc = {k: v for k, v in full().items() if k not in ("zone", "answering")}
        return doc | {"stats": {"today": {k: v for k, v in doc["stats"]["today"].items() if k != "day"}}}

    def port53():
        doc = listening()
        names = list(dict.fromkeys(doc["owners"]))
        return doc | {"owners": names, "detail": ", ".join(names) or doc["detail"]}

    h.dns_server_dict, h._ss_port53 = server, port53
    h.print = lambda text: say(json.dumps({k: v for k, v in json.loads(text).items() if k not in dropped}))


def old(h, root):
    others(h, "dnsserver")
    unread(h)
    h.DNS_START_WAIT = 2.0

    class Web(urllib.request.HTTPSHandler):
        """https://host/path is the test server's /host/path."""

        def https_open(self, req):
            there = urllib.request.Request(os.environ["SANDBOX_HTTP"] + "/" + req.host + req.selector)  # noqa: S310
            there.timeout = req.timeout
            return self.do_open(http.client.HTTPConnection, there)

    build = urllib.request.build_opener
    urllib.request.build_opener = lambda *handlers: build(*handlers, Web())


# ---- the two servers and what is around them


def ip(*args: str) -> None:
    subprocess.run(["ip", *args], check=True)


def inside(space: str, make: Callable[[], Any]) -> Any:
    """A socket stays in the network namespace that it was made in."""
    with open(f"/run/netns/{space}") as there, open("/proc/thread-self/ns/net") as here:
        os.setns(there.fileno(), os.CLONE_NEWNET)
        try:
            return make()
        finally:
            os.setns(here.fileno(), os.CLONE_NEWNET)


def name_in(question: bytes) -> str:
    labels, at = [], 12
    while question[at]:
        labels.append(question[at + 1 : at + 1 + question[at]].decode().lower())
        at += 1 + question[at]
    return ".".join(labels)


class Asked(socketserver.BaseRequestHandler):
    """A public DNS server: it notes the name, and its answer tells which one it is."""

    def handle(self) -> None:
        udp = isinstance(self.request, tuple)
        question = self.request[0] if udp else self.request.recv(4096)[2:]
        if not question:
            return
        self.server.heard.append(name_in(question))  # type: ignore[attr-defined]
        end = question.index(b"\0", 12) + 5
        answer = question[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + question[12:end]
        answer += b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton(self.server.answer)  # type: ignore[attr-defined]
        if udp:
            self.request[1].sendto(answer, self.client_address)
        else:
            self.request.sendall(len(answer).to_bytes(2, "big") + answer)


class World:
    WAN, EXIT = "1.0.0.1", "1.0.0.2"  # the answer from the internet here, and from behind the exit

    def __init__(self, both: Both):
        self.both, self.sides = both, (both.old, both.new)
        self.web: dict[str, bytes | tuple[int, str]] = {}  # address: a list, or a status and where it moved
        self.heard: dict[tuple[str, str], list[str]] = {}
        self.servers: list[socketserver.BaseServer] = []
        self.spaces: list[str] = []

    def space(self, side: Side, place: str = "") -> str:
        return f"ops{os.getpid()}{side.name}{place}"

    def start(self) -> None:
        for side in self.sides:
            here = self.space(side)
            for space in (here, here + "wan", here + "exit"):
                ip("netns", "add", space)
                self.spaces.append(space)
                ip("-n", space, "link", "set", "lo", "up")
            ip("-n", here, "addr", "add", "10.8.0.1/24", "dev", "lo")
            self.connect(side, "eth0", "wan", 1)
            for family in "-4", "-6":
                ip("-n", here, family, "route", "add", "default", "dev", "eth0")
            self.connect(side, "opsx1", "exit", 2)
            for place, answer in ("wan", self.WAN), ("exit", self.EXIT):
                heard = self.heard[side.name, place] = []
                for address in (*QUAD9, "2620:fe::fe"):
                    for kind in socketserver.ThreadingUDPServer, socketserver.ThreadingTCPServer:
                        about = {"heard": heard, "answer": answer, "daemon_threads": True}
                        about["address_family"] = socket.AF_INET6 if ":" in address else socket.AF_INET
                        server: Any = type("Server", (kind,), about)
                        self.serve(inside(here + place, functools.partial(server, (address, 53), Asked)))
            self.serve(
                inside(here, lambda: http.server.ThreadingHTTPServer(("127.0.0.1", 8080), self.lists()))
            )
            side.command[:0] = ["nsenter", f"--net=/run/netns/{here}"]
            side.env["SANDBOX_HTTP"] = WEB

    def connect(self, side: Side, card: str, place: str, net: int) -> None:
        here, there = self.space(side), self.space(side, place)
        ip("-n", here, "link", "add", card, "type", "veth", "peer", "name", "far", "netns", there)
        for space, dev, addresses in (
            (here, card, (f"10.9.{net}.1/24", f"fd09:{net}::1/64")),
            (
                there,
                "far",
                (f"10.9.{net}.2/24", f"fd09:{net}::2/64", *(a + "/32" for a in QUAD9), "2620:fe::fe/128"),
            ),
        ):
            for address in addresses:
                ip("-n", space, "addr", "add", address, "dev", dev, *(["nodad"] if ":" in address else []))
            ip("-n", space, "link", "set", dev, "up")

    def serve(self, server: socketserver.BaseServer) -> None:
        self.servers.append(server)
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()

    def lists(self) -> type[http.server.BaseHTTPRequestHandler]:
        web = self.web

        class Lists(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                what = web.get("https:/" + self.path, (404, ""))
                status, where = (200, "") if isinstance(what, bytes) else what
                self.send_response(status)
                if where:
                    self.send_header("Location", where)
                self.end_headers()
                if isinstance(what, bytes):
                    self.wfile.write(what)

            def log_message(self, format: str, *args: Any) -> None:
                pass

        return Lists

    def pids(self, side: Side) -> list[int]:
        said = subprocess.run(
            ["ip", "netns", "pids", self.space(side)], capture_output=True, text=True, check=True
        )
        return [int(pid) for pid in said.stdout.split()]

    def dies(self) -> None:
        """Every dnsmasq ends at once."""
        for side in self.sides:
            while pids := self.pids(side):
                for pid in pids:
                    with contextlib.suppress(ProcessLookupError):
                        os.kill(pid, signal.SIGKILL)
                time.sleep(0.05)

    def end(self) -> None:
        if len(self.spaces) == 6:
            self.dies()
            settle(self.both.old)
            settle(self.both.new)
        for server in self.servers:
            server.shutdown()
            server.server_close()
        for space in self.spaces:
            ip("netns", "del", space)

    # ---- what a scenario does

    def save(self, **settings: Any) -> Any:
        return self.both.ask("dns-server-save", stdin=json.dumps(settings))

    def asks(self, name: str, port: int = 53, tcp: bool = False) -> tuple[str, list[str]]:
        """A device asks this server: the answer ("" for none), and where the question was heard."""
        question = b"\x12\x34\1\0\0\1\0\0\0\0\0\0"
        question += b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0\0\1\0\1"
        got = []
        for side in self.sides:

            def ask(here: str = self.space(side)) -> bytes:
                kind = socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM
                with inside(here, lambda: socket.socket(socket.AF_INET, kind)) as s:
                    s.settimeout(1.5)
                    try:
                        s.bind(("10.8.0.2", 0))
                        s.connect(("10.8.0.1", port))
                        s.sendall(len(question).to_bytes(2, "big") + question if tcp else question)
                        return s.recv(4096)[2 if tcp else 0 :]
                    except OSError:
                        return b""

            reply = ask()
            answer = socket.inet_ntoa(reply[-4:]) if len(reply) > 12 and reply[7] else ""
            got.append((answer, [p for p in ("wan", "exit") if name in self.heard[side.name, p]]))
        assert got[0] == got[1], (name, port, got)
        return got[0]


def settle(side: Side) -> None:
    """What must differ between two servers that ran: the numbers of processes, links and times."""
    path = side.dir / SETTINGS  # the old one has no line for what was never set
    saved = json.loads(path.read_text()) if path.exists() else {}
    path.write_text(json.dumps(DEFAULTS | saved))
    path.chmod(0o644)
    (side.dir / "run/opsdesk-vpn-dns/queries.log").unlink(missing_ok=True)
    for pid in (side.dir / "run").rglob("*.pid"):  # dnsmasq is another user by the time it ends
        pid.unlink()
    for conf in (side.dir / "run/opsdesk-vpn-dns").glob("exit*.conf"):
        text, n = re.subn(
            r"(?m)^# link \d+, names and blocklist \d{19} \d{19}\n\Z", "# link\n", conf.read_text()
        )
        assert n == 1, conf.read_text()
        conf.write_text(text)


# ---- the scenarios


def first_setup(w: World) -> None:
    both = w.both
    both.remove(CONF)
    for argv in "server-status", "lookup ads.example", "lists-update", "client-stats", "stats-collect":
        assert both.ask(*f"dns-{argv}".split()) is not None
    for side in w.sides:  # new devices are given this DNS from now on
        conf = side.dir / "etc/opsdesk-vpn/server.conf"
        conf.write_text(conf.read_text().replace("DNS1=10.8.0.1", "DNS1=1.1.1.1"))
    w.web[PRO] = b"ads.example\nshop.example\n"
    assert both.ask("dns-setup")["blocked"] == 2
    pids = [w.pids(side) for side in w.sides]
    assert [len(p) for p in pids] == [1, 1]
    assert w.asks("x.ads.example") == (NOWHERE, []) and w.asks("example.org") == (w.WAN, ["wan"])
    assert w.asks("example.net", tcp=True) == (w.WAN, ["wan"])
    assert w.asks("use-application-dns.net") == ("", [])
    assert both.ask("dns-setup")["unchanged"] and pids == [w.pids(side) for side in w.sides]
    both.ask("dns-stats-collect")  # the old one asked its DNS once more before it gave it to new devices
    both.remove("state/dns/stats.json")
    status = both.ask("dns-server-status")
    assert status["ready"] and status["blocked_count"] == 2 and status["port53"]["conflict"] is False


def setup_without_lists(w: World) -> None:
    both = w.both
    assert both.ask("dns-setup")["blocked"] == 0  # and the names of the internet work
    assert w.asks("ads.example") == (w.WAN, ["wan"])
    w.web[PRO] = b"ads.example\n"
    assert both.ask("dns-setup")["blocked"] == 1
    assert w.asks("ads.example") == (NOWHERE, ["wan"])  # from before


BAD = r"""{
[]
{"upstreams": ["127.0.0.1"]}
{"upstreams": ["::1"]}
{"upstreams": ["0.0.0.0"]}
{"upstreams": ["9.9.9.9", "dns.example"]}
{"upstreams": ["9.9.9.9#0"]}
{"upstreams": ["9.9.9.9#x"]}
{"upstreams": ["9.9.9.9#65536"]}
{"upstreams": []}
{"upstreams": [" "]}
{"upstreams": ["fe80::1%lo\nconf-dir=tmp"]}
{"upstreams": ["1234567890123456789012345678901234567890123456789012345678901234567890"]}
{"lists": ["http://plain.example/list.txt"]}
{"lists": ["file:///etc/shadow"]}
{"lists": ["https://a.example/x y"]}
{"allow": ["not a domain"]}
{"allow": ["a.example", "-.example"]}
dns-pause
dns-pause x
dns-pause -5
dns-pause 1441
dns-pause 99999999999999999999999999
dns-lookup
dns-lookup no name
dns-lookup x
dns-lookup a..example""".splitlines()


def refuses(w: World) -> None:
    both = w.both
    for line in BAD:
        if line.startswith("dns-"):
            assert both.ask(*line.split(" ", 1)) is None
        else:
            assert both.ask("dns-server-save", stdin=line) is None
    assert w.save(lists=["https://a.example/%d" % n for n in range(9)]) is None
    assert w.save(allow=["a%d.example" % n for n in range(501)]) is None
    both.write(SETTINGS, json.dumps(DEFAULTS | {"blocking": False}), 0o644)
    assert both.ask("dns-pause", "5") is None and both.ask("dns-lists-update")["skipped"]


def saves(w: World) -> None:
    both = w.both
    w.web[PRO], w.web[LIGHT] = (
        b"ads.example\nshop.example\ncdn.shop.example\nmyint.example\n",
        b"few.example\n",
    )
    assert both.ask("dns-server-save")["blocked"] == 4  # nothing is asked for: applied as it is
    assert w.save()["unchanged"]
    w.save(
        upstreams=[
            " 149.112.112.112 ",
            "",
            "2620:FE::FE",
            "9.9.9.9#53",
            "149.112.112.112",
            "192.168.1.5#5353",
            "10.0.0.1",
            "10.0.0.2",
            "10.0.0.3",
        ]
    )
    assert w.save(allow=["Shop.Example.", "*.shop.example", "a.ads.example"])["blocked"] == 2
    assert w.save(lists=["hagezi-light", LIGHT, PRO], nightly=False)["blocked"] == 3
    both.ask("dns-server-status")
    assert both.ask("dns-lists-update", "scheduled")["skipped"] and "skipped" not in both.ask(
        "dns-lists-update"
    )
    assert w.save(blocking=False)["blocked"] == 0
    both.ask("dns-server-status")
    assert w.save(blocking=True, lists=[])["blocked"] == 0


FORMS = b"""# a comment
ads.example.com\r
0.0.0.0 tracker.example.net two.example.net # more
127.0.0.1 localhost localhost.localdomain
::1 six.example.net
||adblock.example.org^
||path.example.org^$third-party
||sub.example.org/ads^
local=/dnsmasq.example/
address=/addr.example/0.0.0.0
server=/half.example
*.wild.example
not a domain!
bad..example.com
conf-file=/etc/shadow
UPPER.Example.COM.
\xff\xfe.example
ads.example.com"""


def lists(w: World) -> None:
    both, site = w.both, "https://lists.example/"
    w.web[site + "forms"] = FORMS
    w.web[site + "moved"] = (302, "/new")
    w.web[site + "new"] = b"new.example\n"
    w.web[site + "empty"] = b"<html>nothing here</html>\n"
    w.web[site + "big"] = b"a.example\n" + b"#" * (64 << 20)
    w.web[site + "edge"] = b"edge.example\n" + b"#" * ((64 << 20) - 13)
    out = w.save(lists=[site + n for n in ("forms", "moved", "empty", "big", "edge", "gone")])
    assert out["blocked"] == 11 and len(out["list_errors"]) == 3
    status = both.ask("dns-server-status")
    assert status["lists_error"].count("no copy yet") == 3
    w.web[site + "forms"] = (500, "")
    w.web[site + "edge"] = b"other.example\n"
    out = both.ask("dns-lists-update")
    assert out["blocked"] == 11 and "last copy kept" in out["list_errors"][0]


def looks_up(w: World) -> None:
    both = w.both
    w.web[PRO], w.web[LIGHT] = b"example.com\nads.example.com\n", b"ads.example.com\nshop.example\n"
    both.write("state/dns-zone.json", '{"enabled": true, "zone": "home.example", "records": []}', 0o644)
    names = "ads.example.com x.ads.example.com Example.com. xexample.com cdn.shop.example nas.home.example"
    three = {"lists": [PRO, LIGHT, "https://lists.example/gone"]}
    for step in three, {"allow": ["example.com", "shop.example"]}, {"blocking": False}:
        w.save(**step)
        for name in names.split():
            both.ask("dns-lookup", name)


def pauses(w: World) -> None:
    both = w.both
    w.web[PRO] = b"ads.example\n"
    w.save()
    assert both.ask("dns-pause", "60")["blocked"] == 0
    assert w.asks("ads.example") == (w.WAN, ["wan"])
    both.ask("dns-stats-collect")
    assert (
        both.ask("dns-server-status")["paused_until"] and not both.ask("dns-lookup", "ads.example")["blocked"]
    )
    assert both.ask("dns-pause", "0")["blocked"] == 1
    both.ask("dns-pause", "5")

    def over() -> None:
        for side in w.sides:
            path = side.dir / SETTINGS
            path.write_text(json.dumps(json.loads(path.read_text()) | {"paused_until": int(time.time()) - 5}))

    def blocked() -> list[bool]:
        return ["local=/ads.example/" in (s.dir / "state/dns/blocklist.conf").read_text() for s in w.sides]

    over()
    locks = [open(side.dir / "run/opsdesk-vpn-helper.lock", "w") for side in w.sides]  # noqa: SIM115
    for lock in locks:  # another change is running
        fcntl.flock(lock, fcntl.LOCK_EX)
    both.ask("dns-stats-collect")
    assert blocked() == [False, False]
    for lock in locks:
        lock.close()
    both.write("run/refuse", "test .")  # it fails: the next minute tries again
    both.ask("dns-stats-collect")
    assert blocked() == [False, False]
    both.remove("run/refuse")
    both.ask("dns-stats-collect")
    assert blocked() == [True, True] and both.ask("dns-server-status")["paused_until"] == 0
    both.ask("dns-pause", "5")
    w.save(blocking=False)  # that ends the pause too
    over()
    both.ask("dns-stats-collect")
    w.save(blocking=True)


QUERIES = (
    """1 started, version 2.92 cachesize 150
1 query[A] ads.example.com from 10.8.0.2
7 query[A] example.org from 10.8.0.3
1 config ads.example.com is 0.0.0.0
1 config ads.example.com is ::
7 reply example.org is 203.0.113.77
1 query[HTTPS] ads.example.com from 10.8.0.2
1 config ads.example.com is NODATA
1 query[A] nas.home.example from fd11::2
1 config nas.home.example is NXDOMAIN
9 config lost.example is 0.0.0.0
1 query[A] phone.home.example from 10.8.0.2
1 config phone.home.example is 10.8.0.2
1 forwarded example.org to 9.9.9.9
"""
    + 40 * "7 query[A] again.example from 10.8.0.4\n7 config again.example is NXDOMAIN\n"
)


def counts(w: World) -> None:
    both = w.both
    both.write("state/dns-zone.json", '{"enabled": true, "zone": "home.example", "records": []}', 0o644)

    def day(form: str, ago: int) -> str:
        return time.strftime(form, time.localtime(time.time() - ago * 24 * 3600))

    then = [day("%Y-%m-%d", n) for n in range(2, 40)]
    before = {"days": {d: [9, 3] for d in then}, "clients": {d: {"10.8.0.2": [9, 3]} for d in then}}
    both.write("state/dns/stats.json", json.dumps(before), 0o644)
    log = "".join(
        re.sub(r"(?m)^(\d) ", day("%b %e", ago) + r" 13:33:58 dnsmasq[\1]: ", QUERIES)
        for ago in (0, 1, 60, 200)
    )
    for _ in range(2):
        both.write("run/opsdesk-vpn-dns/queries.log", log + "no line of dnsmasq's\n" + log[:30])
        both.ask("dns-stats-collect")
        both.ask("dns-client-stats")
        both.ask("dns-server-status")
        assert [(s.dir / "run/opsdesk-vpn-dns/queries.log").read_text() for s in w.sides] == ["", ""]
    both.ask("dns-stats-collect")  # nothing new
    stats = [json.loads((side.dir / "state/dns/stats.json").read_text()) for side in w.sides]
    assert stats[0] == stats[1] and len(stats[0]["days"]) == 31


def counts_what_dnsmasq_logs(w: World) -> None:
    w.web[PRO] = b"ads.example\n"
    w.both.ask("dns-setup")
    for name in "example.org", "ads.example", "x.ads.example":
        w.asks(name)
    w.asks("ads.example", tcp=True)
    for side in w.sides:
        assert side.ask(("dns-stats-collect",), b"", {})[0]
        path = side.dir / "state/dns/stats.json"  # with this server's own questions, whose number may differ
        (day,) = json.loads(path.read_text())["clients"].values()
        assert day["10.8.0.2"] == [4, 3], (side.name, day)
        path.unlink()
        assert not (side.dir / "run/opsdesk-vpn-dns/queries.log").read_text()
    w.asks("example.net")  # it writes on in the same file
    assert ["example.net" in (s.dir / "run/opsdesk-vpn-dns/queries.log").read_text() for s in w.sides] == [
        True
    ] * 2


def puts_back(w: World) -> None:
    both = w.both
    w.web[PRO] = b"ads.example\n"
    files = [s.dir / f for s in w.sides for f in (CONF, "state/dns/zone.conf", "state/dns/blocklist.conf")]

    def now() -> list[str | None]:
        return [f.read_text() if f.exists() else None for f in files]

    for how in "test .", "start .":  # the first time: nothing was there, and nothing is left
        both.remove(CONF)
        both.write("run/refuse", how)
        assert both.ask("dns-setup") is None and now() == [None] * 6
        assert [w.pids(side) for side in w.sides] == [[], []]
        both.remove("run/refuse")
        both.write(CONF, "# demo\n", 0o644)
    both.ask("dns-setup")
    before = now()
    for how in "test server=1.1.1.1", "start server=1.1.1.1":
        both.write("run/refuse", how)
        assert w.save(upstreams=["1.1.1.1"]) is None and now() == before
        assert w.asks(how.partition(" ")[0] + ".example.org") == (w.WAN, ["wan"])
    both.write("run/refuse", "test .")
    assert both.ask("dns-pause", "5") is None and now() == before
    both.write("run/refuse", "start .")  # not even the old settings start now
    assert both.ask("dns-pause", "5") is None and now() == before
    both.ask("dns-server-status")
    both.ask("dns-lookup", "ads.example")
    both.remove("run/refuse")
    assert both.ask("dns-setup")["restarted"]


def only_its_own(w: World) -> None:
    """Another program on port 53, one that got the old number of dnsmasq, and a dnsmasq that died."""
    both, pid_file = w.both, "run/opsdesk-vpn-dnsmasq.pid"
    w.web[PRO] = b"ads.example\n"
    both.ask("dns-lists-update")  # the old one fetches missing lists before it looks at the port

    def take() -> list[socket.socket]:
        taken = [socket.socket(socket.AF_INET, k) for k in (socket.SOCK_DGRAM, socket.SOCK_STREAM)]
        for s in taken:
            s.bind(("0.0.0.0", 53))  # noqa: S104 - in its own network
        taken[1].listen()
        return taken

    w.dies()
    held = [s for side in w.sides for s in inside(w.space(side), take)]
    both.ask("dns-server-status")
    assert both.ask("dns-setup") is None
    for s in held:
        s.close()
    with subprocess.Popen(["sleep", "300"]) as other:
        both.write(pid_file, "%d\n" % other.pid)
        both.ask("dns-server-status")
        both.ask("dns-setup")
        assert other.poll() is None
        other.kill()
    for text in "", "x\n", "0\n", "-1\n", "999999999\n":
        w.dies()
        both.write(pid_file, text)
        assert both.ask("dns-setup")["restarted"]


RECORDS = """nas.home.example 10.8.0.5 A
NAS.home.example. FD11::5 AAAA
nas.home.example 10.8.0.5 A
a.lab.home.example 10.8.0.6 A
a-b.other.example 10.8.0.7 A
a.other.example 10.8.0.8 A
home.example 10.8.0.1 A
files.home.example nas.home.example CNAME
bad.home.example no CNAME
bad.home.example not-an-ip A
evil.example.com 10.0.0.1 A""".splitlines()


def internal_names(w: World) -> None:
    both = w.both
    records = [dict(zip(("domain", "answer", "kind"), line.split(), strict=True)) for line in RECORDS]
    extra = [{"zone": "lab.home.example", "devices": True}, {"zone": "BAD"}, {"zone": "other.example"}]
    st = {"enabled": True, "zone": "home.example", "extra": extra, "records": [*records, {"domain": ""}]}

    def apply(**change: Any) -> None:
        both.write("state/dns-zone.json", json.dumps(st | change), 0o644)
        assert both.ask("dns-setup")["ok"]
        both.ask("dns-lookup", "nas.home.example")

    apply()
    assert w.asks("nas.home.example") == ("10.8.0.5", []) and w.asks("a-b.other.example") == ("10.8.0.7", [])
    for name in "nope.home.example", "nope.lab.home.example", "files.home.example":
        assert w.asks(name)[1] == [], "an internal name was asked elsewhere"
    apply(extra=[])
    apply(enabled=False)
    apply(zone="")


def through_the_exit(w: World) -> None:
    """The questions of a device with an exit leave through that exit's link or not at all."""
    both, port = w.both, 10531
    st: dict[str, Any] = {"lan_access": False, "lan_subnet": "192.168.1.0/24", "client_to_client": False}
    nas = {"slot": 1, "pub": key(7), "exit": True, "lans": []}
    tv = {"slot": 2, "pub": key(8), "exit": True, "lans": []}

    def network(exits: dict[str, str], **links: Any) -> None:
        both.write("state/network.json", json.dumps(st | {"links": links, "exits": exits}), 0o644)

    def never_from_here(name: str) -> None:
        for tcp in False, True:
            asked = f"{'tcp' if tcp else 'udp'}.{name}.example.org"
            assert w.asks(asked, port, tcp) == ("", []), asked
            assert w.asks("main." + asked, tcp=tcp) == (w.WAN, ["wan"])  # one from here is heard

    network({"phone": "nas"}, nas=nas, tv=tv)
    both.ask("dns-setup")
    for tcp in False, True:
        assert w.asks(f"through{tcp}.example.org".lower(), port, tcp) == (w.EXIT, ["exit"])
    assert w.asks("main.example.org") == (w.WAN, ["wan"]) and w.asks("lost.example.org", port + 1) == ("", [])
    for side in w.sides:
        ip("-n", w.space(side), "link", "set", "opsx1", "down")
    never_from_here("down")
    for side in w.sides:
        ip("-n", w.space(side), "link", "del", "opsx1")
    never_from_here("gone")
    w.save(upstreams=["9.9.9.9"])  # started without a link
    never_from_here("started")
    for side in w.sides:
        w.connect(side, "opsx1", "exit", 2)
    assert w.save()["unchanged"]  # a new link has another number: only the exit's starts again
    assert w.asks("back.example.org", port) == (w.EXIT, ["exit"])
    pids = [w.pids(side) for side in w.sides]
    assert w.save()["unchanged"] and pids == [w.pids(side) for side in w.sides]
    w.save(upstreams=["2620:fe::fe"])  # a link carries no IPv6
    never_from_here("ipv6")
    both.write("run/refuse", "start opsx1")
    assert w.save(upstreams=QUAD9)["ok"]  # the exit's does not start
    never_from_here("refused")
    assert [len(w.pids(side)) for side in w.sides] == [1, 1]
    both.remove("run/refuse")
    w.save()
    assert w.asks("again.example.org", port) == (w.EXIT, ["exit"])
    for side in w.sides:  # it died
        os.kill(int((side.dir / "run/opsdesk-vpn-dns/exit1.pid").read_text()), signal.SIGKILL)
    never_from_here("died")
    w.save()
    assert w.asks("alive.example.org", port) == (w.EXIT, ["exit"])
    network({"phone": "nas", "laptop": "tv"}, nas=nas, tv=tv)
    w.save()
    assert [len(w.pids(side)) for side in w.sides] == [3, 3]
    network({"phone": "nas", "laptop": "tv"}, nas=nas, tv=tv | {"exit": False})
    w.save(allow=["example.org"])
    assert [len(w.pids(side)) for side in w.sides] == [2, 2]
    assert w.asks("allowed.example.org", port) == (w.EXIT, ["exit"])
    network({}, nas=nas, tv=tv)
    w.save()
    never_from_here("unused")
    assert [len(w.pids(side)) for side in w.sides] == [1, 1]


def in_a_world(scenario: Callable[[World], None]) -> Callable[[Both], None]:
    def run(both: Both) -> None:
        w = World(both)
        try:
            w.start()
            scenario(w)
        finally:
            w.end()

    return run


SCENARIOS = {
    "first setup": in_a_world(first_setup),
    "setup without lists": in_a_world(setup_without_lists),
    "refuses": in_a_world(refuses),
    "saves": in_a_world(saves),
    "lists": in_a_world(lists),
    "looks up": in_a_world(looks_up),
    "pauses": in_a_world(pauses),
    "counts": in_a_world(counts),
    "counts what dnsmasq logs": in_a_world(counts_what_dnsmasq_logs),
    "puts back": in_a_world(puts_back),
    "only its own": in_a_world(only_its_own),
    "internal names": in_a_world(internal_names),
    "through the exit": in_a_world(through_the_exit),
}
