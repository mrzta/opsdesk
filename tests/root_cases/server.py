"""This server: what it proposes, its first set-up, its settings, a new machine, the saved Cloudflare key."""

import http.server
import json
import re
import subprocess
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from root_stubs import others
from root_tools import Both, key, same

from opsdesk import secretbox
from root_cases.backup import CONF, SMALL, edit, good, known, sides

# A machine's cards and its way out are in two files, and WireGuard refuses what the file `refuse` names.
TOOLS = {
    "ip": """#!/bin/sh
case "$*" in
  "-4 -o addr show") cat "@ROOT@/cards"; exit ;;
  "-4 route get 1.1.1.1") cat "@ROOT@/route"; exit ;;
  "link set dev wg0 mtu 9000") echo "RTNETLINK answers: Invalid argument" >&2; exit 2 ;;
  "link set dev wg0 mtu "*) exit ;;
esac
exec "@PYTHON@" -I "@FAKESYS@" --root "@ROOT@" ip "$@"
""",
    **{
        tool: """#!/bin/sh
if grep -qs "^$1$" "@ROOT@/refuse"; then echo "Unable to modify interface: Invalid argument" >&2; exit 1; fi
exec "@PYTHON@" -I "@FAKESYS@" --root "@ROOT@" TOOL "$@"
""".replace("TOOL", tool)
        for tool in ("wg", "wg-quick")
    },
}
CARDS = """1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: eth0    inet 192.168.1.10/24 brd 192.168.1.255 scope global eth0\\       valid_lft forever
3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\\       valid_lft forever
"""
ROUTE = "1.1.1.1 via 192.168.1.1 dev eth0 src 192.168.1.10 uid 0 \n    cache \n"
INIT = ("server-init", "host=vpn.example.net", "lan=eth0")


def old(h: Any, root: str) -> None:
    others(h, "server")


def machine(both: Both, cards: str = CARDS, route: str = ROUTE) -> None:
    both.write("cards", cards)
    both.write("route", route)


def fresh(both: Both) -> None:
    """A machine without a VPN."""
    machine(both)
    for side in sides(both):
        for folder in ("etc/wireguard/configs", "etc/wireguard/keys", "etc/wireguard", "etc/opsdesk-vpn"):
            for path in (side.dir / folder).glob("*.*"):
                path.unlink()
    running(both, False)


def running(both: Both, up: bool) -> None:
    def change(text: str) -> str:
        return json.dumps({**json.loads(text), "wg_active": up})

    edit(both, "state.json", change)


@contextmanager
def internet(answer: str) -> Iterator[str]:
    """What says from which address it is asked."""

    class Web(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200 if self.path == "/ip" else 404)
            self.end_headers()
            self.wfile.write(answer.encode())

        def log_message(self, format: str, *args: Any) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Web)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


PICKED = r"10\.\d+\.\d+\."


def proposed(both: Both, **env: str) -> None:
    """The network for the VPN is drawn by lot."""
    both.ask("server-settings", **env)
    known(both, rf"\$\.settings\.subnet: old='{PICKED}0/24' new='{PICKED}0/24'$")


def settings(both: Both) -> None:
    machine(both)
    docker = {"OPSDESK_HOST_IP": "192.168.7.5", "OPSDESK_PUBLISHED_PORT": "51820"}
    for env in ({}, docker, {**docker, "OPSDESK_HOST_IP": ""}, {**docker, "OPSDESK_PUBLISHED_PORT": "x"}):
        both.ask("server-settings", **env)
    both.ask("server-ready")
    both.ask(*INIT)
    fresh(both)
    both.ask("server-ready")
    for answer in ("203.0.113.9\n", "<html>", "2001:db8::1", ""):
        with internet(answer) as url:
            proposed(both, SANDBOX_HTTP=url)
            proposed(both, SANDBOX_HTTP=url, **docker)
            proposed(both, SANDBOX_HTTP=url, **{**docker, "OPSDESK_HOST_IP": "300.1.1.1"})
            machine(both, route=ROUTE.replace("192.168.1.10", "9.9.9.9"))  # a rented server asks nobody
            proposed(both, SANDBOX_HTTP=url)
            machine(both)
    machine(both, cards="", route="")
    proposed(both, SANDBOX_HTTP="http://127.0.0.1:9")
    machine(both, cards="2: eth0    inet 10.0.0.5/8 scope global eth0\n")  # nothing is left to propose
    both.ask("server-settings", SANDBOX_HTTP="http://127.0.0.1:9")


def init(both: Both) -> None:
    fresh(both)
    for args in (
        *((), ("host=a.example", "x"), ("host=a.example", "host=b.example"), ("name=x",)),
        *(("host=a;b",), ("host=-a",), ("host=" + "a" * 254,), ("host=a.example", "port=0")),
        *(("host=a.example", "port=70000"), ("host=a.example", "port=x"), ("host=a.example",)),
        *(("host=a.example", "lan=lo"), ("host=a.example", "lan=wlan0")),
        *(
            ("host=a.example", "lan=eth0", "subnet=" + net)
            for net in (
                *("x", "10.8.0.5/24", "fd00::/64", "10.8.0.0/33", "9.9.9.0/24", "10.0.0.0/8", "10.8.0.0/30"),
                *("192.168.1.0/28", "172.17.0.0/16"),
            )
        ),
    ):
        both.ask("server-init", *args)
    both.ask(*INIT, "subnet=192.168.7.0/24", OPSDESK_HOST_IP="192.168.7.5")
    both.ask(*INIT, "subnet=10.8.0.0")  # no longer read as a network of one address
    known(both, "old=.The VPN network must be a private one.+ new=.The VPN network must look like")
    for failing in ("pubkey", "up"):
        both.write("refuse", failing + "\n")
        both.ask(*INIT, "subnet=10.8.0.0/24")
    both.remove("refuse")
    good(both, *INIT, "port=051", "subnet=10.8.0.0/24")
    both.ask("server-ready")
    both.ask("server-settings")
    both.ask("list")
    both.ask(*INIT)


def init_docker(both: Both) -> None:
    """On the address and port that Docker passes on, and with a network for the VPN drawn by lot."""
    fresh(both)
    docker = {"OPSDESK_HOST_IP": "9.9.9.9/22", "OPSDESK_PUBLISHED_PORT": "51999"}
    good(both, *INIT, **docker)
    known(both, rf"\$\.address: old='{PICKED}1' new='{PICKED}1'$")
    for rel in (CONF, "etc/wireguard/wg0.conf"):
        edit(both, rel, lambda text: re.sub(PICKED, "10.8.0.", text))
    both.ask("server-settings", **docker)


def settle(both: Both) -> None:
    machine(both)
    both.ask("server-settle")
    machine(both, cards=CARDS.replace("eth0", "ens3"), route="")
    both.ask("server-settle")
    machine(both, cards=CARDS.replace("eth0", "ens3"), route=ROUTE.replace("eth0", "ens3"))
    good(both, "server-settle")
    good(both, "server-settle")
    fresh(both)
    both.ask("server-settle")
    both.ask("server-save", "host=a.example")


def save(both: Both) -> None:
    machine(both)
    for bad in (
        *("host=a;b", "host=", "port=70000", "port=", "mtu=100", "mtu=9001", "mtu=x", "keepalive=x", "x=1"),
        *("keepalive=3601", "allowed=nope", "allowed=", "allowed=fe80::1%eth0", "allowed=10.0.0.0/8,,"),
    ):
        both.ask("server-save", bad)
    both.write("home/pi/configs/laptop.conf", "changed by hand\n")
    both.remove("home/pi/configs/tablet.conf")
    both.remove("etc/wireguard/configs/old-phone.conf")
    good(
        both,
        "server-save",
        "host=new.example",
        "port=51999",
        "mtu=1420",
        "keepalive=25",
        "allowed=::0/0, 10.1.2.3/8,9.9.9.9",
    )
    good(both, "server-save", "host=new.example", "port=51999", "mtu=1420", "keepalive=25")
    good(both, "server-save", "host=vpn.example.net", "keepalive=0")
    both.write("refuse", "syncconf\n")
    both.ask("server-save", "port=52000", "keepalive=20")
    both.write("refuse", "strip\n")
    both.ask("server-save", "port=52000", "keepalive=20")
    both.remove("refuse")
    running(both, False)
    good(both, "server-save", "port=52001", "mtu=1300")
    edit(both, CONF, lambda text: re.sub(r"PROFILE_HOME=.*", "PROFILE_HOME=/nowhere", text))
    good(both, "server-save", "port=52002")


def save_mtu(both: Both) -> None:
    """The interface's MTU changes last: the old files do not bring it back. The old helper began with it."""
    machine(both)

    def ask(*args: str, order: Callable[[list[str]], list[str]]) -> None:
        got = [side.ask(("server-save", *args), b"", {}) for side in sides(both)]
        both.diffs += same(list(got[0]), list(got[1]), " ".join(args))
        assert order(both.old.calls()) == both.new.calls(), args

    sync, link = "wg syncconf wg0 <root>/etc/wireguard/<temp>", "ip link set dev wg0 mtu "
    ask("mtu=1380", order=lambda did: did[::-1] if did == [link + "1380", sync] else [])
    ask("mtu=1420", "port=51999", order=lambda did: did[::-1])
    both.write("refuse", "syncconf\n")
    ask("mtu=1300", order=lambda did: [sync, sync] if did == [link + "1300", sync, sync] else [])
    both.remove("refuse")
    ask("mtu=9000", order=lambda did: [sync, *did] if did == [link + "9000", sync] else [])


def save_without_lines(both: Both) -> None:
    """The old helper put a missing line into the first device's block, and lost it with that device."""
    machine(both)
    edit(both, "etc/wireguard/wg0.conf", lambda text: re.sub(r"(?m)^(MTU|ListenPort) = .*\n", "", text))
    good(both, "server-save", "port=51999")
    was, now = (json.dumps((s.dir / "etc/wireguard/wg0.conf").read_text()) for s in sides(both))
    lines, begin = r"ListenPort = 51999\nMTU = 1420\n", r"### begin phone ###\n"
    assert begin + lines in was and lines + begin in now
    assert was.replace(lines, "") == now.replace(lines, "")
    both.write("etc/wireguard/wg0.conf", SMALL["wireguard/wg0.conf"])


def restart(both: Both) -> None:
    """The container ends when the answer has gone out."""
    waiting = [subprocess.Popen(["/bin/sleep", "60"]) for _ in sides(both)]
    for side, process in zip(sides(both), waiting, strict=True):
        (side.dir / "run/opsdesk.pid").write_text(f"{process.pid}\n")
    good(both, "app-restart")
    assert [process.wait(timeout=10) for process in waiting] == [-15, -15]
    both.remove("run/opsdesk.pid")


def seal(both: Both) -> None:
    path = "etc/opsdesk-vpn/cloudflare.token"
    good(both, "secrets-seal")
    both.write("state/master.key", bytes(range(32)))
    for text in ("# note\nCLOUDFLARE_DNS_API_TOKEN=%s\n", "CLOUDFLARE_DNS_API_TOKEN='%s'\n\nX=1\n"):
        both.write(path, text % "cf-plain-0123456789", 0o640)
        good(both, "secrets-seal")
        good(both, "secrets-seal")  # it is already
        for side in sides(both):
            found = re.search(r"enc:[^\s']+", (side.dir / path).read_text())
            assert found and (side.dir / path).read_text() == text % found[0]
            state = str(side.dir / "state")
            assert secretbox.unseal(found[0], "cloudflare.token", state) == "cf-plain-0123456789"
            (side.dir / path).write_text("sealed")
    both.write(path, key(1) + "\n")  # only the key: it is sealed when it is saved again
    good(both, "secrets-seal")


SCENARIOS = {
    "settings and what is proposed": settings,
    "first set-up": init,
    "first set-up in Docker's network": init_docker,
    "a new machine": settle,
    "settings saved": save,
    "MTU saved": save_mtu,
    "settings saved without the lines": save_without_lines,
    "restart of the container": restart,
    "the Cloudflare key sealed": seal,
}
