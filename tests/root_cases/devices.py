"""Devices: added, switched, removed; their profiles and keys; WireGuard itself, checked after a restart."""

from __future__ import annotations

import json
import os
import re
import stat
import time
from collections.abc import Callable
from typing import Any

from root_stubs import others
from root_tools import Both, key

WG0, CLIENTS = "etc/wireguard/wg0.conf", "etc/wireguard/configs/clients.txt"
SERVER, NEW_KEYS = "etc/opsdesk-vpn/server.conf", "etc/wireguard/opsdesk-new-keys.json"

# `loaded` gets every configuration that the interface was given, so that they are compared as well. A file
# named refuse-... makes that step fail, and up-does-nothing says that it started when it did not.
FAKE = """#!/bin/sh
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
[ "$1" != syncconf ] || { echo "== $1"; cat "$3"; } >> "@ROOT@/loaded"
[ ! -e "@ROOT@/refuse-$1" ] || { echo "Line unrecognized: refused" >&2; exit 1; }
if [ "$1" = up ] && [ -e "@ROOT@/up-does-nothing" ]; then exit 0; fi
exec "@PYTHON@" -I "@FAKESYS@" --root "@ROOT@" %s "$@"
"""
TOOLS = {"wg": FAKE % "wg", "wg-quick": FAKE % "wg-quick"}

# Nobody reads these: systemd's own words, sums that the pages make from the snapshot, and a folder.
UNREAD = {
    *("ActiveState", "SubState", "ActiveEnterTimestamp", "Result"),
    *("latest_handshake", "traffic_rx", "traffic_tx", "install_home"),
}


def old(h, root):
    others(h, "devices")
    say = h.print

    def without_unread(text):
        answer = json.loads(text)
        say(
            json.dumps(
                {k: v for k, v in answer.items() if k not in UNREAD} if isinstance(answer, dict) else answer
            )
        )

    h.print = without_unread


def edit(both: Both, rel: str, change: Callable[[str], str]) -> None:
    """The same change to a file on both sides."""
    path = both.old.dir / rel
    text = path.read_text().replace(str(both.old.dir), "<root>")
    both.write(rel, change(text), stat.S_IMODE(path.stat().st_mode))


def settings(both: Both, **values: str) -> None:
    def change(text: str) -> str:
        for k, v in values.items():
            text = re.sub(rf"(?m)^{k}=.*$", f"{k}={v}", text)
        return text

    edit(both, SERVER, change)


def without_block(name: str) -> Callable[[str], str]:
    return lambda text: re.sub(rf"(?ms)^### begin {name} ###\n.*?^### end {name} ###\n", "", text)


def pubkeys(both: Both) -> dict[str, str]:
    return {ln.split()[0]: ln.split()[1] for ln in (both.old.dir / CLIENTS).read_text().splitlines()}


def refused(both: Both, *argv: str, at: str = "syncconf") -> None:
    """WireGuard says no: everything must be as it was."""
    both.write(f"refuse-{at}", "")
    before = {side: side.files() for side in (both.old, both.new)}
    assert both.ask(*argv) is None
    for side, files in before.items():
        now = side.files()
        for name in {*files, *now} - {"loaded"}:
            if files.get(name) != now.get(name):
                both.diffs.append(f"{both.name} ({' '.join(argv)}): {side.name} left {name} changed")
    both.remove(f"refuse-{at}")


# ---- profiles


def info(both: Both) -> None:
    both.ask("info")
    for name, bad, good in (
        ("ALLOWED", "10.8.0.0/24; rm -rf /", "10.8.0.0/24, fd11::/64"),
        ("ENDPOINT", "nas:port", "nas.home.example:51820"),
        ("KEEPALIVE", "-1", "15"),
    ):
        both.ask("info", **{"OPSDESK_VPN_SPLIT_" + name: good})
        both.ask("info", **{"OPSDESK_VPN_SPLIT_" + name: bad})
        both.ask("add", "new", "split", **{"OPSDESK_VPN_SPLIT_" + name: bad})
    both.ask("info", OPSDESK_HOST_IP="192.168.7.2/16")
    settings(both, LAN_INTERFACE="", PORT="51900")
    both.ask("info")
    both.ask("add", "new", "split")
    both.ask("info", OPSDESK_HOST_IP="192.168.7.2")
    both.ask("add", "new", "split", OPSDESK_HOST_IP="192.168.7.2")


def add(both: Both) -> None:
    folders = [side.dir / "etc/wireguard/keys" for side in (both.old, both.new)]
    for folder in folders:
        folder.rmdir()
    both.ask("add", "new", "full")
    assert {stat.S_IMODE(folder.stat().st_mode) for folder in folders} == {0o700}
    both.ask("add", "at-home", "split")
    both.ask("conf", "new")
    both.ask("list")
    settings(both, MTU="1380", DNS1="9.9.9.9", DNS2="1.1.1.1", KEEPALIVE="25", CLIENT_ALLOWED_IPS="")
    both.ask("add", "new.2", "full")
    both.ask("add", "new-2", "split")
    settings(both, DNS1="", SUBNET6="", MTU="", KEEPALIVE="off")
    both.ask("add", "3-new", "full")
    both.ask("add", "4_new", "split")
    settings(both, DNS2="", PROFILE_HOME="")
    both.ask("add", "no-copy", "full")
    both.ask("list")
    both.ask("snapshot")


def add_to_ragged_files(both: Both) -> None:
    """The last lines lack their end, and an address is only in wg0.conf."""
    edit(both, CLIENTS, lambda t: "\n".join(t.splitlines()[:-1]))
    edit(both, WG0, lambda t: t + "#[disabled] AllowedIPs = 10.8.0.11/32, fd11:5ee:bad:c0de::a08:b/128")
    both.write("etc/wireguard/keys/server_pub", key(7) + "\n")
    both.ask("add", "new", "full")
    both.ask("add", "newer", "full")
    both.write("etc/wireguard/keys/server_pub", "nonsense\n")
    both.ask("add", "newest", "full")


def add_while_down(both: Both) -> None:
    edit(both, "state.json", lambda t: t.replace('"wg_active": true', '"wg_active": false'))
    both.ask("add", "new", "full")
    both.ask("off", "new")
    both.ask("remove", "new")
    both.ask("status")


def add_refused(both: Both) -> None:
    for args in (
        (),
        ("../x",),
        ("a b", "full"),
        ("server", "full"),
        ("12", "full"),
        ("x" * 16, "full"),
        ("-x", "full"),
    ):
        both.ask("add", *args)
    for args in (
        ("map", "full"),
        ("proxmox", "full"),
        ("new",),
        ("new", "half"),
        ("phone", "full"),
        ("phone", "split"),
    ):
        both.ask("add", *args)
    both.write("etc/wireguard/configs/left.conf", "[Interface]\n")
    both.ask("add", "left", "full")
    both.write(
        "state/network.json",
        json.dumps({"links": {"berlin": {"slot": 1, "pub": key(1), "exit": True, "lans": []}}}),
    )
    both.ask("add", "berlin", "full")
    settings(both, SUBNET="10.8.0.0/29")
    both.ask("add", "new", "full")
    settings(both, SUBNET="")
    both.ask("add", "new", "full")
    both.ask("add", "new", "split")


def taken_back(both: Both) -> None:
    both.ask("add", "mine", "full")
    for at in ("syncconf", "strip"):
        refused(both, "add", "new", "full", at=at)
        refused(both, "add", "new", "split", at=at)
        refused(both, "off", "mine", at=at)
        refused(both, "on", "office-pc", at=at)
        refused(both, "remove", "mine", at=at)
    settings(both, HOST="")
    both.ask("add", "new", "full")
    both.ask("add", "new", "split")
    settings(both, HOST="vpn.example.net")
    edit(both, WG0, lambda t: re.sub(r"(?m)^PrivateKey = .*\n", "", t, count=1))
    both.ask("add", "new", "full")
    both.ask("list")


def owner_of_copies(both: Both) -> None:
    """The copy belongs to the user whose folder it is, and nobody outside their group reads it."""
    for side in (both.old, both.new):
        os.chown(side.dir / "home/pi/configs", 1234, 1235)
    both.ask("add", "new", "full")
    both.ask("add", "at-home", "split")
    for name in ("new", "at-home"):
        st = (both.new.dir / f"home/pi/configs/{name}.conf").stat()
        assert (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (1234, 1235, 0o640)
    both.remove("home/pi/configs/new.conf")
    both.ask("remove", "new")
    both.ask("remove", "at-home")


def nothing_there(both: Both) -> None:
    for rel in (SERVER, CLIENTS, WG0):
        both.remove(rel)
    for argv in (("add", "new", "full"), ("off", "phone"), ("remove", "phone"), ("conf", "phone"), ("info",)):
        both.ask(*argv)
    both.ask("client-settings", "phone")
    both.ask("client-key-prepare", "phone", key(1))
    both.ask("status")
    both.ask("restart")


# ---- on, off, away


def switched(both: Both) -> None:
    for argv in (
        ("off", "phone"),
        ("off", "phone"),
        ("list",),
        ("on", "phone"),
        ("on", "phone"),
        ("on", "office-pc"),
    ):
        both.ask(*argv)
    both.ask("add", "a.b", "full")
    both.ask("add", "axb", "full")
    both.ask("off", "axb")
    both.ask("off", "a.b")
    both.ask("on", "a.b")
    both.ask("snapshot")
    for verb in ("on", "off", "remove", "conf", "client-settings"):
        for args in ((), ("ghost",), ("../phone",), ("server",)):
            both.ask(verb, *args)
    edit(both, WG0, without_block("nas"))
    both.ask("off", "nas")
    both.ask("on", "nas")
    edit(both, WG0, lambda t: t.rstrip("\n"))  # the last one, without the end of its line
    both.ask("off", "axb")
    both.ask("on", "axb")


def network(links: dict[str, Any], exits: dict[str, str], home: list[str]) -> str:
    return json.dumps(
        {
            "lan_access": False,
            "lan_subnet": "192.168.1.0/24",
            "client_to_client": True,
            "links": links,
            "exits": exits,
            "exit_home": home,
        }
    )


def removed(both: Both) -> None:
    link = {"pub": key(1), "exit": True, "lans": ["192.168.9.0/24"]}
    links = {"nas": {"slot": 1, **link}, "router": {"slot": 2, **link}}
    both.write(
        "state/network.json",
        network(links, {"phone": "nas", "laptop": "nas", "tv": "router"}, ["laptop", "phone"]),
    )
    both.ask("remove", "phone")  # it had an exit
    both.ask("add", "phone", "full")  # and the next one with that name has none
    both.ask("remove", "nas")  # it was an exit: who used it stays blocked
    both.ask("remove", "camera")  # neither
    edit(both, WG0, without_block("tablet"))
    both.ask("remove", "tablet")
    both.ask("remove", "office-pc")
    both.ask("list")
    both.ask("snapshot")


def last_exit_removed(both: Both) -> None:
    both.write("state/network.json", network({}, {"phone": "gone"}, ["phone"]))
    both.ask("remove", "phone")
    for side in (both.old, both.new):  # an empty list and none are the same
        path = side.dir / "state/network.json"
        path.write_text(
            json.dumps({k: v for k, v in json.loads(path.read_text()).items() if v not in ({}, [])})
        )


def shown(both: Both) -> None:
    for name in ("phone", "nas", "office-pc"):
        both.ask("conf", name)
        both.ask("client-settings", name)
    rel = "etc/wireguard/configs/phone.conf"
    both.write(
        rel,
        "[Interface]\nprivatekey = SECRET\nAddress = 10.8.0.2, FD11:0::2/64, nonsense\n"
        "DNS=10.8.0.1,home.example, 2620:FE::fe\nMTU = 9000\n\n[Peer]\nPublicKey = P\n"
        "AllowedIPs = 10.8.0.5/24, 192.168.1.7, ::0/0\nPersistentKeepalive = off\n",
    )
    both.ask("client-settings", "phone")
    both.write(rel, "[Interface]\nMTU = 1280\n[Peer]\nPersistentKeepalive = 65536\n")
    both.ask("client-settings", "phone")
    both.write(rel, "")
    both.ask("client-settings", "phone")
    both.remove(rel)
    both.ask("client-settings", "phone")
    both.ask("conf", "phone")
    for side in (both.old, both.new):
        (side.dir / rel).symlink_to(side.dir / "etc/wireguard/configs/nas.conf")
    both.ask("conf", "phone")


# ---- a device's own key


def own_key(both: Both) -> None:
    both.ask("add", "pc", "full")
    got = both.ask("client-key-prepare", "pc", key(1))
    spare = got["addresses"][0].removesuffix("/32")
    both.ask("client-key-prepare", "nas", key(1))  # somebody else waits with it
    for args in (
        ("pc", key(1), "10.8.0.11"),
        ("pc", key(1), ""),
        ("pc", key(2), spare),
        ("nas", key(1), spare),
        (),
        ("pc",),
        ("pc", key(1)),
        ("ghost", key(1), spare),
        ("office-pc", key(1), spare),
        ("pc", "x", spare),
    ):
        both.ask("client-key-confirm", *args)
    refused(both, "client-key-confirm", "pc", key(1), spare)
    both.ask("client-key-confirm", "pc", key(1), spare)
    both.ask("client-key-confirm", "pc", key(1), spare)  # the first answer was lost
    both.ask("list")
    both.ask("conf", "pc")
    both.ask("client-key-prepare", "nas", key(1))  # now it is this device's
    both.ask("client-key-prepare", "pc", key(1))
    both.ask("client-key-prepare", "pc", key(3))  # and it can change again
    both.ask("add", "new", "full")  # not on the spare address
    both.ask("off", "pc")
    both.ask("client-key-confirm", "pc", key(3), spare)
    both.ask("on", "pc")
    both.ask("remove", "pc")
    both.ask("add", "pc", "full")
    both.ask("client-key-confirm", "pc", key(3), spare)


def key_refused(both: Both) -> None:
    keys = pubkeys(both)
    both.write("etc/wireguard/keys/server_pub", key(9) + "\n")
    for args in (
        (),
        ("../x", key(1)),
        ("pc",),
        ("phone",),
        ("phone", "short"),
        ("phone", key(1)[:-2] + "B="),
        ("phone", key(1), "more"),
        ("ghost", key(1)),
        ("office-pc", key(1)),
        ("phone", key(9)),
        ("phone", keys["phone"]),
        ("phone", keys["nas"]),
        ("phone", keys["office-pc"]),
    ):
        both.ask("client-key-prepare", *args)
    refused(both, "client-key-prepare", "phone", key(1))
    refused(both, "client-key-prepare", "phone", key(1), at="strip")
    settings(both, SUBNET="10.8.0.0/29")
    both.ask("client-key-prepare", "phone", key(1))
    settings(both, SUBNET="10.8.0.0/24")
    both.remove("etc/wireguard/keys/server_pub")
    edit(both, WG0, lambda t: re.sub(r"(?m)^PrivateKey = .*\n", "", t, count=1))
    both.ask("client-key-prepare", "phone", key(1))
    both.write("etc/wireguard/keys/server_pub", key(9) + "\n")
    both.remove("etc/wireguard/configs/phone.conf")
    both.ask("client-key-prepare", "phone", key(1))


def waiting(both: Both, names: list[str], until: int) -> None:
    keys = pubkeys(both)
    rows = {
        n: {"pub": key(100 + i), "psk": key(50), "ip": f"10.8.0.{100 + i}", "until": until, "old": keys[n]}
        for i, n in enumerate(names)
    }
    both.write(NEW_KEYS, json.dumps(rows))


def keys_in_time(both: Both) -> None:
    now = int(time.time())
    waiting(both, ["laptop", "phone"], now - 1)
    both.ask("client-key-confirm", "phone", key(101), "10.8.0.101")
    both.ask("off", "tv")
    waiting(both, ["laptop", "phone"], now + 300)
    both.ask("on", "tv")
    both.ask("off", "laptop")  # its key ends with it
    both.ask("client-key-confirm", "phone", key(101), "10.8.0.101")
    both.ask("client-key-prepare", "nas", key(1))
    both.write(NEW_KEYS, "nonsense")
    both.ask("client-key-confirm", "nas", key(1), "10.8.0.11")
    waiting(both, ["phone"], now + 300)  # the key of an earlier device with this name
    edit(both, NEW_KEYS, lambda t: re.sub(r'"old": "[^"]*"', '"old": "' + key(5) + '"', t))
    both.ask("client-key-confirm", "phone", key(100), "10.8.0.100")


def many_keys(both: Both) -> None:
    names = [f"pc{i:02}" for i in range(20)]
    first = 0x0A080014  # 10.8.0.20
    lines = "".join(f"{n} {key(200 + i)} 1700000000 {first + i}\n" for i, n in enumerate(names))
    edit(both, CLIENTS, lambda t: t + lines)
    waiting(both, names, int(time.time()) + 300)
    both.ask("client-key-prepare", "phone", key(1))
    both.write("etc/wireguard/configs/pc19.conf", "[Interface]\n")
    both.ask("client-key-prepare", "pc19", key(1))  # one of the twenty may try another


def key_and_copy(both: Both) -> None:
    """The profile in the user's folder: edited, gone, or a link."""
    waiting(both, ["laptop", "phone", "tv"], int(time.time()) + 300)
    both.write("home/pi/configs/laptop.conf", "edited\n", 0o640)
    both.ask("client-key-confirm", "laptop", key(100), "10.8.0.100")
    both.remove("home/pi/configs/phone.conf")
    both.ask("client-key-confirm", "phone", key(101), "10.8.0.101")
    links = [side.dir / "home/pi/configs/tv.conf" for side in (both.old, both.new)]
    for link in links:
        link.unlink()
        link.symlink_to("nas.conf")
    both.ask("client-key-confirm", "tv", key(102), "10.8.0.102")
    # The old helper put a file in place of the link, with the mode of what it led to. Now a link stays one.
    assert links[1].is_symlink() and not links[0].is_symlink()
    links[0].unlink()
    links[0].symlink_to("nas.conf")
    edit(both, WG0, without_block("nas"))
    waiting(both, ["nas"], int(time.time()) + 300)
    both.ask("client-key-confirm", "nas", key(100), "10.8.0.100")


# ---- WireGuard itself


def status(both: Both) -> None:
    both.ask("status")
    both.write("state/opsdesk-wg0.since", "Mon 2026-12-14 09:41:03 UTC\n", 0o644)
    both.ask("status")
    both.write("state/opsdesk-wg0.since", "nonsense\n", 0o644)
    both.ask("status")
    both.ask("off", "phone")
    settings(both, PORT="51821")
    both.ask("status")
    settings(both, PORT="")
    both.ask("status")
    both.remove(CLIENTS)
    both.ask("status")


def restarted(both: Both) -> None:
    both.ask("restart")
    both.ask("status")
    both.ask("snapshot")
    edit(both, "state.json", lambda t: t.replace('"wg_active": true', '"wg_active": false'))
    both.ask("status")
    both.ask("restart")  # it was down
    settings(both, PORT="51821")
    both.ask("restart")  # on another port than it should be
    settings(both, PORT="51820")
    edit(both, CLIENTS, lambda t: t + f"ghost {key(1)} 1700000000 {0x0A0800C8}\n")
    both.ask("restart")  # a device is missing
    both.remove(CLIENTS)
    both.ask("restart")  # nobody knows which ones to expect


def restart_fails(both: Both) -> None:
    both.write("refuse-down", "")
    both.ask("restart")
    both.ask("status")
    both.remove("refuse-down")
    both.write("refuse-up", "")
    both.ask("restart")
    both.ask("status")
    both.remove("refuse-up")
    both.write("up-does-nothing", "")
    both.ask("restart")
    both.remove("up-does-nothing")
    both.ask("restart")
    both.ask("status")


SCENARIOS = {
    "info": info,
    "add": add,
    "add to ragged files": add_to_ragged_files,
    "add while WireGuard is down": add_while_down,
    "add refused": add_refused,
    "taken back": taken_back,
    "owner of the copies": owner_of_copies,
    "no VPN yet": nothing_there,
    "on and off": switched,
    "remove": removed,
    "the last exit removed": last_exit_removed,
    "conf and client-settings": shown,
    "own key": own_key,
    "own key refused": key_refused,
    "own key in time": keys_in_time,
    "twenty keys at once": many_keys,
    "own key and the copy": key_and_copy,
    "status": status,
    "restart": restarted,
    "restart fails": restart_fails,
}
