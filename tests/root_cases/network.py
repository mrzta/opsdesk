"""The network: the firewall, LAN access, exit nodes and VPN providers. The exact commands are compared, in
their order, with what goes in on stdin; and at the end what the kernel holds."""

import inspect
import json
import shutil
import socket
from typing import Any

from root_stubs import others
from root_tools import TIME_KEYS, Both, key

TIME_KEYS.add("lost")  # for how many seconds a link has not answered


def kernel(root, tool, fakesys, args):
    """ip, wg, iptables and conntrack for a kernel that is a file. Runs on its own: see TOOLS."""
    import json
    import os
    import shutil
    import sys

    tool = tool.removesuffix(".own")
    path, line = root + "/kernel.json", " ".join([tool, *args])
    with open(path) as f:
        k = json.load(f)

    def leaves(ip):
        """A packet from this device to the internet goes out through this server's own card."""
        for rule in sorted(k["rules"]["-4"], key=lambda r: r["priority"]):
            routes = k["routes"].get("-4 " + str(rule["table"]), [])
            if rule["src"] == ip and any(r["dst"] == "default" for r in routes):
                return False
        for words in (rule.split() for rule in k["chains"].get("filter OPSDESK-FWD", [])):
            where = dict(zip(words[::2], words[1::2], strict=False))
            if where.get("-o") == "eth0" and where["-s"] in (ip, "10.8.0.0/24") and "-d" not in where:
                return words[-1] == "ACCEPT"
        return False

    def done(out="", refused=""):
        k["leaked"] += [ip + " after " + line for ip in k["guard"] if leaves(ip)]
        with open(path, "w") as f:
            json.dump(k, f, indent=1)
        sys.stdout.write(out)
        sys.stderr.write(refused and refused + "\n")
        sys.exit(1 if refused else 0)

    for part, times in k["fail"].items():
        if part in line and times:
            k["fail"][part] -= 1
            done(refused="it is busy")
    said = ""
    if tool == "iptables-restore" or "/dev/stdin" in args:
        said = sys.stdin.read()
        with open(root + "/calls.log", "a") as f:
            f.write("".join("  < %s\n" % ln for ln in said.splitlines()))

    if tool == "iptables-restore":
        if not k["restore"]:
            done(refused="not supported")
        table = said.split("\n")[0][1:]
        for ln in said.splitlines():
            if ln.startswith(":"):
                k["chains"][table + " " + ln[1:].split()[0]] = []
            elif ln.startswith("-A "):
                k["chains"][table + " " + ln.split()[1]].append(ln.split(" ", 2)[2])
        done()
    if tool == "iptables":
        table = args[1] if args[0] == "-t" else "filter"
        verb, name, *rest = args[2:] if args[0] == "-t" else args
        chain = k["chains"].get(table + " " + name)
        if verb == "-N":
            k["chains"].setdefault(table + " " + name, [])
            done(refused="Chain already exists" if chain is not None else "")
        if chain is None:
            done(refused="No chain/target/match by that name")
        at = int(rest.pop(0)) if rest and rest[0].isdigit() else 0
        rule = " ".join(rest)
        if verb == "-S":
            done("-N %s\n" % name + "".join("-A %s %s\n" % (name, r) for r in chain))
        elif verb == "-I":
            chain.insert(max(at - 1, 0), rule)
        elif verb == "-A":
            chain.append(rule)
        elif verb == "-D" and at:
            del chain[at - 1]
        elif rule not in chain:
            done(refused="Bad rule")
        elif verb == "-D":
            chain.remove(rule)
        done()

    if tool == "wg" and args == ["show", "all", "transfer"]:
        rows = [(card, pub, rx) for card, peers in k["peers"].items() for pub, rx in peers.items()]
        done("".join("%s\t%s\t%d\t5\n" % row for row in rows))
    if tool == "wg" and args[0] in ("show", "set", "syncconf") and args[1] != "wg0":
        if args[1] not in k["cards"]:
            done(refused="No such device")
        peers = k["peers"].setdefault(args[1], {})
        if args[0] == "show":
            done("\n".join(peers) + "\n")
        elif args[0] == "syncconf":
            pub = next(ln.split(" = ")[1] for ln in said.splitlines() if ln.startswith("PublicKey"))
            k["peers"][args[1]] = {pub: peers.get(pub, 0)}
        elif args[-1] == "remove":
            del peers[args[3]]
        else:
            peers.setdefault(args[args.index("peer") + 1], 0)
        done()
    if tool in ("wg", "wg-quick"):
        os.execv(sys.executable, [sys.executable, "-I", fakesys, "--root", root, tool, *args])  # noqa: S606
    if tool != "ip":
        done()

    family = "-6" if "-6" in args else "-4"
    what, verb, *rest = [a for a in args if a not in ("-j", "-o", "-4", "-6")]
    closed = rest[:1] == ["unreachable"]
    rest = rest[1:] if closed else rest
    first, pairs = (rest[0], rest[1:]) if len(rest) % 2 else ("", rest)
    opt = dict(zip(pairs[::2], pairs[1::2], strict=True))
    if opt.get("dev", "lo") not in k["cards"]:
        done(refused="Cannot find device")
    if what == "addr" and "-o" in args:
        done("".join("2: x    inet %s scope global\n" % a for a in k["cards"][opt["dev"]]["addr"]))
    elif what == "addr" and verb == "show":
        shown = []
        for name in [opt["dev"]] if "dev" in opt else k["cards"]:
            split = [a.split("/") for a in k["cards"][name]["addr"]]
            shown.append({"ifname": name, "addr_info": [{"local": a, "prefixlen": int(n)} for a, n in split]})
        done(json.dumps(shown))
    elif what == "addr":
        card = k["cards"][opt["dev"]]
        card["addr"] = [] if verb == "flush" else [a for a in card["addr"] if a != first] + [first]
    elif what == "link" and verb == "show":
        done(json.dumps([{"ifname": n, "mtu": c["mtu"]} for n, c in k["cards"].items()]))
    elif what == "link":
        name, switches = rest[0], root + "/sys/net/ipv4/conf/" + rest[0]
        if verb == "add":
            k["cards"][name] = {"mtu": 1420, "up": False, "addr": []}
            os.makedirs(switches)
            with open(switches + "/rp_filter", "w") as f:
                f.write("1")
        elif verb == "del":
            del k["cards"][name]
            k["peers"].pop(name, None)
            k["routes"] = {t: [r for r in rs if r.get("dev") != name] for t, rs in k["routes"].items()}
            shutil.rmtree(switches)
        else:
            k["cards"][name].update(mtu=int(rest[2]), up=rest[3] == "up")
    elif what == "route":
        table = k["routes"].setdefault(family + " " + opt.get("table", "main"), [])
        if verb == "show":
            done(json.dumps(table))
        one = "metric" if verb == "replace" else "dev"
        same = [r for r in table if r["dst"] == first and r.get(one) == opt.get(one)]
        if verb == "del" and not same:
            done(refused="RTNETLINK answers: No such process")
        table[:] = [r for r in table if r not in same]
        if verb == "replace":
            row = {"dst": first, "metric": opt.get("metric"), "protocol": opt.get("proto", "boot")}
            table.append({**row, **({"type": "unreachable"} if closed else {"dev": opt["dev"]})})
    elif what == "rule":
        rules = k["rules"][family]
        if verb == "show":
            done(json.dumps(rules))
        row = {"priority": int(opt["pref"]), "src": opt.get("from", "all"), "table": opt.get("lookup")}
        same = [r for r in rules if (r["priority"], r["src"]) == (row["priority"], row["src"])]
        same = [r for r in same if row["table"] in (None, r["table"])]
        if bool(same) == (verb == "add"):
            done(refused="RTNETLINK answers: not possible")
        rules.append({**row, "iif": opt.get("iif")}) if verb == "add" else rules.remove(same[0])
    done()


TOOLS = dict.fromkeys(
    ("ip", "wg", "wg-quick", "iptables", "iptables-restore", "conntrack"),
    "#!@PYTHON@ -IS\nimport sys\n%s\nkernel('@ROOT@', '@TOOL@', '@FAKESYS@', sys.argv[1:])\n"
    % inspect.getsource(kernel),
)
TOOLS["dnsmasq"] = "#!/bin/sh\nexit 0\n"
KERNEL: dict[str, Any] = {
    "guard": [],  # devices that may not leave through this server
    "leaked": [],  # those that could, and after which command
    "fail": {},
    "restore": True,
    "chains": {
        "filter INPUT": [],
        "filter FORWARD": ["-j DOCKER-USER", "-j DOCKER-FORWARD"],
        "filter DOCKER-USER": ["-i wg0 -o wg0 -j ACCEPT"],
        "nat PREROUTING": [],
        "nat POSTROUTING": [],
        "mangle FORWARD": [],
    },
    "cards": {
        "lo": {"mtu": 65536, "up": True, "addr": ["127.0.0.1/8"]},
        "eth0": {"mtu": 1500, "up": True, "addr": ["192.168.1.10/24"]},
        "wg0": {"mtu": 1420, "up": True, "addr": ["10.8.0.1/24"]},
    },
    "peers": {"wg0": {key(1): 7}},
    "routes": {"-4 main": [{"dst": "192.168.1.0/24", "dev": "eth0", "protocol": "kernel", "metric": None}]},
    "rules": {"-4": [{"priority": 0, "src": "all", "table": "local"}], "-6": []},
}
# What nobody reads: which programs and chains there are, and the exits, which links-status says.
UNREAD: tuple[str, ...] = ("iface", "iptables", "docker_user", "fwd_chain", "nat_chain", "c2c_in_wgconf")
UNREAD += ("links", "exits", "exit_home")


def old(h, root):
    others(h, "network")
    status, save, choices, apply = h.net_status_dict, h.save_net_state, h.exit_choices, h.cmd_net_apply
    links_status, connect = h.links_status, h.socket.create_connection
    rule_plan, links, points = h.rule_plan, h.apply_links, h.apply_exits
    saved: list[Any] = []
    broken: list[SystemExit] = []
    h.net_status_dict = lambda: {k: v for k, v in status().items() if k not in UNREAD}
    # The devices of an exit in the order of their names, not in that of choosing them: both mean the same.
    h.exit_choices = lambda st: dict(sorted(choices(st).items()))
    # Why the old rules could not be put back: it only wrote the exit code.
    h.DieExit.__str__ = lambda e: str(e.msg)

    def save_net_state(st):  # without what is empty, which says the same
        saved.append(st)
        given = (st.get("links") or {}).items()
        st = {**st, "links": {n: {k: v for k, v in ln.items() if v != "" or k == "pub"} for n, ln in given}}
        save({k: v for k, v in st.items() if v or k not in ("links", "exits", "exit_home")})

    # Two leaks. After a start the filter let every device out here before the routes of those with an exit
    # were there ("leaked" says so in "after a restart" without this). And when a link could not be made,
    # those routes never came.
    def closed_plan(st, dev, docker_user, home=()):
        plan, ways = rule_plan(st, dev, docker_user, home), h.exit_ways(st, home)
        if dev and ways:
            ips = {c["name"]: c["ip"] for c in h.clients()}
            here = ["-i", h.IFACE, "-o", dev]
            vpn = ["-A", h.FWD_CHAIN, "-s", h.wg_subnet(), *here]
            at = plan["filter"].index([*vpn, "-j", "ACCEPT"])
            rules = [[*vpn, "-d", net, "-j", "ACCEPT"] for net in h.DNS_KEEP]
            rules += [["-A", h.FWD_CHAIN, "-s", ips[d], *here, "-j", "DROP"] for d in ways]
            plan["filter"][at:at] = rules
        return plan

    def apply_links(st):
        broken.clear()
        try:
            links(st)
        except SystemExit as e:
            broken.append(e)

    def apply_exits(*args):
        points(*args)
        if broken:
            raise broken.pop()

    def net_apply(args):
        """One that failed stayed in network.json: the page showed it, and the next start did it. It is taken
        back, like every other change."""
        before = h.load_net_state()
        try:
            apply(args)
        except BaseException:
            if saved:
                h.save_net_state(before)
                try:
                    h.apply_network(before)
                except SystemExit as e:
                    said = "the network rules before the failed change could not be put back: %s"
                    h.net_log("-", "-", said % e)
            raise

    def links_now():  # without links there is nothing to remember, so nothing is written
        st, look = h.load_net_state(), h.link_seen
        if not (st.get("links") or st.get("exits")):
            h.link_seen = lambda: {"home": []}
        try:
            return links_status()
        finally:
            h.link_seen = look

    def create_connection(*args, **kw):  # each language has its own words around the reason
        try:
            return connect(*args, **kw)
        except OSError as e:
            raise OSError((e.strerror or str(e)).lower()) from None

    h.save_net_state, h.links_status, h.CMDS["net-apply"] = save_net_state, links_now, net_apply
    h.rule_plan, h.apply_links, h.apply_exits = closed_plan, apply_links, apply_exits
    h.socket.create_connection = create_connection


# ---- what a scenario does


def each(both: Both, command: str, lines: str) -> None:
    """The command with the arguments of each line."""
    for line in lines.strip().splitlines():
        both.ask(*command.split(), *line.split())


def edit(both: Both, rel: str, change) -> None:
    for side in (both.old, both.new):
        path = side.dir / rel
        data = json.loads(path.read_text())
        change(data)
        path.write_text(json.dumps(data))


def failing(both: Both, *parts: str, times: int = 1) -> None:
    """Commands with this in them fail, so many times (-1: always)."""
    edit(both, "kernel.json", lambda k: k.update(fail=dict.fromkeys(parts, times)))


def receives(both: Both, **rx: int) -> None:
    """The links have received so many bytes."""

    def change(k):
        for card, n in rx.items():
            k["peers"][card] = dict.fromkeys(k["peers"][card], n)

    edit(both, "kernel.json", change)


def still_there(both: Both) -> None:
    """Every link received something again: for a scenario that takes longer than a silent link is given."""

    def change(k):
        for card, peers in k["peers"].items():
            if card.startswith("opsx"):
                k["peers"][card] = {pub: rx + 1 for pub, rx in peers.items()}

    edit(both, "kernel.json", change)


def guard(both: Both, *ips: str) -> None:
    """From now on these devices never leave through this server, not even between two commands."""
    edit(both, "kernel.json", lambda k: k.update(guard=ips))


def later(both: Both, secs: int) -> None:
    """The last look at the links was so long ago."""

    def change(seen):
        for x in (x for card, x in seen.items() if card != "home"):
            x.update({k: v - secs for k, v in x.items() if k != "rx" and v})

    edit(both, "run/opsdesk-links.json", change)


def lose_cards(both: Both, *slots: int) -> None:
    """The links are gone from the kernel, as after a restart."""

    def change(k):
        for n in slots:
            del k["cards"]["opsx%d" % n], k["peers"]["opsx%d" % n]

    edit(both, "kernel.json", change)
    for side in (both.old, both.new):
        for n in slots:
            shutil.rmtree(side.dir / ("sys/net/ipv4/conf/opsx%d" % n))


def link(slot: int, exit: bool = True, *lans: str, **more: str) -> dict[str, Any]:
    return {"slot": slot, "pub": key(slot), "exit": exit, "lans": list(lans), **more}


def state(both: Both, **st: Any) -> None:
    st = {"lan_access": False, "client_to_client": False, **st}
    both.write("state/network.json", json.dumps(st), 0o644)


def exits(both: Both) -> None:
    """nas and router offer their internet, and answer."""
    state(both, links={"nas": link(1), "router": link(2)})
    both.ask("net-apply")
    receives(both, opsx1=100, opsx2=100)
    both.ask("links-check")


def rewrite(both: Both, rel: str, change) -> None:
    for side in (both.old, both.new):
        path = side.dir / rel
        text = path.read_text()
        assert change(text) != text
        path.write_text(change(text))


CONF = "etc/opsdesk-vpn/server.conf"

# ---- the firewall and the LAN


def lan_and_each_other(both: Both) -> None:
    both.ask("net-status")
    for argv in (
        "lan=off c2c=off",
        "lan=off c2c=off",
        "lan=on client=nas",
        "lan=on client=nas",
        "lan=on clients=exact client=router",
        "lan=on lan_subnet=192.168.77.0/24",
        "lan=on lan_subnet=172.16.5.9/20 clients=exact client=nas client=router",
        "lan=on lan_subnet=172.17.0.0/16 clients=exact client=router",
        "c2c=on",
        "c2c=on",
        "lan=off lan_subnet=192.168.1.0/24",
        "lan=off c2c=off",
    ):
        both.ask("net-apply", *argv.split())
        both.ask("net-status")
    both.ask("links-status")
    both.ask("links-check")


def net_apply_refused(both: Both) -> None:
    both.ask("net-apply", "lan=off")
    each(
        both,
        "net-apply",
        """nonsense
        lan=maybe
        c2c=
        speed=9
        clients=some
        client=../x
        client=server
        lan_subnet=here
        lan_subnet=8.8.8.0/24
        lan_subnet=192.168.1.10
        lan_subnet=fd00::/64
        lan_subnet=10.0.0.0/7
        lan=on lan_subnet=10.8.0.0/16
        lan=on client=nas client=phone""",
    )
    both.ask("net-status")
    nas = "etc/wireguard/configs/nas.conf"
    both.write(nas, "[Interface]\nDNS = 9.9.9.9\n\n[Peer]\nEndpoint = a:1\n")
    both.ask("net-apply", "lan=on", "client=nas")
    both.write(nas, "[Peer]\nallowedips=192.168.1.0/24\n")
    both.ask("net-status")
    both.ask("net-apply", "lan=on", "clients=exact")
    for side in (both.old, both.new):
        (side.dir / nas).rename(side.dir / "etc/moved")
        (side.dir / nas).symlink_to("../../moved")
    both.ask("net-apply", "lan=on", "client=nas")
    both.ask("client-allowed", "nas", "10.8.0.0/24")


def without_a_lan(both: Both) -> None:
    rewrite(both, CONF, lambda t: t.replace("LAN_INTERFACE=eth0", "LAN_INTERFACE="))
    both.ask("net-status")
    each(both, "net-apply", "lan=on\nlan=on lan_subnet=192.168.9.0/24\nc2c=on")
    rewrite(both, CONF, lambda t: t.replace("LAN_INTERFACE=", "LAN_INTERFACE=eth0"))
    edit(both, "kernel.json", lambda k: k["cards"]["eth0"].update(addr=["203.0.113.9/24"]))  # a rented server
    both.ask("net-status")
    both.ask("net-apply", "lan=on")
    both.ask("net-test-host", "192.168.1.1", "80")


def in_a_network_of_its_own(both: Both) -> None:
    both.ask("net-status", OPSDESK_HOST_IP="192.168.1.10")
    both.ask("net-apply", "lan=on", "client=nas", OPSDESK_HOST_IP="192.168.5.10/23")


def plain_firewall(both: Both) -> None:
    """No Docker, no iptables-restore, and forwarding is off."""

    def change(k):
        del k["chains"]["filter DOCKER-USER"]
        k.update(restore=False)

    edit(both, "kernel.json", change)
    both.write("sys/net/ipv4/ip_forward", "0\n", 0o644)
    each(both, "net-apply", "lan=on\nlan=on\nc2c=on\nlan=off c2c=off")
    both.ask("net-status")


def firewall_refuses(both: Both) -> None:
    """Whatever is refused, first or later, the change is taken back."""
    for part in ("-I DOCKER-USER 1", "-t nat -I POSTROUTING", "-t nat -I PREROUTING"):
        failing(both, part)
        both.ask("net-apply", "c2c=on")
    both.ask("net-apply", "lan=off")
    edit(both, "kernel.json", lambda k: k.update(restore=False))
    for part, times in (
        ("-t filter -I OPSDESK-FWD 3", 1),
        ("-t filter -D OPSDESK-FWD", 1),
        ("-t nat -I OPSDESK-NAT", 1),
        ("-t nat -I OPSDESK-DNS 5", 1),
        ("-t nat -I OPSDESK-NAT 1", -1),
    ):
        failing(both, part, times=times)
        both.ask("net-apply", "lan=on", "c2c=on", "client=nas")
        both.ask("net-status")
    failing(both)
    both.ask("net-apply", "lan=on")


def adopt(both: Both) -> None:
    both.ask("net-status")
    for part in ("-I DOCKER-USER 1", "wg-quick strip"):
        failing(both, part)
        both.ask("net-adopt-c2c")
        both.ask("net-status")
    both.ask("net-adopt-c2c")
    both.ask("net-status")
    both.ask("net-adopt-c2c")


def allowed(both: Both) -> None:
    each(
        both,
        "client-allowed",
        """nas 10.8.0.0/24,192.168.1.0/24
        nas 10.8.0.0/24,,192.168.1.0/24,
        nas 10.8.0.7/24,192.168.1.9,fd11:5ee:bad:c0de::5/64
        phone 0.0.0.0/0,::/0
        phone
        server 10.8.0.0/24
        nas fe80::1%eth0
        nas 10.8.0.0/24,here
        nas 10.8.0.0/33
        nas ,
        ghost 10.8.0.0/24""",
    )
    both.ask("client-allowed", "nas", " 10.8.0.0/24 , 192.168.1.0/24")
    both.write("etc/wireguard/configs/nas.conf", "[Peer]\nEndpoint = a:1\n")
    both.ask("client-allowed", "nas", "10.8.0.0/24")


def test_host(both: Both) -> None:
    each(both, "net-test-host", "192.168.1.1\n192.168.1.1 0\n192.168.1.1 x\nnas 80\nfd00::1 80\n10.9.9.9 80")
    state(both, lan_subnet="127.0.0.0/8")
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = str(s.getsockname()[1])
        both.ask("net-test-host", "127.0.0.1", port)
    both.ask("net-test-host", "127.0.0.1", port)


# ---- exit nodes


def exit_chosen(both: Both) -> None:
    exits(both)
    both.ask("links-status")
    for argv in (
        "phone nas",
        "phone nas",
        "laptop nas home",
        "camera router home",
        "camera router block",
        "phone router",
        "laptop router",
        "router nas",
        "phone",
        "phone",
        "tv",
    ):
        still_there(both)
        both.ask("exit-set", *argv.split())
        both.ask("net-apply")
        both.ask("links-status")
    both.ask("net-apply", "lan=on", "c2c=on")
    both.ask("exit-set")
    each(
        both,
        "exit-set",
        "phone router maybe\nphone router home x\nghost router\n../x\nnas nas\nphone tv\nphone ghost",
    )


def exit_ipv4_only(both: Both) -> None:
    rewrite(both, CONF, lambda t: t.replace("SUBNET6=", "NOTHING="))
    exits(both)
    each(both, "exit-set", "phone nas\nphone")


def exit_without_dns(both: Both) -> None:
    both.remove("etc/opsdesk-vpn/dnsmasq.conf")
    exits(both)
    each(both, "exit-set", "phone nas\nphone router\nphone")


def exit_lost(both: Both) -> None:
    """phone may go out here while nas does not answer, laptop may not."""
    exits(both)
    each(both, "exit-set", "phone nas home\nlaptop nas block")
    guard(both, "10.8.0.3")
    both.ask("links-check")
    later(both, 40)
    both.ask("links-check")
    later(both, 40)
    for name in ("links-status", "links-check", "links-status", "links-check", "net-apply"):
        both.ask(name)
    receives(both, opsx1=200)
    both.ask("links-check")  # it answers again, but not for long enough
    both.ask("links-status")
    later(both, 61)
    receives(both, opsx1=300)
    both.ask("links-check")
    both.ask("links-status")
    both.ask("links-check")
    later(both, 100)
    both.ask("links-check")
    each(both, "exit-set", "phone nas block\nlaptop router\nphone")


def node_off_or_gone(both: Both) -> None:
    """The devices of an exit that is off or gone are not let out here, unless they chose that."""
    exits(both)
    each(both, "exit-set", "phone nas home\nlaptop nas")
    guard(both, "10.8.0.3")
    conf, listed = "etc/wireguard/wg0.conf", "etc/wireguard/configs/clients.txt"
    before = {(s, p): (s.dir / p).read_text() for s in (both.old, both.new) for p in (conf, listed)}

    def off(text: str) -> str:
        begin, end = "### begin nas ###", "### end nas ###\n"
        a, b = text.index(begin), text.index(end) + len(end)
        return text[:a] + "".join("#[disabled] " + ln for ln in text[a:b].splitlines(True)) + text[b:]

    rewrite(both, conf, off)
    for name in ("links-status", "links-check", "net-apply", "links-status"):
        both.ask(name)
    both.ask("exit-set", "tv", "nas")
    rewrite(both, listed, lambda t: "".join(ln for ln in t.splitlines(True) if not ln.startswith("nas ")))
    both.ask("net-apply")
    both.ask("links-status")
    chosen: dict[str, Any] = {"exits": {"phone": "nas", "laptop": "nas"}, "exit_home": ["phone"]}
    state(both, **chosen)
    both.ask("net-apply")
    both.ask("links-status")
    for (side, p), text in before.items():
        (side.dir / p).write_text(text)
    state(both, links={"nas": link(1), "router": link(2)}, **chosen)
    both.ask("links-check")
    both.ask("links-check")


def after_a_restart(both: Both) -> None:
    exits(both)
    each(both, "exit-set", "phone nas\nlaptop router home")
    for part in ("ip link add opsx1", ""):  # a link that can't be made lets nobody out here either
        lose_cards(both, 1, 2)
        both.write("kernel.json", json.dumps(KERNEL))
        both.remove("run/opsdesk-links.json")
        guard(both, "10.8.0.2", "10.8.0.3")
        failing(both, *[part] if part else [], times=-1)
        both.ask("net-apply")
        asked = json.loads((both.new.dir / "kernel.json").read_text())["chains"]["nat OPSDESK-DNS"]
        assert any("-s 10.8.0.2 " in rule and rule.endswith(":10531") for rule in asked)
        failing(both)
        both.ask("links-check")
    lose_cards(both, 1)
    both.ask("links-check")
    both.ask("links-check")


def exit_refused(both: Both) -> None:
    """Whatever fails, the change is taken back."""
    exits(both)
    both.ask("exit-set", "phone", "nas")
    guard(both, "10.8.0.2")
    for part, times in (
        ("iptables", 2),
        ("ip link set opsx1", 1),
        ("ip link set opsx2", 1),
        ("ip -4 addr replace", 1),
        ("ip -4 route replace default", 1),
        ("ip -4 route replace unreachable", 1),
        ("ip -6 route replace unreachable", 1),
        ("ip -4 rule add pref 5181", 1),
        ("ip -6 rule add pref 5181", 1),
        ("ip -4 rule del pref 5181", 1),
        ("wg set opsx2", 1),
        ("ip link set opsx1", -1),
    ):
        failing(both)
        still_there(both)
        both.ask("exit-set", "phone", "nas", "block")
        failing(both, part, times=times)
        both.ask("exit-set", "phone", "router", "home")
        both.ask("links-status")
    failing(both)
    both.ask("exit-set", "phone", "nas")
    for part in ("ip -4 rule add pref 5180", "ip -6 rule add pref 5180", "ip link add"):
        lose_cards(both, 1, 2)
        edit(both, "kernel.json", lambda k: k.update(rules={"-4": [], "-6": []}))
        failing(both, part)
        both.ask("links-check")
        both.ask("links-check")
        both.ask("links-check")


def nothing_new(both: Both) -> None:
    """The half-minute check writes no file when nothing changed."""
    exits(both)
    both.ask("exit-set", "phone", "nas")
    both.ask("links-check")

    def written() -> dict[Any, int]:
        kept = [both.new.dir / d for d in ("etc", "run", "state", "log")]
        files = [p for d in kept for p in d.rglob("*") if p.is_file()]
        # An exit's DNS that does not run is started again each time, and here none ever runs.
        return {p: p.stat().st_mtime_ns for p in files if "dns" not in p.parent.name}

    before = written()
    both.ask("links-check")
    assert written() == before


# ---- links and the LANs they offer

LAN = "192.168.50.0/24"


def link_set(both: Both) -> None:
    def offer(name: str, **what: Any) -> None:
        both.ask("link-set", name, json.dumps(what))

    exits(both)
    each(both, "exit-set", "phone nas home\nlaptop router")
    offer("nas", exit=True, pub=key(9))  # another key: the old peer goes
    offer("nas", exit=True, lans=[LAN, "172.20.5.7/16"])
    both.ask("exit-set", "tv", "nas")
    offer("nas", exit=False, lans=[LAN])  # its devices use this server again
    both.ask("links-status")
    offer("router", lans=["8.8.8.0/24"])
    offer("router", lans=["here"])
    offer("router", lans=["10.8.0.0/24"])
    offer("router", exit=True, pub="x")
    offer("tv", exit=True)
    offer("ghost", exit=True)
    both.ask("link-set", "router")
    failing(both, "iptables-restore", "-I OPSDESK-FWD")
    offer("router")
    both.ask("links-status")
    offer("router")
    offer("nas")
    both.ask("links-status")
    both.ask("links-check")


def lan_handed_over(both: Both) -> None:
    state(both, links={"nas": link(1, False, LAN), "router": link(2, True, LAN, "172.20.0.0/16")})
    both.ask("net-apply")
    both.ask("links-status")
    receives(both, opsx2=5)
    both.ask("links-check")  # only router answers
    receives(both, opsx1=5, opsx2=6)
    both.ask("links-check")  # the one in use stays
    later(both, 80)
    receives(both, opsx1=9)
    both.ask("links-check")
    both.ask("links-status")
    failing(both, "ip -4 route replace " + LAN)
    later(both, 80)
    receives(both, opsx2=11)
    both.ask("links-check")
    both.ask("links-check")
    edit(both, "kernel.json", lambda k: k["cards"]["eth0"]["addr"].append("192.168.50.7/24"))
    both.ask("links-check")  # this server is on it itself now
    both.ask("links-status")


# ---- public VPN providers


def put(both: Both, name: str, **change: str) -> None:
    pia = {"provider": "pia", "place": "UK", "key": key(20), "psk": key(21), "pub": key(22)}
    pia |= {"endpoint": "203.0.113.9:1337", "address": "10.20.30.40", "ask": "10.0.0.243"}
    both.ask("provider-set", name, stdin=json.dumps(pia | change))


def provider(both: Both) -> None:
    put(both, "PIA-UK")
    put(both, "PIA-UK")
    both.ask("exit-set", "phone", "PIA-UK", "home")
    receives(both, opsx1=50)
    both.ask("links-check")
    # The key stays.
    put(both, "PIA-UK", key="", psk="", endpoint="203.0.113.10:01337", address="10.20.30.41")
    put(both, "own", provider="", place="", psk="", key=key(23), pub=key(24), address="10.66.0.2")
    both.ask("exit-set", "laptop", "own")
    for name in ("phone", "a b"):
        put(both, name)
    both.ask("provider-set")
    for field, value in (
        ("key", ""),
        ("pub", "x"),
        ("psk", "x"),
        ("key", "x"),
        ("address", "10.8.0.77"),
        ("address", "fd00::1"),
        ("ask", ""),
        ("endpoint", "vpn.example.net:1337"),
        ("endpoint", "203.0.113.9"),
        ("endpoint", "203.0.113.9:1337\nPostUp = x"),
        ("endpoint", "203.0.113.9:0"),
    ):
        put(both, "PIA-US", **{field: value})
    for part in ("wg syncconf", "ip -4 addr add"):
        failing(both, part)
        put(both, "PIA-UK", key=key(25), address="10.20.30.42")  # the old key comes back too
    for part in ("wg syncconf opsx3", "ip -4 addr add", "-I INPUT 1"):
        failing(both, part)
        put(both, "PIA-US", key=key(26), address="10.20.30.43")
    failing(both)
    both.ask("links-status")
    each(both, "provider-remove", "PIA-US\nphone\na.b\nPIA-UK\nown")
    both.ask("links-status")


def provider_and_nodes(both: Both) -> None:
    exits(both)
    listed = ["phone %s 1700000000 168296450\n" % key(1), "router %s 1700000000 168296452\n" % key(2)]
    for left in (2, 1):  # the nodes go one at a time: the old one takes several links away in any order
        both.write("etc/wireguard/configs/clients.txt", "".join(listed[:left]), 0o644)
        both.ask("net-apply")
    put(both, "nas")  # a server that is no device any more
    both.ask("provider-remove", "nas")
    put(both, "PIA-UK")
    failing(both, "iptables-restore", "-I OPSDESK-FWD")
    both.ask("provider-remove", "PIA-UK")
    both.ask("provider-remove", "PIA-UK")
    state(both, links={"v%d" % n: link(n, provider="file", address="10.99.0.9") for n in range(1, 61)})
    put(both, "PIA-UK")


def started(scenario):
    def run(both: Both) -> None:
        both.write("kernel.json", json.dumps(KERNEL))
        scenario(both)
        assert json.loads((both.new.dir / "kernel.json").read_text())["leaked"] == []

    return run


SCENARIOS = {
    f.__name__.replace("_", " "): started(f)
    for f in (
        lan_and_each_other,
        net_apply_refused,
        without_a_lan,
        in_a_network_of_its_own,
        plain_firewall,
        firewall_refuses,
        adopt,
        allowed,
        test_host,
        exit_chosen,
        exit_ipv4_only,
        exit_without_dns,
        exit_lost,
        node_off_or_gone,
        after_a_restart,
        exit_refused,
        nothing_new,
        link_set,
        lan_handed_over,
        provider,
        provider_and_nodes,
    )
}
