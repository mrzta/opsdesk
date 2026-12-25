"""The home map: what is there first is yours, what comes later is said once, and sleepers can be woken."""

import builtins
import re
import symtable

from conftest import ROOT, op

from opsdesk import alerts as alertmod
from opsdesk.core import alert_page, jobs
from opsdesk.errors import HelperError

ROUTER, SELF, NAS = "f0:9f:c2:00:00:01", "bc:24:11:00:00:10", "00:11:32:00:00:20"
TV, PLUG, PC = "3c:5a:b4:00:00:41", "18:fe:34:00:00:44", "d8:bb:c1:00:00:60"


def test_home_map_newcomers_wake_and_other_networks(app_mod, authed, helper_mod, tmp_path, monkeypatch):
    c = app_mod.app.extensions["opsdesk"]
    home, now = c.home, [1_800_000_000]
    nas = c.patching.store.add_remote_host("nas", "10.8.0.7", "root", "sha", "ed25519", "p-default")
    far = c.patching.store.add_remote_host("far", "10.8.0.9", "root", "sha", "ed25519", "p-default")

    class Clock:
        time = staticmethod(lambda: now[0])

    for one in (home, c.monitoring, c.patching, c):
        monkeypatch.setattr(one, "clock", Clock)
    monkeypatch.setattr(home, "sleep", None)
    monkeypatch.setattr("opsdesk.services.homenet.VENDORS", tmp_path / "vendors.txt")
    (tmp_path / "vendors.txt").write_text("18FE34 Espressif\n3C5AB4 Google\n")
    there = {
        ROUTER: ("192.168.1.1", ""),
        NAS: ("192.168.1.20", "nas"),
        TV: ("192.168.1.41", "Living room TV"),
    }
    down, calls = set(), []
    lan = {"cidr": "192.168.1.0/24", "gateway": "192.168.1.1", "gw_mac": ROUTER}
    nets = {
        "local": {**lan, "ip": "192.168.1.10", "mac": SELF},
        nas["id"]: {**lan, "ip": "192.168.1.20", "mac": NAS},
        far["id"]: {
            **{"cidr": "10.0.5.0/24", "gateway": "10.0.5.1", "gw_mac": "02:00:00:00:00:05"},
            **{"ip": "10.0.5.2", "mac": "52:54:00:00:00:02"},
        },
    }  # fmt: skip

    def call(host, what, req, timeout):
        calls.append((host["name"], what))
        if host["id"] in down:
            raise HelperError("no route to host")
        rows = [{"ip": ip, "mac": mac, "name": name} for mac, (ip, name) in there.items()]
        if "only" in req:
            rows = [r for r in rows if r["ip"] in req["only"]]
        elif not req.get("look"):
            rows = []
        return {"net": nets[host["id"]], "devices": rows if host["id"] != far["id"] else []}

    monkeypatch.setattr(home, "_call", call)

    def look(after=120):
        now[0] += after
        home.run()
        return op(authed, "home.map")

    def names(net):
        return {n["name"]: n for n in net["nodes"]}

    # The first day: everything there is yours, and a network of someone else's server waits for a yes.
    seen = look()
    own, other = seen["nets"]
    assert own["own"] and own["learning_until"] and not other["enabled"] and other["via"] == ["far"]
    at = names(own)
    assert at["Living room TV"]["type"] == "tv" and at["Living room TV"]["vendor"] == "Google"
    assert at["nas"]["role"] == "server" and all(n["known"] and n["online"] for n in own["nodes"])
    assert [n["role"] for n in own["nodes"]][:2] == ["router", "opsdesk"]
    there[PLUG] = ("192.168.1.44", "")
    assert names(look()["nets"][0])["Espressif device"]["known"]

    # After it: a newcomer is an alert, on the Overview and in Activity, and "It's mine" settles it.
    now[0] += 90000
    there[PC] = ("192.168.1.60", "gaming-pc")
    pc = names(look()["nets"][0])["gaming-pc"]
    assert not pc["known"] and pc["online"]
    todo = {i["id"]: i for i in op(authed, "attention.list")["items"]}
    assert todo["home-new"]["title"] == "gaming-pc is new on your home network"
    assert todo["home-new"]["subject"] == "Home network"
    assert todo["home-new"]["target"] == {"kind": "page", "url": "/app/devices/map"}
    aid = "lan_unknown:" + PC.replace(":", "-")
    conditions = home.alert_conditions()
    assert list(conditions) == [aid] and "gaming-pc joined your home network" in conditions[aid][2]
    messages, state = alertmod.evaluate(conditions, {}, now[0])
    assert messages[0]["title"].startswith("New at home: gaming-pc")
    assert not alertmod.evaluate(conditions, state, now[0] + 90000)[0]  # said once
    alertmod.save_json(c.config.alerts_state_file, {"conditions": state})
    fix = alert_page.fix_for(c, aid)
    assert fix and fix["label"] == "It's mine" and "yours" in alert_page.run_fix(c, aid, fix)
    assert not home.alert_conditions()
    assert aid not in alertmod._load_json(c.config.alerts_state_file, {})["conditions"]
    op(authed, "home.save_device", 400, id=pc["id"], label="x" * 41)
    op(authed, "home.save_device", id=pc["id"], label="Game corner", type="desktop")
    op(authed, "home.wake", 404, id="nope|" + PC)

    # A phone that made up a new address is the same phone; ten guests are one alert, not ten.
    there["da:a1:19:00:00:42"] = ("192.168.1.42", "Pixel-9")
    op(authed, "home.save_device", id=names(look()["nets"][0])["Pixel-9"]["id"], label="My phone")
    del there["da:a1:19:00:00:42"]
    there["5a:22:33:00:00:43"] = ("192.168.1.43", "Pixel-9")
    phones = [n for n in look()["nets"][0]["nodes"] if n["name"] == "My phone"]
    assert len(phones) == 1 and phones[0]["known"] and phones[0]["ip"] == "192.168.1.43"
    for i in range(8):
        there["5a:00:00:00:01:%02x" % i] = ("192.168.1.%d" % (100 + i), "")
    look()
    several = home.alert_conditions()
    assert list(several) == ["lan_unknown:several"] and several["lan_unknown:several"][1] == "8 devices"
    for d in home.newcomers():
        op(authed, "home.forget_device", id=d["id"])
        del there[d["mac"]]
    assert home.alert_conditions()["lan_unknown:several"][0] is False

    # Asleep after ten minutes, woken by another server on its network, with an honest answer if it stays off.
    gone = there.pop(PC)
    for _ in range(6):
        seen = look()
    pc = names(seen["nets"][0])["Game corner"]
    assert not pc["online"] and pc["can_wake"] and not phones[0]["can_wake"]
    device = home.store.device(pc["id"])
    try:
        home.wake(device)
        raise AssertionError("it cannot be awake")
    except ValueError as e:
        assert "did not answer" in str(e)
    there[PC] = gone
    down.add("local")
    calls.clear()
    assert home.wake(device).startswith("Game corner is awake") and ("nas", "lan-wake") in calls
    assert home.sleeper(nas)["mac"] == NAS and home.sleeper(far) is None

    # OpsDesk's own server cannot look: the other one on the network does. Nobody can: it says so.
    assert look()["nets"][0]["looker"] == "nas"
    down.add(nas["id"])
    assert "no route to host" in look()["nets"][0]["error"]
    down.clear()
    op(authed, "home.set_net", id=other["id"], enabled=True)
    while jobs.running():
        pass
    assert next(n for n in home.store.nets() if n["id"] == other["id"])["enabled"]

    # The server script: no neighbours are asked on a rented server, and only a real address is woken.
    monkeypatch.setattr(helper_mod, "_patch_read_text", lambda path, n: "Hetzner")
    monkeypatch.setattr(
        helper_mod, "_lan_ip_json", lambda *a: [{"dst": "default", "gateway": "10.0.0.1", "dev": "eth0"}]
    )
    assert helper_mod._home_net() is None

    # A name used twice in these long scripts silently replaces the first one.
    for script in ("opsdesk/helper.py", "bin/opsdesk-remote"):
        defs = re.findall(r"^(?:def|class) (\w+)", (ROOT / script).read_text(), re.M)
        assert sorted(defs) == sorted(set(defs)), script

    # The managed servers' script stands alone: a name it neither defines nor imports only fails there.
    source = (ROOT / "bin" / "opsdesk-remote").read_text()
    top = symtable.symtable(source, "opsdesk-remote", "exec")
    known = set(dir(builtins)) | {"__file__", "__name__"}
    known |= {s.get_name() for s in top.get_symbols() if s.is_assigned() or s.is_imported()}
    scopes, missing = [top], set()
    while scopes:
        scope = scopes.pop()
        scopes += scope.get_children()
        for s in scope.get_symbols():
            if s.is_referenced() and (s.is_global() or scope is top) and s.get_name() not in known:
                missing.add(s.get_name())
    assert not missing
