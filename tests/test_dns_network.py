"""DNS server (dnsmasq/blocklists/zone/pause/stats), client bypass, server DNS, and Network/DNS pages."""

import json
import os
import pathlib
import shutil
import subprocess
import sys
import time
import types
from pathlib import Path
from typing import Any, cast

import pytest
from conftest import open_app, open_helper

from opsdesk.core import links
from opsdesk.core.errors import CoreError
from opsdesk.errors import HelperError

PRO = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt"

LOG = """Dec 14 13:33:57 dnsmasq[1]: started, version 2.92 cachesize 150
Dec 14 13:33:58 dnsmasq[1]: query[A] ads.example.com from 10.8.0.2
Dec 14 13:33:58 dnsmasq[1]: config ads.example.com is NXDOMAIN
Dec 14 13:33:58 dnsmasq[1]: query[A] nas.int.example.test from 10.8.0.2
Dec 14 13:33:58 dnsmasq[1]: config nas.int.example.test is 10.8.0.5
Dec 14 13:33:58 dnsmasq[1]: query[A] nope.int.example.test from 10.8.0.2
Dec 14 13:33:58 dnsmasq[1]: config nope.int.example.test is NXDOMAIN
Dec 14 13:33:58 dnsmasq[1]: query[A] example.org from 10.8.0.3
Dec 14 13:33:58 dnsmasq[1]: forwarded example.org to 9.9.9.9
Dec 14 13:33:58 dnsmasq[1]: reply example.org is 203.0.113.77
Dec 14 13:33:59 dnsmasq[1]: query[A] tracker.example from 10.8.0.3
Dec 14 13:33:59 dnsmasq[1]: config tracker.example is 0.0.0.0
Dec 14 13:33:59 dnsmasq[1]: query[HTTPS] tracker.example from 10.8.0.3
Dec 14 13:33:59 dnsmasq[1]: config tracker.example is NODATA
Dec 13 23:59:59 dnsmasq[1]: query[AAAA] ads.example.com from 10.8.0.2
Dec 13 23:59:59 dnsmasq[1]: config ads.example.com is NXDOMAIN
"""


class _R:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


def _init_dns(h, tmp, mp):
    mp.setattr(h, "DNS_MAIN_CONF", str(tmp / "etc" / "dnsmasq.conf"))
    mp.setattr(h, "DNS_DIR", str(tmp / "dns"))
    mp.setattr(h, "DNS_SETTINGS_FILE", str(tmp / "dns-settings.json"))
    mp.setattr(h, "ZONE_STATE_FILE", str(tmp / "dns-zone.json"))
    mp.setattr(h, "DNSMASQ", str(tmp / "no-dnsmasq"))
    mp.setattr(h, "wg_subnet", lambda: "10.8.0.0/24")
    mp.setattr(h, "clients", lambda: [{"name": "phone", "ip": "10.8.0.2"}])
    mp.setattr(h, "_ss_port53", lambda: {"owners": [], "conflict": False})
    mp.setattr(h.socket, "gethostname", lambda: "vpnbox.example")
    units = {"opsdesk-vpn-dns.service": "inactive", "AdGuardHome.service": "inactive"}
    calls = []

    def run(argv, timeout=60):
        calls.append(argv[1:])
        if argv[0] == h.SYSTEMCTL:
            verb, names = argv[1], [a for a in argv[2:] if not a.startswith("-")]
            if verb == "is-active":
                return _R(0 if units.get(names[0]) == "active" else 3, units.get(names[0], "inactive") + "\n")
            failing = getattr(run, "fail_start", False)
            if verb in ("restart", "start") or (verb == "enable" and "--now" in argv):
                for n in names:
                    units[n] = "failed" if failing and n == "opsdesk-vpn-dns.service" else "active"
            if (verb == "disable" and "--now" in argv) or verb == "stop":
                for n in names:
                    units[n] = "inactive"
            return _R(1 if failing and verb == "restart" else 0)
        return _R()

    mp.setattr(h, "run", run)
    mp.setattr(
        h,
        "dns_query",
        lambda server, name=None, timeout=None: (
            {"reachable": True, "detail": "NOERROR (fake)"}
            if units["opsdesk-vpn-dns.service"] == "active"
            else {"reachable": False, "detail": "refused"}
        ),
    )
    return units, calls, run


def _cache_list(h, url, domains):
    os.makedirs(os.path.join(h.DNS_DIR, "lists"), exist_ok=True)
    with open(h._list_cache_path(url), "w") as f:
        f.write("\n".join(domains) + "\n")


# ---------------------------------------------- 1. DNS server config, blocklists, stats, pause & Docker mode
def test_dns_server_blocklists_config_pause_and_stats(tmp_path, capsys):
    with open_helper(tmp_path, "dns_cfg") as (h, sub, mp):
        # Blocklist parser, zone/blocklist/main config rendering
        text = "\n".join(
            [
                "# a comment",
                "ads.example.com",
                "0.0.0.0 tracker.example.net",
                "127.0.0.1 localhost",
                "||adblock.example.org^",
                "||path.example.org^$third-party",
                "local=/dnsmasq.example/",
                "address=/addr.example/0.0.0.0",
                "*.wild.example",
                "not a domain!",
                "bad..example.com",
                "conf-file=/etc/shadow",
                "UPPER.Example.COM.",
            ]
        )
        assert h.parse_blocklist(text) == {
            "ads.example.com",
            "tracker.example.net",
            "adblock.example.org",
            "dnsmasq.example",
            "addr.example",
            "wild.example",
            "upper.example.com",
        }

        zone = h.ZONE
        recs = [
            {"domain": "phone." + zone, "answer": "10.8.0.2", "kind": "A"},
            {"domain": "phone." + zone, "answer": "fd11::2", "kind": "AAAA"},
            {"domain": "files." + zone, "answer": "nas." + zone, "kind": "CNAME"},
            {"domain": "evil.example.com", "answer": "10.0.0.1", "kind": "A"},
            {"domain": "bad." + zone, "answer": "not-an-ip", "kind": "A"},
        ]
        zconf = h.render_zone_conf(True, recs)
        assert f"local=/{zone}/" in zconf and f"host-record=phone.{zone},10.8.0.2,fd11::2" in zconf
        assert f"cname=files.{zone},nas.{zone}" in zconf and "evil" not in zconf and "bad." not in zconf
        assert "host-record" not in h.render_zone_conf(False, recs)

        bconf = h.render_blocklist_conf(
            {"blocking": True, "allow": ["shop.example"]},
            {"ads.example", "shop.example", "cdn.shop.example", "example", "x." + zone},
        )
        assert "local=/ads.example/\naddress=/ads.example/#" in bconf and "server=/shop.example/#" in bconf
        assert zone not in bconf
        assert "local=" not in h.render_blocklist_conf({"blocking": False}, {"ads.example"})

        mconf = h.render_dns_main_conf("10.8.0.1", {"upstreams": ["9.9.9.9", "1.1.1.1#5353"]})
        assert [ln for ln in mconf.splitlines() if ln.startswith(("listen-address", "interface"))] == [
            "listen-address=127.0.0.1",
            "listen-address=10.8.0.1",
        ]
        assert "bind-dynamic" in mconf and "no-resolv" in mconf and "log-queries" in mconf
        assert "\nlocal=/use-application-dns.net/\n" in mconf, "Firefox keeps to this server"
        assert "\nall-servers\n" in mconf and "all-servers" not in h.render_dns_main_conf(
            "10.8.0.1", {"upstreams": ["9.9.9.9"]}
        )
        # An exit's own: the same settings, but every public server only through its link, and never
        # one that a link can't carry. A server at home is asked as it is.
        ups = ["9.9.9.9", "1.1.1.1#5353", "2620:fe::fe", "192.168.1.5#54"]
        main, ex = (h.render_dns_main_conf("10.8.0.1", {"upstreams": ups}, n).splitlines() for n in (0, 3))
        assert [ln for ln in ex if ln.startswith("server=")] == [
            "server=9.9.9.9@opsx3",
            "server=1.1.1.1#5353@opsx3",
            "server=192.168.1.5#54",
        ]
        assert "port=10533" in ex and "listen-address=127.0.0.1" not in ex and "listen-address=10.8.0.1" in ex
        differs = ("port=", "listen-address=127", "server=", "pid-file=", "cache-size=")
        assert [x for x in ex if not x.startswith(differs)] == [x for x in main if not x.startswith(differs)]

        # Apply, real dnsmasq --test if installed, unchanged no-restart, lookup, settings validation, pause &
        # query stats
        units, calls, run = _init_dns(h, sub, mp)
        _cache_list(h, PRO, ["ads.example.com", "tracker.example.net"])
        h.save_zone_state({"enabled": True, "records": h.desired_zone_records()})
        h.save_dns_settings({**h.dns_settings_default(), "allow": ["shop.example"]})
        out = h.dns_apply()
        assert out["ok"] and out["blocked"] == 2 and units["opsdesk-vpn-dns.service"] == "active"
        restarts = calls.count(["restart", "opsdesk-vpn-dns.service"])
        assert (
            h.dns_apply()["unchanged"] is True
            and calls.count(["restart", "opsdesk-vpn-dns.service"]) == restarts
        )

        # A search domain in a client's DNS line is not stale, and fix-stale leaves it alone.
        with mp.context() as m2:
            m2.setattr(h, "SERVER_CONF", str(sub / "search-server.conf"))
            m2.setattr(h, "CONFDIR", str(sub / "search-configs"))
            m2.setattr(h, "BACKUP_DIR", str(sub / "search-backups"))
            m2.setattr(h, "ROOT_OWNER", (os.getuid(), os.getgid()))
            os.makedirs(h.CONFDIR, exist_ok=True)
            Path(h.SERVER_CONF).write_text("DNS1=10.8.0.1\nDNS2=\n")
            cpath = Path(h.CONFDIR) / "phone.conf"
            text = (
                "[Interface]\nAddress = 10.8.0.2/32\nDNS = 10.8.0.1, int.example.test\n"
                "[Peer]\nAllowedIPs = 0.0.0.0/0\n"
            )
            cpath.write_text(text)
            assert h.dns_status_dict()["needs_update_count"] == 0
            assert h.dns_bypass_dict()["stale_count"] == 0
            assert json.loads(h.call(["dns-fix-stale"]))["clients_changed"] == []
            assert json.loads(h.call(["dns-rewrite", "client=phone"]))["clients_changed"] == []
            assert cpath.read_text() == text
            Path(h.SERVER_CONF).write_text("DNS1=9.9.9.9\nDNS2=\n")
            assert json.loads(h.call(["dns-rewrite", "client=phone"]))["clients_changed"] == ["phone"]
            assert "DNS = 9.9.9.9, int.example.test\n" in cpath.read_text()

        real_dnsmasq = shutil.which("dnsmasq") or (
            "/usr/sbin/dnsmasq" if os.path.exists("/usr/sbin/dnsmasq") else None
        )
        if real_dnsmasq:
            r = subprocess.run(
                [real_dnsmasq, "--test", f"--conf-file={h.DNS_MAIN_CONF}"],
                capture_output=True,
                text=True,
                check=False,
            )
            assert r.returncode == 0, r.stderr

        # Settings validation, preset save, lookup, nightly switch
        for body, why in [
            ({"upstreams": ["127.0.0.1"]}, "ask this server itself"),
            ({"upstreams": ["dns.example"]}, "bad upstream"),
            ({"upstreams": []}, "at least one"),
            ({"upstreams": ["fe80::1%lo\nconf-dir=tmp"]}, "bad upstream"),  # would add a line
            ({"lists": ["http://plain.example/list.txt"]}, "https://"),
            ({"lists": ["file:///etc/shadow"]}, "https://"),
            ({"allow": ["not a domain"]}, "allowlist"),
        ]:
            with pytest.raises(h.HelperFailed, match=why):
                h.call(["dns-server-save"], stdin=json.dumps(body).encode())

        fetched = []

        def _lists_upd(st=None):
            fetched.append(list(st["lists"]))
            return []

        mp.setattr(h, "dns_lists_update", _lists_upd)
        res_save = json.loads(
            h.call(
                ["dns-server-save"],
                stdin=json.dumps(
                    {"lists": ["hagezi-light"], "allow": ["Shop.Example"], "nightly": False}
                ).encode(),
            )
        )
        assert res_save["ok"] and h.load_dns_settings()["allow"] == ["shop.example"] and fetched
        fetched.clear()
        assert json.loads(h.call(["dns-lists-update", "scheduled"]))["skipped"] is True and not fetched
        assert json.loads(h.call(["dns-lists-update"]))["ok"] and len(fetched) == 1
        h.call(["dns-server-save"], stdin=json.dumps({"nightly": True}).encode())
        assert "skipped" not in json.loads(h.call(["dns-lists-update", "scheduled"]))

        _cache_list(h, PRO, ["example.com"])
        h.save_dns_settings(h.dns_settings_default())
        assert json.loads(h.call(["dns-lookup", "ads.example.com"]))["blocked"] is True
        h.save_dns_settings({**h.dns_settings_default(), "allow": ["example.com"]})
        lu = json.loads(h.call(["dns-lookup", "ads.example.com"]))
        assert lu["blocked"] is False and lu["allowed_by"] == "example.com"

        # Pause & auto-expire + validation
        st = {**h.dns_settings_default(), "blocking": True, "lists": [PRO]}
        h.save_dns_settings(st)
        _cache_list(h, PRO, ["ads.example"])
        h.dns_apply(h.load_dns_settings())
        bpath = Path(h.DNS_DIR) / "blocklist.conf"
        assert "local=/ads.example/" in bpath.read_text()
        h.cmd_dns_pause(["60"])
        pout = json.loads(capsys.readouterr().out)
        assert (
            pout["paused_until"] > 0 and "local=" not in bpath.read_text() and h.dns_pause_expire() is False
        )
        assert json.loads(h.call(["dns-lookup", "ads.example.com"]))["blocked"] is False
        mp.setattr(h.time, "time", lambda: pout["paused_until"] + 1)
        assert h.dns_pause_expire() is True and "local=/ads.example/" in bpath.read_text()
        for bad_args in ([], ["x"], ["-5"], ["1441"]):
            with pytest.raises(SystemExit):
                h.cmd_dns_pause(bad_args)
        h.save_dns_settings({**st, "blocking": False})
        with pytest.raises(SystemExit):
            h.cmd_dns_pause(["5"])

        # Turning blocking off clears the pause, and a pause never counts with blocking off.
        h.save_dns_settings({**st, "blocking": True, "paused_until": int(time.time()) + 60})
        h.call(["dns-server-save"], stdin=json.dumps({"blocking": False}).encode())
        off = h.load_dns_settings()
        assert off["blocking"] is False and off["paused_until"] == 0
        assert h.dns_server_dict()["paused_until"] == 0
        assert h.dns_paused({**st, "blocking": False, "paused_until": int(time.time()) + 60}) is False

        # Query log stats keeps counts only and empties log
        mp.setattr(time, "localtime", lambda *a: time.struct_time((2026, 12, 14, 14, 0, 0, 0, 348, 0)))
        qlog = sub / "run" / "queries.log"
        qlog.parent.mkdir(exist_ok=True)
        qlog.write_text(LOG)
        mp.setattr(h, "DNS_QUERY_LOG", str(qlog))
        assert json.loads(h.call(["dns-stats-collect"]))["counted"] == {
            "2026-12-14": {"queries": 6, "blocked": 3},
            "2026-12-13": {"queries": 1, "blocked": 1},
        }
        assert qlog.read_text() == ""
        qlog.write_text(LOG)
        h.dns_stats_collect()
        stats = (sub / "dns" / "stats.json").read_text()
        assert json.loads(stats)["days"]["2026-12-14"] == [12, 6] and "example" not in stats

        # An exit's dnsmasq writes in between the main one's lines: each answer stays with its own question.
        mixed = "".join(
            "Dec 14 13:33:58 dnsmasq[%s\n" % x
            for x in (
                "1]: query[A] ads.example.com from 10.8.0.2",
                "7]: query[A] example.org from 10.8.0.3",
                "1]: config ads.example.com is 0.0.0.0",
                "7]: reply example.org is 203.0.113.77",
            )
        )
        assert h.count_dns_log(mixed, "2026-12-14", with_clients=True)[1] == {
            "2026-12-14": {"10.8.0.2": [1, 1], "10.8.0.3": [1, 0]}
        }

        # Container process tracking only stops our own dnsmasq
        mp.setattr(h, "DNS_PROCESS", True)
        mp.setattr(h, "DNS_PIDFILE", str(sub / "dnsmasq.pid"))
        (sub / "dnsmasq.pid").write_text("%d\n" % os.getpid())
        assert h._dns_pid() == 0 and h._dns_unit_active() is False
        h._dns_stop_process()
        ours = subprocess.Popen(
            ["dnsmasq", "-c", "import time; time.sleep(30)", f"--conf-file={h.DNS_MAIN_CONF}"],
            executable=sys.executable,
        )
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if b"dnsmasq" in (
                    Path(f"/proc/{ours.pid}/cmdline").read_bytes()
                    if Path(f"/proc/{ours.pid}/cmdline").exists()
                    else b""
                ):
                    break
                time.sleep(0.01)
            (sub / "dnsmasq.pid").write_text("%d\n" % ours.pid)
            assert h._dns_pid() == ours.pid and h._dns_unit_active() is True
            h._dns_stop_process()
            assert ours.wait(timeout=5) is not None
        finally:
            ours.kill()

        # links-check restarts the main dnsmasq when it died, once per run, and only when it is wanted.
        calls.clear()
        h.call(["links-check"])
        assert ["--conf-file=%s" % h.DNS_MAIN_CONF] in calls
        tried = []

        def refusing(argv, timeout=60):
            tried.append(argv)
            return _R(1, err="refusing")

        with mp.context() as m2:
            m2.setattr(h, "run", refusing)
            m2.setattr(h, "_end_new_keys", lambda: None)
            assert json.loads(h.call(["links-check"])) == {} and len(tried) == 1
            m2.setattr(h, "DNS_MAIN_CONF", str(sub / "missing-dnsmasq.conf"))
            tried.clear()
            json.loads(h.call(["links-check"]))
            assert tried == []


# -------------------------------------------------- 2. DNS zone lifecycle, rollback & AdGuard Home migration
def test_dns_zone_rollback_and_adguard_switch(tmp_path):
    # Zone selection, immutability while on, recovery from zone.conf, no-zone handling
    with open_helper(tmp_path, "dns_zone") as (h, sub, mp):
        units, _, _ = _init_dns(h, sub, mp)
        (sub / "dns-zone.json").unlink()
        units["opsdesk-vpn-dns.service"] = "active"
        for bad in (["zone-enable"], ["zone-enable", "zone=not a domain"]):
            with pytest.raises(SystemExit):
                h.dispatch(bad)
        h.dispatch(["zone-enable", "zone=Lab.Example.ORG."])
        assert json.loads((sub / "dns-zone.json").read_text())["zone"] == "lab.example.org"
        h.ZONE = ""
        h.dispatch(["zone-status"])
        assert h.ZONE == "lab.example.org"
        with pytest.raises(SystemExit):
            h.dispatch(["zone-enable", "zone=b.example.org"])
        h.dispatch(["zone-disable"])
        h.dispatch(["zone-enable", "zone=b.example.org"])
        assert json.loads((sub / "dns-zone.json").read_text())["zone"] == "b.example.org"

        (sub / "dns-zone.json").unlink()
        if (sub / "dns" / "zone.conf").exists():
            (sub / "dns" / "zone.conf").unlink()
        h.ZONE = "stale.example.org"
        h.refresh_zone()
        assert (
            h.ZONE == "" and h.desired_zone_records() == [] and "local=/" not in h.render_zone_conf(True, [])
        )

        h.save_zone_state({"enabled": True, "records": []})
        (sub / "dns").mkdir(exist_ok=True)
        (sub / "dns" / "zone.conf").write_text("# Internal names\nlocal=/old.example.net/\n")
        h.refresh_zone()
        assert h.ZONE == "old.example.net"
        h.dispatch(["zone-disable"])
        assert json.loads((sub / "dns-zone.json").read_text())["zone"] == "old.example.net"

    # Rollback on invalid config, failed start, and slow/non-answering startup
    with open_helper(tmp_path, "dns_rb") as (h, sub, mp):
        units, calls, run = _init_dns(h, sub, mp)
        h.dns_apply(h.dns_settings_default())
        before = (sub / "etc" / "dnsmasq.conf").read_text()

        # dnsmasq --test refusal keeps previous config
        bad_bin = sub / "dnsmasq-refuses"
        bad_bin.write_text("#!/bin/sh\necho 'bad option' >&2\nexit 1\n")
        bad_bin.chmod(0o755)
        h.DNSMASQ = str(bad_bin)
        mp.setattr(
            h,
            "run",
            lambda argv, timeout=60: subprocess.run(argv, capture_output=True, text=True, check=False),
        )
        with pytest.raises(SystemExit):
            h.dns_apply({**h.dns_settings_default(), "upstreams": ["1.1.1.1"]})
        assert (sub / "etc" / "dnsmasq.conf").read_text() == before

    with open_helper(tmp_path, "dns_rb2") as (h, sub, mp):
        units, calls, run = _init_dns(h, sub, mp)
        h.dns_apply(h.dns_settings_default())
        before = (sub / "etc" / "dnsmasq.conf").read_text()
        run.fail_start = True
        with pytest.raises(SystemExit):
            h.dns_apply({**h.dns_settings_default(), "upstreams": ["1.1.1.1"]})
        assert (sub / "etc" / "dnsmasq.conf").read_text() == before and calls[-1] == [
            "restart",
            "opsdesk-vpn-dns.service",
        ]
        run.fail_start = False

        answers = iter(
            [{"reachable": False, "detail": "refused"}] * 3 + [{"reachable": True, "detail": "ok"}]
        )
        mp.setattr(h, "dns_query", lambda server, name=None, timeout=None: next(answers))
        mp.setattr(h.time, "sleep", lambda s: None)
        assert h.dns_apply(h.dns_settings_default())["ok"]
        mp.setattr(h, "DNS_START_WAIT", 0)
        mp.setattr(
            h, "dns_query", lambda server, name=None, timeout=None: {"reachable": False, "detail": "refused"}
        )
        with pytest.raises(SystemExit):
            h.dns_apply({**h.dns_settings_default(), "upstreams": ["1.1.1.1"]})
        assert "server=9.9.9.9" in (sub / "etc" / "dnsmasq.conf").read_text()

        # Zone and record changes are put back when applying the DNS config fails.
        off = {"enabled": False, "zone": "int.example.test", "records": []}
        h.save_zone_state(off)
        h.refresh_zone()
        with mp.context() as m2:
            m2.setattr(h, "dns_apply", lambda *a, **k: h.die("refused", 1))
            with pytest.raises(SystemExit):
                h.dispatch(["zone-enable", "zone=int.example.test"])
            assert h.load_zone_state() == off and h.ZONE == "int.example.test"
        on = {"enabled": True, "zone": "int.example.test", "records": []}
        h.save_zone_state(on)
        with mp.context() as m2:
            m2.setattr(h, "dns_apply", lambda *a, **k: h.die("refused", 1))
            with pytest.raises(SystemExit):
                h.dispatch(["zone-add", "name=nas", "answer=10.8.0.20"])
            assert h.load_zone_state() == on
            with pytest.raises(SystemExit):
                h.dispatch(["zone-reconcile"])
            assert h.load_zone_state() == on
        mp.setattr(
            h, "dns_query", lambda server, name=None, timeout=None: {"reachable": True, "detail": "ok"}
        )
        h.dispatch(["zone-add", "name=nas", "answer=10.8.0.20"])
        added = h.load_zone_state()
        with mp.context() as m2:
            m2.setattr(h, "dns_apply", lambda *a, **k: h.die("refused", 1))
            with pytest.raises(SystemExit):
                h.dispatch(["zone-delete", "name=nas"])
            assert h.load_zone_state() == added

    # AdGuard Home migration: fetch before stop + retry after, rollback on failure, idempotent re-run
    with open_helper(tmp_path, "dns_ag") as (h, sub, mp):
        units, calls, run = _init_dns(h, sub, mp)
        sv = sub / "server.conf"
        sv.write_text("INTERFACE=wg0\nDNS1=9.9.9.9\nDNS2=149.112.112.112\n")
        (sub / "dnsmasq").write_text("#!/bin/sh\nexit 0\n")
        h.DNSMASQ = str(sub / "dnsmasq")
        units["AdGuardHome.service"] = "active"

        # Failure restores AdGuard
        mp.setattr(h, "dns_lists_update", lambda st=None: [])
        run.fail_start = True
        with pytest.raises(h.HelperFailed, match="previous settings are back"):
            h.call(["dns-setup"])
        run.fail_start = False
        assert units["AdGuardHome.service"] == "active" and not (sub / "dns" / "adguard-stopped").exists()

        # Success fetches before AdGuard stops and retries after
        seen = []

        def fetch(st=None):
            seen.append(units["AdGuardHome.service"])
            if len(seen) == 1:
                return ["no DNS"]
            _cache_list(h, PRO, ["ads.example.com"])
            return []

        mp.setattr(h, "dns_lists_update", fetch)
        out = json.loads(h.call(["dns-setup"]))
        assert out["stopped_adguard"] is True and out["first"] is True and out["blocked"] == 1
        assert seen == ["active", "inactive"] and "DNS1=10.8.0.1" in sv.read_text()
        sv.write_text(sv.read_text().replace("DNS1=10.8.0.1", "DNS1=1.1.1.1"))
        out2 = json.loads(h.call(["dns-setup"]))
        assert out2["stopped_adguard"] is False and "DNS1=1.1.1.1" in sv.read_text()


# ----------------------------------------------------------- 3. Client DNS bypass & server local resolv.conf


# -------------------------------- 4. Network & DNS pages, partial saves, pause, allow-site & collector alert


# ---- carried over from main's tests/test_dns_server.py: coverage the consolidation had dropped
class R:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


@pytest.fixture
def dns(helper_mod, tmp_path, monkeypatch):
    """The helper with its DNS files in tmp_path, systemctl recorded (units in `units`),
    and a DNS that answers while its unit is active."""
    h = helper_mod
    monkeypatch.setattr(h, "DNS_MAIN_CONF", str(tmp_path / "etc" / "dnsmasq.conf"))
    monkeypatch.setattr(h, "DNS_DIR", str(tmp_path / "dns"))
    monkeypatch.setattr(h, "DNS_SETTINGS_FILE", str(tmp_path / "dns-settings.json"))
    monkeypatch.setattr(h, "ZONE_STATE_FILE", str(tmp_path / "dns-zone.json"))
    monkeypatch.setattr(h, "DNSMASQ", str(tmp_path / "no-dnsmasq"))
    monkeypatch.setattr(h, "wg_subnet", lambda: "10.8.0.0/24")
    monkeypatch.setattr(h, "clients", lambda: [{"name": "phone", "ip": "10.8.0.2"}])
    monkeypatch.setattr(h, "_ss_port53", lambda: {"owners": [], "conflict": False})
    monkeypatch.setattr(h.socket, "gethostname", lambda: "vpnbox.example")
    units = {"opsdesk-vpn-dns.service": "inactive", "AdGuardHome.service": "inactive"}
    calls = []

    def run(argv, timeout=60):
        calls.append(argv[1:])
        if argv[0] == h.SYSTEMCTL:
            verb, names = argv[1], [a for a in argv[2:] if not a.startswith("-")]
            if verb == "is-active":
                return R(0 if units.get(names[0]) == "active" else 3, units.get(names[0], "inactive") + "\n")
            failing = getattr(run, "fail_start", False)
            if verb in ("restart", "start") or (verb == "enable" and "--now" in argv):
                for n in names:
                    units[n] = "failed" if failing and n == "opsdesk-vpn-dns.service" else "active"
            if verb == "disable" and "--now" in argv or verb == "stop":
                for n in names:
                    units[n] = "inactive"
            return R(1 if failing and verb == "restart" else 0)
        return R()

    monkeypatch.setattr(h, "run", run)
    monkeypatch.setattr(
        h,
        "dns_query",
        lambda server, name=None, timeout=None: (
            {"reachable": True, "detail": "NOERROR (fake)"}
            if units["opsdesk-vpn-dns.service"] == "active"
            else {"reachable": False, "detail": "refused"}
        ),
    )
    return h, tmp_path, units, calls, run


def cache_list(h, url, domains):
    os.makedirs(os.path.join(h.DNS_DIR, "lists"), exist_ok=True)
    with open(h._list_cache_path(url), "w") as f:
        f.write("\n".join(domains) + "\n")


@pytest.mark.skipif(
    not shutil.which("dnsmasq") and not os.path.exists("/usr/sbin/dnsmasq"), reason="no dnsmasq"
)
def test_real_dnsmasq_accepts_the_generated_config(dns):
    h, tmp, *_ = dns
    h.DNSMASQ = shutil.which("dnsmasq") or "/usr/sbin/dnsmasq"
    cache_list(h, PRO, ["ads.example.com", "tracker.example.net"])
    h.save_zone_state({"enabled": True, "records": h.desired_zone_records()})
    h.save_dns_settings({**h.dns_settings_default(), "allow": ["shop.example"]})
    h.dns_apply(restart=False)
    r = subprocess.run(
        [h.DNSMASQ, "--test", "--conf-file=%s" % h.DNS_MAIN_CONF], capture_output=True, text=True, check=False
    )
    assert r.returncode == 0, r.stderr


def _fake_cloudflare(h, mp, keys):
    """Cloudflare as each key sees it: {key: {domain: may edit}}. Returns the records left behind."""
    left: dict[str, Any] = {}

    def api(token, method, path, body=None):
        if token not in keys:
            return 401, {"success": False}
        if method == "GET":
            name = path.partition("name=")[2]
            return 200, {"result": [{"id": name, "name": name}] if name in keys[token] else []}
        zone = path.split("/")[2]
        if method == "POST":
            if not keys[token][zone]:
                return 403, {"success": False, "errors": [{"message": "Authentication error"}]}
            left[body["name"]] = body
            return 200, {"success": True, "result": {"id": body["name"]}}
        return 200, {"success": left.pop(path.split("/")[4], None) is not None}

    mp.setattr(h, "_cf_api", api)
    return left


def test_several_domains_each_with_a_key_that_works(tmp_path):
    good, other, readonly = "g" * 40, "o" * 40, "r" * 40
    with open_helper(tmp_path, "domains") as (h, sub, mp):
        units, _, _ = _init_dns(h, sub, mp)
        units["opsdesk-vpn-dns.service"] = "active"
        mp.setattr(h, "CLOUDFLARE_TOKEN_FILE", str(sub / "cloudflare.token"))
        mp.setattr(h, "CLOUDFLARE_DIR", str(sub / "cloudflare.d"))
        mp.setattr(h, "ACME_STATE_DIR", str(sub / "acme"))
        mp.setattr(h, "CERT_META_FILE", str(sub / "cert-renew.json"))
        mp.setenv("OPSDESK_VPN_STATE", str(sub))
        left = _fake_cloudflare(
            h,
            mp,
            {good: {"example.org": True}, other: {"example.net": True}, readonly: {"example.net": False}},
        )
        # A server from before this version: one domain, its key in cloudflare.token.
        h.save_zone_state({"enabled": True, "zone": "int.example.org", "records": []})
        (sub / "cloudflare.token").write_text("CLOUDFLARE_DNS_API_TOKEN=%s\n" % good)
        (sub / "cloudflare.token").chmod(0o600)

        def go(*args, stdin=""):
            return json.loads(h.call(list(args), stdin.encode()))

        def refused(match, *args, stdin=""):
            with pytest.raises(h.HelperFailed, match=match):
                go(*args, stdin=stdin)

        assert [(d["zone"], d["main"], d["has_key"]) for d in go("domains-status")["domains"]] == [
            ("int.example.org", True, True)
        ]
        # A saved key is found for a domain it covers; otherwise one that works has to be given.
        assert go("domain-add", "zone=lab.example.org")["has_key"] is True
        refused("none of your saved", "domain-add", "zone=lab.example.net")
        refused("cannot see lab.example.net", "domain-add", "zone=lab.example.net", stdin=good)
        refused("not change its records", "domain-add", "zone=lab.example.net", stdin=readonly)
        refused("does not accept", "domain-add", "zone=lab.example.net", stdin="x" * 40)
        assert go("domain-add", "zone=lab.example.net", "devices=1", stdin=other)["has_key"] is True
        assert go("domain-add", "zone=home.test.example", "nokey=1")["has_key"] is False
        refused("already one", "domain-add", "zone=lab.example.net")
        assert not left, "test records are removed again"
        saved = sub / "cloudflare.d" / "lab.example.net.token"
        assert saved.stat().st_mode & 0o777 == 0o600 and other not in saved.read_text()
        h.refresh_zone()
        assert h._read_cloudflare_token("lab.example.net") == other
        assert h._read_cloudflare_token("int.example.org") == good

        # Names go where they belong, and the same label can be used in each domain.
        h.call(["zone-add", "name=nas", "answer=10.8.0.20"])
        h.call(["zone-add", "name=nas.lab.example.org", "answer=10.8.0.21"])
        h.call(["zone-add", "name=files.lab.example.net", "answer=nas.lab.example.org", "type=CNAME"])
        refused("invalid DNS name", "zone-add", "name=a.elsewhere.example", "answer=10.8.0.22")
        refused("OpsDesk already", "zone-add", "name=opsdesk.lab.example.net", "answer=10.8.0.22")
        conf = (sub / "dns" / "zone.conf").read_text()
        for want in (
            "local=/int.example.org/",
            "local=/lab.example.net/",
            "host-record=nas.int.example.org,10.8.0.20",
            "host-record=nas.lab.example.org,10.8.0.21",
            "cname=files.lab.example.net,nas.lab.example.org",
            "host-record=opsdesk.lab.example.net,",
        ):
            assert want in conf
        assert "opsdesk.lab.example.org" not in conf  # only domains set to have device names

        # Each certificate is asked for with its own key; one failure does not stop the others.
        asked = {}

        def lego(cmd, **kw):
            zone = cmd[cmd.index("--path") - 1]
            asked[zone] = kw["env"]["CLOUDFLARE_DNS_API_TOKEN"]
            if zone == "lab.example.org":
                return _R(1, "", "rate limited")
            path = cmd[cmd.index("--path") + 1]
            d = pathlib.Path(path) / "certificates"
            d.mkdir(parents=True, exist_ok=True)
            if path.endswith("/apps"):  # one name, without the wildcard
                assert "*." + zone not in cmd
                (d / (zone + ".crt")).write_text("-----BEGIN CERTIFICATE-----\n%s\n" % zone)
                (d / (zone + ".key")).write_text("-----BEGIN PRIVATE KEY-----\n%s\n" % zone)
                return _R(0, "", "")
            (d / ("_.%s.crt" % zone)).write_text("-----BEGIN CERTIFICATE-----\n%s\n" % zone)
            (d / ("_.%s.key" % zone)).write_text("-----BEGIN PRIVATE KEY-----\n%s\n" % zone)
            return _R(0, "", "")

        (sub / "lego").write_text("")
        (sub / "lego").chmod(0o755)
        mp.setattr(h, "LEGO", str(sub / "lego"))
        mp.setattr(h, "_read_cert_conf", lambda: {"email": "ops@example.org"})
        mp.setattr(h, "_restart_app_soon", lambda: None)
        real_run = h.subprocess.run
        mp.setattr(
            h.subprocess, "run", lambda cmd, **kw: (lego if str(cmd[0]) == h.LEGO else real_run)(cmd, **kw)
        )
        refused("lab.example.org: .*rate limited", "cert-renew")
        assert asked == {"int.example.org": good, "lab.example.org": good, "lab.example.net": other}
        assert "int.example.org" in (sub / "tls" / "cert.pem").read_text()
        got = go("cert-files", "zone=lab.example.net")
        assert "lab.example.net" in got["cert"] and "lab.example.net" in got["key"]
        meta = json.loads((sub / "cert-renew.json").read_text())
        assert meta["ok"] and meta["zones"]["lab.example.net"]["ok"]
        assert not meta["zones"]["lab.example.org"]["ok"]

        # Removing one takes its names, key and certificate, and nothing else.
        refused("not a further domain", "domain-remove", "zone=int.example.org")
        go("domain-remove", "zone=lab.example.net")
        conf = (sub / "dns" / "zone.conf").read_text()
        assert "lab.example.net" not in conf and "nas.lab.example.org" in conf
        assert not saved.exists() and not (sub / "tls" / "zones" / "lab.example.net.key").exists()
        assert (sub / "cloudflare.token").exists() and (sub / "tls" / "cert.pem").exists()

        # A server set up here for the first time: the Certificate page works on the same key.
        h.save_zone_state({"enabled": False, "records": []})
        (sub / "dns" / "zone.conf").unlink()
        (sub / "cloudflare.token").unlink()
        h.refresh_zone()
        assert h.ZONE == ""
        go("domain-add", "zone=new.example.org", stdin=good)
        mp.setattr(h, "CERT_CONF", str(sub / "cert.conf"))
        assert go("cert-settings-save", "email=ops@example.org", stdin=other)["token_configured"] is True
        assert h._read_cloudflare_token("new.example.org") == other


def _exit_dns(h, sub, mp, apply_network):
    """phone goes out through uk (slot 1): its DNS follows the same list, in an order without a leak."""
    from opsdesk.core.links import dns_lines, link_troubles

    st = h.load_net_state()
    assert h.rule_plan(st, "eth0", False)["dns"] == [], "without OpsDesk's DNS nothing is redirected"
    mp.setattr(h, "DNS_PROCESS", True)
    mp.setattr(h, "DNS_MAIN_CONF", str(sub / "dnsmasq.conf"))
    mp.setattr(h, "DNS_EXIT_DIR", str(sub / "exit-dns"))
    mp.setattr(h, "DNS_SETTINGS_FILE", str(sub / "dns-settings.json"))
    (sub / "dnsmasq.conf").write_text("")
    (sub / "wireguard" / "configs" / "phone.conf").write_text(
        "[Interface]\nDNS = 10.8.0.1, int.example.test\n"
    )

    def rules(home=()):
        return [" ".join(x[2:]) for x in h.rule_plan(st, "eth0", False, home)["dns"]]

    def to(match, port):
        return [
            "-i wg0 %s-p %s --dport 53 -j DNAT --to-destination 10.8.0.1:%d" % (match, p, port)
            for p in ("udp", "tcp")
        ]

    got = rules()
    assert got[:2] == to("-s 10.8.0.2 -d 10.8.0.1 ", 10531), "its own DNS server is the one of its exit"
    assert "-d 192.168.0.0/16 -j RETURN" in got[2:-4] and "-d 10.8.0.0/24 -j RETURN" in got[2:-4]
    assert got[-4:] == to("-s 10.8.0.2 ", 10531) + to("", 53), "a public DNS server: this one instead"
    at_home = rules(["phone"])
    assert at_home[-2:] == to("", 53) and not any("10531" in x for x in at_home)
    assert not any("-s 10.8.0.2" in " ".join(x) for x in h.link_rules(st, ["phone"])[0]), "one list for all"

    # What happens in which order when the exit is chosen, left, and falls back.
    did: list[str] = []
    kernel: list[dict[str, Any]] = []
    running: set[int] = set()
    fails: list[int] = []

    def run(argv, timeout=60):
        if argv[0] == h.DNSMASQ:
            slot = int(argv[1].rpartition("exit")[2].partition(".")[0])
            did.append("start %d" % slot)
            running.update(() if fails else {slot})
            return R(1 if fails else 0, err="no such option")
        if argv[0].endswith("conntrack"):
            did.append("forget " + argv[3])
        return R(out="".join(did) if "OPSDESK-DNS" in argv else "")

    def ip(*args, check=True):
        if args[1:3] in (("rule", "add"), ("rule", "del")) and "from" in args:
            did.append("route " + args[2])
            row = {"priority": 5181, "src": args[args.index("from") + 1], "table": args[-1]}
            kernel.append(row) if args[2] == "add" else kernel.remove(row)
        return R()

    with pytest.MonkeyPatch.context() as m:
        m.setattr(h, "run", run)
        m.setattr(h, "_ip", ip)
        m.setattr(h, "_ip_json", lambda *a: list(kernel) if a[:3] == ("-4", "rule", "show") else [])
        m.setattr(h, "detect_iptables", lambda: "iptables")
        m.setattr(h, "ensure_ip_forward", lambda: False)
        m.setattr(
            h, "_ipt_set_chain", lambda t, c, r: did.append(c[-3:] + (" exit" if "10531" in str(r) else ""))
        )
        m.setattr(h, "apply_links", lambda st: did.append("links"))
        m.setattr(h.shutil, "which", lambda name, path=None: "/usr/sbin/" + name)
        m.setattr(h, "_dns_pid", lambda slot=0: 99 if slot in running else 0)
        m.setattr(h, "_dns_stop_process", lambda slot=0: running.discard(slot))
        forget = ["forget 10.8.0.0/24"] * 2
        apply_network(st)
        assert did == ["FWD", "NAT", "links", "start 1", "DNS exit", *forget, "route add", "forget 10.8.0.2"]
        did.clear()
        apply_network(st)
        assert "start 1" not in did and "forget 10.8.0.2" not in did, "nothing changed: nothing is cut"
        running.clear()  # it died: links-check starts it again, and says so while it can't
        fails.append(1)
        did.clear()
        h.exit_dns_apply(st)
        assert did == ["start 1"]
        state = {
            "nodes": [{"name": "uk", "exit": True, "lost": 0, "devices": ["phone"]}],
            "exits": {"phone": "uk"},
            "dns": h.exit_dns_state(st, []),
        }
        assert state["dns"]["phone"]["state"] == "down" and h.exit_dns_state(st, ["phone"]) == {}
        (trouble,) = link_troubles(state)
        assert "no names" in trouble["title"] and trouble["cut"] and not trouble["secs"]
        fails.clear()
        h.exit_dns_apply(st)
        state["dns"] = h.exit_dns_state(st, [])
        assert dns_lines(state) == {"phone": {"ok": True, "text": "DNS leaves through uk too"}}
        assert link_troubles(state) == []
        h.save_dns_settings({**h.dns_settings_default(), "upstreams": ["9.9.9.9", "192.168.1.5"]})
        assert h.exit_dns_state(st, [])["phone"] == {"state": "own", "servers": ["192.168.1.5"]}
        did.clear()
        apply_network({**st, "exits": {}})
        assert did == ["FWD", "NAT", "links", "DNS", *forget, "route del", "forget 10.8.0.2"]
        assert not running and not os.listdir(h.DNS_EXIT_DIR), "no exit in use: no dnsmasq for it"


def _public_vpn(h, sub, mp, go):
    """A provider is an exit without being a device. It was tried with real tunnels in network namespaces."""
    good = {
        "provider": "pia", "place": "UK", "key": "K" * 43 + "=", "psk": "S" * 43 + "=", "pub": "P" * 43 + "=",
        "endpoint": "203.0.113.9:1337", "address": "10.20.30.40", "ask": "10.0.0.243",
    }  # fmt: skip

    def put(name, **change):
        mp.setattr(h, "stdin_read", lambda n: json.dumps({**good, **change}).encode())
        return go("provider-set", name)

    for name, change, why in (
        ("phone", {}, "a device already"),
        ("uk", {}, "a device already"),
        ("PIA-UK", {"address": "10.8.0.77"}, "already uses"),
        ("PIA-UK", {"key": ""}, "key is missing"),
        ("PIA-UK", {"endpoint": "203.0.113.9:1337\nPostUp = x"}, "port"),
        ("PIA-UK", {"pub": "x"}, "not valid"),
    ):
        mp.setattr(h, "client_exists", lambda n: n in ("phone", "uk"))
        with pytest.raises(h.HelperFailed, match=why):
            put(name, **change)
    node = next(n for n in put("PIA-UK")["nodes"] if n["name"] == "PIA-UK")
    assert (node["provider"], node["exit"], node["place"]) == ("pia", True, "UK")
    key = sub / "links" / "4.key"
    assert key.read_text().split() == [good["key"], good["psk"]] and key.stat().st_mode & 0o777 == 0o600
    assert good["key"] not in (sub / "network.json").read_text() and h.backup_content_ok(
        "links/4.key", key.read_bytes()
    )
    assert go("exit-set", "phone", "PIA-UK")["exits"]["phone"] == "PIA-UK"
    assert put("PIA-UK", key="", psk="", endpoint="203.0.113.10:1337") and "K" in key.read_text(), "key kept"
    with mp.context() as m, pytest.raises(h.HelperFailed, match="busy"):  # the old key comes back too
        m.setattr(h, "apply_network", lambda st: h.die("iptables is busy"))
        put("PIA-UK", key="N" * 43 + "=")
    assert good["key"] in key.read_text()
    gone = go("provider-remove", "PIA-UK")
    assert "phone" not in gone["exits"] and not key.exists()
    go("exit-set", "phone", "uk", "home")


def test_exit_nodes_and_offered_lans(tmp_path):
    """Which rules let which device out where. The tunnels themselves were tried in network namespaces."""
    with open_helper(tmp_path, "links") as (h, sub, mp):
        ips = {"phone": "10.8.0.2", "uk": "10.8.0.3", "pve": "10.8.0.4", "worker": "10.8.0.5"}
        mp.setattr(
            h, "clients", lambda: [{"name": n, "ip": i, "ip6": "", "enabled": True} for n, i in ips.items()]
        )
        mp.setattr(h, "wg_subnet", lambda: "10.8.0.0/24")
        mp.setattr(h, "lan_dev", lambda: "eth0")
        mp.setattr(h, "NET_STATE_FILE", str(sub / "network.json"))
        mp.setattr(h, "LINK_KEYS", str(sub / "links"))
        mp.setattr(h, "LINK_SEEN_FILE", str(sub / "seen.json"))
        real_apply = h.apply_network
        mp.setattr(h, "apply_network", lambda st: None)
        mp.setattr(h, "link_key", lambda slot: "k")
        mp.setattr(h, "_wg_stdin", lambda args, text: "P" * 43 + "=")
        real_own = h.own_networks
        mp.setattr(h, "own_networks", lambda: [])
        routes: list[dict[str, Any]] = []
        mp.setattr(h, "_ip_json", lambda *a: routes)
        alive = {1: True, 2: True, 3: True}
        mp.setattr(h, "link_alive", lambda seen, slot: alive.get(slot, True))

        def go(*args):
            return json.loads(h.call(list(args)))

        def offer(name, **what):
            go("link-prepare", name)
            return go("link-set", name, json.dumps({"pub": "P" * 43 + "=", **what}))

        lan = "192.168.50.0/24"
        offer("uk", exit=True)
        offer("pve", lans=[lan])
        offer("worker", lans=[lan])
        assert h.exit_choices(h.load_net_state()) == {}, "nothing uses an exit until it is chosen"
        with pytest.raises(h.HelperFailed, match="not an exit node"):
            go("exit-set", "phone", "pve")
        with pytest.raises(h.HelperFailed, match="its own exit"):
            go("exit-set", "uk", "uk")
        with pytest.raises(h.HelperFailed, match="the VPN's own"):
            offer("pve", lans=["10.8.0.0/24"])
        assert go("exit-set", "phone", "uk")["exits"] == {"phone": "uk"}
        fwd = [" ".join(x) for x in h.link_rules(h.load_net_state())[0]]
        assert [x for x in fwd if "-o opsx1" in x and "-i wg0" in x] == [
            "-A OPSDESK-FWD -i wg0 -o opsx1 -s 10.8.0.2 -j ACCEPT",
            "-A OPSDESK-FWD -i wg0 -o opsx1 -j DROP",
        ], "only the chosen device may use the exit"
        assert "-A OPSDESK-FWD -i wg0 -o opsx2 -s 10.8.0.0/24 -d %s -j ACCEPT" % lan in fwd

        # A change that can't be applied leaves everything as it was, the key of a removed link too.
        before, tried = h.load_net_state(), []

        def broken(st):
            tried.append(st)
            if len(tried) == 1:
                h.die("iptables is busy")

        (sub / "links").mkdir(exist_ok=True)
        key = sub / "links" / "1.key"
        key.write_text("k")
        for change in (["exit-set", "phone"], ["link-set", "uk", "{}"]):
            tried.clear()
            with mp.context() as m, pytest.raises(h.HelperFailed, match="busy"):
                m.setattr(h, "apply_network", broken)
                go(*change)
            assert h.load_net_state() == before == tried[1] != tried[0]
        assert key.exists()

        # And over the whole operation: the device's file can't be changed, so its exit goes back too.
        said: list[tuple[str, ...]] = []

        def helper(*args):
            said.append(args)
            if args[-1] == "0.0.0.0/0,::/0":
                raise HelperError("disk full")

        held = types.SimpleNamespace(
            app_token=None,
            drop_state=lambda *a: None,
            log_action=lambda *a, **k: None,
            container=types.SimpleNamespace(
                status=types.SimpleNamespace(find_client=lambda n: {"name": n}),
                helper_client=types.SimpleNamespace(json=helper),
            ),
        )
        with mp.context() as m, pytest.raises(CoreError, match="disk full"):
            m.setattr(links, "managed_host", lambda c, n: None)
            m.setattr(
                links,
                "net_status",
                lambda c: {"split_clients": [{"name": "phone", "allowed": "10.8.0.0/24"}]},
            )
            m.setattr(links, "_status", lambda ctx: {"exits": {"phone": "pve"}, "fallback": ["phone"]})
            links.links_set_exit(cast("Any", held), links.SetExitInput(device="phone", node="uk"))
        assert said[-2:] == [("exit-set", "phone", "pve", "home"), ("client-allowed", "phone", "10.8.0.0/24")]

        # An exit that stops answering: blocked, or out through this server for a device that chose that.
        st, now = h.load_net_state(), h.time.time()
        quiet: dict[str, Any] = {
            "opsx1": {"rx": 9, "at": now - 200, "up": now - 900, "first": now - 900},
            "home": [],
        }
        assert h.exits_home(st, quiet) == []
        assert go("exit-set", "phone", "uk", "home")["fallback"] == ["phone"]
        st = h.load_net_state()
        assert h.exits_home(st, quiet) == ["phone"]
        assert h.exits_home(st, {"opsx1": {"at": 0, "first": now - 5}, "home": []}) == [], (
            "a start is no outage"
        )
        back: dict[str, Any] = {"opsx1": {"at": now, "up": now - 10, "first": now - 900}, "home": ["phone"]}
        assert h.exits_home(st, back) == ["phone"], "it goes back once uk has answered for a while"
        back["opsx1"]["up"] = now - 100
        assert h.exits_home(st, back) == []
        assert go("exit-set", "phone", "uk")["fallback"] == ["phone"], "kept when only the exit is chosen"

        # An idle node may send nothing for two minutes, so every look asks each link for an answer.
        sent = []

        class Knock:
            def __init__(self, *_):
                self.dev = b""

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return None

            def setsockopt(self, _level, _name, dev):
                self.dev = dev

            def sendto(self, _data, to):
                sent.append((self.dev, to[0]))
                raise OSError("one link that is gone must not stop the others")

        with mp.context() as m:
            m.setattr(h.socket, "socket", Knock)
            m.setattr(h, "route_lans", lambda *a: None)
            m.setattr(h, "exit_dns_apply", lambda *a: None)
            go("links-check")
        assert sent == [(b"opsx%d" % n, "198.18.240.%d" % (n * 4 + 2)) for n in (1, 2, 3)]
        _public_vpn(h, sub, mp, go)

        _exit_dns(h, sub, mp, real_apply)

        # The LAN: the first that answers, the one in use stays, and this server when it is on it itself.
        def via():
            return h.lan_carriers(h.load_net_state(), {})[lan]

        assert via() == "pve"
        alive[2] = False
        assert via() == "worker"
        routes.append({"dst": lan, "dev": "opsx3"})
        alive[2] = True
        assert via() == "worker"
        mp.setattr(h, "own_networks", lambda: [h.ipaddress.ip_network(lan)])
        assert via() == ""

        # On it itself also when a DHCP client made the route (homeserver): only the address says so.
        mp.setattr(h, "own_networks", real_own)
        routes[:] = [
            {"ifname": "ens18", "addr_info": [{"local": "192.168.50.7", "prefixlen": 24}]},
            {"ifname": "wg0", "addr_info": [{"local": "10.8.0.1", "prefixlen": 24}]},
            {"ifname": "opsx1", "addr_info": [{"local": "198.18.240.5", "prefixlen": 30}]},
        ]
        assert [str(n) for n in h.own_networks()] == [lan] and via() == ""

        # A device or node that goes away; an exit that is turned off gives its devices back.
        del ips["uk"]
        assert h.exit_choices(h.load_net_state()) == {"phone": "uk"}, "still blocked, not let out here"
        ips["uk"] = "10.8.0.3"
        assert offer("uk", exit=False)["exits"] == {}
        assert "uk" not in h.load_net_state()["links"]


def test_cloudflare_domains_keys_records_history_and_undo(tmp_path):
    from devtools.fake_cloudflare import (
        OWNER_KEY,
        READONLY_KEY,
        REFUSED_KEY,
        FakeCloudflare,
    )

    with open_helper(tmp_path, "cf_domains") as (h, sub, mp):
        mp.setattr(h, "CLOUDFLARE_TOKEN_FILE", str(sub / "cloudflare.token"))
        mp.setattr(h, "CLOUDFLARE_DIR", str(sub / "cloudflare.d"))
        mp.setattr(h, "CERT_CONF", str(sub / "cert.conf"))
        mp.setattr(h, "CERT_META_FILE", str(sub / "cert-renew.json"))
        mp.setattr(h, "ACME_STATE_DIR", str(sub / "acme"))
        h.save_zone_state({"enabled": True, "zone": "int.demo.example", "records": []})
        h.refresh_zone()
        fc = FakeCloudflare(h)
        real_cf_api = h._cf_api
        mp.setattr(h, "_cf_api", fc.api)
        replies: list[str] = []

        def go(*args, stdin=""):
            data = stdin.encode() if isinstance(stdin, str) else stdin
            out = h.call(list(args), data)
            text = out.decode()
            replies.append(text)
            return json.loads(text)

        # A certificate key is listed read-only, reaches its zones and cannot be removed here.
        (sub / "cloudflare.token").write_text("CLOUDFLARE_DNS_API_TOKEN=%s\n" % OWNER_KEY)
        (sub / "cloudflare.token").chmod(0o600)
        keys = go("cf-keys")["keys"]
        assert [(k["id"], k["readonly"]) for k in keys] == [("cert:int.demo.example", True)]
        zones = go("cf-zones")
        dev = next(z for z in zones["zones"] if z["name"] == "demo.example")
        assert dev["keys"] == ["cert:int.demo.example"]
        assert dev["can_edit"] is True and "int.demo.example" in dev["domains"]
        assert go("cf-key-remove", "id=cert:int.demo.example")["error"]["code"] == "invalid_input"
        assert go("cf-key-add", "label=dup", stdin=OWNER_KEY)["error"]["code"] == "invalid_input"
        (sub / "cloudflare.token").unlink()

        added = go("cf-key-add", "label=Owner", stdin=OWNER_KEY)["key"]
        owner_id = added["id"]
        assert owner_id.startswith("k-") and len(owner_id) == 10
        ro = go("cf-key-add", "label=Read only", stdin=READONLY_KEY)["key"]
        ro_id = ro["id"]
        assert go("cf-key-add", "label=Refused", stdin=REFUSED_KEY)["error"]["code"] == "key_refused"
        assert go("cf-keys")["keys"] and all(
            k["id"] != "cert:int.demo.example" for k in go("cf-keys")["keys"]
        )

        # Paging reads all 125 records of the big zone, and every record is listed.
        big = go("cf-records", "zone=big.example")
        assert len(big["records"]) == 125
        assert len({r["id"] for r in big["records"]}) == 125

        # A cut reply is an error, never a short list; the real _cf_api reports it too.
        class _Big:
            status = 200
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, n=-1):
                return b"x" * (n if n and n > 0 else 64)

        with mp.context() as m2:
            m2.setattr(h.urllib.request, "urlopen", lambda req, timeout=10: _Big())
            with pytest.raises(h._CFError) as cut_err:
                real_cf_api(OWNER_KEY, "GET", "/zones", limit=16)
            assert cut_err.value.code == "reply_cut"

        # A read-only key can list zones and records, but not change them.
        zro = next(z for z in go("cf-zones")["zones"] if z["name"] == "readonly.example")
        assert zro["can_edit"] is False and zro["keys"] == [ro_id]
        assert go("cf-records", "zone=readonly.example")["records"][0]["name"] == "www.readonly.example"
        r = go(
            "cf-change",
            "zone=readonly.example",
            stdin=json.dumps(
                {
                    "changes": [
                        {
                            "do": "create",
                            "record": {"type": "A", "name": "x.readonly.example", "content": "203.0.113.99"},
                        }
                    ]
                }
            ),
        )
        assert r["ok"] is False and r["error"]["code"] == "key_refused"
        assert not any(x["name"] == "x.readonly.example" for x in fc.records("readonly.example"))

        # One failing key does not hide the zones of the others.
        fc.always_error(OWNER_KEY, 401, "Invalid API token")
        failed = go("cf-zones")
        assert failed["problems"] and failed["problems"][0]["key"] == owner_id
        assert any(z["name"] == "readonly.example" for z in failed["zones"])
        fc.clear_errors()

        # Rate limiting tells the caller to wait, with Retry-After.
        fc.rate_limit_next(retry_after="30")
        r = go("cf-records", "zone=demo.example")
        assert r["ok"] is False and r["error"]["code"] == "rate_limited"
        assert "Retry-After: 30" in r["error"]["message"] and r["error"]["retry_after"] == "30"

        # Validation: bad input changes nothing and uses the declared error codes.
        recs = go("cf-records", "zone=demo.example")["records"]
        by_name = {r["name"]: r for r in recs}
        app_rec = by_name["app.demo.example"]
        www_rec = by_name["www.demo.example"]
        svc_rec = by_name["svc.demo.example"]
        count = len(recs)

        def warn_of(name, rtype):
            return next(r["warn"] for r in recs if r["name"] == name and r["type"] == rtype)

        assert "root" in warn_of("demo.example", "A")
        assert "mail" in warn_of("demo.example", "MX")
        assert "mail" in warn_of("demo.example", "TXT") and "mail" in warn_of("_dmarc.demo.example", "TXT")
        assert "ns" in warn_of("ns1.demo.example", "NS")
        assert "wildcard" in warn_of("*.demo.example", "A")
        assert "opsdesk" in warn_of("opsdesk.int.demo.example", "A")

        def bad(label, changes, zone="demo.example", codes=("invalid_input", "not_editable", "not_found")):
            got = go("cf-change", "zone=" + zone, stdin=json.dumps({"changes": changes}))
            assert got["ok"] is False and got["error"]["code"] in codes, (label, got)
            return got

        def create(**rec):
            return [{"do": "create", "record": rec}]

        bad(
            "unknown change field",
            [
                {
                    "do": "create",
                    "extra": 1,
                    "record": {"type": "A", "name": "x.demo.example", "content": "203.0.113.2"},
                }
            ],
        )
        bad("unknown record field", create(type="A", name="x.demo.example", content="203.0.113.2", extra=1))
        bad("bool ttl", create(type="A", name="x.demo.example", content="203.0.113.2", ttl=True))
        bad("ttl low", create(type="A", name="x.demo.example", content="203.0.113.2", ttl=59))
        bad("ttl high", create(type="A", name="x.demo.example", content="203.0.113.2", ttl=86401))
        bad(
            "not editable",
            create(type="PTR", name="x.demo.example", content="host.demo.example"),
            codes=("not_editable",),
        )
        bad("A not IPv4", create(type="A", name="x.demo.example", content="::1"))
        bad("AAAA not IPv6", create(type="AAAA", name="x.demo.example", content="203.0.113.2"))
        bad("name outside zone", create(type="A", name="x.other.example", content="203.0.113.2"))
        bad("wildcard not first", create(type="A", name="a.*.demo.example", content="203.0.113.2"))
        bad("proxied TXT", create(type="TXT", name="x.demo.example", content="hi", proxied=True))
        bad(
            "proxied ttl",
            create(type="A", name="x.demo.example", content="203.0.113.2", proxied=True, ttl=60),
        )
        bad("MX no priority", create(type="MX", name="x.demo.example", content="mail.demo.example"))
        bad(
            "MX bool priority",
            create(type="MX", name="x.demo.example", content="mail.demo.example", priority=True),
        )
        bad(
            "MX priority low",
            create(type="MX", name="x.demo.example", content="mail.demo.example", priority=-1),
        )
        bad(
            "MX priority high",
            create(type="MX", name="x.demo.example", content="mail.demo.example", priority=65536),
        )
        bad("SRV no data", create(type="SRV", name="_sip._tcp.demo.example", content="", ttl=300))
        bad("CAA no data", create(type="CAA", name="demo.example", content="letsencrypt.org", ttl=300))
        bad("TXT too long", create(type="TXT", name="x.demo.example", content="x" * 2049))
        bad("control char content", create(type="TXT", name="x.demo.example", content="a\x01b"))
        bad("control char name", create(type="A", name="x\x01.demo.example", content="203.0.113.2"))
        bad(
            "control char comment",
            create(type="A", name="x.demo.example", content="203.0.113.2", comment="a\nb"),
        )
        bad("CNAME over A", create(type="CNAME", name=app_rec["name"], content="demo.example"))
        bad("A over CNAME", create(type="A", name=www_rec["name"], content="203.0.113.2"))
        bad(
            "delete uneditable",
            [{"do": "delete", "id": svc_rec["id"], "before": svc_rec}],
            codes=("not_editable",),
        )
        bad(
            "update uneditable",
            [{"do": "update", "id": svc_rec["id"], "before": svc_rec, "record": {"ttl": 60}}],
            codes=("not_editable",),
        )
        bad(
            "SRV bool data",
            create(
                type="SRV",
                name="_x._tcp.demo.example",
                ttl=300,
                data={"priority": True, "weight": 1, "port": 1, "target": "x.demo.example"},
            ),
        )
        bad("bad record id", [{"do": "delete", "id": "abc", "before": app_rec}])
        bad("missing record id", [{"do": "delete", "id": "a" * 32, "before": app_rec}], codes=("not_found",))
        bad(
            "bad zone id",
            [{"do": "create", "record": {"type": "A", "name": "x.demo.example", "content": "203.0.113.2"}}],
            zone="1" * 31,
        )
        bad(
            "unlisted zone",
            [{"do": "create", "record": {"type": "A", "name": "x.demo.example", "content": "203.0.113.2"}}],
            zone="f" * 32,
            codes=("not_found",),
        )
        assert len(go("cf-records", "zone=demo.example")["records"]) == count

        # Wrong before refuses everything and returns the present record.
        wrong = dict(by_name["app.demo.example"])
        wrong["content"] = "198.51.100.250"
        hist_file = sub / "state" / "cloudflare-history.json"
        hist_before = json.loads(hist_file.read_text()) if hist_file.exists() else []
        got = bad("wrong before", [{"do": "delete", "id": wrong["id"], "before": wrong}], codes=("changed",))
        assert got["error"]["record"]["id"] == wrong["id"]
        assert len(json.loads(hist_file.read_text()) if hist_file.exists() else []) == len(hist_before)
        assert any(r["id"] == wrong["id"] for r in go("cf-records", "zone=demo.example")["records"])

        # A refused batch changes nothing and drops its history entry.
        hist_before = json.loads(hist_file.read_text()) if hist_file.exists() else []
        fc.refuse_next("batch refused", status=400, path="/batch")
        got = go(
            "cf-change",
            "zone=demo.example",
            stdin=json.dumps(
                {
                    "changes": [
                        {
                            "do": "create",
                            "record": {
                                "type": "A",
                                "name": "refused.demo.example",
                                "content": "203.0.113.201",
                            },
                        }
                    ]
                }
            ),
        )
        assert got["ok"] is False and got["error"]["code"] == "refused"
        assert len(json.loads(hist_file.read_text())) == len(hist_before)
        assert not any(r["name"] == "refused.demo.example" for r in fc.records("demo.example"))

        # If saving the history fails, nothing is sent to Cloudflare.
        with mp.context() as m3:

            def broken(*args, **kwargs):
                raise OSError("disk full")

            m3.setattr(h, "atomic_write_new", broken)
            got = go(
                "cf-change",
                "zone=demo.example",
                stdin=json.dumps(
                    {
                        "changes": [
                            {
                                "do": "create",
                                "record": {
                                    "type": "A",
                                    "name": "savefail.demo.example",
                                    "content": "203.0.113.202",
                                },
                            }
                        ]
                    }
                ),
            )
            assert got["ok"] is False and got["error"]["code"] == "save_failed"
        assert not any(r["name"] == "savefail.demo.example" for r in fc.records("demo.example"))

        # A lost reply keeps the entry, marked unknown.
        fc.cut_next(path="/batch")
        got = go(
            "cf-change",
            "zone=demo.example",
            stdin=json.dumps(
                {
                    "changes": [
                        {
                            "do": "create",
                            "record": {"type": "A", "name": "cut.demo.example", "content": "203.0.113.203"},
                        }
                    ]
                }
            ),
        )
        assert got["ok"] is False and got["error"]["code"] == "reply_cut"
        assert json.loads(hist_file.read_text())[0]["status"] == "unknown"

        # Updates send only differing fields, so comments, tags and settings survive.
        got = go(
            "cf-change",
            "zone=demo.example",
            stdin=json.dumps(
                {
                    "changes": [
                        {"do": "update", "id": app_rec["id"], "before": app_rec, "record": {"ttl": 600}}
                    ]
                }
            ),
        )
        assert got["ok"] is True
        assert fc.last_batch and fc.last_batch["patches"] == [{"id": app_rec["id"], "ttl": 600}]
        updated = next(
            r for r in go("cf-records", "zone=demo.example")["records"] if r["id"] == app_rec["id"]
        )
        assert updated["ttl"] == 600 and updated["comment"] == "keep me"
        stored = next(r for r in fc.records("demo.example") if r["id"] == app_rec["id"])
        assert stored["tags"] == ["prod"] and stored["settings"] == {"flatten_cname": False}
        undo_update = go("cf-undo", "zone=demo.example", "change=" + got["id"])
        assert undo_update["ok"] is True
        restored = next(
            r for r in go("cf-records", "zone=demo.example")["records"] if r["id"] == app_rec["id"]
        )
        assert restored["ttl"] == 300 and restored["comment"] == "keep me"

        # Undo of create removes the new record; it can be undone once.
        made = go(
            "cf-change",
            "zone=demo.example",
            stdin=json.dumps(
                {
                    "changes": [
                        {
                            "do": "create",
                            "record": {
                                "type": "A",
                                "name": "made.demo.example",
                                "content": "203.0.113.204",
                                "ttl": 1,
                                "proxied": True,
                            },
                        }
                    ]
                }
            ),
        )
        made_rec = made["records"][0]
        assert made_rec["name"] == "made.demo.example" and made_rec["proxied"] is True
        assert go("cf-undo", "zone=demo.example", "change=" + made["id"])["ok"] is True
        assert not any(r["id"] == made_rec["id"] for r in go("cf-records", "zone=demo.example")["records"])
        assert go("cf-undo", "zone=demo.example", "change=" + made["id"])["error"]["code"] == "invalid_input"

        # Undo of delete brings the record back with a new id.
        cur = next(r for r in go("cf-records", "zone=demo.example")["records"] if r["id"] == app_rec["id"])
        deleted = go(
            "cf-change",
            "zone=demo.example",
            stdin=json.dumps({"changes": [{"do": "delete", "id": cur["id"], "before": cur}]}),
        )
        assert not any(r["id"] == cur["id"] for r in go("cf-records", "zone=demo.example")["records"])
        undo_delete = go("cf-undo", "zone=demo.example", "change=" + deleted["id"])
        back = undo_delete["records"][0]
        assert back["id"] != cur["id"] and back["name"] == cur["name"] and back["comment"] == "keep me"

        # Valid SRV/CAA data, underscore names and the last 20 history entries.
        srv = go(
            "cf-change",
            "zone=demo.example",
            stdin=json.dumps(
                {
                    "changes": [
                        {
                            "do": "create",
                            "record": {
                                "type": "SRV",
                                "name": "_sip._tcp.demo.example",
                                "data": {
                                    "priority": 10,
                                    "weight": 5,
                                    "port": 5060,
                                    "target": "sip.demo.example",
                                },
                                "ttl": 300,
                            },
                        },
                        {
                            "do": "create",
                            "record": {
                                "type": "CAA",
                                "name": "demo.example",
                                "content": "issue",
                                "data": {"flags": 0, "tag": "issue", "value": "letsencrypt.org"},
                                "ttl": 300,
                            },
                        },
                    ]
                }
            ),
        )
        assert srv["ok"] is True and len(srv["records"]) == 2
        assert "content" not in h._cf_create_payload({"type": "CAA", "name": "x", "content": "", "data": {}})
        same = srv["records"][0]
        unchanged = [{"do": "update", "id": same["id"], "before": same, "record": {"ttl": same["ttl"]}}]
        bad("nothing different", unchanged)
        index = Path(h._cf_index_path())  # an unreadable key list is never written over
        kept = index.read_text()
        index.write_text("{broken")
        assert go("cf-key-add", "label=Third", stdin="z" * 40)["error"]["code"] == "save_failed"
        assert index.read_text() == "{broken"
        index.write_text(kept)
        assert go("cf-undo", "zone=demo.example", "change=" + srv["id"])["ok"] is True
        hist = go("cf-history", "zone=demo.example")["history"]
        assert len(hist) <= 20 and hist[0]["undo_of"] == srv["id"]
        assert any(h["id"] == undo_update["id"] for h in hist)
        assert any(h["undone"] for h in hist)
        exported = go("cf-export", "zone=demo.example")
        assert exported["ok"] is True and "demo.example" in exported["text"]

        # A failing key in cf-zones is reported once, and a 429 on batch keeps things safe.
        fc.always_error(OWNER_KEY, 401, "Invalid API token")
        assert go("cf-zones")["problems"][0]["code"] == "key_refused"
        fc.clear_errors()

        # Core operations: cache, secret fields, 409 changed, action log, no key anywhere.
        from opsdesk import errors as ops_errors
        from opsdesk.ai.ask import ASK_SPECS
        from opsdesk.core import CoreError, OpContext, execute
        from opsdesk.core import cloudflare as cfc

        with open_app(tmp_path, "cf_core", env={"OPSDESK_VPN_BACKEND": "fake"}) as (am, _, _, authed):

            def adapter(*args, binary=False, timeout=150, input=None):
                try:
                    out = h.call([str(a) for a in args], input or b"")
                except h.HelperFailed as e:
                    raise ops_errors.HelperError(str(e)) from e
                text = out.decode("utf-8", "replace")
                replies.append(text)
                return out if binary else text

            am.container.helper = adapter
            ctx = OpContext(am.container, actor="admin", ip="127.0.0.1")
            keys = execute("cloudflare.keys", ctx, cfc.CloudflareKeysInput())
            assert {k["id"] for k in keys.keys} >= {owner_id, ro_id}
            zones_core = execute("cloudflare.zones", ctx, cfc.CloudflareZonesInput())
            assert any(z["name"] == "demo.example" for z in zones_core.zones)
            recs_core = execute("cloudflare.records", ctx, cfc.CloudflareRecordsInput(zone="demo.example"))
            n_before = len(recs_core.records)
            dev_zone = fc.zone("demo.example")
            assert dev_zone is not None
            fc._add_record(dev_zone, "A", "cached.demo.example", "203.0.113.205", ttl=300)
            stale = execute("cloudflare.records", ctx, cfc.CloudflareRecordsInput(zone="demo.example"))
            assert len(stale.records) == n_before
            fresh = execute(
                "cloudflare.records", ctx, cfc.CloudflareRecordsInput(zone="demo.example", fresh=True)
            )
            assert len(fresh.records) == n_before + 1

            # A change clears that zone's cache.
            changed = execute(
                "cloudflare.change",
                ctx,
                cfc.CloudflareChangeInput(
                    zone="demo.example",
                    changes=[
                        {
                            "do": "create",
                            "record": {
                                "type": "TXT",
                                "name": "core-check.demo.example",
                                "content": '"txt-hidden-value-123"',
                            },
                        }
                    ],
                ),
            )
            assert changed.status == "ok"
            after_change = execute("cloudflare.records", ctx, cfc.CloudflareRecordsInput(zone="demo.example"))
            assert any(r["name"] == "core-check.demo.example" for r in after_change.records)
            hist_core = execute("cloudflare.history", ctx, cfc.CloudflareHistoryInput(zone="demo.example"))
            assert hist_core.history and hist_core.history[0]["id"] == changed.id
            exported_core = execute("cloudflare.export", ctx, cfc.CloudflareExportInput(zone="demo.example"))
            assert "core-check.demo.example" in exported_core.text
            undo_core = execute(
                "cloudflare.undo", ctx, cfc.CloudflareUndoInput(zone="demo.example", change=changed.id)
            )
            assert undo_core.status == "ok"

            # Wrong before through the API answers 409 and carries the present record.
            app_now = next(r for r in after_change.records if r["name"] == "app.demo.example")
            wrong_before = dict(app_now)
            wrong_before["content"] = "198.51.100.251"
            body = {
                "zone": "demo.example",
                "changes": [
                    {"do": "update", "id": app_now["id"], "before": wrong_before, "record": {"ttl": 60}}
                ],
            }
            resp = authed.post(
                "/api/v1/ops/cloudflare.change",
                json=body,
                headers={"X-CSRF-Token": authed.csrf},
            )
            assert resp.status_code == 409
            error_body = resp.get_json()["error"]
            assert error_body["code"] == "changed" and error_body["record"]["id"] == app_now["id"]
            with pytest.raises(CoreError) as core_err:
                execute(
                    "cloudflare.change",
                    ctx,
                    cfc.CloudflareChangeInput(
                        zone="demo.example",
                        changes=[
                            {
                                "do": "update",
                                "id": app_now["id"],
                                "before": wrong_before,
                                "record": {"ttl": 60},
                            }
                        ],
                    ),
                )
            assert core_err.value.status == 409 and core_err.value.extra["record"]["id"] == app_now["id"]

            # Key writes are logged without the key, and names are secret in the API schema.
            execute("cloudflare.key_remove", ctx, cfc.CloudflareKeyRemoveInput(id=ro_id))
            added_core = execute(
                "cloudflare.key_add",
                ctx,
                cfc.CloudflareKeyAddInput(label="Core read only", token=READONLY_KEY),
            )
            new_id = added_core.key["id"]
            execute(
                "cloudflare.key_rename", ctx, cfc.CloudflareKeyRenameInput(id=new_id, label="Core renamed")
            )
            api_keys = authed.get("/api/v1/ops/cloudflare.keys").get_json()
            assert READONLY_KEY not in json.dumps(api_keys)
            ops = {o["id"]: o for o in authed.get("/api/v1").get_json()["result"]["operations"]}
            token_fields = {f["name"]: f for f in ops["cloudflare.key_add"]["inputs"]}["token"]
            assert token_fields.get("secret") is True
            set_key_fields = {f["name"]: f for f in ops["domains.set_key"]["inputs"]}["token"]
            assert set_key_fields.get("secret") is True
            assert not any(s["name"].startswith("cloudflare") for s in ASK_SPECS)

            log_text = pathlib.Path(am.container.config.action_log).read_text()
            for action in (
                "cloudflare_key_add",
                "cloudflare_key_rename",
                "cloudflare_key_remove",
                "cloudflare_change",
                "cloudflare_undo",
            ):
                assert "action=%s " % action in log_text
            assert "domain=demo.example" in log_text and "type=TXT" in log_text
            assert "core-check.demo.example" in log_text and "what=create" in log_text
            assert "txt-hidden-value-123" not in log_text
            assert pathlib.Path(am.container.config.action_log).exists()

        # No key appears in a reply, the action log, the history file or the index.
        assert all(secret not in log_text for secret in (OWNER_KEY, READONLY_KEY, REFUSED_KEY))
        all_replies = "\n".join(replies)
        history_text = hist_file.read_text()
        index_text = (sub / "cloudflare.d" / "keys" / "index.json").read_text()
        key_text = "".join(p.read_text() for p in (sub / "cloudflare.d" / "keys").glob("*.token"))
        for secret in (OWNER_KEY, READONLY_KEY, REFUSED_KEY):
            assert secret not in all_replies
            assert secret not in history_text
            assert secret not in index_text
            assert secret not in key_text
        assert (sub / "cloudflare.d" / "keys" / "index.json").stat().st_mode & 0o777 == 0o600
        assert hist_file.stat().st_mode & 0o777 == 0o600
