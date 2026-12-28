"""Root helper core scenarios: WireGuard ops & IPv6/snapshot, certificates & firewall/egress,
and helper adapters + read cache."""

import ipaddress
import json
import logging
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from conftest import open_helper

from opsdesk.adapters.helper import FakeSandboxHelper, InProcessHelper
from opsdesk.errors import HelperError
from opsdesk.services import helper_client as hc

CLIENT_CONF = """[Interface]
PrivateKey = SECRET
Address = 10.8.0.3/24
DNS = 10.8.0.1

[Peer]
PublicKey = SPUB
PresharedKey = PSK
Endpoint = vpn.example.net:51820
AllowedIPs = 0.0.0.0/0, ::0/0
"""

SPLIT = {
    "split_endpoint": "192.0.2.10:51820",
    "split_allowed": "10.8.0.0/24",
    "split_keepalive": "25",
    "install_home": "",
}

IPV6_ON = {"SUBNET6": "fd11:5ee:bad:c0de::/64"}
DUMP = (
    "SERVERPRIV\tSERVERPUB\t51820\toff\n"
    "PUB1\tPSK1\t203.0.113.5:51000\t10.8.0.2/32,fd11:5ee:bad:c0de::a08:2/128\t1700000000\t2048\t10\toff\n"
)
CERT_PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
KEY_PEM = "-----BEGIN EC PRIVATE KEY-----\nMHc\n-----END EC PRIVATE KEY-----\n"


class _R:
    def __init__(self, out="", err="", rc=0):
        self.stdout, self.stderr, self.returncode = out, err, rc


def _healthy(**kw):
    return {
        "interface": "up",
        "port": 51820,
        "peer_count": 1,
        "latest_handshake": 5,
        "peers": [{"pubkey": "P1"}],
        **kw,
    }


def _write_clients(h, wg0="[Interface]\n"):
    with open(os.path.join(h.CONFDIR, "clients.txt"), "w") as f:
        f.write("phone PUB1 1700000000 168296450\nnas PUB2 1700000100 168296451\n\n")
    with open(os.path.join(h.WGDIR, "wg0.conf"), "w") as f:
        f.write(wg0)


# ------------------------------------------------------------- 1. WireGuard, locking, IPv6 & snapshot
def test_helper_wireguard_and_snapshot(tmp_path, capsys):
    with open_helper(tmp_path, "wg") as (h, sub, mp):
        # Name & inline newline validation
        for name, ok in [
            ("phone", True),
            ("12345", False),
            ("server", False),
            ("-x", False),
            ("a" * 16, False),
            ("a/b", False),
            ("phone\n", False),
        ]:
            assert h.valid_name(name) is ok, name
        for bad_args in (["../etc"], []):
            with pytest.raises(SystemExit):
                h.need_name(bad_args)
        assert h._patch_time_ok("03:30") is True and h._patch_time_ok("03:30\n") is False
        assert h.home_configs_dir({"PROFILE_HOME": "/tmp\n"}) == ""

        # Clients parsing, disabled markers & IPv6 derivation
        _write_clients(h, "[Interface]\n#[disabled] ### begin nas ###\n#[disabled] [Peer]\n")
        got = {c["name"]: c for c in h.clients()}
        assert got["phone"]["ip"] == "10.8.0.2" and got["phone"]["enabled"] is True
        assert got["nas"]["ip"] == "10.8.0.3" and got["nas"]["enabled"] is False
        assert h.client_exists("phone") and not h.client_exists("ghost")

        mp.setattr(h, "SERVER", IPV6_ON)
        for ip, want in [
            ("10.8.0.2", "fd11:5ee:bad:c0de::a08:2"),
            ("10.8.0.255", "fd11:5ee:bad:c0de::a08:ff"),
            ("10.8.1.0", "fd11:5ee:bad:c0de::a08:100"),
            ("192.168.23.4", "fd11:5ee:bad:c0de::c0a8:1704"),
        ]:
            dec = int(ipaddress.IPv4Address(ip))
            assert h.client_ipv6(dec) == want
            assert h.client_ipv6(dec) == str(
                ipaddress.IPv6Address(int(ipaddress.IPv6Address("fd11:5ee:bad:c0de::")) + dec)
            )
        got6 = {c["name"]: c for c in h.clients()}
        assert (
            got6["phone"]["ip6"] == "fd11:5ee:bad:c0de::a08:2"
            and got6["nas"]["ip6"] == "fd11:5ee:bad:c0de::a08:3"
        )
        for sv in (
            {},
            {"SUBNET6": ""},
            {},
            {"SUBNET6": "bad"},
        ):
            mp.setattr(h, "SERVER", sv)
            assert h.client_ipv6(int(ipaddress.IPv4Address("10.8.0.2"))) == ""
        assert all(c["ip6"] == "" for c in h.clients())

        # Split rewrite updates identical home copy, leaves modified home copy alone
        home = sub / "home"
        (home / "configs").mkdir(parents=True)
        conf = os.path.join(h.CONFDIR, "nas.conf")
        for p in (conf, home / "configs" / "nas.conf"):
            with open(p, "w") as f:
                f.write(CLIENT_CONF)
        os.chmod(conf, 0o600)
        mp.setattr(h, "settings", lambda: {**SPLIT, "install_home": str(home)})
        h.rewrite_split("nas")
        out = Path(conf).read_text()
        assert "DNS" not in out and "0.0.0.0/0" not in out and "PrivateKey = SECRET" in out
        assert out.endswith(
            "Endpoint = 192.0.2.10:51820\nAllowedIPs = 10.8.0.0/24\nPersistentKeepalive = 25\n"
        )
        assert os.stat(conf).st_mode & 0o777 == 0o600 and (home / "configs" / "nas.conf").read_text() == out

        Path(conf).write_text(CLIENT_CONF)
        (home / "configs" / "nas.conf").write_text("edited by hand\n")
        h.rewrite_split("nas")
        assert (home / "configs" / "nas.conf").read_text() == "edited by hand\n"

        # Settings overrides & validation
        mp.undo()

    with open_helper(tmp_path, "settings_lock") as (h, sub, mp):
        mp.setattr(
            h,
            "SERVER",
            {
                "SUBNET": "10.8.0.0/24",
                "PORT": "51820",
                "HOST": "vpn.example.net",
            },
        )
        mp.setenv("OPSDESK_VPN_SPLIT_ENDPOINT", "192.0.2.10:51820")
        s = h.settings()
        assert s["vpn_subnet"] == "10.8.0.0/24" and s["split_endpoint"] == "192.0.2.10:51820"
        mp.setenv("OPSDESK_VPN_SPLIT_ALLOWED", "10.8.0.0/24; rm -rf /")
        with pytest.raises(SystemExit):
            h.settings()

        # Mutating command set, exclusive lock serialization & symlink refusal
        assert {
            "add",
            "on",
            "off",
            "remove",
            "restart",
            "backup-create",
            "backup-stage",
            "backup-restore",
        } <= h.MUTATING
        assert not {"list", "dump", "conf", "info", "status", "snapshot", "backup-preview"} & h.MUTATING
        assert "snapshot" in h.CMDS
        order = []
        entered_a = threading.Event()

        def worker(tag):
            with h.exclusive_lock():
                order.append(tag + "-in")
                if tag == "a":
                    entered_a.set()
                time.sleep(0.15)
                order.append(tag + "-out")

        ta = threading.Thread(target=worker, args=("a",))
        tb = threading.Thread(target=worker, args=("b",))
        ta.start()
        assert entered_a.wait(5.0)
        tb.start()
        ta.join()
        tb.join()
        assert order == ["a-in", "a-out", "b-in", "b-out"]

        os.unlink(h.LOCK_FILE)
        target = sub / "elsewhere"
        os.symlink(target, h.LOCK_FILE)
        with pytest.raises(OSError), h.exclusive_lock():
            pass
        assert not target.exists()

        # Dump parsing, snapshot (up & down), status & restart verification
        assert h.parse_dump_header("priv\tPUB\t51820\toff\n") == 51820
        assert h.parse_dump_header("") is None and h.parse_dump_header("priv\tPUB\tsoon\toff\n") is None
        assert h.parse_dump_interface(DUMP) == {"listen_port": 51820}
        assert h.parse_dump_interface("") == {"listen_port": None}
        assert h.parse_dump_interface("PRIV\tPUB\t(none)\toff\n") == {"listen_port": None}
        assert h.parse_systemd_time("") is None and h.parse_systemd_time("nonsense") is None
        assert (h.parse_systemd_time("Mon 2026-12-12 09:41:03 UTC") or 0) > 1_700_000_000

        _write_clients(h, "[Interface]\n#[disabled] ### begin nas ###\n")
        calls = []

        def _fake_run(argv, timeout=60):
            calls.append(argv)
            return _R(DUMP)

        mp.setattr(h, "run", _fake_run)
        h.cmd_snapshot([])
        raw = capsys.readouterr().out
        snap = json.loads(raw)
        assert len(calls) == 1 and calls[0][1:] == ["show", "wg0", "dump"]
        assert snap["interface"] == {"name": "wg0", "up": True, "listen_port": 51820, "error": ""}
        assert "SERVERPRIV" not in raw and "PSK1" not in raw

        mp.setattr(h, "run", lambda argv, timeout=60: _R("", "Unable to access interface wg0", 1))
        h.cmd_snapshot([])
        down = json.loads(capsys.readouterr().out)
        assert down["interface"]["up"] is False and down["peers"] == [] and len(down["clients"]) == 2

        mp.setattr(h, "IFACE", "wg7")
        mp.setattr(
            h,
            "run",
            lambda argv, timeout=60: _R(
                "active\n" if "is-active" in argv else "ActiveState=active\nSubState=exited\n"
            ),
        )
        h.cmd_status([])
        st = json.loads(capsys.readouterr().out)
        assert st["unit"] == "wg-quick@wg7" and st["SubState"] == "exited" and st["traffic_rx"] == 0

        mp.setattr(
            h,
            "wireguard_health",
            lambda: _healthy(
                peers=[{"pubkey": "P1", "rx": 100, "tx": 40}, {"pubkey": "P2", "rx": 23, "tx": 2}]
            ),
        )
        mp.setattr(h, "expected_peers", lambda: ["P1", "P2"])
        h.cmd_status([])
        st2 = json.loads(capsys.readouterr().out)
        assert st2["traffic_rx"] == 123 and st2["traffic_tx"] == 42

        mp.setattr(h, "SERVER", {"PORT": "51820"})
        mp.setattr(h, "IFACE", "wg0")
        up = {"interface": "up", "port": 51820, "peers": [{"pubkey": "P1"}, {"pubkey": "P2"}]}
        assert h.restart_problem(up, ["P1", "P2"]) is None and h.restart_problem(up, None) is None
        assert h.restart_problem({**up, "interface": "down"}, ["P1"]) == "the wg0 interface did not come back"
        assert "port is 51821" in h.restart_problem({**up, "port": 51821}, ["P1"])
        assert "only 1 of 2" in h.restart_problem(up, ["P1", "P9"])

        mp.setattr(h, "run", lambda argv, timeout=60: _R())
        mp.setattr(h, "expected_peers", lambda: ["P1"])
        mp.setattr(h, "wireguard_health", lambda: _healthy())
        h.cmd_restart([])
        assert json.loads(capsys.readouterr().out)["verified"] is True

        mp.setattr(h, "RESTART_VERIFY_SECS", 0.05)
        mp.setattr(h.time, "sleep", lambda s: None)
        mp.setattr(h, "expected_peers", lambda: ["P1", "P2"])
        with pytest.raises(SystemExit):
            h.cmd_restart([])
        assert "only 1 of 2 enabled peers came back" in capsys.readouterr().err
        mp.setattr(h, "expected_peers", lambda: [])
        mp.setattr(h, "wireguard_health", lambda: _healthy(interface="down", port=None, peers=[]))
        with pytest.raises(SystemExit):
            h.cmd_restart([])
        assert "interface did not come back" in capsys.readouterr().err


# -------------------------------------------- 2. Certificates, internet egress, ip_forward & atomic firewall
def test_helper_certs_and_firewall_ops(tmp_path, capsys):
    with open_helper(tmp_path, "cert_fw") as (h, sub, mp):
        # Cert renewal: production CA failure, success + non-blocking restart, unchanged no-op, slow restart
        # tolerance
        acme, tls = sub / "acme", sub / "tls"
        fake_lego = sub / "lego"
        fake_lego.write_text("#!/bin/sh\n")
        fake_lego.chmod(0o755)
        mp.setattr(h, "_read_cloudflare_token", lambda zone="", path="": "tok")
        mp.setattr(h, "_read_cert_conf", lambda: {"email": "ops@example.com"})
        mp.setattr(h, "ACME_STATE_DIR", str(acme))
        mp.setattr(h, "CERT_META_FILE", str(sub / "meta.json"))
        mp.setattr(h, "_cert_paths", lambda zone="": (str(tls / "cert.pem"), str(tls / "key.pem")))
        mp.setattr(h, "LEGO", str(fake_lego))

        seen: dict[str, Any] = {}
        mp.setattr(
            h.subprocess, "run", lambda cmd, **kw: (seen.update(cmd=cmd, env=kw["env"]), _R("", "boom", 1))[1]
        )
        with pytest.raises(SystemExit):
            h.cmd_cert_renew([])
        assert seen["cmd"][:2] == [str(fake_lego), "run"] and "--server" not in seen["cmd"]
        assert seen["env"]["CLOUDFLARE_DNS_API_TOKEN"] == "tok"
        assert "staging" not in json.loads((sub / "meta.json").read_text())

        calls = []

        def ok_run(cmd, **kw):
            calls.append(list(cmd))
            if cmd[0] == str(fake_lego):
                d = acme / "certificates"
                d.mkdir(parents=True, exist_ok=True)
                (d / ("_." + h.ZONE + ".crt")).write_text(CERT_PEM)
                (d / ("_." + h.ZONE + ".key")).write_text(KEY_PEM)
            return _R()

        mp.setattr(h.subprocess, "run", ok_run)
        h.cmd_cert_renew([])
        out = json.loads(capsys.readouterr().out)
        assert out["ok"] and out["changed"] and (tls / "cert.pem").read_text() == CERT_PEM
        assert [c for c in calls if "opsdesk-vpn.service" in c] == [
            [h.SYSTEMCTL, "restart", "--no-block", "opsdesk-vpn.service"]
        ]

        calls.clear()
        h.cmd_cert_renew([])
        out2 = json.loads(capsys.readouterr().out)
        assert out2["ok"] and not out2["changed"] and not [c for c in calls if "opsdesk-vpn.service" in c]
        assert "unchanged" in json.loads((sub / "meta.json").read_text())["detail"]

        (tls / "cert.pem").write_text("old")

        def slow_restart(cmd, **kw):
            if "opsdesk-vpn.service" in cmd:
                raise h.subprocess.TimeoutExpired(cmd, 15)
            return ok_run(cmd, **kw)

        mp.setattr(h.subprocess, "run", slow_restart)
        h.cmd_cert_renew([])
        assert (
            json.loads(capsys.readouterr().out)["ok"]
            and json.loads((sub / "meta.json").read_text())["ok"] is True
        )

        # effective_last_renew & openssl epoch
        failed = {"ok": False, "detail": "unrecognized DNS provider", "at": 1000, "at_iso": "then"}
        shown = h.effective_last_renew(failed, 2000)
        assert shown["ok"] and shown["at"] == 2000 and "then" in shown["detail"]
        assert (
            h.effective_last_renew(failed, 500) is failed and h.effective_last_renew(failed, None) is failed
        )
        assert (
            h._openssl_epoch("Mar 12 20:40:00 2027 GMT") == 1804884000 and h._openssl_epoch("garbage") is None
        )

        # Internet egress plan, ip_forward toggle & atomic iptables-restore swap
        mp.setattr(h, "SERVER", {"SUBNET": "10.221.85.0/24"})
        mp.setattr(h, "IFACE", "wg0")
        plan = h.rule_plan({"lan_access": False, "client_to_client": False}, "eth0", False)
        assert ["-A", "OPSDESK-NAT", "-s", "10.221.85.0/24", "-o", "eth0", "-j", "MASQUERADE"] in plan["nat"]
        assert [
            "-A",
            "OPSDESK-FWD",
            "-s",
            "10.221.85.0/24",
            "-i",
            "wg0",
            "-o",
            "eth0",
            "-j",
            "ACCEPT",
        ] in plan["filter"]
        assert any(r[:7] == ["-A", "OPSDESK-FWD", "-i", "eth0", "-o", "wg0", "-d"] for r in plan["filter"])

        # A LAN subnet that overlaps the VPN network is refused, with the page's own warning.
        mp.setattr(h, "NET_STATE_FILE", str(sub / "network.json"))
        with pytest.raises(h.DieExit) as clash:
            h.cmd_net_apply(["lan=on", "lan_subnet=10.221.85.0/24"])
        assert clash.value.msg == (
            "This overlaps the VPN network 10.221.85.0/24; devices could not tell them apart."
        )
        assert not (sub / "network.json").exists()

        ipf = sub / "ip_forward"
        ipf.write_text("0\n")
        assert h.ip_forward_on(str(ipf)) is False and h.ensure_ip_forward(str(ipf)) is True
        assert h.ip_forward_on(str(ipf)) is True and h.ensure_ip_forward(str(ipf)) is False
        assert (
            h.ip_forward_on(str(sub / "missing")) is None
            and h.ensure_ip_forward(str(sub / "missing")) is False
        )

        ipt = sub / "iptables"
        ipt.write_text("")
        (sub / "iptables-restore").write_text("")
        mp.setattr(h, "IPTABLES", str(ipt))
        sent = []

        def _ipt_run(argv, **kw):
            sent.append((argv, kw.get("input")))
            return subprocess.CompletedProcess(argv, 0, "", "")

        mp.setattr(subprocess, "run", _ipt_run)
        rules = [["-A", "OPSDESK-FWD", "-s", "10.8.0.0/24", "-i", "wg0", "-o", "eth0", "-j", "ACCEPT"]]
        assert h._ipt_replace_chain("filter", "OPSDESK-FWD", rules) is True
        argv, text = sent[-1]
        assert argv[1:] == ["--noflush", "--wait"]
        want_ipt = (
            "*filter\n:OPSDESK-FWD - [0:0]\n-A OPSDESK-FWD -s 10.8.0.0/24 -i wg0 -o eth0 -j ACCEPT\nCOMMIT\n"
        )
        assert text == want_ipt
        assert (
            h._ipt_replace_chain("filter", "X", [["-A", "X", "-m", "comment", "--comment", "a b"]]) is False
        )


# --------------------------------------------------- 3. Helper adapters & HelperClient background read cache
def test_helper_adapters_and_read_cache(tmp_path, monkeypatch, caplog):
    import opsdesk

    class _Fake:
        class HelperFailed(Exception):
            pass

        def __init__(self, exc):
            self.exc = exc

        def call(self, args, stdin):
            raise self.exc

    fake_unexpected = _Fake(ValueError("secret-detail"))
    with monkeypatch.context() as mp:
        mp.setitem(sys.modules, "opsdesk.helper", fake_unexpected)
        mp.setattr(opsdesk, "helper", fake_unexpected, raising=False)
        caplog.set_level(logging.ERROR, logger="opsdesk.adapters.helper")
        with pytest.raises(HelperError) as ei:
            InProcessHelper()("net-status", "--private-arg")
        assert str(ei.value) == "helper failed while running net-status (see the journal)"
        assert "secret-detail" not in str(ei.value) and "--private-arg" not in str(ei.value)
        rec = next(r for r in caplog.records if "raised unexpectedly" in r.getMessage())
        assert rec.exc_info[0] is ValueError and "--private-arg" not in rec.getMessage()

        fake_unexpected.exc = fake_unexpected.HelperFailed("client name already exists")
        with pytest.raises(HelperError, match="client name already exists"):
            InProcessHelper()("add", "x")

    script = tmp_path / "h.py"
    script.write_text("import sys\nsys.stderr.write('line1\\nthe real reason\\n')\nsys.exit(3)\n")
    caplog.set_level(logging.ERROR, logger="opsdesk.adapters.helper")
    with pytest.raises(HelperError, match="the real reason"):
        FakeSandboxHelper(str(script))("status")
    rec = next(r for r in caplog.records if "exited 3" in r.getMessage())
    assert "line1" in rec.getMessage() and "helper status" in rec.getMessage()

    calls = []
    refreshed = threading.Event()

    def fake_fn(*args, binary=False, timeout=0, input=None):
        calls.append(args)
        if len(calls) > 1:
            refreshed.set()
        return '{"n": %d}' % len(calls)

    c = hc.HelperClient(fake_fn)
    assert c.json("zone-status") == {"n": 1} and c.json("zone-status") == {"n": 1} and len(calls) == 1
    assert c.json("status") == {"n": 2} and c.json("status") == {"n": 3}
    c._reads["zone-status"] = (c._reads["zone-status"][0] - hc.READ_TTL - 1, c._reads["zone-status"][1])
    assert c.json("zone-status") == {"n": 1} and refreshed.wait(2)
    c.invalidate()
    assert "zone-status" not in c._reads


def test_dns_self_check_is_local_and_fast(helper_mod, monkeypatch):
    """The status check asks our dnsmasq a dotless name (answered locally, never forwarded) with a
    short timeout: a slow upstream cannot hold up a page, and a dead service fails in about 1 s."""
    import socket

    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    seen = []

    def serve():
        data, addr = srv.recvfrom(512)
        seen.append(data)
        srv.sendto(data[:2] + b"\x81\x83" + data[4:6] + b"\x00" * 6 + data[12:], addr)  # NXDOMAIN

    threading.Thread(target=serve, daemon=True).start()
    monkeypatch.setattr(helper_mod, "DNS_PORT", srv.getsockname()[1])
    res = helper_mod.dns_self_check("127.0.0.1")
    srv.close()
    assert res["reachable"] and res["detail"].startswith("answered via UDP in ")
    assert b"opsdesk-dns-check" in seen[0] and b"example" not in seen[0]

    dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dead.bind(("127.0.0.1", 0))  # bound but never answers
    monkeypatch.setattr(helper_mod, "DNS_PORT", dead.getsockname()[1])
    t0 = time.monotonic()
    assert not helper_mod.dns_self_check("127.0.0.1")["reachable"]
    assert time.monotonic() - t0 < 2.5
    dead.close()


# ---- carried over from main's tests/test_helper.py: coverage the consolidation had dropped


def test_helper_patching_never_runs_apt_in_the_container(tmp_path, capsys):
    """The image has no apt: refresh is a no-op and every other patch command says why, never ENOENT."""
    with open_helper(tmp_path, "patch_container") as (h, _sub, mp):
        mp.setattr(h, "PATCH_IN_CONTAINER", True)

        def no_apt(cmd, **_kw):
            if "apt" in os.path.basename(cmd[0]) or cmd[0] == h.APT_MARK:
                raise AssertionError("apt must not run in the container: %r" % (cmd,))
            return _R("", "", 1)

        mp.setattr(h, "run", no_apt)
        mp.setattr(h.subprocess, "run", no_apt)
        mp.setattr(h, "stdin_read", lambda _n: b"{}")
        h.cmd_patch_refresh([])
        assert json.loads(capsys.readouterr().out) == {"ok": True}
        h.cmd_patch_status([])
        status = json.loads(capsys.readouterr().out)
        assert status["supported"] is False and status["holds"] == []
        calls: tuple[tuple[Any, list[str]], ...] = (
            (h.cmd_patch_dryrun, ["all"]),
            (h.cmd_patch_policy_apply, []),
            (h.cmd_patch_adopt, []),
        )
        for cmd, args in calls:
            with pytest.raises(SystemExit):
                cmd(args)
        assert "cannot update the server underneath" in capsys.readouterr().err
