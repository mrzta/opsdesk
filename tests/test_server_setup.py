"""This machine as a WireGuard server: created once and changed from the interface."""

import base64
import importlib.machinery
import json
import re
import sys
import types
from pathlib import Path

import pytest
from conftest import open_helper

KEY = "A" * 42 + "%d="


def _machine(h, mp, start=lambda: None):
    n = iter(range(1, 10))
    lan = [("eth0", h.ipaddress.ip_network("192.168.1.0/24"))]
    for name, value in {
        "_wg_key": lambda *a, stdin="": KEY % next(n),
        "_lan_networks": lambda: lan,
        "lan_ip": lambda dev: "192.168.1.10",
        "_start_wireguard": start,
        "_sync_wireguard": lambda: None,
        "_open_ufw": lambda port: False,
        "wg_dump_text": lambda: None,
    }.items():
        mp.setattr(h, name, value)


def test_changing_settings_updates_every_profile(tmp_path):
    with open_helper(tmp_path, "save") as (h, sub, mp):
        _machine(h, mp)
        h.call(["server-init", "host=old.example", "lan=eth0", "subnet=10.9.0.0/24"])
        h.call(["add", "phone", "full"])
        h.call(["add", "nas", "split"])
        out = json.loads(h.call(["server-save", "host=new.example", "port=51999", "mtu=1380", "keepalive="]))
        assert out["profiles_changed"] == ["nas", "phone"]
        phone = (Path(h.CONFDIR) / "phone.conf").read_text()
        assert "Endpoint = new.example:51999\n" in phone and "MTU = 1380\n" in phone
        assert "PersistentKeepalive" not in phone
        assert re.search(r"\[Interface\][^\[]*MTU = 1380\n\n?\[Peer\]", phone)
        nas = (Path(h.CONFDIR) / "nas.conf").read_text()
        assert "Endpoint = 192.168.1.10:51999\n" in nas  # its own address on the LAN stays
        server = (Path(h.WGDIR) / "wg0.conf").read_text()
        assert "ListenPort = 51999\n" in server and "MTU = 1380\n" in server
        assert server.index("### begin phone") > server.index("ListenPort")

        def files():  # server.conf.bak is the safety copy: it may be newer
            return {p: p.read_bytes() for p in sub.rglob("*") if p.is_file() and p.suffix != ".bak"}

        before = files()
        for bad in ("port=70000", "mtu=100", "keepalive=x", "allowed=nope", "host=a;b"):
            with pytest.raises(h.HelperFailed):
                h.call(["server-save", bad])

        def refuse():
            raise RuntimeError("refused")

        mp.setattr(h, "_sync_wireguard", refuse)
        with pytest.raises(h.HelperFailed):
            h.call(["server-save", "port=52000"])
        assert files() == before
        assert h.SERVER["PORT"] == "51999" and h.load_server()["PORT"] == "51999"

        # The code for a new server's first device (docker/first-device); the Go side reads the same file
        root = Path(__file__).parents[1]
        loader = importlib.machinery.SourceFileLoader("first_device", str(root / "docker/first-device"))
        first = types.ModuleType("first_device")
        mp.setattr(sys, "dont_write_bytecode", True)
        loader.exec_module(first)
        text = (
            "[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/24\nDNS = 10.9.0.1\n\n[Peer]\nPublicKey = %s\n"
            "PresharedKey = %s\nEndpoint = 203.0.113.9:51820\nAllowedIPs = 10.9.0.0/24, 192.168.1.0/24\n"
        ) % tuple(base64.b64encode(bytes([n]) * 32).decode() for n in (1, 2, 3))
        mp.setattr(first, "helper", lambda *a: text)
        want = (root / "desktop/internal/vpn/wire/testdata/code.txt").read_text()
        assert first.pack(first.profile(), b"certificate", "https://10.9.0.1:8090") + "\n" == want
