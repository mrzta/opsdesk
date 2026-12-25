"""The helper adds, turns off and removes VPN clients itself, and undoes everything on a failure."""

import json
from pathlib import Path

import pytest
from conftest import open_helper

KEY = "A" * 42 + "%d="
OLD = (
    "[Interface]\nPrivateKey = x\nAddress = 10.8.0.1/24\nListenPort = 51820\n"
    "### begin phone ###\n[Peer]\nPublicKey = P\nPresharedKey = S\n"
    "AllowedIPs = 10.8.0.2/32\n### end phone ###\n"
)
SETTINGS = {
    "SUBNET": "10.8.0.0/24",
    "PORT": "51820",
    "HOST": "vpn.example.net",
    "DNS1": "10.8.0.1",
    "MTU": "1420",
}


def test_client_life_cycle_and_rollback(tmp_path):
    with open_helper(tmp_path, "wgc") as (h, sub, mp):
        wg, conf = Path(h.WGDIR), Path(h.CONFDIR)
        home = sub / "home"
        (home / "configs").mkdir(parents=True)
        (wg / "keys").mkdir()
        (wg / "keys" / "server_pub").write_text(KEY % 9 + "\n")
        (wg / "wg0.conf").write_text(OLD)
        (conf / "clients.txt").write_text("phone P 1 %d\n" % (0x0A080002))
        (conf / "phone.conf").write_text("[Interface]\n")
        mp.setattr(h, "SERVER", {**SETTINGS, "PROFILE_HOME": str(home)})
        n = iter(range(1, 9))
        mp.setattr(h, "_wg_key", lambda *a, stdin="": KEY % next(n))
        synced = []
        mp.setattr(h, "_sync_wireguard", lambda: synced.append((wg / "wg0.conf").read_text()))

        assert json.loads(h.call(["add", "nas", "full"])) == {"ok": True}
        profile = (conf / "nas.conf").read_text()
        assert "Address = 10.8.0.3/24\nDNS = 10.8.0.1\n" in profile and "MTU" not in profile
        assert "Endpoint = vpn.example.net:51820\nAllowedIPs = 0.0.0.0/0, ::0/0\n" in profile
        assert (home / "configs" / "nas.conf").read_text() == profile
        assert (conf / "nas.conf").stat().st_mode & 0o777 == 0o600
        assert (wg / "keys" / "nas_priv").stat().st_mode & 0o777 == 0o600
        assert "### begin nas ###" in synced[-1]

        h.call(["off", "nas"])
        text = (wg / "wg0.conf").read_text()
        assert (
            "#[disabled] ### begin nas ###\n#[disabled] [Peer]\n" in text and "\n### begin phone ###" in text
        )
        assert {c["name"]: c["enabled"] for c in h.clients()} == {"phone": True, "nas": False}
        h.call(["on", "nas"])
        assert "#[disabled]" not in (wg / "wg0.conf").read_text()

        # WireGuard refuses: every file is back as it was, new ones are gone
        def refuse():
            raise RuntimeError("refused")

        before = {p: p.read_bytes() for p in sub.rglob("*") if p.is_file()}
        mp.setattr(h, "_sync_wireguard", refuse)
        for cmd in (["add", "tv", "full"], ["add", "tv", "split"], ["off", "nas"], ["remove", "nas"]):
            with pytest.raises(h.HelperFailed):
                h.call(cmd)
            assert {p: p.read_bytes() for p in sub.rglob("*") if p.is_file()} == before, cmd

        # The device's own key: tried on a spare address, confirmed only from there, else gone in time
        mp.setattr(
            h, "_sync_wireguard", lambda: synced.append(h._with_new_keys((wg / "wg0.conf").read_text()))
        )
        old, new, late = KEY % 3, "B" * 42 + "A=", "C" * 42 + "A="
        for bad in (["nas", "P"], ["nas", KEY % 9], ["tv", new]):
            with pytest.raises(h.HelperFailed):
                h.call(["client-key-prepare", *bad])
        got = json.loads(h.call(["client-key-prepare", "nas", new]))
        assert (
            got["addresses"] == ["10.8.0.4/32"] and got["final"] == ["10.8.0.3/24"] and got["preshared_key"]
        )
        assert got["allowed"] == ["0.0.0.0/0", "::/0"] and "private" not in json.dumps(got).lower()
        assert old in synced[-1] and new in synced[-1] and new not in (wg / "wg0.conf").read_text()
        with pytest.raises(h.HelperFailed):  # another device cannot take it, nor the old tunnel confirm it
            h.call(["client-key-prepare", "phone", new])
        for bad in (["nas", new, "10.8.0.3"], ["nas", late, "10.8.0.4"], ["phone", new, "10.8.0.4"]):
            with pytest.raises(h.HelperFailed):
                h.call(["client-key-confirm", *bad])
        for _ in range(2):  # the second time the first answer was lost
            assert json.loads(h.call(["client-key-confirm", "nas", new, "10.8.0.4"]))["old"] == old
        assert old not in synced[-1] and "AllowedIPs = 10.8.0.3/32, 10.8.0.4/32" in synced[-1]
        assert {c["name"]: c["pubkey"] for c in h.clients()}["nas"] == new
        assert (
            "PrivateKey" not in (conf / "nas.conf").read_text() + (home / "configs" / "nas.conf").read_text()
        )
        assert not (wg / "keys" / "nas_priv").exists()
        with pytest.raises(h.HelperFailed):  # now it is the key of nas
            h.call(["client-key-prepare", "phone", new])
        h.call(["client-key-prepare", "nas", late])
        now = h.time.time()
        with pytest.MonkeyPatch.context() as later:
            later.setattr(h.time, "time", lambda: now + 601)
            h._end_new_keys()
            assert late not in synced[-1] and new in synced[-1]
            with pytest.raises(h.HelperFailed):
                h.call(["client-key-confirm", "nas", late, "10.8.0.4"])
        (wg / "opsdesk-new-keys.json").unlink()

        mp.setattr(h, "_sync_wireguard", lambda: None)
        h.call(["remove", "nas"])
        assert (wg / "wg0.conf").read_text() == OLD and [c["name"] for c in h.clients()] == ["phone"]
        assert not [p for p in sub.rglob("nas*")]
