"""Join and enrol: a machine that is not on the VPN yet, with the generic bin/opsdesk-join."""

import subprocess
from pathlib import Path
from typing import Any

from opsdesk.services import onboarding as ob

ROOT = Path(__file__).resolve().parent.parent
KEY_B64 = "AAAAC3NzaC1lZDI1NTE5AAAAIGpqampqampqampqampqampqampqampqampqampqampq"


def test_sealed_command_carries_script_and_profile(tmp_path):
    conf = "[Interface]\nPrivateKey = %s\nAddress = 10.6.0.7/24\n[Peer]\nEndpoint = 192.168.1.2:51820\n" % (
        "k" * 44
    )
    conf = ob.with_endpoint(conf, "vpn.example.com:4500")
    line = ob.sealed_command(conf, "https://10.6.0.1:8090", "c" * 32, "sha256//" + "p" * 44)
    assert "\n" not in line and len(line) < 4095  # a terminal cuts longer lines
    text = subprocess.run(["sh", "-c", line.removesuffix("| sh")], capture_output=True, text=True).stdout
    assert subprocess.run(["sh", "-n"], input=text, text=True).returncode == 0
    head = text.split("SERVER=", 1)[0] + 'printf "%s|%s|" "$1" "$2"; printf %s "$PROFILE" | base64 -d\n'
    out = subprocess.run(["sh"], input=head, capture_output=True, text=True).stdout
    assert out == "https://10.6.0.1:8090|%s|%s" % ("c" * 32, conf)
    assert "Endpoint = vpn.example.com:4500" in conf


def test_a_join_code_is_claimed_once_and_unused_sealed_ones_are_found(tmp_path):
    now = [1000.0]
    st = ob.OnboardStore(str(tmp_path / "o.json"), clock=lambda: now[0])
    code = st.new_join("worker", "sealed")["code"]
    assert st.claim_join(code)[0] and st.claim_join(code)[0] is None
    st.update(code, state="waiting", address="10.6.0.7")
    assert not st.unused_sealed()
    now[0] += ob.TTL + 1
    assert [r["client"] for r in st.unused_sealed()] == ["worker"]

    # The device was removed and another added under its name: that one is left alone.
    from types import SimpleNamespace

    from opsdesk.core import patching as core_patching

    removed: list = []
    there = {"name": "worker", "pubkey": "new", "created": 2000, "ip": "10.6.0.7"}
    container: Any = SimpleNamespace(
        config=SimpleNamespace(path=lambda name: str(tmp_path / name), auth="password"),
        clock=SimpleNamespace(time=lambda: now[0]),
        status=SimpleNamespace(snapshot=lambda: {"clients": [there], "peers": []}, drop=lambda: None),
        helper_client=SimpleNamespace(invalidate=lambda: None),
        helper=lambda *a: removed.append(a),
        actionlog=SimpleNamespace(record=lambda *a, **k: None),
    )
    ctx = core_patching.OpContext(container)
    joins = core_patching.onboard_store(container)

    def sealed(pubkey):
        code = joins.new_join("worker", "sealed")["code"]
        joins.update(code, state="waiting", address="10.6.0.7", pubkey=pubkey)
        now[0] += ob.TTL + 1
        core_patching.drop_unused_joins(ctx)
        return joins.get(code)["state"]

    assert sealed("old") == "error" and not removed
    assert sealed("new") == "error" and removed == [("remove", "worker")]
