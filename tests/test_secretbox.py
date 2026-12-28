"""Credentials are encrypted at rest, older plain ones are sealed by the collector, and still work."""

import json
from pathlib import Path

import pytest
from conftest import open_app, open_helper

from opsdesk import secretbox
from opsdesk.core import sealing


def test_seal_unseal_and_failures(tmp_path):
    state = str(tmp_path)
    sealed = secretbox.seal("hunter2 ✓", "a.b", state)
    assert sealed.startswith(secretbox.PREFIX) and "hunter2" not in sealed
    assert secretbox.unseal(sealed, "a.b", state) == "hunter2 ✓"
    assert secretbox.seal(sealed, "a.b", state) == sealed and secretbox.seal("", "a.b", state) == ""
    assert secretbox.unseal("plain", "a.b", state) == "plain"
    key = tmp_path / "master.key"
    assert key.stat().st_mode & 0o777 == 0o600 and len(key.read_bytes()) == 32
    with pytest.raises(secretbox.SecretError):
        secretbox.unseal(sealed, "other.field", state)  # not movable between fields
    key.unlink()
    with pytest.raises(secretbox.SecretError):
        secretbox.unseal(sealed, "a.b", state)
    assert not key.exists()  # reading never makes a new key
    assert secretbox.unseal_or_blank(sealed, "a.b", state) == ""


def test_collector_seals_old_plain_credentials(tmp_path):
    with open_app(tmp_path, "seal") as (am, *_):
        c = am.container
        state = Path(c.config.state)
        c.updates.save_settings({**c.updates.load_settings(), "token": "upd-tok"})
        admin = json.loads((state / "admin.json").read_text())
        admin["totp"] = {"secret": "JBSWY3DPEHPK3PXP", "last_step": 0, "recovery": []}
        (state / "admin.json").write_text(json.dumps(admin))

        sealing.seal_all(c)
        assert sealing.seal_all(c) == []
        on_disk = "".join(p.read_text(errors="replace") for p in state.glob("*") if p.is_file())
        for plain in ("upd-tok", "JBSWY3DPEHPK3PXP"):
            assert plain not in on_disk, plain

        assert c.updates.load_settings()["token"] == "upd-tok"
        assert c.accounts.load()["totp"]["secret"] == "JBSWY3DPEHPK3PXP"


def test_helper_seals_its_tokens_and_backups_stay_portable(tmp_path):
    with open_helper(tmp_path, "h") as (h, sub, mp):
        cf = sub / "cloudflare.token"
        cf.write_text("# note\nCLOUDFLARE_DNS_API_TOKEN=cf-plain-token-0123456789\n")
        cf.chmod(0o600)
        mp.setattr(h, "CLOUDFLARE_TOKEN_FILE", str(cf))
        assert json.loads(h.call(["secrets-seal"]))["sealed"] == ["cloudflare.token"]
        assert json.loads(h.call(["secrets-seal"]))["sealed"] == []
        assert "plain" not in cf.read_text()
        assert h._read_cloudflare_token() == "cf-plain-token-0123456789"

        sealed = secretbox.seal("TOTPSECRET", "admin.totp", h.STATE_DIR)
        data = json.dumps({"user": "a", "totp": {"secret": sealed}}).encode()
        assert json.loads(h._portable_admin(data))["totp"]["secret"] == "TOTPSECRET"
        (Path(h.STATE_DIR) / "master.key").unlink()
        assert "totp" not in json.loads(h._portable_admin(data))
