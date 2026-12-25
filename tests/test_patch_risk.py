"""Patching risk badges, restarts and reboot debt (no CVE feeds)."""

import hashlib
import io
import json
import os
import tarfile
import time
import urllib.request
from pathlib import Path

import pytest

from opsdesk.services.pythons import Pythons, parse_sums

FIX = Path(__file__).parent / "fixtures"
NOW = int(time.time())


def _fx(name):
    return (FIX / name).read_bytes()


# ---------------------------------------------------------------- restarts, risks, debt


def _stub(tmp_path, name, body):
    p = tmp_path / name
    p.write_text("#!/bin/sh\n" + body)
    p.chmod(0o755)
    return str(p)


def test_helper_dryrun_waits_for_apt_lock(helper_mod, tmp_path, monkeypatch, capsys):
    sim = "Inst openssl [3.5.1-1] (3.5.2-1 Debian-Security:stable-security [amd64])\n"
    flag = tmp_path / "apt-lock-once"
    apt = _stub(
        tmp_path,
        "apt-get",
        f"""case "$1" in
 update)
  if [ ! -f "{flag}" ]; then touch "{flag}"
    echo "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 3997787 (apt-get)" >&2
    echo "E: Unable to lock directory /var/lib/apt/lists/" >&2
    exit 100
  fi
  exit 0;;
 -s) cat <<'EOF'
{sim}EOF
;;
esac
""",
    )
    cache = _stub(tmp_path, "apt-cache", "cat <<'EOF'\n" + _fx("apt-cache-show.txt").decode() + "EOF\n")
    monkeypatch.setattr(helper_mod, "APT_GET", apt)
    monkeypatch.setattr(helper_mod, "APT_CACHE", cache)
    monkeypatch.setattr(helper_mod, "NEEDRESTART", str(tmp_path / "missing"))
    monkeypatch.setattr(helper_mod, "REBOOT_REQUIRED", str(tmp_path / "rr"))
    monkeypatch.setattr(helper_mod, "REBOOT_REQUIRED_PKGS", str(tmp_path / "rr.pkgs"))
    monkeypatch.setattr(helper_mod, "APT_MARK", _stub(tmp_path, "apt-mark", "exit 0\n"))
    (tmp_path / "os-release").write_text("ID=debian\n")
    monkeypatch.setattr(helper_mod, "OS_RELEASE", str(tmp_path / "os-release"))
    monkeypatch.setattr(helper_mod.time, "sleep", lambda _s: None)
    out = json.loads(helper_mod.call(["patch-dryrun", "all"], stdin=b"{}"))
    assert [p["name"] for p in out["packages"]] == ["openssl"]

    # The latest Python goes beside the system's own: checked before use, never over someone else's file.
    def build(version):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            info = tarfile.TarInfo("python/bin/python3.15")
            body = b"#!/bin/sh\necho %s\n" % version.encode()
            info.size, info.mode = len(body), 0o755
            tar.addfile(info, io.BytesIO(body))
        data = buf.getvalue()
        name = "cpython-%s+20261215-%s-unknown-linux-gnu-install_only_stripped.tar.gz"
        sums = "%s  %s\n" % (hashlib.sha256(data).hexdigest(), name % (version, "x86_64"))
        return data, parse_sums(sums + "0" * 64 + "  " + name % ("3.16.0a3", "x86_64"))

    links = tmp_path / "links"
    links.mkdir()
    monkeypatch.setattr(helper_mod, "PYTHON_DIR", str(tmp_path / "py"))
    monkeypatch.setattr(helper_mod, "PYTHON_LINKS", str(links))
    monkeypatch.setattr(helper_mod, "PATCH_LOCK_FILE", str(tmp_path / "patch.lock"))
    monkeypatch.setattr(helper_mod.os, "uname", lambda: os.uname_result(("Linux", "h", "7", "1", "x86_64")))
    monkeypatch.setattr(
        helper_mod, "_python_versions", lambda: {"system": "3.13.5", "latest": "", "supported": True}
    )
    for version in ("3.15.2", "3.15.3"):
        data, release = build(version)
        monkeypatch.setattr(urllib.request, "urlopen", lambda *a, _d=data, **k: io.BytesIO(_d))
        helper_mod.call(["python-latest"], stdin=json.dumps(release).encode())
        assert (tmp_path / "py/3.15/OPSDESK_VERSION").read_text().strip() == version
    assert os.readlink(links / "python3.15") == str(tmp_path / "py/3.15/bin/python3.15")
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: io.BytesIO(b"tampered"))
    with pytest.raises(helper_mod.HelperFailed):
        helper_mod.call(["python-latest"], stdin=json.dumps(release).encode())
    assert [p.name for p in (tmp_path / "py").iterdir()] == ["3.15"]  # the good one stays, nothing left over
    (links / "python3.15").unlink()
    (links / "python3.15").write_text("mine")
    with pytest.raises(helper_mod.HelperFailed):
        helper_mod.call(["python-latest"], stdin=json.dumps(release).encode())
    assert (links / "python3.15").read_text() == "mine"

    # One server per pass; a failed one waits its turn, and nobody is asked when no server can take it.
    asked: list[int] = []
    have = {"a": "3.15.3", "b": "3.15.2", "c": "", "d": None}

    def look_up():
        asked.append(1)
        return release

    keeper = Pythons(str(tmp_path), fetch=look_up)
    hosts = [{"id": k} for k in have]

    def install(host, rel):
        if host["id"] == "b":
            raise ValueError("no space")
        have[host["id"]] = rel["version"]

    def step(now):
        return keeper.keep_current(hosts, lambda h: have[h["id"]], install, now)

    assert keeper.keep_current(hosts, lambda h: None, install, NOW) is None and not asked
    assert step(NOW) == ({"id": "b"}, "3.15.3", "no space")
    assert step(NOW + 300) == ({"id": "c"}, "3.15.3", "")
    assert step(NOW + 600) is None and len(asked) == 1


# ---------------------------------------------------------------- the pages
def _post(client, url, **data):
    return client.post(url, data={"csrf": client.csrf, **data}, headers={"Accept": "application/json"})
