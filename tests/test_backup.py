"""Backup files: made, checked, restored, and put back when a restore fails."""

import base64
import io
import json
import os
import secrets
from pathlib import Path

import pytest
from conftest import open_helper


def _fake_key():
    return base64.b64encode(secrets.token_bytes(32)).decode()


def _init_bk(h, sub, mp):
    wg, home, state = (sub / d for d in ("wireguard", "home/pi", "state"))
    (home / "configs").mkdir(parents=True, exist_ok=True)
    state.mkdir(exist_ok=True)
    sv = sub / "server.conf"
    sv.write_text(
        "INTERFACE=wg0\nPORT=51820\nSUBNET=10.8.0.0/24\nHOST=vpn.example.net\n"
        "DNS1=9.9.9.9\nLAN_INTERFACE=eth0\nPROFILE_HOME=%s\n" % home
    )
    (wg / "wg0.conf").write_text("[Interface]\nPrivateKey = %s\nListenPort = 51820\n" % _fake_key())
    (wg / "wg0.conf").chmod(0o600)
    clients = ""
    for i, name in enumerate(("phone", "nas")):
        conf = "[Interface]\nPrivateKey = %s\nAddress = 10.8.0.%d/24\n" % (_fake_key(), i + 2)
        for d in (wg / "configs", home / "configs"):
            (d / (name + ".conf")).write_text(conf)
            (d / (name + ".conf")).chmod(0o600)
        clients += "%s %s 1700000000 %d\n" % (name, _fake_key(), 168296450 + i)
    (wg / "configs" / "clients.txt").write_text(clients)
    (state / "network.json").write_text('{"lan_access": false}\n')
    (state / "admin.json").write_text('{"user": "admin", "hash": "x"}')
    (sub / "defaults").write_text("OPSDESK_VPN_PORT=8090\n")
    for p, mode in (
        (state / "network.json", 0o644),
        (state / "admin.json", 0o600),
        (sub / "defaults", 0o644),
    ):
        p.chmod(mode)
    for k, v in {
        "SERVER_CONF": str(sv),
        "STATE_DIR": str(state),
        "NET_STATE_FILE": str(state / "network.json"),
        "BACKUP_DIR": str(state / "backups"),
        "ACTION_LOG": str(sub / "actions.log"),
        "ROOT_OWNER": (os.getuid(), os.getgid()),
        "LINK_KEYS": str(sub / "links"),
    }.items():
        mp.setattr(h, k, v)
    mp.setattr(h.online, "SAVED", str(sub / "online"))
    h.reload_server()
    h.restart_ok = True
    h.restarts = 0

    def restart_checked():
        h.restarts += 1
        problem = None if h.restart_ok else "restart finished but WireGuard is not verified: port"
        return {"port": 51820, "peer_count": 2}, ["k1", "k2"], problem

    mp.setattr(h, "restart_checked", restart_checked)
    mp.setattr(h, "reapply_firewall", lambda: None)
    h.home = home / "configs"
    h.root = sub
    return h


def _make_backup(h):
    return h.build_archive(h.collect_current(h.home_configs_dir(h.SERVER)), "vpnbox", "1.3.0")


def _stage(bk, data, mp, capsysbinary):
    mp.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(data)))
    bk.cmd_backup_stage([])
    return json.loads(capsysbinary.readouterr().out.decode())


def _snapshot_tree(root):
    out = {}
    for dirpath, _, files in os.walk(root):
        if "backups" in dirpath:
            continue
        for fn in files:
            p = os.path.join(dirpath, fn)
            st = os.lstat(p)
            out[os.path.relpath(p, root)] = (Path(p).read_bytes(), st.st_mode & 0o777)
    out.pop("actions.log", None)
    return out


def test_backup_stage_restore_and_rollback(tmp_path, capsysbinary):
    # Stage preview, full restore, modes, pre-restore backup, rotation, auto-restore, discard
    with open_helper(tmp_path, "bk_rest") as (h, sub, mp):
        bk = _init_bk(h, sub, mp)
        link = bk.root / "links" / "1.key"
        lists = (bk.root / "state" / "online.json", bk.root / "online" / "sites.json")
        off = json.dumps({"enabled": False, "sites": []}, indent=1)
        for path, text in ((link, _fake_key() + "\n"), (lists[0], off), (lists[1], off)):
            path.parent.mkdir(exist_ok=True)
            path.write_text(text)
            path.chmod(0o600)
        before = _snapshot_tree(bk.root)
        data = _make_backup(bk)
        link.unlink()  # a lost exit node key comes back; public access is never switched on
        for path in lists:
            path.write_text(off.replace("false", "true"))

        (bk.root / "wireguard" / "configs" / "tv.conf").write_text(
            "[Interface]\nPrivateKey = %s\n" % _fake_key()
        )
        (bk.home / "tv.conf").write_text("new client")
        with open(bk.root / "wireguard" / "configs" / "clients.txt", "a") as f:
            f.write("tv %s 1700000200 168296452\n" % _fake_key())
        sv = bk.root / "server.conf"
        sv.write_text(sv.read_text().replace("DNS1=9.9.9.9", "DNS1=1.1.1.1"))
        (bk.root / "wireguard" / "wg0.conf").chmod(0o644)
        (bk.root / "state" / "network.json").write_text('{"lan_access": true}\n')

        pv = _stage(bk, data, mp, capsysbinary)
        assert bk.BACKUP_ID_RE.match(pv["id"]) and pv["id"].startswith("upload-")
        assert (
            pv["clients_now"] == 3 and pv["clients_removed"] == ["tv"] and "PrivateKey" not in json.dumps(pv)
        )
        assert {"key": "DNS1", "now": "1.1.1.1", "backup": "9.9.9.9"} in pv["settings_changed"]
        staged = os.path.join(bk.BACKUP_DIR, pv["id"] + ".tar.gz")
        assert os.stat(staged).st_mode & 0o777 == 0o600 and os.stat(bk.BACKUP_DIR).st_mode & 0o777 == 0o700

        bk.cmd_backup_restore(["id=" + pv["id"], "server=vpnbox", "version=1.3.0"])
        res = json.loads(capsysbinary.readouterr().out.decode())
        assert res["ok"] and res["clients"] == 2 and res["pre_restore"].startswith("pre-restore-")
        assert _snapshot_tree(bk.root) == before and bk.restarts == 1
        assert "action=backup_restore" in (bk.root / "actions.log").read_text()

        # Restoring an automatic backup puts tv.conf back
        pre = res["pre_restore"]
        bk.cmd_backup_restore(["id=" + pre])
        capsysbinary.readouterr()
        assert (bk.root / "wireguard" / "configs" / "tv.conf").exists()

        # Rotation keeps newest KEEP_PRE_RESTORE
        made = []
        for _ in range(bk.KEEP_PRE_RESTORE + 2):
            p = _stage(bk, data, mp, capsysbinary)
            bk.cmd_backup_restore(["id=" + p["id"], "server=vpnbox", "version=1.3.0"])
            made.append(json.loads(capsysbinary.readouterr().out.decode())["pre_restore"])
        kept = bk.stored_backups("pre-restore")
        assert kept == made[-bk.KEEP_PRE_RESTORE :]

        # Discard only uploads; a restore refuses a bad id, a damaged file and a link
        pv_disc = _stage(bk, data, mp, capsysbinary)
        bk.cmd_backup_discard(["id=" + pv_disc["id"]])
        capsysbinary.readouterr()
        assert not bk.stored_backups("upload")
        with pytest.raises(SystemExit):
            bk.cmd_backup_discard(["id=pre-restore-20261212-000000-00000000"])
        for bad_args in ([], ["id=../../etc/shadow"], ["id=pre-restore-20261212-000000-00000000"]):
            with pytest.raises(SystemExit):
                bk.cmd_backup_restore(bad_args)
        bid = kept[0]
        bpath = os.path.join(bk.BACKUP_DIR, bid + ".tar.gz")
        raw = Path(bpath).read_bytes()
        Path(bpath).write_bytes(raw[: len(raw) // 2])
        with pytest.raises(SystemExit):
            bk.cmd_backup_restore(["id=" + bid])
        os.unlink(bpath)
        os.symlink("/etc/shadow", bpath)
        with pytest.raises(SystemExit):
            bk.cmd_backup_restore(["id=" + bid])

    # Rollback on failed restart and failed write; keep admin when absent; pre-2.17 flow-
    # history skipped
    with open_helper(tmp_path, "bk_rb") as (h, sub, mp):
        bk = _init_bk(h, sub, mp)
        data = _make_backup(bk)
        (bk.root / "wireguard" / "wg0.conf").write_text("changed after backup")
        before = _snapshot_tree(bk.root)
        pv = _stage(bk, data, mp, capsysbinary)
        bk.restart_ok = False
        with pytest.raises(SystemExit):
            bk.cmd_backup_restore(["id=" + pv["id"]])
        assert (
            "rolled back" in capsysbinary.readouterr().err.decode()
            and _snapshot_tree(bk.root) == before
            and bk.restarts == 2
        )
        bk.restart_ok = True

        pv2 = _stage(bk, data, mp, capsysbinary)
        real_replace, calls = os.replace, []

        def flaky_replace(src, dst):
            calls.append(dst)
            if len(calls) == 3:
                raise OSError(28, "No space left on device")
            return real_replace(src, dst)

        mp.setattr(bk.os, "replace", flaky_replace)
        with pytest.raises(SystemExit):
            bk.cmd_backup_restore(["id=" + pv2["id"]])
        mp.setattr(bk.os, "replace", real_replace)
        assert "No space left" in capsysbinary.readouterr().err.decode() and _snapshot_tree(bk.root) == before

        # Backup without admin.json preserves current admin.json; pre-2.17 flow-history skipped
        files = bk.collect_current(bk.home)
        bad = {**files, "links/1.key": {"data": b"not a key\n", "mode": 0o600, "path": ""}}
        with pytest.raises(SystemExit):
            _stage(bk, bk.build_archive(bad, "vpnbox", "2.17.0"), mp, capsysbinary)
        # A backup from before link keys were saved keeps the ones that are there.
        (bk.root / "links").mkdir()
        (bk.root / "links" / "2.key").write_text(_fake_key() + "\n")
        del files["state/admin.json"]
        files["state/flow-history.db"] = {"data": b"SQLite format 3\x00old", "mode": 0o600, "path": ""}
        (bk.root / "state" / "admin.json").write_text('{"user": "admin", "hash": "new"}')
        pv3 = _stage(bk, bk.build_archive(files, "vpnbox", "2.16.0"), mp, capsysbinary)
        assert "state/flow-history.db" in pv3["skipped"]
        bk.cmd_backup_restore(["id=" + pv3["id"], "server=vpnbox", "version=2.17.0"])
        assert json.loads(capsysbinary.readouterr().out.decode())["ok"]
        assert "new" in (bk.root / "state" / "admin.json").read_text()
        assert not (bk.root / "state" / "flow-history.db").exists()
        assert (bk.root / "links" / "2.key").exists()
