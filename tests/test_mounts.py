"""Mounts domain scenarios: pure validation & config generation, helper ops & rollback, and Mounts pages."""

import json
import subprocess
import sys

import pytest
from conftest import ROOT, open_helper

from opsdesk import mounts as m


# ------------------------------------------- 1. Validation, config generation, planning & remote mount-facts
def test_mounts_validation_config_generation_and_planning(tmp_path, monkeypatch):
    # Mount IDs, path normalization & refusal rules
    assert m.new_mount_id("1a2b3c4d") == "m-1a2b3c4d" and m.valid_mount_id("m-1a2b3c4d")
    assert not m.valid_mount_id("m-1a2b3c4") and not m.valid_mount_id("pre-restore-20260101-000000-deadbeef")
    with pytest.raises(m.MountError):
        m.new_mount_id("../../etc")

    for text, want in [
        ("/mnt/data/media/", "/mnt/data/media"),
        ("/mnt//data/./media", "/mnt/data/media"),
        ("/", "/"),
    ]:
        assert m.normalise_path(text) == want
    for bad in ("", "relative/path", "/mnt/../etc", "/mnt/a\nb", "/mnt/a\x00b", "x" * 5000):
        with pytest.raises(m.MountError):
            m.normalise_path(bad)
    for path in (
        "/",
        "/etc",
        "/etc/ssl",
        "/boot",
        "/proc/1",
        "/sys",
        "/dev",
        "/root",
        "/var/lib/opsdesk-vpn",
    ):
        with pytest.raises(m.MountError):
            m.check_source_path(path)
    assert m.check_source_path("/mnt/data/media") == "/mnt/data/media"
    assert m.check_dest_path("/mnt/data") == "/mnt/data"
    monkeypatch.setattr(m, "PROTECTED_DESTS", ("/mnt/data",))
    for path in ("/mnt/data", "/mnt/data/media", "/mnt/data/nextcloud"):
        with pytest.raises(m.MountError, match="protected"):
            m.check_dest_path(path)
    for path in ("/", "/etc/x", "/usr/local", "/var", "/home", "/mnt", "/var/lib/dpkg/x"):
        with pytest.raises(m.MountError, match="system folder"):
            m.check_dest_path(path)
    assert m.check_dest_path("/home/alice/media") == "/home/alice/media"
    with pytest.raises(m.MountError, match="already a mount point"):
        m.check_dest_path("/mnt/media", is_mountpoint=True)
    with pytest.raises(m.MountError, match="not empty"):
        m.check_dest_path("/mnt/media", existing=True, empty=False)
    assert m.check_dest_path("/mnt/media", existing=True, empty=False, overwrite_ok=True) == "/mnt/media"
    # NFS and Samba share lines, fstab lines
    assert (
        m.nfs_export_line("/mnt/data/media", "10.77.0.2", "ro")
        == "/mnt/data/media 10.77.0.2(ro,sync,no_subtree_check,root_squash)"
    )
    assert "all_squash" in m.nfs_export_line("/mnt/data/media", "10.77.0.2", "rw", uid=1000, gid=1000)
    with pytest.raises(m.MountError):
        m.nfs_export_line("/mnt/data/media", "not-an-ip", "ro")

    block = m.samba_share_block("m-1a2b3c4d", "/mnt/data/media", "10.77.0.2", "ro", "plex")
    assert (
        "[opsdesk-m-1a2b3c4d]" in block
        and "hosts allow = 10.77.0.2" in block
        and "force user = plex" in block
    )
    assert "interfaces" not in block and "force user" not in m.samba_share_block(
        "m-1a2b3c4d", "/srv/x", "10.77.0.2", "rw"
    )
    with pytest.raises(m.MountError):
        m.samba_share_block("m-1a2b3c4d", "/srv/x", "10.77.0.2", "ro", "bad user")

    nfs_line = m.nfs_fstab_line("10.77.0.10", "/mnt/data/media", "/mnt/media", "ro")
    assert nfs_line.split()[:3] == ["10.77.0.10:/mnt/data/media", "/mnt/media", "nfs4"]
    assert "x-systemd.requires=wg-quick@wg0.service" in nfs_line
    cifs_line = m.cifs_fstab_line(
        "10.77.0.10",
        "opsdesk-m-1a2b3c4d",
        "/mnt/media",
        "rw",
        "/etc/opsdesk-mounts/m-1a2b3c4d.cred",
        uid=1000,
        gid=1001,
    )
    assert "credentials=/etc/opsdesk-mounts/m-1a2b3c4d.cred" in cifs_line and "vers=3.1.1" in cifs_line

    # Plan builder: NFS permanent, non-permanent, Samba, no-wg-unit, firewall, refusals
    def plan(**over):
        return m.plan(
            **{
                "mount_id": "m-1a2b3c4d",
                "source": {"host": "storage", "address": "10.77.0.10", "path": "/mnt/data/media"},
                "dest": {"host": "uk", "address": "10.77.0.2", "path": "/mnt/media"},
                "source_packages": ["nfs-kernel-server"],
                "dest_packages": ["nfs-common"],
                "dest_path_exists": True,
                **over,
            }
        )

    p = plan()
    assert (
        p["ok"]
        and p["source_changes"]["writes"] == ["/etc/exports.d/opsdesk-m-1a2b3c4d.exports"]
        and "# BEGIN opsdesk-mount m-1a2b3c4d" in p["dest_changes"]["fstab"]
    )
    assert plan(permanent=False)["dest_changes"]["writes"] == []
    pc = plan(
        protocol="cifs",
        source={"host": "storage", "address": "10.77.0.10", "path": "/mnt/data/media", "owner": "plex"},
        credentials_file="/etc/opsdesk-mounts/m-1a2b3c4d.cred",
    )
    assert "force user = plex" in "\n".join(pc["source_changes"]["lines"])
    assert "x-systemd.requires" not in plan(dest_vpn_unit="")["dest_changes"]["fstab_line"]
    assert (
        "2049/tcp" in plan(source_firewall=True)["source_changes"]["firewall"]
        and plan(source_firewall=False)["source_changes"]["firewall"] == ""
    )
    assert any(
        "not empty" in w
        for w in plan(dest_path_exists=True, dest_path_empty=False, overwrite_ok=True)["warnings"]
    )
    with pytest.raises(m.MountError, match="different servers"):
        plan(dest={"host": "storage", "address": "10.77.0.10", "path": "/mnt/x"})
    with pytest.raises(m.MountError, match="read-write"):
        plan(access="rw")
    assert plan(access="rw", rw_ack=True)["mount"]["access"] == "rw"
    with pytest.raises(m.MountError, match="outside the VPN"):
        plan(dest={"host": "uk", "address": "8.8.8.8", "path": "/mnt/x", "subnet": "10.77.0.0/24"})

    # Remote script standalone mount-facts
    r = subprocess.run(
        [sys.executable, str(ROOT / "bin" / "opsdesk-remote")],
        input=json.dumps({"op": "mount-facts", "input": {"path": str(tmp_path)}}),
        capture_output=True,
        text=True,
        timeout=60,
    )
    out = json.loads(r.stdout)
    assert "error" not in out and out["exists"] is True and out["drives"] and out["drive"]


# ----------------------------------------- 2. Helper mount ops (browse, facts, apply/remove/check, rollback)
def test_mounts_helper_ops_and_rollback(tmp_path):
    class FakeSys:
        def __init__(self):
            self.calls, self.fail, self.mounted, self.installed, self.users = [], {}, {}, set(), set()
            self.input_policy = "-P INPUT DROP"

        def __call__(self, argv, timeout=120, input_text=None, env_extra=None):
            self.calls.append(list(argv))
            for key in (" ".join(argv[:2]), argv[0]):
                if key in self.fail:
                    rc, err = self.fail[key]
                    return rc, "", err
            name = argv[0]
            if name == "dpkg-query":
                return (0, "install ok installed", "") if argv[-1] in self.installed else (1, "", "no")
            if name == "apt-get":
                if argv[1] == "install":
                    self.installed.update(a for a in argv[2:] if not a.startswith("-") and "::" not in a)
                return 0, "", ""
            if name == "ip" and "route" in argv:
                return 0, "10.8.0.2 dev wg0 src 10.8.0.10 uid 0\n", ""
            if name == "ufw":
                return 1, "", "not installed"
            if name == "iptables":
                return 0, self.input_policy + "\n", ""
            if name == "id":
                return (0, "999\n", "") if argv[-1] in self.users else (1, "", "no")
            if name == "useradd":
                self.users.add(argv[-1])
                return 0, "", ""
            if name == "systemd-escape":
                return 0, argv[-1].strip("/").replace("/", "-") + ".automount\n", ""
            if name == "findmnt" and "-M" in argv:
                p = argv[-1]
                return (0, "%s %s\n" % self.mounted[p], "") if p in self.mounted else (1, "", "")
            if name == "systemctl" and argv[1] == "list-unit-files":
                return 0, "%s enabled\n" % argv[-1], ""
            return 0, "", ""

    with open_helper(tmp_path, "mnt_h") as (h, sub, mp):
        etc = sub / "etc"
        etc.mkdir()
        (etc / "fstab").write_text("UUID=abc / ext4 defaults 0 1\n# keep me\n")
        (etc / "smb.conf").write_text("[global]\n   workgroup = HOME\n")
        passwd = sub / "passwd"
        passwd.write_text("root:x:0:0::/root:/bin/sh\nplex:x:997:997::/:/usr/sbin/nologin\n")
        for k, v in {
            "MOUNTS_ACCOUNTS": passwd,
            "MOUNTS_FINDMNT": sub / "no-findmnt",
            "IP": sub / "no-ip",
            "MOUNTS_EXPORTS_DIR": etc / "exports.d",
            "MOUNTS_SMB_CONF": etc / "smb.conf",
            "MOUNTS_SMB_DIR": etc / "samba-opsdesk.d",
            "MOUNTS_CRED_DIR": etc / "opsdesk-mounts",
            "MOUNTS_FSTAB": etc / "fstab",
            "MOUNTS_BACKUP_DIR": sub / "backups",
            "MOUNTS_UNIT_DIR": etc / "systemd",
        }.items():
            mp.setattr(h, k, str(v))
        mp.setattr(h, "MOUNTS_PROTECTED_DESTS", ("/mnt/data",))
        fake = FakeSys()
        mp.setattr(h, "_mounts_cmd", fake)
        call = lambda op, req: json.loads(h.call([op], json.dumps(req).encode()))  # noqa: E731

        # Helper lines agree with mounts.py
        assert h.mounts_export_line("/srv/x", "10.8.0.2", "rw", 997, 997) == m.nfs_export_line(
            "/srv/x", "10.8.0.2", "rw", 997, 997
        )
        assert h.mounts_smb_block("m-1a2b3c4d", "/srv/x", "10.8.0.2", "ro", "plex") == m.samba_share_block(
            "m-1a2b3c4d", "/srv/x", "10.8.0.2", "ro", "plex"
        )
        assert h.mounts_fstab_line(
            "nfs", "10.8.0.1", "/srv/x", "/mnt/x", "ro", "wg-quick@wg0.service"
        ) == m.nfs_fstab_line("10.8.0.1", "/srv/x", "/mnt/x", "ro", "wg-quick@wg0.service")
        assert h.mounts_fstab_line(
            "cifs",
            "10.8.0.1",
            "opsdesk-m-1a2b3c4d",
            "/mnt/x",
            "rw",
            "wg-quick@wg0.service",
            "/etc/c",
            997,
            997,
        ) == m.cifs_fstab_line(
            "10.8.0.1", "opsdesk-m-1a2b3c4d", "/mnt/x", "rw", "/etc/c", 997, 997, "wg-quick@wg0.service"
        )

        # The helper's own fstab block editor (what apply and remove actually run)
        orig = (etc / "fstab").read_text()
        once = h.mounts_block_set(orig, "m-1a2b3c4d", "10.8.0.1:/srv/x /mnt/x nfs4 ro 0 0")
        twice = h.mounts_block_set(once, "m-1a2b3c4d", "10.8.0.1:/srv/x /mnt/x nfs4 rw 0 0")
        assert twice.count("# BEGIN opsdesk-mount m-1a2b3c4d") == 1 and "nfs4 rw" in twice
        assert h.mounts_block_set(twice, "m-1a2b3c4d", None) == orig
        with pytest.raises(h._MountsStepError, match="damaged"):
            h.mounts_block_set("# BEGIN opsdesk-mount m-1a2b3c4d\na\n", "m-1a2b3c4d", "x")

        # Browse, facts, drives, bad JSON
        data = sub / "data"
        (data / "media" / "tv").mkdir(parents=True)
        (data / "media" / "a.bin").write_bytes(b"x" * 10)
        flat = call("mount-browse", {"path": str(data), "depth": 1})["dirs"]
        assert [d["path"] for d in flat] == [str(data / "media")] and flat[0]["size"] == 0
        br = call("mount-browse", {"path": str(data)})
        assert {d["path"]: d["size"] for d in br["dirs"]}[str(data / "media")] == 10
        with pytest.raises(h.HelperFailed, match="invalid folder"):
            call("mount-browse", {"path": "/tmp/../etc"})
        with pytest.raises(h.HelperFailed, match="not valid JSON"):
            h.call(["mount-facts"], b"{nope")

        empty = sub / "empty"
        empty.mkdir()
        assert call("mount-facts", {"path": str(empty)})["empty"] is True
        gib = 1024**3
        drives = [
            {
                "mount": "/",
                "device": "/dev/sda1",
                "total": 50 * gib,
                "used": 20 * gib,
                "free": 30 * gib,
                "pct": 40.0,
            },
            {"mount": "/mnt/data", "device": "/dev/sdb1", "total": gib, "used": 0, "free": gib, "pct": 0.0},
        ]
        mp.setattr(h, "_disk_mounts", lambda: drives)
        assert call("mount-facts", {"path": "/mnt/data/media"})["drive"] == "/mnt/data"
        assert call("mount-facts", {"path": "/mnt/database"})["drive"] == "/"

        # Source apply (NFS + firewall, no firewall, failure rollback, Samba apply+remove)
        share = sub / "share"
        share.mkdir()
        out = call(
            "mount-apply-source",
            {
                "id": "m-1a2b3c4d",
                "protocol": "nfs",
                "access": "ro",
                "path": str(share),
                "dest_ip": "10.8.0.2",
            },
        )
        assert out["meta"]["firewall"] == {"kind": "iptables", "ip": "10.8.0.2", "port": 2049}
        # A server installed for this answers on the VPN address only, from its first start.
        assert "host=10.8.0.10\nvers3=n" in (etc / "nfs.conf.d" / "opsdesk-vpn-only.conf").read_text()
        assert (
            "After=wg-quick@wg0.service"
            in (etc / "systemd" / "nfs-server.service.d" / "opsdesk-vpn.conf").read_text()
        )
        assert (
            "rpc.mountd -N 2 -N 3"
            in (etc / "systemd" / "nfs-mountd.service.d" / "opsdesk-vpn.conf").read_text()
        )
        words = [c[:2] for c in fake.calls]
        assert words.index(["systemctl", "mask"]) < words.index(["apt-get", "install"])
        (etc / "nfs.conf.d" / "opsdesk-vpn-only.conf").unlink()  # a server that was here is left alone
        assert ["exportfs", "-ra"] in fake.calls and (
            etc / "systemd" / "opsdesk-mount-m-1a2b3c4d-fw.service"
        ).exists()

        fake.fail["exportfs"] = (1, "bad export")
        with pytest.raises(h.HelperFailed, match="Undone"):
            call(
                "mount-apply-source",
                {
                    "id": "m-22222222",
                    "protocol": "nfs",
                    "access": "ro",
                    "path": str(share),
                    "dest_ip": "10.8.0.2",
                },
            )
        assert not (etc / "exports.d" / "opsdesk-m-22222222.exports").exists()
        assert not (etc / "nfs.conf.d" / "opsdesk-vpn-only.conf").exists()
        fake.fail.pop("exportfs")

        fake.input_policy = "-P INPUT ACCEPT"
        out_nf = call(
            "mount-apply-source",
            {
                "id": "m-33333333",
                "protocol": "nfs",
                "access": "rw",
                "path": str(share),
                "dest_ip": "10.8.0.2",
                "uid": 997,
                "gid": 997,
            },
        )
        assert (
            out_nf["meta"]["firewall"] == {}
            and "all_squash,anonuid=997,anongid=997" in out_nf["meta"]["lines"][0]
        )
        fake.input_policy = "-P INPUT DROP"

        smb_before = (etc / "smb.conf").read_text()
        out_s = call(
            "mount-apply-source",
            {
                "id": "m-44444444",
                "protocol": "cifs",
                "access": "ro",
                "path": str(share),
                "dest_ip": "10.8.0.2",
            },
        )
        assert out_s["smb_user"] == "opsdesk-m-44444444" and len(out_s["smb_password"]) == 40
        call(
            "mount-remove-source",
            {"id": "m-44444444", "protocol": "cifs", "firewall": out_s["meta"]["firewall"]},
        )
        smb_now = (etc / "smb.conf").read_text()
        only = "interfaces = 127.0.0.1 10.8.0.10\n   bind interfaces only = yes\n   disable netbios = yes\n"
        assert smb_now.startswith("[global]\n") and only in smb_now
        assert (
            smb_now.replace("   # OpsDesk VPN: the VPN only\n   " + only, "") == smb_before
            and [
                "userdel",
                "opsdesk-m-44444444",
            ]
            in fake.calls
        )

        # Dest apply (permanent NFS + remove, failure rollback, one-off CIFS, refusals, mount-check)
        dreq = lambda dest, **over: {  # noqa: E731
            "id": "m-1a2b3c4d",
            "protocol": "nfs",
            "access": "ro",
            "source_ip": "10.8.0.10",
            "source_path": "/mnt/data/media",
            "dest_path": str(dest),
            "permanent": True,
            "vpn_unit": "wg-quick@wg0.service",
            **over,
        }
        dest = sub / "media"
        orig_fstab = (etc / "fstab").read_text()
        with pytest.raises(h.HelperFailed, match="Undone"):
            call("mount-apply-dest", dreq(dest))
        assert (etc / "fstab").read_text() == orig_fstab and not dest.exists()

        fake.mounted[str(dest)] = ("10.8.0.10:/mnt/data/media", "nfs4")
        assert call("mount-apply-dest", dreq(dest))["state"] == "mounted"
        assert "# BEGIN opsdesk-mount m-1a2b3c4d" in (etc / "fstab").read_text()
        call("mount-remove-dest", {"id": "m-1a2b3c4d", "dest_path": str(dest), "created_dir": True})
        assert (etc / "fstab").read_text() == orig_fstab and not dest.exists()

        dest2 = sub / "cifs_media"
        fake.mounted[str(dest2)] = ("//10.8.0.10/opsdesk-m-1a2b3c4d", "cifs")
        call(
            "mount-apply-dest",
            dreq(
                dest2,
                protocol="cifs",
                permanent=False,
                uid=997,
                gid=997,
                smb_user="opsdesk-m-1a2b3c4d",
                smb_password="a" * 40,
            ),
        )
        cred = etc / "opsdesk-mounts" / "m-1a2b3c4d.cred"
        assert cred.stat().st_mode & 0o777 == 0o600
        assert cred.read_text() == "username=opsdesk-m-1a2b3c4d\npassword=%s\n" % ("a" * 40)

        for req_bad, match in [
            (dreq("/usr/local"), "system folder"),
            (dreq("/mnt/data/x"), "protected"),
            (dreq(sub / "m", id="m-../x"), "invalid mount id"),
            (dreq(sub / "m", protocol="cifs", smb_user="root", smb_password="x"), "share credentials"),
        ]:
            with pytest.raises(h.HelperFailed, match=match):
                call("mount-apply-dest", req_bad)

        chk_dir = sub / "chk"
        chk_dir.mkdir()
        assert call("mount-check", {"id": "m-1a2b3c4d", "dest_path": str(chk_dir)})["state"] == "unmounted"
        fake.mounted[str(chk_dir)] = ("10.8.0.10:/x", "nfs4")
        assert call("mount-check", {"id": "m-1a2b3c4d", "dest_path": str(chk_dir)})["state"] == "mounted"
        fake.fail["timeout"] = (124, "")
        assert call("mount-check", {"id": "m-1a2b3c4d", "dest_path": str(chk_dir)})["state"] == "stale"


# ------------------------------------------------- 3. Mounts pages, guided flow, drives, apply/remove & demo


# ---- carried over from main's tests/test_mounts.py: coverage the consolidation had dropped


def _mounts_sandbox(helper_mod, tmp_path, monkeypatch):
    h = helper_mod
    passwd = tmp_path / "passwd"
    passwd.write_text("root:x:0:0::/root:/bin/sh\nplex:x:997:997::/:/usr/sbin/nologin\n")
    monkeypatch.setattr(h, "MOUNTS_ACCOUNTS", str(passwd))
    monkeypatch.setattr(h, "MOUNTS_FINDMNT", str(tmp_path / "no-findmnt"))
    monkeypatch.setattr(h, "IP", str(tmp_path / "no-ip"))
    return h


class FakeSys:
    """Stands in for every command the mount ops run. Records argv; answers by name."""

    def __init__(self, tmp_path):
        self.calls = []
        self.fail = {}  # first argv word (or "word sub") -> (rc, stderr)
        self.mounted = {}  # path -> (source, fstype)
        self.installed = set()
        self.users = set()
        self.input_policy = "-P INPUT DROP"

    def __call__(self, argv, timeout=120, input_text=None, env_extra=None):
        self.calls.append(list(argv))
        key2 = " ".join(argv[:2])
        for key in (key2, argv[0]):
            if key in self.fail:
                rc, err = self.fail[key]
                return rc, "", err
        name = argv[0]
        if name == "dpkg-query":
            return (0, "install ok installed", "") if argv[-1] in self.installed else (1, "", "no packages")
        if name == "apt-get":
            if argv[1] == "install":
                self.installed.update(a for a in argv[2:] if not a.startswith("-") and "::" not in a)
            return 0, "", ""
        if name == "ip" and "route" in argv:
            return 0, "10.8.0.2 dev wg0 src 10.8.0.10 uid 0\n", ""
        if name == "ufw":
            return 1, "", "ufw: not installed"
        if name == "iptables":
            return 0, self.input_policy + "\n", ""
        if name == "id":
            return (0, "999\n", "") if argv[-1] in self.users else (1, "", "no such user")
        if name == "useradd":
            self.users.add(argv[-1])
            return 0, "", ""
        if name == "systemd-escape":
            return 0, argv[-1].strip("/").replace("/", "-") + ".automount\n", ""
        if name == "findmnt" and "-M" in argv:
            path = argv[-1]
            if path in self.mounted:
                src, fs = self.mounted[path]
                return 0, "%s %s\n" % (src, fs), ""
            return 1, "", ""
        if name == "systemctl" and argv[1] == "list-unit-files":
            return 0, "%s enabled\n" % argv[-1], ""
        return 0, "", ""


def _apply_sandbox(helper_mod, tmp_path, monkeypatch):
    h = _mounts_sandbox(helper_mod, tmp_path, monkeypatch)
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "fstab").write_text("UUID=abc / ext4 defaults 0 1\n# keep me\n")
    (etc / "smb.conf").write_text("[global]\n   workgroup = HOME\n")
    for name, value in {
        "MOUNTS_EXPORTS_DIR": etc / "exports.d",
        "MOUNTS_SMB_CONF": etc / "smb.conf",
        "MOUNTS_SMB_DIR": etc / "samba-opsdesk.d",
        "MOUNTS_CRED_DIR": etc / "opsdesk-mounts",
        "MOUNTS_FSTAB": etc / "fstab",
        "MOUNTS_BACKUP_DIR": tmp_path / "backups",
        "MOUNTS_UNIT_DIR": etc / "systemd",
    }.items():
        monkeypatch.setattr(h, name, str(value))
    fake = FakeSys(tmp_path)
    monkeypatch.setattr(h, "_mounts_cmd", fake)
    share = tmp_path / "share"
    share.mkdir()
    (share / "film.mkv").write_text("data")
    return h, fake, etc, share


def _call(h, op, req):
    import json

    return json.loads(h.call([op], json.dumps(req).encode()))


def _dest_req(dest, **over):
    req = {
        "id": "m-1a2b3c4d",
        "protocol": "nfs",
        "access": "ro",
        "source_ip": "10.8.0.10",
        "source_path": "/mnt/data/media",
        "dest_path": str(dest),
        "permanent": True,
        "vpn_unit": "wg-quick@wg0.service",
    }
    req.update(over)
    return req


def test_dest_refusals(helper_mod, tmp_path, monkeypatch):
    h, fake, _etc, _share = _apply_sandbox(helper_mod, tmp_path, monkeypatch)
    monkeypatch.setattr(h, "MOUNTS_PROTECTED_DESTS", ("/mnt/data",))
    with pytest.raises(h.HelperFailed, match="system folder"):
        _call(h, "mount-apply-dest", _dest_req("/usr/local"))
    with pytest.raises(h.HelperFailed, match="protected"):
        _call(h, "mount-apply-dest", _dest_req("/mnt/data/x"))
    with pytest.raises(h.HelperFailed, match="invalid mount id"):
        _call(h, "mount-apply-dest", _dest_req(tmp_path / "m", id="m-../x"))
    with pytest.raises(h.HelperFailed, match="share credentials"):
        _call(
            h,
            "mount-apply-dest",
            _dest_req(tmp_path / "m", protocol="cifs", smb_user="root", smb_password="x"),
        )
    busy = tmp_path / "busy"
    busy.mkdir()
    (busy / "file").write_text("x")
    with pytest.raises(h.HelperFailed, match="not empty"):
        _call(h, "mount-apply-dest", _dest_req(busy))
    assert (busy / "file").exists()
