"""Backups: made, restored and taken back, also from one helper to the other, and archives that lie."""

import hashlib
import io
import json
import os
import re
import shutil
import tarfile
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from root_stubs import others
from root_tools import Both, Side, key, same

from opsdesk import secretbox

MIB = 1 << 20
LABELS = ("server=box", "version=4.2.0")
CONF = "etc/opsdesk-vpn/server.conf"
# A wg-quick that cannot start what a backup brought.
TOOLS = {
    "wg-quick": """#!/bin/sh
if [ "$1" = up ] && grep -qs '^# broken' "@ROOT@/etc/wireguard/wg0.conf"; then
  echo "RTNETLINK answers: Operation not supported" >&2; exit 1
fi
exec "@PYTHON@" -I "@FAKESYS@" --root "@ROOT@" wg-quick "$@"
"""
}


def old(h: Any, root: str) -> None:
    others(h, "backup")
    h.DEFAULTS_FILE = root + "/etc/default/opsdesk-vpn"


def known(both: Both, pattern: str) -> None:
    """A difference that is meant. It has to be there."""
    left = [d for d in both.diffs if not re.search(pattern, d, re.S)]
    if len(left) == len(both.diffs):
        left.append(f"{both.name}, step {both.steps}: no difference like {pattern}")
    both.diffs = left


def sides(both: Both) -> tuple[Side, Side]:
    return both.old, both.new


def contents(side: Side, raw: bytes) -> dict[str, Any]:
    """A backup as what is in it. Its list has the size and hash of each file: here, if they are right."""
    out: dict[str, Any] = {}
    data: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        for m in tar:
            f = tar.extractfile(m)
            data[m.name] = f.read() if f else b""
            out[m.name] = [oct(m.mode), m.uid, m.gid, m.uname, m.gname, m.type.decode(), {"at": m.mtime}]
            out[m.name].append(side.value(data[m.name]))
    about = json.loads(data["manifest.json"])
    for f in about["files"]:
        f["size"] = f["size"] == len(data[f["path"]])
        f["sha256"] = f["sha256"] == hashlib.sha256(data[f["path"]]).hexdigest()
    assert all(f["size"] and f["sha256"] for f in about["files"]), side.name
    out["manifest.json"][-1] = side.value(json.dumps(about).encode())
    return out


def make(both: Both) -> list[bytes]:
    """A backup of each side, compared by what is in it."""
    both.steps += 1
    got = [side.ask(("backup-create", *LABELS), b"", {}) for side in sides(both)]
    assert got[0][0] and got[1][0], got
    raws = [bytes.fromhex(out) for _, out, _ in got]
    inside = [contents(side, raw) for side, raw in zip(sides(both), raws, strict=True)]
    both.diffs += same(inside[0], inside[1], f"{both.name}: made")
    return raws


# A backup compared with the server, which nobody shows: it is only restored on a new one, where all is new.
GONE = "areas|clients_now|clients_added|clients_removed|files_added|files_changed|files_removed|unchanged"
GONE += "|settings_changed|server_key_changed|skipped"


def shown(both: Both) -> None:
    known(both, rf": \$\.({GONE}): only in old: ")


def good(both: Both, *args: Any, **more: Any) -> None:
    """A step that must work on both, not be refused by both."""
    assert all(both.ask_own(*args, **more)), (args, both.diffs)


def upload(both: Both, raw: bytes | list[bytes]) -> None:
    """The same archive to both, or to each its own."""
    own = dict(zip(sides(both), raw if isinstance(raw, list) else [raw, raw], strict=True))
    good(both, "backup-stage", stdin=lambda side: own[side])
    shown(both)
    if isinstance(raw, list):
        both.diffs = [d for d in both.diffs if not re.search(r": \$\.(sha256|size): ", d)]


def stored(side: Side, kind: str = "") -> list[Path]:
    """The backups on a side, oldest first."""
    found = (side.dir / "state" / "backups").glob(kind + "*.tar.gz")
    return sorted(found, key=lambda p: p.lstat().st_mtime_ns)


def newest(kind: str) -> Callable[[Side], str]:
    return lambda side: "id=" + stored(side, kind)[-1].name.removesuffix(".tar.gz")


def restore(both: Both) -> None:
    both.ask_own("backup-restore", newest("upload"), *LABELS)


def restored(both: Both, kind: str = "upload") -> None:
    good(both, "backup-restore", newest(kind), *LABELS)


def fails(both: Both) -> None:
    """A restore whose files cannot be written. Each language has its own words for why, and only for that."""
    said = "restore failed: writing files failed: .+?"
    how = r"\. (?P<how>(files )?rolled back.+ \(automatic backup pre-restore-<backup id>\)\.)"
    restore(both)
    known(both, f"old=.{said}{how}. new=.{said}(?P=how).$")


def tidied(scenario: Callable[[Both], None]) -> Callable[[Both], None]:
    """Compare the stored backups by what is in them, in the order they were made."""

    def run(both: Both) -> None:
        scenario(both)
        for side in sides(both):
            for n, path in enumerate(stored(side)):
                path.write_text(json.dumps(contents(side, path.read_bytes())))
                path.rename(path.with_name(f"{path.name.split('-2')[0]}-{n}"))

    return run


def tree(side: Side) -> dict[str, Any]:
    """The files that a backup is about."""
    kept = re.compile(r"etc/(wireguard|opsdesk-vpn)/|home/|state/(network|clients|admin)\.json")
    return {k: v for k, v in side.files().items() if kept.match(k)}


def edit(both: Both, rel: str, change: Callable[[str], str]) -> None:
    for side in sides(both):
        path = side.dir / rel
        path.write_text(change(path.read_text(encoding="utf-8")), encoding="utf-8")


def running(both: Both, up: bool) -> None:
    edit(both, "state.json", lambda text: json.dumps({**json.loads(text), "wg_active": up}))


def full(both: Both, home: bool = False) -> None:
    """A server with everything that a backup holds. Without a home both sides have the same files."""
    both.write("etc/opsdesk-vpn/links/1.key", key(1) + "\n")
    both.write("etc/opsdesk-vpn/links/60.key", key(2) + "\n" + key(3))
    both.write("etc/wireguard/keys/server_priv", key(4) + "\n")
    both.write("etc/wireguard/notes.txt", "mine\n", 0o640)
    for side in sides(both):
        (side.dir / "etc/wireguard/wg0.conf").chmod(0o600)
    both.write("state/network.json", '{"lan_access": false}\n', 0o644)
    both.write("state/admin.json", '{"user": "admin", "hash": "x<y>&"}')
    if not home:
        edit(both, CONF, lambda t: re.sub(r"PROFILE_HOME=.*", "PROFILE_HOME=", t))


def change(both: Both) -> None:
    """Something happens to the server after a backup."""
    both.write("etc/wireguard/configs/tv2.conf", "[Interface]\n", 0o640)
    both.remove("etc/wireguard/configs/phone.conf")
    both.remove("etc/opsdesk-vpn/links/1.key")
    edit(both, "etc/wireguard/configs/clients.txt", lambda t: t + f"tv2 {key(9)} 1700000000 168296500\n")
    peer = f"### begin tv2 ###\n[Peer]\nPublicKey = {key(9)}\nAllowedIPs = 10.8.0.52/32\n### end tv2 ###\n"
    edit(both, "etc/wireguard/wg0.conf", lambda t: t + peer)
    edit(both, CONF, lambda t: t.replace("DNS1=10.8.0.1", "DNS1=9.9.9.9"))
    both.write("state/network.json", '{"lan_access": true}\n', 0o600)
    both.write("state/admin.json", '{"user": "other"}', 0o644)
    for side in sides(both):
        (side.dir / "etc/wireguard/wg0.conf").chmod(0o644)


def there_and_back(both: Both) -> None:
    """A backup of each helper, restored by both; and each time what was there before, from its own."""
    full(both)
    then = [tree(side) for side in sides(both)]
    raws = make(both)
    change(both)
    changed = [{rel: what for rel, (_, _, what) in tree(side).items()} for side in sides(both)]
    for raw in raws:
        upload(both, raw)
        good(both, "backup-preview", newest("upload"))
        shown(both)
        restored(both)
        assert [tree(side) for side in sides(both)] == then
        restored(both, "pre-restore")
        both.remove("etc/opsdesk-vpn/links/1.key")  # the links' keys stay, whatever a backup lacks
        assert [{rel: what for rel, (_, _, what) in tree(side).items()} for side in sides(both)] == changed


def with_home(both: Both) -> None:
    """The copies of the profiles belong to whose home it is."""
    full(both, home=True)
    for side in sides(both):
        for path in [side.dir / "home/pi", *(side.dir / "home/pi").rglob("*")]:
            os.chown(path, 1234, 1234)
    raws = make(both)
    both.remove("home/pi/configs/phone.conf")
    both.write("home/pi/configs/more.conf", "[Interface]\n")
    both.write("home/pi/configs/notes.txt", "not a profile\n")
    upload(both, raws)
    restored(both)
    # A backup of a server whose home is not here: the copies go to the home of this one.
    upload(both, craft({**SMALL, "home-configs/x.conf": "[Interface]\n"}, home="/nowhere"))
    restored(both)
    # Without the folder there are no copies. The old helper made one.
    both.write(CONF, CRAFTED % (51820, "<root>/home/pi"), 0o644)
    for side in sides(both):
        shutil.rmtree(side.dir / "home/pi/configs")
    upload(both, raws)
    restored(both)
    shutil.rmtree(both.old.dir / "home/pi/configs")
    assert not (both.new.dir / "home/pi/configs").exists()


def new_server(both: Both) -> None:
    """A backup is restored where there is nothing yet; and one that fails there leaves nothing."""
    full(both)
    raw = make(both)[1]
    for side in sides(both):
        for rel in tree(side):
            if not rel.startswith("home/"):
                (side.dir / rel).unlink()
    running(both, False)
    both.ask("server-ready")
    both.ask("backup-stage", stdin=b"")
    blocked(both)
    upload(both, craft({**SMALL, "wireguard/configs/blocked.conf": "x"}))
    fails(both)
    both.ask("server-ready")
    upload(both, raw)
    restored(both)
    both.ask("server-ready")
    both.ask("list")


def blocked(both: Both) -> None:
    """A folder where a file of a backup goes: a restore fails there, after other files are in place."""
    for side in sides(both):
        (side.dir / "etc/wireguard/configs/blocked.conf/in").mkdir(parents=True)


def taken_back(both: Both) -> None:
    full(both)
    both.write("state/master.key", bytes(range(32)))
    both.write(
        "state/admin.json", json.dumps({"user": "a", "totp": {"secret": sealed(both), "last_step": 5}})
    )
    then = [tree(side) for side in sides(both)]
    blocked(both)
    files = {"wireguard/configs/blocked.conf": "x", "wireguard/new/deep.conf": "y", "links/7.key": key(7)}
    upload(both, craft({**SMALL, **files, "state/admin.json": '{"user": "theirs"}'}))
    fails(both)
    # The old helper put back an admin.json whose two-factor secret lay open.
    admin = [side.dir / "state/admin.json" for side in sides(both)]
    assert "JBSWY3DP" in admin[0].read_text() and "JBSWY3DP" not in admin[1].read_text()
    admin[0].write_text(admin[1].read_text())
    assert [tree(side) for side in sides(both)] == then


def not_back(both: Both) -> None:
    """WireGuard does not come back with what a backup holds: it does not start, or has another port."""
    full(both)
    then = [tree(side) for side in sides(both)]
    for port, text in (("51820", "ListenPort = 51820\n# broken\n"), ("51999", "ListenPort = 51999\n")):
        conf = "[Interface]\nPrivateKey = x\n" + text
        upload(both, craft({**SMALL, "wireguard/wg0.conf": conf, "links/7.key": key(7)}, port=port))
        restore(both)
        assert [tree(side) for side in sides(both)] == then
    both.ask("snapshot")


def sealed(both: Both) -> str:
    return str(secretbox.seal("JBSWY3DPEHPK3PXP", "admin.totp", str(both.old.dir / "state")))


def two_factor(both: Both) -> None:
    """Another server has another key for the saved secrets, so they are open in a backup, or left out."""
    full(both)
    both.write("state/master.key", bytes(range(32)))
    secret = {"secret": sealed(both), "last_step": 5, "recovery": ["a"]}
    both.write(
        "state/admin.json", json.dumps({"user": "a", "totp": secret, "totp_pending": {"secret": "plain"}})
    )
    raws = make(both)
    for side, raw in zip(sides(both), raws, strict=True):
        assert "JBSWY3DPEHPK3PXP" in json.dumps(contents(side, raw))
    for raw in raws:
        upload(both, raw)
        restored(both)
        assert "JBSWY3DP" in (both.new.dir / "state/admin.json").read_text()
        if raw is raws[0]:
            both.write("state/admin.json", json.dumps({"totp": secret}))
    both.write("state/admin.json", json.dumps({"user": "a", "totp": secret}))
    both.write("state/master.key", bytes(32))
    make(both)
    both.write(
        "state/admin.json", '{"enc:'
    )  # damaged: the old helper made no backup, and so restored none either
    both.ask("backup-create")
    known(both, "old=.helper failed: . new=.ok")


SMALL = {
    "wireguard/wg0.conf": "[Interface]\nPrivateKey = x\nListenPort = 51820\n",
    "wireguard/configs/clients.txt": "",
    "state/network.json": '{"lan_access": false}\n',
}


CRAFTED = """INTERFACE=wg0
PORT=%s
HOST=a.example
SUBNET=10.8.0.0/24
LAN_INTERFACE=eth0
PROFILE_HOME=%s
"""


def craft(
    files: Mapping[str, str | bytes],
    manifest: dict[str, Any] | bytes | None = None,
    first: dict[str, Any] | None = None,
    more: list[tarfile.TarInfo] | None = None,
    port: str = "51820",
    home: str = "",
    conf: str | None = None,
) -> bytes:
    """An archive by hand. manifest and first change its list and the first file in that; more comes last."""
    if conf is None:
        conf = CRAFTED % (port, home)
    all_files = {**({"settings/server.conf": conf} if conf else {}), **files}
    data = {k: v.encode() if isinstance(v, str) else v for k, v in all_files.items()}
    listed: list[dict[str, Any]] = [
        {"path": k, "sha256": hashlib.sha256(v).hexdigest(), "size": len(v)} for k, v in data.items()
    ]
    listed[0].update(first or {})
    about = {"format": "opsdesk-vpn-backup", "format_version": 1, "created": 1700000000, "files": listed}
    raw = manifest if isinstance(manifest, bytes) else json.dumps({**about, **(manifest or {})}).encode()
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz", compresslevel=1) as tar:
        for name, content in [("manifest.json", raw), *data.items()]:
            if content or name != "manifest.json":
                m = tarfile.TarInfo(name)
                m.size, m.mode = len(content), 0o640
                tar.addfile(m, io.BytesIO(content))
        for m in more or []:
            tar.addfile(m, io.BytesIO(bytes(m.size)))
    return out.getvalue()


def member(name: str, kind: bytes = tarfile.REGTYPE, size: int = 0) -> tarfile.TarInfo:
    m = tarfile.TarInfo(name)
    m.type, m.size, m.linkname = kind, size, "/etc/shadow"
    return m


def lies(both: Both) -> None:
    """Every check of an archive, each with one that fails only there."""
    good = craft(SMALL)
    upload(both, good)
    wg = SMALL["wireguard/wg0.conf"].encode()
    wrong: list[dict[str, Any]] = [
        *({"path": 5}, {"path": "wireguard/none"}, {"size": 1}, {"sha256": "0" * 64}, {"sha256": None}),
        {"path": "wireguard/wg0.conf", "size": len(wg), "sha256": hashlib.sha256(wg).hexdigest()},
    ]
    lists: list[Any] = [
        *(b"{", b"[]", b"\xff{}", b"null", b'{"format": "\xff"}'),
        *(
            {"format": "x"},
            {"format": None},
            {"format_version": "1"},
            {"format_version": 0},
            {"format_version": 3},
        ),
        *({"files": None}, {"files": {}}, {"files": ["x"]}, {"files": []}),
        *({"server": 5}, {"app_version": []}, {"created": "now"}, {"created": 1.5}),
    ]
    kinds = [
        *(tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE),
        b"Z",
    ]
    members = [
        *(member("wireguard/link", kind) for kind in kinds),
        *(member(name) for name in ("/etc/passwd", "../x", "wireguard/../../x", "manifest.json")),
        *(
            member(name)
            for name in ("wireguard/wg0.conf", "wireguard/more", "wireguard", "x", "a/b/c/d/e/f/g")
        ),
        *(
            member(name)
            for name in ("wireguard/a b", "wireguard//x", "wireguard/./x", "wireguard/" + "x" * 129)
        ),
        *(member(name) for name in ("state/x.json", "state/a/network.json", "settings/other", "online/x")),
        *(member(name) for name in ("home-configs/a.txt", "home-configs/a/b.conf")),
        *(member(name) for name in ("links/0.key", "links/61.key", "links/1.txt", "links/a/1.key")),
        *(
            member(name, tarfile.DIRTYPE)
            for name in ("evil", "state/x", "/", "/etc", "wireguard/a b", "wireguard/..")
        ),
        *(member("wireguard/big", size=8 * MIB + 1), member("state/flow-history.db", size=48 * MIB + 1)),
    ]
    archives = [
        *(b"", b"PK", bytes(32 * MIB + 1)),
        *(craft(SMALL, first=what) for what in wrong),
        *(craft(SMALL, manifest=m) for m in lists),
        craft(SMALL, manifest=b""),
        *(craft(SMALL, more=[m]) for m in members),
        craft(SMALL, more=[member(f"wireguard/{n}", size=8 * MIB) for n in range(17)]),
        craft(SMALL, more=[member("wireguard/x", tarfile.DIRTYPE)] * 4093),
        craft({**SMALL, "links/1.key": "not a key\n"}),
        craft({**SMALL, "links/1.key": key(1) + "\n" + key(2) + "\n" + key(3)}),
        craft(SMALL, conf=""),
        craft(SMALL, conf="# nothing\n"),
        craft(SMALL, conf="INTERFACE=a/b\n"),
        craft(SMALL, conf="INTERFACE=wg1\n"),
    ]
    for n, raw in enumerate(archives):
        assert both.ask("backup-stage", stdin=raw) is None, n
    # Folders may be in it, and as many members as this.
    dirs = [member(name, tarfile.DIRTYPE) for name in ("wireguard", "wireguard/keys/", "links", "online")]
    upload(both, craft(SMALL, more=dirs + dirs[:1] * (4092 - 4 - 1)))
    damaged = "archive is damaged or not a tar.gz: "
    for raw in (good[:-200], b"\x1f\x8b" + bytes(50), good[:20] + bytes(40) + good[60:]):
        both.ask("backup-stage", stdin=raw)
        known(both, f"old=.backup rejected: {damaged}.+new=.backup rejected: {damaged}")


def older(both: Both) -> None:
    """The first format, with files of what is no longer there, and without what was not saved yet."""
    full(both)
    for side in sides(both):
        (side.dir / "etc/default").mkdir()
    gone: dict[str, str | bytes] = {
        "state/flow-history.db": bytes(9 * MIB),
        "state/online.json": "{}",
        "online/sites.json": "{}",
    }
    upload(both, craft({**SMALL, **gone, "settings/opsdesk-vpn": "OPSDESK_VPN_PORT=8090\n"}))
    restored(both)
    assert (both.new.dir / "etc/opsdesk-vpn/links/1.key").exists() and (
        both.new.dir / "state/admin.json"
    ).exists()
    # The settings of a service that a container does not have.
    (both.old.dir / "etc/default/opsdesk-vpn").unlink()


def only_plain_files(both: Both) -> None:
    """Links are never followed, odd names and a damaged key are left out, and a file can be too large."""
    full(both)
    for side in sides(both):
        (side.dir / "etc/wireguard/link").symlink_to("/etc/hostname")
        (side.dir / "etc/wireguard/there").symlink_to("/etc")
        (side.dir / "state/clients.json").unlink()
        (side.dir / "state/clients.json").symlink_to("/etc/hostname")
    both.write("etc/wireguard/with space", "x")
    both.write("etc/wireguard/a/b/c/d/deepest", "x")
    both.write("etc/wireguard/a/b/c/d/e/too-deep", "x")
    both.write("etc/opsdesk-vpn/links/2.key", "damaged")
    both.write("etc/opsdesk-vpn/links/99.key", key(1))
    raws = make(both)
    upload(both, raws[0])
    both.write("etc/wireguard/large", bytes(8 * MIB + 1))
    both.ask("backup-create")
    restore(both)
    both.remove("etc/wireguard/large")


def kept_here(both: Both) -> None:
    """An upload is kept for an hour, five of those before a restore; who may name which."""
    for args in ((), ("id=x",), ("id=../../etc/shadow",), ("id=upload-20260101-000000-00000000",)):
        both.ask("backup-preview", *args)
        both.ask("backup-restore", *args)
        both.ask("backup-discard", *args)
    for args in (("server=a b",), ("version=-",), ("server=",)):
        both.ask("backup-create", *args)
    both.ask("backup-create", "folder=x")
    known(both, "old=.bad backup argument 'folder=x'. new=.bad argument 'folder=x'")
    both.ask("backup-discard", "id=pre-restore-20260101-000000-00000000")
    full(both)
    raw = make(both)[0]
    upload(both, raw)
    for side in sides(both):
        assert (side.dir / "state/backups").stat().st_mode & 0o777 == 0o700
        os.utime(stored(side)[0], (time.time() - 3700,) * 2)
    upload(both, raw)
    assert [len(stored(side)) for side in sides(both)] == [1, 1]
    both.ask_own("backup-discard", newest("upload"))
    for _ in range(6):
        upload(both, raw)
        restored(both)
    assert [len(stored(side)) for side in sides(both)] == [5, 5]
    # Damaged, or no file at all.
    for side in sides(both):
        path = stored(side)[-1]
        path.write_bytes(raw[:-200])
        os.utime(path)
    both.ask_own("backup-restore", newest("pre-restore"))
    known(both, "old=.backup rejected: archive is damaged.+new=.backup rejected: archive is damaged")
    for side in sides(both):
        path = stored(side)[-1]
        path.unlink()
        path.symlink_to("/etc/hostname")
    both.ask_own("backup-preview", newest("pre-restore"))
    known(both, "old=.backup unreadable .+new=.no such backup: ")
    for side in sides(both):
        for path in stored(side):
            path.unlink()
        (side.dir / "state/backups").rmdir()
        (side.dir / "state/backups").symlink_to(side.dir / "log")
    both.ask("backup-stage", stdin=raw)
    assert not list(both.new.dir.glob("log/upload*"))


SCENARIOS = {
    "there and back, between the two": tidied(there_and_back),
    "copies in a home": tidied(with_home),
    "on a new server": tidied(new_server),
    "taken back": tidied(taken_back),
    "WireGuard does not come back": tidied(not_back),
    "two-factor secrets": tidied(two_factor),
    "archives that lie": tidied(lies),
    "of an older version": tidied(older),
    "only plain files": tidied(only_plain_files),
    "kept here": kept_here,
}
