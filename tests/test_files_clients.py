"""S3 file management and SFTP client: operations, secrets, host keys, transfers and routes."""

import io
import json
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import op, open_app, session_csrf

from opsdesk.core import files_explorer as fx
from opsdesk.core.errors import CoreError

FAKE = {"OPSDESK_VPN_BACKEND": "fake"}


def pasted(c, _status=200, _state="done", **inp):
    """files.paste plans the copy and queues it: wait until it has run."""
    import time

    r = op(c, "files.paste", _status, **inp)
    tid = r.get("transfer") if isinstance(r, dict) else ""
    for _ in range(1000):
        if not tid:
            return r
        t = next(t for t in op(c, "transfers.list")["transfers"] if t["id"] == tid)
        if t["state"] in ("done", "failed", "stopped"):
            assert t["state"] == _state, t
            return {**r, "error": t["error"]}
        time.sleep(0.01)
    raise AssertionError("transfer %s did not finish" % tid)


def post_file(c, endpoint, field, files, **data):
    return c.post(
        "/api/v1/files/" + endpoint,
        data={field: [(io.BytesIO(b), n) for n, b in files], **data},
        headers={"X-CSRF-Token": session_csrf(c)},
        content_type="multipart/form-data",
    )


def test_s3_file_management(tmp_path):
    with open_app(tmp_path, "s3files", env=FAKE) as (_, _, _, c):
        cid = op(c, "s3.connections")["connections"][0]["id"]
        op(c, "s3.bucket_create", cid=cid, name="files-1", versioning=True)
        assert (
            post_file(
                c,
                f"s3/{cid}/files-1",
                "files",
                [("note.txt", b"hello world"), ("data.bin", b"\x00\x01")],
                prefix="docs/",
            ).status_code
            == 200
        )

        meta = op(c, "s3.object_meta", cid=cid, bucket="files-1", key="docs/note.txt")
        assert meta["size"] == 11 and meta["content_type"]
        assert meta["etag"]
        preview = c.get(f"/api/v1/files/s3/{cid}/files-1/preview?key=docs/note.txt")
        assert preview.status_code == 200 and preview.data == b"hello world"
        assert c.get(f"/api/v1/files/s3/{cid}/files-1/preview?key=docs/data.bin").status_code == 415
        assert c.get(f"/api/v1/files/s3/{cid}/files-1/preview").status_code == 400

        copied = op(c, "s3.object_copy", cid=cid, bucket="files-1", key="docs/note.txt", dest_key="copy.txt")
        assert copied["moved"] is False
        moved = op(c, "s3.object_move", cid=cid, bucket="files-1", key="copy.txt", dest_key="moved.txt")
        assert moved["dest_key"] == "moved.txt" and moved["moved"] is True
        op(c, "s3.object_copy", 400, cid=cid, bucket="files-1", key="moved.txt", dest_key="moved.txt")

        url = op(c, "s3.presign", cid=cid, bucket="files-1", key="moved.txt", expires="60")["url"]
        assert "X-Amz-Signature=" in url and "moved.txt" in url
        op(c, "s3.presign", 400, cid=cid, bucket="files-1", key="moved.txt", expires="1")

        # Folder move and confirmed delete.
        op(c, "s3.prefix_move", cid=cid, bucket="files-1", prefix="docs", dest_prefix="archive/docs")
        keys = {
            o["key"]
            for o in op(c, "s3.bucket", cid=cid, bucket="files-1", prefix="archive/docs/")["listing"][
                "objects"
            ]
        }
        assert {"archive/docs/note.txt", "archive/docs/data.bin"} <= keys
        op(c, "s3.prefix_move", 400, cid=cid, bucket="files-1", prefix="a", dest_prefix="a/b")
        op(c, "s3.prefix_delete", 400, cid=cid, bucket="files-1", prefix="archive/docs/", confirm="wrong")
        res = op(c, "s3.prefix_delete", cid=cid, bucket="files-1", prefix="archive/docs/", confirm="docs")
        assert res["keys"] == 2

        # Versioning list and delete.
        versions = op(c, "s3.versions", cid=cid, bucket="files-1")["versions"]
        assert any(v["key"] == "moved.txt" for v in versions)
        op(
            c,
            "s3.version_delete",
            400,
            cid=cid,
            bucket="files-1",
            key="moved.txt",
            version_id="null",
            confirm="no",
        )
        op(
            c,
            "s3.version_delete",
            cid=cid,
            bucket="files-1",
            key="moved.txt",
            version_id="null",
            confirm="delete",
        )

        # Routes still require login and CSRF.
        anon = c.application.test_client()
        assert anon.get(f"/api/v1/files/s3/{cid}/files-1/preview?key=moved.txt").status_code == 401
        assert c.post(f"/api/v1/files/s3/{cid}/files-1", data={}).status_code == 400


def test_sftp_lifecycle_and_host_key_pinning(tmp_path):
    with open_app(tmp_path, "sftp", env=FAKE) as (am, _, _, c):
        demo = op(c, "sftp.connections")["connections"]
        assert demo and demo[0]["id"] == "demo-sftp"
        assert "password" not in demo[0] and "private_key" not in demo[0]

        password = "sftp-secret-password-9876"
        first = op(
            c,
            "sftp.connect",
            host="nas.example.net",
            port="2222",
            username="alice",
            name="NAS",
            root_path="/data",
            auth="password",
            password=password,
        )
        assert first["needs_confirm"] is True and first["saved"] is False
        assert first["fingerprint"] and first["key_type"]
        assert first["fingerprint"] not in (password,)
        # The first check must not save the connection or its password.
        assert all(x["name"] != "NAS" for x in op(c, "sftp.connections")["connections"])
        saved = op(
            c,
            "sftp.connect",
            host="nas.example.net",
            port="2222",
            username="alice",
            name="NAS",
            root_path="/data",
            auth="password",
            password=password,
            fingerprint=first["fingerprint"],
        )
        assert saved["saved"] is True
        cid = saved["cid"]
        row = op(c, "sftp.connection", cid=cid)["conn"]
        assert row["has_password"] is True and "password" not in row
        from pathlib import Path

        raw = Path(am.config.path("sftp-connections.json"))
        text = raw.read_text()
        assert password not in text and first["fingerprint"] in text
        assert json.loads(text)[cid]["password"].startswith("enc:")

        op(
            c,
            "sftp.connect",
            409,
            host="nas.example.net",
            port="2222",
            username="alice",
            auth="password",
            password=password,
            fingerprint="SHA256:wrong",
        )

        root = op(c, "sftp.browse", cid=cid, path="")
        assert root["path"] == "/data" and root["parent"] == "/data"
        assert any(e["name"] == "report-2026-12.csv" for e in root["entries"])
        assert op(c, "sftp.browse", 400, cid=cid, path="/etc")

        op(c, "sftp.mkdir", cid=cid, path="/data", name="inbox")
        op(c, "sftp.mkdir", 400, cid=cid, path="/data", name="../escape")
        r = post_file(c, f"sftp/{cid}/upload", "files", [("hello.txt", b"hello sftp")], path="/data/inbox")
        assert r.status_code == 200 and r.get_json()["result"] == {"uploaded": 1}
        got = c.get(f"/api/v1/files/sftp/{cid}/download?path=/data/inbox/hello.txt")
        assert got.status_code == 200 and got.data == b"hello sftp"
        preview = c.get(f"/api/v1/files/sftp/{cid}/preview?path=/data/inbox/hello.txt")
        assert preview.status_code == 200 and preview.data == b"hello sftp"
        assert c.get(f"/api/v1/files/sftp/{cid}/download?path=/etc/passwd").status_code == 400
        assert c.get(f"/api/v1/files/sftp/{cid}/download").status_code == 400

        op(c, "sftp.copy", cid=cid, path="/data/inbox/hello.txt", dest_path="/data/inbox/copy.txt")
        op(c, "sftp.rename", cid=cid, path="/data/inbox/copy.txt", new_path="/data/inbox/renamed.txt")
        assert op(c, "sftp.stat", cid=cid, path="/data/inbox/renamed.txt")["entry"]["kind"] == "file"
        op(c, "sftp.chmod", cid=cid, path="/data/inbox/renamed.txt", mode="0600")
        assert op(c, "sftp.stat", cid=cid, path="/data/inbox/renamed.txt")["entry"]["mode_oct"] == "0600"
        op(c, "sftp.chmod", 400, cid=cid, path="/data/inbox/renamed.txt", mode="999")

        op(c, "sftp.delete", 400, cid=cid, path="/data/inbox", confirm="wrong")
        op(c, "sftp.delete", 400, cid=cid, path="/data", confirm="data")
        deleted = op(c, "sftp.delete", cid=cid, path="/data/inbox", confirm="inbox")
        assert deleted["deleted"] >= 1

        # A changed host key on an existing connection is refused before anything runs.
        data = json.loads(raw.read_text())
        data[cid]["fingerprint"] = "SHA256:changed"
        raw.write_text(json.dumps(data))
        r = c.get(f"/api/v1/ops/sftp.browse?cid={cid}&path=")
        # ops are POST in the interface, but reads use GET as well
        assert r.status_code == 409 and r.get_json()["error"]["code"] == "host_key_changed"

        op(c, "sftp.forget", cid=cid)
        assert all(x["id"] != cid for x in op(c, "sftp.connections")["connections"])
        assert c.post(f"/api/v1/files/sftp/{cid}/upload", data={}).status_code == 400


def test_sftp_key_auth_and_mismatch(tmp_path):
    with open_app(tmp_path, "sftpk", env=FAKE) as (am, _, _, c):
        fp = op(
            c,
            "sftp.connect",
            host="key.example.net",
            username="bob",
            auth="key",
            private_key="-----BEGIN KEY-----",
        )["fingerprint"]
        res = op(
            c,
            "sftp.connect",
            host="key.example.net",
            username="bob",
            auth="key",
            private_key="-----BEGIN KEY-----\nabc\n-----END KEY-----",
            fingerprint=fp,
        )
        assert res["saved"] is True
        moved = op(
            c, "sftp.connect", 400, cid=res["cid"], auth="key", host="other.example.net", fingerprint=fp
        )
        assert "Paste the private key" in moved  # the saved key stays with its server
        from pathlib import Path

        saved = Path(am.config.path("sftp-connections.json"))
        raw = saved.read_text()
        assert "BEGIN KEY" not in raw
        assert res["cid"] in raw
        # A damaged list is kept beside the file, so the next save cannot lose it
        saved.write_text("{broken")
        assert all(x["id"] != res["cid"] for x in op(c, "sftp.connections")["connections"])
        kept = list(saved.parent.glob(saved.name + ".damaged-*"))
        assert len(kept) == 1 and kept[0].read_text() == "{broken" and kept[0].stat().st_mode & 0o77 == 0
        saved.write_text(raw)

    # A copy inside one SFTP server runs `cp` there, with every path quoted; a server that runs no
    # commands for this account is remembered, and its copies go through OpsDesk.
    import shlex

    import pytest

    from opsdesk.sftpclient import SFTPClient, SFTPError

    class Chan:
        sent: list[str] = []

        def __init__(self, out, status):
            self.out, self.status = out, status

        def exec_command(self, command):
            Chan.sent.append(command)

        def recv(self, _n):
            out, self.out = self.out, b""
            return out

        def recv_exit_status(self):
            return self.status

        def get_pty(self, **_k): ...
        def settimeout(self, _t): ...
        def exit_status_ready(self):
            return True

        def close(self): ...

    def client(host, out, status=0):
        cl = SFTPClient(host, 22, "u")
        cl.transport = type("T", (), {"open_session": lambda _s, timeout=None: Chan(out, status)})()
        return cl

    name = "/d/it's $(touch x) `id`;.txt"
    assert client("cp.example", b"opsdesk-copied").remote_copy(name, "/d/b.part") is True
    assert "cp -- %s /d/b.part &&" % shlex.quote(name) in Chan.sent[-1]
    with pytest.raises(SFTPError, match="No space"):
        client("cp.example", b"opsdesk-cp: No space left on device", 1).remote_copy("/a", "/b")
    only = client("sftp-only.example", b"This service allows sftp connections only.")
    assert only.remote_copy("/a", "/b") is False
    assert only.remote_copy("/a", "/b") is False and len(Chan.sent) == 3  # not asked again

    # A link out of the connection's root is refused before either copy path opens anything.
    class FakeSftp:
        def normalize(self, p):
            return "/etc/shadow" if p == "/root/link" else "/root"

        def lstat(self, p):
            raise FileNotFoundError

    only.root = "/root"
    only.sftp = FakeSftp()
    for a, b in (("/root/link", "/root/out"), ("/root/ok", "/root/link")):
        with pytest.raises(SFTPError, match="outside this connection's root"):
            only.copy(a, b)
        with pytest.raises(SFTPError, match="outside this connection's root"):
            only.remote_copy(a, b)

    # Without the OpenSSH rename, a replace that fails half-way leaves the old file where it was.
    class Plain:
        def __init__(self):
            self.files = {"/d/new.part": "new", "/d/a": "old"}

        def posix_rename(self, a, b):
            raise OSError("unsupported")

        def lstat(self, p):
            return SimpleNamespace(st_mode=0o100644)

        def rename(self, a, b):
            if a.endswith(".part"):
                raise OSError("failed")
            self.files[b] = self.files.pop(a)

    only.root, only.sftp = "/", Plain()
    with pytest.raises(SFTPError, match="failed"):
        only.replace("/d/new.part", "/d/a")
    assert only.sftp.files == {"/d/new.part": "new", "/d/a": "old"}


def test_transfer_between_stores_and_search(tmp_path):
    with open_app(tmp_path, "xfer", env=FAKE) as (_, _, _, c):
        s3 = op(c, "s3.connections")["connections"][0]["id"]
        sftp = op(c, "sftp.connections")["connections"][0]["id"]
        op(c, "s3.bucket_create", cid=s3, name="xfer-1", versioning=False)
        post_file(c, f"s3/{s3}/xfer-1", "files", [("report.txt", b"quarterly numbers")], prefix="docs/")
        home = op(c, "sftp.browse", cid=sftp, path="")["path"]
        dst = home.rstrip("/") + "/report.txt"
        from_s3 = {"src_kind": "s3", "src_cid": s3, "src_bucket": "xfer-1", "src_path": "docs/report.txt"}
        to_sftp = {"dst_kind": "sftp", "dst_cid": sftp, "dst_path": dst}

        # S3 -> SFTP copy keeps the source; a second copy to the same name is refused.
        got = op(c, "files.transfer", **from_s3, **to_sftp)
        assert got["bytes"] == 17 and got["moved"] is False
        op(c, "files.transfer", 409, **from_s3, **to_sftp)
        assert op(c, "s3.object_meta", cid=s3, bucket="xfer-1", key="docs/report.txt")["size"] == 17

        # SFTP -> S3 move removes the source and allows an explicit overwrite.
        to_s3 = {"dst_kind": "s3", "dst_cid": s3, "dst_bucket": "xfer-1", "dst_path": "docs/report.txt"}
        src_sftp = {"src_kind": "sftp", "src_cid": sftp, "src_path": dst}
        op(c, "files.transfer", **src_sftp, **to_s3, move=True, overwrite=True)
        assert all(e["name"] != "report.txt" for e in op(c, "sftp.browse", cid=sftp, path=home)["entries"])
        op(c, "files.transfer", 400, **from_s3, **to_s3)  # same place

        hits = op(c, "files.search", kind="s3", cid=s3, bucket="xfer-1", query="REPORT")["hits"]
        assert [h["path"] for h in hits] == ["docs/report.txt"]
        assert op(c, "files.search", kind="sftp", cid=sftp, path=home, query="readme")["hits"]
        op(c, "files.search", 400, kind="s3", cid=s3, bucket="xfer-1", query="r")


def test_local_files_are_confined_and_transfer(tmp_path):
    with open_app(tmp_path, "localfiles", env=FAKE) as (_, _, _, c):
        post_file(c, "local/upload", "files", [("a.txt", b"hello")], path="")
        op(c, "local.mkdir", path="", name="docs")
        got = op(c, "local.browse", path="")
        assert [e["name"] for e in got["entries"]] == ["docs", "a.txt"]
        assert c.get("/api/v1/files/local/download?path=a.txt").data == b"hello"

        # Nothing can reach outside the files folder.
        op(c, "local.browse", 400, path="../")
        assert c.get("/api/v1/files/local/download?path=../../etc/passwd").status_code == 400
        op(c, "local.delete", 400, path="a.txt", confirm="wrong")

        op(
            c,
            "files.transfer",
            src_kind="local",
            src_cid="",
            src_path="a.txt",
            dst_kind="local",
            dst_cid="",
            dst_path="docs/b.txt",
        )
        op(
            c,
            "files.transfer",
            409,
            src_kind="local",
            src_cid="",
            src_path="a.txt",
            dst_kind="local",
            dst_cid="",
            dst_path="docs/b.txt",
        )
        hits = op(c, "files.search", kind="local", cid="", query="b.t")["hits"]
        assert [h["path"] for h in hits] == ["docs/b.txt"]
        op(c, "local.rename", path="docs/b.txt", new_path="c.txt")
        op(c, "local.delete", path="docs", confirm="docs")
        assert [e["name"] for e in op(c, "local.browse", path="")["entries"]] == ["a.txt", "c.txt"]


def test_s3_explorer(tmp_path):
    """Paste, conflicts, rename, delete and zip on whole selections."""
    import zipfile

    with open_app(tmp_path, "s3explorer", env=FAKE) as (_, _, _, c):
        cid = op(c, "s3.connections")["connections"][0]["id"]
        for b in ("one", "two"):
            op(c, "s3.bucket_create", cid=cid, name="bkt-" + b, versioning=False)
        files = [("a.txt", b"A"), ("d/x.txt", b"X"), ("d/e/y.txt", b"YY")]
        assert post_file(c, f"s3/{cid}/bkt-one", "files", files, prefix="").status_code == 200

        def keys(bucket):
            out, todo = {}, [""]
            while todo:
                p = todo.pop()
                r = op(c, "s3.bucket", cid=cid, bucket=bucket, prefix=p)["listing"]
                out.update({o["key"]: o["size"] for o in r["objects"]})
                todo += r["folders"]
            return out

        paste = {"kind": "s3", "cid": cid, "bucket": "bkt-one"}
        assert op(c, "files.size", **paste, items=["d/", "a.txt"]) == {"files": 3, "bytes": 4}
        # Beside the original: a copy with its own name. Into itself: refused.
        pasted(c, **paste, items=["a.txt", "d/"], dest_kind="s3", dest_cid=cid, dest_path="")
        assert {"a - Copy.txt", "d - Copy/x.txt", "d - Copy/e/y.txt"} <= set(keys("bkt-one"))
        pasted(
            c,
            400,
            **paste,
            items=["d/"],
            dest_kind="s3",
            dest_cid=cid,
            dest_path="d/e/",
            move=True,
        )
        # To another bucket, twice: the second asks first and changes nothing.
        to = {
            **paste,
            "items": ["d/", "a.txt"],
            "dest_kind": "s3",
            "dest_cid": cid,
            "dest_path": "in/",
            "dest_bucket": "bkt-two",
        }
        assert pasted(c, **to)["files"] == 3
        asked = pasted(c, **to, move=True)
        assert (asked["done"], asked["conflict_count"]) == (False, 3) and "a.txt" in keys("bkt-one")
        kept = pasted(c, **to, on_conflict="keep")
        assert kept["files"] == 3 and "in/d/x (2).txt" in keys("bkt-two")
        # A move that skips leaves what it skipped.
        skip = pasted(c, **to, move=True, on_conflict="skip")
        assert skip["skipped"] == 3 and "d/x.txt" in keys("bkt-one")
        pasted(c, **to, move=True, on_conflict="replace")
        assert not {"a.txt", "d/x.txt"} & set(keys("bkt-one"))
        # Two files with one name, from two folders: both arrive.
        one = {**paste, "dest_kind": "s3", "dest_cid": cid}
        other = {**one, "bucket": "bkt-two", "dest_bucket": "bkt-one"}
        pasted(c, **other, items=["in/d/x.txt"], dest_path="more/")
        pasted(c, **one, items=["more/x.txt", "d - Copy/x.txt"], dest_path="both/")
        assert {"both/x.txt", "both/x (2).txt"} <= set(keys("bkt-one"))

        two = {"kind": "s3", "cid": cid, "bucket": "bkt-two"}
        assert op(c, "files.rename", **two, item="in/d/", name="docs")["item"] == "in/docs/"
        op(c, "files.rename", 409, **two, item="in/a.txt", name="docs")
        op(c, "files.rename", 400, **two, item="in/a.txt", name="x/y")
        taken = op(c, "files.names_taken", **two, path="in/", names=["a.txt", "new.txt"])["taken"]
        assert taken == {"a.txt": "a (3).txt"}
        # "New text file" never replaces what is there with an empty one.
        had = keys("bkt-two")["in/a.txt"]
        new = post_file(c, f"s3/{cid}/bkt-two", "files", [("a.txt", b"")], prefix="in/", new_only="1")
        assert new.status_code == 409 and keys("bkt-two")["in/a.txt"] == had
        r = c.post(
            "/api/v1/files/zip",
            data={**two, "items": json.dumps(["in/docs/", "in/a.txt"]), "csrf": session_csrf(c)},
        )
        with zipfile.ZipFile(io.BytesIO(r.data)) as z:
            assert z.testzip() is None and z.read("docs/e/y.txt") == b"YY" and "a.txt" in z.namelist()
        assert op(c, "files.delete", **two, items=["in/"])["files"] == 6
        assert keys("bkt-two") == {}


def test_explorer_on_this_server_and_sftp(tmp_path, monkeypatch):
    """The same actions on local files and SFTP, and between all three kinds of store."""
    import os
    import zipfile

    with open_app(tmp_path, "explorer", env=FAKE) as (am, _, _, c):
        s3 = op(c, "s3.connections")["connections"][0]["id"]
        op(c, "s3.bucket_create", cid=s3, name="bkt-mix", versioning=False)
        op(c, "sftp.connections")
        here = {"kind": "local"}
        far = {"kind": "sftp", "cid": "demo-sftp"}

        def tree(place, path=""):
            out: dict[str, int] = {}
            for e in op(c, "files.list", **place, path=path)["entries"]:
                p = path + e["name"]
                out.update(tree(place, p + "/") if e["kind"] == "dir" else {p: e["size"]})
            return out

        up = [("a.txt", b"A"), ("d/x.txt", b"X"), ("d/e/y.txt", b"YY")]
        assert post_file(c, "local/upload", "files", up, path="").status_code == 200
        assert tree(here) == {"a.txt": 1, "d/x.txt": 1, "d/e/y.txt": 2}
        new = post_file(c, "local/upload", "files", [("a.txt", b"")], path="", new_only="1")
        assert new.status_code == 409 and tree(here)["a.txt"] == 1
        bad = post_file(c, "local/upload", "files", [("../out.txt", b"!")], path="")
        assert bad.status_code == 400 and not (Path(am.config.path("files")).parent / "out.txt").exists()

        # A link is never followed: not into the copy, and deleting its folder leaves its target.
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "keep.txt").write_text("keep")
        os.symlink(outside, Path(am.config.path("files")) / "d" / "link")
        op(c, "files.list", 404, **here, path="d/link/")

        op(c, "files.mkdir", **far, path="/data/", name="in")
        to_far = {"dest_kind": "sftp", "dest_cid": "demo-sftp", "dest_path": "/data/in/"}
        r = pasted(c, **here, items=["a.txt", "d/"], **to_far)
        assert (r["files"], r["links"]) == (3, 1)
        want = {"/data/in/a.txt": 1, "/data/in/d/x.txt": 1, "/data/in/d/e/y.txt": 2}
        assert tree(far, "/data/in/") == want
        again = {**here, "items": ["a.txt", "d/"], **to_far}
        asked = pasted(c, **again, move=True)
        assert (asked["done"], asked["conflict_count"]) == (False, 3) and "a.txt" in tree(here)
        assert pasted(c, **again, on_conflict="skip", move=True)["skipped"] == 3
        assert "d/x.txt" in tree(here)  # what was skipped stays
        pasted(c, **again, on_conflict="keep")
        assert "/data/in/d/e/y (2).txt" in tree(far, "/data/in/")

        # Inside one store: a copy beside the original, a merge that replaces, and no loops.
        pasted(
            c,
            **far,
            items=["/data/in/a.txt"],
            dest_kind="sftp",
            dest_cid="demo-sftp",
            dest_path="/data/in/",
        )
        assert "/data/in/a - Copy.txt" in tree(far, "/data/in/")
        for place, top, dest in (
            (here, "", {"dest_kind": "local", "dest_path": ""}),
            (far, "/data/in/", to_far),
        ):
            for name in ("d - Copy", "d - Copy (2)"):
                pasted(c, **place, items=[top + "d/"], **dest)
                assert "%s%s/e/y.txt" % (top, name) in tree(place, top)
                op(c, "files.delete", **place, items=[top + "d - Copy/"]) if name.endswith(")") else None
            op(c, "files.delete", **place, items=[top + "d - Copy (2)/"])
        inside = {"dest_kind": "local", "dest_path": "d/e/"}
        pasted(c, 400, **here, items=["d/"], **inside, move=True)
        pasted(c, **here, items=["a.txt"], **inside, move=True)
        assert "d/e/a.txt" in tree(here) and "a.txt" not in tree(here)

        # A file that arrives with another size is not kept, and nothing half-written stays.
        from opsdesk.core.files_explorer import SftpStore

        real_size = SftpStore.size
        SftpStore.size = lambda self, p: 0  # type: ignore[method-assign]
        try:
            r = pasted(c, _state="failed", **here, items=["d/e/a.txt"], **{**to_far, "dest_path": "/data/"})[
                "error"
            ]
        finally:
            SftpStore.size = real_size  # type: ignore[method-assign]
        assert "instead of 1" in r and not [
            p for p in tree(far, "/data/") if p.count("/") == 2 and ("a.txt" in p or ".part" in p)
        ]
        # The queue: a move stopped halfway keeps its original and leaves no `.part`; a dropped
        # connection is tried again; after a restart the copy carries on from the bytes already there.
        import time

        from opsdesk.core import transfers

        files = Path(am.config.path("files"))
        data = b"0123456789" * 1000
        (files / "big.bin").write_bytes(data)
        monkeypatch.setattr(transfers, "CHUNK", 1000)
        monkeypatch.setattr(transfers, "TRIES", (0, 0))
        progress = transfers.Queue._progress

        def halfway(self, rec, n):
            progress(self, rec, n)
            if n >= 5000:
                self.stop(rec["id"])

        with monkeypatch.context() as m:
            m.setattr(transfers.Queue, "_progress", halfway)
            pasted(c, _state="stopped", **here, items=["big.bin"], **to_far, move=True)
        assert (files / "big.bin").read_bytes() == data
        assert not [p for p in tree(far, "/data/in/") if "big" in p or ".part" in p]
        real_open = SftpStore.open_write
        drops: list[str] = []

        def flaky(self, p, offset=0):
            if not drops:
                drops.append(p)
                raise ConnectionResetError("dropped")
            return real_open(self, p, offset)

        with monkeypatch.context() as m:
            m.setattr(SftpStore, "open_write", flaky)
            pasted(c, **here, items=["big.bin"], **to_far)
        assert drops and tree(far, "/data/in/")["/data/in/big.bin"] == 10000
        # A restart ends the old workers too: one still finishing would start the next copy as well.
        for t in [t for t in threading.enumerate() if t.name == "opsdesk-transfer"]:
            t.join(10)
        with monkeypatch.context() as m:
            m.setattr(transfers, "WORKERS", 0)
            back = {"dest_kind": "local", "dest_path": "", "on_conflict": "keep"}
            tid = op(c, "files.paste", **far, items=["/data/in/big.bin"], **back)["transfer"]
            (files / (".opsdesk-%s-0.part" % tid)).write_bytes(b"abcde")
            transfers._queues.clear()  # what a restart forgets
        assert transfers.resume(am) == 1
        for _ in range(500):
            if [t for t in op(c, "transfers.list")["transfers"] if t["id"] == tid and t["state"] == "done"]:
                break
            time.sleep(0.01)
        assert (files / "big (2).bin").read_bytes() == b"abcde" + data[5:]
        # Stop, then try again at once: the late hang-up of the first run leaves the new one alone.
        cut: list[str] = []
        end = SimpleNamespace(reset=lambda: cut.append("x"))
        q, old, new = transfers._queues.copy().popitem()[1], threading.Thread(), threading.Thread()
        with monkeypatch.context() as m:
            m.setitem(q.running, "t", new)
            m.setitem(q.runs, "t", SimpleNamespace(src=end, dst=end))
            q._hang_up("t", old)
            assert cut == []
            q._hang_up("t", new)
            assert cut == ["x", "x"]
        op(c, "files.delete", **here, items=["big.bin", "big (2).bin"])
        op(c, "files.delete", **far, items=["/data/in/big.bin"])

        # Uploads in pieces, each stored where the file goes: a piece that can't follow on is refused
        # with what is stored, one sent twice is fine, and after a restart the upload carries on.
        from opsdesk.core import uploads

        monkeypatch.setattr(uploads, "PIECE", 4)
        csrf = {"X-CSRF-Token": session_csrf(c), "Content-Type": "application/octet-stream"}
        body = b"0123456789"
        rng: dict[str, str] = {}
        bucket_mix = {"kind": "s3", "cid": s3, "bucket": "bkt-mix"}

        def piece(sid, at, status=200):
            r = c.post("/api/v1/files/upload/%s?offset=%d" % (sid, at), data=body[at : at + 4], headers=csrf)
            assert r.status_code == status, r.get_json()
            return r.get_json()

        places = (
            (here, "", lambda p: c.get("/api/v1/files/local/download?path=" + p, headers=rng)),
            (far, "/data/", lambda p: c.get("/api/v1/files/sftp/demo-sftp/download?path=" + p, headers=rng)),
            (bucket_mix, "", lambda p: c.get("/api/v1/files/s3/%s/bkt-mix?key=%s" % (s3, p), headers=rng)),
        )
        for place, folder, get in places:
            sid = op(c, "files.upload_start", **place, path=folder, name="up/b.bin", size=10)["id"]
            assert piece(sid, 0)["result"]["have"] == 4
            assert piece(sid, 8, 409)["error"]["have"] == 4
            piece(sid, 4)
            assert piece(sid, 4)["result"]["have"] == 8  # its answer was lost: sent again
            # A slow piece still coming in keeps its connection; one nobody sends to any more is closed.
            slow = uploads._open[sid]
            slow.used -= uploads.IDLE + 1
            slow.coming.append(8)
            uploads._close_idle(sid, slow)
            assert uploads._open[sid] is slow
            slow.coming.clear()
            uploads._close_idle(sid, slow)
            assert sid not in uploads._open
            uploads._open.clear()  # what a restart forgets
            assert op(c, "files.upload_status", id=sid)["have"] == 8
            piece(sid, 8)
            item = op(c, "files.upload_finish", id=sid)["item"]
            assert op(c, "files.upload_finish", id=sid)["item"] == item  # its answer was lost: asked again
            rng = {"Range": "bytes=3-"}
            got = get(item)
            assert (got.status_code, got.data) == (206, body[3:]), place
            assert got.headers["Content-Range"] == "bytes 3-9/10"
            rng = {"Range": "bytes=20-"}
            assert get(item).status_code == 416
            rng = {}
            assert get(item).data == body
            op(c, "files.delete", **place, items=[folder + "up/"])
        sid = op(c, "files.upload_start", **here, name="gone.bin", size=10)["id"]
        piece(sid, 0)
        op(c, "files.upload_abort", id=sid)
        assert not [p for p in tree(here) if "gone" in p or ".part" in p]

        # A one-piece S3 upload is held until finish: stopping leaves no object and never replaces one;
        # a finish after a restart still works.
        assert post_file(c, f"s3/{s3}/bkt-mix", "files", [("keep.txt", b"old")], prefix="").status_code == 200
        sid = op(c, "files.upload_start", **bucket_mix, name="keep.txt", size=3)["id"]
        assert c.post("/api/v1/files/upload/%s?offset=0" % sid, data=b"new", headers=csrf).status_code == 200
        op(c, "files.upload_abort", id=sid)
        assert c.get(f"/api/v1/files/s3/{s3}/bkt-mix/preview?key=keep.txt").data == b"old"
        sid = op(c, "files.upload_start", **bucket_mix, name="held.txt", size=3)["id"]
        assert c.post("/api/v1/files/upload/%s?offset=0" % sid, data=b"abc", headers=csrf).status_code == 200
        listing = op(c, "s3.bucket", cid=s3, bucket="bkt-mix", prefix="")["listing"]["objects"]
        assert "held.txt" not in {o["key"] for o in listing}
        uploads._open.clear()
        assert op(c, "files.upload_finish", id=sid)["item"] == "held.txt"
        assert c.get(f"/api/v1/files/s3/{s3}/bkt-mix/preview?key=held.txt").data == b"abc"
        op(c, "files.delete", **bucket_mix, items=["held.txt", "keep.txt"])
        monkeypatch.undo()

        # A link is never written through: it could lead out of the files folder.
        (files / "out").symlink_to(outside / "keep.txt")
        with pytest.raises(CoreError):
            fx._open_plain(str(files / "out"), "wb")
        assert (outside / "keep.txt").read_text() == "keep"
        # Saving over a link that leads out is refused; one that stays inside is written through, and the
        # file keeps its mode.
        bad = post_file(c, "local/upload", "files", [("out", b"!")], path="")
        assert bad.status_code == 400 and (outside / "keep.txt").read_text() == "keep"
        (files / "out").unlink()
        (files / "secret.txt").write_text("old")
        (files / "secret.txt").chmod(0o600)
        (files / "ln").symlink_to("secret.txt")
        assert post_file(c, "local/upload", "files", [("ln", b"new")], path="").status_code == 200
        assert (files / "ln").is_symlink() and (files / "secret.txt").read_bytes() == b"new"
        assert (files / "secret.txt").stat().st_mode & 0o7777 == 0o600

        # The same on SFTP, saved in pieces or pasted over: a script stays one.
        def mode_of(name):
            entries = op(c, "files.list", **far, path="/data/")["entries"]
            return next(e["mode"] for e in entries if e["name"] == name)

        first = post_file(c, "sftp/demo-sftp/upload", "files", [("run.sh", b"1")], path="/data/")
        assert first.status_code == 200
        op(c, "sftp.chmod", cid="demo-sftp", path="/data/run.sh", mode="0750")
        sid = op(c, "files.upload_start", **far, path="/data/", name="run.sh", size=2)["id"]
        assert c.post("/api/v1/files/upload/%s?offset=0" % sid, data=b"22", headers=csrf).status_code == 200
        assert op(c, "files.upload_finish", id=sid)["note"] == "" and mode_of("run.sh") == "0750"
        (files / "run.sh").write_bytes(b"333")
        pasted(c, **here, items=["run.sh"], dest_kind="sftp", dest_cid="demo-sftp", dest_path="/data/",
               on_conflict="replace")  # fmt: skip
        assert mode_of("run.sh") == "0750" and tree(far, "/data/")["/data/run.sh"] == 3
        # A move inside one store takes over the mode of the file it replaces.
        (files / "m").mkdir()
        (files / "m" / "secret.txt").write_bytes(b"moved")
        (files / "m" / "secret.txt").chmod(0o644)
        pasted(c, **here, items=["m/secret.txt"], dest_kind="local", dest_path="", move=True,
               on_conflict="replace")  # fmt: skip
        assert (files / "secret.txt").read_bytes() == b"moved"
        assert (files / "secret.txt").stat().st_mode & 0o7777 == 0o600
        op(c, "files.delete", **here, items=["ln", "secret.txt", "run.sh", "m/"])
        op(c, "files.delete", **far, items=["/data/run.sh"])
        # Larger uploads wait in the state volume, after a check that they fit there.
        import shutil

        spool = Path(am.config.path("spool"))
        real_usage = shutil.disk_usage
        shutil.disk_usage = lambda _p: real_usage(spool)._replace(free=520 * 2**20)  # type: ignore[assignment]
        try:
            big = post_file(c, "local/upload", "files", [("big.bin", b"\0" * 9 * 2**20)], path="")
        finally:
            shutil.disk_usage = real_usage
        assert big.status_code == 507 and big.get_json()["error"]["code"] == "no_space"
        assert spool.is_dir() and not list(spool.iterdir())

        # To S3 and back, moving. Larger files go in parts, and inside S3 as copied parts.
        bucket = {"kind": "s3", "cid": s3, "bucket": "bkt-mix"}
        parts = os.urandom(2_500_000)
        (files / "parts.bin").write_bytes(parts)
        into_s3 = {"dest_kind": "s3", "dest_cid": s3, "dest_bucket": "bkt-mix", "dest_path": ""}
        with monkeypatch.context() as m:
            for k, v in (("SINGLE_PUT", 0), ("PART", 2**20), ("S3_COPY_MAX", 0)):
                m.setattr(transfers, k, v)
            pasted(c, **here, items=["parts.bin"], **into_s3, move=True)
            pasted(c, **bucket, items=["parts.bin"], **into_s3)
            pasted(c, **bucket, items=["parts - Copy.bin"], dest_kind="local", dest_path="", move=True)
        assert (files / "parts - Copy.bin").read_bytes() == parts and not (files / "parts.bin").exists()
        op(c, "files.delete", **here, items=["parts - Copy.bin"])
        op(c, "files.delete", **bucket, items=["parts.bin"])
        to_s3 = {"dest_kind": "s3", "dest_cid": s3, "dest_bucket": "bkt-mix", "dest_path": "p/"}
        pasted(c, **far, items=["/data/in/"], **to_s3, move=True)
        op(c, "files.list", 404, **far, path="/data/in/")
        n = op(c, "files.size", **bucket, items=["p/"])["files"]
        assert pasted(c, **bucket, items=["p/in/"], dest_kind="local", dest_path="", move=True)["files"] == n
        assert op(c, "files.size", **bucket, items=["p/"])["files"] == 0 and "in/a.txt" in tree(here)

        assert op(c, "files.rename", **here, item="in/", name="new")["item"] == "new/"
        op(c, "files.rename", 409, **here, item="new/", name="d")
        got = c.get("/api/v1/files/local/preview?path=new/a.txt")
        assert got.data == b"A" and got.mimetype == "text/plain"
        assert op(c, "files.names_taken", **here, path="new/", names=["a.txt", "z"])["taken"] == {
            "a.txt": "a (3).txt"
        }
        form = {"kind": "local", "items": json.dumps(["d/", "new/a.txt"]), "csrf": session_csrf(c)}
        r = c.post("/api/v1/files/zip", data=form)
        with zipfile.ZipFile(io.BytesIO(r.data)) as z:
            assert z.testzip() is None and z.read("d/e/a.txt") == b"A" and "a.txt" in z.namelist()
        assert int(r.headers["X-Files-Bytes"]) == 5
        op(c, "files.delete", **here, items=["d/", "new/"])
        assert tree(here) == {} and (outside / "keep.txt").read_text() == "keep"
        for bad_item in ("", "/", "../x"):
            op(c, "files.delete", 400, **here, items=[bad_item])

        # The demo Windows PC: a patch_hosts row, metrics history, files, power jobs and a terminal.
        pc_place = {"kind": "app", "cid": "office-pc"}
        pc_drives = op(c, "files.list", **pc_place, path="")["entries"]
        assert {e["name"] for e in pc_drives} >= {"C:", "D:"}
        assert all(e["kind"] == "dir" for e in pc_drives)
        raw_stat = am.container.agents._fake_call(
            "files.stat", {"path": "C:\\Users\\Reception\\Documents\\notes.txt"}
        )
        assert raw_stat["type"] == "file" and "mtime" in raw_stat and "entry" not in raw_stat
        assert "C:/Users/Reception/Documents/notes.txt" in tree(pc_place, "C:/")
        prev = c.get("/api/v1/files/app/office-pc/preview?path=C:/Users/Reception/Documents/notes.txt")
        assert prev.status_code == 200 and b"Printer" in prev.data
        up_pc = post_file(
            c, "app/office-pc/upload", "files", [("hello.txt", b"hi")],
            path="C:/Users/Reception/Documents/",
        )  # fmt: skip
        assert up_pc.status_code == 200
        listed = op(c, "files.list", **pc_place, path="C:/Users/Reception/Documents/")["entries"]
        assert any(e["name"] == "hello.txt" and e["size"] == 2 for e in listed)
        # In pieces it reaches the PC as one whole file, after the last of them.
        with monkeypatch.context() as m:
            m.setattr(uploads, "PIECE", 4)
            to_pc = {**pc_place, "path": "C:/Users/Reception/Documents/"}
            sid = op(c, "files.upload_start", **to_pc, name="big.bin", size=10)["id"]
            for at in (0, 4, 8):
                piece(sid, at)
            op(c, "files.upload_finish", id=sid)
        listed = op(c, "files.list", **to_pc)["entries"]
        assert any(e["name"] == "big.bin" and e["size"] == 10 for e in listed)
        # An empty file finishes too: the PC writer is finished, not only closed.
        sid = op(c, "files.upload_start", **to_pc, name="empty.txt", size=0)["id"]
        op(c, "files.upload_finish", id=sid)
        listed = op(c, "files.list", **to_pc)["entries"]
        assert any(e["name"] == "empty.txt" and e["size"] == 0 for e in listed)
        devices = op(c, "devices.list")["devices"]
        pc_dev = next(d for d in devices if d["name"] == "office-pc")
        pc_host = pc_dev["host_id"]
        assert pc_dev["managed"] and pc_dev["state"]["key"] in ("live", "warning", "not_connected")
        hv = op(c, "machines.host", host_id=pc_host)
        assert "Windows" in hv["payload"]["host"]["os"] and hv["chart"]["has_data"]
        op(c, "agent.lock", host_id=pc_host)
        op(c, "agent.restart", 400, host_id=pc_host, confirm="wrong")
        op(c, "agent.restart", host_id=pc_host, confirm="office-pc", delay=120)
        op(c, "agent.cancel_power", host_id=pc_host)
        # Windows updates on the demo PC: check now, install security only, history, missing service.
        ov = op(c, "patching.overview")
        pc_row = next(s for s in ov["servers"] if s["host_id"] == pc_host)
        assert pc_row["is_windows"] and pc_row["can_install"] is True and pc_row["install"] is None
        detail = op(c, "devices.detail", id=pc_dev["id"])
        assert detail["windows_updates"] and detail["windows_updates"]["can_install"] is True
        assert op(c, "agent.updates_check", host_id=pc_host)["host_id"] == pc_host
        ins = op(c, "agent.updates_install", host_id=pc_host, mode="security")
        assert ins["ids"] == ["w-1"]
        rec = am.container.patching.store.pc_updates(pc_host)["record"]
        assert [w["id"] for w in rec["waiting"]] == ["w-2", "w-3"]
        assert rec["install"]["state"] == "done" and rec["recent"][0]["kb"] == "KB5063878"
        run = am.container.patching.store.runs(pc_host, 1)[0]
        assert run["kind"] == "os" and run["action"] == "security" and run["result"] == "ok"
        assert "Installed 1 Windows update" in run["summary"] and run["actor"]
        runs = op(c, "patching.runs_fleet", limit=100)["runs"]
        assert any(r["host_id"] == pc_host and r["result"] == "ok" for r in runs)
        op(c, "agent.updates_install", 400, host_id=pc_host, mode="chosen", ids=("not-there",))
        assert op(c, "patching.overview")["servers"]
        # A PC that does not use the app for the VPN says Windows settings; OpsDesk installs nothing.
        am.container.patching.store.save_pc_updates(
            pc_host, {**rec, "can_install": False}, now=int(time.time())
        )
        missing = op(c, "agent.updates_install", 409, host_id=pc_host, mode="all")
        assert "Windows' own settings" in missing
        targets = op(c, "terminal.targets")
        assert not targets["locked"] and any(h["name"] == "office-pc" for h in targets["hosts"])
        opened = op(c, "terminal.open", host_id=pc_host, cols=80, rows=24)
        assert opened["name"] == "office-pc"
        assert op(c, "terminal.close", id=opened["id"])["ok"]
