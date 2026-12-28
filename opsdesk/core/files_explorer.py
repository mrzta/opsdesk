"""The file explorer's operations for every kind of store: this server's files, SFTP and S3.

A place is (kind, cid, bucket); an item in it is a path, ending in "/" for a folder. Local paths are
relative to the files folder, SFTP paths are absolute, S3 paths are object keys. Copies inside S3 are
done by the store itself (s3_explorer); everything else goes through the stores below. Deleting a link
removes the link; copying a folder leaves its links out and says how many. Only saving over a link follows
it, to a file inside the same place. A replaced file keeps its owner and permissions.
A move deletes the originals only after every copy has worked."""

import contextlib
import errno
import hashlib
import logging
import os
import posixpath
import re
import secrets
import shutil
import stat
import time
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from opsdesk.core import backups as core_backups
from opsdesk.core import local_files as core_local
from opsdesk.core import s3_explorer as s3x
from opsdesk.core import sftp as core_sftp
from opsdesk.core import spool as core_spool
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.core.s3_explorer import MAX_OBJECTS, SHOWN, split_item
from opsdesk.core.s3_files import _check_bucket
from opsdesk.logging_setup import degraded
from opsdesk.s3client import S3Error
from opsdesk.sftpclient import SFTPError

log = logging.getLogger(__name__)

CHUNK = 256 * 1024
LINKS_LOOKED_AT = 200  # links in one SFTP folder whose target is asked for
ERRORS = (
    "not_found",
    "invalid_input",
    "invalid_name",
    "invalid_bucket",
    "exists",
    "too_many",
    "too_large",
    "transfer_failed",
    "no_space",
    "s3_error",
    "sftp_error",
    "host_key_changed",
    "two_factor_required",
)


def _clean(path: str, *, folder: bool | None = None) -> str:
    """A path without empty, "." or ".." steps; a trailing slash is kept (or set by `folder`)."""
    path = path or ""
    if any(c in path for c in "\x00\r\n"):
        raise CoreError("invalid_input", "That path is not valid.", status=400)
    if re.match(r"^[A-Za-z]:[\\/]", path):
        path = path.replace("\\", "/")
    steps = [s for s in path.split("/") if s]
    if any(s in (".", "..") for s in steps):
        raise CoreError("invalid_input", "That path is not valid.", status=400)
    out = ("/" if path.startswith("/") else "") + "/".join(steps)
    slash = path.endswith("/") if folder is None else folder
    return out + "/" if steps and slash else out


def _open_plain(full: str, mode: str) -> Any:
    """open(), but never through a link: it could lead out of the files folder."""
    try:
        return open(full, mode, opener=lambda path, flags: os.open(path, flags | os.O_NOFOLLOW, 0o666))
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.EISDIR):
            raise CoreError("invalid_input", "%s is not a file." % os.path.basename(full), status=400) from e
        raise


class LocalStore:
    kind = "local"

    def __init__(self, ctx: OpContext):
        self.c = ctx.container
        self.root = ""
        self.base = core_local.root_dir(self.c)
        self.label = "this server"

    def path(self, p: str) -> str:
        """The place on disk. The folder is resolved and must be inside the root; the last step is not
        followed, so a link is handled as itself."""
        p = p.strip("/")
        if not p:
            return self.base
        parent, name = posixpath.split(p)
        if name in (".", ".."):  # it is not resolved below, and would lead out of the folder
            raise CoreError("invalid_input", "That path is not valid.", status=400)
        folder = os.path.realpath(os.path.join(self.base, parent))
        if folder != self.base and not folder.startswith(self.base + os.sep):
            raise CoreError("invalid_input", "That path is outside the files folder.", status=400)
        return os.path.join(folder, name)

    def look(self, p: str) -> dict[str, Any] | None:
        full = self.path(p)
        try:
            st = os.lstat(full)
        except FileNotFoundError, NotADirectoryError:
            return None
        link = os.path.islink(full)
        kind = (
            "link" if link else "dir" if os.path.isdir(full) else "file" if os.path.isfile(full) else "other"
        )
        return {
            "name": os.path.basename(full),
            "kind": kind,
            "size": st.st_size if kind == "file" else 0,
            "modified": int(st.st_mtime),
            "mode": "%04o" % (st.st_mode & 0o7777),
            "owner": "%d:%d" % (st.st_uid, st.st_gid),
            "link": os.readlink(full) if link else "",
        }

    def ls(self, p: str) -> list[dict[str, Any]]:
        out = []
        for name in os.listdir(self.path(p)):
            with contextlib.suppress(OSError):
                e = self.look(p.rstrip("/") + "/" + name)
                if e:
                    out.append(e)
        return out

    def write_target(self, p: str) -> str:
        """Where new content for `p` goes: a link is written through, never out of the files folder."""
        full = self.path(p)
        if not os.path.islink(full):
            return p
        real = os.path.realpath(full)
        name = os.path.basename(full)
        if real != self.base and not real.startswith(self.base + os.sep):
            raise CoreError(
                "invalid_input", "%s is a link that leads outside the files folder." % name, status=400
            )
        if not os.path.isfile(real):
            raise CoreError("invalid_input", "%s is a link that does not lead to a file." % name, status=400)
        return os.path.relpath(real, self.base).replace(os.sep, "/")

    def same_file(self, a: str, b: str) -> bool:
        x, y = self.path(a), self.path(b)
        return os.path.exists(x) and os.path.exists(y) and os.path.samefile(x, y)

    def access(self, p: str) -> tuple[int, int, int] | None:
        """(mode, owner, group) of what is at `p`; None when nothing is."""
        try:
            st = os.lstat(self.path(p))
        except FileNotFoundError:
            return None
        return stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid

    def chown(self, p: str, uid: int, gid: int) -> None:
        os.chown(self.path(p), uid, gid, follow_symlinks=False)

    def chmod(self, p: str, mode: int) -> None:
        os.chmod(self.path(p), mode)

    def target_kind(self, p: str) -> str:
        real = os.path.realpath(self.path(p))
        if real != self.base and not real.startswith(self.base + os.sep):
            return "link"  # leads out of the files folder: shown, never opened
        return "dir" if os.path.isdir(real) else "file" if os.path.isfile(real) else "link"

    def mkdir(self, p: str) -> None:
        os.mkdir(self.path(p))

    def rename(self, a: str, b: str) -> None:
        os.replace(self.path(a), self.path(b))

    def remove(self, p: str) -> None:
        os.remove(self.path(p))

    def rmdir(self, p: str) -> None:
        os.rmdir(self.path(p))

    def read(self, p: str) -> Any:
        full = self.path(p)
        if not os.path.isfile(full) or os.path.islink(full):
            raise CoreError("invalid_input", "%s is not a file." % p, status=400)
        return open(full, "rb")

    def write(self, p: str, stream: Any) -> int:
        full = self.path(p)
        n = 0
        with _open_plain(full, "wb") as out:
            while chunk := stream.read(CHUNK):
                out.write(chunk)
                n += len(chunk)
        return n

    def size(self, p: str) -> int | None:
        try:
            return os.lstat(self.path(p)).st_size
        except FileNotFoundError:
            return None

    def open_at(self, p: str, offset: int = 0) -> Any:
        f = self.read(p)
        f.seek(offset)
        return f

    def open_write(self, p: str, offset: int = 0) -> Any:
        return _LocalWriter(self.path(p), offset)

    def copy(self, a: str, b: str) -> None:
        shutil.copy2(self.path(a), self.path(b), follow_symlinks=False)


class _LocalWriter:
    """A file on this server written from `offset` on (the same calls as an SFTP writer)."""

    def __init__(self, full: str, offset: int):
        self.f = _open_plain(full, "r+b" if offset else "wb")
        self.f.seek(offset)
        self.written = 0

    def write(self, data: bytes) -> None:
        self.f.write(data)
        self.written += len(data)

    def finish(self) -> None:
        self.f.flush()

    def close(self) -> None:
        self.f.close()


class SftpStore:
    kind = "sftp"

    def __init__(self, conn: dict[str, Any], client: Any):
        self.conn, self.client = conn, client
        self.root = core_sftp._norm_root(str(conn.get("root_path") or "/")).rstrip("/") + "/"
        self.label = str(conn.get("name") or "")

    def path(self, p: str) -> str:
        return core_sftp._full_path(self.conn, p)

    def _entry(self, e: dict[str, Any]) -> dict[str, Any]:
        return {
            "name": e["name"],
            "kind": e["kind"],
            "size": int(e.get("size") or 0) if e["kind"] == "file" else 0,
            "modified": int(e.get("modified") or 0),
            "mode": str(e.get("mode_oct") or ""),
            "owner": "%s:%s" % (e.get("uid", 0), e.get("gid", 0)),
            "link": str(e.get("link_target") or ""),
        }

    def look(self, p: str) -> dict[str, Any] | None:
        try:
            return self._entry(self.client.stat(self.path(p)))
        except SFTPError as e:
            if self.client.is_missing(e):
                return None
            raise

    def ls(self, p: str) -> list[dict[str, Any]]:
        return [self._entry(e) for e in self.client.listdir(self.path(p))]

    def write_target(self, p: str) -> str:
        e = self.look(p)
        if e is None or e["kind"] != "link":
            return p
        return str(self.client.real_file(self.path(p)))

    def same_file(self, a: str, b: str) -> bool:
        return bool(self.client.true_path(self.path(a)) == self.client.true_path(self.path(b)))

    def access(self, p: str) -> tuple[int, int, int] | None:
        try:
            e = self.client.stat(self.path(p))
        except SFTPError as err:
            if self.client.is_missing(err):
                return None
            raise
        return int(e["mode_oct"], 8), int(e["uid"]), int(e["gid"])

    def chown(self, p: str, uid: int, gid: int) -> None:
        self.client.chown(self.path(p), uid, gid)

    def chmod(self, p: str, mode: int) -> None:
        self.client.chmod(self.path(p), mode)

    def target_kind(self, p: str) -> str:
        return str(self.client.target_kind(self.path(p)))

    def mkdir(self, p: str) -> None:
        self.client.mkdir(self.path(p))

    def rename(self, a: str, b: str) -> None:
        self.client.replace(self.path(a), self.path(b))

    def remove(self, p: str) -> None:
        self.client.remove_file(self.path(p))

    def rmdir(self, p: str) -> None:
        self.client.rmdir(self.path(p))

    def read(self, p: str) -> Any:
        return self.client.open_file(self.path(p))

    def write(self, p: str, stream: Any) -> int:
        return int(self.client.upload_stream(self.path(p), stream))

    def size(self, p: str) -> int | None:
        return self.client.size(self.path(p))

    def open_at(self, p: str, offset: int = 0) -> Any:
        return self.client.open_at(self.path(p), offset)

    def open_write(self, p: str, offset: int = 0) -> Any:
        return self.client.open_write(self.path(p), offset)

    def copy(self, a: str, b: str) -> None:
        self.client.copy(self.path(a), self.path(b))


def _one_line(text: Any) -> str:
    return " ".join(str(text or "").split())[:500]


def _app_error(e: Exception) -> CoreError:
    from opsdesk.services.agents import AgentError

    if isinstance(e, AgentError):
        code = e.code
        message = _one_line(e.message) or "The PC could not do that."
        if code in ("not_found",) or message == "There is no such file or folder.":
            return CoreError("not_found", message, 404)
        if code in ("invalid_input", "bad_sequence"):
            return CoreError("invalid_input", message, 400)
        if code in ("already_exists", "exists") or message == "Something with that name already exists.":
            return CoreError("exists", message, 409)
        if code in ("too_many", "too_large", "busy"):
            return CoreError("too_many" if code == "too_many" else "too_large", message, e.status)
        return CoreError("transfer_failed", message, 502)
    if isinstance(e, CoreError):
        return e
    return CoreError("transfer_failed", _one_line(e) or "The PC could not do that.", 502)


class _AppReader:
    """A file on a Windows PC read as data pieces posted by the PC."""

    def __init__(self, hub: Any, job: Any):
        self.hub, self.job = hub, job
        self._closed = False
        self._hash = hashlib.sha256()
        self._total = 0
        self._checked = False

    def _verify(self) -> None:
        if self._checked:
            return
        self._checked = True
        result = self.job.result if isinstance(self.job.result, dict) else {}
        size = result.get("size")
        digest = result.get("sha256")
        if (
            isinstance(size, bool)
            or not isinstance(size, int)
            or size != self._total
            or not isinstance(digest, str)
            or not digest
            or digest.lower() != self._hash.hexdigest()
        ):
            raise CoreError("transfer_failed", "The file did not arrive intact.", 502)

    def read(self, n: int = -1) -> bytes:
        if self._closed:
            return b""
        if n is None or n < 0:
            parts = []
            while True:
                chunk = self.read(CHUNK)
                if not chunk:
                    break
                parts.append(chunk)
            return b"".join(parts)
        out = bytearray()
        while len(out) < n:
            data = self.hub.read_incoming(self.job, n - len(out))
            if not data:
                if self.job.state == "failed":
                    err = _one_line(self.job.error) or "The PC could not read that file."
                    raise CoreError("transfer_failed", err, 502)
                if self.job.state == "timeout":
                    raise CoreError("transfer_failed", "The PC did not answer in time.", 504)
                if self.job.state == "done":
                    self._verify()
                break
            self._hash.update(data)
            self._total += len(data)
            out += data
        return bytes(out)

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            if self.job.state == "pending":
                with contextlib.suppress(Exception):
                    self.hub.cancel(self.job, "The reader closed.")


class _CountingReader:
    def __init__(self, stream: Any):
        self.stream, self.n = stream, 0
        self.sha = hashlib.sha256()

    def read(self, n: int = -1) -> bytes:
        data = self.stream.read(n)
        self.n += len(data)
        self.sha.update(data)
        return data


class _AppWriter:
    """A file for a Windows PC: it only takes whole files, so the pieces wait here until the last one."""

    def __init__(self, store: AppStore, path: str, offset: int = 0, size: int = 0):
        self.store, self.path, self.offset = store, path, offset
        self.size = max(0, int(size or 0))
        self._checked = 0
        self.tmp = core_spool.spooled(store.c, self.size if not offset else 0)
        self.written = 0

    def write(self, data: bytes) -> None:
        if self.offset:
            raise CoreError("transfer_failed", "The upload was interrupted. Start it again.", status=502)
        self.tmp.write(data)
        self.written += len(data)
        if self.written - self._checked >= core_spool.CHECK_EVERY and (
            self.size > core_spool.IN_MEMORY or self.written > core_spool.IN_MEMORY
        ):
            self._checked = self.written
            core_spool.require_space(
                self.store.c,
                max(0, self.size - self.written) if self.size else 0,
                self.size,
            )

    def finish(self) -> None:
        if self.offset and not self.written:
            return  # all of it is there already
        self.tmp.seek(0)
        self.store.write(self.path, self.tmp)

    def close(self) -> None:
        self.tmp.close()


class AppStore:
    """A Windows PC managed by the tray app, as a file store (paths start with a drive)."""

    kind = "app"
    root = ""

    def __init__(self, container: Any, host: dict[str, Any], device: str):
        self.c = container
        self.host = host
        self.device = device
        self.label = str(host.get("name") or device)
        self.where = "%s (Windows PC)" % self.label

    def clean(self, p: str, *, folder: bool | None = None) -> str:
        raw = p or ""
        if not raw.strip():
            return ""
        if re.match(r"^[A-Za-z]:\\", raw):
            raw = raw.replace("\\", "/")
        if not re.match(r"^[A-Za-z]:(/|$)", raw):
            raise CoreError(
                "invalid_input", "A Windows path starts with a drive, such as C:\\Users.", status=400
            )
        cleaned = _clean(raw, folder=folder)
        if len(cleaned) == 2:  # "C:" -> "C:/"
            return cleaned.upper() + "/"
        return cleaned[:2].upper() + cleaned[2:]

    def path(self, p: str) -> str:
        return self.clean(p)

    def _call(self, op: str, input_obj: dict[str, Any], timeout: float = 60) -> dict[str, Any]:
        from opsdesk.services.agents import AgentError

        try:
            return self.c.agents.call(self.device, op, input_obj, timeout=timeout)
        except AgentError as e:
            raise _app_error(e) from e

    def _entry(self, raw: Any) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise CoreError("transfer_failed", "The PC sent an entry OpsDesk could not read.", status=502)
        kind = str(raw.get("type", raw.get("kind")) or "other")
        if kind not in ("file", "dir", "link", "other"):
            kind = "other"
        try:
            size = int(raw.get("size") or 0) if kind == "file" else 0
            modified = int(raw.get("mtime", raw.get("modified")) or 0)
        except TypeError, ValueError:
            raise CoreError(
                "transfer_failed", "The PC sent an entry OpsDesk could not read.", status=502
            ) from None
        return {
            "name": str(raw.get("name") or "")[:260],
            "kind": kind,
            "size": size,
            "modified": modified,
            "mode": str(raw.get("mode") or ""),
            "owner": str(raw.get("owner") or ""),
            "link": str(raw.get("link") or ""),
        }

    def _check_result(self, result: Any, size: int, sha256: str) -> None:
        if not isinstance(result, dict):
            raise CoreError("transfer_failed", "The PC sent an answer OpsDesk could not read.", status=502)
        got_size = result.get("size")
        digest = result.get("sha256")
        if (
            isinstance(got_size, bool)
            or not isinstance(got_size, int)
            or got_size != size
            or not isinstance(digest, str)
            or not digest
            or digest.lower() != sha256
        ):
            raise CoreError("transfer_failed", "The file did not arrive intact.", status=502)

    def look(self, p: str) -> dict[str, Any] | None:
        path = self.clean(p)
        if not path:
            return {"name": "", "kind": "dir", "size": 0, "modified": 0, "mode": "", "owner": "", "link": ""}
        try:
            res = self._call("files.stat", {"path": path})
        except CoreError as e:
            if e.code == "not_found":
                return None
            raise
        entry = res.get("entry") if isinstance(res.get("entry"), dict) else res
        return self._entry(entry)

    def ls(self, p: str) -> list[dict[str, Any]]:
        path = self.clean(p)
        res = self._call("files.list", {"path": path})
        rows = res.get("entries") or []
        if not isinstance(rows, list):
            raise CoreError(
                "transfer_failed", "The PC sent a folder listing OpsDesk could not read.", status=502
            )
        return [self._entry(e) for e in rows[:MAX_OBJECTS]]

    def write_target(self, p: str) -> str:
        e = self.look(p)
        if e is not None and e["kind"] == "link":
            raise CoreError(
                "invalid_input",
                "%s is a link. On a Windows PC, save to the file it points to instead." % e["name"],
                status=400,
            )
        return p

    def access(self, p: str) -> None:
        return None  # Windows has no Unix modes or owners to carry over

    def same_file(self, a: str, b: str) -> bool:
        return False  # never asked: a link is refused first

    def target_kind(self, p: str) -> str:
        path = self.clean(p)
        if not path:
            return "dir"
        e = self.look(path)
        if e is None:
            return "link"
        return str(e["kind"])

    def mkdir(self, p: str) -> None:
        self._call("files.mkdir", {"path": self.clean(p, folder=True)})

    def rename(self, a: str, b: str) -> None:
        self._call("files.rename", {"path": self.clean(a), "to": self.clean(b)})

    def remove(self, p: str) -> None:
        self._call("files.delete", {"path": self.clean(p)})

    def rmdir(self, p: str) -> None:
        self._call("files.delete", {"path": self.clean(p)})

    def read(self, p: str) -> Any:
        path = self.clean(p)
        try:
            job = self.c.agents.start(self.device, "files.read", {"path": path}, timeout=600)
        except Exception as e:  # noqa: BLE001
            raise _app_error(e) from e
        return _AppReader(self.c.agents, job)

    def write(self, p: str, stream: Any) -> int:
        path = self.clean(p)
        counter = _CountingReader(stream)
        try:
            res = self.c.agents.call(
                self.device, "files.write", {"path": path}, timeout=1800, outgoing=counter
            )
        except Exception as e:  # noqa: BLE001
            raise _app_error(e) from e
        self._check_result(res, counter.n, counter.sha.hexdigest())
        return counter.n

    def size(self, p: str) -> int | None:
        e = self.look(p)
        return None if e is None else int(e.get("size") or 0)

    def open_at(self, p: str, offset: int = 0) -> Any:
        path = self.clean(p)
        try:
            job = self.c.agents.start(
                self.device, "files.read", {"path": path, "offset": int(offset or 0)}, timeout=600
            )
        except Exception as e:  # noqa: BLE001
            raise _app_error(e) from e
        return _AppReader(self.c.agents, job)

    def open_write(self, p: str, offset: int = 0, size: int = 0) -> Any:
        return _AppWriter(self, self.clean(p), offset, size)

    def copy(self, a: str, b: str) -> None:
        src = self.read(a)
        try:
            self.write(b, src)
        finally:
            src.close()


def _app_lock(container: Any) -> str:
    """The same two-factor rule as the Windows PC actions in core/agent.py."""
    if container.config.backend == "fake":
        return ""
    if not container.auth.enabled:
        return "Windows PC actions need a sign-in: this OpsDesk runs without one."
    if not container.accounts.totp_enabled():
        return "Turn on two-factor sign-in first: changing a Windows PC from here needs it."
    return ""


def _resolve_app(container: Any, cid: str) -> tuple[dict[str, Any], str]:
    """(host row, VPN client/device name) for an app file store cid."""
    locked = _app_lock(container)
    if locked:
        raise CoreError("two_factor_required", locked, status=403)
    container.patching.ensure_local()
    try:
        snap = container.status.snapshot()
        clients = {
            str(c.get("ip") or ""): str(c.get("name") or "")
            for c in snap.get("clients") or []
            if c.get("ip") and c.get("name")
        }
    except Exception as e:  # noqa: BLE001 - PC names are a nicety; the hosts are still listed
        degraded(log, "file explorer (VPN client names)", e)
        clients = {}
    hosts = [h for h in container.patching.store.hosts() if h.get("transport") == "app"]
    for host in hosts:
        device = clients.get(str(host.get("address") or "")) or str(host.get("name") or "")
        if cid in (
            str(host.get("id") or ""),
            str(host.get("name") or ""),
            str(host.get("address") or ""),
            device,
        ):
            return host, device
    raise CoreError("not_found", "No Windows PC called %s is managed." % cid, status=404)


def app_open_object(container: Any, cid: str, path: str, offset: int = 0) -> tuple[Any, dict[str, Any]]:
    host, device = _resolve_app(container, cid)
    store = AppStore(container, host, device)
    target = store.clean(path)
    if not target:
        raise CoreError("invalid_input", "Choose a file first.", status=400)
    entry = store.look(target)
    if entry is None:
        raise CoreError("not_found", "%s is not there any more." % target, status=404)
    if entry.get("kind") != "file":
        raise CoreError("invalid_input", "%s is not a file." % target, status=400)
    body = store.open_at(target, offset) if offset else store.read(target)
    return body, entry


Disk = LocalStore | SftpStore | AppStore


class S3Store:
    kind = "s3"
    root = ""

    def __init__(self, conn: dict[str, Any], client: Any, bucket: str):
        self.client, self.bucket = client, bucket
        self.label = "%s/%s" % (conn.get("name") or "", bucket)


Store = LocalStore | SftpStore | AppStore | S3Store


def _disk(store: Store) -> Disk:
    if isinstance(store, S3Store):
        raise CoreError("invalid_input", "Choose this server, an SFTP server or the PC.", status=400)
    return store


@dataclass(frozen=True)
class Tree:
    """What an item holds: folders (parents first), files with their size, and links left out."""

    folders: list[str] = field(default_factory=list)
    files: list[tuple[str, int]] = field(default_factory=list)
    links: list[str] = field(default_factory=list)


@contextlib.contextmanager
def _store(ctx: OpContext, kind: str, cid: str, bucket: str) -> Iterator[Store]:
    if kind == "local":
        yield LocalStore(ctx)
    elif kind == "sftp":
        conn = core_sftp.get_sftp_connection(ctx.container, cid)
        with core_sftp._session(ctx.container, conn) as client:
            yield SftpStore(conn, client)
    elif kind == "app":
        host, device = _resolve_app(ctx.container, cid)
        yield AppStore(ctx.container, host, device)
    elif kind == "s3":
        bucket = _check_bucket(bucket)
        conn = core_backups.get_s3_connection(ctx.container, cid)
        yield S3Store(conn, core_backups._open_s3(ctx.container, conn), bucket)
    else:
        raise CoreError(
            "invalid_input", "Choose this server, an SFTP server, the PC or an S3 store.", status=400
        )


@contextlib.contextmanager
def _errors(what: str) -> Iterator[None]:
    """One readable error whichever store failed. Innermost, so no store relabels another's."""
    try:
        yield
    except S3Error as e:
        raise CoreError("s3_error", "%s: %s" % (what, core_backups.s3_err(e)), status=502) from e
    except SFTPError as e:
        raise core_sftp._err(e, what) from e
    except FileNotFoundError as e:
        raise CoreError("not_found", "%s: it is not there any more." % what, status=404) from e
    except OSError as e:
        raise CoreError("transfer_failed", "%s: %s" % (what, e.strerror or e), status=500) from e


def _items(items: tuple[str, ...], store: Store) -> list[str]:
    out = []
    for i in items:
        i = i if store.kind == "s3" else _clean(i)
        if not i.strip("/") or i.rstrip("/") == store.root.rstrip("/"):
            raise CoreError("invalid_input", "Choose a file or folder first.", status=400)
        out.append(i)
    if not out:
        raise CoreError("invalid_input", "Choose a file or folder first.", status=400)
    # Something chosen together with its own folder is already in it.
    return [i for i in out if not any(i != o and o.endswith("/") and i.startswith(o) for o in out)]


def _walk(store: Store, item: str) -> Tree:
    tree = Tree()
    if isinstance(store, S3Store):
        for key, size in s3x._walk(store.client, store.bucket, item):
            if key.endswith("/"):
                tree.folders.append(key)
            else:
                tree.files.append((key, size))
        return tree
    first = store.look(item)
    if first is None:
        raise CoreError("not_found", "%s is not there any more." % item, status=404)
    if first["kind"] != "dir":
        (tree.files.append((item, first["size"])) if first["kind"] == "file" else tree.links.append(item))
        return tree
    todo = [item.rstrip("/") + "/"]
    while todo:
        folder = todo.pop()
        tree.folders.append(folder)
        for e in store.ls(folder):
            p = folder + e["name"]
            if e["kind"] == "dir":
                todo.append(p + "/")
            elif e["kind"] == "file":
                tree.files.append((p, e["size"]))
            else:
                tree.links.append(p)
        if len(tree.files) + len(tree.folders) + len(todo) > MAX_OBJECTS:
            raise CoreError(
                "too_many", "%s holds more than %d files: do it in parts." % (item, MAX_OBJECTS), 413
            )
    return tree


class _Names:
    """What is in the destination folders, asked once per folder."""

    def __init__(self, store: Store):
        self.store = store
        self.seen: dict[str, dict[str, str]] = {}
        self.unmade: set[str] = set()  # folder names given out by free() but not created yet

    def folder(self, folder: str) -> dict[str, str]:
        if folder not in self.seen:
            self.seen[folder] = self._ask(folder)
        return self.seen[folder]

    def _ask(self, folder: str) -> dict[str, str]:
        s = self.store
        if isinstance(s, S3Store):
            out: dict[str, str] = {}
            token = None
            while True:
                page = s.client.list_objects(
                    s.bucket, prefix=folder, delimiter="/", token=token, max_keys=1000
                )
                out.update({str(f)[len(folder) :].rstrip("/"): "dir" for f in page.get("folders") or []})
                out.update({str(o["key"])[len(folder) :]: "file" for o in page.get("objects") or []})
                token = page.get("next") or ""
                if not token:
                    out.pop("", None)
                    return out
        there = s.look(folder) if folder.strip("/") else {"kind": "dir"}
        if there is None:
            return {}
        if there["kind"] == "link" and s.target_kind(folder) != "dir" or there["kind"] in ("file", "other"):
            raise CoreError("exists", "%s is a file there, not a folder." % folder.rstrip("/"), status=409)
        return {e["name"]: e["kind"] for e in s.ls(folder)}

    def kind(self, path: str) -> str:
        parent, name = split_item(path)
        return self.folder(parent).get(name.rstrip("/"), "")

    def take(self, path: str) -> None:
        parent, name = split_item(path)
        self.folder(parent)[name.rstrip("/")] = "dir" if path.endswith("/") else "file"

    def free(self, path: str, copy: bool = False) -> str:
        for n in range(1, 1000):
            suffix = (" - Copy" if n == 1 else " - Copy (%d)" % n) if copy else " (%d)" % (n + 1)
            candidate = s3x._numbered(path, suffix)
            if not self.kind(candidate):
                self.take(candidate)
                if path.endswith("/"):
                    self.unmade.add(candidate)
                return candidate
        raise CoreError("exists", "Too many copies of %s are there already." % path, status=409)


def _make_folders(store: Disk, folder: str, names: _Names) -> None:
    """Create a folder and any missing one above it."""
    steps = folder[len(store.root) :].strip("/")
    at = store.root
    for step in steps.split("/") if steps else []:
        at += step + "/"
        if not names.kind(at) or at in names.unmade:
            store.mkdir(at)
            names.take(at)
            names.unmade.discard(at)


def _keep_access(store: Disk, tmp: str, target: str, writing: bool = False) -> str:
    """Give `tmp`, which is about to take `target`'s place, the same owner, group and mode, never wider.
    `writing`: our own account may still write it. Returns what could not be kept, for the person.
    Nothing to do for a new file, or on a Windows PC."""
    if isinstance(store, AppStore):
        return ""
    old = store.access(target)
    now = store.access(tmp) if old is not None else None
    if old is None or now is None:
        return ""
    mode, uid, gid = old
    if now[1:] != (uid, gid):
        for owner in (uid, now[1]):  # both, else at least the group
            try:
                store.chown(tmp, owner, gid)
                break
            except OSError, SFTPError:
                continue
        now = store.access(tmp) or now
    lost = []
    name = split_item(target)[1]
    if now[1] != uid:
        mode &= ~stat.S_ISUID
        lost.append("its owner could not be kept, so it now belongs to the account OpsDesk uses")
    if now[2] != gid:  # another group, and the old one now counts as "others": give both only what both had
        shared = (mode >> 3) & mode & 7
        mode = mode & ~(stat.S_ISGID | 0o077) | shared << 3 | shared
        lost.append("its group could not be kept, so group and other permissions may be narrower")
    want = mode | 0o600 if writing else mode
    with contextlib.suppress(OSError, SFTPError):
        store.chmod(tmp, want)
    got = store.access(tmp)
    if got is None or got[0] & ~want:
        raise CoreError(
            "transfer_failed",
            "The permissions of %s could not be kept, so it was left as it was." % name,
            status=502,
        )
    if got[0] != want:
        lost.append("some of its permissions could not be kept")
    return "%s was saved, but %s." % (name, "; ".join(lost)) if lost else ""


def _prepare(store: Disk, tmp: str, target: str) -> None:
    """Before anything is written to `tmp`: when it will replace a file, make it empty and no more open
    to others than that file."""
    if isinstance(store, AppStore) or store.access(target) is None:
        return
    if store.size(tmp) is None:
        if isinstance(store, LocalStore):  # private from its first moment
            os.close(os.open(store.path(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        else:
            store.open_write(tmp, 0).close()
    _keep_access(store, tmp, target, writing=True)


def _put(
    store: Disk,
    path: str,
    stream: Any = None,
    copy_from: str = "",
    size: int | None = None,
    new_only: bool = False,
) -> str:
    """Write under a temporary name first: a broken copy never replaces a good file. Its size is
    compared before it gets its name: `size` when it is known, else what was sent. A replaced file
    keeps its permissions; returns what of them could not be kept."""
    name = split_item(path)[1]
    real = path if new_only else store.write_target(path)
    parent = split_item(real)[0]
    tmp = "%s.opsdesk-%s.part" % (parent, secrets.token_hex(6))
    try:
        _prepare(store, tmp, real)
        if copy_from:
            store.copy(copy_from, tmp)
        else:
            sent = store.write(tmp, stream)
            size = sent if size is None else size
        there = store.size(tmp)
        if size is not None and there != size:
            raise CoreError(
                "transfer_failed",
                "%s arrived with %s bytes instead of %d, so it was not kept." % (name, there, size),
                status=502,
            )
        if new_only and store.look(path) is not None:  # asked last: the rename would replace it
            raise CoreError("exists", "%s is already there, so nothing was changed." % name, status=409)
        note = _keep_access(store, tmp, real)
        store.rename(tmp, real)
    except BaseException:
        with contextlib.suppress(Exception):
            store.remove(tmp)
        raise
    return note


def _some(items: list[str]) -> str:
    return ", ".join(items[:5]) + (" and %d more" % (len(items) - 5) if len(items) > 5 else "")


@dataclass(frozen=True)
class ListInput:
    kind: str
    cid: str = ""
    path: str = ""


@dataclass(frozen=True)
class ListResult:
    path: str
    root: str
    label: str
    where: str
    entries: list[dict[str, Any]]


@operation(
    "files.list",
    mode="read",
    summary="List one folder of this server's files or of an SFTP server, with file details.",
    input_type=ListInput,
    output_type=ListResult,
    errors=ERRORS,
)
def list_folder(ctx: OpContext, inp: ListInput) -> ListResult:
    """S3 buckets have `s3.bucket`, which reads a big folder in pages."""
    if inp.kind not in ("local", "sftp", "app"):
        raise CoreError("invalid_input", "Choose this server, an SFTP server or the PC.", status=400)
    with _store(ctx, inp.kind, inp.cid, "") as any_store, _errors("Could not open the folder"):
        s = _disk(any_store)
        path = (
            s.clean(inp.path, folder=True)
            if isinstance(s, AppStore)
            else (_clean(inp.path, folder=True) or s.root)
        )
        if path != s.root and s.target_kind(path) != "dir":
            raise CoreError("not_found", "There is no folder %s." % path.rstrip("/"), status=404)
        entries = s.ls(path)
        links = [e for e in entries if e["kind"] == "link"][:LINKS_LOOKED_AT]
        for e in links:
            sep = "" if isinstance(s, AppStore) else "/"
            e["kind"] = s.target_kind(path + sep + e["name"])
        if isinstance(s, LocalStore):
            where = s.base
        elif isinstance(s, AppStore):
            where = s.where
        else:
            where = "%s:%s" % (s.conn.get("host"), s.conn.get("port"))
        return ListResult(path=path, root=s.root, label=s.label, where=where, entries=entries)


@dataclass(frozen=True)
class MkdirInput:
    kind: str
    path: str
    name: str
    cid: str = ""
    bucket: str = ""


@dataclass(frozen=True)
class ItemResult:
    item: str


@operation(
    "files.mkdir",
    mode="write",
    summary="Create a folder on this server, an SFTP server or an S3 store.",
    input_type=MkdirInput,
    output_type=ItemResult,
    errors=ERRORS,
)
def mkdir(ctx: OpContext, inp: MkdirInput) -> ItemResult:
    name = s3x._name(inp.name)
    with _store(ctx, inp.kind, inp.cid, inp.bucket) as s, _errors("Could not create the folder"):
        if s.kind == "s3":
            parent = inp.path
        elif isinstance(s, AppStore):
            parent = s.clean(inp.path, folder=True) or s.root
        else:
            parent = _clean(inp.path, folder=True) or s.root
        if isinstance(s, AppStore) and parent and not parent.endswith("/"):
            parent += "/"
        target = parent + name + "/"
        if _Names(s).kind(target):
            raise CoreError("exists", "%s is already in this folder." % name, status=409)
        if isinstance(s, S3Store):
            s.client.put_object(s.bucket, target, b"")
        else:
            s.mkdir(target)
        ctx.log_action("files_mkdir", store=s.label, item=target)
    return ItemResult(target)


@dataclass(frozen=True)
class RenameInput:
    kind: str
    item: str
    name: str
    cid: str = ""
    bucket: str = ""


@operation(
    "files.rename",
    mode="write",
    summary="Rename one file or folder where it is, never over something else.",
    input_type=RenameInput,
    output_type=ItemResult,
    errors=ERRORS,
)
def rename(ctx: OpContext, inp: RenameInput) -> ItemResult:
    if inp.kind == "s3":
        return ItemResult(
            s3x.item_rename(ctx, s3x.S3RenameInput(inp.cid, inp.bucket, inp.item, inp.name)).item
        )
    name = s3x._name(inp.name)
    with _store(ctx, inp.kind, inp.cid, "") as any_store, _errors("Could not rename it"):
        s = _disk(any_store)
        item = _items((inp.item,), s)[0]
        target = split_item(item)[0] + name + ("/" if item.endswith("/") else "")
        if target != item:
            if s.look(target) is not None:
                raise CoreError("exists", "%s is already in this folder." % name, status=409)
            s.rename(item, target)
            ctx.log_action("files_rename", store=s.label, item=item, to=target)
    return ItemResult(target)


@dataclass(frozen=True)
class ItemsInput:
    kind: str
    items: tuple[str, ...]
    cid: str = ""
    bucket: str = ""


@dataclass(frozen=True)
class ItemsResult:
    files: int
    bytes: int


@operation(
    "files.size",
    mode="read",
    summary="Count the files and bytes in a selection of files and folders.",
    input_type=ItemsInput,
    output_type=ItemsResult,
    errors=ERRORS,
)
def size(ctx: OpContext, inp: ItemsInput) -> ItemsResult:
    if inp.kind == "s3":
        r = s3x.items_size(ctx, s3x.S3ItemsInput(inp.cid, inp.bucket, inp.items))
        return ItemsResult(r.files, r.bytes)
    files = total = 0
    with _store(ctx, inp.kind, inp.cid, "") as s, _errors("Could not measure it"):
        for item in _items(inp.items, s):
            try:
                tree = _walk(s, item)
            except CoreError as e:
                if e.code != "not_found":  # just moved or deleted: nothing to count
                    raise
                continue
            files += len(tree.files) + len(tree.links)
            total += sum(n for _, n in tree.files)
    return ItemsResult(files, total)


def _delete(store: Disk, trees: list[Tree]) -> None:
    for t in trees:
        for p in [p for p, _ in t.files] + t.links:
            store.remove(p)
        for f in reversed(t.folders):  # deepest last in the walk's order for any one branch
            store.rmdir(f)


@operation(
    "files.delete",
    mode="write",
    summary="Delete files and folders with everything inside them.",
    input_type=ItemsInput,
    output_type=ItemsResult,
    errors=ERRORS,
)
def delete(ctx: OpContext, inp: ItemsInput) -> ItemsResult:
    if inp.kind == "s3":
        r = s3x.items_delete(ctx, s3x.S3ItemsInput(inp.cid, inp.bucket, inp.items))
        return ItemsResult(r.files, r.bytes)
    with _store(ctx, inp.kind, inp.cid, "") as any_store, _errors("Could not delete everything"):
        s = _disk(any_store)
        items = _items(inp.items, s)
        trees = [_walk(s, i) for i in items]
        files = sum(len(t.files) + len(t.links) for t in trees)
        total = sum(n for t in trees for _, n in t.files)
        ctx.log_action("files_delete", store=s.label, items=_some(items), files=files)
        _delete(s, trees)
    return ItemsResult(files, total)


@dataclass(frozen=True)
class PasteInput:
    kind: str
    items: tuple[str, ...]
    dest_kind: str
    dest_path: str
    cid: str = ""
    bucket: str = ""
    dest_cid: str = ""
    dest_bucket: str = ""
    move: bool = False
    on_conflict: str = "ask"


@dataclass(frozen=True)
class PasteResult:
    done: bool
    files: int
    skipped: int
    conflicts: tuple[str, ...]
    conflict_count: int
    links: int = 0  # links inside the selection that were not copied
    transfer: str = ""  # the queued copy or move (transfers.list), when there is anything to do


@operation(
    "files.paste",
    mode="write",
    summary="Copy or move files and folders to a folder in the same or another store, in the background.",
    input_type=PasteInput,
    output_type=PasteResult,
    errors=ERRORS,
)
def paste(ctx: OpContext, inp: PasteInput) -> PasteResult:
    """With `on_conflict` "ask", files that are already there stop it before anything is changed and
    are listed in `conflicts`; "replace", "skip" and "keep" (both) settle them. Otherwise the copy is
    planned here and runs in the transfer queue (core/transfers.py); `transfer` is its id."""
    from opsdesk.core import transfers

    if inp.on_conflict not in ("ask", "replace", "skip", "keep"):
        raise CoreError("invalid_input", "on_conflict must be ask, replace, skip or keep.", status=400)
    what = "Could not %s" % ("move it" if inp.move else "copy it")
    if inp.kind == inp.dest_kind == "s3":
        try:
            planned = s3x.plan_paste(
                ctx,
                s3x.S3PasteInput(
                    inp.cid,
                    inp.bucket,
                    inp.items,
                    inp.dest_path,
                    inp.dest_bucket,
                    inp.dest_cid,
                    inp.move,
                    inp.on_conflict,
                ),
            )
        except S3Error as e:
            raise CoreError("s3_error", "%s: %s" % (what, core_backups.s3_err(e)), status=502) from e
        if isinstance(planned, s3x.S3PasteResult):
            return PasteResult(
                planned.done, planned.files, planned.skipped, planned.conflicts, planned.conflict_count
            )
        plan = planned
    else:
        same = (inp.kind, inp.cid) == (inp.dest_kind, inp.dest_cid)
        with _store(ctx, inp.kind, inp.cid, inp.bucket) as src:
            if same:
                got = _plan(inp, src, src, what)
            else:
                with _store(ctx, inp.dest_kind, inp.dest_cid, inp.dest_bucket) as dst:
                    got = _plan(inp, src, dst, what)
        if isinstance(got, PasteResult):
            return got
        plan = got
    plan.update(
        verb="move" if inp.move else "copy",
        src={"kind": inp.kind, "cid": inp.cid, "bucket": inp.bucket if inp.kind == "s3" else ""},
        dst={
            "kind": inp.dest_kind,
            "cid": inp.dest_cid,
            "bucket": (inp.dest_bucket or inp.bucket) if inp.dest_kind == "s3" else "",
        },
        conflicts=inp.on_conflict,
    )
    files, links = len(plan["files"]) + len(plan["whole"]), int(plan.get("links") or 0)
    if not files and not plan.get("folders") and not plan.get("markers"):
        return PasteResult(True, 0, int(plan["skipped"]), (), 0, links)
    rec = transfers.queue(ctx.container).add(ctx, plan)
    return PasteResult(True, files, int(plan["skipped"]), (), 0, links, rec["id"])


def _plan(inp: PasteInput, src: Store, dst: Store, what: str) -> dict[str, Any] | PasteResult:
    """What a paste will do, decided before anything changes: folders to make, files with their
    sizes and final names, and for a move what to tidy up afterwards."""
    same = src is dst
    with _errors(what):
        items = _items(inp.items, src)
        dest = _clean(inp.dest_path, folder=True) or dst.root
        names = _Names(dst)
        whole: list[tuple[str, str]] = []  # moved in one step by the store itself
        trees: list[Tree] = []
        folders: list[str] = []
        files: list[tuple[str, str, int]] = []
        fresh: set[str] = set()  # names just chosen for a copy beside the original
        for item in items:
            parent, name = split_item(item)
            if same and item.endswith("/") and dest.startswith(item):
                raise CoreError("invalid_input", "A folder can't be put inside itself.", status=400)
            target = dest + name
            if same and parent == dest:
                if inp.move:
                    continue  # already there
                target = names.free(target, copy=True)
                fresh.add(target)
            elif same and inp.move and not names.kind(target):
                names.take(target)
                whole.append((item, target))
                continue
            tree = _walk(src, item)
            if isinstance(src, S3Store) and not item.endswith("/"):
                # A single object is listed without its size: ask, for an honest progress bar.
                head = src.client.head_object(src.bucket, item)
                tree = Tree([], [(item, int(head.get("content-length") or 0))], [])
            trees.append(tree)
            folders += [target + f[len(item) :] for f in tree.folders]
            files += [(p, target + p[len(item) :], n) for p, n in tree.files]
        for f in folders:
            _clean(f)
        for _, b, _ in files:
            if _clean(b) != b and not isinstance(dst, S3Store):
                raise CoreError("invalid_name", "%s can't be used as a file name there." % b, status=400)
        there = {b: "" if b in fresh else names.kind(b) for _, b, _ in files}
        blocked = [b for b, k in there.items() if k == "dir"]
        if blocked:
            raise CoreError(
                "exists", "%s is a folder there, so a file can't replace it." % blocked[0], status=409
            )
        taken = {b for b, k in there.items() if k}
        if taken and inp.on_conflict == "ask":
            return PasteResult(False, 0, 0, tuple(sorted(taken)[:SHOWN]), len(taken))
        if inp.on_conflict == "replace" and not isinstance(dst, S3Store):
            for b in sorted(b for b in taken if there[b] == "link"):
                real = dst.write_target(b)  # refused here, before anything changes
                if same and any(dst.same_file(a, real) for a, _, _ in files):
                    raise CoreError(
                        "invalid_input",
                        "%s there is a link to one of the chosen files, so nothing was changed."
                        % split_item(b)[1],
                        status=400,
                    )
        skipped: list[str] = []
        if taken and inp.on_conflict == "skip":
            skipped = [a for a, b, _ in files if b in taken]
            files = [f for f in files if f[1] not in taken]
        elif taken and inp.on_conflict == "keep":
            files = [(a, names.free(b) if b in taken else b, n) for a, b, n in files]

        # Two chosen files with one name (from a search) must not end up as one.
        used: set[str] = set()
        for i, (a, b, n) in enumerate(files):
            if b in used:
                names.take(b)
                b = names.free(b)
                files[i] = (a, b, n)
            used.add(b)

    markers: list[str] = []
    if isinstance(dst, S3Store):
        # A bucket has no folders of its own: only an empty one needs a marker.
        markers = [
            f
            for f in folders
            if not any(b.startswith(f) for _, b, _ in files)
            and not any(o != f and o.startswith(f) for o in folders)
        ]
        folders = []
    src_folders = [f for t in trees for f in t.folders]
    keep = []
    if isinstance(src, S3Store):
        # The markers of S3 folders that still hold a skipped file stay.
        keep = [f for f in src_folders if any(k.startswith(f) for k in skipped)]
    return {
        "items": items,
        "dest": dest,
        "label": s3x.where(dst.label, dest),
        "src_label": s3x.where(src.label, split_item(items[0])[0]),
        "whole": whole,
        "folders": folders,
        "markers": markers,
        "files": files,
        "src_folders": [f for f in src_folders if f not in keep],
        "keep": keep,
        "skipped": len(skipped),
        "links": sum(len(t.links) for t in trees),
    }


@dataclass(frozen=True)
class TakenInput:
    kind: str
    path: str
    names: tuple[str, ...]
    cid: str = ""
    bucket: str = ""


@dataclass(frozen=True)
class TakenResult:
    taken: dict[str, str] = field(default_factory=dict)


@operation(
    "files.names_taken",
    mode="read",
    summary="Say which file names are already in a folder and a free name for each.",
    input_type=TakenInput,
    output_type=TakenResult,
    errors=ERRORS,
)
def names_taken(ctx: OpContext, inp: TakenInput) -> TakenResult:
    """Asked before an upload; names may hold folders ("photos/a.jpg")."""
    if inp.kind == "s3":
        return TakenResult(
            s3x.names_taken(ctx, s3x.S3TakenInput(inp.cid, inp.bucket, inp.path, inp.names)).taken
        )
    with _store(ctx, inp.kind, inp.cid, "") as s, _errors("Could not check the folder"):
        dest = _clean(inp.path, folder=True) or s.root
        there = _Names(s)
        paths = [dest + _clean(n) for n in inp.names]
        busy = [p for p in paths if there.kind(p)]
        for p in paths:
            there.take(p)
        return TakenResult({p[len(dest) :]: there.free(p)[len(dest) :] for p in busy})


class Saved(int):
    """How many files were saved; `note` says what could not be kept of the ones they replaced."""

    note = ""


def save_uploads(
    ctx: OpContext, kind: str, cid: str, path: str, files: list[tuple[str, Any]], new_only: bool = False
) -> Saved:
    """Uploaded files into a folder; a name may hold folders, which are made. `new_only`: a name that is
    already there is refused, never written over."""
    if not files:
        raise CoreError("no_files", "Choose one or more files to upload.", status=400)
    n = 0
    notes: list[str] = []
    with _store(ctx, kind, cid, "") as any_store, _errors("The upload stopped"):
        s = _disk(any_store)
        dest = _clean(path, folder=True) or s.root
        names = _Names(s)
        for name, stream in files:
            target = dest + _clean(name.replace("\\", "/").lstrip("/"))
            if target == dest or target.endswith("/"):
                raise CoreError("invalid_name", "That file name is not valid.", status=400)
            if names.kind(target) == "dir":
                raise CoreError("exists", "%s is a folder there." % name, status=409)
            _make_folders(s, split_item(target)[0], names)
            if note := _put(s, target, stream, new_only=new_only):
                notes.append(note)
            n += 1
        ctx.log_action("files_upload", store=s.label, folder=dest, files=n)
    saved = Saved(n)
    saved.note = " ".join(notes)
    return saved


class _Pipe:
    """A write-only file for zipfile that hands its bytes on as they come."""

    def __init__(self) -> None:
        self.parts: list[bytes] = []

    def write(self, data: bytes) -> int:
        self.parts.append(bytes(data))
        return len(data)

    def flush(self) -> None: ...

    def take(self) -> bytes:
        out, self.parts = b"".join(self.parts), []
        return out


def zip_stream(ctx: OpContext, inp: ItemsInput) -> tuple[str, int, Iterator[bytes]]:
    """A .zip of the selection as (name, bytes of the files in it, chunks), made while it is sent:
    nothing is stored here."""
    members: list[tuple[str, str]] = []
    total = 0
    with _store(ctx, inp.kind, inp.cid, inp.bucket) as s, _errors("Could not read the files"):
        items = _items(inp.items, s)
        for item in items:
            tree = _walk(s, item)
            base = split_item(item)[1]
            total += sum(n for _, n in tree.files)
            members += [(p, base + p[len(item) :]) for p in tree.folders + [f for f, _ in tree.files]]
        if not members:
            raise CoreError("not_found", "There is nothing to download there.", status=404)
        name = split_item(items[0])[1].rstrip("/") if len(items) == 1 else (inp.bucket or "files")
        ctx.log_action("files_zip", store=s.label, items=_some(items), files=len(members))

    def chunks() -> Iterator[bytes]:
        pipe = _Pipe()
        try:
            with (
                _store(ctx, inp.kind, inp.cid, inp.bucket) as s,
                zipfile.ZipFile(pipe, "w", zipfile.ZIP_STORED, allowZip64=True) as z,  # type: ignore[call-overload]
            ):
                for path, inside in members:
                    # No absolute or climbing paths, whatever the files are called.
                    safe = "/".join(p for p in inside.split("/") if p not in ("", ".", ".."))
                    if not safe:
                        continue
                    if inside.endswith("/"):
                        z.writestr(safe + "/", b"")
                        continue
                    body = s.client.get_object(s.bucket, path) if isinstance(s, S3Store) else s.read(path)
                    try:
                        with z.open(zipfile.ZipInfo(safe, time.localtime()[:6]), "w", force_zip64=True) as f:
                            while chunk := body.read(CHUNK):
                                f.write(chunk)
                                yield pipe.take()
                    finally:
                        body.close()
                    yield pipe.take()
            yield pipe.take()
        except (CoreError, S3Error, SFTPError, OSError) as e:
            # The answer has started: breaking it off is the only way to say the zip is not whole.
            log.warning("zip of %s stopped part way: %s", inp.kind, e)
            raise

    return name + ".zip", total, chunks()
