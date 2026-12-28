"""SFTP client operations and connection store (Flask-free)."""

import contextlib
import json
import logging
import os
import posixpath
import re
import secrets
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from opsdesk import remote_hosts, secretbox
from opsdesk.container import Container
from opsdesk.core import terminal
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError
from opsdesk.jsonstate import read_json
from opsdesk.sftpclient import (
    DEMO_FINGERPRINT,
    DEMO_KEY_TYPE,
    HostKeyMismatch,
    MemorySFTP,
    SFTPClient,
    SFTPError,
)

log = logging.getLogger(__name__)
_sftp_lock = threading.Lock()

HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.:-]{0,252}[A-Za-z0-9])?$")
NAME_RE = re.compile(r"^[^/\\\x00]{1,120}$")

_memory: dict[tuple[str, str], MemorySFTP] = {}
# What using a connection can raise; the last two only for a managed server's files.
REMOTE_ERRORS = ("host_key_changed", "sftp_error", "two_factor_required", "not_supported")


def _store_path(container: Container) -> str:
    return container.config.path("sftp-connections.json")


def load_sftp_connections(container: Container) -> dict[str, dict[str, Any]]:
    data = read_json(_store_path(container), {}, log, "SFTP connections", dict)
    out: dict[str, dict[str, Any]] = {}
    for cid, raw in data.items():
        if not isinstance(raw, dict):
            continue
        conn = dict(raw)
        for field in ("password", "private_key", "passphrase"):
            if conn.get(field):
                conn[field] = secretbox.unseal_or_blank(
                    str(conn[field]), "sftp.%s.%s" % (cid, field), container.config.state
                )
        out[str(cid)] = conn
    return out


def save_sftp_connections(container: Container, data: dict[str, dict[str, Any]]) -> None:
    sealed: dict[str, dict[str, Any]] = {}
    for cid, raw in data.items():
        conn = dict(raw)
        for field in ("password", "private_key", "passphrase"):
            if conn.get(field):
                conn[field] = secretbox.seal(
                    str(conn[field]), "sftp.%s.%s" % (cid, field), container.config.state
                )
        sealed[cid] = conn
    path = _store_path(container)
    os.makedirs(os.path.dirname(path), 0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".sftp-")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(sealed, f, indent=1, sort_keys=True)
            f.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def ensure_sftp_connections(container: Container) -> dict[str, dict[str, Any]]:
    conns = load_sftp_connections(container)
    if container.config.backend == "fake" and not conns:
        conns = {
            "demo-sftp": {
                "id": "demo-sftp",
                "name": "demo sftp (demo)",
                "host": "sftp.example.com",
                "port": 22,
                "username": "demo",
                "auth": "password",
                "root_path": "/",
                "fingerprint": DEMO_FINGERPRINT,
                "key_type": DEMO_KEY_TYPE,
                "demo": True,
            }
        }
        save_sftp_connections(container, conns)
    return conns


def get_sftp_connection(container: Container, cid: str) -> dict[str, Any]:
    conn = load_sftp_connections(container).get(cid) or _managed_connection(container, cid)
    if conn is None:
        raise CoreError("not_found", "SFTP connection not found.", status=404)
    return conn


def _managed_connection(container: Container, host_id: str) -> dict[str, Any] | None:
    """A managed server's files, by its host id, with the key OpsDesk manages it with: nothing is saved.
    The same rules as a terminal there, for it reaches as far."""
    host = container.patching.store.get_host(host_id)
    if host is None or host.get("detached") or host["id"] == "local" or host.get("transport") == "app":
        return None
    locked = terminal.locked(container)
    if locked:
        why = "Turn on two-factor sign-in first: this opens all files on your servers."
        if locked != terminal.NEEDS_2FA:
            why = "Files on your servers need a sign-in: this OpsDesk runs without one."
        raise CoreError("two_factor_required", why, status=403)
    if host.get("transport") != "stream":
        why = (
            "The OpsDesk key there only allows updates and health checks. Remove the server and add it again."
        )
        raise CoreError("not_supported", why, status=409)
    demo = container.config.backend == "fake"
    try:
        key = "" if demo else Path(remote_hosts.usable_key(container.config.state)).read_text()
    except (OSError, HelperError) as e:
        raise _err(e, "OpsDesk's key for managed servers") from e
    return {
        "id": str(host["id"]),
        "name": str(host["name"]),
        "host": str(host.get("address") or ""),
        "port": int(host.get("ssh_port") or 22),
        "username": str(host.get("ssh_user") or "root"),
        "auth": "key",
        "private_key": key,
        "root_path": "/",
        "managed": True,
        "fingerprint": DEMO_FINGERPRINT if demo else str(host.get("host_key_sha256") or ""),
        "key_type": str(host.get("host_key_type") or ""),
        # Ask the server for the pinned key only: another of its keys would look like a changed one.
        "pin_type": str(host.get("host_key_type") or ""),
    }


def _client_from_conn(container: Container, conn: dict[str, Any]) -> Any:
    if container.config.backend == "fake" or conn.get("demo"):
        key = (container.config.state, str(conn.get("id") or "probe"))
        if key not in _memory:
            _memory[key] = MemorySFTP(seed=True)
        return _memory[key]
    return SFTPClient(
        str(conn.get("host") or ""),
        int(conn.get("port") or 22),
        str(conn.get("username") or "root"),
        password=str(conn.get("password") or ""),
        private_key=str(conn.get("private_key") or ""),
        passphrase=str(conn.get("passphrase") or ""),
        key_type=str(conn.get("pin_type") or ""),
        root=_norm_root(str(conn.get("root_path") or "/")),
    )


def _err(e: Exception, what: str = "") -> CoreError:
    if isinstance(e, HostKeyMismatch):
        return CoreError("host_key_changed", str(e), status=409)
    msg = "%s: %s" % (what, e) if what else str(e)
    return CoreError("sftp_error", msg[-500:], status=502)


def _norm_root(raw: str) -> str:
    root = (raw or "/").strip() or "/"
    if not root.startswith("/"):
        raise CoreError("invalid_input", "The root folder must be an absolute path.", status=400)
    root = posixpath.normpath(root)
    return root if root.startswith("/") else "/"


def _full_path(conn: dict[str, Any], path: str) -> str:
    root = _norm_root(str(conn.get("root_path") or "/"))
    raw = (path or "").strip()
    if not raw or raw == "/":
        return root
    full = raw if raw.startswith("/") else posixpath.join(root, raw)
    full = posixpath.normpath(full)
    if not full.startswith("/"):
        full = "/" + full
    if root != "/" and full != root and not full.startswith(root + "/"):
        raise CoreError("invalid_input", "That path is outside this connection's root folder.", status=400)
    return full


@contextlib.contextmanager
def _session(container: Container, conn: dict[str, Any]):
    client = _client_from_conn(container, conn)
    try:
        client.connect(expected_fingerprint=str(conn.get("fingerprint") or ""))
        yield client
    except CoreError:
        raise
    except Exception as e:  # noqa: BLE001
        raise _err(e) from e
    finally:
        with contextlib.suppress(Exception):
            client.close()


def _safe_conn(conn: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(conn.get("id") or ""),
        "name": str(conn.get("name") or conn.get("id") or ""),
        "host": str(conn.get("host") or ""),
        "port": int(conn.get("port") or 22),
        "username": str(conn.get("username") or ""),
        "root_path": str(conn.get("root_path") or "/"),
        "auth": str(conn.get("auth") or "password"),
        "fingerprint": str(conn.get("fingerprint") or ""),
        "key_type": str(conn.get("key_type") or ""),
        "demo": bool(conn.get("demo")),
        "has_password": bool(conn.get("password")),
        "has_key": bool(conn.get("private_key")),
        "managed": bool(conn.get("managed")),
    }


def _crumbs(path: str, root: str = "/") -> list[dict[str, str]]:
    rel = path
    if root != "/" and path.startswith(root):
        rel = path[len(root) :]
    parts = [p for p in rel.split("/") if p]
    out, acc = [], root.rstrip("/")
    for part in parts:
        acc += "/" + part
        out.append({"name": part, "path": acc})
    return out


@dataclass(frozen=True)
class SftpConnectionsInput:
    pass


@dataclass(frozen=True)
class SftpConnectionsResult:
    connections: list[dict[str, Any]]


@dataclass(frozen=True)
class SftpConnIdInput:
    cid: str


@dataclass(frozen=True)
class SftpConnResult:
    conn: dict[str, Any]


@operation(
    "sftp.connections",
    mode="read",
    summary="List saved SFTP connections without their credentials.",
    input_type=SftpConnectionsInput,
    output_type=SftpConnectionsResult,
)
def connections(ctx: OpContext, _inp: SftpConnectionsInput) -> SftpConnectionsResult:
    conns = ensure_sftp_connections(ctx.container)
    rows = [_safe_conn(c) for c in conns.values()]
    rows.sort(key=lambda c: c["name"].lower())
    return SftpConnectionsResult(connections=rows)


@operation(
    "sftp.connection",
    mode="read",
    summary="Read one saved SFTP connection without its credentials.",
    input_type=SftpConnIdInput,
    output_type=SftpConnResult,
    errors=("not_found", "two_factor_required", "not_supported"),
)
def connection(ctx: OpContext, inp: SftpConnIdInput) -> SftpConnResult:
    return SftpConnResult(conn=_safe_conn(get_sftp_connection(ctx.container, inp.cid)))


@dataclass(frozen=True)
class SftpConnectInput:
    host: str = ""
    port: str = "22"
    username: str = ""
    auth: str = "password"
    password: str = ""
    private_key: str = ""
    passphrase: str = ""
    root_path: str = "/"
    name: str = ""
    fingerprint: str = ""
    cid: str = ""


@dataclass(frozen=True)
class SftpConnectResult:
    cid: str
    name: str
    host: str
    port: int
    username: str
    root_path: str
    fingerprint: str
    key_type: str
    saved: bool
    needs_confirm: bool


@operation(
    "sftp.connect",
    mode="write",
    summary="Test and save an SFTP connection after confirming its host-key fingerprint.",
    input_type=SftpConnectInput,
    output_type=SftpConnectResult,
    errors=(
        "not_found",
        "invalid_input",
        "missing_credentials",
        "host_key_changed",
        "sftp_error",
    ),
)
def sftp_connect(ctx: OpContext, inp: SftpConnectInput) -> SftpConnectResult:
    c = ctx.container
    existing = load_sftp_connections(c).get(inp.cid) if inp.cid else None
    if inp.cid and existing is None:
        raise CoreError("not_found", "SFTP connection not found.", status=404)
    host = (inp.host or (existing or {}).get("host") or "").strip()
    if not HOST_RE.match(host):
        raise CoreError("invalid_input", "Enter the server's host name or address.", status=400)
    try:
        port = int(inp.port or (existing or {}).get("port") or 22)
    except ValueError:
        port = 0
    if not 1 <= port <= 65535:
        raise CoreError("invalid_input", "The port must be a number from 1 to 65535.", status=400)
    username = (inp.username or (existing or {}).get("username") or "").strip()
    if not username:
        raise CoreError("invalid_input", "Enter the SFTP username.", status=400)
    auth = inp.auth or (existing or {}).get("auth") or "password"
    if auth not in ("password", "key"):
        raise CoreError("invalid_input", "Choose password or private key sign-in.", status=400)
    # The saved password or key is only for the server it was typed for, never for a changed address.
    same = (
        existing
        if existing and (existing.get("host"), int(existing.get("port") or 22)) == (host, port)
        else {}
    )
    password = inp.password or str(same.get("password") or "")
    private_key = inp.private_key or str(same.get("private_key") or "")
    passphrase = inp.passphrase or str(same.get("passphrase") or "")
    if auth == "password" and not password:
        raise CoreError("missing_credentials", "Enter the password for this SFTP account.", status=400)
    if auth == "key" and not private_key.strip():
        raise CoreError("missing_credentials", "Paste the private key for this SFTP account.", status=400)
    root_path = _norm_root(inp.root_path or str((existing or {}).get("root_path") or "/"))
    name = (inp.name or (existing or {}).get("name") or host)[:60]
    cid = inp.cid or "s-" + secrets.token_hex(4)
    candidate: dict[str, Any] = {
        "id": cid,
        "name": name,
        "host": host,
        "port": port,
        "username": username,
        "auth": auth,
        "password": password,
        "private_key": private_key,
        "passphrase": passphrase,
        "root_path": root_path,
        "fingerprint": "",
        "key_type": "",
        "demo": False,
    }
    probe = _client_from_conn(c, candidate)
    try:
        if inp.fingerprint:
            probe.connect(expected_fingerprint=inp.fingerprint)
            kt = str(getattr(probe, "key_type", "") or "")
            try:
                probe.listdir(root_path)
            except Exception as e:  # noqa: BLE001
                raise _err(e, "Could not read %s" % root_path) from e
        else:
            # First look: read the host key only; the password or key is not sent yet.
            probe.connect(expected_fingerprint="", allow_unknown=True)
            return SftpConnectResult(
                cid="",
                name=name,
                host=host,
                port=port,
                username=username,
                root_path=root_path,
                fingerprint=str(getattr(probe, "fingerprint", "") or ""),
                key_type=str(getattr(probe, "key_type", "") or ""),
                saved=False,
                needs_confirm=True,
            )
    except CoreError:
        raise
    except Exception as e:  # noqa: BLE001
        raise _err(e) from e
    finally:
        with contextlib.suppress(Exception):
            probe.close()
    candidate["fingerprint"], candidate["key_type"] = inp.fingerprint, kt
    with _sftp_lock:
        data = load_sftp_connections(c)
        data[cid] = candidate
        save_sftp_connections(c, data)
    ctx.log_action("sftp_connect", name=name, host=host, port=port, conn=username)
    return SftpConnectResult(
        cid=cid,
        name=name,
        host=host,
        port=port,
        username=username,
        root_path=root_path,
        fingerprint=inp.fingerprint,
        key_type=kt,
        saved=True,
        needs_confirm=False,
    )


@operation(
    "sftp.forget",
    mode="write",
    summary="Remove a saved SFTP connection from OpsDesk.",
    input_type=SftpConnIdInput,
    output_type=SftpConnResult,
    errors=("not_found",),
)
def sftp_forget(ctx: OpContext, inp: SftpConnIdInput) -> SftpConnResult:
    c = ctx.container
    with _sftp_lock:
        data = load_sftp_connections(c)
        conn = data.pop(inp.cid, None)  # saved ones only: a managed server is not forgotten here
        if conn is None:
            raise CoreError("not_found", "SFTP connection not found.", status=404)
        save_sftp_connections(c, data)
    _memory.pop((c.config.state, inp.cid), None)
    ctx.log_action("sftp_forget", name=str(conn.get("name") or ""), conn=str(conn.get("username") or ""))
    return SftpConnResult(conn=_safe_conn(conn))


@dataclass(frozen=True)
class SftpBrowseInput:
    cid: str
    path: str = ""


@dataclass(frozen=True)
class SftpBrowseResult:
    cid: str
    conn: dict[str, Any]
    path: str
    parent: str
    entries: list[dict[str, Any]]
    crumbs: list[dict[str, str]]


@operation(
    "sftp.browse",
    mode="read",
    summary="List one SFTP folder with file details and breadcrumbs.",
    input_type=SftpBrowseInput,
    output_type=SftpBrowseResult,
    errors=("not_found", "invalid_input", *REMOTE_ERRORS),
)
def sftp_browse(ctx: OpContext, inp: SftpBrowseInput) -> SftpBrowseResult:
    c = ctx.container
    conn = get_sftp_connection(c, inp.cid)
    path = _full_path(conn, inp.path)
    with _session(c, conn) as client:
        try:
            st = client.stat(path)
            if st.get("kind") != "dir":
                raise CoreError("invalid_input", "%s is a file, not a folder." % path, status=400)
            entries = client.listdir(path)
        except CoreError:
            raise
        except SFTPError as e:
            raise _err(e, "Could not list %s" % path) from e
    entries.sort(key=lambda e: (0 if e.get("kind") == "dir" else 1, str(e.get("name") or "").lower()))
    root = _norm_root(str(conn.get("root_path") or "/"))
    parent = posixpath.dirname(path.rstrip("/") or "/") or "/"
    if path == "/" or path == root:
        parent = path
    return SftpBrowseResult(
        cid=inp.cid,
        conn=_safe_conn(conn),
        path=path,
        parent=parent,
        entries=entries,
        crumbs=_crumbs(path, _norm_root(str(conn.get("root_path") or "/"))),
    )


@dataclass(frozen=True)
class SftpMkdirInput:
    cid: str
    path: str
    name: str


@dataclass(frozen=True)
class SftpPathResult:
    cid: str
    path: str


@operation(
    "sftp.mkdir",
    mode="write",
    summary="Create a folder on an SFTP server.",
    input_type=SftpMkdirInput,
    output_type=SftpPathResult,
    errors=("not_found", "invalid_input", *REMOTE_ERRORS),
)
def sftp_mkdir(ctx: OpContext, inp: SftpMkdirInput) -> SftpPathResult:
    c = ctx.container
    conn = get_sftp_connection(c, inp.cid)
    name = (inp.name or "").strip()
    if not NAME_RE.match(name) or name in (".", ".."):
        raise CoreError("invalid_input", "Give the folder a valid name.", status=400)
    parent = _full_path(conn, inp.path)
    target = posixpath.join(parent, name)
    with _session(c, conn) as client:
        try:
            client.mkdir(target)
        except SFTPError as e:
            raise _err(e, "Could not create the folder") from e
    ctx.log_action("sftp_mkdir", path=target, conn=conn.get("username"))
    return SftpPathResult(cid=inp.cid, path=target)


@dataclass(frozen=True)
class SftpRenameInput:
    cid: str
    path: str
    new_path: str


@operation(
    "sftp.rename",
    mode="write",
    summary="Rename or move a file or folder on an SFTP server.",
    input_type=SftpRenameInput,
    output_type=SftpPathResult,
    errors=("not_found", "invalid_input", *REMOTE_ERRORS),
)
def sftp_rename(ctx: OpContext, inp: SftpRenameInput) -> SftpPathResult:
    c = ctx.container
    conn = get_sftp_connection(c, inp.cid)
    old = _full_path(conn, inp.path)
    new = _full_path(conn, inp.new_path)
    if old == new:
        raise CoreError("invalid_input", "The new path is the same as the old one.", status=400)
    with _session(c, conn) as client:
        try:
            if client.stat(old).get("kind") == "dir" and new.startswith(old.rstrip("/") + "/"):
                raise CoreError("invalid_input", "A folder cannot be moved inside itself.", status=400)
            client.rename(old, new)
        except CoreError:
            raise
        except SFTPError as e:
            raise _err(e, "Could not rename") from e
    ctx.log_action("sftp_rename", path=old, to=new, conn=conn.get("username"))
    return SftpPathResult(cid=inp.cid, path=new)


@dataclass(frozen=True)
class SftpDeleteInput:
    cid: str
    path: str
    confirm: str = ""


@dataclass(frozen=True)
class SftpDeleteResult:
    cid: str
    path: str
    deleted: int


def _delete_tree(client: Any, path: str) -> int:
    st = client.stat(path)
    if st.get("kind") != "dir":
        client.remove_file(path)
        return 1
    n = 0
    for entry in client.listdir(path):
        n += _delete_tree(client, str(entry["path"]))
    client.rmdir(path)
    return n + 1


@operation(
    "sftp.delete",
    mode="write",
    summary="Delete a file or folder on an SFTP server after typed confirmation.",
    input_type=SftpDeleteInput,
    output_type=SftpDeleteResult,
    errors=("not_found", "invalid_input", "confirmation_mismatch", *REMOTE_ERRORS),
)
def sftp_delete(ctx: OpContext, inp: SftpDeleteInput) -> SftpDeleteResult:
    c = ctx.container
    conn = get_sftp_connection(c, inp.cid)
    path = _full_path(conn, inp.path)
    root = _norm_root(str(conn.get("root_path") or "/"))
    if path == root or path == "/":
        raise CoreError("invalid_input", "The root folder cannot be deleted.", status=400)
    name = posixpath.basename(path.rstrip("/"))
    if (inp.confirm or "") != name:
        raise CoreError("confirmation_mismatch", "Type the file or folder name to confirm.", status=400)
    with _session(c, conn) as client:
        try:
            n = _delete_tree(client, path)
        except SFTPError as e:
            raise _err(e, "Could not delete") from e
    ctx.log_action("sftp_delete", path=path, deleted=n, conn=conn.get("username"))
    return SftpDeleteResult(cid=inp.cid, path=path, deleted=n)


@dataclass(frozen=True)
class SftpChmodInput:
    cid: str
    path: str
    mode: str


@dataclass(frozen=True)
class SftpChmodResult:
    cid: str
    path: str
    mode: str


@operation(
    "sftp.chmod",
    mode="write",
    summary="Change the Unix permissions of a file or folder on an SFTP server.",
    input_type=SftpChmodInput,
    output_type=SftpChmodResult,
    errors=("not_found", "invalid_input", *REMOTE_ERRORS),
)
def sftp_chmod(ctx: OpContext, inp: SftpChmodInput) -> SftpChmodResult:
    c = ctx.container
    conn = get_sftp_connection(c, inp.cid)
    path = _full_path(conn, inp.path)
    mode = (inp.mode or "").strip()
    if not re.fullmatch(r"[0-7]{3,4}", mode):
        raise CoreError("invalid_input", "Permissions must be octal, such as 0644.", status=400)
    with _session(c, conn) as client:
        try:
            client.chmod(path, int(mode, 8))
        except SFTPError as e:
            raise _err(e, "Could not change permissions") from e
    ctx.log_action("sftp_chmod", path=path, mode=mode, conn=conn.get("username"))
    return SftpChmodResult(cid=inp.cid, path=path, mode=mode)


@dataclass(frozen=True)
class SftpCopyInput:
    cid: str
    path: str
    dest_path: str


@operation(
    "sftp.copy",
    mode="write",
    summary="Copy a file or folder on an SFTP server.",
    input_type=SftpCopyInput,
    output_type=SftpPathResult,
    errors=("not_found", "invalid_input", *REMOTE_ERRORS),
)
def sftp_copy(ctx: OpContext, inp: SftpCopyInput) -> SftpPathResult:
    c = ctx.container
    conn = get_sftp_connection(c, inp.cid)
    src = _full_path(conn, inp.path)
    dst = _full_path(conn, inp.dest_path)
    if src == dst or dst.startswith(src.rstrip("/") + "/"):
        raise CoreError("invalid_input", "Choose a destination outside the source.", status=400)

    def copy_tree(client: Any, a: str, b: str) -> None:
        if client.stat(a).get("kind") == "dir":
            client.mkdir(b)
            for entry in client.listdir(a):
                copy_tree(client, str(entry["path"]), posixpath.join(b, str(entry["name"])))
        else:
            client.copy(a, b)

    with _session(c, conn) as client:
        try:
            copy_tree(client, src, dst)
        except SFTPError as e:
            raise _err(e, "Could not copy") from e
    ctx.log_action("sftp_copy", path=src, to=dst, conn=conn.get("username"))
    return SftpPathResult(cid=inp.cid, path=dst)


@dataclass(frozen=True)
class SftpPathInput:
    cid: str
    path: str


@dataclass(frozen=True)
class SftpMetaResult:
    cid: str
    entry: dict[str, Any]


@operation(
    "sftp.stat",
    mode="read",
    summary="Read one SFTP file or folder's size, permissions and modification time.",
    input_type=SftpPathInput,
    output_type=SftpMetaResult,
    errors=("not_found", "invalid_input", *REMOTE_ERRORS),
)
def sftp_stat(ctx: OpContext, inp: SftpPathInput) -> SftpMetaResult:
    c = ctx.container
    conn = get_sftp_connection(c, inp.cid)
    path = _full_path(conn, inp.path)
    with _session(c, conn) as client:
        try:
            entry = client.stat(path)
        except SFTPError as e:
            raise _err(e, "Could not read the file details") from e
    return SftpMetaResult(cid=inp.cid, entry=entry)


def sftp_open_object(
    container: Container, cid: str, path: str, offset: int = 0
) -> tuple[Any, dict[str, Any]]:
    conn = get_sftp_connection(container, cid)
    target = _full_path(conn, path)
    client = None
    try:
        client = _client_from_conn(container, conn)
        client.connect(expected_fingerprint=str(conn.get("fingerprint") or ""))
        entry = client.stat(target)
        kind = client.target_kind(target) if entry.get("kind") == "link" else entry.get("kind")
        if kind != "file":
            raise CoreError("invalid_input", "%s is not a file." % target, status=400)
        if entry.get("kind") == "link":
            entry = client.stat(target, follow=True)
        handle = client.open_read(target, offset) if offset else client.open_read(target)
        return handle, entry
    except CoreError:
        if client is not None:
            with contextlib.suppress(Exception):
                client.close()
        raise
    except Exception as e:  # noqa: BLE001
        if client is not None:
            with contextlib.suppress(Exception):
                client.close()
        raise _err(e, "Could not download %s" % target) from e
