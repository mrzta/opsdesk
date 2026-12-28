"""SFTP client and in-memory stand-in (Paramiko for real servers, stdlib for the demo).

Connections are verified with a pinned SHA-256 host-key fingerprint before any credentials are
sent; passwords and private keys are sealed by the caller and never appear in this module's logs.
"""

import base64
import hashlib
import io
import logging
import posixpath
import secrets
import shlex
import socket
import stat
import threading
import time
from collections.abc import Callable
from typing import Any

log = logging.getLogger(__name__)

# 32 KiB reads asked for in advance: about 2 MiB, however big the file is.
READ_AHEAD = 64
# 32 KiB writes sent before their replies: 2 MiB in flight, enough for 100 MB/s on a line 20 ms away.
# More would only fill buffers. A copy reads and writes on two channels, so neither waits for the other.
WRITE_AHEAD = 64
CHUNK = 256 * 1024
# Whether a server runs commands for a user ("host:port:user" -> bool), asked once per process.
_runs_commands: dict[str, bool] = {}
_runs_lock = threading.Lock()


class Stopped(Exception):  # noqa: N818 - not an error: the user asked for it
    """The caller asked a copy to stop."""


DEMO_FINGERPRINT = "SHA256:demo-sftp-host-key"
DEMO_KEY_TYPE = "ssh-ed25519"


class SFTPError(Exception):
    """An SFTP operation failed."""


class HostKeyMismatch(SFTPError):
    """The server presented a host key different from the pinned one."""


def fingerprint_of(key):
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def _entry(path, st, name=None, link_target=""):
    mode = st.st_mode
    kind = (
        "dir"
        if stat.S_ISDIR(mode)
        else "link"
        if stat.S_ISLNK(mode)
        else "file"
        if stat.S_ISREG(mode)
        else "other"
    )
    return {
        "name": name if name is not None else posixpath.basename(path.rstrip("/")) or "/",
        "path": path,
        "kind": kind,
        "size": int(getattr(st, "st_size", 0)),
        "modified": int(getattr(st, "st_mtime", 0)),
        "mode": stat.filemode(mode),
        "mode_oct": "%04o" % (mode & 0o7777),
        "uid": int(getattr(st, "st_uid", 0)),
        "gid": int(getattr(st, "st_gid", 0)),
        "link_target": link_target,
    }


class SFTPClient:
    """One short-lived Paramiko SFTP session."""

    def __init__(
        self,
        host,
        port=22,
        username="root",
        password="",
        private_key="",
        passphrase="",
        timeout=15,
        key_type="",
        root="/",
    ):
        self.host = host
        self.port = int(port)
        self.username = username
        self.password = password
        self.private_key = private_key
        self.passphrase = passphrase
        self.timeout = float(timeout)
        self.transport = None
        self.sftp: Any = None
        self.root = root
        self.pinned_type = key_type
        self.fingerprint = ""
        self.key_type = ""

    def _ask_for_pinned_type(self, transport):
        """Limit the host key types to the pinned one; an unknown or no type changes nothing."""
        if not self.pinned_type:
            return
        rsa = ("rsa-sha2-512", "rsa-sha2-256", "ssh-rsa")  # one RSA key, three signatures
        wanted = rsa if self.pinned_type == "ssh-rsa" else (self.pinned_type,)
        options = transport.get_security_options()
        usable = [name for name in options.key_types if name in wanted]
        if usable:
            options.key_types = usable

    def _pkey(self):
        import paramiko

        text = self.private_key or ""
        if not text.strip():
            return None
        password = self.passphrase or None
        errors = []
        for cls in ("RSAKey", "ECDSAKey", "Ed25519Key", "DSSKey"):
            key_cls = getattr(paramiko, cls, None)
            if key_cls is None:
                continue
            try:
                return key_cls.from_private_key(io.StringIO(text), password=password)
            except Exception as e:  # noqa: BLE001 - try every key type; report the last error
                errors.append(str(e))
        raise SFTPError("Could not read the private key: %s" % (errors[-1] if errors else "invalid key"))

    def connect(self, expected_fingerprint="", allow_unknown=False):
        import paramiko

        sock = None
        transport = None
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            transport = paramiko.Transport(sock)
            sock = None
            self._ask_for_pinned_type(transport)
            transport.start_client(timeout=self.timeout)
            host_key = transport.get_remote_server_key()
            fp, key_type = fingerprint_of(host_key), host_key.get_name()
            if expected_fingerprint and fp != expected_fingerprint:
                raise HostKeyMismatch(
                    "The server presented a different host key (%s %s); refusing to connect." % (key_type, fp)
                )
            if not expected_fingerprint and not allow_unknown:
                raise HostKeyMismatch("The server host key is not verified.")
            self.fingerprint, self.key_type = fp, key_type
            if not expected_fingerprint and allow_unknown:
                # Only fetch the host key now: credentials are sent after the user confirms it.
                self.transport = transport
                transport = None
                return self
            pkey = self._pkey()
            try:
                if pkey is not None:
                    transport.auth_publickey(self.username, pkey)
                else:
                    transport.auth_password(self.username, self.password)
            except paramiko.AuthenticationException as e:
                raise SFTPError("Sign-in refused: check the username and password or key.") from e
            sftp = paramiko.SFTPClient.from_transport(transport)
            if sftp is None:
                raise SFTPError("The server refused the SFTP subsystem.")
            sftp.get_channel().settimeout(max(self.timeout, 60))
            self.transport, self.sftp = transport, sftp
            transport = None
            return self
        except SFTPError:
            if transport is not None:
                transport.close()
            if sock is not None:
                sock.close()
            raise
        except (paramiko.SSHException, OSError) as e:
            if transport is not None:
                transport.close()
            if sock is not None:
                sock.close()
            raise SFTPError("Could not connect to %s:%s: %s" % (self.host, self.port, e)) from e

    def channel(self):
        """Another SFTP channel on this connection, for another thread, without signing in again.
        Closing it leaves the connection open."""
        import copy

        import paramiko

        try:
            sftp = paramiko.SFTPClient.from_transport(self.transport)
            if sftp is None:
                raise SFTPError("The server refused another SFTP channel.")
            sftp.get_channel().settimeout(max(self.timeout, 60))
        except (paramiko.SSHException, OSError, EOFError) as e:
            raise SFTPError("Could not open a channel to %s:%s: %s" % (self.host, self.port, e)) from e
        twin = copy.copy(self)
        twin.sftp, twin.transport = sftp, None
        return twin

    def alive(self):
        return self.transport is not None and self.transport.is_active()

    def close(self):
        import contextlib

        if self.sftp is not None:
            with contextlib.suppress(Exception):
                self.sftp.close()
            self.sftp = None
        if self.transport is not None:
            with contextlib.suppress(Exception):
                self.transport.close()
            self.transport = None

    def _err(self, e, what):
        if isinstance(e, SFTPError):
            return e
        return SFTPError("%s: %s" % (what, e))

    def _inside(self, path, itself=False):
        """Refuse a link that leads out of this connection's root folder (someone else may have made it).
        With `itself` the last step is not followed: a link is looked at, moved or deleted as itself."""
        if self.root == "/":
            return
        root = self.sftp.normalize(self.root)
        if root == "/" or path.rstrip("/") == self.root.rstrip("/"):
            return
        folder = posixpath.dirname(path.rstrip("/")) or "/"
        try:
            real = self.sftp.normalize(folder if itself else path)
        except OSError:
            if itself or self._lkind(path):  # the folder is missing, or a link leads nowhere
                raise
            real = self.sftp.normalize(folder)  # a new file: its folder counts
        if real != root and not real.startswith(root.rstrip("/") + "/"):
            raise SFTPError("%s leads outside this connection's root folder." % path)

    def stat(self, path, follow=False):
        try:
            self._inside(path, itself=not follow)
            return _entry(path, self.sftp.stat(path) if follow else self.sftp.lstat(path))
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not read %s" % path) from e

    def listdir(self, path):
        try:
            self._inside(path)
            attrs = self.sftp.listdir_attr(path)
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not list %s" % path) from e
        out = []
        for a in attrs:
            full = posixpath.join(path.rstrip("/") or "/", a.filename)
            link = ""
            if stat.S_ISLNK(a.st_mode):
                try:
                    link = self.sftp.readlink(full)
                except Exception:  # noqa: BLE001 - optional detail
                    link = ""
            out.append(_entry(full, a, name=a.filename, link_target=link))
        return out

    def mkdir(self, path):
        try:
            self._inside(path, itself=True)
            self.sftp.mkdir(path)
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not create %s" % path) from e

    def rename(self, old, new):
        try:
            self._inside(old, itself=True)
            self._inside(new, itself=True)
            self.sftp.rename(old, new)
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not rename %s" % old) from e

    def replace(self, old, new):
        """Rename over whatever file is there. Plain SFTP refuses that, so on servers without the
        OpenSSH extension the old file is moved aside, and removed only once the new one is there."""
        try:
            self._inside(old, itself=True)
            self._inside(new, itself=True)
            self.sftp.posix_rename(old, new)
        except OSError as e:
            if e.errno is not None:
                raise self._err(e, "Could not rename %s" % old) from e
            try:
                self._inside(old, itself=True)
                self._inside(new, itself=True)
                aside = ""
                if self._lkind(new) in ("file", "link"):
                    aside = posixpath.join(posixpath.dirname(new), ".opsdesk-%s.old" % secrets.token_hex(6))
                    self.sftp.rename(new, aside)
                try:
                    self.sftp.rename(old, new)
                except Exception as failed:
                    if aside:
                        try:
                            self.sftp.rename(aside, new)
                        except Exception:  # noqa: BLE001 - say where it is now
                            raise SFTPError(
                                "Could not rename %s: %s. The old file is kept as %s." % (old, failed, aside)
                            ) from failed
                    raise
                if aside:
                    try:
                        self.sftp.remove(aside)
                    except Exception as left:  # noqa: BLE001 - the new file is in place
                        log.warning("SFTP %s: could not remove %s: %s", self.host, aside, left)
            except Exception as e2:  # noqa: BLE001
                raise self._err(e2, "Could not rename %s" % old) from e2

    def _lkind(self, path):
        try:
            return _entry(path, self.sftp.lstat(path))["kind"]
        except FileNotFoundError:
            return ""

    @staticmethod
    def is_missing(e):
        return isinstance(e.__cause__, FileNotFoundError)

    def true_path(self, path):
        try:
            self._inside(path)
            return self.sftp.normalize(path)
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not read %s" % path) from e

    def real_file(self, path):
        """The file a link leads to, written under this connection's root folder; refused when it leads
        out of it, or to no file."""
        name = posixpath.basename(path)
        at = path
        try:
            for _ in range(40):
                folder = self.sftp.normalize(posixpath.dirname(at) or "/")
                at = posixpath.join(folder, posixpath.basename(at))
                mode = self.sftp.lstat(at).st_mode
                if not stat.S_ISLNK(mode):
                    break
                at = posixpath.join(folder, self.sftp.readlink(at))
            else:
                raise SFTPError("%s is a link that goes round in a circle." % name)
            if not stat.S_ISREG(mode):
                raise SFTPError("%s is a link that does not lead to a file." % name)
            root = self.sftp.normalize(self.root)
        except FileNotFoundError as e:
            raise SFTPError("%s is a link that leads nowhere." % name) from e
        except OSError as e:
            raise self._err(e, "Could not follow the link %s" % name) from e
        if root != "/" and not at.startswith(root.rstrip("/") + "/"):
            raise SFTPError("%s is a link that leads outside this connection's root folder." % name)
        return at if root == self.root else posixpath.join(self.root, posixpath.relpath(at, root))

    def chown(self, path, uid, gid):
        try:
            self._inside(path)
            self.sftp.chown(path, uid, gid)
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not change the owner of %s" % path) from e

    def target_kind(self, path):
        """What a path is once links are followed; "link" when that leads nowhere."""
        try:
            self._inside(path)
            return _entry(path, self.sftp.stat(path))["kind"]
        except FileNotFoundError, PermissionError:
            return "link"
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not read %s" % path) from e

    def open_file(self, path):
        """Like open_read, but the session stays open for the next file."""
        try:
            self._inside(path)
            f = self.sftp.open(path, "rb")
            f.prefetch(max_concurrent_requests=READ_AHEAD)
            return f
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not read %s" % path) from e

    def remove_file(self, path):
        try:
            self._inside(path, itself=True)
            self.sftp.remove(path)
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not delete %s" % path) from e

    def rmdir(self, path):
        try:
            self._inside(path, itself=True)
            self.sftp.rmdir(path)
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not delete folder %s" % path) from e

    def chmod(self, path, mode):
        try:
            self._inside(path)
            self.sftp.chmod(path, mode)
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not change permissions on %s" % path) from e

    def open_read(self, path, offset=0):
        try:
            self._inside(path)
            f = self.sftp.open(path, "rb")
            if offset:
                f.seek(offset)
                size = f.stat().st_size
                if size > offset:  # paramiko's prefetch takes where to stop, not how much
                    f.prefetch(size, max_concurrent_requests=READ_AHEAD)
            else:
                f.prefetch(max_concurrent_requests=READ_AHEAD)
            return _ReadHandle(self, f)
        except Exception as e:  # noqa: BLE001
            self.close()
            raise self._err(e, "Could not download %s" % path) from e

    def size(self, path):
        """A file's size in bytes; None when it is not there."""
        try:
            self._inside(path)
            return int(self.sftp.stat(path).st_size or 0)
        except FileNotFoundError:
            return None
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not read %s" % path) from e

    def open_write(self, path, offset=0):
        """A writer for a file from `offset` (the file must hold that much); close() waits for the server."""
        try:
            self._inside(path)
            f = self.sftp.open(path, "r+b" if offset else "wb")
            return _Writer(f, offset)
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not write %s" % path) from e

    def open_at(self, path, offset=0):
        """A file to read from `offset` on, with its next 2 MiB asked for in advance."""
        try:
            self._inside(path)
            f = self.sftp.open(path, "rb")
            if offset:
                f.seek(offset)
            size = f.stat().st_size
            if size > offset:  # paramiko's prefetch takes where to stop, not how much
                f.prefetch(size, max_concurrent_requests=READ_AHEAD)
            return f
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not read %s" % path) from e

    def upload_stream(self, path, stream):
        try:
            w = self.open_write(path)
            try:
                while chunk := stream.read(CHUNK):
                    w.write(chunk)
            finally:
                w.close()
            return w.written
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not upload %s" % path) from e

    def _second_channel(self):
        import paramiko

        sftp = paramiko.SFTPClient.from_transport(self.transport)
        if sftp is None:
            raise SFTPError("The server refused a second SFTP channel.")
        sftp.get_channel().settimeout(max(self.timeout, 60))
        return sftp

    def copy(
        self,
        src,
        dst,
        progress: Callable[[int], None] | None = None,
        stop: Callable[[], bool] | None = None,
    ):
        """Copy a file on this server: with its own `cp` when it runs commands for us, otherwise
        through here. `progress(bytes)` hears how far it is; `stop()` returning true ends it (Stopped)."""
        try:
            # Check both sides before anything is opened: the shell `cp` fallback and the
            # second channel below both read and write as the account itself.
            self._inside(src)
            self._inside(dst)
            if self.remote_copy(src, dst, progress, stop):
                return
            reader = self._second_channel()
            try:
                with reader.open(src, "rb") as rf:
                    rf.prefetch(max_concurrent_requests=READ_AHEAD)
                    w = self.open_write(dst)
                    try:
                        while chunk := rf.read(CHUNK):
                            if stop and stop():
                                raise Stopped()
                            w.write(chunk)
                            if progress:
                                progress(w.written)
                    finally:
                        w.close()
            finally:
                reader.close()
        except Stopped:
            raise
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not copy %s" % src) from e

    def _key(self):
        return "%s:%s:%s" % (self.host, self.port, self.username)

    def remote_copy(self, src, dst, progress=None, stop=None, wait_start=10.0):
        """Run `cp` on the server, so the bytes never travel. False when this server doesn't run our
        commands (an SFTP-only account, another shell) or sees other paths than SFTP does (a chroot):
        then the caller copies through here. Paths are quoted; a name never becomes shell syntax."""
        try:
            self._inside(src)
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not read %s" % src) from e
        try:
            self._inside(dst)
        except Exception as e:  # noqa: BLE001
            raise self._err(e, "Could not write %s" % dst) from e
        if self.transport is None or _runs_commands.get(self._key()) is False:
            return False
        a, b = shlex.quote(src), shlex.quote(dst)
        command = (
            "printf opsdesk-; test -f %s || { printf missing; exit 3; }; "
            "cp -- %s %s && printf copied" % (a, a, b)
        )
        try:
            chan = self.transport.open_session(timeout=self.timeout)
            # A terminal: when the channel closes (Stop), the server hangs the copy up.
            chan.get_pty(width=200)
            chan.exec_command(command)
        except Exception as e:  # noqa: BLE001 - refused: no commands for this account
            log.info("SFTP %s runs no commands (%s): copying through OpsDesk", self.host, type(e).__name__)
            with _runs_lock:
                _runs_commands[self._key()] = False
            return False
        out = b""
        started = time.monotonic()
        last = 0.0
        try:
            chan.settimeout(0.5)
            while True:
                if stop and stop():
                    raise Stopped()
                try:
                    data = chan.recv(4096)
                    if data:
                        out += data
                        if len(out) > 65536:
                            out = out[:16] + out[-65520:]
                    if not data:
                        if chan.exit_status_ready():
                            break
                        time.sleep(0.2)
                except TimeoutError:
                    pass
                if not out.startswith(b"opsdesk-"[: len(out)]) or (
                    len(out) < 8 and time.monotonic() - started > wait_start
                ):
                    log.info("SFTP %s did not run our command: copying through OpsDesk", self.host)
                    with _runs_lock:
                        _runs_commands[self._key()] = False
                    return False
                if progress and time.monotonic() - last >= 1:
                    last = time.monotonic()
                    size = self.size(dst)
                    if size is not None:
                        progress(size)
            status = chan.recv_exit_status()
        finally:
            chan.close()
        text = out.decode("utf-8", "replace")
        if text.startswith("opsdesk-missing"):
            log.info("SFTP %s: the shell sees other paths than SFTP; copying through OpsDesk", self.host)
            with _runs_lock:
                _runs_commands[self._key()] = False
            return False
        with _runs_lock:
            _runs_commands[self._key()] = True
        if status != 0 or not text.rstrip().endswith("copied"):
            said = text[len("opsdesk-") :].strip().replace("\r", "")[-300:] or "exit status %s" % status
            raise SFTPError("The server could not copy %s: %s" % (src, said))
        return True


class _Writer:
    """A remote file written ahead of the server's replies, at most WRITE_AHEAD unanswered at once.
    Every reply is checked: Paramiko's own pipelining drops write errors that arrive late."""

    def __init__(self, f, offset=0):
        self.f = f
        self.written = 0
        if offset:
            f.seek(offset)
        f.set_pipelined(True)

    def _drain(self, most):
        reqs = self.f._reqs
        while len(reqs) > most:
            self.f.sftp._read_response(reqs.popleft())

    def write(self, data):
        self.f.write(data)
        self.f.flush()
        self.written += len(data)
        self._drain(WRITE_AHEAD)

    def finish(self):
        """Wait for every reply; raises if any write failed."""
        self.f.flush()
        self._drain(0)

    def close(self):
        try:
            self.finish()
        finally:
            self.f.close()


class _ReadHandle:
    """A remote file stream that closes its SFTP session too."""

    def __init__(self, client, f):
        self.client = client
        self.f = f
        self.headers = {}

    def read(self, size=-1):
        return self.f.read(size)

    def close(self):
        try:
            self.f.close()
        finally:
            self.client.close()


class MemorySFTP:
    """In-memory SFTP server for the demo backend and tests."""

    fingerprint = DEMO_FINGERPRINT
    key_type = DEMO_KEY_TYPE

    def __init__(self, seed=True):
        self.entries: dict[str, dict] = {}
        if seed:
            for d in ("/", "/home", "/home/demo", "/data", "/data/reports"):
                self._put(d, kind="dir", mode=0o755)
            self._put("/home/demo/readme.txt", b"Demo SFTP server\n", mode=0o644)
            self._put("/data/report-2026-12.csv", b"name,value\nalpha,1\nbeta,2\n", mode=0o644)
            self._put("/data/reports/summary.txt", b"Summary\n", mode=0o644)

    def _put(self, path, data=b"", kind="file", mode=0o644):
        path = posixpath.normpath(path)
        old = self.entries.get(path)  # written over: a real server keeps its mode and owner
        self.entries[path] = {
            "kind": kind,
            "data": bytes(data),
            "mode": old["mode"] if old else mode | (stat.S_IFDIR if kind == "dir" else stat.S_IFREG),
            "mtime": 1797177120,
            "uid": old["uid"] if old else 1000,
            "gid": old["gid"] if old else 1000,
        }

    def connect(self, expected_fingerprint="", allow_unknown=False):
        if expected_fingerprint and expected_fingerprint != self.fingerprint:
            raise HostKeyMismatch(
                "The server presented a different host key (%s %s)." % (self.key_type, self.fingerprint)
            )
        if not expected_fingerprint and not allow_unknown:
            raise HostKeyMismatch("The server host key is not verified.")
        return self

    def channel(self):
        return self

    def alive(self):
        return True

    def close(self):
        return None

    def stat(self, path, follow=False):
        path = posixpath.normpath(path)
        e = self.entries.get(path)
        if e is None:
            raise SFTPError("No such file: %s" % path)
        st = type(
            "St",
            (),
            {
                "st_mode": e["mode"],
                "st_size": len(e["data"]),
                "st_mtime": e["mtime"],
                "st_uid": e["uid"],
                "st_gid": e["gid"],
            },
        )()
        return _entry(path, st)

    def listdir(self, path):
        path = posixpath.normpath(path)
        e = self.entries.get(path)
        if e is None or e["kind"] != "dir":
            raise SFTPError("No such folder: %s" % path)
        prefix = "/" if path == "/" else path + "/"
        out = []
        for p, item in sorted(self.entries.items()):
            if not p.startswith(prefix) or p == path:
                continue
            rest = p[len(prefix) :]
            if "/" in rest:
                continue
            st = type(
                "St",
                (),
                {
                    "st_mode": item["mode"],
                    "st_size": len(item["data"]),
                    "st_mtime": item["mtime"],
                    "st_uid": item["uid"],
                    "st_gid": item["gid"],
                },
            )()
            out.append(_entry(p, st, name=rest))
        return out

    def mkdir(self, path):
        path = posixpath.normpath(path)
        if path in self.entries:
            raise SFTPError("Already exists: %s" % path)
        self._put(path, kind="dir", mode=0o755)

    def rename(self, old, new):
        old, new = posixpath.normpath(old), posixpath.normpath(new)
        if old not in self.entries:
            raise SFTPError("No such file: %s" % old)
        if new in self.entries:
            raise SFTPError("Already exists: %s" % new)
        moved = {k: v for k, v in self.entries.items() if k == old or k.startswith(old + "/")}
        for k in moved:
            del self.entries[k]
        for k, v in moved.items():
            self.entries[new + k[len(old) :]] = v

    def replace(self, old, new):
        if self.entries.get(posixpath.normpath(new), {}).get("kind") == "file":
            self.remove_file(new)
        self.rename(old, new)

    @staticmethod
    def is_missing(e):
        return str(e).startswith("No such file")

    def target_kind(self, path):
        return self.entries.get(posixpath.normpath(path), {}).get("kind", "link")

    def open_file(self, path):
        return self.open_read(path)

    def remove_file(self, path):
        path = posixpath.normpath(path)
        if self.entries.get(path, {}).get("kind") != "file":
            raise SFTPError("No such file: %s" % path)
        del self.entries[path]

    def rmdir(self, path):
        path = posixpath.normpath(path)
        if self.entries.get(path, {}).get("kind") != "dir":
            raise SFTPError("No such folder: %s" % path)
        if any(k.startswith(path.rstrip("/") + "/") for k in self.entries):
            raise SFTPError("Folder is not empty: %s" % path)
        del self.entries[path]

    def chmod(self, path, mode):
        path = posixpath.normpath(path)
        if path not in self.entries:
            raise SFTPError("No such path: %s" % path)
        old = self.entries[path]["mode"]
        self.entries[path]["mode"] = stat.S_IFMT(old) | int(mode)

    def chown(self, path, uid, gid):
        path = posixpath.normpath(path)
        if path not in self.entries:
            raise SFTPError("No such path: %s" % path)
        self.entries[path].update(uid=uid, gid=gid)

    def open_read(self, path, offset=0):
        path = posixpath.normpath(path)
        e = self.entries.get(path)
        if e is None or e["kind"] != "file":
            raise SFTPError("No such file: %s" % path)
        return io.BytesIO(e["data"][offset:])

    def upload_stream(self, path, stream):
        data = stream.read()
        self._put(path, data, kind="file", mode=0o644)
        return len(data)

    def size(self, path):
        e = self.entries.get(posixpath.normpath(path))
        return None if e is None else len(e["data"])

    def open_write(self, path, offset=0):
        return _MemoryWriter(self, posixpath.normpath(path), offset)

    def open_at(self, path, offset=0):
        f = self.open_read(path)
        f.seek(offset)
        return f

    def copy(self, src, dst, progress=None, stop=None):
        src, dst = posixpath.normpath(src), posixpath.normpath(dst)
        e = self.entries.get(src)
        if e is None or e["kind"] != "file":
            raise SFTPError("No such file: %s" % src)
        self._put(dst, e["data"], kind="file", mode=e["mode"] & 0o777)


class _MemoryWriter:
    def __init__(self, mem, path, offset):
        old = mem.entries.get(path)
        if offset and (old is None or len(old["data"]) < offset):
            raise SFTPError("Could not write %s: it is shorter than %d bytes" % (path, offset))
        self.mem, self.path, self.written = mem, path, 0
        self.buf = bytearray(old["data"][:offset] if old else b"")
        mem._put(path, bytes(self.buf))

    def write(self, data):
        self.buf += data
        self.written += len(data)
        self.mem._put(self.path, bytes(self.buf))

    def finish(self):
        return None

    def close(self):
        return None
