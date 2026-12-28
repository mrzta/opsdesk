"""Shared agentless SSH layer for managed hosts (docs/PATCHING.md §1).

Used by Patching today; later features (Mounts/Estate) reuse the same
enrolment, key and opsdesk-remote protocol instead of growing a second one.

- One app-owned keypair in the state dir (created once), one dedicated
  known_hosts file, host keys pinned by their confirmed SHA256 fingerprint.
- WireGuard (VPN-subnet) IPs only — enforced by the caller (enrolment).
- Every session starts with `hello`; the remote script's SHA-256 must match
  the hash pinned at enrolment before any other op runs.
- No shell on either side: fixed argv, JSON on stdin/stdout.
"""

import base64
import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import shlex
import stat
import subprocess
import tempfile
import threading
import time

from opsdesk import secretbox
from opsdesk.errors import HelperError
from opsdesk.logging_setup import degraded, warn_once

log = logging.getLogger(__name__)
_pin_lock = threading.Lock()
MAX_ANSWER = 32 << 20  # bytes a managed server may answer with

SSH = "/usr/bin/ssh"
SSH_KEYGEN = "/usr/bin/ssh-keygen"
SSH_KEYSCAN = "/usr/bin/ssh-keyscan"
KEY_COMMENT = "opsdesk-vpn-managed-hosts"


class RemoteError(HelperError):
    """A managed-host operation failed; the message is safe to show."""


def key_paths(state_dir):
    priv = os.path.join(state_dir, "patch-ssh-key")
    return priv, priv + ".pub"


def _memory_dir():
    """A root-only directory on a memory-backed file system: /run on a server, /dev/shm in Docker."""
    base = "/run" if os.path.ismount("/run") and os.access("/run", os.W_OK) else "/dev/shm"  # noqa: S108
    d = os.path.join(base, "opsdesk-vpn-keys-%d" % os.getuid())
    os.makedirs(d, 0o700, exist_ok=True)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise RemoteError("refusing to use %s: it is not a private directory" % d)
    return d


def usable_key(state_dir):
    """The path ssh gets for our private key. On disk the key is encrypted (opsdesk.secretbox); its
    plain copy only ever exists in memory."""
    priv, _pub = key_paths(state_dir)
    try:
        with open(priv) as f:
            text = f.read()
    except FileNotFoundError:
        return priv
    if not secretbox.is_sealed(text):
        return priv
    try:
        plain = secretbox.unseal(text, "patching.ssh_key", state_dir)
    except secretbox.SecretError as e:
        raise RemoteError("The SSH key for managed servers cannot be used: %s" % e) from e
    path = os.path.join(_memory_dir(), hashlib.sha256(text.encode()).hexdigest()[:24])
    if not os.path.exists(path):
        tmp = "%s.%s" % (path, secrets.token_hex(4))
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(plain)
        os.replace(tmp, path)
    return path


def seal_key(state_dir):
    """Encrypt the private key where it is saved, once. True when it changed something."""
    priv, _pub = key_paths(state_dir)
    try:
        with open(priv) as f:
            text = f.read()
    except FileNotFoundError:
        return False
    if not text or secretbox.is_sealed(text):
        return False
    sealed = secretbox.seal(text, "patching.ssh_key", state_dir)
    if secretbox.unseal(sealed, "patching.ssh_key", state_dir) != text:
        raise RemoteError("the sealed SSH key does not open again; kept as it was")
    d = os.path.dirname(priv) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".ssh-seal-")
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(sealed)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, priv)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return True


def ensure_keypair(state_dir):
    """Create the app-owned keypair once (0600 private). Returns (priv, pub_text)."""
    priv, pub = key_paths(state_dir)
    if not os.path.exists(priv):
        os.makedirs(state_dir, exist_ok=True)
        r = subprocess.run(
            [SSH_KEYGEN, "-t", "ed25519", "-N", "", "-C", KEY_COMMENT, "-f", priv],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if r.returncode != 0:
            raise RemoteError(
                "could not create the managed-host SSH key: %s" % (r.stderr or "").strip()[-300:]
            )
        os.chmod(priv, 0o600)
    elif os.stat(priv).st_mode & 0o077:
        os.chmod(priv, 0o600)
    with open(pub) as f:
        return priv, f.read().strip()


def authorized_keys_line(pub_text):
    """The locked authorized_keys line for a host (forced command, no escapes)."""
    return (
        'command="/usr/local/lib/opsdesk/opsdesk-remote",no-port-forwarding,'
        "no-agent-forwarding,no-X11-forwarding,no-pty,no-user-rc " + pub_text
    )


def agentless_line(pub_text, subnet=""):
    """authorized_keys line for an agentless host: a normal key, limited to the VPN subnet
    when it is known. There is no forced command because the script arrives on stdin."""
    opts = "no-port-forwarding,no-agent-forwarding,no-X11-forwarding"
    if subnet:
        opts = 'from="%s",%s' % (subnet, opts)
    return opts + " " + pub_text


def self_command(line):
    """What the owner pastes, as root, on the server OpsDesk runs on: add the key line once, with the
    permissions sshd insists on, and print the host key fingerprints to compare. Nothing else."""
    q = shlex.quote(line)
    return (
        "d=/root/.ssh; f=$d/authorized_keys; mkdir -p $d && chmod 700 $d && touch $f && chmod 600 $f"
        ' && { grep -qxF %s $f || { [ -z "$(tail -c1 $f)" ] || echo >> $f; echo %s >> $f; }; }'
        ' && for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$k"; done' % (q, q)
    )


def script_source():
    """The opsdesk-remote script streamed to agentless hosts (b'' if missing)."""
    import pathlib

    cand = pathlib.Path(__file__).resolve().parent.parent / "bin" / "opsdesk-remote"
    try:
        return cand.read_bytes()
    except OSError as e:
        warn_once(log, str(cand), "opsdesk-remote script %s unreadable: %s", cand, e)
        return b""


STREAM_SEP = b"\n#--OPSDESK-REQUEST--\n"
# Runs the streamed script in-process, with the request as its stdin. Nothing is written
# to the host.
STREAM_WRAPPER = (
    "import sys,io\n"
    'd=sys.stdin.buffer.read();s,r=d.split(b"\\n#--OPSDESK-REQUEST--\\n",1)\n'
    "class I:buffer=io.BytesIO(r)\n"
    'sys.stdin=I;sys.argv=["opsdesk-remote"]\n'
    'exec(compile(s,"opsdesk-remote","exec"),'
    '{"__name__":"__main__","__file__":"/usr/local/lib/opsdesk/opsdesk-remote","OPSDESK_SOURCE":s})'
)


def _stream_argv(state_dir, user, address, port=22, fresh=False):
    sudo = [] if (user or "root") == "root" else ["sudo", "-n"]
    return [
        *_ssh_argv(state_dir, user, address, port, fresh=fresh),
        " ".join([*sudo, "python3", "-c", shlex.quote(STREAM_WRAPPER)]),
    ]


def fingerprint_of(pub_b64):
    """OpenSSH SHA256 fingerprint ("SHA256:...") of a base64 key blob."""
    digest = hashlib.sha256(base64.b64decode(pub_b64)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def parse_keyscan(text):
    """ssh-keyscan output -> [{host, type, key_b64, fingerprint}] (comments skipped)."""
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        host, ktype, blob = parts[0], parts[1], parts[2]
        out.append({"host": host, "type": ktype, "key_b64": blob, "fingerprint": fingerprint_of(blob)})
    return out


def fetch_host_key(address, timeout=8, port=22):
    """Fetch the host's SSH public keys (no trust added). Returns the first
    usable entry, preferring ed25519. Raises RemoteError when unreachable."""
    try:
        r = subprocess.run(
            [
                SSH_KEYSCAN,
                "-T",
                str(timeout),
                "-p",
                str(int(port or 22)),
                "-t",
                "ed25519,ecdsa,rsa",
                "--",
                address,
            ],
            capture_output=True,
            text=True,
            timeout=timeout + 10,
        )
    except OSError as e:
        raise RemoteError("ssh-keyscan is not available (install openssh-client): %s" % e) from None
    except subprocess.TimeoutExpired:
        raise RemoteError(
            "timed out waiting for SSH host key from %s port %d" % (address, int(port or 22))
        ) from None
    entries = parse_keyscan(r.stdout or "")
    if not entries:
        raise RemoteError(
            "no SSH host key from %s port %d (host unreachable or not running SSH there): %s"
            % (
                address,
                int(port or 22),
                (r.stderr or "").strip().splitlines()[-1][:200] if r.stderr else "no answer",
            )
        )
    for pref in ("ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa"):
        for ent in entries:
            if ent["type"] == pref:
                return ent
    return entries[0]


def known_hosts_path(state_dir):
    return os.path.join(state_dir, "patch-known-hosts")


def pin_host_key(state_dir, address, entry, port=22):
    """Pin one confirmed host key in the dedicated known_hosts file."""
    address = known_hosts_name(address, port)
    path = known_hosts_path(state_dir)
    os.makedirs(state_dir, exist_ok=True)
    line = "%s %s %s\n" % (address, entry["type"], entry["key_b64"])
    with _pin_lock:
        existing = ""
        if os.path.exists(path):
            with open(path) as f:
                existing = f.read()
        keep = [ln for ln in existing.splitlines() if ln and not ln.startswith(address + " ")]
        keep.append(line.rstrip())
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".pin_host_key-")
        try:
            with os.fdopen(fd, "w") as f:
                f.write("\n".join(keep) + "\n")
            os.replace(tmp, path)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)


def known_hosts_name(address, port=22):
    """How ssh names a host in known_hosts: the address, or [address]:port off port 22."""
    port = int(port or 22)
    return str(address) if port == 22 else "[%s]:%d" % (address, port)


SSH_USER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}")


def ssh_user(value):
    """A plain user name, or RemoteError: ssh would read a name that starts with "-" as an option."""
    user = str(value or "root").strip() or "root"
    if not SSH_USER.fullmatch(user):
        raise RemoteError("That is not a valid SSH user name.")
    return user


def _ssh_argv(state_dir, user, address, port=22, fresh=False):
    user = ssh_user(user)
    priv = usable_key(state_dir)
    argv = [
        SSH,
        "-i",
        priv,
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "UserKnownHostsFile=" + known_hosts_path(state_dir),
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=15",
    ]
    if fresh:
        # A new connection on purpose: no shared ControlMaster, so the check really dials SSH.
        argv += ["-o", "ControlMaster=no", "-o", "ControlPath=none"]
    else:
        argv += [
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPath=" + os.path.join(state_dir, "ssh-%C"),
            "-o",
            "ControlPersist=5m",
        ]
    return argv + ["-p", str(int(port or 22)), "%s@%s" % (user or "root", address)]


def _run_limited(argv, body, timeout):
    """subprocess.run with a limit on the answer: a server that never stops printing must not fill
    this one's memory."""
    with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
        got: dict[str, bytes] = {"out": b"", "err": b""}
        flooded = threading.Event()

        def send():
            with contextlib.suppress(OSError):  # it may end before reading everything
                p.stdin.write(body)  # type: ignore[union-attr]
            with contextlib.suppress(OSError):
                p.stdin.close()  # type: ignore[union-attr]

        def drain(name, pipe):
            parts, size = [], 0
            while part := pipe.read1(65536):
                size += len(part)
                if size > MAX_ANSWER:
                    flooded.set()
                    p.kill()
                    return
                parts.append(part)
            got[name] = b"".join(parts)

        threads = [
            threading.Thread(target=send, daemon=True),
            threading.Thread(target=drain, args=("out", p.stdout), daemon=True),
            threading.Thread(target=drain, args=("err", p.stderr), daemon=True),
        ]
        for t in threads:
            t.start()
        until = time.monotonic() + timeout
        for t in threads[1:]:
            t.join(max(0.0, until - time.monotonic()))
        try:
            p.wait(max(0.1, until - time.monotonic()))
        except subprocess.TimeoutExpired:
            p.kill()
            raise
        if flooded.is_set():
            raise RemoteError("the server sent back more than %d MB; stopped" % (MAX_ANSWER >> 20))
        return subprocess.CompletedProcess(argv, p.returncode, got["out"], got["err"])


def _refuse_app(host):
    if (host or {}).get("transport") == "app":
        raise RemoteError("%s is a Windows PC managed by the tray app, not over SSH." % host.get("name"))


def terminal_argv(state_dir, host):
    """An interactive shell on an agentless host. Its own connection: closing it must not end the
    shared one, and nothing is forwarded."""
    _refuse_app(host)
    argv = _ssh_argv(state_dir, host.get("ssh_user"), host["address"], host.get("ssh_port") or 22)
    own = ["ControlMaster=no", "ControlPath=none", "ClearAllForwardings=yes", "ForwardAgent=no"]
    return [argv[0], "-tt", "-e", "none", *[x for o in own for x in ("-o", o)], *argv[1:]]


def command_argv(state_dir, host, argv):
    """One fixed command on an agentless host, for work that streams data (its output is not JSON)."""
    _refuse_app(host)
    sudo = [] if (host.get("ssh_user") or "root") == "root" else ["sudo", "-n"]
    base = _ssh_argv(state_dir, host.get("ssh_user"), host["address"], host.get("ssh_port") or 22)
    own = ["-o", "ControlMaster=no", "-o", "ControlPath=none"]  # a long copy must not block other calls
    return [base[0], *own, *base[1:], shlex.join([*sudo, *argv])]


def _call_once(state_dir, user, address, req, timeout, stream=False, port=22, fresh=False):
    body = json.dumps(req).encode()
    if stream:
        argv = _stream_argv(state_dir, user, address, port, fresh=fresh)
        script = script_source()
        if not script:  # never send a host an empty script: say what is missing, here
            raise RemoteError("the opsdesk-remote script is missing from this install; reinstall OpsDesk VPN")
        body = script + STREAM_SEP + body
    else:
        argv = _ssh_argv(state_dir, user, address, port, fresh=fresh)
    what = "remote op %s on %s" % (req.get("op"), address)
    started = time.monotonic()
    try:
        r = _run_limited(argv, body, timeout)
    except subprocess.TimeoutExpired as e:
        degraded(log, what + " timed out after %ds" % timeout, e)
        raise RemoteError("timed out after %ds reaching %s" % (timeout, address)) from None
    except OSError as e:
        degraded(log, what + " (could not run ssh)", e)
        raise RemoteError("could not run ssh: %s" % e) from None
    took = time.monotonic() - started
    out = (r.stdout or b"").decode("utf-8", "replace").strip()
    err = (r.stderr or b"").decode("utf-8", "replace").strip()
    try:
        payload = json.loads(out) if out else {}
    except ValueError:
        payload = {}
    if r.returncode != 0:
        msg = ""
        if isinstance(payload, dict):
            errd = payload.get("error") if isinstance(payload, dict) else None
            msg = (errd.get("message") or "") if isinstance(errd, dict) else ""
        problem = msg or (
            err.splitlines()[-1][:300] if err else "ssh to %s failed (exit %d)" % (address, r.returncode)
        )
        degraded(log, "%s (exit %d, %.1f s)" % (what, r.returncode, took), RemoteError(problem))
        raise RemoteError(problem)
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        problem = payload["error"].get("message") or "remote op failed"
        degraded(log, "%s (%.1f s)" % (what, took), RemoteError(problem))
        raise RemoteError(problem)
    if took > 5:
        log.info("%s was slow: %.1f s", what, took)
    return payload


def run_remote(state_dir, host, op, mode="", input_obj=None, timeout=180, verify_hash=True, fresh=False):
    """Run one opsdesk-remote op on a host dict (store row).

    With verify_hash, a `hello` runs first and its script SHA-256 must match
    the pinned host['remote_script_sha256'] (when one is pinned). `fresh` opens
    a new SSH connection instead of reusing a shared one."""
    _refuse_app(host)
    user, address = host.get("ssh_user") or "root", host["address"]
    port = int(host.get("ssh_port") or 22)
    if host.get("transport") == "stream":
        # We supply the code on every call, so there is nothing on the host to verify.
        req = {"op": op, "input": input_obj or {}}
        if mode:
            req["mode"] = mode
        return _call_once(state_dir, user, address, req, timeout=timeout, stream=True, port=port, fresh=fresh)
    hello = _call_once(
        state_dir,
        user,
        address,
        {"op": "hello"},
        timeout=min(60, max(1, timeout)),
        port=port,
        fresh=fresh,
    )
    pinned = host.get("remote_script_sha256") or ""
    if verify_hash and pinned and hello.get("sha256") != pinned:
        raise RemoteError(
            "opsdesk-remote on %s has changed (hash %s…, pinned %s…); "
            "re-install it deliberately, then use Re-pin on its host page"
            % (host["address"], str(hello.get("sha256") or "")[:12], pinned[:12])
        )
    if op == "hello":
        return hello
    req = {"op": op, "input": input_obj or {}}
    if mode:
        req["mode"] = mode
    return _call_once(state_dir, user, address, req, timeout=timeout, port=port, fresh=fresh)


def hello_raw(state_dir, host, timeout=60):
    """hello without hash verification (enrolment / re-pin flows)."""
    _refuse_app(host)
    return _call_once(
        state_dir,
        host.get("ssh_user") or "root",
        host["address"],
        {"op": "hello"},
        timeout=timeout,
        stream=host.get("transport") == "stream",
        port=int(host.get("ssh_port") or 22),
    )


# --------------------------------------------------- bootstrap keys (enrolment)
def seek_private_keys(dirs):
    """Find usable SSH private keys already on this server (root's and users').

    Returns [{path, fingerprint, usable, reason}]; keys needing a passphrase
    are listed as unusable (the app never prompts for one)."""
    out = []
    for d in dirs or []:
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for name in names:
            if name.endswith(".pub") or not (name.startswith("id_") or name.endswith(".pem")):
                continue
            path = os.path.join(str(d), name)
            if not os.path.isfile(path):
                continue
            entry = {"path": path, "fingerprint": "", "usable": False, "reason": ""}
            try:
                r = subprocess.run(
                    [SSH_KEYGEN, "-y", "-f", path],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    start_new_session=True,
                    timeout=15,
                )
            except OSError as e:
                entry["reason"] = "cannot run ssh-keygen: %s" % e
                out.append(entry)
                continue
            fields = (r.stdout or b"").decode("utf-8", "replace").split()
            if r.returncode == 0 and len(fields) >= 2:
                entry["usable"] = True
                entry["fingerprint"] = fingerprint_of(fields[1])
            else:
                entry["reason"] = "needs a passphrase, or is not a plain private key"
            out.append(entry)
    out.sort(key=lambda e: (not e["usable"], e["path"]))
    return out


def store_bootstrap_key(state_dir, pem_text):
    """Store a pasted private key 0600 for one bootstrap use. Returns its ref
    ("uploaded:key-..."); the caller deletes it after the attempt."""
    text = (pem_text or "").strip()
    if "PRIVATE KEY-----" not in text:
        raise RemoteError("That does not look like a private key")
    d = os.path.join(state_dir, "bootstrap-keys")
    os.makedirs(d, exist_ok=True)
    name = "key-" + secrets.token_hex(8)
    path = os.path.join(d, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text + "\n")
    try:
        r = subprocess.run(
            [SSH_KEYGEN, "-y", "-f", path],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            start_new_session=True,
            timeout=15,
        )
    except OSError as e:
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise RemoteError("ssh-keygen is not available (install openssh-client): %s" % e) from None
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise RemoteError("Timed out checking that private key.") from None
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise
    if r.returncode != 0:
        with_error = (
            "That key needs a passphrase or is not valid. "
            "Remove its passphrase first, or use the terminal commands below."
        )
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise RemoteError(with_error)
    return "uploaded:" + name, path


def resolve_bootstrap_key(state_dir, ref, search_dirs):
    """Resolve a bootstrap ref ("path:<seekable path>" | "uploaded:<name>") to a key path."""
    ref = str(ref or "")
    if ref.startswith("path:"):
        wanted = ref[5:]
        for entry in seek_private_keys(search_dirs):
            if entry["path"] == wanted and entry["usable"]:
                return wanted
        raise RemoteError("That key is no longer available or needs a passphrase")
    if ref.startswith("uploaded:"):
        name = ref.split(":", 1)[1]
        if not re.match(r"^key-[0-9a-f]{16}$", name):
            raise RemoteError("Invalid bootstrap key")
        path = os.path.join(state_dir, "bootstrap-keys", name)
        if not os.path.exists(path):
            raise RemoteError("The pasted key is no longer there; paste it again")
        return path
    raise RemoteError("No bootstrap key chosen")


def delete_uploaded_key(state_dir, ref):
    if str(ref or "").startswith("uploaded:"):
        name = ref.split(":", 1)[1]
        if re.match(r"^key-[0-9a-f]{16}$", name):
            with contextlib.suppress(OSError):
                os.unlink(os.path.join(state_dir, "bootstrap-keys", name))


def bootstrap_install(state_dir, host, key_path, script_bytes, authorized_line_text, timeout=120):
    """Install opsdesk-remote + the locked authorized_keys line on a host using
    a bootstrap key the admin chose. The host key must already be pinned."""
    user = ssh_user(host.get("ssh_user"))
    address = str(host["address"])
    base = [
        SSH,
        "-i",
        str(key_path),
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "UserKnownHostsFile=" + known_hosts_path(state_dir),
        "-o",
        "ConnectTimeout=10",
        "-p",
        str(int(host.get("ssh_port") or 22)),
        "%s@%s" % (user, address),
    ]
    sudo = "" if user == "root" else "sudo -n "
    steps = [
        (
            f"{sudo}install -d -m 0755 /usr/local/lib/opsdesk && "
            f"{sudo}tee /usr/local/lib/opsdesk/opsdesk-remote >/dev/null && "
            f"{sudo}chmod 0755 /usr/local/lib/opsdesk/opsdesk-remote",
            script_bytes,
        ),
        (
            "install -d -m 0700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 0600 ~/.ssh/authorized_keys",
            b"",
        ),
        ("cat >> ~/.ssh/authorized_keys", (authorized_line_text.rstrip() + "\n").encode()),
    ]
    for cmd, data in steps:
        try:
            r = subprocess.run(base + [cmd], input=data, capture_output=True, timeout=timeout)
        except OSError as e:
            log.warning("agentless install on %s: could not run ssh: %s", address, e)
            raise RemoteError("could not run ssh for the install: %s" % e) from None
        except subprocess.TimeoutExpired:
            log.warning("agentless install on %s timed out after %ds", address, timeout)
            raise RemoteError("install on %s timed out" % address) from None
        if r.returncode != 0:
            err = (r.stderr or b"").decode("utf-8", "replace").strip()
            log.warning("install on %s failed at a step (exit %d): %s", address, r.returncode, err[-200:])
            raise RemoteError(
                "install on %s failed (%s): %s"
                % (address, cmd[:60], err.splitlines()[-1][:300] if err else "exit %d" % r.returncode)
            )
    return {"ok": True}


def bootstrap_agentless(state_dir, host, key_path, authorized_line_text, timeout=60):
    """Add OpsDesk's public key to an agentless host's authorized_keys using a key the admin
    chose. Idempotent; installs nothing else. The host key must already be pinned."""
    user = ssh_user(host.get("ssh_user"))
    address = str(host["address"])
    line = authorized_line_text.rstrip()
    cmd = (
        "install -d -m 0700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 0600 ~/.ssh/authorized_keys"
        " && { grep -qxF -- %s ~/.ssh/authorized_keys || cat >> ~/.ssh/authorized_keys; }" % shlex.quote(line)
    )
    argv = [
        SSH,
        "-i",
        str(key_path),
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "UserKnownHostsFile=" + known_hosts_path(state_dir),
        "-o",
        "ConnectTimeout=10",
        "-p",
        str(int(host.get("ssh_port") or 22)),
        "%s@%s" % (user, address),
        cmd,
    ]
    try:
        r = subprocess.run(argv, input=(line + "\n").encode(), capture_output=True, timeout=timeout)
    except OSError as e:
        log.warning("authorizing OpsDesk on %s: could not run ssh: %s", address, e)
        raise RemoteError("could not run ssh: %s" % e) from None
    except subprocess.TimeoutExpired:
        log.warning("authorizing OpsDesk on %s timed out after %ds", address, timeout)
        raise RemoteError("authorizing OpsDesk on %s timed out" % address) from None
    if r.returncode != 0:
        err = (r.stderr or b"").decode("utf-8", "replace").strip()
        log.warning("authorizing OpsDesk on %s failed (exit %d): %s", address, r.returncode, err[-200:])
        raise RemoteError(
            "could not authorize OpsDesk on %s: %s"
            % (address, err.splitlines()[-1][:300] if err else "exit %d" % r.returncode)
        )
    return {"ok": True}
