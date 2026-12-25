"""One-command onboarding for Patching: pick a VPN device, run one line on it, done.

Flask-free. The flow:

1. The admin picks a device (a client's VPN IP). `OnboardStore.new()` makes a
   single-use code that expires after `TTL` seconds and is tied to that VPN IP.
2. On the device, as root: `curl ... https://<server VPN IP>:<port>/enrol/<code> | sh`.
   curl pins this server's TLS public key, so the script cannot be swapped on the way.
   `enrol_script()` renders that script: it checks the OS and sshd, adds OpsDesk's key to
   root's authorized_keys (limited to the VPN subnet, agentless: nothing else is installed)
   and reports the device's SSH host keys back over the same pinned connection.
3. The page polls. When the report is in, OpsDesk scans the device's SSH host key itself and
   enrols only if it matches a reported key (`match_reported`): no fingerprint to compare
   by eye, and a mismatch stops everything.

A machine that is not on the VPN yet joins first ("join" codes, the Tailscale-style way):
`curl ... <OpsDesk>/join/<code> | sh`. OpsDesk serves bin/opsdesk-join itself, from its own
address or, for a machine outside the network, its public one (services/public_address.py).
It checks the machine, gets a
split-tunnel VPN profile from `/join/<code>/peer` (single use), brings the tunnel up, then over
the VPN fetches OpsDesk's key line (`/enrol/<code>/key`) and reports as in step 2.

Codes live in a small JSON file (0600) in the app's state directory.
"""

import base64
import binascii
import contextlib
import fcntl
import gzip
import ipaddress
import logging
import os
import re
import secrets
import subprocess
import threading
import time

from opsdesk.jsonstate import read_json, write_json

log = logging.getLogger(__name__)

TTL = 15 * 60
KEEP_SECS = 24 * 3600  # finished/expired codes are forgotten after a day
CODE_RE = re.compile(r"^[A-Za-z0-9_-]{20,64}$")
KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa")
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
OS_RE = re.compile(r"^[a-z0-9._-]{1,20}:[A-Za-z0-9._-]{0,20}$")
PORT_RE = re.compile(r"^[0-9]{1,5}$")
REPORT_MAX = 16 * 1024


class OnboardStore:
    """Single-use onboarding codes. Small and rare: a JSON file is enough."""

    def __init__(self, path, clock=time.time):
        self.path = str(path)
        self.clock = clock
        self._threads = threading.Lock()

    @property
    @contextlib.contextmanager
    def _lock(self):
        """Also between processes: the minute collector tidies the same codes."""
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with self._threads, open(self.path + ".lock", "w") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            yield

    def _load(self):
        return read_json(self.path, {}, log, "onboarding state", dict)

    def _save(self, data):
        write_json(self.path, data)

    def _prune(self, data, now):
        return {k: v for k, v in data.items() if now - float(v.get("created", 0)) < KEEP_SECS}

    def new(self, address, name):
        now = self.clock()
        code = secrets.token_urlsafe(24)
        rec = {
            "code": code,
            "address": str(address),
            "name": str(name or "")[:60],
            "created": now,
            "expires": now + TTL,
            "state": "waiting",  # waiting -> reported -> done | error
            "fetched": 0,
            "reported": None,
            "error": "",
            "host_id": "",
        }
        with self._lock:
            data = self._prune(self._load(), now)
            # one open code per device: a new one replaces any older waiting code
            data = {
                k: v
                for k, v in data.items()
                if not (v["address"] == rec["address"] and v["state"] == "waiting")
            }
            data[code] = rec
            self._save(data)
        return rec

    def new_join(self, name, mode="lan"):
        """A code for a machine that is not on the VPN yet. `address` stays empty until the
        machine has its VPN client (`joined`); then it is an ordinary "waiting" code.
        `mode`: "lan" (it can open OpsDesk's own address), "internet" (its public address) or
        "sealed" (it reaches only the VPN port, so the command carries everything)."""
        now = self.clock()
        code = secrets.token_urlsafe(24)
        rec = {
            "code": code,
            "kind": "join",
            "mode": mode,
            "address": "",
            "name": str(name or "")[:60],
            "client": str(name or "")[:60],
            "created": now,
            "expires": now + TTL,
            "state": "joining",  # joining -> waiting -> reported -> done | error
            "fetched": 0,
            "joined": 0,
            "reported": None,
            "error": "",
            "host_id": "",
        }
        with self._lock:
            data = self._prune(self._load(), now)
            data[code] = rec
            self._save(data)
        return rec

    def usable_join(self, code):
        """(record, reason): the record while this join code may still create its VPN client."""
        rec = self.get(code)
        if not rec or rec.get("kind") != "join":
            return None, "this link is unknown or was replaced by a newer one"
        if rec["state"] != "joining":
            return None, "this link was already used: start again in OpsDesk"
        if self.clock() > float(rec["expires"]):
            return None, "this link expired: start again in OpsDesk"
        return rec, ""

    def claim_join(self, code):
        """Like usable_join, and marks the code used in the same step: two requests cannot both win."""
        with self._lock:
            data = self._load()
            rec = data.get(code) if CODE_RE.match(code or "") else None
            if (
                rec
                and (rec.get("kind"), rec["state"]) == ("join", "joining")
                and self.clock() <= float(rec["expires"])
            ):
                rec["state"] = "creating"
                self._save(data)
                return rec, ""
        return None, self.usable_join(code)[1] or "this link was already used: start again in OpsDesk"

    def unused_sealed(self):
        """Sealed joins that expired without the machine ever answering: their VPN client is left over."""
        now = self.clock()
        with self._lock:
            rows = list(self._load().values())
        return [
            r
            for r in rows
            if r.get("mode") == "sealed" and r["state"] == "waiting" and now > float(r["expires"])
        ]

    def get(self, code):
        if not CODE_RE.match(code or ""):
            return None
        with self._lock:
            return self._load().get(code)

    def usable(self, code, remote_addr):
        """(record, reason): the record when this code may be used from `remote_addr`."""
        rec = self.get(code)
        if not rec:
            return None, "this onboarding link is unknown or was replaced by a newer one"
        if rec["state"] not in ("waiting",):
            return None, "this onboarding link was already used"
        if self.clock() > float(rec["expires"]):
            return None, "this onboarding link expired: start again in OpsDesk"
        if str(remote_addr) != rec["address"]:
            return None, "this link is for %s, but the request came from %s" % (rec["address"], remote_addr)
        return rec, ""

    def update(self, code, **fields):
        with self._lock:
            data = self._load()
            if code not in data:
                return None
            data[code].update(fields)
            self._save(data)
            return data[code]


def parse_report(text):
    """The device's report: SSH host public keys (one per line, as in ssh_host_*_key.pub),
    then `hostname=` and `os=<id>:<version>`. Returns {keys, hostname, os} or raises
    ValueError. Nothing from the report is trusted beyond being shown and compared."""
    if len(text) > REPORT_MAX:
        raise ValueError("report too large")
    keys, hostname, os_id, ports = [], "", "", []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("hostname="):
            v = line[9:].strip()
            hostname = v if HOSTNAME_RE.match(v) else ""
            continue
        if line.startswith("sshport="):
            v = line[8:].strip()
            if PORT_RE.match(v) and 0 < int(v) < 65536 and int(v) not in ports:
                ports.append(int(v))
            continue
        if line.startswith("os="):
            v = line[3:].strip().lower()
            os_id = v if OS_RE.match(v) else ""
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0] in KEY_TYPES:
            try:
                base64.b64decode(parts[1], validate=True)
            except binascii.Error, ValueError:
                continue
            keys.append({"type": parts[0], "key_b64": parts[1]})
    if not keys:
        raise ValueError("no SSH host keys in the report")
    return {"keys": keys[:8], "hostname": hostname, "os": os_id, "ssh_ports": ports[:4]}


def match_reported(reported_keys, scanned):
    """True when the key OpsDesk saw over SSH (`scanned`: {type, key_b64}) is one the
    device reported over the pinned enrolment channel."""
    return any(
        k["type"] == scanned.get("type") and k["key_b64"] == scanned.get("key_b64") for k in reported_keys
    )


def cert_pin(cert_path):
    """curl --pinnedpubkey value for the certificate the app serves: sha256// of the
    public key (SPKI, DER). "" when it cannot be computed (no certificate, e.g. the
    fake backend on plain HTTP)."""
    if not os.path.isfile(cert_path):
        return ""
    try:
        pub = subprocess.run(
            ["/usr/bin/openssl", "x509", "-pubkey", "-noout", "-in", cert_path],
            capture_output=True,
            check=True,
            timeout=10,
        ).stdout
        der = subprocess.run(
            ["/usr/bin/openssl", "pkey", "-pubin", "-outform", "der"],
            input=pub,
            capture_output=True,
            check=True,
            timeout=10,
        ).stdout
    except OSError, subprocess.SubprocessError:
        return ""
    import hashlib

    return "sha256//" + base64.b64encode(hashlib.sha256(der).digest()).decode()


def curl_opts(pin):
    """curl options for fetching from this server: the certificate's key is pinned (so a
    self-signed or IP-addressed certificate is fine and nothing can be swapped in)."""
    if not pin:
        return "-fsS"
    return "-fsSk --pinnedpubkey %s" % pin


def command(base_url, code, pin):
    """The one line the admin runs on the device."""
    return "curl %s %s/enrol/%s | sudo sh" % (curl_opts(pin), base_url, code)


def _join_source():
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "bin")
    with open(os.path.join(path, "opsdesk-join")) as f:
        return f.read()


def join_script(base_url, code, pin):
    """What /join/<code> serves: the generic script with its three arguments filled in."""
    return "#!/bin/sh\nset -- %s\n%s" % (" ".join(_sq(a) for a in (base_url, code, pin)), _join_source())


def join_command(base_url, code, pin):
    """The one line for a machine that is not on the VPN yet. OpsDesk serves the script itself."""
    pinned = "-fsSk --pinnedpubkey %s" % _sq(pin) if pin else "-fsS"
    return "curl %s %s | sh" % (pinned, _sq("%s/join/%s" % (base_url, code)))


def sealed_command(conf, enrol_base, code, pin):
    """One line that carries the script and the VPN profile, for a machine that reaches only the VPN
    port. Comments are dropped: a plain terminal takes at most 4095 characters in a line."""
    body = "\n".join(
        ln for ln in _join_source().splitlines() if ln.strip() and not re.match(r"\s*#(?!!)", ln)
    )  # fmt: skip
    text = "set -- %s\nPROFILE=%s\n%s\n" % (
        " ".join(_sq(a) for a in (enrol_base, code, pin)),
        _sq(base64.b64encode(conf.encode()).decode()),
        body,
    )
    packed = base64.b64encode(gzip.compress(text.encode(), 9, mtime=0)).decode()
    return "echo %s | base64 -d | gunzip | sh" % packed


def with_endpoint(conf, endpoint):
    """The profile with another server address (the public one, for a machine outside the network)."""
    return re.sub(r"(?mi)^(\s*Endpoint\s*=\s*).*$", lambda m: m.group(1) + endpoint, conf)


def conf_address(conf):
    """The client's VPN IPv4 address from a WireGuard profile ("" when there is none)."""
    section = ""
    for line in str(conf).splitlines():
        s = line.strip()
        if s.startswith("["):
            section = s
            continue
        if section == "[Interface]" and "=" in s and s.split("=", 1)[0].strip().lower() == "address":
            for part in s.split("=", 1)[1].split(","):
                try:
                    ip = ipaddress.ip_interface(part.strip()).ip
                except ValueError:
                    continue
                if ip.version == 4:
                    return str(ip)
    return ""


def _sq(s):
    """Single-quote for sh."""
    return "'" + str(s).replace("'", "'\"'\"'") + "'"


def enrol_script(rec, base_url, pin, authorized_line):
    """The script served at /enrol/<code>: runs on the device as root."""
    report_url = "%s/enrol/%s/report" % (base_url, rec["code"])
    return f"""#!/bin/sh
# OpsDesk VPN onboarding for {rec["name"] or rec["address"]} ({rec["address"]}).
# Single use; this link expires {time.strftime("%H:%M UTC", time.gmtime(float(rec["expires"])))}.
# It adds OpsDesk's SSH key to root (accepted only from the VPN subnet) and reports this
# machine's SSH host keys back, so OpsDesk can check it is talking to the right machine.
# Nothing else is installed (python3 only if it is missing). To undo: delete the line
# ending "opsdesk-vpn-managed-hosts" from /root/.ssh/authorized_keys.
set -eu
fail() {{ echo "OpsDesk: $*" >&2; exit 1; }}
[ "$(id -u)" -eq 0 ] || fail "run it as root (the command pipes into sudo sh)"
[ -r /etc/os-release ] || fail "cannot read /etc/os-release"
. /etc/os-release
case " ${{ID:-}} ${{ID_LIKE:-}} " in
  *" debian "*|*" ubuntu "*) ;;
  *) fail "unsupported system (${{PRETTY_NAME:-unknown}}): Debian or Ubuntu only" ;;
esac
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
[ -x "$SSHD" ] || fail "the OpenSSH server is not installed: apt-get install openssh-server"
PRL=$("$SSHD" -T 2>/dev/null | awk '$1=="permitrootlogin"{{print $2}}')
[ "$PRL" != "no" ] || fail "sshd does not allow root logins (PermitRootLogin no); allow prohibit-password"
if ! command -v python3 >/dev/null 2>&1; then
  echo "OpsDesk: installing python3 (used by the update checks)"
  export DEBIAN_FRONTEND=noninteractive
  if ! apt-get install -y -qq python3 >/dev/null 2>&1; then
    apt-get update -qq && apt-get install -y -qq python3 >/dev/null || fail "could not install python3"
  fi
fi
install -d -m 0700 /root/.ssh
touch /root/.ssh/authorized_keys
chmod 0600 /root/.ssh/authorized_keys
LINE={_sq(authorized_line)}
grep -qxF -- "$LINE" /root/.ssh/authorized_keys || printf '%s\\n' "$LINE" >> /root/.ssh/authorized_keys
{{ cat /etc/ssh/ssh_host_*_key.pub 2>/dev/null || true
  echo "hostname=$(hostname)"
  sshd -T 2>/dev/null | awk '$1 == "port" {{ print "sshport=" $2 }}' || true
  echo "os=${{ID:-}}:${{VERSION_ID:-}}"
}} | curl {curl_opts(pin)} -H 'Content-Type: text/plain' --data-binary @- {_sq(report_url)} >/dev/null \\
  || fail "could not report back to OpsDesk"
echo "OpsDesk: done. Go back to the OpsDesk page: it finishes by itself."
"""


def error_script(message):
    """What /enrol/<code> serves when the code can't be used: piped into sh, it prints why."""
    return "#!/bin/sh\necho %s >&2\nexit 1\n" % _sq("OpsDesk: " + message)
