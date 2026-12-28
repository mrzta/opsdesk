"""The domains with a Cloudflare key: their names, their keys and their certificates."""

import base64
import contextlib
import datetime
import http.server
import json
import os
import re
import subprocess
import threading
import time
import urllib.request
from collections.abc import Callable
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID
from root_stubs import others
from root_tools import Both

API = "https://api.cloudflare.com/client/v4"
NOBODY = "http://127.0.0.1:9"  # nothing answers there
GOOD, OTHER, LOOKS, WRONG = "g" * 40, "o" * 40, "r" * 40, "x" * 40
KEYS = {GOOD: {"example.org": True}, OTHER: {"example.net": True}, LOOKS: {"example.net": False}}

TOOLS = {
    # It copies the certificate in "made", after what the scenario adds in a script beside it.
    "lego": r"""#!/bin/sh
PATH=/usr/bin:/bin; export PATH
while [ $# -gt 1 ]; do case $1 in --domains) zone=$2 ;; --path) to=$2/certificates ;; esac; shift; done
echo "$zone $CLOUDFLARE_DNS_API_TOKEN" >> "@ROOT@/asked"
made="@ROOT@/made/$zone" name="_.$zone"
[ ! -e "$made.sh" ] || . "$made.sh"
mkdir -p "$to" && cp "$made.crt" "$to/$name.crt" && cp "$made.key" "$to/$name.key"
echo '{}' > "$to/$name.json" && cp "$made.crt" "$to/$name.issuer.crt"
""",
    # The image's openssl writes a name as C=US, an older one as C = US.
    "openssl": '#!/bin/sh\nexec /usr/bin/openssl "$@" -nameopt oneline,-space_eq\n',
}


def old(h: Any, root: str) -> None:
    others(h, "certs")
    real, api = urllib.request.Request, os.environ.get("SANDBOX_HTTP", NOBODY) + "/cloudflare"
    vars(urllib.request)["Request"] = lambda url, *a, **k: real(url.replace(API, api), *a, **k)
    run, write = subprocess.run, h.atomic_write_new

    def limited(cmd: Any, **k: Any) -> Any:  # nobody waits 5 minutes: 124 is what "timeout" ends with
        r = run(cmd, **k)
        if cmd[0] == h.LEGO and r.returncode == 124:
            raise subprocess.TimeoutExpired(cmd, k["timeout"])
        return r

    vars(subprocess)["run"] = limited
    # The time as text, beside the time as a number, was only for the note that cert-status no longer has.
    h.atomic_write_new = lambda path, text, **k: write(path, re.sub(r',\n *"at_iso": "[^"]*"', "", text), **k)


# Nobody reads these of cert-status: the page that showed them is gone, and domains-status has the renewals.
DROPPED = re.compile(
    r"\(cert-status\): \$\.(ok|path|not_after_raw|installed_epoch|key_present|email|token_configured"
    r"|token_error|last_renew|extra): only in old"
)
# Why a connection failed is said by each language in its own way.
OWN_WORDS = re.compile(r"old=.Cloudflare not reachable: .* new=.Cloudflare not reachable: ")


class Cloudflare(http.server.BaseHTTPRequestHandler):
    """Its API, as each key in KEYS sees it. server.say: {method: (status, text)} it answers instead."""

    server: Any

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def answer(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        key = self.headers["Authorization"].removeprefix("Bearer ")
        path = self.path.removeprefix("/cloudflare")
        record = json.loads(body) if body else {}
        shape = {**record, "content": re.sub(r"-\w+", "-<random>", record.get("content", ""))}
        self.server.asked.append((self.command, path, key, body and self.headers["Content-Type"], shape))
        status, text = 200, ""
        reply: dict[str, Any] = {}
        zones, parts = KEYS.get(key), path.split("/")
        if self.command in self.server.say:
            status, text = self.server.say[self.command]
        else:
            if zones is None:
                status, reply = 401, {"success": False}
            elif path == "/user/tokens/verify":
                reply = {"success": True, "result": {"status": "active"}}
            elif self.command == "GET":
                name = path.partition("name=")[2]
                reply = {"success": True, "result": [{"id": name, "name": name}] if name in zones else []}
            elif self.command == "POST" and not zones[parts[2]]:
                status, reply = 403, {"success": False, "errors": [{"message": "Authentication error"}]}
            elif self.command == "POST":
                self.server.left.append(record["name"])
                reply = {"success": True, "result": {"id": record["name"]}}
            else:
                self.server.left.remove(parts[4])
                reply = {"success": True}
            text = json.dumps(reply)
        self.send_response(status)
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        with contextlib.suppress(OSError):  # one who has read enough hangs up
            self.wfile.write(text.encode())

    do_GET = do_POST = do_DELETE = answer


class World:
    """Both sides, with a Cloudflare to ask."""

    def __init__(self, both: Both, server: Any):
        self.both, self.server = both, server
        self.url = "http://127.0.0.1:%d" % server.server_port

    def ask(self, *argv: str, stdin: str = "", at: str = "") -> Any:
        self.server.asked.clear()
        out = self.both.ask(*argv, stdin=stdin, SANDBOX_HTTP=at or self.url)
        asked = self.server.asked
        half = len(asked) // 2
        if asked[:half] != asked[half:]:
            self.both.diffs.append(f"{argv}: Cloudflare was asked\n    old and new: {asked}")
        self.both.diffs[:] = [d for d in self.both.diffs if not DROPPED.search(d) and not OWN_WORDS.search(d)]
        return out

    def done(self, *argv: str, stdin: str = "") -> None:
        """One that must work: two refusals would be the same as well."""
        if self.ask(*argv, stdin=stdin) is None:
            self.both.diffs.append(f"{argv}: refused by the old one")

    def status(self) -> None:
        self.ask("cert-status")
        self.ask("domains-status")

    def zones(self, *extra: str, main: str = "int.example.org", enabled: bool = True) -> None:
        """The main domain, whose key is in plain text as in old versions, and further ones."""
        records = [
            {"domain": f"{name}.{zone}", "answer": "10.8.0.20", "kind": "A", "source": source, "name": name}
            for zone in (main, *extra)
            for name, source in (("nas", "manual"), ("phone", "auto"))
        ]
        state = {"enabled": enabled, "zone": main, "records": records}
        state["extra"] = [{"zone": z, "devices": False} for z in extra]
        self.both.write("state/dns-zone.json", json.dumps(state), 0o644)
        self.token("cloudflare.token", GOOD)

    def token(self, name: str, key: str, mode: int = 0o600) -> None:
        self.both.write("etc/opsdesk-vpn/" + name, f"CLOUDFLARE_DNS_API_TOKEN={key}\n", mode)

    def made(self, zone: str, days: int = 90, script: str = "") -> None:
        """What lego gives for this domain."""
        crt, key = certificate(zone, days)
        self.both.write(f"made/{zone}.crt", crt)
        self.both.write(f"made/{zone}.key", key)
        self.both.write(f"made/{zone}.sh", script)


def certificate(zone: str, days: int = 90, self_signed: bool = False) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC)

    def named(*parts: tuple[Any, str]) -> x509.Name:
        return x509.Name([x509.NameAttribute(kind, text) for kind, text in parts])

    subject = named((NameOID.COMMON_NAME, zone))
    issuer = named(
        (NameOID.COUNTRY_NAME, "US"),
        (NameOID.ORGANIZATION_NAME, "Let's Encrypt"),
        (NameOID.COMMON_NAME, "R13"),
    )
    names: list[x509.GeneralName] = [x509.DNSName("*." + zone), x509.DNSName(zone)]
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject if self_signed else issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=100))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    private = key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return cert.public_bytes(pem), private


def opened(both: Both) -> None:
    """A sealed key looks different each time, so what is in it is compared. The note above it is another."""
    for side in (both.old, both.new):
        box = side.dir / "state" / "master.key"
        if not box.exists():
            continue
        aes = AESGCM(box.read_bytes())

        def plain(m: re.Match[str], aes: AESGCM = aes) -> str:
            raw = base64.b64decode(m[1])
            with contextlib.suppress(InvalidTag):
                return "sealed:" + aes.decrypt(raw[:12], raw[12:], b"cloudflare.token").decode()
            return m[0]

        for path in (side.dir / "etc" / "opsdesk-vpn").rglob("*.token"):
            text = re.sub(r"enc:v1:(\S+)", plain, path.read_text())
            path.write_text(re.sub(r"(?m)^#.*\n", "", text))
        box.write_text("the same")


def scenario(play: Callable[[World], None]) -> Callable[[Both], None]:
    def run(both: Both) -> None:
        server: Any = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Cloudflare)
        server.asked, server.left, server.say = [], [], {}
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            play(World(both, server))
            if server.left:
                both.diffs.append(f"test records stay behind at Cloudflare: {server.left}")
        finally:
            server.shutdown()
            server.server_close()
            opened(both)

    return run


# ---- the scenarios


def no_domain_yet(w: World) -> None:
    w.status()
    for argv in (
        ("cert-token-test",),
        ("cert-renew",),
        ("cert-renew", "zone=lab.example.org"),
        ("cert-files", "zone=lab.example.org"),
        ("cert-files",),
        ("domain-key", "zone=lab.example.org"),
        ("domain-set", "zone=lab.example.org", "devices=1"),
        ("domain-remove", "zone=lab.example.org"),
        ("cert-settings-save",),
        ("cert-settings-save", "email=nobody"),
        ("cert-settings-save", "email=a@b"),
        ("cert-settings-save", "email=a b@example.org"),
        ("cert-settings-save", "email=ops@example.org\nx"),
        ("cert-settings-save", "email=ops@example.org", "email=ops@example.org"),
        ("cert-settings-save", "email=ops@example.org", "staging=1"),
        ("cert-settings-save", "email"),
    ):
        w.ask(*argv)
    for key in ("a b", "short", "x" * 201, "x" * 400, "ключ" * 10):
        w.ask("cert-settings-save", "email=ops@example.org", stdin=key)
    w.done("cert-settings-save", "email= ops@example.org ")
    w.ask("cert-token-test")
    w.done("cert-settings-save", "email=ops@example.org", stdin=f"  {GOOD}\n")
    w.ask("cert-token-test")
    for status, text in (
        (403, "{}"),
        (401, '{"success": false}'),
        (200, "[]"),
        (200, '{"success": true, "result": {"status": "expired"}}'),
        (200, '{"success": false, "result": {"status": "active"}}'),
        (200, '{"success": false, "result": null}'),
    ):
        w.server.say = {"GET": (status, text)}
        w.ask("cert-token-test")
    w.server.say = {}
    w.ask("cert-token-test", at=NOBODY)
    w.ask("domain-add", "zone=lab.example.org")  # only the keys of domains are tried
    w.done("cert-settings-save", "email=ops@example.org", "clear_token=1", stdin=OTHER)
    w.ask("cert-settings-save", "email=ops@example.org", "clear_token=1")
    w.status()


def first_domain(w: World) -> None:
    w.ask("domain-add", "zone=new.example.org")
    w.ask("domain-add", "zone=new.example.org", stdin=OTHER)
    w.done("domain-add", "zone=new.example.org", stdin=GOOD)
    w.ask("cert-token-test")
    w.status()
    w.done("cert-settings-save", "email=ops@example.org", stdin=OTHER)  # the same key
    w.ask("cert-token-test")
    w.done("domain-key", "zone=new.example.org", stdin=GOOD)
    w.ask("cert-settings-save", "email=ops@example.org", "clear_token=1")
    w.ask("cert-token-test")
    w.status()


def first_domain_without_a_key(w: World) -> None:
    w.done("domain-add", "zone=New.Example.org.", "nokey=1", "devices=1", stdin="not read")
    w.ask("domain-key", "zone=new.example.org")
    w.ask("cert-renew")
    w.status()


def several_domains(w: World) -> None:
    w.zones()
    lab, net = "zone=lab.example.org", "zone=lab.example.net"
    w.status()
    w.done("domain-add", lab)
    w.ask("domain-add", net)
    for key in (GOOD, LOOKS, WRONG, "short", "a b"):
        w.ask("domain-add", net, stdin=key)
    w.done("domain-add", net, "devices=1", stdin=OTHER)
    w.done("domain-add", "zone=home.test.example", "nokey=1")
    w.done("domain-add", "zone=x.lab.example.net", "nokey=0", "devices=0")  # the key of the domain it is in
    w.ask("domain-add", net)
    w.ask("domain-add", "zone=int.example.org")
    w.status()
    w.done("domain-set", net, "devices=0")
    w.done("domain-set", lab, "devices=1")
    w.status()
    w.done("domain-key", lab)
    w.done("domain-key", net, stdin=OTHER)
    w.ask("domain-key", net, stdin=GOOD)
    w.ask("domain-key", "zone=home.test.example")
    w.ask("domain-key", "zone=home.test.example", stdin=GOOD)
    w.done("domain-key", "zone=int.example.org", stdin=GOOD)
    w.ask("cert-token-test")
    w.done("domain-remove", lab)
    w.ask("domain-remove", lab)
    w.status()


def refused(w: World) -> None:
    w.zones("lab.example.org")
    for argv in (
        ("domain-add",),
        ("domain-add", "zone="),
        ("domain-add", "zone=a b"),
        ("domain-add", "zone=localhost"),
        ("domain-add", "zone=-a.example"),
        ("domain-add", "zone=../../x.example"),
        ("domain-add", "zone=" + "a" * 64 + ".example"),
        ("domain-add", "lab.example.org"),
        ("domain-add", "zone=b.example", "zone=c.example"),
        ("domain-add", "zone=b.example", "force=1"),
        ("domain-key", "zone=lab.example.org", "devices=1"),
        ("domain-key", "zone=b.example"),
        ("domain-set", "zone=lab.example.org"),
        ("domain-set", "zone=lab.example.org", "devices=2"),
        ("domain-set", "zone=int.example.org", "devices=1"),
        ("domain-set", "zone=b.example", "devices=1"),
        ("domain-set", "zone=b.example", "nokey=1"),
        ("domain-remove", "zone=int.example.org"),
        ("domain-remove", "zone=b.example"),
        ("domain-remove",),
        ("cert-files", "zone=lab.example.org"),
        ("cert-files", "zone=b.example"),
        ("cert-renew", "zone=b.example"),
        ("cert-renew", "zone=int.example.org", "force=1"),
        ("cert-renew", "now"),
    ):
        w.ask(*argv)
    w.zones(enabled=False)
    w.ask("domain-add", "zone=b.example", "nokey=1")
    w.zones()
    w.both.remove("etc/opsdesk-vpn/dnsmasq.conf")
    w.ask("domain-add", "zone=b.example", "nokey=1")


def what_cloudflare_says(w: World) -> None:
    w.zones("lab.example.org")
    long = json.dumps({"success": False, "errors": [{"message": "no " * 60}, {"message": "also"}]})
    found = json.dumps({"result": [{"id": "1", "name": "example.org"}]})
    for say in (
        {"GET": (400, "{}")},
        {"GET": (403, "{}")},
        {"GET": (429, "slow down")},
        {"GET": (200, "<html>")},
        {"GET": (200, " " * 262144 + "{}")},
        {"GET": (200, '{"result": []}')},
        {"POST": (500, "{}")},
        {"POST": (500, "oops")},
        {"POST": (400, long)},
        {"POST": (400, '{"errors": []}'), "GET": (200, found)},
    ):
        w.server.say = say
        w.ask("cert-token-test")
        w.ask("domain-key", "zone=lab.example.org", stdin=GOOD)
        w.ask("domain-key", "zone=lab.example.org")
    w.server.say = {
        "DELETE": (500, "{}")
    }  # the key can do it all the same; the record is mentioned in the log
    w.ask("cert-token-test")
    w.server.say = {}
    w.server.left.clear()
    w.ask("cert-token-test", at=NOBODY)
    w.ask("domain-key", "zone=lab.example.org", at=NOBODY)
    w.ask("domain-key", "zone=lab.example.org", stdin=GOOD, at=NOBODY)


def key_files(w: World) -> None:
    w.zones()
    file = "etc/opsdesk-vpn/cloudflare.token"
    for text in (
        GOOD,
        f"\n  {GOOD}  \n\n",
        f"# a note\nCLOUDFLARE_API_TOKEN = '{GOOD}'\n",
        f'OTHER=x\n\ntoken="{GOOD}"\n',
        f"CLOUDFLARE_DNS_API_TOKEN={GOOD}\r\n",
        "",
        "CLOUDFLARE_DNS_API_TOKEN=\n",
        f"CLOUDFLARE_DNS_API_TOKEN={GOOD} {GOOD}\n",
        "a b",
        "A=1\nB=2\n",
    ):
        w.both.write(file, text)
        w.ask("cert-token-test")
        w.ask("domain-add", "zone=lab.example.org")
        w.ask("domain-remove", "zone=lab.example.org")
    for mode in (0o640, 0o604, 0o400):
        w.token("cloudflare.token", GOOD, mode)
        w.ask("cert-token-test")
        w.ask("cert-renew")
        w.ask("domain-add", "zone=lab.example.org")
        w.ask("domain-remove", "zone=lab.example.org")
        w.status()
    w.token("cloudflare.token", GOOD)
    for side in (w.both.old, w.both.new):
        os.chown(side.dir / file, 1000, 1000)
    w.ask("cert-token-test")
    w.ask("cert-renew")
    w.both.remove(file)
    w.token("cloudflare.token", "enc:v1:" + base64.b64encode(b"x" * 60).decode())
    w.both.remove("state/master.key")
    w.ask("cert-token-test")
    for box in (b"short", b"k" * 32):  # what it was sealed with is damaged, or another
        w.both.write("state/master.key", box)
        w.ask("cert-token-test")
        w.ask("cert-renew")


def keys_from_before(w: World) -> None:
    """Up to version 3 there was a list of keys; a domain without one of its own is tried with those too."""
    w.zones("home.test.example")
    rows = [{"id": "k-00000001", "label": "old"}, {"id": "k-00000002", "label": "net"}]
    w.both.write("etc/opsdesk-vpn/cloudflare.d/keys/index.json", json.dumps(rows))
    w.token("cloudflare.d/keys/k-00000001.token", WRONG)
    w.token("cloudflare.d/keys/k-00000002.token", OTHER)
    w.token("cloudflare.d/gone.example.token", LOOKS)
    w.done("domain-add", "zone=lab.example.net")
    w.ask("domain-add", "zone=lab.example.org")
    w.ask("domain-add", "zone=b.example")
    w.ask("domain-key", "zone=home.test.example")


def daily_renewal(w: World) -> None:
    zones = ("int.example.org", "lab.example.org", "lab.example.net", "home.test.example")
    w.zones(*zones[1:])
    w.token("cloudflare.d/lab.example.org.token", GOOD)
    w.token("cloudflare.d/lab.example.net.token", OTHER)
    for zone in zones:
        w.made(zone)
    w.made("lab.example.org", script="echo 'urn:ietf:params:acme:error:rateLimited' >&2; exit 1")
    web = []  # stands in for the container, which a new main certificate restarts
    for side in (w.both.old, w.both.new):
        web.append(subprocess.Popen(["sleep", "60"]))
        (side.dir / "run" / "opsdesk.pid").write_text(str(web[-1].pid))
    w.ask("cert-renew")
    w.status()
    for p in web:
        p.wait(10)
    for side in (w.both.old, w.both.new):
        web.append(subprocess.Popen(["sleep", "60"]))
        (side.dir / "run" / "opsdesk.pid").write_text(str(web[-1].pid))
    w.made("lab.example.org", days=5)
    w.done("cert-renew")  # the one that failed is fetched, the others are not due
    w.ask("cert-renew")
    w.status()
    for zone in zones:
        w.ask("cert-files", "zone=" + zone)
    time.sleep(3)
    if [p.poll() for p in web[2:]] != [None, None]:
        w.both.diffs.append("restarted without a new main certificate")
    w.made("int.example.org", days=80)
    w.done("cert-renew", "zone=int.example.org")
    for p in web[2:]:
        p.wait(10)
    w.both.remove("run/opsdesk.pid")
    w.ask("cert-renew", "zone=home.test.example")
    # All of them fail, and more is said than fits.
    for zone in zones:
        w.made(zone, script="i=0; while [ $i -lt 300 ]; do echo 'no luck'; i=$((i + 1)); done; exit 3")
    w.ask("cert-renew")
    w.status()
    # The files of one domain go, those of the others stay.
    w.done("domain-remove", "zone=lab.example.net")
    w.done("domain-remove", "zone=home.test.example")
    w.status()


def renewal_fails(w: World) -> None:
    zone = "lab.example.org"
    w.zones(zone)
    w.token(f"cloudflare.d/{zone}.token", GOOD)
    other = "name=_.x" + zone
    for script in (
        "echo 'wrong token' >&2; exit 1",
        "echo 'said on the other side'; exit 1",
        "exit 1",
        "exit 124",
        "exit 0",
        other,
        f"name={zone}",
        "name=_lab_example_org",
    ):
        w.made(zone, script=script)
        w.ask("cert-renew", "zone=" + zone)
        w.ask("domains-status")
        for side in (w.both.old, w.both.new):
            for path in (side.dir / "state" / "acme" / "certificates").glob("*"):
                path.unlink()
    w.both.write(f"made/{zone}.sh", "")
    w.both.write(f"made/{zone}.crt", "nothing")
    w.ask("cert-renew", "zone=" + zone)
    w.status()


def certificate_email(w: World) -> None:
    w.zones()
    w.made("int.example.org")
    conf = "etc/opsdesk-vpn/cert.conf"
    w.ask("cert-renew")
    for text in (
        "email=ops@example.org\n",
        "email='ops@example.org'\n",
        "email=\n",
        "email=nobody\n",
        "email=a b@c.d\n",
    ):
        w.both.write(conf, text)
        w.ask("cert-renew")
    w.both.write(conf, "email=ops@example.org\n", 0o644)
    w.ask("cert-renew")
    w.both.write(conf, "email=ops@example.org\n")
    for side in (w.both.old, w.both.new):
        os.chown(side.dir / conf, 1000, 1000)
    w.ask("cert-renew")
    w.done("cert-settings-save", "email=new@example.org")
    w.ask("cert-renew")
    w.both.remove("etc/opsdesk-vpn/cloudflare.token")
    w.ask("cert-renew")


def certificates_shown(w: World) -> None:
    w.zones("lab.example.org", "lab.example.net")
    for zone, name in (("int.example.org", "cert"), ("lab.example.org", "zones/lab.example.org")):
        for days, own in ((3650, True), (-3, False)):
            crt, key = certificate(zone, days, own)
            ext = ("pem", "pem") if name == "cert" else ("crt", "key")
            w.both.write(f"state/tls/{name}.{ext[0]}", crt, 0o644)
            w.both.write(f"state/tls/{name.replace('cert', 'key')}.{ext[1]}", key)
            w.status()
            w.ask("cert-files", "zone=" + zone)
    w.both.write("state/tls/cert.pem", "not a certificate", 0o644)
    w.both.write("state/tls/zones/lab.example.net.crt", "", 0o644)
    w.both.write("state/cert-renew.json", "{broken", 0o644)
    w.status()
    w.ask("cert-files", "zone=lab.example.net")


SCENARIOS = {
    name: scenario(play)
    for name, play in {
        "no domain yet": no_domain_yet,
        "the first domain": first_domain,
        "the first domain without a key": first_domain_without_a_key,
        "several domains": several_domains,
        "refused": refused,
        "what Cloudflare says": what_cloudflare_says,
        "files with a key": key_files,
        "keys from before version 4": keys_from_before,
        "the daily renewal": daily_renewal,
        "a renewal that fails": renewal_fails,
        "the email for Let's Encrypt": certificate_email,
        "certificates shown": certificates_shown,
    }.items()
}
