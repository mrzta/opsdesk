"""Run the real root helper (bin/opsdesk-vpn-helper) against the fake system in
devtools/fakesys.py, as the current user and without sudo.

The app uses this when OPSDESK_VPN_BACKEND=fake:

  OPSDESK_VPN_FAKE_ROOT=.fake python3 devtools/fake_helper.py list

Only paths are redirected; the helper's own code (validation, parsing, locking,
WireGuard file handling) runs unchanged.
"""

import contextlib
import os
import subprocess
import sys
import time
import types
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # the helper imports the opsdesk package
import fake_cloudflare  # noqa: E402
import fakesys  # noqa: E402


def load_helper(root: Path) -> Any:
    path = HERE.parent / "opsdesk" / "helper.py"
    # Loaded as a fresh module per call, so each one gets its own patched globals.
    h: Any = types.ModuleType("opsdesk_vpn_helper")
    h.__file__ = str(path)
    exec(compile(path.read_text(), str(path), "exec"), h.__dict__)  # noqa: S102 (our own helper)
    sb = fakesys.Sandbox(root)
    b = sb.bin
    h.WG, h.SYSTEMCTL, h.IP = (str(b / t) for t in ("wg", "systemctl", "ip"))
    h.IPTABLES, h.WGQUICK = str(b / "iptables"), str(b / "wg-quick")
    h.NET_STATE_FILE = str(sb.root / "network.json")
    h.ACTION_LOG = str(sb.root / "actions.log")
    # Exit nodes: the state is real, the tunnels are not.
    h.LINK_KEYS, h.LINK_SEEN_FILE = str(sb.root / "links"), str(sb.root / "links-seen.json")
    h.apply_links = h.apply_exits = h.route_lans = lambda *_a: None
    h.exit_dns_state = lambda st, home: {
        d: {"state": "ok", "servers": []} for d in h.exit_choices(st) if d not in home
    }
    h.link_key = h._wg_stdin = lambda *_a: "A" * 43 + "="
    h.link_alive = lambda *_a: True
    h.own_networks = lambda: [h.ipaddress.ip_network("192.168.0.0/24")]
    import os

    if os.environ.get("OPSDESK_VPN_FAKE_DNS_PORT"):  # tests: point dns-check at a local fake resolver
        h.DNS_PORT = int(os.environ["OPSDESK_VPN_FAKE_DNS_PORT"])
    h.WGDIR, h.CONFDIR = str(sb.wg), str(sb.configs)
    h.SERVER_CONF = str(sb.server_conf)
    h.DEFAULTS_FILE = str(sb.root / "default-opsdesk-vpn")
    h.LOCK_FILE = str(sb.root / "helper.lock")
    # Backup and restore: WireGuard's dirs in the sandbox, the app's own state dir (as the app
    # sees it), and "root" is whoever runs the fake helper.
    h.STATE_DIR = os.environ.get("OPSDESK_VPN_STATE") or str(sb.root / "state")
    h.BACKUP_DIR = os.path.join(h.STATE_DIR, "backups")
    os.makedirs(h.STATE_DIR, exist_ok=True)
    h.ROOT_OWNER = (os.getuid(), os.getgid())
    if os.environ.get("OPSDESK_VPN_FAKE_VERIFY_SECS"):  # tests: fail a verified restart quickly
        h.RESTART_VERIFY_SECS = float(os.environ["OPSDESK_VPN_FAKE_VERIFY_SECS"])
    h.APT_CACHE, h.NEEDRESTART = str(b / "apt-cache"), str(b / "needrestart")
    h.REBOOT_REQUIRED = str(sb.root / "reboot-required")
    h.REBOOT_REQUIRED_PKGS = str(sb.root / "reboot-required.pkgs")
    h.TAR = str(b / "tar")
    # DNS for VPN clients (dnsmasq), internal names and certs in the sandbox.
    state_dir = os.environ.get("OPSDESK_VPN_STATE") or str(sb.root / "state")
    h.DNSMASQ = str(sb.bin / "dnsmasq")
    h.DNS_MAIN_CONF = str(sb.root / "etc" / "opsdesk-vpn" / "dnsmasq.conf")
    h.DNS_DIR = os.path.join(state_dir, "dns")
    h.DNS_SETTINGS_FILE = os.path.join(state_dir, "dns-settings.json")
    h.RESOLV_CONF = str(sb.root / "etc" / "resolv.conf")
    h.ZONE_STATE_FILE = os.path.join(
        os.environ.get("OPSDESK_VPN_STATE") or str(sb.root / "state"), "dns-zone.json"
    )
    h.PATCH_APT_STAMP = str(sb.root / "apt-stamp")
    h.CLOUDFLARE_TOKEN_FILE = str(sb.root / "etc" / "opsdesk-vpn" / "cloudflare.token")
    h.CLOUDFLARE_DIR = str(sb.root / "etc" / "opsdesk-vpn" / "cloudflare.d")
    h.CERT_CONF = str(sb.root / "etc" / "opsdesk-vpn" / "cert.conf")
    h.AI_CONF_FILE = str(sb.root / "etc" / "opsdesk-vpn" / "ai.conf")
    # Cloudflare domains: the real helper code runs against a fake Cloudflare kept in the sandbox.
    h.FAKE_CLOUDFLARE = fake_cloudflare.FakeCloudflare(h, os.path.join(h.STATE_DIR, "fake-cloudflare.json"))
    h._cf_api = h.FAKE_CLOUDFLARE.api
    if not os.path.exists(h._cf_index_path()):
        import time as _time

        now = int(_time.time())
        os.makedirs(h._cf_key_dir(), 0o700, exist_ok=True)
        h._cf_write_key_file("k-00000001", fake_cloudflare.OWNER_KEY)
        h._cf_write_key_file("k-00000002", fake_cloudflare.READONLY_KEY)
        h._cf_save_index(
            [
                {"id": "k-00000001", "label": "Home key", "added": now, "checked": now, "status": "ok"},
                {"id": "k-00000002", "label": "Work key", "added": now, "checked": now, "status": "ok"},
            ]
        )
    # No Cloudflare from the sandbox: tokens starting "bad" are refused, the rest pass.
    h.cf_verify = lambda token: (
        (False, "token is not valid") if token.startswith("bad") else (True, "token is valid and active")
    )
    h.cf_can_edit = lambda token, domain: (
        (
            False,
            "this Cloudflare key cannot see %s: it needs Zone: Read and DNS: Edit for that domain" % domain,
        )
        if token.startswith("bad")
        else (True, "the key can change %s" % domain)
    )
    h.ACME_STATE_DIR = os.path.join(os.environ.get("OPSDESK_VPN_STATE") or str(sb.root / "state"), "acme")
    h.CERT_META_FILE = os.path.join(
        os.environ.get("OPSDESK_VPN_STATE") or str(sb.root / "state"), "cert-renew.json"
    )
    h.SS = str(sb.bin / "ss")
    h.LEGO = str(sb.bin / "lego")
    h.CERTBOT = str(sb.bin / "certbot")
    h.reload_server()
    h.ENV = {**h.ENV, "OPSDESK_VPN_FAKE_ROOT": str(sb.root)}

    # A week of demo query counts, so the DNS overview has something to show.
    _stats = os.path.join(h.DNS_DIR, "stats.json")
    if not os.path.exists(_stats):
        import json as _json
        import time as _time

        os.makedirs(h.DNS_DIR, exist_ok=True)
        _days = {}
        for i, (q, b) in enumerate(
            [
                (9120, 1650),
                (11800, 2210),
                (8400, 1300),
                (12950, 2600),
                (10300, 1890),
                (9900, 1720),
                (4310, 820),
            ]
        ):
            _days[_time.strftime("%Y-%m-%d", _time.localtime(_time.time() - (6 - i) * 86400))] = [q, b]
        _today = _time.strftime("%Y-%m-%d", _time.localtime(_time.time()))
        _client_counts = {"10.8.0.%d" % (i + 2): [120 + i * 37, 11 + i * 5] for i in range(9)}
        with open(_stats, "w") as f:
            _json.dump({"days": _days, "clients": {_today: _client_counts}}, f)
    h.DNS_QUERY_LOG = os.path.join(state_dir, "dns", "queries.log")

    # Blocklists come from the sandbox, never the internet.
    def _fake_lists_update(st=None):
        st = st or h.load_dns_settings()
        os.makedirs(os.path.join(h.DNS_DIR, "lists"), exist_ok=True)
        for url in st.get("lists") or []:
            with open(h._list_cache_path(url), "w") as f:
                f.write("\n".join(fakesys.DEMO_BLOCKED) + "\n")
        st["lists_updated"] = int(__import__("time").time())
        st["lists_error"] = ""
        h.save_dns_settings(st)
        return []

    h.dns_lists_update = _fake_lists_update

    # Make DNS probe to VPN IP go to localhost fake resolver port.
    _real_dns_query = h.dns_query

    def _fake_dns_query(server, name=h.DNS_TEST_NAME, timeout=None):
        # In sandbox, query localhost instead of VPN IP.
        target = "127.0.0.1" if server not in ("127.0.0.1", "::1") else server
        res = _real_dns_query(target, name, timeout)
        if not res.get("reachable") and h._dns_unit_active():
            # No real resolver in the sandbox; simulate the DNS service answering.
            return {
                "server": server,
                "test_name": name,
                "reachable": True,
                "protocol": "udp",
                "ms": 1,
                "rcode": 0,
                "answers": ["127.0.0.1"],
                "detail": "NOERROR via UDP in 1 ms: 127.0.0.1 (fake)",
            }
        res["server"] = server
        return res

    h.dns_query = _fake_dns_query

    # Fake ss: dnsmasq owns port 53 while the DNS unit runs.
    def _fake_ss_port53():
        if h._dns_unit_active():
            return {"ok": True, "owners": ["dnsmasq"], "conflict": False, "detail": "dnsmasq"}
        return {"ok": True, "owners": [], "conflict": False, "detail": "(nothing listening on port 53)"}

    h._ss_port53 = _fake_ss_port53

    # cert renew: fake no-op success if lego/certbot not present but token exists
    _real_cert_renew = h.cmd_cert_renew

    def _fake_cert_renew(args):
        # if no real acme client in sandbox, simulate success
        if not os.path.exists(h.LEGO) and not os.path.exists(h.CERTBOT):
            zone = args[0].partition("=")[2] if args else ""
            h._read_cloudflare_token(zone)
            h._read_cert_conf()
            cert_path, key_path = h._cert_paths(zone)
            os.makedirs(os.path.dirname(cert_path), exist_ok=True)
            if not os.path.exists(cert_path):
                with open(cert_path, "w") as f:
                    f.write("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n")
            if not os.path.exists(key_path):
                with open(key_path, "w") as f:
                    f.write("-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\n")
            h._write_cert_meta(True, "ok (fake)", zone)
            print(
                __import__("json").dumps(
                    {
                        "ok": True,
                        "method": "fake",
                        "cert": cert_path,
                    }
                )
            )
            return
        return _real_cert_renew(args)

    h.cmd_cert_renew = _fake_cert_renew
    h.CMDS["cert-renew"] = _fake_cert_renew

    # Host metrics for the Machines pages (the fake backend serves the scenario hosts from
    # fakesys.fake_host_metrics; this keeps a direct `metrics` helper call believable too).
    def _fake_metrics(_args):
        import json as _json
        import time as _time

        print(_json.dumps(fakesys.fake_host_metrics("local", int(_time.time()))))

    h.CMDS["metrics"] = _fake_metrics

    # Service checks and DNS lookups (Services page): the real validation, then made-up answers. Port 8080
    # is down, 445 is slow, anything else answers quickly.
    def _fake_service_check(_):
        import json as _json
        import time as _time

        c = h.parse_service_check(h.stdin_read(1 << 16))
        ms = 1480 if c["port"] == 445 else 18 + (c["port"] * 7 + len(c["host"])) % 70
        got = {"ok": True, "status": 0, "ms": ms, "detail": "connected in %d ms" % ms}
        if c["port"] in (8006, 8080):
            got = {"ok": False, "status": 0, "ms": 0, "detail": "connection refused"}
        elif c["type"] in ("http", "https"):
            ok = c["expect"] in (0, 200)
            said = "HTTP 200 in %d ms%s" % (ms, "" if ok else ", expected %d" % c["expect"])
            got = {"ok": ok, "status": 200, "ms": ms, "detail": said}
            got["cert_end"] = int(_time.time()) + 61 * 86400 if c["type"] == "https" else 0
        elif c["type"] == "ping":
            got["detail"] = "answers in %d ms" % ms
        elif c["type"] == "dns":
            got["detail"] = "10.8.0.10"
        print(_json.dumps({"outside": False, "cert_end": 0, **got}))

    def _fake_dns_ask(_):
        import json as _json

        req = _json.loads(h.stdin_read(1 << 16))
        name, rtype = h.service_valid_host(req["name"]), req["type"]
        inside = "int." in name
        a = [{"type": rtype, "value": "10.8.0.10" if inside else "93.184.216.34", "ttl": 300}]
        rows = [{"server": "10.8.0.1", "who": "This VPN's DNS", "ok": True, "ms": 1, "rcode": 0,
                 "said": "NOERROR", "records": a}]  # fmt: skip
        for i, server in enumerate(["9.9.9.9", *req["servers"]]):
            if server not in [r["server"] for r in rows]:
                rows.append({"server": server, "who": "" if i else "Its upstream", "ok": True, "ms": 9 + 4 * i,
                             "rcode": 3 if inside else 0, "said": "NXDOMAIN" if inside else "NOERROR",
                             "records": [] if inside else a})  # fmt: skip
        print(_json.dumps({"name": name, "type": rtype, "rows": rows}))

    h.CMDS["dns-ask"] = _fake_dns_ask
    h.CMDS["service-check"] = _fake_service_check

    # Relax root-only checks in the fake sandbox (files are owned by the test user).
    _real_read_cf = h._read_cloudflare_token

    def _fake_read_cf(zone="", path=""):
        path = path or h._token_path(zone)
        try:
            st = os.stat(path)
        except FileNotFoundError:
            h.die("Cloudflare token not found: %s" % path)
        if st.st_mode & 0o077:
            h.die("Cloudflare token file %s must be root-owned and mode 0600" % path)
        with open(path) as f:
            raw = f.read().strip()
        for line in raw.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                k, v = line.split("=", 1)
                if k.strip() in ("CLOUDFLARE_DNS_API_TOKEN", "CLOUDFLARE_API_TOKEN", "token"):
                    raw = v.strip().strip('"').strip("'")
                    break
            else:
                raw = line
                break
        if not raw or any(c.isspace() for c in raw):
            h.die("Cloudflare token file %s is empty or malformed" % path)
        if raw.startswith("enc:"):
            return h._unseal(raw, "cloudflare.token")
        return raw

    h._read_cloudflare_token = _fake_read_cf

    _real_cert_conf = h._read_cert_conf

    def _fake_cert_conf():
        conf = {"email": "admin@" + h.ZONE if h.ZONE else ""}
        path = "/etc/opsdesk-vpn/cert.conf"
        # in fake, look in sandbox
        fake_path = str(sb.root / "etc" / "opsdesk-vpn" / "cert.conf")
        for p in (fake_path, path):
            try:
                st = os.stat(p)
            except FileNotFoundError:
                continue
            if st.st_mode & 0o077:
                h.die("cert config %s must be root-owned and mode 0600" % p)
            kv = h.read_kv(p)
            if kv.get("email"):
                conf["email"] = kv["email"]
            return conf
        return conf

    h._read_cert_conf = _fake_cert_conf

    _fake_online(h, str(sb.root))

    return h


def _fake_online(h, root):
    """Sites online without Caddy: the files are written into the sandbox, and "running" is a file there."""
    o = h.online
    o.SAVED, o.RUN = root + "/etc/opsdesk-vpn/online", root + "/run/opsdesk-online"
    o.CADDYFILE, o.LOG = o.RUN + "/Caddyfile", root + "/var/log/opsdesk-online/access.log"
    h._online_owner = lambda: (os.getuid(), os.getgid())
    h._online_running = lambda: os.path.exists(o.CADDYFILE)

    def caddy(*_args):
        return subprocess.CompletedProcess(_args, 0, "", "")

    def zones():
        with contextlib.suppress(OSError):
            made = [n[:-4] for n in os.listdir(o.SAVED + "/certs") if n.endswith(".crt")]
            return sorted({*h.all_zones(), *made})
        return sorted(h.all_zones())

    def issue(zone):
        time.sleep(3)
        os.makedirs(o.SAVED + "/certs", exist_ok=True)
        for ext in (".crt", ".key"):
            with open(o.SAVED + "/certs/" + zone + ext, "w") as f:
                f.write("demo")
        return True

    real_paths = h._online_cert_paths

    def paths(zone):
        demo = o.SAVED + "/demo"
        os.makedirs(o.SAVED, exist_ok=True)
        with open(demo, "w") as f:
            f.write("demo")
        got = real_paths(zone)
        return got if all(os.path.exists(p) for p in got) else (demo, demo)

    h._online_caddy, h._online_zones, h._online_issue, h._online_cert_paths = caddy, zones, issue, paths


def main(argv):
    root = fakesys.root_dir()
    fakesys.seed(root)  # no-op when the sandbox exists
    h = load_helper(root)
    h.dispatch(argv)


if __name__ == "__main__":
    main(sys.argv[1:])
