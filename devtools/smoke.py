"""Smoke test: start the real server (gunicorn + app) on the fake backend and check
that pages and the API answer with the seeded data. Used by scripts/ci.sh."""

import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PORT = int(os.environ.get("SMOKE_PORT", "18099"))
BASE = f"http://127.0.0.1:{PORT}"


def get(path):
    with urllib.request.urlopen(BASE + path, timeout=10) as r:  # noqa: S310 (loopback http)
        return r.status, r.read().decode()


def main():
    with tempfile.TemporaryDirectory() as tmp:
        env = {
            **os.environ,
            "OPSDESK_VPN_BACKEND": "fake",
            "OPSDESK_VPN_FAKE_ROOT": f"{tmp}/fake",
            "OPSDESK_VPN_BIND": "127.0.0.1",
            "OPSDESK_VPN_PORT": str(PORT),
            "OPSDESK_VPN_AUTH": "none",
            "OPSDESK_VPN_STATE": f"{tmp}/state",
            "OPSDESK_VPN_LOG": f"{tmp}/actions.log",
        }
        os.mkdir(f"{tmp}/state")
        subprocess.run([sys.executable, "devtools/fakesys.py", "seed"], cwd=ROOT, env=env, check=True)
        log = open(f"{tmp}/server.log", "w")  # noqa: SIM115 (closed below)
        srv = subprocess.Popen(
            [sys.executable, "-m", "gunicorn", "-c", "gunicorn.conf.py", "app:app"],
            cwd=ROOT,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            for _ in range(60):
                try:
                    status, body = get("/api/clients")
                    break
                except OSError:
                    if srv.poll() is not None:
                        break
                    time.sleep(0.5)
            else:
                raise SystemExit("server did not answer")
            if srv.poll() is not None:
                log.flush()
                raise SystemExit("server exited:\n" + Path(f"{tmp}/server.log").read_text())
            cl = json.loads(body)["clients"]
            assert status == 200 and len(cl) == 7, (status, len(cl))
            online = sum(c["online"] for c in cl)
            for path in ("/", "/clients", "/server", "/client/phone", "/network", "/dns"):
                status, html = get(path)
                assert status == 200 and "Demo data." in html, path
            # Overview: the live fragment draws the network map and the device table.
            status, frag = get("/overview/live")
            assert status == 200 and 'class="netmap"' in frag and "phone" in frag, frag[:300]
            status, body = get("/api/overview")
            ov = json.loads(body)
            assert status == 200 and ov["counts"]["total"] == 7 and ov["tunnel"]["up"], ov
            with urllib.request.urlopen(BASE + "/server/backup", timeout=20) as r:  # noqa: S310 (loopback http)
                disp, data = r.headers.get("Content-Disposition", ""), r.read()
            assert data[:2] == b"\x1f\x8b" and "opsdesk-vpn-backup-" in disp, disp
            print(
                f"smoke ok: {len(cl)} clients ({online} online), 6 pages + network map, backup {len(data)} bytes"
            )
        finally:
            srv.terminate()
            srv.wait(10)
            log.close()


if __name__ == "__main__":
    main()
