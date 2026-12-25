"""Saved places for the demo server (run-fake.sh), so Files shows every case: an SFTP connection that
points at a managed machine ("nas", 10.8.0.10) and one that doesn't, a store on that machine and a
store that fails. A list that already exists is left alone. No passwords or keys."""

import json
import os
from pathlib import Path

SFTP: dict[str, dict[str, object]] = {
    "demo-sftp": {"name": "demo sftp (demo)", "host": "sftp.example.com", "port": 22},
    "demo-nas": {"name": "storage (demo)", "host": "10.8.0.10", "port": 54321},
}
S3: dict[str, dict[str, object]] = {
    "demo": {"name": "storage (demo)", "endpoint": "https://s3.example.com"},
    "demo-nas": {"name": "vault (demo)", "endpoint": "https://10.8.0.10:9000"},
    "demo-down": {"name": "west (demo)", "endpoint": "https://s3.example.net", "demo_down": True},
}


def main() -> None:
    state = Path(os.environ["OPSDESK_VPN_STATE"])
    sftp = {
        cid: {**c, "id": cid, "username": "demo", "auth": "password", "root_path": "/", "demo": True}
        for cid, c in SFTP.items()
    }
    s3 = {cid: {**c, "demo": True} for cid, c in S3.items()}
    for name, data in (("sftp-connections.json", sftp), ("s3-connections.json", s3)):
        path = state / name
        if not path.exists():
            path.touch(mode=0o600)
            path.write_text(json.dumps(data))


if __name__ == "__main__":
    main()
