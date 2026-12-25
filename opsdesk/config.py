"""Runtime configuration, read once from the environment and passed around as a value.

Nothing else in the package reads os.environ: tests and tools build a Config (or change
one with dataclasses.replace) and hand it to create_app().
"""

import os
import socket
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read_version(root=ROOT, backend="system", env=None):
    """The app version from pyproject.toml (shipped in the package).
    The demo backend may override it to the sandbox's simulated version."""
    env = os.environ if env is None else env
    try:
        with open(Path(root) / "pyproject.toml", "rb") as f:
            return str(tomllib.load(f)["project"]["version"])
    except OSError, KeyError, tomllib.TOMLDecodeError:
        return "unknown"


@dataclass(frozen=True)
class Config:
    root: Path = ROOT
    state: str = "/var/lib/opsdesk-vpn"
    action_log: str = "/var/log/opsdesk-vpn/actions.log"
    history_db: str = ""
    logs_db: str = ""
    system_log: str = "/var/log/opsdesk-vpn/system.log"
    update_settings_file: str = ""
    auth: str = "password"  # "password", or "none" for a loopback-only development run
    backend: str = "system"  # "system": the real root helper; "fake": devtools sandbox
    devtools: bool = False
    server_name: str = ""
    canonical_url: str = ""  # explicit override; "" = derive from cert + DNS zone (services.canonical)
    app_port: int = 8090
    version: str = "unknown"
    qrencode: str = "/usr/bin/qrencode"
    helper_socket: str = "/run/opsdesk/helper.sock"  # the root helper daemon, used when the app is not root
    online_secs: int = 180
    snapshot_ttl: float = 4.0
    status_cache_secs: float = 30.0
    login_max_fails: int = 5
    login_window: int = 300
    update_check_interval: int = 86400
    backup_max_upload: int = 32 * 1024 * 1024
    extra: Mapping[str, str] = field(default_factory=dict)

    # --- derived paths: all of the app's own state lives under `state`
    def path(self, name):
        return os.path.join(self.state, name)

    @property
    def admin_file(self):
        return self.path("admin.json")

    @property
    def secret_file(self):
        return self.path("secret_key")

    @property
    def alerts_file(self):
        return self.path("alerts.json")

    @property
    def alerts_state_file(self):
        return self.path("alerts-state.json")

    @property
    def insights_file(self):
        return self.path("insights.json")

    @property
    def meta_file(self):
        return self.path("clients.json")

    @property
    def invites_file(self):
        return self.path("invites.json")

    @property
    def fake_helper(self):
        return str(Path(self.root) / "devtools" / "fake_helper.py")

    @classmethod
    def from_env(cls, env=None, root=ROOT):
        env = os.environ if env is None else env
        auth = env.get("OPSDESK_VPN_AUTH", "password").strip().lower()
        if auth not in ("password", "none"):
            raise SystemExit("OPSDESK_VPN_AUTH must be 'password' or 'none'")
        backend = env.get("OPSDESK_VPN_BACKEND", "system").strip().lower()
        if backend not in ("system", "fake"):
            raise SystemExit("OPSDESK_VPN_BACKEND must be 'system' or 'fake'")
        state = env.get("OPSDESK_VPN_STATE", "/var/lib/opsdesk-vpn")
        try:
            app_port = int(env.get("OPSDESK_VPN_PORT") or "8090")
        except ValueError:
            app_port = 8090
        if not 1 <= app_port <= 65535:
            app_port = 8090
        history_db = env.get("OPSDESK_VPN_HISTORY_DB") or os.path.join(state, "history.db")
        cfg = cls(
            root=Path(root),
            state=state,
            action_log=env.get("OPSDESK_VPN_LOG", "/var/log/opsdesk-vpn/actions.log"),
            history_db=history_db,
            logs_db=env.get("OPSDESK_VPN_LOGS_DB")
            or os.path.join(os.path.dirname(history_db) or state, "logs.db"),
            system_log=env.get("OPSDESK_VPN_SYSTEM_LOG", "/var/log/opsdesk-vpn/system.log"),
            update_settings_file=env.get("OPSDESK_VPN_UPDATE_SETTINGS")
            or os.path.join(state, "updates.json"),
            auth=auth,
            backend=backend,
            devtools=backend == "fake" or env.get("OPSDESK_VPN_DEVTOOLS") == "1",
            server_name=(env.get("OPSDESK_VPN_SERVER_NAME") or socket.gethostname()).strip()[:63],
            canonical_url=(env.get("OPSDESK_VPN_CANONICAL_URL") or "").strip().rstrip("/"),
            app_port=app_port,
            helper_socket=env.get("OPSDESK_HELPER_SOCKET") or "/run/opsdesk/helper.sock",
            version=read_version(root, backend, env),
        )
        if backend == "fake":
            if os.path.exists("/etc/opsdesk-vpn/server.conf"):
                raise SystemExit("refusing the fake backend on a real server")
            if not os.path.exists(cfg.fake_helper):
                raise SystemExit(
                    "the fake backend is not installed (devtools/ is not shipped in the package)"
                )
        if backend == "fake" and not os.path.exists(cfg.qrencode):
            import devtools.fakesys as fakesys  # dev only: a placeholder QR encoder

            cfg = replace(cfg, qrencode=str(fakesys.Sandbox().bin / "qrencode"))
        return cfg
