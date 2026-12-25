"""How the container is confined: the web process, the root helper, the filesystem and the key
(Flask-free). Facts only, read from /proc by the app and by the helper; nothing here changes anything."""

import dataclasses
import logging
import os
from typing import Any

from opsdesk.core.context import OpContext
from opsdesk.core.registry import operation
from opsdesk.errors import HelperError
from opsdesk.logging_setup import degraded

log = logging.getLogger(__name__)

MASTER_SECRET = "/run/opsdesk-master.key"  # noqa: S105  # the entrypoint copies the Docker secret here
FEW_CAPABILITIES = 12  # the compose files grant 10; Docker's default set is 14


def _own_status() -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        with open("/proc/self/status") as f:
            for ln in f:
                k, _, v = ln.partition(":")
                out[k] = v.strip()
    except OSError:
        pass
    return out


def _check(cid: str, label: str, good: bool, yes: str, no: str, bad: str = "warn") -> dict[str, str]:
    return {"id": cid, "label": label, "state": "ok" if good else bad, "detail": yes if good else no}


def build_checks(
    root: dict[str, Any], web: dict[str, str], auth: str, key_in_secret: bool
) -> list[dict[str, str]]:
    """The checks, from the root helper's facts and the web process's own. `state` is ok, warn or info."""
    unprivileged = web.get("Uid", "0").split()[:1] != ["0"] and web.get("CapEff", "").strip("0") == ""
    n = root.get("capabilities")
    return [
        _check(
            "web-process",
            "Web interface runs without privileges",
            unprivileged,
            "No administrator rights and no capabilities; it asks the helper for each privileged step.",
            "It runs as root or holds capabilities, so a flaw in it reaches the whole container.",
        ),
        _check(
            "no-new-privileges",
            "Cannot gain privileges",
            web.get("NoNewPrivs") == "1",
            "Programs started by the web process cannot raise their rights.",
            "Turn on no-new-privileges in the compose file.",
        ),
        _check(
            "capabilities",
            "Only the capabilities it needs",
            not root.get("privileged") and isinstance(n, int) and n <= FEW_CAPABILITIES,
            "%s capabilities, for WireGuard, the firewall and DNS." % n,
            "Privileged, or %s capabilities: more than needed. Use cap_drop: [ALL], as in compose.yaml." % n,
        ),
        _check(
            "read-only-root",
            "Read-only filesystem",
            bool(root.get("read_only_root")),
            "The image cannot change while it runs; state lives in the volumes.",
            "Add read_only: true and the tmpfs entries from compose.yaml.",
        ),
        _check(
            "seccomp",
            "System-call filter",
            bool(root.get("seccomp")),
            "Docker's default seccomp profile is on.",
            "No seccomp profile is active (seccomp=unconfined?).",
        ),
        _check(
            "sign-in",
            "Sign-in required",
            auth != "none",
            "The interface asks for the admin password.",
            "Sign-in is off (OPSDESK_VPN_AUTH=none): anyone who can reach the page can use it.",
        ),
        _check(
            "master-key",
            "Key for saved credentials",
            key_in_secret,
            "Held in a Docker secret, apart from the data volume and its backups.",
            "Stored in the data volume. A Docker secret keeps it out of volume copies (docker/README.md).",
            bad="info",
        ),
    ]


@dataclasses.dataclass(frozen=True)
class HardeningInput:
    pass


@dataclasses.dataclass(frozen=True)
class HardeningResult:
    applicable: bool
    state: str
    checks: list[dict[str, str]]


@operation(
    "security.hardening",
    mode="read",
    summary="Report how the container is confined (privileges, capabilities, filesystem, key); facts only.",
    input_type=HardeningInput,
    output_type=HardeningResult,
)
def hardening(ctx: OpContext, _inp: HardeningInput) -> HardeningResult:
    try:
        root = ctx.container.helper_client.json("posture")
    except (HelperError, ValueError) as e:
        degraded(log, "container posture", e)
        root = {}
    if not root.get("container"):
        return HardeningResult(applicable=False, state="info", checks=[])
    checks = build_checks(root, _own_status(), ctx.container.config.auth, os.path.exists(MASTER_SECRET))
    state = "warn" if any(c["state"] == "warn" for c in checks) else "ok"
    return HardeningResult(applicable=True, state=state, checks=checks)
