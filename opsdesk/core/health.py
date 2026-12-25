"""Header health pill: is the WireGuard interface up? (Flask-free)"""

from dataclasses import dataclass

from opsdesk.core.context import OpContext
from opsdesk.core.registry import operation
from opsdesk.core.server import wg_unit
from opsdesk.errors import HelperError


@dataclass(frozen=True)
class HealthInput:
    pass


@dataclass(frozen=True)
class HealthResult:
    state: str
    label: str
    detail: str


@operation(
    "health.status",
    mode="read",
    summary="Summarise whether the WireGuard interface is up, for the header health pill.",
    input_type=HealthInput,
    output_type=HealthResult,
)
def health_status(ctx: OpContext, _inp: HealthInput) -> HealthResult:
    try:
        st = ctx.container.helper_client.json("status")
    except (HelperError, ValueError) as e:
        return HealthResult(state="unknown", label="Status unknown", detail=str(e))
    active = st.get("active") or "unknown"
    unit = st.get("unit") or wg_unit(ctx.container)
    iface = st.get("interface")
    # Real interface state wins over the systemd unit state: wg-quick@ is a
    # oneshot ("active · exited" is normal), and it can say active while the
    # interface itself is gone.
    if iface == "up":
        state, label = "ok", "WireGuard up"
        detail = "%s: up" % unit
        if st.get("port"):
            detail += ", port %s" % st["port"]
        if st.get("peer_count") is not None:
            detail += ", %s peer%s" % (st["peer_count"], "" if st["peer_count"] == 1 else "s")
    elif iface == "down":
        state, label, detail = "down", "WireGuard down", "%s: interface down (unit %s)" % (unit, active)
    elif active == "active":
        state, label, detail = "ok", "WireGuard up", "%s: %s" % (unit, active)
    elif active in ("activating", "reloading", "deactivating"):
        state, label, detail = "warn", "WireGuard " + active, "%s: %s" % (unit, active)
    else:
        state, label, detail = "down", "WireGuard down", "%s: %s" % (unit, active)
    if state == "ok" and st.get("ip_forward") is False:
        # The tunnel connects, but nothing past the server answers: the classic
        # "handshake works, 92 B received" symptom. The firewall unit switches it
        # back on at every boot; this says so until then.
        state, label = "warn", "No internet for clients"
        detail = (
            "IPv4 forwarding is off (net.ipv4.ip_forward = 0), so VPN clients connect "
            "but reach nothing past this server. Fix: run docker compose up -d again "
            "(the container sets net.ipv4.ip_forward=1), or check the host's sysctl settings."
        )
    return HealthResult(state=state, label=label, detail=detail)
