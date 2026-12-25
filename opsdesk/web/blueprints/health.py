import time

from flask import Blueprint, jsonify

from opsdesk.core import execute
from opsdesk.core.health import HealthInput
from opsdesk.web.ctx import app_config, core_ctx

bp = Blueprint("health", __name__)


@bp.get("/api/health")
def api_health():
    """Public: is the WireGuard interface up, and which version runs (the updater's health check)."""
    res = execute("health.status", core_ctx(), HealthInput())
    return jsonify(
        state=res.state,
        label=res.label,
        detail=res.detail,
        version=app_config().version,
        time=int(time.time()),
    )
