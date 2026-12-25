"""What every blueprint needs from the running app, looked up per request.

Blueprints import functions from here instead of touching module globals, so one process can
hold several differently-configured apps (the tests do) and a fake helper can be injected.
"""

import re

from flask import current_app, g, request, session

from opsdesk.container import Container
from opsdesk.core import insights as core_insights
from opsdesk.core.context import OpContext
from opsdesk.errors import HelperError
from opsdesk.formatting import abs_time, ago, human_bytes
from opsdesk.services.cache import FAIL_RETRY_SECS, _cache, cached

__all__ = [
    "HelperError", "abs_time", "ago", "human_bytes", "container", "app_config",
    "snapshot", "drop_snapshot", "find_client", "interface_since", "server_info",
    "log_action", "core_ctx", "valid_name", "NAME_RE",
    "cached", "_cache", "FAIL_RETRY_SECS", "effective_canonical",
]  # fmt: skip

NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$")


def container() -> Container:
    return current_app.extensions["opsdesk"]


def app_config():
    return container().config


def snapshot():
    return container().status.snapshot()


def drop_snapshot():
    container().status.drop()


def find_client(name):
    return container().status.find_client(name)


def interface_since():
    return container().status.interface_since()


def server_info():
    return container().helper_client.info()


def valid_name(name):
    return bool(name) and bool(NAME_RE.match(name)) and not name.isdigit() and name != "server"


def effective_canonical():
    """The one canonical app address (see opsdesk.core.insights.effective_canonical)."""
    return core_insights.effective_canonical(container())


def log_action(action, name="", result="ok", **extra):
    c = container()
    c.actionlog.record(
        action,
        user=session.get("user", "-" if c.config.auth == "password" else "internal"),
        ip=request.remote_addr,
        name=name,
        result=result,
        **extra,
    )


def core_ctx() -> OpContext:
    c = container()
    app_tok = getattr(g, "app_token", None)
    if app_tok is not None:
        return OpContext(
            container=c,
            actor="app:%s" % app_tok["name"],
            ip=request.remote_addr or "-",
            sid="",
            app_token=app_tok,
        )
    default_actor = "-" if c.config.auth == "password" else "internal"
    actor = session.get("user", default_actor)
    return OpContext(
        container=c,
        actor=str(actor) if actor is not None else default_actor,
        ip=request.remote_addr or "-",
        sid=str(session.get("sid") or ""),
    )
