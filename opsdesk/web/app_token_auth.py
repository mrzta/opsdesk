"""Single source of truth for what Bearer app tokens may access."""

# Operations allowed via `GET /api/v1/ops/<op_id>`.
# NEVER widen this to `mode == "read"` — many read ops return secrets, configs, or logs.
ALLOWED_OPS: frozenset[str] = frozenset({"app.status"})

# The only operations a token may POST. They check the scope and (for app.set_exit) that the
# caller is the token's own device; logs.send takes its device from the token instead.
ALLOWED_WRITES: frozenset[str] = frozenset({"app.set_exit", "logs.send"})
WRITE_SCOPES: dict[str, frozenset[str]] = {
    "app.set_exit": frozenset({"exit", "manage"}),
    "logs.send": frozenset({"exit", "manage"}),
}

# `(HTTP method, Flask endpoint)` pairs allowed for a valid Bearer app token.
# Everything else — including any route added in the future — receives 403 Forbidden.
ALLOWED_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        ("GET", "api_v1.run_read"),  # further restricted to op_id in ALLOWED_OPS
        ("GET", "stream.api_stream"),  # filtered status-only SSE stream
        ("POST", "api_v1.run_any"),  # further restricted to op_id in ALLOWED_WRITES
    }
)


def extract_bearer_token(auth_header: str) -> tuple[bool, str]:
    """Return `(header_present, token)`. If `Authorization` starts with `Bearer` (case-insensitive),
    the request is judged by the token alone and never falls back to a browser cookie."""
    raw = (auth_header or "").strip()
    if not raw:
        return False, ""
    scheme, _, rest = raw.partition(" ")
    if scheme.lower() != "bearer":
        return False, ""
    return True, rest.strip()


def manage_device(app_token: dict | None) -> str:
    """The one VPN device a manage token may control; empty means it is not a manage token."""
    if not isinstance(app_token, dict) or str(app_token.get("scope") or "look") != "manage":
        return ""
    return str(app_token.get("device") or "")


def write_scope_allowed(app_token: dict | None, op_id: str) -> bool:
    """True when the token's scope may POST `op_id` (a look token never can)."""
    scope = str((app_token or {}).get("scope") or "look")
    return scope in WRITE_SCOPES.get(op_id, frozenset())


def route_allowed(method: str, endpoint: str | None, view_args: dict | None) -> bool:
    """True only when `(method, endpoint)` is on the explicit allowlist (and `op_id` for ops)."""
    if not endpoint or (method.upper(), endpoint) not in ALLOWED_ROUTES:
        return False
    if endpoint == "api_v1.run_read":
        op_id = str((view_args or {}).get("op_id") or "")
        return op_id in ALLOWED_OPS
    if endpoint == "api_v1.run_any":
        op_id = str((view_args or {}).get("op_id") or "")
        return op_id in ALLOWED_WRITES
    return True
