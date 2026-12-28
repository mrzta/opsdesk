"""Flask-free application core: typed operations, context, registry, and stores."""

from opsdesk.core import app_status as _app_status  # noqa: F401 - register companion app status
from opsdesk.core import backups as _backups  # noqa: F401 - register backup operations
from opsdesk.core import client_log as _client_log  # noqa: F401 - register error reports from the interface
from opsdesk.core import clients as _clients  # noqa: F401 - register client operations
from opsdesk.core import dns as _dns  # noqa: F401 - register DNS operations
from opsdesk.core import domains as _domains  # noqa: F401 - register domain operations
from opsdesk.core import health as _health  # noqa: F401 - register health operations
from opsdesk.core import invites as _invites  # noqa: F401 - register invite operations
from opsdesk.core import links as _links  # noqa: F401 - register exit node operations
from opsdesk.core import logs as _logs  # noqa: F401 - register central log operations
from opsdesk.core import network_view as _network_view  # noqa: F401 - register network summary operations
from opsdesk.core import passkeys as _passkeys  # noqa: F401 - register passkey operations
from opsdesk.core import pc_vpn as _pc_vpn  # noqa: F401 - register the VPN of PCs with the app
from opsdesk.core import security as _security  # noqa: F401 - register sign-in security operations
from opsdesk.core import server as _server  # noqa: F401 - register server and network operations
from opsdesk.core import updates as _updates  # noqa: F401 - register update operations
from opsdesk.core import vpn_providers as _vpn_providers  # noqa: F401 - register public VPN exits
from opsdesk.core import web_interface as _web_interface  # noqa: F401 - register the web interface switch
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import (
    REGISTRY,
    OperationSpec,
    describe,
    describe_all,
    execute,
    get,
    list_ops,
    operation,
)

__all__ = [
    "CoreError",
    "OpContext",
    "OperationSpec",
    "REGISTRY",
    "describe",
    "describe_all",
    "execute",
    "get",
    "list_ops",
    "operation",
]
