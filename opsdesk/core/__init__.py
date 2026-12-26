"""Flask-free application core: typed operations, context, registry, and stores."""

from opsdesk.core import access as _access  # noqa: F401 - register access watch operations
from opsdesk.core import activity as _activity  # noqa: F401 - register activity operations
from opsdesk.core import agent as _agent  # noqa: F401 - register Windows PC actions
from opsdesk.core import ai as _ai  # noqa: F401 - register AI assistant operations
from opsdesk.core import alert_page as _alert_page  # noqa: F401 - register what can be done about an alert
from opsdesk.core import alerts as _alerts  # noqa: F401 - register alert operations
from opsdesk.core import alerts_view as _alerts_view  # noqa: F401 - register the alerts record
from opsdesk.core import app_status as _app_status  # noqa: F401 - register companion app status
from opsdesk.core import ask as _ask  # noqa: F401 - register Ask OpsDesk
from opsdesk.core import attention as _attention  # noqa: F401 - register attention operations
from opsdesk.core import backup_plans as _backup_plans  # noqa: F401 - register encrypted backup plans
from opsdesk.core import backups as _backups  # noqa: F401 - register backup and S3 operations
from opsdesk.core import client_log as _client_log  # noqa: F401 - register error reports from the interface
from opsdesk.core import clients as _clients  # noqa: F401 - register client operations
from opsdesk.core import cloudflare as _cloudflare  # noqa: F401 - register Cloudflare operations
from opsdesk.core import colour_scheme as _colour_scheme  # noqa: F401 - register colour scheme operations
from opsdesk.core import container_registry as _container_registry  # noqa: F401 - register registry operations
from opsdesk.core import daily as _daily  # noqa: F401 - register the daily news
from opsdesk.core import device_detail as _device_detail  # noqa: F401 - register device detail operations
from opsdesk.core import devices as _devices  # noqa: F401 - register device operations
from opsdesk.core import dns as _dns  # noqa: F401 - register DNS operations
from opsdesk.core import docker as _docker  # noqa: F401 - register container operations
from opsdesk.core import domains as _domains  # noqa: F401 - register domain operations
from opsdesk.core import explain as _explain  # noqa: F401 - register explanations
from opsdesk.core import files_explorer as _files_explorer  # noqa: F401 - register file explorer operations
from opsdesk.core import files_transfer as _files_transfer  # noqa: F401 - register cross-store file operations
from opsdesk.core import hardening as _hardening  # noqa: F401 - register container posture operations
from opsdesk.core import healing as _healing  # noqa: F401 - register self-healing operations
from opsdesk.core import health as _health  # noqa: F401 - register health operations
from opsdesk.core import homenet as _homenet  # noqa: F401 - register home map operations
from opsdesk.core import insights as _insights  # noqa: F401 - register insight operations
from opsdesk.core import invites as _invites  # noqa: F401 - register invite operations
from opsdesk.core import jobs as _jobs  # noqa: F401 - register job operations
from opsdesk.core import links as _links  # noqa: F401 - register exit node operations
from opsdesk.core import local_files as _local_files  # noqa: F401 - register local file operations
from opsdesk.core import logs as _logs  # noqa: F401 - register central log operations
from opsdesk.core import machines as _machines  # noqa: F401 - register host monitoring operations
from opsdesk.core import morning as _morning  # noqa: F401 - register morning summary operations
from opsdesk.core import mounts as _mounts  # noqa: F401 - register mount operations
from opsdesk.core import network_view as _network_view  # noqa: F401 - register network summary operations
from opsdesk.core import news as _news  # noqa: F401 - register world news operations
from opsdesk.core import online as _online  # noqa: F401 - register putting sites online
from opsdesk.core import passkeys as _passkeys  # noqa: F401 - register passkey operations
from opsdesk.core import patch_overview as _patch_overview  # noqa: F401 - register the Updates overview
from opsdesk.core import patching as _patching  # noqa: F401 - register patching operations
from opsdesk.core import pc_vpn as _pc_vpn  # noqa: F401 - register the VPN of PCs with the app
from opsdesk.core import proxmox as _proxmox  # noqa: F401 - register Proxmox management operations
from opsdesk.core import s3_files as _s3_files  # noqa: F401 - register S3 file operations
from opsdesk.core import s3_view as _s3_view  # noqa: F401 - register S3 read operations
from opsdesk.core import security as _security  # noqa: F401 - register sign-in security operations
from opsdesk.core import security_advice as _security_advice  # noqa: F401 - register the security advice
from opsdesk.core import security_center as _security_center  # noqa: F401 - register security check-up operations
from opsdesk.core import security_cves as _security_cves  # noqa: F401 - register outstanding CVEs
from opsdesk.core import server as _server  # noqa: F401 - register server and network operations
from opsdesk.core import services as _services  # noqa: F401 - register service-check operations
from opsdesk.core import settings_view as _settings_view  # noqa: F401 - register settings operations
from opsdesk.core import sftp as _sftp  # noqa: F401 - register SFTP client operations
from opsdesk.core import stacks as _stacks  # noqa: F401 - register Docker stack operations
from opsdesk.core import stream as _stream  # noqa: F401 - register live stream operations
from opsdesk.core import terminal as _terminal  # noqa: F401 - register terminal operations
from opsdesk.core import timeline as _timeline  # noqa: F401 - register activity timeline operations
from opsdesk.core import transfers as _transfers  # noqa: F401 - register the transfer queue
from opsdesk.core import update_advice as _update_advice  # noqa: F401 - register the advice
from opsdesk.core import updates as _updates  # noqa: F401 - register update operations
from opsdesk.core import uploads as _uploads  # noqa: F401 - register uploads in pieces
from opsdesk.core import vault as _vault  # noqa: F401 - register zero-knowledge vault operations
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
