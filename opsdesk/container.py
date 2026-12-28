"""The object graph of one running app: built once by create_app(), reached by the web layer
through ctx.container(). Tests replace a member (for example `helper`) to inject a fake."""

from dataclasses import dataclass

from opsdesk.config import Config
from opsdesk.ports import Clock, Helper
from opsdesk.services.actionlog import ActionLog
from opsdesk.services.app_tokens import AppTokenStore
from opsdesk.services.auth import AccountStore, AuthService, RateLimiter, SessionStore
from opsdesk.services.clientmeta import ClientMeta
from opsdesk.services.helper_client import HelperClient
from opsdesk.services.invites import InviteStore
from opsdesk.services.passkeys import ChallengeStore
from opsdesk.services.pc_vpn import PcVpnStore
from opsdesk.services.status import StatusService
from opsdesk.services.updates import UpdateService


@dataclass
class Container:
    config: Config
    clock: Clock
    helper: Helper
    accounts: AccountStore
    limiter: RateLimiter
    auth: AuthService
    actionlog: ActionLog
    helper_client: HelperClient
    status: StatusService
    updates: UpdateService
    clientmeta: ClientMeta
    invites: InviteStore
    app_tokens: AppTokenStore
    pc_vpn: PcVpnStore
    passkey_challenges: ChallengeStore


def build_container(config: Config, helper: Helper, clock: Clock) -> Container:
    demo_feed = None
    if config.backend == "fake":
        import devtools.fakesys as fakesys  # dev only: canned release feed

        demo_feed = lambda: fakesys.FAKE_RELEASES  # noqa: E731

    box: dict[str, Container] = {}
    # Late-bound: replacing container.helper reaches every service.
    helper_client = HelperClient(lambda *a, **k: box["c"].helper(*a, **k))
    helper_client.remember_reads = config.snapshot_ttl > 0  # tests set 0 (the fake changes between requests)
    accounts = AccountStore(config.admin_file)
    limiter = RateLimiter(clock, config.login_max_fails, config.login_window)
    box["c"] = Container(
        config=config,
        clock=clock,
        helper=helper,
        accounts=accounts,
        limiter=limiter,
        auth=AuthService(
            accounts,
            limiter,
            enabled=config.auth == "password",
            sessions=SessionStore(lambda: box["c"].config.path("sessions.json"), clock),
        ),
        actionlog=ActionLog(config.action_log),
        helper_client=helper_client,
        status=StatusService(helper_client, clock, config.snapshot_ttl, config.status_cache_secs),
        clientmeta=ClientMeta(
            lambda: box["c"].config.meta_file,
            clock,
            read_conf=lambda n: str(box["c"].helper_client("conf", n)),
            server_info=helper_client.info,
        ),
        invites=InviteStore(lambda: box["c"].config.invites_file, clock),
        updates=UpdateService(lambda: box["c"].config, clock, demo_feed=demo_feed),
        app_tokens=AppTokenStore(lambda: box["c"].config.path("app-tokens.json"), clock),
        pc_vpn=PcVpnStore(lambda: box["c"].config.path("pc-vpn.json"), clock),
        passkey_challenges=ChallengeStore(clock),
    )
    return box["c"]
