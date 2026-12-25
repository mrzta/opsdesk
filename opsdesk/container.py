"""The object graph of one running app: built once by create_app(), reached by the web layer
through ctx.container(). Tests replace a member (for example `helper`) to inject a fake."""

import contextlib
from dataclasses import dataclass

from opsdesk import history as histmod
from opsdesk.config import Config
from opsdesk.patching_store import PatchStore
from opsdesk.ports import Clock, Helper
from opsdesk.services.access_watch import AccessWatchStore
from opsdesk.services.actionlog import ActionLog
from opsdesk.services.agents import AgentHub
from opsdesk.services.ai import AIService
from opsdesk.services.app_tokens import AppTokenStore
from opsdesk.services.auth import AccountStore, AuthService, RateLimiter, SessionStore
from opsdesk.services.backup_plans import BackupPlansService
from opsdesk.services.clientmeta import ClientMeta
from opsdesk.services.cves import CvesService
from opsdesk.services.healing import HealingService
from opsdesk.services.helper_client import HelperClient
from opsdesk.services.homenet import HomeService
from opsdesk.services.insights import InsightsStore
from opsdesk.services.invites import InviteStore
from opsdesk.services.monitoring import MonitoringService
from opsdesk.services.online import OnlineStore
from opsdesk.services.passkeys import ChallengeStore
from opsdesk.services.patching import PatchingService
from opsdesk.services.pc_vpn import PcVpnStore
from opsdesk.services.public_address import PublicAddress
from opsdesk.services.searchindex import SearchIndex
from opsdesk.services.service_checks import ServiceChecksService
from opsdesk.services.status import StatusService
from opsdesk.services.terminal import TerminalHub
from opsdesk.services.updates import UpdateService
from opsdesk.world_news import WorldNews


@dataclass
class Container:
    config: Config
    clock: Clock
    helper: Helper
    accounts: AccountStore
    limiter: RateLimiter
    auth: AuthService
    actionlog: ActionLog
    access: AccessWatchStore
    helper_client: HelperClient
    status: StatusService
    updates: UpdateService
    world_news: WorldNews
    clientmeta: ClientMeta
    invites: InviteStore
    insights: InsightsStore
    patching: PatchingService
    cves: CvesService
    monitoring: MonitoringService
    searchindex: SearchIndex
    service_checks: ServiceChecksService
    app_tokens: AppTokenStore
    pc_vpn: PcVpnStore
    healing: HealingService
    backup_plans: BackupPlansService
    home: HomeService
    ai: AIService
    terminals: TerminalHub
    agents: AgentHub
    public_address: PublicAddress
    online: OnlineStore
    passkey_challenges: ChallengeStore


def build_container(config: Config, helper: Helper, clock: Clock) -> Container:
    def record_event(ts, etype, detail, client=None):
        with contextlib.closing(histmod.History(box["c"].config.history_db)) as hist:
            hist.add_event(ts, etype, client, detail)

    demo_feed = None
    if config.backend == "fake":
        import devtools.fakesys as fakesys  # dev only: canned release feed

        demo_feed = lambda: fakesys.FAKE_RELEASES  # noqa: E731
        from opsdesk.services import demo_security

        demo_security.reset()

    box: dict[str, Container] = {}
    # Late-bound: replacing container.helper reaches every service.
    helper_client = HelperClient(lambda *a, **k: box["c"].helper(*a, **k))
    helper_client.remember_reads = config.snapshot_ttl > 0  # tests set 0 (the fake changes between requests)
    accounts = AccountStore(config.admin_file)
    limiter = RateLimiter(clock, config.login_max_fails, config.login_window)
    actionlog = ActionLog(config.action_log)
    access_store = AccessWatchStore(config.path("access-watch.json"), clock.time)
    patching = PatchingService(
        PatchStore(config.history_db),
        helper_client,
        clock,
        backend=config.backend,
        server_name=config.server_name,
        state_dir=config.state,
        alerts_file=config.alerts_file,
        alerts_state_file=config.alerts_state_file,
        record_event=record_event,
        actionlog=actionlog,
        access=access_store,
    )
    cves = CvesService(config, clock, backend=config.backend, store=patching.store)
    patching.cves = cves
    checks = ServiceChecksService(config, helper_client, clock)
    auth = AuthService(
        accounts,
        limiter,
        enabled=config.auth == "password",
        sessions=SessionStore(lambda: box["c"].config.path("sessions.json"), clock),
    )
    monitoring = MonitoringService(config, helper_client, clock, patching, record_event=record_event)
    patching.monitoring = monitoring

    def ask(host, op, req, timeout):
        if config.backend == "fake":
            from opsdesk.services import demo_docker  # noqa: PLC0415 - only the demo needs it

            return demo_docker.answer(host["name"], op, req)
        return dict(patching._remote_op(host, op, input_obj=req, timeout=timeout) or {})

    healing = HealingService(config, clock, patching, monitoring, checks, ask, record_event)
    monitoring.healing = healing
    backup_plans = BackupPlansService(
        config,
        clock,
        patching,
        monitoring,
        helper_client,
        record_event=record_event,
    )

    def buttons(msg, now):
        from opsdesk.core.actions import decorate  # the core builds on this module

        decorate(box["c"], msg, now)

    monitoring.buttons = buttons
    agents = AgentHub(config, clock)

    def agent_hello(device, address, result):
        agents.patching.hello_from_app(device, address, result)

    def agent_disconnected(device, address):
        host = agents.patching.store.app_host_by_address(address)
        if host is not None:
            agents.monitoring.mark_not_connected(host)

    agents.patching = patching
    agents.monitoring = monitoring
    agents.on_hello = agent_hello
    agents.on_disconnect = agent_disconnected

    box["c"] = Container(
        config=config,
        clock=clock,
        helper=helper,
        accounts=accounts,
        limiter=limiter,
        auth=auth,
        actionlog=actionlog,
        access=access_store,
        helper_client=helper_client,
        status=StatusService(helper_client, clock, config.snapshot_ttl, config.status_cache_secs),
        insights=InsightsStore(lambda: box["c"].config.insights_file),
        clientmeta=ClientMeta(
            lambda: box["c"].config.meta_file,
            clock,
            read_conf=lambda n: str(box["c"].helper_client("conf", n)),
            server_info=helper_client.info,
        ),
        invites=InviteStore(lambda: box["c"].config.invites_file, clock),
        searchindex=SearchIndex(lambda: box["c"].config.path("search-index.json")),
        updates=UpdateService(lambda: box["c"].config, clock, demo_feed=demo_feed),
        world_news=WorldNews(lambda: box["c"].config, clock),
        patching=patching,
        cves=cves,
        monitoring=monitoring,
        service_checks=checks,
        app_tokens=AppTokenStore(lambda: box["c"].config.path("app-tokens.json"), clock),
        pc_vpn=PcVpnStore(lambda: box["c"].config.path("pc-vpn.json"), clock),
        healing=healing,
        backup_plans=backup_plans,
        home=HomeService(config, clock, patching, helper_client, ask, record_event),
        ai=AIService(lambda: box["c"], clock),
        public_address=PublicAddress(config.path("public-address.json")),
        online=OnlineStore(config.path("online.json")),
        terminals=TerminalHub(
            lambda sid: not auth.enabled or (auth.sessions is not None and auth.sessions.valid(sid))
        ),
        agents=agents,
        passkey_challenges=ChallengeStore(clock),
    )
    return box["c"]
