"""Data sources for the live stream (Flask-free): the sampler's reads and the hub wiring.

The web layer keeps only the SSE framing and the session checks. The hub's sampler thread calls
these operations with an internal context, so no request or app context is involved.
"""

from dataclasses import dataclass
from typing import Any

from opsdesk.container import Container
from opsdesk.core.alerts_view import AlertsViewInput
from opsdesk.core.attention import AttentionListInput, build_headline
from opsdesk.core.clients import ONLINE_SECS
from opsdesk.core.context import OpContext
from opsdesk.core.devices import DevicesListInput
from opsdesk.core.jobs import EmptyInput as JobsEmpty
from opsdesk.core.network_view import NetworkServicesInput, NetworkSummaryInput
from opsdesk.core.rates import RateTracker
from opsdesk.core.registry import execute, operation
from opsdesk.core.settings_view import EmptyInput as SettingsEmpty
from opsdesk.core.stores import history_store
from opsdesk.core.timeline import audit_job, decorate_events
from opsdesk.services.stream import StreamHub


@dataclass(frozen=True)
class SampleInput:
    pass


@dataclass(frozen=True)
class SampleResult:
    clients: list[dict[str, Any]]
    dump: Any


@dataclass(frozen=True)
class EventsSinceInput:
    cursor: int | None = None


@dataclass(frozen=True)
class EventsSinceResult:
    events: list[dict[str, Any]]
    cursor: int | None


@dataclass(frozen=True)
class LiveMetricsInput:
    host_id: str


@dataclass(frozen=True)
class LiveMetricsResult:
    payload: dict[str, Any] | None


@operation(
    "stream.sample",
    mode="read",
    summary="Read one live sample: the client list and the raw WireGuard peer dump.",
    input_type=SampleInput,
    output_type=SampleResult,
    errors=("helper_failed",),
)
def sample(ctx: OpContext, _inp: SampleInput) -> SampleResult:
    c = ctx.container
    return SampleResult(clients=c.status.snapshot()["clients"], dump=c.helper_client.json("dump"))


@operation(
    "stream.events_since",
    mode="read",
    summary="Read activity events newer than a cursor (a missing cursor only learns the newest id).",
    input_type=EventsSinceInput,
    output_type=EventsSinceResult,
)
def events_since(ctx: OpContext, inp: EventsSinceInput) -> EventsSinceResult:
    rows, cursor = history_store(ctx.container).events_since(inp.cursor)
    return EventsSinceResult(events=rows, cursor=cursor)


@operation(
    "stream.live_metrics",
    mode="read",
    summary="Fetch and record one live metrics sample of a monitored host (null when the host is unknown).",
    input_type=LiveMetricsInput,
    output_type=LiveMetricsResult,
    errors=("helper_failed",),
)
def live_metrics(ctx: OpContext, inp: LiveMetricsInput) -> LiveMetricsResult:
    return LiveMetricsResult(payload=ctx.container.monitoring.live(inp.host_id))


def build_hub(container: Container) -> StreamHub:
    """The stream hub of this container, reading through the operations above."""
    ctx = OpContext(container, actor="stream")

    def fetch() -> tuple[list[dict[str, Any]], Any]:
        res = execute("stream.sample", ctx, SampleInput())
        return res.clients, res.dump

    def events(cursor: int | None) -> tuple[list[dict[str, Any]], int | None]:
        res = execute("stream.events_since", ctx, EventsSinceInput(cursor=cursor))
        return decorate_events(container, res.events), res.cursor

    def metrics(host_id: str) -> dict[str, Any] | None:
        return execute("stream.live_metrics", ctx, LiveMetricsInput(host_id=host_id)).payload

    def devices() -> list[dict[str, Any]]:
        return execute("devices.list", ctx, DevicesListInput()).devices

    def attention() -> list[dict[str, Any]]:
        return execute("attention.list", ctx, AttentionListInput()).items

    def network() -> list[dict[str, Any]]:
        return [execute("network.summary", ctx, NetworkSummaryInput()).network]

    def services() -> list[dict[str, Any]]:
        return execute("network.services", ctx, NetworkServicesInput()).services

    def alerts() -> list[dict[str, Any]]:
        return [execute("alerts.view", ctx, AlertsViewInput()).alerts]

    def settings() -> list[dict[str, Any]]:
        return [execute("settings.summary", ctx, SettingsEmpty()).settings]

    def jobs() -> list[dict[str, Any]]:
        # The AI audit (timeline.py) and the background jobs (jobs.py): one `job` stream.
        return [audit_job(container), *execute("jobs.list", ctx, JobsEmpty()).jobs]

    return StreamHub(
        fetch,
        RateTracker(min_dt=0.9),
        events,
        online_secs=ONLINE_SECS,
        max_subscribers=12,
        metrics=metrics,
        devices=devices,
        attention=attention,
        attention_headline=build_headline,
        network=network,
        services=services,
        alerts=alerts,
        jobs=jobs,
        keyed=(("settings", settings, "settings", "settings_removed", 30.0),),
    )
