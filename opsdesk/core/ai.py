"""AI assistant: provider settings, connecting to a provider, the read-only audit and its reports
(Flask-free).

Nothing here changes a machine: the only write is the provider settings file through the root
helper. The API key is never returned, logged or put in a URL."""

import contextlib
from dataclasses import dataclass, field
from typing import Any

from opsdesk.ai.audit import report_to_markdown
from opsdesk.ai.providers import (
    ANTHROPIC_DEFAULT_MODELS,
    NEEDS_ADDRESS,
    OPENCODE_ENDPOINT_LABELS,
    PROVIDER_LABELS,
)
from opsdesk.ai.store import REPORT_ID_RE
from opsdesk.ai.usage import AREAS
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation


def _models_for_page(ctx: OpContext, settings: dict[str, Any]) -> tuple[list[str], str]:
    state = ctx.container.ai.store().state()
    models = state.get("models") if isinstance(state.get("models"), list) else []
    if models and state.get("models_provider") == settings.get("provider"):
        return [str(m) for m in models[:200]], str(state.get("models_error") or "")
    if settings.get("provider") == "anthropic":
        return list(ANTHROPIC_DEFAULT_MODELS), str(state.get("models_error") or "")
    return [], str(state.get("models_error") or "")


def _or(value: str | None, default: Any) -> Any:
    return default if value is None else value


# ---------------------------------------------------------------- settings
@dataclass(frozen=True)
class AiSettingsInput:
    pass


@dataclass(frozen=True)
class AiSettingsResult:
    settings: dict[str, Any]
    base_url_display: str
    endpoint_label: str
    providers: dict[str, str]
    models: list[str]
    models_error: str
    anthropic_defaults: list[str]
    needs_address: list[str]
    use: dict[str, Any]


@operation(
    "ai.settings",
    mode="read",
    summary="Read the AI provider settings (never the key), the loaded models, and where AI is used.",
    input_type=AiSettingsInput,
    output_type=AiSettingsResult,
)
def settings(ctx: OpContext, _inp: AiSettingsInput) -> AiSettingsResult:
    s = ctx.container.ai
    current = s.load_settings()
    models, models_error = _models_for_page(ctx, current)
    return AiSettingsResult(
        settings=current,
        base_url_display=s.effective_base_url(current),
        endpoint_label=OPENCODE_ENDPOINT_LABELS.get(str(current.get("base_url") or ""), ""),
        providers=dict(PROVIDER_LABELS),
        models=models,
        models_error=models_error,
        anthropic_defaults=list(ANTHROPIC_DEFAULT_MODELS),
        needs_address=list(NEEDS_ADDRESS),
        use=_use(ctx),
    )


def _use(ctx: OpContext) -> dict[str, Any]:
    store = ctx.container.ai.usage()
    data = store.read()
    rows = data["months"].get(store.month()) or {}
    return {
        "limit": data["limit"],
        "used": store.used(data),
        "areas": [
            {
                "key": key,
                "name": name,
                "sends": sends,
                "on": key not in data["off"],
                "tokens": sum((rows.get(key) or {}).get(k, 0) for k in ("in", "out")),
                "calls": (rows.get(key) or {}).get("calls", 0),
            }
            for key, (name, sends) in AREAS.items()
        ],
    }


@dataclass(frozen=True)
class SaveAiSettingsResult:
    saved: bool = True


@dataclass(frozen=True)
class SaveUseInput:
    limit: int = 0
    off: list[str] = field(default_factory=list)


@operation(
    "ai.save_use",
    mode="write",
    summary="Save the monthly AI limit (tokens, 0 for none) and the parts of the app that may not use AI.",
    input_type=SaveUseInput,
    output_type=SaveAiSettingsResult,
    errors=("invalid_settings",),
)
def save_use(ctx: OpContext, inp: SaveUseInput) -> SaveAiSettingsResult:
    if not 0 <= inp.limit <= 10_000_000_000 or any(a not in AREAS for a in inp.off):
        raise CoreError("invalid_settings", "The limit must be a whole number of tokens, 0 for none.")
    ctx.container.ai.usage().save(inp.limit, inp.off)
    ctx.log_action("ai_use_save", limit=inp.limit, off=",".join(inp.off) or "-", result="ok")
    return SaveAiSettingsResult()


@dataclass(frozen=True)
class SaveAiSettingsInput:
    provider: str = ""
    base_url: str = ""
    audit_model: str = ""
    nightly_model: str = ""
    nightly: bool = False
    morning_time: str = ""
    token_budget: str = ""
    api_key: str = ""
    clear_key: bool = False


@operation(
    "ai.save_settings",
    mode="write",
    summary="Validate and save the AI provider settings (a new provider, endpoint or key resets the models).",
    input_type=SaveAiSettingsInput,
    output_type=SaveAiSettingsResult,
    errors=("invalid_settings",),
)
def save_settings(ctx: OpContext, inp: SaveAiSettingsInput) -> SaveAiSettingsResult:
    svc = ctx.container.ai
    values = {
        "provider": inp.provider,
        "base_url": inp.base_url,
        "audit_model": inp.audit_model,
        "nightly_model": inp.nightly_model,
        "nightly": inp.nightly,
        "morning_time": inp.morning_time,
        "token_budget": inp.token_budget,
    }
    key = inp.api_key
    before = svc.load_settings()
    try:
        svc.save_settings(values, key=key, clear_key=inp.clear_key)
    except ValueError as e:
        ctx.log_action("ai_settings_save", result="error: %s" % str(e)[:120])
        raise CoreError("invalid_settings", "AI settings not saved: %s" % e) from e
    # Keep the loaded model list unless it may now be wrong: a different provider,
    # endpoint or key needs a fresh Connect.
    after = svc.load_settings()
    if inp.clear_key or key.strip() or any(before.get(f) != after.get(f) for f in ("provider", "base_url")):
        svc.store().update_state(models=[], models_provider="", models_error="")
    ctx.log_action(
        "ai_settings_save",
        result="ok",
        provider=values["provider"],
        key=("cleared" if inp.clear_key else "set" if key.strip() else "kept"),
        nightly="on" if values["nightly"] else "off",
    )
    return SaveAiSettingsResult()


@dataclass(frozen=True)
class AiTestInput:
    """Fields left as None keep their saved value; with none of provider, audit_model and
    base_url given, the saved settings are tested as they are."""

    provider: str | None = None
    base_url: str | None = None
    audit_model: str | None = None
    nightly_model: str | None = None
    token_budget: str | None = None
    api_key: str = ""


@dataclass(frozen=True)
class AiTestResult:
    ok: bool
    message: str
    result: dict[str, Any] = field(default_factory=dict)


@operation(
    "ai.test",
    mode="write",
    summary="Make one small request to the provider to check the settings and key (uses a few tokens).",
    input_type=AiTestInput,
    output_type=AiTestResult,
)
def test_connection(ctx: OpContext, inp: AiTestInput) -> AiTestResult:
    s = ctx.container.ai
    saved = s.load_settings()
    if any(v is not None for v in (inp.provider, inp.audit_model, inp.base_url)):
        current = {
            **saved,
            "provider": _or(inp.provider, saved.get("provider", "anthropic")),
            "base_url": _or(inp.base_url, saved.get("base_url", "")),
            "audit_model": _or(inp.audit_model, saved.get("audit_model", "")),
            "nightly_model": _or(inp.nightly_model, saved.get("nightly_model", "")),
            "token_budget": _or(inp.token_budget, saved.get("token_budget", 400000)),
        }
    else:
        current = saved
    res = s.test(current, key_override=inp.api_key)
    if res.get("ok"):
        usage = res.get("usage") or {}
        msg = "Test succeeded in %.2f s with %s: %s input + %s output tokens." % (
            float(res.get("secs") or 0),
            res.get("model") or current.get("audit_model") or "?",
            int(usage.get("input_tokens") or 0),
            int(usage.get("output_tokens") or 0),
        )
        ctx.log_action(
            "ai_settings_test",
            result="ok",
            model=res.get("model") or "-",
            secs="%.2f" % float(res.get("secs") or 0),
            provider=current.get("provider") or "-",
        )
    else:
        msg = "Test failed: %s" % (res.get("error") or "unknown error")
        ctx.log_action("ai_settings_test", result="error: %s" % str(res.get("error") or "")[:120])
    return AiTestResult(ok=bool(res.get("ok")), message=msg, result=res)


@dataclass(frozen=True)
class ConnectInput:
    """`provider` None means: do not save anything first, just load the models."""

    provider: str | None = None
    base_url: str = ""
    api_key: str = ""


@dataclass(frozen=True)
class ConnectResult:
    ok: bool
    models: list[str]
    error: str
    base_url: str
    endpoint_label: str


@operation(
    "ai.connect",
    mode="write",
    summary="Save the provider (and a new key, if given), then load the models the key can use.",
    input_type=ConnectInput,
    output_type=ConnectResult,
    errors=("not_connected",),
)
def connect(ctx: OpContext, inp: ConnectInput) -> ConnectResult:
    """For OpenCode the endpoint (Go or Zen) is found from which one accepts the key, and saved."""
    s = ctx.container.ai
    saved = s.load_settings()
    if inp.provider is not None:
        values = {
            **saved,
            "provider": inp.provider,
            "base_url": inp.base_url if inp.provider in NEEDS_ADDRESS else "",
        }
        try:
            s.save_settings(values, key=inp.api_key)
        except ValueError as e:
            raise CoreError("not_connected", "Not connected: %s" % e) from e
    current = s.load_settings()
    models, error, base = s.list_models_detect(current)
    if not error:
        fix = {}
        if base and current.get("provider") == "opencode" and base != current.get("base_url"):
            fix["base_url"] = base
        # Models left over from another provider or key are not offered here: pick the first offered.
        for name in ("audit_model", "nightly_model"):
            if models and current.get(name) not in models:
                fix[name] = models[0]
        if fix:
            with contextlib.suppress(ValueError):
                s.save_settings({**current, **fix})
    s.store().update_state(
        models=models[:200] if (models and not error) or current.get("provider") == "anthropic" else [],
        models_provider=current.get("provider") or "",
        models_error=error,
    )
    ctx.log_action(
        "ai_settings_models",
        result="error: %s" % error[:120] if error else "ok",
        provider=current.get("provider") or "-",
        count=len(models),
    )
    return ConnectResult(
        ok=not error,
        models=list(models),
        error=error,
        base_url=base,
        endpoint_label=OPENCODE_ENDPOINT_LABELS.get(base, ""),
    )


# ---------------------------------------------------------------- audit
@dataclass(frozen=True)
class AuditInput:
    pass


@dataclass(frozen=True)
class AuditViewResult:
    settings: dict[str, Any]
    progress: dict[str, Any]
    running: bool
    report: dict[str, Any] | None
    history: list[dict[str, Any]]
    now: int


@operation(
    "ai.audit_view",
    mode="read",
    summary="Read the audit page: settings, live progress, the latest report and past reports.",
    input_type=AuditInput,
    output_type=AuditViewResult,
)
def audit_view(ctx: OpContext, _inp: AuditInput) -> AuditViewResult:
    s = ctx.container.ai
    s.ensure_demo_seed()
    progress = s.progress()
    return AuditViewResult(
        settings=s.load_settings(),
        progress=progress,
        running=bool(progress.get("status") == "running" and s.busy()),
        report=s.report_view(s.latest_report()),
        history=s.reports(),
        now=int(ctx.container.clock.time()),
    )


@dataclass(frozen=True)
class StartAuditResult:
    report_id: str


@operation(
    "ai.start_audit",
    mode="write",
    summary="Start one read-only AI audit in the background; returns its report id.",
    input_type=AuditInput,
    output_type=StartAuditResult,
    errors=("audit_not_started",),
)
def start_audit(ctx: OpContext, _inp: AuditInput) -> StartAuditResult:
    try:
        rid = ctx.container.ai.start_audit("manual", actor=ctx.actor, ip=ctx.ip)
    except ValueError as e:
        ctx.log_action("ai_audit_start", result="error: %s" % str(e)[:120])
        raise CoreError("audit_not_started", str(e)) from e
    ctx.log_action("ai_audit_start", result="ok", report=rid)
    return StartAuditResult(report_id=rid)


@dataclass(frozen=True)
class AuditStatusResult:
    status: str
    running: bool
    id: str
    report_id: str
    started: int
    updated: int
    progress: list[Any]
    usage: dict[str, Any]
    note: str


@operation(
    "ai.audit_status",
    mode="read",
    summary="Read the progress of the running (or last) audit, for the live progress poll.",
    input_type=AuditInput,
    output_type=AuditStatusResult,
)
def audit_status(ctx: OpContext, _inp: AuditInput) -> AuditStatusResult:
    s = ctx.container.ai
    prog = s.progress()
    return AuditStatusResult(
        status=prog.get("status") or "idle",
        running=bool(prog.get("status") == "running" and s.busy()),
        id=prog.get("id") or "",
        report_id=prog.get("report_id") or "",
        started=prog.get("started") or 0,
        updated=prog.get("updated") or 0,
        progress=prog.get("progress") or [],
        usage=prog.get("usage") or {},
        note=prog.get("note") or "",
    )


@dataclass(frozen=True)
class ReportInput:
    id: str


@dataclass(frozen=True)
class ReportResult:
    report: dict[str, Any]
    now: int


@dataclass(frozen=True)
class ReportMarkdownResult:
    filename: str
    markdown: str


def _raw_report(ctx: OpContext, rid: str) -> dict[str, Any]:
    if not REPORT_ID_RE.match(rid or ""):
        raise CoreError("not_found", "No such report.", status=404)
    raw: dict[str, Any] | None = ctx.container.ai.report(rid)
    if raw is None:
        raise CoreError("not_found", "No such report.", status=404)
    return raw


@operation(
    "ai.report",
    mode="read",
    summary="Read one past audit report, with fix links added.",
    input_type=ReportInput,
    output_type=ReportResult,
    errors=("not_found",),
)
def report(ctx: OpContext, inp: ReportInput) -> ReportResult:
    raw = _raw_report(ctx, inp.id)
    return ReportResult(report=ctx.container.ai.report_view(raw), now=int(ctx.container.clock.time()))


@operation(
    "ai.report_markdown",
    mode="read",
    summary="Render one past audit report as a Markdown download.",
    input_type=ReportInput,
    output_type=ReportMarkdownResult,
    errors=("not_found",),
)
def report_markdown(ctx: OpContext, inp: ReportInput) -> ReportMarkdownResult:
    raw = _raw_report(ctx, inp.id)
    ctx.log_action("ai_audit_download", report=inp.id)
    return ReportMarkdownResult(filename="opsdesk-ai-audit-%s.md" % inp.id, markdown=report_to_markdown(raw))
