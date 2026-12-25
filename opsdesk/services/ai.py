"""AI assistant service (phase 1): settings through the root helper, provider calls, the
background audit job, stored reports and the morning summary switch."""

import contextlib
import json
import logging
import re
import threading
import time
import urllib.parse

from opsdesk.ai.audit import (
    DEFAULT_TOKEN_BUDGET,
    AuditRunner,
    empty_usage,
    estimate_cost,
    fix_link,
)
from opsdesk.ai.providers import (
    ANTHROPIC_DEFAULT_MODELS,
    FIXED_BASE_URLS,
    NEEDS_ADDRESS,
    PROVIDER_LABELS,
    DemoProvider,
    ProviderError,
    make_provider,
)
from opsdesk.ai.store import ReportStore
from opsdesk.ai.tools import Toolbox
from opsdesk.ai.usage import MeteredProvider, UsageStore
from opsdesk.logging_setup import best_effort, degraded

log = logging.getLogger("opsdesk.ai")

DEFAULT_MORNING_TIME = "08:00"
_HHMM = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")


def valid_hhmm(text):
    return bool(_HHMM.match(str(text or "")))


DEFAULT_SETTINGS = {
    "provider": "anthropic",
    "base_url": "",
    "audit_model": ANTHROPIC_DEFAULT_MODELS[0],
    "nightly_model": ANTHROPIC_DEFAULT_MODELS[0],
    "nightly": False,
    "morning_time": DEFAULT_MORNING_TIME,
    "token_budget": DEFAULT_TOKEN_BUDGET,
    "key_set": False,
    "key_last4": "",
}
STUCK_SECS = 30 * 60


def default_model_for(provider):
    return ANTHROPIC_DEFAULT_MODELS[0] if provider == "anthropic" else ""


class AIService:
    def __init__(self, container_ref, clock):
        self._c = container_ref
        self.clock = clock
        self.provider_factory = None  # tests and the demo can inject a scripted provider
        self.sync_jobs = False
        self._run_lock = threading.Lock()

    def _config(self):
        return self._c().config

    def store(self):
        return ReportStore(self._config().state)

    def usage(self):
        return UsageStore(self._config().path("ai-use.json"), self.clock.time)

    def why_not(self, settings, area=""):
        """Why AI can not be used now (not connected, switched off, limit reached), or ""."""
        if settings.get("error"):
            return "The AI settings could not be read: %s" % settings["error"]
        if self.provider_factory is None and self._config().backend != "fake":
            kind = settings.get("provider") or "anthropic"
            ready = settings.get("base_url") if kind in NEEDS_ADDRESS else settings.get("key_set")
            if not ready or not self._model_for(settings):
                return "Connect an AI provider first."
        return self.usage().refusal(area) if area else ""

    def metered(self, area, settings):
        """The provider for one part of the app: counted, and refused when that part is off."""
        return MeteredProvider(self._provider(settings, self.api_key()), self.usage(), area)

    def morning_time(self):
        raw = str(self.store().state().get("morning_time") or "")
        return raw if valid_hhmm(raw) else DEFAULT_MORNING_TIME

    def set_morning_time(self, value):
        text = str(value or "").strip()
        if not valid_hhmm(text):
            raise ValueError("The morning summary time must be HH:MM.")
        self.store().update_state(morning_time=text)
        return text

    # ------------------------------------------------------------ settings
    def load_settings(self):
        try:
            data = self._c().helper_client.json("ai-settings-get")
        except Exception as e:  # noqa: BLE001 - page still explains what is wrong
            degraded(log, "AI settings read", e)
            return {**DEFAULT_SETTINGS, "error": str(e)}
        out = dict(DEFAULT_SETTINGS)
        if isinstance(data, dict):
            provider = data.get("provider")
            out["provider"] = provider if provider in PROVIDER_LABELS else "anthropic"
            out["base_url"] = str(data.get("base_url") or "")
            out["audit_model"] = str(data.get("audit_model") or default_model_for(out["provider"]))
            out["nightly_model"] = str(data.get("nightly_model") or out["audit_model"])
            out["nightly"] = bool(data.get("nightly"))
            try:
                out["token_budget"] = int(data.get("token_budget") or DEFAULT_TOKEN_BUDGET)
            except TypeError, ValueError:
                out["token_budget"] = DEFAULT_TOKEN_BUDGET
            out["key_set"] = bool(data.get("key_set"))
            out["key_last4"] = str(data.get("key_last4") or "")
            out["morning_time"] = self.morning_time()
        return out

    def effective_base_url(self, settings=None):
        settings = settings or self.load_settings()
        fixed = FIXED_BASE_URLS.get(str(settings.get("provider")), "")
        return fixed or settings.get("base_url") or ""

    def save_settings(self, values, key="", clear_key=False):
        """Validate and store settings through the helper; the key goes on helper stdin only."""
        provider = str(values.get("provider") or "anthropic").strip()
        if provider not in PROVIDER_LABELS:
            raise ValueError("Choose a provider.")
        base_url = str(values.get("base_url") or "").strip().rstrip("/")
        if provider in FIXED_BASE_URLS:
            base_url = ""
        if provider == "ollama" and base_url and not urllib.parse.urlparse(base_url).path:
            base_url += "/v1"  # where Ollama speaks the OpenAI way
        if provider in NEEDS_ADDRESS and not base_url:
            raise ValueError("Type the address of the AI endpoint.")
        if base_url:
            p = urllib.parse.urlparse(base_url)
            if p.scheme not in ("http", "https") or not p.netloc or len(base_url) > 400:
                raise ValueError("Base URL must be an http(s) address.")
        audit_model = str(values.get("audit_model") or "").strip()
        nightly_model = str(values.get("nightly_model") or "").strip()
        morning_time = str(values.get("morning_time") or "").strip()
        if morning_time and not valid_hhmm(morning_time):
            raise ValueError("The morning summary time must be HH:MM.")
        if not audit_model and provider == "anthropic":
            audit_model = default_model_for(provider)
        if not nightly_model:
            nightly_model = audit_model
        for model, label in ((audit_model, "audit model"), (nightly_model, "nightly model")):
            if model and (len(model) > 200 or any(c.isspace() or not c.isprintable() for c in model)):
                raise ValueError("That is not a valid %s name." % label)
        try:
            budget = int(str(values.get("token_budget") or DEFAULT_TOKEN_BUDGET).strip())
        except TypeError, ValueError:
            raise ValueError("Token budget must be a whole number.") from None
        if not 1 <= budget <= 100_000_000:
            raise ValueError("Token budget is out of range.")
        key = (key or "").strip()
        if len(key) > 512 or any(c.isspace() or not c.isprintable() for c in key):
            raise ValueError("That does not look like an API key (no spaces or control characters).")
        args = [
            "ai-settings-save",
            "provider=" + provider,
            "base_url=" + base_url,
            "audit_model=" + audit_model,
            "nightly_model=" + nightly_model,
            "nightly=" + ("on" if values.get("nightly") else "off"),
            "token_budget=" + str(budget),
        ]
        # A key only goes where it was typed for: a new provider or address starts without the old key.
        if not key and self._elsewhere({"provider": provider, "base_url": base_url}):
            clear_key = True
        if clear_key:
            args.append("clear_key=1")
        try:
            out = self._c().helper_client(*args, input=key.encode("utf-8"))
            data = json.loads(out) if out else {}
        except Exception as e:  # noqa: BLE001 - helper errors are plain text for the admin
            raise ValueError(str(getattr(e, "message", "") or e)[:300]) from None
        if not isinstance(data, dict) or not data.get("ok"):
            raise ValueError("The settings could not be saved.")
        if morning_time:
            self.set_morning_time(morning_time)
        return data

    def api_key(self):
        try:
            data = self._c().helper_client.json("ai-api-key")
        except Exception as e:  # noqa: BLE001 - no key saved yet
            degraded(log, "reading the saved AI key", e)
            return ""
        return str((data or {}).get("key") or "")

    def _elsewhere(self, settings):
        """These settings point at another provider or address than the saved key was typed for."""
        saved = self.load_settings()
        return any(
            str(settings.get(k) or "").strip().rstrip("/") != str(saved.get(k) or "").strip().rstrip("/")
            for k in ("provider", "base_url")
        )

    def _provider(self, settings, key):
        if self.provider_factory is not None:
            return self.provider_factory(settings, key)
        if self._config().backend == "fake":
            return DemoProvider(settings.get("provider") or "anthropic")
        return make_provider(settings, key)

    def _model_for(self, settings):
        model = str(settings.get("audit_model") or "").strip()
        return model or default_model_for(settings.get("provider") or "anthropic")

    def list_models(self, settings=None):
        """(models, error) using the saved provider/key. Never raises."""
        models, error, _base = self.list_models_detect(settings)
        return models, error

    def list_models_detect(self, settings=None):
        """(models, error, base_url): the models the key can use, and the endpoint that answered
        (OpenCode Go or Zen are told apart by which one accepts the key). Never raises."""
        settings = settings or self.load_settings()
        base = str(settings.get("base_url") or "")
        if settings.get("error"):
            return [], settings["error"], base
        key = self.api_key()
        if settings.get("provider") == "anthropic" and not key and self.provider_factory is None:
            return list(ANTHROPIC_DEFAULT_MODELS), "Save an API key to load models live.", base
        needs_key = settings.get("provider") not in ("anthropic", *NEEDS_ADDRESS)
        if needs_key and not key and self.provider_factory is None:
            return [], "Save an API key first: the model list depends on what the key can use.", base
        try:
            prov = self._provider(settings, key)
            models = prov.list_models()
            return list(models or []), "", str(getattr(prov, "base_url", "") or base)
        except ProviderError as e:
            fallback = list(ANTHROPIC_DEFAULT_MODELS) if settings.get("provider") == "anthropic" else []
            log.warning("AI model list (%s) failed: %s", settings.get("provider"), str(e)[:300])
            return fallback, str(e), base
        except Exception as e:  # noqa: BLE001
            log.exception("AI model list (%s) failed unexpectedly", settings.get("provider"))
            return [], "Could not list models: %s" % type(e).__name__, base

    def test(self, settings, key_override=""):
        """One tiny provider request; returns reply time, model and token usage or a plain error."""
        settings = {**DEFAULT_SETTINGS, **settings}
        model = self._model_for(settings)
        if not model:
            return {"ok": False, "error": "Choose a model first."}
        key = (key_override or "").strip()
        if not key and self._elsewhere(settings):
            if settings.get("provider") not in NEEDS_ADDRESS:
                return {"ok": False, "error": "Enter the API key for this provider or address first."}
        elif not key:
            key = self.api_key()
        if (
            settings.get("provider") == "anthropic"
            and not key
            and self.provider_factory is None
            and self._config().backend != "fake"
        ):
            return {"ok": False, "error": "Save an API key first."}
        started = time.monotonic()
        try:
            provider = self._provider(settings, key)
            out = provider.ping(model)
        except ProviderError as e:
            log.warning(
                "AI connection test (%s, model %s) failed: %s", settings.get("provider"), model, str(e)[:300]
            )
            return {"ok": False, "error": str(e)}
        except Exception as e:  # noqa: BLE001
            log.exception("AI connection test (%s) failed unexpectedly", settings.get("provider"))
            return {"ok": False, "error": "The test failed (%s)." % type(e).__name__}
        secs = round(time.monotonic() - started, 2)
        return {
            "ok": True,
            "model": out.get("model") or model,
            "secs": secs,
            "usage": out.get("usage") or empty_usage(),
            "text": out.get("text") or "",
        }

    # ------------------------------------------------------------ audit job
    def busy(self):
        prog = self.store().progress()
        if prog.get("status") != "running":
            return False
        updated = int(prog.get("updated") or prog.get("started") or 0)
        return time.time() - updated < STUCK_SECS

    def start_audit(self, trigger="manual", actor="admin", ip="-", *, background=True, now=None):
        """Start one audit in the background; returns its report id. Raises ValueError when busy."""
        if not self._run_lock.acquire(blocking=False):
            raise ValueError("An audit is already running.")
        try:
            if self.busy():
                raise ValueError("An audit is already running.")
            settings = self.load_settings()
            if settings.get("error"):
                raise ValueError("AI settings could not be read: %s" % settings["error"])
            provider_name = settings.get("provider") or "anthropic"
            model = self._model_for(settings)
            if not model:
                raise ValueError("Choose a model for audits in AI settings.")
            why_not = self.why_not(settings, "nightly")
            if why_not:  # before a job is marked running
                raise ValueError(why_not)
            stamp = int(now if now is not None else self.clock.time())
            store = self.store()
            rid = store.new_id(stamp)
            store.write_progress(
                {
                    "id": rid,
                    "status": "running",
                    "started": stamp,
                    "updated": stamp,
                    "trigger": trigger,
                    "provider": provider_name,
                    "model": model,
                    "progress": [],
                    "usage": empty_usage(),
                }
            )
            key = self.api_key()
            settings = {**settings, "token_budget": int(settings.get("token_budget") or DEFAULT_TOKEN_BUDGET)}
        except BaseException:
            self._run_lock.release()
            raise

        def work():
            try:
                return self._execute(rid, settings, key, model, trigger, actor, ip)
            except Exception:
                log.exception("AI audit %s (%s) crashed", rid, trigger)
                raise
            finally:
                with contextlib.suppress(RuntimeError):
                    self._run_lock.release()

        if background and not self.sync_jobs:
            try:
                threading.Thread(target=work, daemon=True, name="opsdesk-ai-audit").start()
            except Exception:
                with contextlib.suppress(RuntimeError):
                    self._run_lock.release()
                raise
        else:
            work()
        return rid

    def _execute(self, rid, settings, key, model, trigger, actor, ip):
        c = self._c()
        store = self.store()
        started = time.monotonic()

        def on_progress(event):
            if event.get("type") == "usage":
                store.update_progress(usage=event.get("usage") or {})
            elif event.get("type") == "tool":
                store.append_progress(
                    {
                        "name": event.get("name") or "",
                        "ok": bool(event.get("ok")),
                        "size": int(event.get("size") or 0),
                        "at": int(self.clock.time()),
                    }
                )
            elif event.get("type") == "retry":
                store.update_progress(
                    note="The model's first answer was not valid; asking again with the schema."
                )

        def on_tool(name, size, ok, _encoded):
            with best_effort(log, "activity entry ai_tool"):
                c.actionlog.record(
                    "ai_tool",
                    user=actor,
                    ip=ip,
                    result="ok" if ok else "error",
                    tool=name,
                    size=int(size),
                )

        try:
            provider = MeteredProvider(self._provider(settings, key), self.usage(), "nightly")
            toolbox = Toolbox(c, now=int(self.clock.time()))
            runner = AuditRunner(
                provider,
                model,
                toolbox,
                token_budget=settings.get("token_budget") or DEFAULT_TOKEN_BUDGET,
                on_progress=on_progress,
                on_tool=on_tool,
            )
            result = runner.run()
        except ProviderError as e:
            log.warning("AI audit %s: provider request failed: %s", rid, str(e)[:300])
            result = {
                "status": "error",
                "summary": "The AI provider request failed: %s" % e,
                "findings": [],
                "usage": empty_usage(),
                "tool_calls": [],
                "warning": str(e),
            }
        except Exception as e:  # noqa: BLE001 - a broken job still leaves a report and clears the lock
            log.exception("AI audit failed")
            result = {
                "status": "error",
                "summary": "The audit stopped because of an unexpected error (%s)." % type(e).__name__,
                "findings": [],
                "usage": empty_usage(),
                "tool_calls": [],
                "warning": "unexpected error: %s" % type(e).__name__,
            }
        result["usage"]["elapsed_secs"] = round(time.monotonic() - started, 2)
        result["usage"]["tool_calls"] = len(result.get("tool_calls") or [])
        report = {
            "id": rid,
            "created": int(self.clock.time()),
            "trigger": trigger,
            "provider": settings.get("provider") or "anthropic",
            "model": model,
            **result,
        }
        try:
            store.save(report)
        except Exception as e:  # noqa: BLE001
            log.warning("AI report not saved: %s", e)
        store.update_progress(
            status="done",
            report_id=rid,
            usage=report.get("usage") or {},
            finished=int(self.clock.time()),
        )
        with best_effort(log, "activity entry ai_audit"):
            c.actionlog.record(
                "ai_audit",
                user=actor,
                ip=ip,
                result=report.get("status") or "error",
                trigger=trigger,
                report=rid,
                findings=len(report.get("findings") or []),
                tool_calls=len(report.get("tool_calls") or []),
                input_tokens=int((report.get("usage") or {}).get("input_tokens") or 0),
                cache_read=int((report.get("usage") or {}).get("cache_read_input_tokens") or 0),
            )
        return report

    # ------------------------------------------------------------ reports
    def reports(self):
        return self.store().summaries()

    def report(self, rid):
        return self.store().get(rid)

    def latest_report(self):
        return self.store().latest()

    def progress(self):
        return self.store().progress()

    def report_view(self, report):
        """Enrich findings with the fixed page link for templates; never trusts stored URLs."""
        if not report:
            return None
        out = dict(report)
        out["findings"] = [{**f, "fix": fix_link(f)} for f in report.get("findings") or []]
        out["cost"] = estimate_cost(report.get("model"), report.get("usage") or {})
        return out

    # ------------------------------------------------------------ demo
    def ensure_demo_seed(self):
        if self._config().backend != "fake":
            return
        store = self.store()
        if store.summaries():
            return
        now = int(self.clock.time())
        rid = store.new_id(now - 3600)
        store.save(
            {
                "id": rid,
                "created": now - 3600,
                "trigger": "manual",
                "provider": "anthropic",
                "model": ANTHROPIC_DEFAULT_MODELS[0],
                "status": "ok",
                "summary": (
                    "The demo estate is mostly healthy. One host is missing security updates, one "
                    "client config uses another DNS server and the certificate is self-signed. "
                    "Nothing was changed."
                ),
                "findings": [
                    {
                        "severity": "critical",
                        "title": "uk-vps has a security update pending",
                        "evidence": (
                            "patching: uk-vps reports 1 security package pending and a reboot is required."
                        ),
                        "why": "Unpatched security fixes leave the host exposed until the next update run.",
                        "fix_page": "patching",
                        "fix_text": "Open Patching, dry-run the update on uk-vps and install it.",
                    },
                    {
                        "severity": "warning",
                        "title": "One client config uses another DNS server",
                        "evidence": "dns_health: nas still points at 9.9.9.9 instead of the server DNS.",
                        "why": (
                            "That device misses internal names and ad blocking until its config is rewritten."
                        ),
                        "fix_page": "dns",
                        "fix_text": "On the DNS page, rewrite the outdated client configs.",
                    },
                    {
                        "severity": "info",
                        "title": "Certificate is self-signed",
                        "evidence": "certificate: issuer equals subject in the demo certificate.",
                        "why": "Browsers warn about the page until a trusted certificate is installed.",
                        "fix_page": "certificate",
                        "fix_text": "Set up Let's Encrypt on the Server certificate tab.",
                    },
                ],
                "usage": {
                    "input_tokens": 14200,
                    "output_tokens": 860,
                    "cache_read_input_tokens": 6200,
                    "cache_creation_input_tokens": 0,
                    "model_calls": 2,
                    "tool_calls": 3,
                    "elapsed_secs": 4.2,
                },
                "tool_calls": [
                    {"name": "insights", "ok": True, "size": 812},
                    {"name": "vpn_status", "ok": True, "size": 640},
                    {"name": "patching", "ok": True, "size": 2100},
                ],
                "limits": {"token_budget": DEFAULT_TOKEN_BUDGET, "max_tool_calls": 40},
            }
        )
