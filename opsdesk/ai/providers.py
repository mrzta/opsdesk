"""AI provider adapters (phase 1): one small interface, the user's own key, nothing bundled.

    chat(model, system, messages, tools) -> {text, tool_calls, usage, stop}
    list_models() -> [model id, ...]
    ping(model) -> {text, model, usage, stop}

`messages` uses one canonical shape so the agent loop is provider-neutral:
  {"role": "user", "content": "..."}
  {"role": "assistant", "content": "...", "tool_calls": [{"id", "name", "input"}]}
  {"role": "user", "tool_results": [{"id", "name", "content", "is_error"}]}
The third shape is ONE user turn carrying every tool result (parallel calls included).
"""

import json
import logging
import time
import urllib.error
import urllib.request
import uuid
from typing import Any
from urllib.parse import urlparse

from opsdesk import USER_AGENT

log = logging.getLogger(__name__)

ANTHROPIC_DEFAULT_MODELS = ("claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5")
OPENCODE_BASE_URL = "https://opencode.ai/zen/v1"
# OpenCode Go subscription keys are served here; /zen/v1 refuses them with 403.
OPENCODE_GO_BASE_URL = "https://opencode.ai/zen/go/v1"
OPENCODE_ENDPOINT_LABELS = {
    OPENCODE_BASE_URL: "OpenCode Zen (pay as you go)",
    OPENCODE_GO_BASE_URL: "OpenCode Go (subscription)",
}
PROVIDER_LABELS = {
    "anthropic": "Anthropic",
    "opencode": "OpenCode (Go or Zen, found from the key)",
    "openai_api": "OpenAI",
    "gemini": "Google Gemini",
    "openrouter": "OpenRouter",
    "mistral": "Mistral",
    "groq": "Groq",
    "deepseek": "DeepSeek",
    "xai": "xAI",
    "ollama": "Ollama (a model on your own machine)",
    "openai": "Another OpenAI-compatible address",
}
# Providers with one fixed, OpenAI-compatible address: a key is all they need.
FIXED_BASE_URLS = {
    "openai_api": "https://api.openai.com/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
    "openrouter": "https://openrouter.ai/api/v1",
    "mistral": "https://api.mistral.ai/v1",
    "groq": "https://api.groq.com/openai/v1",
    "deepseek": "https://api.deepseek.com/v1",
    "xai": "https://api.x.ai/v1",
}
NEEDS_ADDRESS = ("ollama", "openai")  # the admin types where it is; a key is optional


class ProviderError(Exception):
    """A provider problem with a plain, admin-safe message (never includes the key)."""


def _obj_get(obj, name, default=None):
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _sorted_json(obj):
    return json.loads(json.dumps(obj, sort_keys=True))


def _anthropic_tools(tools):
    out = []
    for tool in sorted(tools or [], key=lambda t: t.get("name") or ""):
        schema = _sorted_json(tool.get("input_schema") or {})
        schema.setdefault("type", "object")
        schema["additionalProperties"] = False
        out.append(
            {
                "name": tool["name"],
                "description": tool.get("description") or "",
                "input_schema": schema,
                "strict": True,
            }
        )
    return out


def _anthropic_messages(messages):
    out = []
    for msg in messages:
        role = msg.get("role")
        if role == "user":
            if msg.get("tool_results"):
                blocks = [
                    {
                        "type": "tool_result",
                        "tool_use_id": tr.get("id") or tr.get("tool_use_id") or "",
                        "content": tr.get("content") or "",
                        "is_error": bool(tr.get("is_error")),
                    }
                    for tr in msg["tool_results"]
                ]
                out.append({"role": "user", "content": blocks})
            else:
                out.append({"role": "user", "content": [{"type": "text", "text": msg.get("content") or ""}]})
        elif role == "assistant":
            blocks = []
            if msg.get("content"):
                blocks.append({"type": "text", "text": msg["content"]})
            for call in msg.get("tool_calls") or []:
                blocks.append(
                    {
                        "type": "tool_use",
                        "id": call.get("id") or "",
                        "name": call.get("name") or "",
                        "input": call.get("input") if isinstance(call.get("input"), dict) else {},
                    }
                )
            out.append({"role": "assistant", "content": blocks})
    return out


def _usage_from(usage):
    if usage is None:
        return {
            "input_tokens": 0,
            "output_tokens": 0,
            "cache_read_input_tokens": 0,
            "cache_creation_input_tokens": 0,
        }
    return {
        "input_tokens": int(_obj_get(usage, "input_tokens", 0) or 0),
        "output_tokens": int(_obj_get(usage, "output_tokens", 0) or 0),
        "cache_read_input_tokens": int(_obj_get(usage, "cache_read_input_tokens", 0) or 0),
        "cache_creation_input_tokens": int(_obj_get(usage, "cache_creation_input_tokens", 0) or 0),
    }


class AnthropicProvider:
    """Anthropic through the official SDK. Model ids are never dated in code."""

    def __init__(self, api_key, client=None):
        self.api_key = api_key
        if client is not None:
            self.client = client
        else:
            import anthropic

            self.client = anthropic.Anthropic(api_key=api_key)

    def _raise_plain(self, exc):
        import anthropic

        log.warning(
            "Anthropic request failed: %s (HTTP %s)", type(exc).__name__, getattr(exc, "status_code", "-")
        )

        if isinstance(exc, anthropic.AuthenticationError):
            raise ProviderError(
                "Anthropic rejected the API key. Check the key in AI assistant settings."
            ) from None
        if isinstance(exc, anthropic.RateLimitError):
            raise ProviderError("Anthropic is rate-limiting requests. Try again shortly.") from None
        if isinstance(exc, anthropic.APIStatusError):
            status = getattr(exc, "status_code", 0) or 0
            raise ProviderError("Anthropic returned an error (HTTP %s)." % status) from None
        if isinstance(exc, anthropic.APIConnectionError):
            raise ProviderError("Could not reach Anthropic. Check the server's network connection.") from None
        if isinstance(exc, anthropic.APIError):
            raise ProviderError("The Anthropic request failed.") from None
        if isinstance(exc, ProviderError):
            raise exc
        raise ProviderError("The Anthropic request failed.") from None

    def list_models(self):
        try:
            page = self.client.models.list()
            rows = _obj_get(page, "data", page)
            out = []
            for item in rows or []:
                mid = _obj_get(item, "id", "")
                if isinstance(mid, str) and mid:
                    out.append(mid)
            return sorted(dict.fromkeys(out))[:200]
        except Exception as exc:  # noqa: BLE001 - mapped to one plain ProviderError
            self._raise_plain(exc)
            return []  # unreachable

    def chat(self, model, system, messages, tools):
        try:
            resp = self.client.messages.create(
                model=model,
                max_tokens=16000,
                system=[{"type": "text", "text": system}],
                tools=_anthropic_tools(tools),
                messages=_anthropic_messages(messages),
                output_config={"effort": "high"},
                thinking={"type": "adaptive"},
                cache_control={"type": "ephemeral"},
            )
        except Exception as exc:  # noqa: BLE001
            self._raise_plain(exc)
            raise  # unreachable
        stop = _obj_get(resp, "stop_reason", "") or ""
        content = _obj_get(resp, "content", []) or []
        # Always branch on stop_reason first: refusal/max_tokens may carry no usable content.
        if stop == "refusal":
            text = "".join(
                str(_obj_get(b, "text", "") or "") for b in content if _obj_get(b, "type") == "text"
            )
            return {
                "text": text,
                "tool_calls": [],
                "usage": _usage_from(_obj_get(resp, "usage")),
                "stop": "refusal",
            }
        if stop == "max_tokens":
            text = "".join(
                str(_obj_get(b, "text", "") or "") for b in content if _obj_get(b, "type") == "text"
            )
            return {
                "text": text,
                "tool_calls": [],
                "usage": _usage_from(_obj_get(resp, "usage")),
                "stop": "max_tokens",
            }
        text_parts, calls = [], []
        for block in content:
            kind = _obj_get(block, "type")
            if kind == "text":
                text_parts.append(str(_obj_get(block, "text", "") or ""))
            elif kind == "tool_use":
                inp = _obj_get(block, "input", {})
                calls.append(
                    {
                        "id": str(_obj_get(block, "id", "") or ""),
                        "name": str(_obj_get(block, "name", "") or ""),
                        "input": inp if isinstance(inp, dict) else {},
                    }
                )
        return {
            "text": "".join(text_parts),
            "tool_calls": calls,
            "usage": _usage_from(_obj_get(resp, "usage")),
            "stop": stop or "end_turn",
        }

    def ping(self, model):
        try:
            resp = self.client.messages.create(
                model=model,
                max_tokens=32,
                system=[{"type": "text", "text": "Reply with OK."}],
                messages=[{"role": "user", "content": [{"type": "text", "text": "ping"}]}],
            )
        except Exception as exc:  # noqa: BLE001
            self._raise_plain(exc)
            raise  # unreachable
        stop = _obj_get(resp, "stop_reason", "") or ""
        content = _obj_get(resp, "content", []) or []
        text = "".join(str(_obj_get(b, "text", "") or "") for b in content if _obj_get(b, "type") == "text")
        return {
            "text": text,
            "model": model,
            "usage": _usage_from(_obj_get(resp, "usage")),
            "stop": stop or "end_turn",
        }


def _openai_tools(tools):
    out = []
    for tool in sorted(tools or [], key=lambda t: t.get("name") or ""):
        schema = _sorted_json(tool.get("input_schema") or {})
        schema.setdefault("type", "object")
        schema["additionalProperties"] = False
        out.append(
            {
                "type": "function",
                "function": {
                    "name": tool["name"],
                    "description": tool.get("description") or "",
                    "parameters": schema,
                    "strict": True,
                },
            }
        )
    return out


def _openai_messages(system, messages):
    out = [{"role": "system", "content": system}]
    for msg in messages:
        role = msg.get("role")
        if role == "user":
            if msg.get("tool_results"):
                for tr in msg["tool_results"]:
                    out.append(
                        {
                            "role": "tool",
                            "tool_call_id": tr.get("id") or tr.get("tool_use_id") or "",
                            "content": tr.get("content") or "",
                        }
                    )
            else:
                out.append({"role": "user", "content": msg.get("content") or ""})
        elif role == "assistant":
            calls = []
            for call in msg.get("tool_calls") or []:
                calls.append(
                    {
                        "id": call.get("id") or "",
                        "type": "function",
                        "function": {
                            "name": call.get("name") or "",
                            "arguments": json.dumps(call.get("input") or {}, sort_keys=True),
                        },
                    }
                )
            item = {"role": "assistant", "content": msg.get("content") or None}
            if calls:
                item["tool_calls"] = calls
            out.append(item)
    return out


class _KeyRefused(Exception):
    """401/403 from an OpenAI-compatible endpoint; another base URL may accept the key."""

    def __init__(self, message):
        super().__init__(message)
        self.message = message


def _error_detail(e):
    """The provider's own error message from an HTTP error body, short and on one line."""
    try:
        body = e.read(4096).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 - best effort, for the message only
        return ""
    msg = ""
    try:
        err = json.loads(body).get("error")
        msg = err.get("message", "") if isinstance(err, dict) else str(err or "")
    except ValueError, AttributeError:
        msg = body if body.lstrip()[:1] not in ("<", "") else ""
    return " ".join(str(msg).split())[:240]


class OpenAICompatProvider:
    """OpenCode and any OpenAI-compatible endpoint, over stdlib urllib."""

    def __init__(
        self, base_url, api_key, timeout=120, alt_base_urls=(), model_prefixes=(), length_field="max_tokens"
    ):
        self.length_field = length_field  # OpenAI's newer models only take max_completion_tokens
        self.base_url = (base_url or "").strip().rstrip("/")
        self.api_key = api_key or ""
        self.timeout = timeout
        # Tried in turn when the key is refused (401/403): OpenCode Zen vs Go keys.
        self.alt_base_urls = [u.rstrip("/") for u in alt_base_urls if u and u.rstrip("/") != self.base_url]
        # "opencode-go/deepseek-v4.1-flash" (the opencode CLI's form) -> "deepseek-v4.1-flash".
        self.model_prefixes = tuple(model_prefixes)
        # OpenCode Go routes by conversation and refuses chat requests without a stable
        # x-opencode-session (400 MissingSessionID). One provider object serves one audit run.
        self.session_id = uuid.uuid4().hex

    def _model(self, model):
        model = (model or "").strip()
        for prefix in self.model_prefixes:
            if model.startswith(prefix):
                return model[len(prefix) :]
        return model

    def _headers(self):
        h = {"Accept": "application/json", "Content-Type": "application/json", "User-Agent": USER_AGENT}
        if urlparse(self.base_url).hostname == "opencode.ai":
            h["x-opencode-session"] = self.session_id
        return h

    def _request(self, method, path, payload=None, timeout=None):
        try:
            return self._request_once(method, path, payload, timeout)
        except _KeyRefused as refused:
            while self.alt_base_urls:
                self.base_url = self.alt_base_urls.pop(0)
                try:
                    return self._request_once(method, path, payload, timeout)
                except _KeyRefused:
                    continue
            raise ProviderError(refused.message) from None

    def _request_once(self, method, path, payload=None, timeout=None):
        if not self.base_url.startswith(("http://", "https://")):
            raise ProviderError("Set the endpoint's base URL (an http or https address).")
        url = self.base_url + path
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, headers=self._headers(), method=method)  # noqa: S310
        if self.api_key:
            # Unredirected: if the endpoint redirects elsewhere, the key is not sent along.
            req.add_unredirected_header("Authorization", "Bearer " + self.api_key)
        started = time.monotonic()
        where = "%s%s" % (urlparse(url).netloc, path)
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as resp:  # noqa: S310
                raw = resp.read(2 * 1024 * 1024)
        except urllib.error.HTTPError as e:
            detail = _error_detail(e)
            log.warning(
                "AI endpoint %s: HTTP %s after %.1f s%s",
                where,
                e.code,
                time.monotonic() - started,
                ": " + detail if detail else "",
            )
            if e.code == 401:
                raise _KeyRefused(
                    "The AI endpoint rejected the API key. Check the key in AI assistant settings."
                ) from None
            if e.code == 403:
                raise _KeyRefused(
                    "The AI endpoint refused the request (HTTP 403): the key has no access to this "
                    "endpoint or model."
                    + (
                        " An OpenCode Go key needs base URL %s and a Go model." % OPENCODE_GO_BASE_URL
                        if urlparse(url).hostname == "opencode.ai"
                        else ""
                    )
                ) from None
            if e.code == 429:
                raise ProviderError(
                    "The AI endpoint is rate-limiting requests%s. Try again shortly."
                    % (" (" + detail + ")" if detail else "")
                ) from None
            raise ProviderError(
                "The AI endpoint returned an error (HTTP %d)%s" % (e.code, ": " + detail if detail else ".")
            ) from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            log.warning(
                "AI endpoint %s unreachable after %.1f s: %s: %s",
                where,
                time.monotonic() - started,
                type(e).__name__,
                str(getattr(e, "reason", e))[:200],
            )
            raise ProviderError(
                "Could not reach the AI endpoint. Check the base URL and the network."
            ) from None
        took = time.monotonic() - started
        if took > 5:
            log.info("AI endpoint %s was slow: %.1f s", where, took)
        try:
            body = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            log.warning("AI endpoint %s returned a reply that was not JSON (%d bytes)", where, len(raw))
            raise ProviderError("The AI endpoint returned something that was not JSON.") from None
        if not isinstance(body, dict):
            raise ProviderError("The AI endpoint returned an unexpected reply.")
        return body

    def list_models(self):
        try:
            body = self._request("GET", "/models")
        except ProviderError as e:
            if "HTTP 404" in str(e):
                return []
            raise
        rows = body.get("data")
        if not isinstance(rows, list):
            return []
        out = [str(r.get("id")) for r in rows if isinstance(r, dict) and r.get("id")]
        return sorted(dict.fromkeys(out))[:200]

    def _complete(self, payload, timeout=None):
        body = self._request("POST", "/chat/completions", payload, timeout=timeout)
        choices = body.get("choices") or []
        if not isinstance(choices, list) or not choices:
            raise ProviderError("The AI endpoint returned no answer.")
        choice: dict[str, Any] = choices[0] if isinstance(choices[0], dict) else {}
        raw_message = choice.get("message")
        message: dict[str, Any] = raw_message if isinstance(raw_message, dict) else {}
        text = message.get("content")
        text = text if isinstance(text, str) else ""
        calls = []
        for raw_call in message.get("tool_calls") or []:
            if not isinstance(raw_call, dict):
                continue
            raw_fn = raw_call.get("function")
            fn: dict[str, Any] = raw_fn if isinstance(raw_fn, dict) else {}
            args = fn.get("arguments")
            if isinstance(args, str):
                try:
                    parsed = json.loads(args or "{}")
                except ValueError:
                    parsed = {}
            elif isinstance(args, dict):
                parsed = args
            else:
                parsed = {}
            calls.append(
                {
                    "id": str(raw_call.get("id") or ""),
                    "name": str(fn.get("name") or ""),
                    "input": parsed if isinstance(parsed, dict) else {},
                }
            )
        finish = choice.get("finish_reason") or "stop"
        stop = {
            "stop": "end_turn",
            "tool_calls": "tool_use",
            "length": "max_tokens",
            "content_filter": "refusal",
            "function_call": "tool_use",
        }.get(finish, finish)
        usage = body.get("usage") if isinstance(body.get("usage"), dict) else {}
        cached = 0
        details = usage.get("prompt_tokens_details")
        if isinstance(details, dict):
            cached = int(details.get("cached_tokens") or 0)
        return {
            "text": text,
            "tool_calls": calls,
            "usage": {
                "input_tokens": int(usage.get("prompt_tokens") or 0),
                "output_tokens": int(usage.get("completion_tokens") or 0),
                "cache_read_input_tokens": cached,
                "cache_creation_input_tokens": 0,
            },
            "stop": stop,
        }

    def chat(self, model, system, messages, tools):
        payload = {
            "model": self._model(model),
            "messages": _openai_messages(system, messages),
            self.length_field: 16000,
        }
        if tools:
            payload["tools"] = _openai_tools(tools)
        return self._complete(payload)

    def ping(self, model):
        payload = {
            "model": self._model(model),
            "messages": [
                {"role": "system", "content": "Reply with OK."},
                {"role": "user", "content": "ping"},
            ],
            self.length_field: 32,
        }
        result = self._complete(payload, timeout=30)
        result["model"] = model
        return result


class DemoProvider:
    """Demo backend provider: replays a believable audit with no network and no key."""

    def __init__(self, provider="anthropic"):
        self.provider = provider
        self.turn = 0
        self.base_url = ""

    def list_models(self):
        if self.provider == "opencode":
            self.base_url = OPENCODE_GO_BASE_URL
            return ["deepseek-v4.1-flash", "glm-5.3", "kimi-k3", "qwen3.8-max"]
        if self.provider == "openai":
            return ["local-model"]
        return list(ANTHROPIC_DEFAULT_MODELS)

    def ping(self, model):
        return {
            "text": "OK (demo)",
            "model": model or (self.list_models() or ["demo"])[0],
            "usage": {
                "input_tokens": 14,
                "output_tokens": 3,
                "cache_read_input_tokens": 0,
                "cache_creation_input_tokens": 0,
            },
            "stop": "end_turn",
        }

    def _answer(self, messages):
        """Ask OpsDesk in the demo: two rounds of lookups, then an answer about the made-up servers."""
        time.sleep(0.8)
        if "ad blocking" in str(messages[-1 if self.turn == 1 else 0].get("content")).lower():
            if self.turn == 1:
                call = {"kind": "ad_blocking", "name": "", "server": "", "value": "off", "hours": 0}
                return {"text": "", "tool_calls": [{"id": "ask-c", "name": "offer_change", "input": call}],
                        "usage": {"input_tokens": 3100, "output_tokens": 60}, "stop": "tool_use"}  # fmt: skip
            text = "[demo] The button below pauses ad blocking for one hour. Nothing has changed yet."
            return {"text": text, "tool_calls": [], "usage": {"input_tokens": 3300, "output_tokens": 30},
                    "stop": "end_turn"}  # fmt: skip
        rounds: tuple[tuple[tuple[str, dict[str, Any]], ...], ...] = (
            (("machines", {}), ("services", {}), ("containers", {"server": "nas"})),
            (("container_log", {"server": "nas", "name": "immich", "lines": 40}),
             ("activity", {"hours": 24, "server": "nas", "search": ""})),
            (("offer_fix", {"kind": "restart_container", "server": "nas", "name": "immich"}),
             ("offer_page", {"page": "server", "server": "nas"})),
        )  # fmt: skip
        usage = {"input_tokens": 5200, "output_tokens": 160}
        if self.turn <= len(rounds):
            calls = [
                {"id": "ask-%d-%d" % (self.turn, i), "name": n, "input": a}
                for i, (n, a) in enumerate(rounds[self.turn - 1])
            ]
            return {"text": "", "tool_calls": calls, "usage": usage, "stop": "tool_use"}
        text = (
            "[demo] **immich on nas stopped 2 hours ago** and did not come back. Nothing else on nas is "
            "slow: its CPU and memory are normal.\n\n- Its log repeats `database connection refused`\n"
            "- jellyfin and sonarr on the same server still run\n\nRestart immich first. If it stops again, "
            "look at its database container."
        )
        return {"text": text, "tool_calls": [], "usage": usage, "stop": "end_turn"}

    def chat(self, model, system, messages, tools):
        self.turn += 1
        if system.startswith("[security:plan]"):
            time.sleep(0.8)
            allowed: list[str] = []
            try:
                sent = str(messages[-1].get("content") or "")
                import json

                data = json.loads(sent)
                allowed = data.get("allowed_fixes") if isinstance(data.get("allowed_fixes"), list) else []
            except json.JSONDecodeError, TypeError, AttributeError:
                allowed = []
            allowed = [str(x) for x in allowed]
            chosen = (
                "host_tools_remove"
                if "host_tools_remove" in allowed
                else (
                    "security_auto_updates"
                    if "security_auto_updates" in allowed
                    else (allowed[0] if allowed else "")
                )
            )
            if chosen:
                step = {
                    "what": chosen,
                    "title": (
                        "Remove the QEMU guest agent"
                        if chosen == "host_tools_remove"
                        else "Turn on automatic security updates"
                        if chosen == "security_auto_updates"
                        else "Fix the open security finding"
                    ),
                    "why": "It is one of the fixes OpsDesk already supports for this server.",
                    "changes": ["Use OpsDesk's existing checked fix operation."],
                    "risks": [
                        "Host panel actions and provider guest features may stop.",
                        "The provider can still reach disk and memory from outside.",
                    ],
                }
                answer = {
                    "summary": (
                        "[demo] One checked fix is offered first. Tick it only after reviewing the loss."
                    ),
                    "steps": [step],
                    "cannot_fix": ["A finding outside OpsDesk's fixed fix list cannot be changed here."],
                }
            else:
                answer = {
                    "summary": "[demo] OpsDesk has no safe fix for the open findings.",
                    "steps": [],
                    "cannot_fix": ["No fixed OpsDesk fix is currently allowed for this server."],
                }
            return {
                "text": json.dumps(answer),
                "tool_calls": [],
                "usage": {"input_tokens": 1800, "output_tokens": 220},
                "stop": "end_turn",
            }
        if "these updates" in str(messages[0].get("content")):
            time.sleep(1.5)
            text = (
                "[demo] **Install with care**: the new SSH server no longer accepts old DSA keys.\n\n"
                "- `openssh-server` restarts; open sessions stay\n"
                "- `libc6` and the kernel need a restart of the server\n\n"
                "Afterwards, check that you can still sign in over SSH."
            )
            return {"text": text, "tool_calls": [], "usage": {"input_tokens": 6100, "output_tokens": 180},
                    "stop": "end_turn"}  # fmt: skip
        if any(t["name"] == "offer_fix" for t in tools):
            return self._answer(messages)
        has_results = any(msg.get("tool_results") for msg in messages)
        if not has_results and self.turn == 1:
            return {
                "text": "",
                "tool_calls": [
                    {"id": "demo-call-1", "name": "insights", "input": {}},
                    {"id": "demo-call-2", "name": "vpn_status", "input": {}},
                    {"id": "demo-call-3", "name": "patching", "input": {}},
                ],
                "usage": {
                    "input_tokens": 4200,
                    "output_tokens": 120,
                    "cache_read_input_tokens": 1800,
                    "cache_creation_input_tokens": 0,
                },
                "stop": "tool_use",
            }
        report = {
            "summary": (
                "The demo estate is mostly healthy, with one host waiting on a security update and "
                "one client config on other DNS. Nothing was changed."
            ),
            "findings": [
                {
                    "severity": "critical",
                    "title": "uk-vps has a security update pending",
                    "evidence": "patching: uk-vps shows 1 security package pending and a reboot is required.",
                    "why": "Unpatched security fixes leave the host exposed until the next update run.",
                    "fix_page": "patching",
                    "fix_text": "Open Patching, dry-run the update on uk-vps and install it.",
                },
                {
                    "severity": "warning",
                    "title": "One client config uses another DNS server",
                    "evidence": "dns_health: nas still points at 9.9.9.9 instead of the server DNS.",
                    "why": "That device misses internal names and ad blocking until its config is rewritten.",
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
        }
        return {
            "text": json.dumps(report),
            "tool_calls": [],
            "usage": {
                "input_tokens": 3100,
                "output_tokens": 420,
                "cache_read_input_tokens": 2400,
                "cache_creation_input_tokens": 0,
            },
            "stop": "end_turn",
        }


def make_provider(settings, api_key):
    """Build the configured provider adapter (no network until it is used)."""
    kind = (settings or {}).get("provider") or "anthropic"
    if kind == "anthropic":
        if not api_key:
            raise ProviderError("Save an API key for Anthropic in AI assistant settings.")
        return AnthropicProvider(api_key)
    if kind == "opencode":
        base_url = ((settings or {}).get("base_url") or "").strip().rstrip("/")
        presets = (OPENCODE_BASE_URL, OPENCODE_GO_BASE_URL)
        if not base_url or base_url in presets:
            # One OpenCode key is either Zen (pay as you go) or Go (subscription): try both.
            # No saved endpoint: Go first, since /zen/go/v1 answers only a Go key; a Zen key falls through.
            first = base_url or OPENCODE_GO_BASE_URL
            alts = [u for u in presets if u != first]
        else:
            first, alts = base_url, []
        return OpenAICompatProvider(
            first, api_key, alt_base_urls=alts, model_prefixes=("opencode-go/", "opencode/")
        )
    if kind in FIXED_BASE_URLS:
        if not api_key:
            raise ProviderError("Save an API key for %s in AI assistant settings." % PROVIDER_LABELS[kind])
        length = "max_completion_tokens" if kind == "openai_api" else "max_tokens"
        return OpenAICompatProvider(FIXED_BASE_URLS[kind], api_key, length_field=length)
    if kind in NEEDS_ADDRESS:
        base_url = (settings or {}).get("base_url") or ""
        if not base_url:
            raise ProviderError("Set the address of the AI endpoint in AI assistant settings.")
        return OpenAICompatProvider(base_url, api_key)
    raise ProviderError("Unknown AI provider.")
