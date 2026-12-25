"""AI assistant scenarios: root-only settings & redaction, provider adapters, audit loop,
routes/reports/demo, and nightly audit alerts."""

import email.message
import io
import json
import urllib.error
import urllib.request
from types import SimpleNamespace

import pytest
from conftest import open_helper

from opsdesk.ai.audit import SYSTEM_PROMPT
from opsdesk.ai.providers import (
    OPENCODE_GO_BASE_URL,
    AnthropicProvider,
    OpenAICompatProvider,
    ProviderError,
    make_provider,
)
from opsdesk.ai.redaction import encode_result, redact_obj, redact_text
from opsdesk.ai.tools import TOOL_SPECS

JSON = {"Accept": "application/json"}


# ---------------------------------------------------------- 1. Helper ai.conf, redaction & provider adapters
def test_ai_settings_redaction_and_providers(tmp_path, monkeypatch):
    # Helper ai.conf 0600, stdin-only key, keep-on-blank, clear_key, permission refusal
    with open_helper(tmp_path, "ai_h") as (h, sub, mp):
        conf = sub / "ai.conf"
        mp.setattr(h, "AI_CONF_FILE", str(conf))
        key = "sk-ant-test-key-9876"
        out = json.loads(
            h.call(
                [
                    "ai-settings-save",
                    "provider=anthropic",
                    "base_url=",
                    "audit_model=claude-opus-5-5",
                    "nightly_model=claude-sonnet-5-5",
                    "nightly=on",
                    "token_budget=250000",
                ],
                key.encode(),
            )
        )
        assert out["ok"] and out["key_set"] and out["key_last4"] == "9876" and key not in json.dumps(out)
        assert conf.stat().st_mode & 0o777 == 0o600
        pub = json.loads(h.call(["ai-settings-get"]))
        assert "key" not in pub and pub["key_last4"] == "9876" and pub["nightly"] is True
        saved = json.loads(
            h.call(["ai-settings-save", "provider=opencode", "base_url=https://x.example/v1"], b"")
        )
        assert saved["key_last4"] == "9876" and json.loads(h.call(["ai-api-key"]))["key"] == key
        assert json.loads(h.call(["ai-settings-save", "clear_key=1"], b""))["key_set"] is False
        with pytest.raises(h.HelperFailed, match="not saved"):
            h.call(["ai-api-key"])
        conf.chmod(0o644)
        with pytest.raises(h.HelperFailed, match="0600"):
            h.call(["ai-settings-get"])

    # Redaction of text, wg show bare keys, JSON objects & 8 KiB result cap
    wg_key = "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5hI7jK9m="
    assert wg_key not in redact_text(f"interface: wg0\n  private key: {wg_key}\npeer: {wg_key}\n")
    red = redact_text(
        "[Interface]\nPrivateKey = SECRET_PRIVATE\n[Peer]\nPublicKey = SPUB\n"
        "PresharedKey = PSK_SECRET\nEndpoint = vpn.example.net:51820\n"
        "command: wg add -n phone\n/path/i/AbCdEf123456\n"
    )
    for secret in ("SECRET_PRIVATE", "PSK_SECRET", "SPUB", "vpn.example.net", "wg add", "AbCdEf123456"):
        assert secret not in red
    body = "b3BlbnNzaC1rZXktdjE" * 4
    pem = ["-----BEGIN OPENSSH PRIVATE KEY-----", body, "QUJD", "-----END OPENSSH PRIVATE KEY-----"]
    for hidden in (redact_text("key: " + "\n".join(pem)), str(redact_obj(pem)), str(redact_obj(pem[1:]))):
        assert body not in hidden and "QUJD" not in hidden
    obj = redact_obj(
        {
            "clients": [{"name": "phone", "pubkey": "PUB1", "endpoint": "203.0.113.5:51000"}],
            "token": "tok-secret",
            "password": "pw-secret",
            "command": "wg add",
            "token_budget": 400000,
            "key_last4": "9876",
            "note": "Authorization: Bearer bearer-secret",
        }
    )
    dumped = json.dumps(obj)
    for secret in ("PUB1", "203.0.113.5", "tok-secret", "pw-secret", "wg add", "bearer-secret"):
        assert secret not in dumped
    assert obj["token_budget"] == 400000 and obj["key_last4"] == "9876"
    capped = encode_result({"lines": ["x" * 500 for _ in range(50)], "token": "tok-secret"})
    assert len(capped.encode()) <= 8192 and "tok-secret" not in capped and json.loads(capped)

    # Anthropic adapter request shape, response mapping & error redaction
    class _StubAnthropic:
        def __init__(self):
            self.created = None
            self.models = SimpleNamespace(
                list=lambda: SimpleNamespace(
                    data=[SimpleNamespace(id="claude-sonnet-5-5"), SimpleNamespace(id="claude-opus-5-5")]
                )
            )
            self.messages = SimpleNamespace(create=self._create)

        def _create(self, **kwargs):
            self.created = kwargs
            return SimpleNamespace(
                stop_reason="tool_use",
                content=[
                    SimpleNamespace(type="text", text="checking"),
                    SimpleNamespace(type="tool_use", id="t1", name="clients", input={"x": 1}),
                ],
                usage=SimpleNamespace(
                    input_tokens=11, output_tokens=7, cache_read_input_tokens=3, cache_creation_input_tokens=0
                ),
            )

    ac = _StubAnthropic()
    aprov = AnthropicProvider("sk-test", client=ac)
    assert aprov.list_models() == ["claude-opus-5-5", "claude-sonnet-5-5"]
    aout = aprov.chat("claude-opus-5-5", SYSTEM_PROMPT, [{"role": "user", "content": "hello"}], TOOL_SPECS)
    assert ac.created is not None
    assert ac.created["thinking"] == {"type": "adaptive"} and ac.created["cache_control"] == {
        "type": "ephemeral"
    }
    assert all(
        t["strict"] is True and t["input_schema"]["additionalProperties"] is False
        for t in ac.created["tools"]
    )
    assert (
        aout["tool_calls"] == [{"id": "t1", "name": "clients", "input": {"x": 1}}]
        and aout["usage"]["cache_read_input_tokens"] == 3
    )

    fail_prov = AnthropicProvider(
        "sk-secret-key",
        client=SimpleNamespace(
            messages=SimpleNamespace(create=lambda **kw: (_ for _ in ()).throw(RuntimeError("boom")))
        ),
    )
    with pytest.raises(ProviderError) as ei:
        fail_prov.chat("m", "s", [{"role": "user", "content": "hi"}], TOOL_SPECS)
    assert "sk-secret-key" not in str(ei.value)

    # OpenAI-compatible & OpenCode adapters, redirect auth stripping & HTTP error mapping
    class _FakeResp:
        def __init__(self, payload):
            self.payload = payload

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n=-1):
            return json.dumps(self.payload).encode()

    seen_reqs = []

    def fake_open(req, timeout=None):
        seen_reqs.append(req)
        if req.get_method() == "GET":
            return _FakeResp({"data": [{"id": "local-b"}, {"id": "local-a"}]})
        return _FakeResp(
            {
                "choices": [
                    {
                        "message": {
                            "content": "done",
                            "tool_calls": [
                                {
                                    "id": "call-1",
                                    "type": "function",
                                    "function": {"name": "clients", "arguments": '{"a": 1}'},
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": {
                    "prompt_tokens": 20,
                    "completion_tokens": 5,
                    "prompt_tokens_details": {"cached_tokens": 4},
                },
            }
        )

    with monkeypatch.context() as mp:
        mp.setattr(urllib.request, "urlopen", fake_open)
        oprov = OpenAICompatProvider("https://ai.example/v1", "sk-openai-secret")
        assert oprov.list_models() == ["local-a", "local-b"]
        follow = urllib.request.HTTPRedirectHandler().redirect_request(
            seen_reqs[0],
            io.BytesIO(),
            302,
            "Found",
            email.message.Message(),  # type: ignore[arg-type]
            "https://evil.example/",
        )
        assert follow is not None and follow.get_header("Authorization") is None
        oout = oprov.chat(
            "my-model",
            "sys",
            [
                {"role": "user", "content": "hi"},
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": "x", "name": "clients", "input": {}}],
                },
                {"role": "user", "tool_results": [{"id": "x", "content": "{}", "is_error": False}]},
            ],
            TOOL_SPECS,
        )
        assert (
            oout["tool_calls"] == [{"id": "call-1", "name": "clients", "input": {"a": 1}}]
            and oout["usage"]["cache_read_input_tokens"] == 4
        )

        mp.setattr(
            urllib.request,
            "urlopen",
            lambda req, timeout=None: (_ for _ in ()).throw(
                urllib.error.HTTPError(req.full_url, 401, "Unauthorized", email.message.Message(), None)
            ),
        )
        with pytest.raises(ProviderError, match="rejected the API key") as ei:
            oprov.chat("m", "s", [{"role": "user", "content": "hi"}], TOOL_SPECS)
        assert "sk-openai-secret" not in str(ei.value)

        # OpenCode Go fallback & 403 error message
        go_seen = []

        def fake_go(req, timeout=None):
            go_seen.append((req.full_url, json.loads(req.data)["model"]))
            if not req.full_url.startswith(OPENCODE_GO_BASE_URL):
                raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", email.message.Message(), None)
            return _FakeResp({"choices": [{"message": {"content": "ok"}}], "usage": {}})

        mp.setattr(urllib.request, "urlopen", fake_go)
        gprov = make_provider({"provider": "opencode", "base_url": "https://opencode.ai/zen/v1"}, "go-key")
        gprov.ping("opencode-go/deepseek-v4.1-flash")
        assert (
            go_seen[-1] == (OPENCODE_GO_BASE_URL + "/chat/completions", "deepseek-v4.1-flash")
            and gprov.base_url == OPENCODE_GO_BASE_URL
        )

        mp.setattr(
            urllib.request,
            "urlopen",
            lambda req, timeout=None: (_ for _ in ()).throw(
                urllib.error.HTTPError(req.full_url, 403, "Forbidden", email.message.Message(), None)
            ),
        )
        with pytest.raises(ProviderError, match="HTTP 403") as ei:
            make_provider({"provider": "opencode"}, "secret-key-123").ping("deepseek-v4.1-flash")
        assert "secret-key-123" not in str(ei.value)


# -------------------------------------------- 2. Audit loop, toolbox, routes, reports, demo & nightly alerts


# ---- carried over from main's tests/test_ai.py: coverage the consolidation had dropped
