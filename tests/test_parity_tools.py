"""The comparison itself: one changed field, call or file has to show up."""

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from parity_tools import Both, cookies, diff

ANSWER = {"ok": True, "result": {"token": "odk_" + "a" * 43, "created": 1_800_000_000, "scope": "look"}}


class Servers:
    """Two made-up servers that answer the same, until something is changed on the Go side."""

    def __init__(self, tmp: Path):
        self.pair: dict[str, Any] = {}
        self.answers: dict[int, Any] = {}
        self.files: dict[int, Any] = {}
        for i, side in enumerate(("py", "go")):
            state = tmp / side
            state.mkdir()
            self.pair |= {f"{side}_port": i, f"{side}_calls": tmp / f"{side}.jsonl", f"{side}_state": state}
            answer: Any = copy.deepcopy(ANSWER)
            answer["result"]["token"] = "odk_" + side[0] * 43
            answer["result"]["created"] += i
            self.answers[i] = {
                "status": 200,
                "headers": {"cache-control": "no-store"},
                "set_cookie": "opsdeskvpn=" + side + "; Secure; HttpOnly; Path=/",
                "raw": "",
                "json": answer,
            }
            self.files[i] = {"name": "App1", "hash": "?"}
        self.calls = {0: ["status"], 1: ["status"]}

    def request(self, port, method, path, body, headers):
        side = ("py", "go")[port]
        with open(self.pair[f"{side}_calls"], "a", encoding="utf-8") as f:
            f.write(json.dumps(self.calls[port]) + "\n")
        (self.pair[f"{side}_state"] / "tokens.json").write_text(
            json.dumps(self.files[port]), encoding="utf-8"
        )
        return self.answers[port]

    def differences(self):
        diffs: list[str] = []
        both = Both(self.pair, self.request, diffs)
        both.op("app_tokens.create", {"name": "App1"}, learn={"result.token": ("app token", "token")})
        assert both.matching() == ([] if diffs else ["app_tokens.create"])
        return " ".join(diffs)


@pytest.fixture
def servers(tmp_path):
    return Servers(tmp_path)


def test_random_values_and_times_are_no_difference(servers):
    assert servers.differences() == ""


@pytest.mark.parametrize(
    ("change", "where"),
    [
        (lambda s: s.answers[1]["json"]["result"].update(scope="manage"), "$.result.scope"),
        (lambda s: s.answers[1]["json"]["result"].pop("scope"), "$.result.scope"),
        (lambda s: s.answers[1]["json"]["result"].update(created=1_800_000_900), "$.result.created"),
        (lambda s: s.answers[1]["json"]["result"].update(token="odk_short"), "does not look like a token"),
        (lambda s: s.answers[1].update(status=400), "status"),
        (lambda s: s.answers[1]["headers"].update({"cache-control": "public"}), "cache-control"),
        (lambda s: s.answers[1].update(set_cookie="opsdeskvpn=go; HttpOnly; Path=/"), "cookie"),
        (lambda s: s.calls.update({1: ["remove", "phone"]}), "helper calls"),
        (lambda s: s.files[1].update(name="App2"), "files.tokens.json.name"),
        (lambda s: s.files[1].update(token="odk_" + "x" * 43), "files.tokens.json.token"),
    ],
)
def test_every_change_is_found(servers, change, where):
    change(servers)
    assert where in servers.differences()


def test_json_types_and_cookies():
    assert diff({"a": 1}, {"a": True}) and diff({"a": 1}, {"a": 1.0}) and diff([1], [1, 2])
    assert not diff({"expires": 1_800_000_000}, {"expires": 1_800_000_005})
    assert diff({"count": 1_800_000_000}, {"count": 1_800_000_005})
    assert cookies("a=1; Path=/, b=; Expires=Thu, 01 Jan 1970 00:00:00 GMT") == [
        ["a=", "Path=/"],
        ["b (removed)", "Expires"],
    ]
