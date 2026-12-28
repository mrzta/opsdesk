"""The root helper as both servers see it in the comparison: the tests' stand-in, which also remembers the
exit nodes it is given."""

import json
import re
from typing import Any

from conftest import FakeHelper

from opsdesk.errors import HelperError

MORE = {
    "server-init": {
        "address": "10.9.0.1",
        "port": 51999,
        "behind_router": True,
        "firewall_opened": True,
    },
    "server-save": {"profiles_changed": ["phone"]},
    "domain-set": {"zone": "lab.example.test"},
    "domain-key": {"zone": "lab.example.test"},
    "domain-remove": {"zone": "lab.example.test"},
    "cert-files": {"zone": "lab.example.test", "cert": "CERT", "key": "KEY"},
}


class ParityHelper(FakeHelper):
    def __init__(self) -> None:
        super().__init__()
        self.zone_status["zone"] = "int.demo.example"
        self.zone_status["records"] = [
            {"domain": "phone.int.demo.example", "answer": "10.8.0.2", "kind": "A", "source": "auto"},
            {"domain": "nas.int.demo.example", "answer": "192.168.0.50", "kind": "A", "source": "manual"},
        ]

    def __call__(self, *args: str, input: bytes | None = None, **more: Any) -> Any:  # noqa: A002
        if args[0] in self.fail:
            raise HelperError(self.fail[args[0]])
        if args[0] in MORE:
            return json.dumps(MORE[args[0]])
        if args[0] == "server-settings":  # Docker passes on another port
            return json.dumps({**json.loads(super().__call__(*args)), "published_port": "51999"})
        st: Any = self.links_status
        names = [n["name"] for n in st["nodes"]]
        if args[0] == "provider-set":
            link = json.loads(input or b"{}")
            node = {"name": args[1], "provider": link["provider"], "place": link["place"], "exit": True}
            st["nodes"] = [n for n in st["nodes"] if n["name"] != args[1]] + [{**node, "lost": 0}]
            return json.dumps({"ok": True})
        if args[0] == "provider-remove":
            if args[1] not in names:
                raise HelperError("no such public VPN")
            st["nodes"] = [n for n in st["nodes"] if n["name"] != args[1]]
            st["exits"] = {d: n for d, n in st["exits"].items() if n != args[1]}
            return json.dumps({"ok": True})
        if args[0] == "exit-set":
            if args[2:] and args[2] not in names:
                raise HelperError("%s is not an exit node" % args[2])
            st["exits"] = {d: n for d, n in st["exits"].items() if d != args[1]}
            st["dns"] = {d: x for d, x in st["dns"].items() if d != args[1]}
            if args[2:]:
                st["exits"][args[1]] = args[2]
                state = {"phone": "ok"}.get(args[1], "own")
                st["dns"][args[1]] = {"state": state, "servers": ["192.168.1.5"]}
            home = set(st["fallback"]) - {args[1]}
            st["fallback"] = sorted(home | ({args[1]} if args[3:] == ("home",) else set()))
            return json.dumps(st)
        if args[0] == "client-allowed" and "0.0.0.0/0" in args[2]:
            self.net["split_clients"] = [x for x in self.net["split_clients"] if x["name"] != args[1]]  # type: ignore[attr-defined]
        return super().__call__(*args, input=input, **more)


def shown(argv: list[str], stdin: bytes | None) -> list[str]:
    """A call as it is compared: what a public VPN is given on stdin too, with its random keys masked."""
    if argv and argv[0] in ("dns-server-save", "cert-settings-save", "domain-add", "domain-key"):
        text = (stdin or b"").decode()
        return [*argv, json.dumps(json.loads(text), sort_keys=True) if text.startswith("{") else text]
    if argv and argv[0] == "provider-set":
        text = json.dumps(json.loads(stdin or b"{}"), sort_keys=True)
        return [*argv, re.sub(r"[A-Za-z0-9+/]{43}=", "<a key>", text)]
    return argv
