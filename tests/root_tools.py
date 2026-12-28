"""The old and the new root helper side by side: the same commands in two copies of one sandbox. Everything is
compared: the answers, the refusals, the files with their modes, and the programs that changed something.

A module in root_cases has SCENARIOS, {name: function(both)}. Each starts from a copy of the seeded server."""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(ROOT / "devtools")]

import fakesys  # noqa: E402

# Every program is noted. A key is drawn from a counter, so that both sides draw the same ones.
WRAPPER = r"""#!/bin/sh
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
root=@ROOT@ tool=@TOOL@
printf '%s\n' "$tool $*" >> "$root/calls.log"
if [ "$tool" = wg ]; then case "$1" in genkey|genpsk)
  n=$(($(cat "$root/$1.count" 2>/dev/null || echo 0) + 1)); echo "$n" > "$root/$1.count"
  printf '%s %s' "$1" "$n" | openssl dgst -sha256 -binary | base64; exit ;;
esac; fi
[ ! -x "$root/bin/$tool.own" ] || exec "$root/bin/$tool.own" "$@"
exec "@PYTHON@" -I "@FAKESYS@" --root "$root" "$tool" "$@"
"""
# docker/systemctl: the old helper starts WireGuard through it, the new one calls wg-quick itself.
SYSTEMCTL = (
    (ROOT / "docker" / "systemctl")
    .read_text(encoding="utf-8")
    .replace('verb="" now', 'PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH\nverb="" now')
    .replace('[ -e "/sys/class/net/$dev" ]', '@ROOT@/bin/wg show "$dev" dump >/dev/null 2>&1')
    .replace("/var/lib/opsdesk-vpn/", "@ROOT@/state/")
    .replace("/run/", "@ROOT@/run/")
    .replace("wg-quick up", "@ROOT@/bin/wg-quick up")
    .replace("wg-quick down", "@ROOT@/bin/wg-quick down")
)
# These only look. Which ones run, and how often, may differ.
READS = re.compile(
    r"systemctl |wg (show|pubkey)|wg-quick strip|iptables (-t \w+ )?(-S|-C|-L)"
    r"|ip (-\S+ )*(addr|link|route|rule) (show|get)"
    r"|ip (-\S+ )*(addr|link|route|rule)$|ss |openssl (x509|version)|conntrack -L|dnsmasq --(test|version)"
)
TIME_KEYS = {"created", "at", "until", "since", "first", "up", "lost"}
TIME_KEYS |= {"lists_updated", "paused_until", "last_renew"}
TIME_KEYS |= {"started"}  # fakesys: when the interface came up
TIMES = [  # text that says when; shape only
    (re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(,\d{3})?([+-]\d\d:?\d\d)?"), "<time>"),
    (re.compile(r"\b\d{8}-\d{6}-[0-9a-f]{8}\b"), "<backup id>"),
    (re.compile(r"\b\d{8}-\d{6}\b"), "<time>"),
    (re.compile(r"\b(\w{3} )?\d{4}-\d\d-\d\d( \d\d:\d\d(:\d\d)?)?( [A-Z]{3,4})?"), "<time>"),
    (re.compile(r"\bin \d+ ms\b"), "in <n> ms"),
]
SLACK = 20
LEFT_OUT = re.compile(r"(calls\.log|\.count|\.lock|state\.json\.tmp|system\.log)$|^bin/")


def tools(root: Path, extra: dict[str, str]) -> None:
    """The stand-ins in bin. extra: {name: a shell script} for what fakesys lacks or does otherwise."""
    shutil.rmtree(root / "bin", ignore_errors=True)
    (root / "bin").mkdir()

    def put(name: str, text: str) -> None:
        for was, now in (
            ("@ROOT@", root),
            ("@TOOL@", name),
            ("@PYTHON@", sys.executable),
            ("@FAKESYS@", fakesys.HERE),
        ):
            text = text.replace(was, str(now))
        (root / "bin" / name).write_text(text, encoding="utf-8", newline="\n")
        (root / "bin" / name).chmod(0o755)

    for name in {*fakesys.TOOLS, *extra} - {"systemctl"}:
        put(name, WRAPPER)
    put("systemctl", SYSTEMCTL)
    for name, text in extra.items():
        put(name + ".own", text)
    if "openssl" not in extra:
        (root / "bin" / "openssl").symlink_to(shutil.which("openssl") or "/usr/bin/openssl")


def template(path: Path) -> Path:
    """The server every scenario starts from: fakesys's, with its folders where the container has them."""
    old = os.environ.get("OPSDESK_VPN_STATE")
    os.environ["OPSDESK_VPN_STATE"] = str(path / "state")
    try:
        fakesys.seed(path)
    finally:
        os.environ.pop("OPSDESK_VPN_STATE")
        if old is not None:
            os.environ["OPSDESK_VPN_STATE"] = old
    for name in ("run", "log", "state"):
        (path / name).mkdir(exist_ok=True)
    keys = path / "etc" / "wireguard" / "keys"
    keys.mkdir(mode=0o700, exist_ok=True)
    # The clock must not change what the two sides say one after the other.
    state = json.loads((path / "state.json").read_text())
    for peer in state["peers"].values():
        peer |= {"rate_rx": 0, "rate_tx": 0}
        if peer.pop("active", False) or peer.pop("flapping", False):
            peer["last_hs"] = int(time.time()) - 30
    (path / "state.json").write_text(json.dumps(state))
    return path


def same(old: Any, new: Any, at: str = "$") -> list[str]:
    """Where two values differ. A time may be a few seconds later."""
    if isinstance(old, dict) and isinstance(new, dict):
        out = []
        for k in sorted({*old, *new}, key=str):
            if k not in old or k not in new:
                out.append(
                    f"{at}.{k}: only in {'new' if k in new else 'old'}: {(new if k in new else old)[k]!r}"
                )
            else:
                out += same(old[k], new[k], f"{at}.{k}")
        return out
    if isinstance(old, list) and isinstance(new, list):
        if len(old) != len(new):
            return [f"{at}: {len(old)} and {len(new)} items: old={old!r} new={new!r}"]
        return [d for i, (a, b) in enumerate(zip(old, new, strict=True)) for d in same(a, b, f"{at}[{i}]")]
    number = isinstance(old, int | float) and isinstance(new, int | float) and not isinstance(old, bool)
    if number and at.rsplit(".", 1)[-1] in TIME_KEYS and abs(old - new) <= SLACK:
        return []
    if number and at.endswith(".ms"):  # how long it took
        return []
    return (
        []
        if old == new and isinstance(old, bool) == isinstance(new, bool)
        else [f"{at}: old={old!r} new={new!r}"]
    )


class Side:
    def __init__(self, name: str, dir: Path, command: list[str], cases: str):
        self.name, self.dir, self.command = name, dir, command
        self.env = {
            **os.environ,
            "ROOT_CASES": cases,
            "OPSDESK_VPN_KEY_FILE": str(dir / "state" / "master.key"),
        }

    def plain(self, text: str) -> str:
        text = text.replace(str(self.dir), "<root>")
        for pattern, shown in TIMES:
            text = pattern.sub(shown, text)
        return text

    def value(self, raw: bytes, keep_text: bool = False) -> Any:
        """JSON as a value, a text without its times and paths, or bytes as they are."""
        try:
            text = raw.decode()
        except UnicodeDecodeError:
            return binascii.hexlify(raw).decode()
        try:
            return json.loads(self.plain(text))
        except ValueError:
            text = self.plain(text)
            # clients.txt: NAME KEY CREATED ADDRESS
            return re.sub(r"(?m)^(\S+ \S{44}) \d{10} (\d+)$", r"\1 <time> \2", text)

    def ask(self, argv: tuple[str, ...], stdin: bytes, env: dict[str, str]) -> tuple[bool, Any, str]:
        r = subprocess.run(
            [*self.command, *argv],
            input=stdin,
            capture_output=True,
            timeout=60,
            env={**self.env, **env},
            check=False,
        )
        said = self.plain(r.stderr.decode("utf-8", "replace")).strip()
        why = ""
        if r.returncode:  # the last line is the refusal; the ones before are log lines
            why = said.splitlines()[-1] if said else "?"
            # Each language says in its own way that a file is missing, and the program has another name.
            why = re.sub(r"^(helper failed: |usage: opsdesk\S* (helper )?\{).*", r"\1", why).replace(
                "-vpn-", " "
            )
        return r.returncode == 0, self.value(r.stdout), why

    def calls(self) -> list[str]:
        path = self.dir / "calls.log"
        lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
        path.write_text("")
        temp = re.compile(r"/\.opsdesk[\w.-]+")
        return [temp.sub("/<temp>", self.plain(ln)) for ln in lines if not READS.match(ln)]

    def files(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for path in sorted(self.dir.rglob("*")):
            rel = path.relative_to(self.dir).as_posix()
            if LEFT_OUT.search(rel) or path.is_dir() or path.is_socket():
                continue
            st = path.lstat()
            what = "-> " + os.readlink(path) if path.is_symlink() else self.value(path.read_bytes())
            out[self.plain(rel)] = [oct(stat.S_IMODE(st.st_mode)), st.st_uid, what]
        return out


class Both:
    """What a scenario works with."""

    def __init__(self, old: Side, new: Side, name: str):
        self.old, self.new, self.name, self.diffs = old, new, name, []  # type: ignore[var-annotated]
        self.steps = 0

    def ask(self, *argv: str, stdin: bytes | str = b"", **env: str) -> Any:
        """Run a command on both. Returns the old one's answer, or None when it refused."""
        self.steps += 1
        raw = stdin.encode() if isinstance(stdin, str) else stdin
        got = [side.ask(argv, raw, env) for side in (self.old, self.new)]
        self._compare(f"{self.name}, step {self.steps} ({' '.join(argv)[:120]})", got)
        return got[0][1] if got[0][0] else None

    def ask_own(self, *argv: Any, stdin: Any = b"", **env: str) -> list[Any]:
        """Like ask(), for arguments that differ: a function gets the Side and returns that side's."""
        self.steps += 1
        got = []
        for side in (self.old, self.new):
            args = tuple(str(a(side)) if callable(a) else a for a in argv)
            got.append(side.ask(args, stdin(side) if callable(stdin) else stdin, env))
        self._compare(f"{self.name}, step {self.steps} ({argv[0]})", got)
        return [g[1] for g in got]

    def _compare(self, at: str, got: list[tuple[bool, Any, str]]) -> None:
        (ok1, out1, why1), (ok2, out2, why2) = got
        if ok1 != ok2 or why1 != why2:
            self.diffs.append(f"{at}: old={'ok' if ok1 else why1!r} new={'ok' if ok2 else why2!r}")
        elif ok1:
            self.diffs += [f"{at}: {d}" for d in same(out1, out2)]
        calls = self.old.calls(), self.new.calls()
        if calls[0] != calls[1]:
            self.diffs.append(
                f"{at}: programs\n    old: "
                + "\n         ".join(calls[0])
                + "\n    new: "
                + "\n         ".join(calls[1])
            )

    def write(self, rel: str, text: str | bytes, mode: int = 0o600) -> None:
        """The same file on both sides."""
        for side in (self.old, self.new):
            path = side.dir / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            data = text.encode() if isinstance(text, str) else text
            path.write_bytes(data.replace(b"<root>", str(side.dir).encode()))
            path.chmod(mode)

    def remove(self, rel: str) -> None:
        for side in (self.old, self.new):
            (side.dir / rel).unlink()

    def finish(self) -> list[str]:
        old, new = self.old.files(), self.new.files()
        return self.diffs + [f"{self.name}, files: {d}" for d in same(old, new)]


def key(n: int) -> str:
    """A key that is valid in shape."""
    return base64.b64encode(bytes([n]) * 32).decode()
