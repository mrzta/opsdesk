"""How the Python and the Go server are compared: the whole answer, the helper calls and the saved files.

Nothing is skipped because it is random. A random value (a token, a code) is learned from each side's own
answer, its shape is checked, and it is replaced by the same name on both sides, wherever it turns up again:
in later answers, files and logs, also as its SHA-256. Times may differ by the seconds between two requests.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
import subprocess
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

SHAPES = {
    "csrf": r"[A-Za-z0-9_-]{43}",
    "token": r"odk_[A-Za-z0-9_-]{43}",
    "token id": r"tok-[0-9a-f]{8}",
    "invite": r"[A-Za-z0-9_-]{43}",
    "challenge": r"[A-Za-z0-9_-]{43}",
    "passkey user": r"[A-Za-z0-9_-]{22}",
    "invite id": r"inv-[0-9a-f]{16}",
    "pc code": r"[A-HJKMNP-Z2-9]{4}(-[A-HJKMNP-Z2-9]{4}){3}",
    "2fa key": r"[A-Z2-7]{4}( [A-Z2-7]{4}){7}",
    "recovery code": r"[a-hjkmnp-z2-9]{4}(-[a-hjkmnp-z2-9]{4}){3}",
}
TIME_KEYS = {
    *(
        "created",
        "ts",
        "checked_at",
        "tray_ts",
        "seen",
        "confirmed",
        "last_used",
        "expires",
        "at",
        "time",
        "updated",
        "used_at",
        "until",
        "full",
        "revoked_at",
    ),
    *("invite_created", "invite_expires", "expires_at", "expired_at", "granted_at"),
}
TIME_SLACK = 20  # seconds between the two requests, with the one-second wait after a wrong password
# Says what the code would hold, instead of drawing it.
QRENCODE = "#!/bin/sh\nprintf '<svg>%s: ' \"$*\"; cat; printf '</svg>'\n"
ARGON2 = re.compile(r"(\$argon2id\$v=\d+\$m=\d+,t=\d+,p=\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)")
CSRF_FIELD = r'name="csrf" value="([A-Za-z0-9_-]{43})"'
# Files that only one of the two needs, or that differ byte by byte although they say the same.
IGNORED_FILES = {
    "secret_key": "the key each server signs its cookies with",
    "master.key": "the key each server seals its secrets with",
}
IGNORED_SUFFIXES = {
    ".lock": "empty files for flock, made on demand",
    "-wal": "SQLite's own journal",
    "-shm": "SQLite's own shared memory",
}


def diff(py: Any, go: Any, path: str = "$") -> list[str]:
    """Every difference between two JSON values, each with where it is."""
    key = path.rsplit(".", 1)[-1]
    if type(py) is not type(go):
        return [f"{path}: py={py!r} go={go!r}"]
    if isinstance(py, dict):
        out: list[str] = []
        for k in sorted(set(py) | set(go)):
            if k not in py:
                out.append(f"{path}.{k}: only in go ({go[k]!r})")
            elif k not in go:
                out.append(f"{path}.{k}: only in py ({py[k]!r})")
            else:
                out += diff(py[k], go[k], f"{path}.{k}")
        return out
    if isinstance(py, list):
        if len(py) != len(go):
            return [f"{path}: py has {len(py)}, go has {len(go)}"]
        return [d for i, (p, g) in enumerate(zip(py, go, strict=True)) for d in diff(p, g, f"{path}[{i}]")]
    if py == go:
        return []
    if isinstance(py, (int, float)) and not isinstance(py, bool):
        if key in TIME_KEYS and min(py, go) > 1e9 and abs(py - go) <= TIME_SLACK:
            return []
        if key == "last_step" and abs(py - go) <= 1:
            return []
    if isinstance(py, str):
        if ".log" in path and re.sub(r"\b\d{10}\b", "", py) == re.sub(r"\b\d{10}\b", "", go):
            times = zip(re.findall(r"\b\d{10}\b", py), re.findall(r"\b\d{10}\b", go), strict=True)
            if all(abs(int(a) - int(b)) <= TIME_SLACK for a, b in times):
                return []
        p, g = ARGON2.fullmatch(py), ARGON2.fullmatch(go)
        if p and g and p[1] == g[1] and len(p[2]) == len(g[2]) and len(p[3]) == len(g[3]):
            return []
    return [f"{path}: py={py!r} go={go!r}"]


class Side:
    """One of the two servers: what it called, what it saved and which random values it made."""

    def __init__(self, name: str, port: int, calls: Path, state: Path):
        self.last_time = 0  # when it was asked last
        self.name, self.port, self.calls, self.state = name, port, calls, state
        self.cookie = ""
        self.csrf = ""
        # Where each is inside the VPN: the ports differ, and only one of the two runs without a certificate.
        inside = f"10.8.0.1:{port}"
        self.known = {f"{scheme}://{inside}": "<address>" for scheme in ("http", "https")}
        self.known[inside] = "<host and port>"
        self.values: dict[str, Any] = {}
        self.count: Counter[str] = Counter()
        self.last: dict[str, Any] = {}

    def learn(self, name: str, value: Any, shape: str) -> str | None:
        """Remember a random value. The answer is what is wrong with it, or None."""
        rows = value if isinstance(value, list) else [value]
        self.values[name] = value
        self.count[name] += 1
        if (n := self.count[name]) > 1 and shape != "csrf":
            name = f"{name}, time {n}"  # an earlier one may still be in a file
        for i, v in enumerate(rows):
            if not isinstance(v, str) or not re.fullmatch(SHAPES[shape], v):
                return f"{self.name}: {name} does not look like a {shape}"
            tag = f"{name} {i}" if isinstance(value, list) else name
            self.known[v] = f"<{tag}>"
            if shape == "passkey user":  # as it is saved
                self.known[base64.urlsafe_b64decode(v + "==").hex()] = f"<{tag}>"
            if shape == "2fa key":
                self.known[v.replace(" ", "")] = f"<{tag}>"  # as it is in the address of the QR code
            plain = re.sub(r"[\s-]", "", v).lower() if shape == "recovery code" else v
            if shape == "pc code":
                plain = v.replace("-", "")
            self.known[hashlib.sha256(plain.encode()).hexdigest()] = f"<sha256 of {tag}>"
        return None

    def named(self, value: Any) -> Any:
        """`value` with this side's own random values replaced by their names."""
        if isinstance(value, str):
            if value.startswith(
                "data:image/svg+xml;base64,"
            ):  # a QR code: qrencode is a stand-in, see QRENCODE
                value = "svg: " + base64.b64decode(value.split(",", 1)[1]).decode("utf-8", "replace")
            value = re.sub(r"enc:v1:[A-Za-z0-9+/]+=*", "<sealed>", value)
            value = re.sub(r"(opsdesk-vpn-backup-[\w.-]*)-\d{8}-\d{6}", r"\1-<time>", value)
            for k in sorted(self.known, key=len, reverse=True):
                value = value.replace(k, self.known[k])
            return value
        if isinstance(value, list):
            return [self.named(v) for v in value]
        if isinstance(value, dict):
            return {self.named(k): self.named(v) for k, v in value.items()}
        return value

    def helper_calls(self) -> list[str]:
        if not self.calls.exists():
            return []
        return [ln for ln in self.calls.read_text(encoding="utf-8").splitlines() if ln.strip()]

    def _file(self, rel: str, path: Path) -> Any:
        if rel.endswith(".db"):
            con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            try:
                # The order of saved settings means nothing.
                rows = sorted(con.iterdump(), key=lambda r: r if r.startswith('INSERT INTO "kv"') else "")
                # Without the time of the request; what a test sends is compared in the answers.
                rows = [re.sub(r"(system_log_inode',')\d+", r"\1<file>", row) for row in rows]
                return [re.sub(r"\b1[78]\d{8}(\.\d+)?\b", "<time>", self.named(row)) for row in rows]
            finally:
                con.close()
        raw = path.read_bytes()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return hashlib.sha256(raw).hexdigest()
        if rel.endswith(".log"):
            return [self.named(ln.split(" ", 1)[-1]) for ln in text.splitlines()]  # without its time
        try:
            data = json.loads(text)
        except ValueError:
            return self.named(text)
        if rel == "sessions.json" and isinstance(data, dict):
            # Each is saved under the SHA-256 of a cookie's random id, which no answer ever shows.
            bad = [k for k in data if not re.fullmatch(r"[0-9a-f]{64}", k)]
            return bad or sorted(data.values(), key=lambda s: s.get("created", 0))
        if rel == "admin.json" and isinstance(data, dict):
            for key in ("totp", "totp_pending"):
                if isinstance(data.get(key), dict) and data[key].get("secret"):
                    sealed = str(data[key]["secret"])
                    if self.values.get("2fa key", "\0").replace(" ", "") in sealed:
                        data[key]["secret"] = "NOT ENCRYPTED"
                    else:
                        data[key]["secret"] = f"<sealed: {sealed[:7]}, {len(sealed)} long>"
        return self.named(data)

    def files(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for p in sorted(self.state.rglob("*")):
            rel = p.relative_to(self.state).as_posix()
            if p.is_file() and p.name not in IGNORED_FILES and not rel.endswith(tuple(IGNORED_SUFFIXES)):
                out[rel] = self._file(rel, p)
        return out


def totp(side: Side, steps: int = 0) -> str:
    """The code an authenticator app would show for this side's secret."""
    from opsdesk.services.auth import TOTP_STEP, totp_code

    return totp_code(side.values["2fa key"].replace(" ", ""), int(time.time()) // TOTP_STEP + steps)


def page(raw: str) -> str:
    """A page without the space between its tags, which no browser shows, and without its CSRF token."""
    if "<html" not in raw:
        return raw
    raw = re.sub(CSRF_FIELD, 'name="csrf" value="<csrf>"', raw).replace("&#43;", "+")
    return re.sub(r"\s+", " ", re.sub(r">\s+<", "><", raw)).strip()


def cookies(header: str) -> list[list[str]]:
    """The attributes of each cookie that is set, without its value and its end date."""
    out = []
    for one in re.split(r",\s*(?=[A-Za-z0-9_]+=)", header or ""):
        parts = [p.strip() for p in one.split(";") if p.strip()]
        if parts:
            name, _, value = parts[0].partition("=")
            attributes = sorted("Expires" if p.lower().startswith("expires=") else p for p in parts[1:])
            out.append([name + ("=" if value else " (removed)"), *attributes])
    return out


def compare(py: Side, go: Side, py_calls: list[str], go_calls: list[str]) -> list[str]:
    """The last answers of both, their helper calls since then, and all their files."""
    out: list[str] = []
    p, g = py.last, go.last
    if p["status"] != g["status"]:
        out.append(f"status py={p['status']} go={g['status']}")
    out += diff(py.named(p["headers"]), go.named(g["headers"]), "headers")
    out += diff(cookies(p["set_cookie"]), cookies(g["set_cookie"]), "cookie")
    if p["json"] is not None or g["json"] is not None:
        out += diff(py.named(p["json"]), go.named(g["json"]))
    elif py.named(page(p["raw"])) != go.named(page(g["raw"])):
        out.append(f"body py={p['raw'][:300]!r} go={g['raw'][:300]!r}")
    a, b = Counter(py.named(py_calls)), Counter(go.named(go_calls))
    a.pop('["net-status"]', None) if '["net-status"]' not in b else None  # a read Go leaves out when unused
    if set(a) != set(b):  # not how often: both keep some answers for a moment
        out.append(f"helper calls only py={sorted(set(a) - set(b))} only go={sorted(set(b) - set(a))}")
    out += diff(py.files(), go.files(), "files")
    return out


class Both:
    """Asks both servers the same and notes every difference."""

    def __init__(self, pair: dict[str, Any], request: Callable[..., dict[str, Any]], diffs: list[str]):
        self.py = Side("py", pair["py_port"], pair["py_calls"], pair["py_state"])
        self.go = Side("go", pair["go_port"], pair["go_calls"], pair["go_state"])
        self.request, self.diffs = request, diffs
        self.job, self.root = pair.get("job", {}), pair.get("root")
        self.seen: dict[str, dict[str, bool]] = {}
        self.headers: dict[str, str] = {}  # sent with everything

    def ask(
        self,
        label: str,
        method: str,
        path: str,
        body: Any = None,
        headers: dict[str, Any] | None = None,
        learn: dict[str, tuple[str, str]] | None = None,
        status: int | None = None,
    ) -> bool:
        """`body` may be a function of the side: what it sends can hold that side's own random values.
        `learn` names random values in the answer: {"result.token": ("app token", "token")}."""
        found: list[str] = []
        calls = {}
        for side in (self.py, self.go):
            before = len(side.helper_calls())
            wanted = {**self.headers, **(headers or {})}
            hdrs = {k: v(side) if callable(v) else v for k, v in wanted.items()}
            if side.cookie:
                hdrs.setdefault("Cookie", side.cookie)
            if method == "POST" and side.csrf:
                hdrs.setdefault("X-CSRF-Token", side.csrf)
            side.last_time = int(time.time())
            sent = body(side) if callable(body) else body
            if isinstance(sent, (dict, list)):
                sent = json.dumps(sent)
            at = path.format_map(side.values)
            side.last = self.request(side.port, method, at, sent, hdrs)
            calls[side.name] = side.helper_calls()[before:]
            m = re.search(r"\b(opsdeskvpn=[^;,]*)", side.last["set_cookie"])
            if m:
                side.cookie = m[1]
            if field := re.search(CSRF_FIELD, side.last["raw"]):
                side.csrf = field[1]
                side.known[side.csrf] = "<csrf>"
            for where, (name, shape) in (learn or {}).items():
                value: Any = side.last["json"]
                if where.startswith("file "):  # not in any answer: "file app-tokens.json.3.id"
                    rel, _, where = where[5:].partition(".json.")
                    value = json.loads((side.state / (rel + ".json")).read_text(encoding="utf-8"))
                for step in where.split("."):
                    if isinstance(value, list) and step.isdigit():
                        value = value[int(step)] if int(step) < len(value) else None
                    else:
                        value = value.get(step) if isinstance(value, dict) else None
                wrong = side.learn(name, value, shape)
                if wrong:
                    found.append(wrong)
                if name == "csrf" and not wrong:
                    side.csrf = value
        found += compare(self.py, self.go, calls["py"], calls["go"])
        if status is not None and self.py.last["status"] != status:
            found.append(f"python answered {self.py.last['status']}, the test expects {status}")
        if found:
            self.diffs.append(f"{label}: " + "; ".join(found)[:3000])
        return not found

    def op(
        self, op_id: str, body: Any = None, *, case: str = "ok", status: int | None = 200, **more: Any
    ) -> bool:
        """One operation: a GET without a body, otherwise a POST."""
        method = "GET" if body is None else "POST"
        path = f"/api/v1/ops/{op_id}{more.pop('query', '')}"
        good = self.ask(f"{op_id} ({case})", method, path, body, status=status, **more)
        seen = self.seen.setdefault(op_id, {"worked": False, "same": True})
        seen["worked"] |= good and self.py.last["status"] == 200
        seen["same"] &= good
        return good

    def jobs(self, label: str) -> None:
        """The work of one minute, as the container starts it: what it prints, asks and saves."""
        calls = {}
        for side in (self.py, self.go):
            before = len(side.helper_calls())
            command, env = self.job[side.name]
            done = subprocess.run(
                command, env=env, cwd=self.root, capture_output=True, text=True, check=False
            )
            found = json.loads(done.stdout) if done.returncode == 0 else done.stderr[-2000:]
            side.last = {"status": done.returncode, "headers": {}, "set_cookie": "", "json": found, "raw": ""}
            calls[side.name] = side.helper_calls()[before:]
        if found := compare(self.py, self.go, calls["py"], calls["go"]):
            self.diffs.append(f"{label}: " + "; ".join(found)[:3000])

    def matching(self) -> list[str]:
        """The operations that worked at least once and were the same in every case tried."""
        return sorted(k for k, v in self.seen.items() if v["worked"] and v["same"])
