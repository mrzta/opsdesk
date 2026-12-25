"""Ask OpsDesk: a question answered from the servers, their logs and the history (Flask-free).

`ai/ask.py` looks things up and writes the answer; it changes nothing. A fix it offers is stored with the
answer and only runs through `ask.fix`, after a tap. The last audit is shown beside it, so what it found
is not hidden in a report."""

import logging
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

from opsdesk.ai.ask import ASK_BUDGET, AskRunner, AskStore, AskToolbox, first_messages
from opsdesk.ai.providers import PROVIDER_LABELS, ProviderError
from opsdesk.container import Container
from opsdesk.core import alert_page, asked, jobs
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation

log = logging.getLogger(__name__)

MOST_AT_ONCE = 2
JUST_ASKED_SECS = 5  # a question is stored a moment before its job starts
_stopped: set[str] = set()  # turns the admin stopped; their answer is dropped when it comes
_doing: set[tuple[str, str, int]] = set()  # offered buttons being run right now
_doing_lock = threading.Lock()


def ask_store(c: Container, chat_id: str = "") -> AskStore:
    """The questions, or (ids with x-, see core/explain.py) the explanations, which are kept apart."""
    if chat_id.startswith("x-"):
        return AskStore(c.config.path("explanations.json"), keep=80)
    return AskStore(c.config.path("asks.json"))


def _running(turn: str) -> bool:
    return "ask:" + turn in jobs.running() and turn not in _stopped


def _ready(c: Container) -> tuple[dict[str, Any], str]:
    """(settings, why a question can not be answered yet)."""
    settings = c.ai.load_settings()
    return settings, c.ai.why_not(settings, "ask")


# ------------------------------------------------------------------ the answer
def answer(
    c: Container,
    chat_id: str,
    turn_id: str,
    settings: dict[str, Any],
    actor: str,
    ip: str,
    *,
    content: str = "",
    area: str = "ask",
) -> str:
    """Look things up and store the answer. Runs as a job; every lookup is in the action log.
    `content` is what the model is asked when that is more than the question on the page."""
    kind, started = "ask:" + turn_id, time.monotonic()
    now = int(c.clock.time())
    store = ask_store(c, chat_id)
    chat = store.get(chat_id) or {"turns": []}
    question = next(t["question"] for t in chat["turns"] if t["id"] == turn_id)
    earlier = [t for t in chat["turns"] if t["id"] != turn_id]
    box = AskToolbox(c, now, lambda step: jobs.tell(kind, step), changes=area == "ask", ip=ip)

    def looked(name: str, size: int, ok: bool, _data: str) -> None:
        result = "ok" if ok else "error"
        c.actionlog.record("ai_tool", user=actor, ip=ip, result=result, tool=name, size=int(size))

    try:
        runner = AskRunner(
            c.ai.metered(area, settings),
            c.ai._model_for(settings),
            box,
            token_budget=min(ASK_BUDGET, int(settings.get("token_budget") or ASK_BUDGET)),
            on_tool=looked,
            messages=first_messages(question, earlier, now, content),
        )
        runner.stopped = lambda: turn_id in _stopped
        got = runner.run()
    except ProviderError as e:
        got = {"status": "error", "summary": str(e), "usage": {}}
    except Exception:
        log.exception("answering a question failed")
        got = {"status": "error", "summary": "Something went wrong while looking. Ask again.", "usage": {}}
    ok = got["status"] == "ok"

    def save(ch: dict[str, Any]) -> None:
        turn = next((t for t in ch["turns"] if t["id"] == turn_id), None)
        if turn is None or turn.get("error"):
            return  # stopped, or deleted meanwhile
        turn.update(steps=box.steps, usage=got.get("usage") or {}, secs=round(time.monotonic() - started))
        if ok:
            turn.update(answer=got["summary"], fixes=box.fixes, pages=box.pages)
        else:
            turn["error"] = got["summary"]

    if store.get(chat_id):
        store.change(chat_id, save)
    _stopped.discard(turn_id)
    usage = got.get("usage") or {}
    c.actionlog.record(
        "ai_ask",
        user=actor,
        ip=ip,
        area=area,
        result=got["status"],
        lookups=len(box.steps),
        offered=len(box.fixes),
        input_tokens=int(usage.get("input_tokens") or 0),
        output_tokens=int(usage.get("output_tokens") or 0),
    )
    if not ok:
        raise RuntimeError(got["summary"])
    return "Answered"


# ------------------------------------------------------------------ operations
def _samples(c: Container) -> list[str]:
    """Questions worth a tap now: about what is wrong first."""
    out = []
    for a in alert_page.open_alerts(c)[:2]:
        title = str(a["title"])
        out.append("Why is %s?" % title.replace(" is ", " ") if " is " in title else "%s: why?" % title)
    return [*out, "What changed in the last day?", "Is anything slow right now?",
            "Which disk fills up first?"][:4]  # fmt: skip


def _audit(c: Container) -> dict[str, Any]:
    c.ai.ensure_demo_seed()
    rows = c.ai.reports()
    good = next((r for r in rows if r["status"] == "ok"), None)
    return {
        "last": {k: good[k] for k in ("id", "created", "trigger", "counts")} if good else None,
        "failed": bool(rows and rows[0]["status"] != "ok"),
        "running": c.ai.busy(),
    }


def chat_view(c: Container, chat: dict[str, Any], busy: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """`busy` are the jobs that ran before the chat was read: an answer is saved before its job ends, so a
    question with neither a job nor an answer really was lost (or was asked this moment). The likely cause
    of an alert is looked for in another process, so there the time decides."""
    turns, now = [], int(c.clock.time())
    for t in chat["turns"]:
        row = {k: t.get(k) for k in ("id", "question", "at", "answer", "error", "pages", "steps", "secs")}
        job, waiting = busy.get("ask:" + t["id"]), not t.get("answer") and not t.get("error")
        row["running"] = waiting and (
            job is not None or now - t["at"] < (300 if t.get("auto") else JUST_ASKED_SECS)
        )
        row["step"] = str(job.get("detail") or "") if waiting and job else ""
        if waiting and not row["running"]:
            row["error"] = "OpsDesk was restarted before the answer came. Ask again."
        row["fixes"] = [
            {k: f.get(k) for k in ("label", "ask", "lines", "done")} for f in t.get("fixes") or []
        ]
        row["tokens"] = sum(int(v or 0) for k, v in (t.get("usage") or {}).items() if k.endswith("_tokens"))
        turns.append(row)
    return {"id": chat["id"], "turns": turns}


@dataclass(frozen=True)
class AskViewInput:
    id: str = ""


@dataclass(frozen=True)
class AskViewResult:
    ready: bool
    why_not: str
    provider: str
    samples: list[str]
    chats: list[dict[str, Any]]
    chat: dict[str, Any] | None
    audit: dict[str, Any]


@operation(
    "ask.view",
    mode="read",
    summary="Ask OpsDesk: whether it can answer, earlier questions, one of them in full, the last audit.",
    input_type=AskViewInput,
    output_type=AskViewResult,
)
def view(ctx: OpContext, inp: AskViewInput) -> AskViewResult:
    c = ctx.container
    settings, why_not = _ready(c)
    busy = jobs.running()  # before the chats are read, see chat_view
    chats = ask_store(c).chats()
    chat = ask_store(c, inp.id).get(inp.id) if inp.id else None
    return AskViewResult(
        ready=not why_not,
        why_not=why_not,
        provider=PROVIDER_LABELS.get(str(settings.get("provider")), ""),
        samples=_samples(c),
        chats=[
            {"id": x["id"], "title": x["turns"][0]["question"], "at": x["turns"][-1]["at"]}
            for x in chats
            if x["turns"]
        ],
        chat=chat_view(c, chat, busy) if chat else None,
        audit=_audit(c),
    )


@dataclass(frozen=True)
class AskStartInput:
    question: str
    id: str = ""


@dataclass(frozen=True)
class AskStartResult:
    id: str
    turn: str


@operation(
    "ask.start",
    mode="write",
    summary="Ask a question, or a follow-up in the same chat; the answer comes as a job and changes nothing.",
    input_type=AskStartInput,
    output_type=AskStartResult,
    errors=("invalid_input", "not_ready", "busy"),
)
def start(ctx: OpContext, inp: AskStartInput) -> AskStartResult:
    c, question = ctx.container, " ".join(inp.question.split())
    if not 3 <= len(question) <= 1000:
        raise CoreError("invalid_input", "Type a question of at most 1000 characters.", status=400)
    settings, why_not = _ready(c)
    if why_not:
        raise CoreError("not_ready", why_not, status=409)
    if sum(k.startswith("ask:") for k in jobs.running()) >= MOST_AT_ONCE:
        raise CoreError("busy", "OpsDesk is still looking at your last questions.", status=409)
    store, turn_id = ask_store(c, inp.id), secrets.token_hex(6)
    chat_id = inp.id if inp.id and store.get(inp.id) else "ask-" + secrets.token_hex(6)
    turn = {"id": turn_id, "question": question, "at": int(c.clock.time())}
    store.change(chat_id, lambda chat: chat["turns"].append(turn))
    actor, ip = ctx.actor, ctx.ip
    jobs.start(c, "ask:" + turn_id, "Answer", lambda box: answer(box, chat_id, turn_id, settings, actor, ip))
    ctx.log_action("ai_ask_start", chat=chat_id)
    return AskStartResult(id=chat_id, turn=turn_id)


@dataclass(frozen=True)
class AskTurnInput:
    id: str
    turn: str
    n: int = 0


@dataclass(frozen=True)
class AskMessage:
    message: str


def _turn(c: Container, inp: AskTurnInput) -> dict[str, Any]:
    chat = ask_store(c, inp.id).get(inp.id) or {"turns": []}
    turn = next((t for t in chat["turns"] if t["id"] == inp.turn), None)
    if turn is None:
        raise CoreError("not_found", "That question is no longer there.", status=404)
    return dict(turn)


@operation(
    "ask.stop",
    mode="write",
    summary="Stop looking for an answer.",
    input_type=AskTurnInput,
    output_type=AskMessage,
    errors=("not_found",),
)
def stop(ctx: OpContext, inp: AskTurnInput) -> AskMessage:
    _turn(ctx.container, inp)

    def save(chat: dict[str, Any]) -> None:
        for t in chat["turns"]:
            if t["id"] == inp.turn and not t.get("answer"):
                t["error"] = "You stopped this one."

    if _running(inp.turn):
        _stopped.add(inp.turn)
        ask_store(ctx.container, inp.id).change(inp.id, save)
    return AskMessage(message="Stopped.")


@operation(
    "ask.fix",
    mode="write",
    summary="Do the fix that an answer offered (the n-th button), and say how it went.",
    input_type=AskTurnInput,
    output_type=AskMessage,
    errors=("not_found", "action_failed", "busy"),
)
def fix(ctx: OpContext, inp: AskTurnInput) -> AskMessage:
    # One run of a button at a time: two quick taps must not both see it as not done yet.
    key = (inp.id, inp.turn, inp.n)
    with _doing_lock:
        if key in _doing:
            raise CoreError("busy", "That is being done already.", status=409)
        _doing.add(key)
    try:
        return _do_fix(ctx, inp)
    finally:
        with _doing_lock:
            _doing.discard(key)


def _do_fix(ctx: OpContext, inp: AskTurnInput) -> AskMessage:
    c = ctx.container
    fixes = _turn(c, inp).get("fixes") or []
    if not 0 <= inp.n < len(fixes):
        raise CoreError("not_found", "That answer offered no such fix.", status=404)
    try:
        if fixes[inp.n].get("done"):
            raise CoreError("action_failed", "That is done already.", status=409)
        if fixes[inp.n].get("change"):
            said = asked.run(ctx, fixes[inp.n])
        else:
            said = alert_page.run_fix(c, "ask:%s:%d" % (inp.turn, inp.n), fixes[inp.n])
    except CoreError as e:
        ctx.log_action("ai_ask_fix", fix=fixes[inp.n]["label"], result="error: %s" % e.message[:120])
        raise
    ctx.log_action("ai_ask_fix", fix=fixes[inp.n]["label"], result=said[:120])

    def save(chat: dict[str, Any]) -> None:
        for t in chat["turns"]:
            if t["id"] == inp.turn:
                t["fixes"][inp.n]["done"] = said

    ask_store(c, inp.id).change(inp.id, save)
    return AskMessage(message=said)


@dataclass(frozen=True)
class AskRemoveInput:
    id: str


@operation(
    "ask.remove",
    mode="write",
    summary="Forget one question and its answers.",
    input_type=AskRemoveInput,
    output_type=AskMessage,
    errors=("not_found",),
)
def remove(ctx: OpContext, inp: AskRemoveInput) -> AskMessage:
    if not ask_store(ctx.container, inp.id).get(inp.id):
        raise CoreError("not_found", "That question is no longer there.", status=404)
    ask_store(ctx.container, inp.id).remove(inp.id)
    return AskMessage(message="Deleted.")
