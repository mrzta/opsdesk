"""Contract every registered core operation must honour, so /api/v1 can be generated from it."""

import dataclasses
import re
import types
import typing
from typing import Any

from opsdesk.core import list_ops

SNAKE = re.compile(r"^[a-z][a-z0-9]*(_[a-z0-9]+)*$")
SCALARS = (str, int, float, bool, type(None))

# Write operations that fail only through the helper (translated to helper_failed) and
# have no domain error of their own. Do not extend this list: declare errors instead.
WRITES_WITHOUT_DECLARED_ERRORS = {
    "activity.collect",
    "activity.expire_clients",
    "ai.test",
    "patching.onboard_finish",
    "patching.onboard_report",
    "updates.check",
}


def _json_safe_type(tp: Any) -> bool:
    if tp is Any or tp is object or tp in SCALARS:
        return True
    if isinstance(tp, type) and dataclasses.is_dataclass(tp):
        return _fields_are_safe(tp)
    origin = typing.get_origin(tp)
    args = [a for a in typing.get_args(tp) if a is not Ellipsis]
    if origin is typing.Literal:
        return True
    if origin is typing.Union or origin is types.UnionType:
        return all(_json_safe_type(a) for a in args)
    if origin in (list, tuple, dict, set, frozenset):
        return origin in (list, tuple, dict) and all(_json_safe_type(a) for a in args)
    return False


def _fields_are_safe(cls: type[Any]) -> bool:
    hints = typing.get_type_hints(cls)
    return all(_json_safe_type(hints[f.name]) for f in dataclasses.fields(cls))


def _unhinted(cls: type[Any]) -> list[str]:
    hints = typing.get_type_hints(cls)
    return [f.name for f in dataclasses.fields(cls) if f.name not in hints]


def test_every_operation_declares_a_complete_contract():
    problems: list[str] = []
    for spec in list_ops():
        area, _, name = spec.id.partition(".")
        if not (SNAKE.match(area) and SNAKE.match(name)) or spec.area != area:
            problems.append("%s: id/area not '<area>.<name>' snake_case" % spec.id)
        if spec.mode not in ("read", "write"):
            problems.append("%s: mode %r" % (spec.id, spec.mode))
        summary = spec.summary.strip()
        if not summary or "\n" in summary or re.search(r"[.!?]\s+\S", summary):
            problems.append("%s: summary must be one non-empty sentence" % spec.id)
        for label, cls in (("input", spec.input_type), ("output", spec.output_type)):
            params = getattr(cls, "__dataclass_params__", None)
            if params is None or not params.frozen:
                problems.append("%s: %s type %s is not a frozen dataclass" % (spec.id, label, cls))
            else:
                missing = _unhinted(cls)
                if missing:
                    problems.append("%s: %s fields without type hints: %s" % (spec.id, label, missing))
        if len(set(spec.errors)) != len(spec.errors) or not all(SNAKE.match(e) for e in spec.errors):
            problems.append("%s: error codes must be unique snake_case: %r" % (spec.id, spec.errors))
        if spec.mode == "write" and not spec.errors and spec.id not in WRITES_WITHOUT_DECLARED_ERRORS:
            problems.append("%s: write operation declares no errors" % spec.id)
    assert not problems, "\n".join(problems)
