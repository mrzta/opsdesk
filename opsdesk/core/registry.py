"""Operation registry, introspection, and execution wrapper (Flask-free)."""

import logging
import types
import typing
from collections.abc import Callable
from dataclasses import MISSING, dataclass, fields
from typing import Any, Literal

from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.errors import HelperError, plain_reason
from opsdesk.logging_setup import warn_once

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class OperationSpec:
    id: str
    area: str
    mode: Literal["read", "write"]
    summary: str
    input_type: type[Any]
    output_type: type[Any]
    errors: tuple[str, ...]
    handler: Callable[[OpContext, Any], Any]


REGISTRY: dict[str, OperationSpec] = {}


def operation[F: Callable[[OpContext, Any], Any]](
    op_id: str,
    *,
    mode: Literal["read", "write"],
    summary: str,
    input_type: type[Any],
    output_type: type[Any],
    errors: tuple[str, ...] = (),
) -> Callable[[F], F]:
    """Register an operation handler under a unique dotted `op_id`."""
    if op_id in REGISTRY:
        raise ValueError("duplicate operation id: %s" % op_id)
    area = op_id.split(".", 1)[0]

    def register(fn: F) -> F:
        if op_id in REGISTRY:
            raise ValueError("duplicate operation id: %s" % op_id)
        REGISTRY[op_id] = OperationSpec(
            id=op_id,
            area=area,
            mode=mode,
            summary=summary,
            input_type=input_type,
            output_type=output_type,
            errors=tuple(errors),
            handler=fn,
        )
        return fn

    return register


def get(op_id: str) -> OperationSpec:
    return REGISTRY[op_id]


def list_ops() -> list[OperationSpec]:
    return [REGISTRY[k] for k in sorted(REGISTRY)]


def _format_type(tp: Any) -> str:
    if isinstance(tp, str):
        return tp
    if tp is Ellipsis:
        return "..."
    if tp is None or tp is type(None):
        return "None"
    origin = typing.get_origin(tp)
    args = typing.get_args(tp)
    if origin is types.UnionType or origin is typing.Union:
        return " | ".join(_format_type(a) for a in args)
    if origin is Literal:
        return "Literal[%s]" % ", ".join(repr(a) for a in args)
    if origin is not None:
        name = getattr(origin, "__name__", str(origin))
        if args:
            return "%s[%s]" % (name, ", ".join(_format_type(a) for a in args))
        return str(name)
    if isinstance(tp, type):
        return tp.__name__
    return str(getattr(tp, "__name__", tp))


def _json_default(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (list, tuple)):
        return [_json_default(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _json_default(v) for k, v in value.items()}
    return str(value)


def _type_hints_for(cls: type[Any]) -> dict[str, Any]:
    try:
        return typing.get_type_hints(cls)
    except Exception as e:  # noqa: BLE001 - fall back to raw field.type when unresolvable
        warn_once(
            log,
            ("type-hints", cls),
            "type hints of %s unresolvable: %s: %s",
            cls.__name__,
            type(e).__name__,
            e,
        )
        return {}


def describe(spec: OperationSpec) -> dict[str, Any]:
    """Return a plain JSON-serializable description of one registered operation."""
    in_hints = _type_hints_for(spec.input_type)
    out_hints = _type_hints_for(spec.output_type)
    inputs: list[dict[str, Any]] = []
    for f in fields(spec.input_type):
        tp = in_hints.get(f.name, f.type)
        if f.default is not MISSING:
            required = False
            default = _json_default(f.default)
        elif f.default_factory is not MISSING:
            required = False
            default = _json_default(f.default_factory())
        else:
            required = True
            default = None
        item = {
            "name": f.name,
            "type": _format_type(tp),
            "required": required,
            "default": default,
        }
        if f.metadata.get("secret"):
            item["secret"] = True
        inputs.append(item)
    outputs = [
        {"name": f.name, "type": _format_type(out_hints.get(f.name, f.type))}
        for f in fields(spec.output_type)
    ]
    return {
        "id": spec.id,
        "area": spec.area,
        "mode": spec.mode,
        "summary": spec.summary,
        "inputs": inputs,
        "outputs": outputs,
        "errors": list(spec.errors),
    }


def describe_all() -> list[dict[str, Any]]:
    return [describe(spec) for spec in list_ops()]


def execute(op_id: str, ctx: OpContext, inp: Any) -> Any:
    """Invoke a registered operation, logging domain errors and translating HelperError."""
    spec = get(op_id)
    try:
        return spec.handler(ctx, inp)
    except CoreError as e:
        log.warning("op=%s code=%s status=%d: %s", op_id, e.code, e.status, e.message)
        raise
    except HelperError as e:
        log.warning("op=%s code=helper_failed status=502: %s", op_id, e)
        raise CoreError("helper_failed", plain_reason(e) or str(e), status=502) from e
