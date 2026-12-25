"""Turn operation results into JSON-safe plain data (Flask-free)."""

from dataclasses import fields, is_dataclass
from typing import Any


def serialize(value: Any) -> Any:
    """Convert a result (dataclass tree) into dicts, lists and scalars that json.dumps accepts."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if is_dataclass(value) and not isinstance(value, type):
        return {f.name: serialize(getattr(value, f.name)) for f in fields(value)}
    if isinstance(value, (list, tuple)):
        return [serialize(v) for v in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, (str, int)):
                raise TypeError("dict key is not JSON-safe: %r" % (k,))
            out[str(k)] = serialize(v)
        return out
    raise TypeError("value of type %s is not JSON-serialisable" % type(value).__name__)
