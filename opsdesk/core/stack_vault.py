"""Which vault entry a stack's setting came from (Flask-free).

Only ids are kept: the vault's, the entry's and which field. Never a title or a value. The server cannot
open a vault, so these ids are of use only to the browser that unlocks it again."""

import json
import logging
import re
import threading
from typing import Any

from opsdesk.alerts import save_json
from opsdesk.container import Container
from opsdesk.core.errors import CoreError
from opsdesk.core.vault import VAULT_ID_RE

log = logging.getLogger(__name__)

ENTRY_ID = re.compile(r"[A-Za-z0-9+/]{1,64}={0,2}")
FIELD = re.compile(r"username|password|url|custom:[^\x00-\x1f\x7f]{1,100}")
_lock = threading.Lock()


def checked(refs: dict[str, Any], env_set: dict[str, str]) -> dict[str, dict[str, str]]:
    """The references sent with a change: each for a setting that is being set, and ids only."""
    out = {}
    for name, ref in refs.items():
        ids = ref if isinstance(ref, dict) else {}
        vault, entry, what = ids.get("vault"), ids.get("entry"), ids.get("field")
        if not (
            name in env_set
            and isinstance(vault, str)
            and VAULT_ID_RE.fullmatch(vault)
            and isinstance(entry, str)
            and ENTRY_ID.fullmatch(entry)
            and isinstance(what, str)
            and FIELD.fullmatch(what)
        ):
            raise CoreError("invalid_input", "A vault reference was not understood.", status=400)
        out[name] = {"vault": vault, "entry": entry, "field": what}
    return out


def _path(container: Container) -> str:
    return container.config.path("stack-vault.json")


def _load(container: Container) -> dict[str, Any]:
    try:
        with open(_path(container), encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict):
        raise ValueError("stack-vault.json is not an object")
    return data


def read(container: Container, host_id: str, name: str) -> dict[str, dict[str, str]]:
    try:
        return dict(_load(container).get("%s/%s" % (host_id, name)) or {})
    except (OSError, ValueError) as e:
        log.warning("vault references could not be read: %s", type(e).__name__)
        return {}


def update(
    container: Container,
    host_id: str,
    name: str,
    refs: dict[str, dict[str, str]],
    *,
    forget: list[str] | None = None,
) -> str:
    """Drop the links of the names in `forget` (None: every link of the stack), then add `refs`.
    Returns "" or, when it could not be saved, what to tell the person."""
    key = "%s/%s" % (host_id, name)
    try:
        with _lock:
            data = _load(container)
            old = {} if forget is None else dict(data.get(key) or {})
            new = {k: v for k, v in old.items() if k not in (forget or [])} | refs
            if new != (data.get(key) or {}):
                if new:
                    data[key] = new
                else:
                    del data[key]
                save_json(_path(container), data)
    except (OSError, ValueError) as e:
        log.warning("vault references could not be saved: %s", type(e).__name__)
        return "OpsDesk could not remember which settings came from the vault."
    return ""
