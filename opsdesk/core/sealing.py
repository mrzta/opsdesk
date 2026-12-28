"""Encrypt credentials that are still saved in plain text (from before 3.1.63, or restored).

A step of the minute collector rather than of an upgrade: by then the new version has passed its
health check, so an update that rolls itself back does not leave credentials the old version cannot
read. Once everything is sealed a run only reads a few small files."""

import json
import logging
from collections.abc import Callable

from opsdesk import secretbox
from opsdesk.container import Container

log = logging.getLogger(__name__)
_helper_done: set[str] = set()  # state directories whose helper-side files were sealed by this process


def _plain(path: str, get: Callable[[dict], list]) -> bool:
    try:
        with open(path) as f:
            data = json.load(f)
        return any(v and not secretbox.is_sealed(v) for v in get(data))
    except OSError, ValueError, AttributeError:
        return False


def _updates(c: Container) -> bool:
    if not _plain(c.config.update_settings_file, lambda d: [d.get("token")]):
        return False
    c.updates.save_settings(c.updates.load_settings())
    return True


def _helper(c: Container) -> bool:
    if c.config.state in _helper_done:
        return False
    sealed = c.helper_client.json("secrets-seal")["sealed"]
    _helper_done.add(c.config.state)
    return bool(sealed)


def seal_all(c: Container) -> list[str]:
    """Seal what is still plain; the names of what changed. One failure does not stop the rest."""
    steps: tuple[tuple[str, Callable[[], bool]], ...] = (
        ("update source token", lambda: _updates(c)),
        ("two-factor secret", c.accounts.seal),
        ("Cloudflare token", lambda: _helper(c)),
    )
    changed = []
    for name, step in steps:
        try:
            if step():
                changed.append(name)
        except Exception as e:  # noqa: BLE001 - never break the minute collector
            log.warning("could not encrypt the saved %s: %s: %s", name, type(e).__name__, e)
    if changed:
        log.info("encrypted saved credentials: %s", ", ".join(changed))
    return changed
