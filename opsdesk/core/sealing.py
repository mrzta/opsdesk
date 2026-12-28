"""Encrypt credentials that are still saved in plain text (from before 3.1.63, or restored).

A step of the minute collector rather than of an upgrade: by then the new version has passed its
health check, so an update that rolls itself back does not leave credentials the old version cannot
read. Once everything is sealed a run only reads a few small files."""

import json
import logging
import os
from collections.abc import Callable

from opsdesk import alerts as alertmod
from opsdesk import remote_hosts, secretbox
from opsdesk.container import Container
from opsdesk.core import backups, container_registry

log = logging.getLogger(__name__)
_helper_done: set[str] = set()  # state directories whose helper-side files were sealed by this process


def _plain(path: str, get: Callable[[dict], list]) -> bool:
    try:
        with open(path) as f:
            data = json.load(f)
        return any(v and not secretbox.is_sealed(v) for v in get(data))
    except OSError, ValueError, AttributeError:
        return False


def _alerts(c: Container) -> bool:
    path = c.config.alerts_file
    fields = alertmod.SECRET_FIELDS
    if not _plain(path, lambda d: [(d.get(s) or {}).get(f) for s, f in fields]):
        return False
    with alertmod.locked(path):
        if not _plain(path, lambda d: [(d.get(s) or {}).get(f) for s, f in fields]):
            return False
        alertmod._save_settings_unlocked(path, alertmod.load_settings(path))
    return True


def _s3(c: Container) -> bool:
    if not _plain(backups._s3_path(c), lambda d: [x.get("secret_key") for x in d.values()]):
        return False
    backups.save_s3_connections(c, backups.load_s3_connections(c))
    return True


def _registry(c: Container) -> bool:
    if not _plain(container_registry._path(c), lambda d: [x.get("token") for x in d.values()]):
        return False
    container_registry.save_connections(c, container_registry.load_connections(c))
    return True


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
        ("alert destinations", lambda: _alerts(c)),
        ("S3 connections", lambda: _s3(c)),
        ("registry connections", lambda: _registry(c)),
        ("update source token", lambda: _updates(c)),
        ("two-factor secret", c.accounts.seal),
        ("managed servers' SSH key", lambda: remote_hosts.seal_key(os.path.abspath(c.config.state))),
        ("AI and Cloudflare tokens", lambda: _helper(c)),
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
