"""Advice before updating a server (Flask-free): what waiting updates change and could break there.

One subject for core/explain.py. The release notes are read when asked for: a package's changelog by apt on
that server, an image's from the releases of the GitHub project its label names. Nothing is installed."""

import json
import logging
import re
import urllib.request
from typing import Any

from opsdesk.container import Container
from opsdesk.core.explain import Subject, subject
from opsdesk.core.patching import stack_view
from opsdesk.errors import HelperError

log = logging.getLogger(__name__)

GITHUB = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100}?)(?:\.git)?/?$")
MOST_PROJECTS = 6
TASK = (
    "The admin is about to install these updates on this server and asks what could break. Start with one "
    "of: **Safe to install**, **Install with care** or **Wait**, and the reason in one sentence. Then only "
    "what matters on this server: breaking changes, settings that change, services and containers that "
    "restart, whether a restart of the server is needed. Compare with what runs there; do not list harmless "
    "updates. Security fixes that something reachable needs are a reason to hurry: say so. Where the notes "
    "were not readable, say that you do not know instead of guessing. End with what to check afterwards, in "
    "one line."
)


@subject("update")
def _update(c: Container, ref: str) -> Subject | None:
    host = c.patching.store.get_host(ref)
    snap = c.patching.latest(ref) if host else None
    if not host or not snap:
        return None
    payload = snap.get("payload") or {}
    pkgs = (payload.get("pending") or {}).get("packages") or []
    images = [
        str(i.get("name") or "")
        for st in payload.get("stacks") or []
        for i in stack_view(st).get("images") or []
        if i.get("update_available")
    ]
    if not pkgs and not images:
        return None
    system = payload.get("host") or {}
    facts = {
        "server": host["name"],
        "system": system.get("os") or system.get("pretty_name") or "",
        "packages": [
            "%s %s -> %s%s"
            % (p["name"], p.get("current"), p.get("new"), " (security)" if p.get("security") else "")
            for p in pkgs[:60]
        ],
        "more_packages": max(0, len(pkgs) - 60),
        "images_with_a_newer_version": images,
        "restart_needed_already": bool((payload.get("reboot") or {}).get("required")),
    }  # fmt: skip

    def more(box: Container) -> dict[str, Any]:
        return _notes(box, host, pkgs, images)

    return Subject("What could these updates break on %s?" % host["name"], facts, TASK, "updates", more)


def _notes(c: Container, host: dict[str, Any], pkgs: list[Any], images: list[str]) -> dict[str, Any]:
    """The release notes and what runs there. Whatever could not be read is said, so it is never guessed."""
    ranked = sorted(pkgs, key=lambda p: (not p.get("risks"), not p.get("security")))
    asked = {"packages": [{"name": p["name"], "current": p.get("current") or ""} for p in ranked[:40]],
             "images": images}  # fmt: skip
    out: dict[str, Any] = {}
    try:
        got = c.healing.ask(host, "update-notes", asked, 120)
        out["changelogs"] = got.get("packages") or []
        out["changelogs_not_read"] = int(got.get("unread") or 0)
        out["image_releases"] = [
            _with_releases(i, n < MOST_PROJECTS) for n, i in enumerate(got.get("images") or [])
        ]
    except (HelperError, ValueError, OSError) as e:
        log.warning("no release notes from %s: %s", host["name"], str(e)[:200])
        out["changelogs"] = "could not be read"
    try:
        rows = c.healing.ask(host, "containers", {}, 45).get("containers") or []
        out["containers_running"] = ["%s (%s)" % (r["name"], r.get("image") or "") for r in rows[:60]]
    except HelperError, ValueError, OSError:
        out["containers_running"] = "could not be read"
    return out


def _with_releases(image: dict[str, Any], look: bool) -> dict[str, Any]:
    m = GITHUB.match(str(image.get("source") or ""))
    if not m or not look:
        return {**image, "releases": "not known"}
    try:
        return {**image, "releases": github_releases(m.group(1), m.group(2), str(image.get("version") or ""))}
    except (OSError, ValueError) as e:
        log.info("no releases of %s/%s: %s", m.group(1), m.group(2), str(e)[:120])
        return {**image, "releases": "could not be read"}


def github_releases(owner: str, repo: str, version: str) -> list[dict[str, str]]:
    """The project's releases after `version` (the newest three when that is not among them)."""
    req = urllib.request.Request(  # noqa: S310 - fixed https host
        "https://api.github.com/repos/%s/%s/releases?per_page=8" % (owner, repo),
        headers={"Accept": "application/vnd.github+json", "User-Agent": "opsdesk-vpn"},
    )
    with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310 - fixed https host
        rows = json.loads(r.read(2_000_000))
    out = []
    for row in rows if isinstance(rows, list) else []:
        tag = str(row.get("tag_name") or "")
        if version and tag.lstrip("v") == version.lstrip("v"):
            break
        if not row.get("prerelease"):
            out.append({"version": tag, "notes": str(row.get("body") or "")[:1500]})
    return out[:3]
