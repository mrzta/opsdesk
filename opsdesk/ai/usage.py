"""How much AI is used, per month and per part of the app, with an optional monthly limit.

Kept in <state>/ai-use.json (0600). The web app and the minute collector both write it, so a change
holds a file lock. Every request of every part goes through `MeteredProvider`: nothing is uncounted."""

import contextlib
import json
import logging
import time

from opsdesk.ai.providers import ProviderError
from opsdesk.ai.store import _atomic_json, locked

log = logging.getLogger(__name__)

KEEP_MONTHS = 6
# Every part of the app that can use AI: key -> (name, what is sent). Order is the order on the page.
AREAS = {
    "ask": ("Ask OpsDesk", "Your question, and what it looks up: server state, settings, log lines."),
    "explain": (
        "Explain",
        "The alert, failed update, log or error you ask about, and what it looks up for it.",
    ),
    "updates": (
        "Advice before updating",
        "The waiting packages and images with their release notes, and what runs on that server.",
    ),
    "security": (
        "Security pages",
        "The check, way into a server or address you ask about, with the ports, firewall, recent activity "
        "and CrowdSec facts around it. Public addresses are hidden.",
    ),
    "causes": (
        "Likely cause in phone alerts",
        "Each new problem, and what it looks up for it. At most 12 a day, with the model for quick jobs.",
    ),
    "nightly": (
        "Morning summary",
        "What happened since the last summary, from the servers' state and activity.",
    ),
}


class UsageStore:
    def __init__(self, path, clock=time.time):
        self.path, self.clock = path, clock

    def read(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            data = {}
        except (OSError, ValueError) as e:
            log.warning("the AI use file could not be read: %s", e)
            data = {}
        data = data if isinstance(data, dict) else {}
        return {
            "limit": int(data.get("limit") or 0),
            "off": [a for a in data.get("off") or [] if a in AREAS],
            "months": data.get("months") if isinstance(data.get("months"), dict) else {},
        }

    @contextlib.contextmanager
    def _changing(self):
        with locked(self.path):
            data = self.read()
            yield data
            _atomic_json(self.path, data)

    def month(self):
        return time.strftime("%Y-%m", time.localtime(self.clock()))

    def add(self, area, usage):
        with self._changing() as data:
            row = (
                data["months"].setdefault(self.month(), {}).setdefault(area, {"in": 0, "out": 0, "calls": 0})
            )
            # Tokens read from the provider's cache count too: they are part of what was sent.
            row["in"] += sum(int(v or 0) for k, v in usage.items() if k.endswith("input_tokens"))
            row["out"] += int(usage.get("output_tokens") or 0)
            row["calls"] += 1
            for old in sorted(data["months"])[:-KEEP_MONTHS]:
                del data["months"][old]

    def save(self, limit, off):
        with self._changing() as data:
            data.update(limit=limit, off=[a for a in AREAS if a in off])

    def used(self, data=None):
        rows = (data or self.read())["months"].get(self.month()) or {}
        return sum(r["in"] + r["out"] for r in rows.values())

    def refusal(self, area):
        """Why this part may not use AI now, or ""."""
        data = self.read()
        if area in data["off"]:
            return "AI is switched off for %s. Turn it on in Settings, AI assistant." % AREAS[area][0]
        if data["limit"] and self.used(data) >= data["limit"]:
            return "This month's AI limit is used up. Raise it in Settings, AI assistant."
        return ""


class MeteredProvider:
    """A provider that counts what it uses and stops at the monthly limit, also halfway through a job."""

    def __init__(self, inner, store, area):
        self._inner, self._store, self._area = inner, store, area

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def _counted(self, result):
        try:
            self._store.add(self._area, result.get("usage") or {})
        except OSError as e:
            log.warning("AI use not counted: %s", e)
        return result

    def chat(self, model, system, messages, tools):
        why_not = self._store.refusal(self._area)
        if why_not:
            raise ProviderError(why_not)
        return self._counted(self._inner.chat(model, system, messages, tools))
