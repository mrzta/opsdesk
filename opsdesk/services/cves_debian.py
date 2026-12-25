"""Stream the Debian security-tracker JSON and keep only our packages and releases."""

import json
import re
from typing import Any

from opsdesk.services.cves_http import FeedError
from opsdesk.services.cves_jsonstream import JsonStream, JsonStreamError
from opsdesk.services.cves_versions import clean_line, clean_name, clean_text

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def parse_debian_json(path, packages, releases):
    """Parse the 103 MB Debian tracker JSON from disk in pieces.

    Returns {source package: {CVE: {description, releases: {release: {status,
    fixed, urgency}}}}; only the requested packages and releases are kept.
    """
    wanted_pkgs = {clean_name(p) for p in packages or ()} - {""}
    wanted_rels = {clean_name(r) for r in releases or ()} - {""}
    out: dict[str, dict[str, dict[str, Any]]] = {}
    if not wanted_pkgs or not wanted_rels:
        return out
    try:
        with open(path, "rb") as f:
            stream = JsonStream(f)
            for pkg in stream.keys():  # noqa: SIM118 - streaming generator, not dict.keys
                if clean_name(pkg) not in wanted_pkgs:
                    stream.scan_value(False)
                    continue
                entries: dict[str, dict[str, Any]] = {}
                for cve in stream.keys():  # noqa: SIM118 - streaming generator, not dict.keys
                    cve_id = clean_text(cve, 32).upper()
                    if not CVE_RE.match(cve_id):
                        stream.scan_value(False)
                        continue
                    try:
                        raw = stream.scan_value(True)
                        obj = json.loads(raw.decode("utf-8", "replace"))
                    except (ValueError, UnicodeError) as e:
                        raise JsonStreamError("bad CVE entry in %s: %s" % (pkg, e)) from e
                    rels: dict[str, dict[str, str]] = {}
                    for rel, info in (obj.get("releases") or {}).items() if isinstance(obj, dict) else ():
                        rel_name = clean_name(rel)
                        if rel_name not in wanted_rels or not isinstance(info, dict):
                            continue
                        status = clean_text(info.get("status"), 30).lower()
                        urgency = clean_text(info.get("urgency"), 40).lower()
                        fixed = clean_line(info.get("fixed_version"), 120)
                        nodsa = bool(info.get("nodsa"))
                        rel = {"status": status, "fixed": fixed, "urgency": urgency}
                        if nodsa:
                            rel["nodsa"] = True
                            rel["nodsa_text"] = clean_text(info.get("nodsa"), 160)
                            rel["nodsa_reason"] = clean_text(info.get("nodsa_reason"), 80)
                        rels[rel_name] = rel
                    if rels:
                        entries[cve_id] = {
                            "description": clean_text(obj.get("description"), 240)
                            if isinstance(obj, dict)
                            else "",
                            "releases": rels,
                        }
                if entries:
                    out[clean_name(pkg)] = entries
    except (OSError, JsonStreamError, ValueError) as e:
        raise FeedError("Debian list is not readable: %s" % str(e)[:160]) from e
    return out
