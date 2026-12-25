"""Parse an Ubuntu OVAL file (bz2) into source package -> CVE entries.

Two Canonical OVAL files are understood:
- the CVE OVAL (`com.ubuntu.<codename>.cve.oval.xml.bz2`): one vulnerability
  definition per CVE, also listing packages still needing a fix (needed,
  deferred or ignored) as well as the fixed ones;
- the USN OVAL (`com.ubuntu.<codename>.usn.oval.xml.bz2`): patch definitions
  that only know CVEs with a fix (the fallback).

Criteria carry the source package, release and status/version in their
comment. We refuse DTD/entity declarations (no XML entities from the network),
cap the decompressed stream and stream the definitions with iterparse so the
whole XML tree is never in memory. Only <definitions> is read.
"""

import bz2
import re
import xml.etree.ElementTree as ET
from typing import Any

from opsdesk.services.cves_http import FeedError
from opsdesk.services.cves_versions import (
    clean_line,
    clean_name,
    clean_text,
    debian_compare,
    valid_version,
)

NS = "{http://oval.mitre.org/XMLSchema/oval-definitions-5}"
# "openssl source package in noble, is affected and has been fixed (note: '3.0-1')."
# Newer generator comments have no comma and also use "was vulnerable but has been fixed".
PKG_RE = re.compile(
    r"^'?(?P<src>[A-Za-z0-9][A-Za-z0-9+._-]*)'?\s+(?:source package|kernel) in "
    r"(?P<rel>[^\s,:]+)[:,]?\s+(?P<rest>.+)$"
)
NOTE_RE = re.compile(r"\(note: '([^']+)'\)")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "moderate": 3, "low": 2, "negligible": 1}
STATUS_RANK = {"needed": 3, "deferred": 2, "ignored": 1}
MAX_DECOMPRESSED = 512 * 1024 * 1024


class _CheckedStream:
    """BZip2 stream that refuses XML entities and caps decompressed bytes."""

    def __init__(self, f, max_bytes=MAX_DECOMPRESSED):
        self.f = f
        self.max_bytes = max_bytes
        self.total = 0
        self.checked = False
        self.pending = b""
        self.tail = b""

    def read(self, n=-1):
        if self.pending:
            size = len(self.pending) if n is None or n < 0 else max(0, n)
            out = self.pending[:size]
            self.pending = self.pending[size:]
            return out
        if n is None or n < 0 or n > 65536:
            n = 65536
        chunk = self.f.read(n)
        if not chunk:
            return b""
        low = (self.tail + chunk[:32]).lower()
        if b"<!doctype" in low or b"<!entity" in low:
            raise FeedError("XML entities are not allowed")
        self.tail = chunk[-32:]
        self.checked = True
        self.total += len(chunk)
        if self.total > self.max_bytes:
            raise FeedError("Ubuntu list expands past the size limit")
        return chunk


def _text(elem):
    return clean_text("".join(elem.itertext()) if elem is not None else "", 240)


def _severity_of(meta):
    """{cve: priority} plus the advisory's own severity as fallback."""
    adv = meta.find(NS + "advisory")
    fallback = ""
    per_cve = {}
    if adv is not None:
        sev = adv.find(NS + "severity")
        fallback = clean_text(sev.text if sev is not None else "", 30).lower()
        for c in adv.findall(NS + "cve"):
            cid = clean_text(c.text, 32).upper()
            pri = clean_text(c.get("priority"), 30).lower()
            if CVE_RE.match(cid) and pri:
                per_cve[cid] = pri
    return per_cve, fallback


def _add_fixed(out, source, cve, fixed, desc, severity):
    if not source or not cve or not valid_version(fixed):
        return
    entry = out.setdefault(source, {}).get(cve)
    sev_rank = SEVERITY_RANK.get(severity, 0)
    if entry is None or not entry.get("fixed"):
        out[source][cve] = {
            "fixed": fixed,
            "description": desc,
            "severity": severity,
        }
        return
    if debian_compare(fixed, entry["fixed"]) > 0:
        entry["fixed"] = fixed
        if desc:
            entry["description"] = desc
    elif desc and not entry.get("description"):
        entry["description"] = desc
    if sev_rank > SEVERITY_RANK.get(entry.get("severity", ""), 0):
        entry["severity"] = severity


def _add_unfixed(out, source, cve, status, desc, severity):
    if not source or not cve:
        return
    entries = out.setdefault(source, {})
    entry = entries.get(cve)
    if entry is not None and entry.get("fixed"):
        return  # a fixed version is always the better answer
    sev_rank = SEVERITY_RANK.get(severity, 0)
    if entry is None:
        entries[cve] = {
            "fixed": "",
            "description": desc,
            "severity": severity,
            "status": status,
        }
        return
    if STATUS_RANK.get(status, 0) > STATUS_RANK.get(entry.get("status", ""), 0):
        entry["status"] = status
    if desc and not entry.get("description"):
        entry["description"] = desc
    if sev_rank > SEVERITY_RANK.get(entry.get("severity", ""), 0):
        entry["severity"] = severity


def _parse_package_comment(comment):
    """(source, release, fixed version, status) from one criteria comment, or None."""
    text = str(comment or "").strip()
    # Some package generators prefix the CVE id: "(CVE-2026-1) foo source package in ..."
    text = re.sub(r"^\(CVE-\d{4}-\d{4,}\)\s+", "", text)
    m = PKG_RE.match(text)
    if not m:
        return None
    src = clean_name(m.group("src"))
    rel = clean_line(m.group("rel"), 80).lower()
    rest = m.group("rest")
    low = rest.lower()
    note = NOTE_RE.search(rest)
    fixed = note.group(1).strip() if note else ""
    if "has been fixed" in low or "update containing the fix" in low:
        if valid_version(fixed):
            return src, rel, fixed, ""
        return None  # fixed but no usable version (or never had a release version)
    if "not affected" in low or "does not exist" in low:
        return None
    status = ""
    if "ignore this issue" in low:
        status = "ignored"
    elif "defer addressing" in low:
        status = "deferred"
    elif "need fixing" in low or "needs fixing" in low or "pending evaluation" in low:
        status = "needed"
    if not status:
        return None
    return src, rel, "", status


def parse_ubuntu_oval(path, codename="", packages=None):
    """Parse a bz2 Ubuntu CVE or USN OVAL file.

    Returns {source package: {cve: {fixed, description, severity} or, when no
    fix exists, {fixed: "", description, severity, status: needed|deferred|ignored}}}.
    """
    out: dict[str, dict[str, dict[str, Any]]] = {}
    wanted_pkgs = {clean_name(p) for p in packages or ()} - {""} if packages is not None else None
    try:
        with bz2.open(path, "rb") as raw:
            stream = _CheckedStream(raw)
            # DOCTYPE/entity declarations are refused by _CheckedStream and the stream is capped.
            context = ET.iterparse(stream, events=("end",))  # noqa: S314
            for _event, elem in context:
                tag = elem.tag.rsplit("}", 1)[-1]
                if tag == "definition" and elem.get("class") in ("patch", "vulnerability"):
                    meta = elem.find(NS + "metadata")
                    criteria = elem.find(NS + "criteria")
                    if meta is not None and criteria is not None:
                        de = meta.find(NS + "description")
                        rawdesc = "".join(de.itertext()) if de is not None else ""
                        desc = clean_text(rawdesc.split("Update Instructions:")[0], 240)
                        if not desc:
                            desc = _text(meta.find(NS + "title"))
                        cves = []
                        for ref in meta.findall(NS + "reference"):
                            if ref.get("source") == "CVE":
                                cid = clean_text(ref.get("ref_id"), 32).upper()
                                if CVE_RE.match(cid) and cid not in cves:
                                    cves.append(cid)
                        prio, fallback = _severity_of(meta)
                        for c in meta.findall(NS + "advisory/" + NS + "cve"):
                            cid = clean_text(c.text, 32).upper()
                            if CVE_RE.match(cid) and cid not in cves:
                                cves.append(cid)
                        parsed = []
                        for crit in criteria.iter(NS + "criterion"):
                            got = _parse_package_comment(crit.get("comment"))
                            if got:
                                parsed.append(got)
                        for src, rel, fixed, status in parsed:
                            if codename and rel and rel != codename:
                                continue
                            if wanted_pkgs is not None and src not in wanted_pkgs:
                                continue
                            for cid in cves:
                                sev = prio.get(cid) or fallback
                                if fixed:
                                    _add_fixed(out, src, cid, fixed, desc, sev)
                                elif status:
                                    _add_unfixed(out, src, cid, status, desc, sev)
                    elem.clear()
                elif tag == "definitions":
                    elem.clear()
                    break
    except FeedError:
        raise
    except (OSError, EOFError, ET.ParseError, ValueError, SyntaxError) as e:
        raise FeedError("Ubuntu list is not readable: %s" % str(e)[:160]) from e
    return out


# The CVE OVAL parser shares the implementation; the name spells out the source file.
parse_ubuntu_cve = parse_ubuntu_oval
