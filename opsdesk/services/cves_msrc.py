"""Parse a Microsoft MSRC CVRF v3 monthly document (JSON) for Windows builds we manage.

The monthly document is ~25 MB. It is read in two streaming passes: first the
ProductTree to find the product IDs whose CPE build matches an installed
Windows build (10.0.26100 -> 24H2, ...), then the Vulnerability array one item
at a time, keeping only CVEs for those products with their KB/fixed build.
"""

import json
import re
from typing import Any

from opsdesk.services.cves_http import FeedError
from opsdesk.services.cves_jsonstream import JsonStream, JsonStreamError
from opsdesk.services.cves_versions import clean_text

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
BUILD_RE = re.compile(r"(\d+\.\d+\.\d+(?:\.\d+)?)")
CPE_RE = re.compile(r"^cpe:2\.3:o:microsoft:windows[^:]*:([^:]+):")
SEVERITY_RANK = {"critical": 5, "high": 4, "important": 4, "medium": 3, "moderate": 3, "low": 2}


def normalize_build(text):
    """'Windows 11 Pro 10.0.26100' -> '10.0.26100'; '' when none."""
    m = BUILD_RE.search(str(text or ""))
    if not m:
        return ""
    return m.group(1)


def _walk_products(obj, out):
    if isinstance(obj, dict):
        if isinstance(obj.get("ProductID"), str) and ("CPE" in obj or "Value" in obj):
            out[obj["ProductID"]] = obj
        for v in obj.values():
            _walk_products(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _walk_products(v, out)


def _severity_from_cvss(score):
    try:
        s = float(score)
    except TypeError, ValueError:
        return ""
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    return "low"


def _read_product_tree(path):
    try:
        with open(path, "rb") as f:
            stream = JsonStream(f)
            for key in stream.keys():  # noqa: SIM118 - streaming generator, not dict.keys  # noqa: SIM118 - streaming generator, not dict.keys
                if key == "ProductTree":
                    return stream.read_value()
                stream.scan_value(False)
    except (OSError, JsonStreamError, ValueError) as e:
        raise FeedError("MSRC list is not readable: %s" % str(e)[:160]) from e
    return None


def _kb_of(rem):
    desc = rem.get("Description")
    val = desc.get("Value") if isinstance(desc, dict) else ""
    text = str(val or "")
    m = re.search(r"\b(\d{5,8})\b", text)
    if not m:
        m = re.search(r"(?:KB|\?q=|/help/)(\d{5,8})", str(rem.get("URL") or ""))
    return ("KB" + m.group(1)) if m else ""


def _severity_of(vuln, product_ids):
    best, label = "", ""
    threats = vuln.get("Threats") if isinstance(vuln, dict) else None
    for t in threats if isinstance(threats, list) else []:
        if not isinstance(t, dict) or t.get("Type") != 3:
            continue
        pids = t.get("ProductID") or []
        if isinstance(pids, list) and product_ids and not (set(pids) & set(product_ids)):
            continue
        desc = t.get("Description")
        word = clean_text(desc.get("Value") if isinstance(desc, dict) else "", 30)
        key = word.lower()
        if key in SEVERITY_RANK and SEVERITY_RANK[key] > SEVERITY_RANK.get(best, 0):
            best, label = key, word
    if not best:
        for score in vuln.get("CVSSScoreSets") or [] if isinstance(vuln, dict) else []:
            if not isinstance(score, dict):
                continue
            pids = score.get("ProductID") or []
            if isinstance(pids, list) and product_ids and not (set(pids) & set(product_ids)):
                continue
            key = _severity_from_cvss(score.get("BaseScore"))
            if SEVERITY_RANK.get(key, 0) > SEVERITY_RANK.get(best, 0):
                best = key
                label = key.capitalize()
    if not best:
        best, label = "unknown", "Unknown"
    return best, label


def _summary_of(vuln):
    notes = vuln.get("Notes") if isinstance(vuln, dict) else None
    desc = ""
    for n in notes if isinstance(notes, list) else []:
        if isinstance(n, dict) and str(n.get("Title") or "").lower() == "description":
            desc = clean_text(n.get("Value"), 240)
            if desc:
                break
    if not desc:
        title = vuln.get("Title") if isinstance(vuln, dict) else None
        desc = clean_text(title.get("Value") if isinstance(title, dict) else "", 240)
    return desc


def parse_msrc_document(path, builds):
    """-> {build: {cve: {summary, severity, severity_label, fixes: [{kb, fixed, ...}]}}}"""
    wanted = {normalize_build(b) for b in builds or ()} - {""}
    if not wanted:
        return {}
    tree = _read_product_tree(path)
    if not isinstance(tree, dict):
        raise FeedError("MSRC list has no product tree")
    products: dict[str, Any] = {}
    _walk_products(tree, products)
    prod_build = {}
    for pid, prod in products.items():
        cpe = str(prod.get("CPE") or "")
        m = CPE_RE.match(cpe)
        if not m:
            continue
        ver = m.group(1)
        for build in wanted:
            if ver == build or ver.startswith(build + "."):
                prod_build[pid] = build
                break
    if not prod_build:
        return {}
    out: dict[str, dict[str, dict[str, Any]]] = {}
    try:
        with open(path, "rb") as f:
            stream = JsonStream(f)
            for key in stream.keys():  # noqa: SIM118 - streaming generator, not dict.keys  # noqa: SIM118 - streaming generator, not dict.keys
                if key != "Vulnerability":
                    stream.scan_value(False)
                    continue
                for raw in stream.array_values():
                    try:
                        vuln = json.loads(raw.decode("utf-8", "replace"))
                    except (ValueError, UnicodeError) as e:
                        raise JsonStreamError("bad MSRC vulnerability: %s" % e) from e
                    _keep_vulnerability(vuln, prod_build, out)
    except FeedError:
        raise
    except (OSError, JsonStreamError, ValueError) as e:
        raise FeedError("MSRC list is not readable: %s" % str(e)[:160]) from e
    return out


def _affected_builds(vuln, prod_build):
    found = set()
    for ps in vuln.get("ProductStatuses") or []:
        if isinstance(ps, dict):
            for pid in ps.get("ProductID") or []:
                if pid in prod_build:
                    found.add(prod_build[pid])
    return found


def _keep_vulnerability(vuln, prod_build, out):
    if not isinstance(vuln, dict):
        return
    cve = str(vuln.get("CVE") or "").strip().upper()
    if not CVE_RE.match(cve):
        return
    fixes: dict[str, list[dict[str, Any]]] = {}
    for rem in vuln.get("Remediations") or []:
        if not isinstance(rem, dict) or rem.get("Type") != 2:
            continue
        fixed = normalize_build(rem.get("FixedBuild"))
        if not fixed:
            continue
        pids = [p for p in rem.get("ProductID") or [] if p in prod_build]
        for pid in pids:
            build = prod_build[pid]
            if not (fixed == build or fixed.startswith(build + ".")):
                # Another branch (for example Windows 10) on the same product id.
                continue
            kb = _kb_of(rem)
            subtype = clean_text(rem.get("SubType"), 60)
            restart = str((rem.get("RestartRequired") or {}).get("Value") or "").lower() == "yes"
            if not kb and not subtype:
                continue
            fixes.setdefault(build, []).append(
                {"kb": kb, "fixed": fixed, "subtype": subtype, "restart": restart}
            )
    affected = _affected_builds(vuln, prod_build) | set(fixes)
    if not affected:
        return
    summary = _summary_of(vuln)
    for build in affected:
        pids = [pid for pid, b in prod_build.items() if b == build]
        sev, label = _severity_of(vuln, pids)
        entry = out.setdefault(build, {}).get(cve)
        if entry is None:
            entry = out.setdefault(build, {})[cve] = {
                "summary": summary,
                "severity": sev,
                "severity_label": label,
                "fixes": [],
            }
        elif SEVERITY_RANK.get(sev, 0) > SEVERITY_RANK.get(entry.get("severity"), 0):
            entry["severity"], entry["severity_label"] = sev, label
        if summary and not entry.get("summary"):
            entry["summary"] = summary
        for fix in fixes.get(build, []):
            if fix not in entry["fixes"]:
                entry["fixes"].append(fix)
