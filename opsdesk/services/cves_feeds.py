"""Parsers for the small free feeds: CISA KEV, EPSS, endoflife.date and the MSRC index."""

import datetime
import gzip
import json
import re

from opsdesk.services.cves_http import FeedError, validate_url
from opsdesk.services.cves_versions import clean_name, clean_text

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
MAX_EPSS_BYTES = 120 * 1024 * 1024
MAX_EPSS_LINES = 2_000_000


def _valid_cve(value):
    s = str(value or "").strip().upper()
    return s if CVE_RE.match(s) and len(s) <= 32 else ""


def parse_cisa(path):
    """CISA known exploited vulnerabilities -> {cve: {name, date, ransomware}}."""
    try:
        with open(path, "rb") as f:
            doc = json.loads(f.read(8 * 1024 * 1024).decode("utf-8", "replace"))
    except (OSError, ValueError, UnicodeError) as e:
        raise FeedError("CISA list is not readable: %s" % str(e)[:160]) from e
    rows = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    if not isinstance(rows, list):
        raise FeedError("CISA list has an unexpected shape")
    out = {}
    for row in rows[:20000]:
        if not isinstance(row, dict):
            continue
        cve = _valid_cve(row.get("cveID"))
        if not cve:
            continue
        out[cve] = {
            "name": clean_text(row.get("vulnerabilityName"), 160),
            "date": clean_text(row.get("dateAdded"), 20),
            "ransomware": clean_text(row.get("knownRansomwareCampaignUse"), 20),
        }
    return out


def parse_epss(path, wanted=None):
    """EPSS CSV.gz -> ({cve: [score, percentile]}, score_date). Only wanted CVEs."""
    wanted_set = set(wanted) if wanted is not None else None
    out = {}
    score_date = ""
    total = 0
    lines = 0
    try:
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                total += len(line)
                lines += 1
                if total > MAX_EPSS_BYTES or lines > MAX_EPSS_LINES:
                    raise FeedError("EPSS list is larger than the size limit")
                line = line.strip()
                if not line:
                    continue
                if line.startswith("#"):
                    m = re.search(r"score_date:([^,]+)", line)
                    if m:
                        score_date = clean_text(m.group(1), 40)
                    continue
                if line.startswith("cve,"):
                    continue
                parts = line.split(",")
                if len(parts) < 3:
                    continue
                cve = _valid_cve(parts[0])
                if not cve or (wanted_set is not None and cve not in wanted_set):
                    continue
                try:
                    score = float(parts[1])
                    pct = float(parts[2])
                except ValueError:
                    continue
                if 0 <= score <= 1 and 0 <= pct <= 1:
                    out[cve] = [round(score, 5), round(pct, 5)]
    except FeedError:
        raise
    except (OSError, EOFError, ValueError) as e:
        raise FeedError("EPSS list is not readable: %s" % str(e)[:160]) from e
    return out, score_date


def parse_eol_product(path, product):
    """endoflife.date v1 product -> compact release table."""
    try:
        with open(path, "rb") as f:
            doc = json.loads(f.read(2 * 1024 * 1024).decode("utf-8", "replace"))
    except (OSError, ValueError, UnicodeError) as e:
        raise FeedError("end-of-life data is not readable: %s" % str(e)[:160]) from e
    res = doc.get("result") if isinstance(doc, dict) else None
    rows = res.get("releases") if isinstance(res, dict) else None
    if not isinstance(rows, list):
        raise FeedError("end-of-life data has an unexpected shape")
    out = {}
    for row in rows[:200]:
        if not isinstance(row, dict):
            continue
        name = clean_text(row.get("name"), 40)
        if not name:
            continue
        out[name] = {
            "name": name,
            "codename": clean_text(row.get("codename"), 60),
            "label": clean_text(row.get("label"), 80),
            "eol": clean_text(row.get("eolFrom"), 20),
            "is_eol": bool(row.get("isEol")),
            "eoas": clean_text(row.get("eoasFrom"), 20),
        }
    return {"product": clean_name(product), "releases": out}


def select_msrc_document(path, now):
    """Pick the newest monthly MSRC CVRF document from its updates index."""
    try:
        with open(path, "rb") as f:
            doc = json.loads(f.read(2 * 1024 * 1024).decode("utf-8", "replace"))
    except (OSError, ValueError, UnicodeError) as e:
        raise FeedError("MSRC index is not readable: %s" % str(e)[:160]) from e
    rows = doc.get("value") if isinstance(doc, dict) else None
    if not isinstance(rows, list):
        raise FeedError("MSRC index has an unexpected shape")
    today = datetime.datetime.fromtimestamp(int(now), datetime.UTC).strftime("%Y-%m-%d")
    best = None
    for row in rows:
        if not isinstance(row, dict):
            continue
        doc_id = str(row.get("ID") or "")
        title = clean_text(row.get("DocumentTitle"), 120)
        if not re.match(r"^\d{4}-[A-Z][a-z]{2}$", doc_id):
            continue
        if "Security Update" not in title or "Early" in title:
            continue
        url = str(row.get("CvrfUrl") or "")
        try:
            validate_url(url, host="api.msrc.microsoft.com")
        except FeedError:
            continue
        released = str(row.get("InitialReleaseDate") or "")[:10]
        key = (released, doc_id)
        if best is None or key > best[0]:
            best = (key, doc_id, url, title, released)
    if best is None:
        raise FeedError("MSRC index has no monthly security update")
    _, doc_id, url, title, released = best
    return {"id": doc_id, "url": url, "title": title, "released": released, "today": today}
