"""What needs doing: findings ("Needs attention") and the first-run checklist.

Flask-free. `evaluate()` is a pure function of a dict of facts the web layer collected from
the helper and the app's own stores; a fact that could not be read is simply absent, and
the checks that need it are skipped (and logged) so one failure never hides the others.
`InsightsStore` is the small JSON file for the things the app does not record elsewhere:
the last backup download, dismissals, when a finding first appeared, and "checklist done".
"""

import contextlib
import hashlib
import json
import logging
import os
import tempfile
import threading

from opsdesk.logging_setup import warn_once
from opsdesk.services import drives as drivemod

log = logging.getLogger("opsdesk.insights")

SEVERITY_RANK = {"critical": 0, "warning": 1, "info": 2}
DAY = 86400
STALE_CLIENT_SECS = 30 * DAY
CERT_WARN_SECS = 21 * DAY
CERT_CRIT_SECS = 7 * DAY
MAX_TRACKED = 500  # bounds the bookkeeping in insights.json

# Which unit failures matter, and where the fix is.


def fingerprint(*parts):
    return hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()[:12]  # noqa: S324 - not security


def finding(fid, severity, title, detail, action, *, dismissible=False, state=""):
    return {
        "id": fid,
        "severity": severity,
        "title": title,
        "detail": detail,
        "action": action,
        "dismissible": dismissible,
        "fingerprint": fingerprint(fid, state),
    }


def self_signed(cert):
    return (
        bool(cert.get("present")) and bool(cert.get("subject")) and cert.get("subject") == cert.get("issuer")
    )


# ---------------------------------------------------------------- the checks
# Each takes (facts, now) and returns a list of findings. Reading a missing fact raises
# KeyError, which evaluate() treats as "skip this check".
def check_wg_down(f, now):
    if f["wg_up"]:
        return []
    return [
        finding(
            "wg-down",
            "critical",
            "WireGuard is down",
            "No device can connect until the interface is back up.",
            {"label": "Open Server", "href": "/app/network/vpn"},
        )
    ]


def check_links(f, now):
    """Exit nodes, and servers that offer their LAN, that stopped answering (see core/links.py)."""
    return [
        finding(
            "link-down:%s" % x["name"],
            "critical" if x["cut"] else "warning",
            x.get("title") or "%s is not answering" % x["name"],
            x["text"],
            {"label": "Open Exit nodes", "href": "/app/network/vpn/exits"},
            state=x["text"],
        )
        for x in f["links"]
    ]


def check_new_at_home(f, now):
    """Devices that joined the home network and that nobody has said are theirs (services/homenet.py)."""
    new = f["home_new"]
    if not new:
        return []
    names = ", ".join("%s (%s)" % (x["name"], x["ip"]) for x in new[:3])
    title = "%s is new on your home network" % new[0]["name"] if len(new) == 1 else (
        "%d new devices on your home network" % len(new))  # fmt: skip
    return [
        finding(
            "home-new",
            "warning",
            title,
            "%s%s. Say it is yours, or block it on your router."
            % (names, " and others" if len(new) > 3 else ""),
            {"label": "Open the home map", "href": "/app/devices/map"},
            state=names,
        )
    ]


def check_cert(f, now):
    """The app's certificate and those of further internal domains, when they run out soon."""
    cert = f["cert"]
    out = _expiring(cert, now, "cert-expiring", "Certificate", "/app/settings/certificate")
    for d in cert.get("extra") or []:
        what = "Certificate for %s" % d.get("zone")
        out += _expiring(
            d,
            now,
            "cert-expiring:%s" % d.get("zone"),
            what,
            "/app/network/domains/%s/certificate" % d.get("zone"),
        )
    return out


def _expiring(cert, now, fid, what, href):
    if not cert.get("present") or self_signed(cert):
        return []
    end = cert.get("not_after_epoch")
    if end is None:
        return []
    left = int(end) - now
    if left >= CERT_WARN_SECS:
        return []
    days = left // DAY
    if left < 0:
        title, detail = what + " has expired", "Browsers will refuse the connection."
    else:
        title = "%s expires in %d day%s" % (what, days, "" if days == 1 else "s")
        detail = "Renew it before it lapses so pages keep loading without warnings."
    return [
        finding(
            fid,
            "critical" if left < CERT_CRIT_SECS else "warning",
            title,
            detail,
            {"label": "Renew certificate", "href": href},
            state=end,
        )
    ]


def check_cert_self_signed(f, now):
    cert = f["cert"]
    if not self_signed(cert):
        return []
    return [
        finding(
            "cert-self-signed",
            "info",
            "Certificate is self-signed",
            "Browsers warn about it, and nothing can verify it is really this server.",
            {"label": "Set up Let's Encrypt", "href": "/app/settings/certificate"},
            dismissible=True,
            state="%s|%s" % (cert.get("issuer"), cert.get("not_after_epoch")),
        )
    ]


def check_stale_clients(f, now):
    out = []
    for c in f["clients"]:
        seen = int(f["last_seen"].get(c["name"], 0) or 0)
        if not c["enabled"] or not seen or now - seen < STALE_CLIENT_SECS:
            continue
        days = (now - seen) // DAY
        out.append(
            finding(
                "client-stale:" + c["name"],
                "info",
                "%s hasn't connected in %d days" % (c["name"], days),
                "Remove or disable it if the device is gone, so its key can't be used.",
                {"label": "Open client", "href": "/app/devices/" + c["name"]},
                dismissible=True,
                state=seen,
            )
        )
    return out


def check_update(f, now):
    check = f["update"] or {}
    if not check.get("update_available"):
        return []
    latest = (check.get("latest") or {}).get("version") or ""
    return [
        finding(
            "update-available",
            "info",
            "Update available" + (": %s" % latest if latest else ""),
            "A newer OpsDesk VPN release is ready to install.",
            {"label": "View update", "href": "/app/settings/version"},
            dismissible=True,
            state=latest,
        )
    ]


def check_c2c_adopt(f, now):
    if f["net"].get("c2c_source") != "wg0.conf":
        return []
    return [
        finding(
            "c2c-adopt",
            "info",
            "Client-to-client rule is hand-made",
            "A PostUp/PostDown rule in wg0.conf allows it; adopt it so the app manages it safely.",
            {"label": "Review in VPN", "href": "/app/network/vpn/lan"},
            dismissible=True,
            state="wg0.conf",
        )
    ]


def check_dns_stale(f, now):
    bypass = f["dns_bypass"]
    stale = bypass.get("stale_clients") or []
    if not stale:
        return []
    names = ", ".join(c["name"] for c in stale)
    servers = ", ".join(bypass.get("dns_servers") or [])
    return [
        finding(
            "dns-stale",
            "warning",
            "%s a different DNS than the server"
            % ("1 device uses" if len(stale) == 1 else "%d devices use" % len(stale)),
            "%s still %s %s instead of %s: no internal names and no ad blocking."
            % (
                names,
                "asks" if len(stale) == 1 else "ask",
                ", ".join(sorted({d for c in stale for d in c.get("dns") or []})) or "other DNS",
                servers or "the server DNS",
            ),
            {"label": "Fix client DNS", "href": "/app/network/dns"},
            state="|".join("%s=%s" % (c["name"], ",".join(c.get("dns") or [])) for c in stale),
        )
    ]


def check_patching(f, now):
    out = []
    for h in f["patch_hosts"]:
        if h.get("never_checked"):
            continue  # collector has not run yet: nothing to judge
        hid, name = h["id"], h["name"]
        href = "/app/devices/host-" + hid
        if h.get("unsupported"):
            out.append(
                finding(
                    "patch-%s:unsupported" % hid,
                    "warning",
                    "%s is unsupported for patching" % name,
                    h.get("unsupported_reason")
                    or "Only Debian and Ubuntu with systemd and apt are supported.",
                    {"label": "Open host", "href": href},
                    dismissible=True,
                )
            )
        if h.get("restarting"):
            out.append(
                finding(
                    "patch-%s:restarting" % hid,
                    "info",
                    "%s is restarting" % name,
                    "The restart was sent. This goes away when the server is back, or says so if it is not.",
                    {"label": "Open host", "href": href},
                )
            )
            continue
        if h.get("gone"):
            out.append(
                finding(
                    "patch-%s:gone" % hid,
                    "warning",
                    "%s was deleted in Proxmox" % name,
                    h["gone"] + " OpsDesk still lists it: remove it here too.",
                    {"label": "Open host", "href": href},
                )
            )
            continue
        if not h.get("reachable"):
            out.append(
                finding(
                    "patch-%s:unreachable" % hid,
                    "warning",
                    "%s could not be checked for updates" % name,
                    "The last check failed%s; showing the last good data."
                    % ((": " + h["error"]) if h.get("error") else ""),
                    {"label": "Open host", "href": href},
                )
            )
            continue
        for t in drivemod.troubles(h.get("drives")):
            out.append(
                finding(
                    "patch-%s:%s" % (hid, t["key"]),
                    "critical" if t["tone"] == "bad" else "warning",
                    "%s: %s" % (name, t["title"][0].lower() + t["title"][1:]),
                    t["detail"] + (" Copy what matters off it and replace it." if t["tone"] == "bad" else ""),
                    {"label": "Open host", "href": href},
                    dismissible=t["tone"] != "bad",
                    state=t["mark"],
                )
            )
        if drivemod.unread(h.get("drives")):
            out.append(
                finding(
                    "patch-%s:drives-unread" % hid,
                    "info",
                    "The drives in %s are not checked" % name,
                    "Install smartmontools there (Health tab), and OpsDesk warns you before a drive fails.",
                    {"label": "Open host", "href": href},
                    dismissible=True,
                )
            )
        if h.get("last_failed"):
            out.append(
                finding(
                    "patch-%s:failed" % hid,
                    "critical",
                    "Last update run on %s failed" % name,
                    "Open the host to see what happened and retry.",
                    {"label": "Open host", "href": href},
                )
            )
        if h.get("security"):
            out.append(
                finding(
                    "patch-%s:security" % hid,
                    "critical" if h.get("reboot_required") else "warning",
                    "%s is missing %d security update%s"
                    % (name, int(h["security"]), "" if int(h["security"]) == 1 else "s"),
                    "Review the list and do a dry run before installing.",
                    {"label": "Open host", "href": href},
                )
            )
        limit = int(h.get("reboot_debt_limit") or 0)
        if limit and h.get("reboot_debt_days") is not None and h["reboot_debt_days"] >= limit:
            out.append(
                finding(
                    "patch-%s:reboot-debt" % hid,
                    "warning",
                    "%s has run an old kernel for %d days" % (name, h["reboot_debt_days"]),
                    "A newer kernel is installed but not booted, so its fixes are not active. "
                    "Reboot when it suits you.",
                    {"label": "Open host", "href": href},
                )
            )
        if h.get("reboot_required"):
            out.append(
                finding(
                    "patch-%s:reboot" % hid,
                    "warning",
                    "%s needs a reboot" % name,
                    "Packages waiting on it: %s."
                    % (", ".join(h.get("reboot_packages") or []) or "see host page"),
                    {"label": "Open host", "href": href},
                )
            )
        if h.get("stacks_to_update"):
            n = int(h["stacks_to_update"])
            out.append(
                finding(
                    "patch-%s:stacks" % hid,
                    "info",
                    "%d container stack%s on %s %s a newer image"
                    % (n, "" if n == 1 else "s", name, "has" if n == 1 else "have"),
                    "These are set to notify only. Update them from the host page when you are ready.",
                    {"label": "Open host", "href": href},
                    dismissible=True,
                    state="stacks-newer",
                )
            )
    return out


def check_security(f, now):
    """Servers with bad findings from the security check-up (never warnings here)."""
    out = []
    for s in f.get("security") or []:
        titles = [str(x) for x in (s.get("titles") or []) if str(x)]
        if not titles:
            continue
        n = int(s.get("count") or len(titles))
        first = titles[0]
        more = "" if n <= 1 else " (+%d more)" % (n - 1)
        out.append(
            finding(
                "security-%s" % s.get("host_id"),
                "critical",
                "%s: %s%s" % (s.get("name") or "server", first, more),
                "Open Security for the full check-up and the safe fixes.",
                {"label": "Open Security", "href": "/app/updates/security/" + str(s.get("host_id") or "")},
                state="|".join(titles[:5]),
            )
        )
    return out


def check_access(f, now):
    """One insight per server with new unaccepted ways in, naming at most three."""
    out = []
    for h in f.get("access") or []:
        hid = str(h.get("host_id") or "")
        name = str(h.get("name") or "server")
        items = list(h.get("new") or [])
        if not items:
            continue
        labels = [str(it.get("label") or it.get("id") or "a new way in") for it in items[:3]]
        more = len(items) - len(labels)
        said = ", ".join(labels) + (" and %d more" % more if more > 0 else "")
        ids = sorted(str(it.get("id") or "") for it in items)
        out.append(
            finding(
                "access-%s" % hid,
                "warning",
                "%s: new way%s into this server" % (name, "" if len(items) == 1 else "s (%d)" % len(items)),
                "New: %s. Open Security to check them and say they are yours." % said,
                {"label": "Open Security", "href": "/app/updates/security/" + hid},
                state="|".join(ids),
            )
        )
    return out


CHECKS = (
    check_access,
    check_dns_stale,
    check_wg_down,
    check_links,
    check_new_at_home,
    check_cert,
    check_cert_self_signed,
    check_stale_clients,
    check_update,
    check_c2c_adopt,
    check_patching,
    check_security,
)


def checklist_items(f):
    """(id, label, href, done) for the setup checklist; a fact that is missing counts as not done."""

    def get(fn):
        try:
            return bool(fn())
        except KeyError, TypeError, AttributeError:
            return False

    cert = f.get("cert") or {}
    return [
        ("client", "Add a client", "/app/add", get(lambda: f["clients"])),
        ("lan", "Allow access to your LAN", "/app/network/vpn/lan", get(lambda: f["net"]["lan_access"])),
        (
            "cert",
            "Get a real certificate",
            "/app/settings/certificate",
            bool(cert.get("present")) and not self_signed(cert),
        ),
        ("alerts", "Set up alerts", "/app/settings/alerts", get(lambda: f["alert_destinations"])),
        (
            "canonical",
            "Use the canonical address (%s)" % f["canonical_url"]
            if f.get("canonical_url")
            else "Use the canonical address",
            "/app/network/vpn",
            get(lambda: f["canonical_url"]),
        ),
    ]


def evaluate(facts, now, state, *, log_failures=True):
    """-> {"findings", "dismissed", "checklist", plus what save_state() needs}.

    `state` is the InsightsStore content. Findings come back ordered critical > warning >
    info, then oldest first. A dismissal only counts while the finding's fingerprint matches."""
    found, skipped = [], []
    for check in CHECKS:
        try:
            found += check(facts, now)
        except Exception as e:  # noqa: BLE001 - one broken check must not hide the rest
            skipped.append(check.__name__)
            if log_failures:
                log.warning("insights check %s skipped: %s: %s", check.__name__, type(e).__name__, e)
    first = dict(state.get("first_seen") or {})
    for item in found:
        first.setdefault(item["id"], now)
        item["since"] = first[item["id"]]
    found.sort(key=lambda i: (SEVERITY_RANK[i["severity"]], i["since"], i["id"]))
    dismissed_map = dict(state.get("dismissed") or {})
    shown: list[dict] = []
    hidden: list[dict] = []
    for item in found:
        ok = item["dismissible"] and dismissed_map.get(item["id"]) == item["fingerprint"]
        (hidden if ok else shown).append(item)
    current = {i["id"]: i["fingerprint"] for i in found}
    # With a check skipped we can't tell "resolved" from "unknown": keep what we know.
    first_seen = first if skipped else {k: v for k, v in first.items() if k in current}
    items = [
        {"id": i, "label": label, "href": href, "done": done}
        for i, label, href, done in checklist_items(facts)
    ]
    total = len(items)
    done_n = sum(1 for i in items if i["done"])
    complete = bool(state.get("checklist_done")) or done_n == total
    return {
        "findings": shown,
        "dismissed": hidden,
        "checklist": {"items": items, "done": done_n, "total": total, "hidden": complete},
        "current": current,
        "first_seen": first_seen,
        "complete": complete,
        "skipped": skipped,
    }


class InsightsStore:
    """insights.json: {dismissed: {id: fingerprint}, first_seen: {id: ts}, checklist_done}.
    Written atomically (temp file + rename) and 0600; unreadable content starts over empty."""

    def __init__(self, path_fn):
        self._path = path_fn
        self._lock = threading.Lock()

    def load(self):
        try:
            with open(self._path()) as f:
                raw = json.load(f)
        except FileNotFoundError:
            raw = {}
        except (OSError, ValueError) as e:  # corrupt or unreadable: say so once, carry on without it
            warn_once(
                log,
                self._path(),
                "insights state %s unreadable (%s: %s); using defaults",
                self._path(),
                type(e).__name__,
                str(e)[:200],
            )
            raw = {}
        raw = raw if isinstance(raw, dict) else {}

        def strmap(key, kind):
            v = raw.get(key)
            return {str(k): x for k, x in v.items() if isinstance(x, kind)} if isinstance(v, dict) else {}

        return {
            "dismissed": strmap("dismissed", str),
            "first_seen": strmap("first_seen", int),
            "checklist_done": raw.get("checklist_done") is True,
        }

    def _save(self, data):
        path = self._path()
        d = os.path.dirname(path) or "."
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".insights-")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(json.dumps(data, indent=1, sort_keys=True) + "\n")
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def update(self, **changes):
        with self._lock:
            data = {**self.load(), **changes}
            data["first_seen"] = dict(list(data["first_seen"].items())[-MAX_TRACKED:])
            data["dismissed"] = dict(list(data["dismissed"].items())[-MAX_TRACKED:])
            self._save(data)
            return data

    def save_state(self, report):
        """Persist what evaluate() derived, only when it changed (it runs on every refresh).
        Dismissals of findings that are gone, or whose state changed, are dropped."""
        with self._lock:
            old = self.load()
            kept = {
                k: v
                for k, v in old["dismissed"].items()
                if report["skipped"] or report["current"].get(k) == v
            }
            new = {
                **old,
                "dismissed": kept,
                "first_seen": report["first_seen"],
                "checklist_done": report["complete"],
            }
            if new != old:
                self._save(new)

    def dismiss(self, fid, fp):
        with self._lock:
            data = self.load()
            data["dismissed"][fid] = fp
            self._save(data)

    def restore(self, fid):
        with self._lock:
            data = self.load()
            data["dismissed"].pop(fid, None)
            self._save(data)
