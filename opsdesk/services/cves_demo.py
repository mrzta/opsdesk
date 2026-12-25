"""Believable sample CVE results for the fake backend (demo and screenshots)."""

import copy
from typing import Any

from opsdesk.patching_store import is_own_host
from opsdesk.services.cves_match import row_sort_key

_LISTS = ("debian", "ubuntu:noble", "cisa", "epss", "endoflife:debian", "endoflife:ubuntu", "windows")

_ROW_TEMPLATE = {
    "summary": "",
    "package": "",
    "installed": "",
    "fixed": "",
    "severity": "medium",
    "severity_label": "Medium",
    "state": "waiting",
    "state_label": "an update is waiting",
    "fixable": True,
    "attacked": False,
    "attacked_date": "",
    "epss": None,
    "epss_percentile": None,
    "link": "",
    "server_id": "",
    "server_name": "",
}


def _row(**kw):
    distro = kw.pop("distro", "Debian")
    out: dict[str, Any] = dict(_ROW_TEMPLATE)
    out.update(kw)
    if out["state"] == "waiting":
        out["state_label"] = "an update is waiting"
    elif out["state"] == "restart":
        out["state_label"] = "fixed after a restart"
    elif out["state"] == "no_fix":
        out["state_label"] = "no fix from %s yet" % distro
    out["fixable"] = out["state"] == "waiting"
    if out["cve"].startswith("CVE-") and not out.get("link"):
        out["link"] = "https://security-tracker.debian.org/tracker/" + out["cve"]
    return out


def _sample_rows():
    return [
        # OpsDesk's own container is Wolfi, not one of the covered distributions.
        {
            "target": "local",
            "os": "wolfi",
            "os_version": "",
            "codename": "",
            "supported": False,
            "error": "To check it, add it as a server",
            "rows": [],
            "totals": {"open": 0, "fixable": 0, "attacked": 0, "no_fix": 0, "restart": 0, "unimportant": 0},
        },
        # Debian mail server with a waiting openssl update (matches its pending package)
        {
            "target": "mail",
            "waiting_only": True,
            "rows": [
                _row(
                    cve="CVE-2026-41891",
                    summary="OpenSSL: malformed PKCS#12 input can crash a TLS service.",
                    package="openssl",
                    installed="3.5.1-1",
                    fixed="3.5.2-1+b1",
                    severity="medium",
                    severity_label="Medium",
                    state="waiting",
                    epss=0.0112,
                    epss_percentile=0.71,
                    link="https://security-tracker.debian.org/tracker/CVE-2026-41891",
                    distro="Debian",
                ),
            ],
            "totals": {"open": 1, "fixable": 1, "attacked": 0, "no_fix": 0, "restart": 0, "unimportant": 2},
        },
        # Ubuntu VPS: waiting, attacked, no fix and restart
        {
            "target": "uk-vps",
            "rows": [
                _row(
                    cve="CVE-2026-40117",
                    summary="glibc: buffer overflow in the resolver when parsing a long search domain.",
                    package="glibc",
                    installed="2.39-0ubuntu8.4",
                    fixed="2.39-0ubuntu8.6",
                    severity="high",
                    severity_label="High",
                    state="waiting",
                    attacked=True,
                    attacked_date="2026-12-18",
                    epss=0.734,
                    epss_percentile=0.98,
                    link="https://ubuntu.com/security/CVE-2026-40117",
                ),
                _row(
                    cve="CVE-2026-40922",
                    summary="OpenSSH: pre-authentication denial of service in the key exchange.",
                    package="openssh",
                    installed="1:9.6p1-3ubuntu13.8",
                    fixed="1:9.6p1-3ubuntu13.10",
                    severity="high",
                    severity_label="High",
                    state="waiting",
                    epss=0.213,
                    epss_percentile=0.94,
                    link="https://ubuntu.com/security/CVE-2026-40922",
                ),
                _row(
                    cve="CVE-2026-39004",
                    summary=(
                        "Linux kernel: use-after-free in the network scheduler allows local privilege "
                        "escalation."
                    ),
                    package="linux",
                    installed="6.8.0-45.45",
                    fixed="6.8.0-90.99",
                    severity="medium",
                    severity_label="Medium",
                    state="restart",
                    attacked=True,
                    attacked_date="2026-11-30",
                    epss=0.287,
                    epss_percentile=0.95,
                    link="https://ubuntu.com/security/CVE-2026-39004",
                ),
                _row(
                    cve="CVE-2026-37701",
                    summary="nginx: HTTP/2 request handling flaw can leak memory between connections.",
                    package="nginx",
                    installed="1.24.0-2ubuntu7.1",
                    fixed="",
                    severity="medium",
                    severity_label="Medium",
                    state="no_fix",
                    epss=0.043,
                    epss_percentile=0.82,
                    link="https://ubuntu.com/security/CVE-2026-37701",
                    distro="Ubuntu",
                ),
                _row(
                    cve="CVE-2026-35018",
                    summary="curl: cookie leak to a different host on an HTTP/2 connection reuse.",
                    package="curl",
                    installed="8.5.0-2ubuntu10.4",
                    fixed="8.5.0-2ubuntu10.7",
                    severity="low",
                    severity_label="Low",
                    state="waiting",
                    epss=0.0048,
                    epss_percentile=0.43,
                    link="https://ubuntu.com/security/CVE-2026-35018",
                    distro="Ubuntu",
                ),
                _row(
                    cve="CVE-2026-41891",
                    summary="OpenSSL: malformed PKCS#12 input can crash a TLS service.",
                    package="openssl",
                    installed="3.0.13-0ubuntu3.4",
                    fixed="3.0.13-0ubuntu3.5",
                    severity="medium",
                    severity_label="Medium",
                    state="waiting",
                    epss=0.0112,
                    epss_percentile=0.71,
                    link="https://ubuntu.com/security/CVE-2026-41891",
                    distro="Ubuntu",
                ),
            ],
            "totals": {"open": 6, "fixable": 4, "attacked": 2, "no_fix": 1, "restart": 1, "unimportant": 4},
        },
        # NAS: up to date, so only CVEs without a fix (one attacked, always shown)
        {
            "target": "nas",
            "rows": [
                _row(
                    cve="CVE-2026-37701",
                    summary="nginx: HTTP/2 request handling flaw can leak memory between connections.",
                    package="nginx",
                    installed="1.26.0-1",
                    fixed="",
                    severity="medium",
                    severity_label="Medium",
                    state="no_fix",
                    attacked=True,
                    attacked_date="2026-12-10",
                    epss=0.043,
                    epss_percentile=0.82,
                    link="https://security-tracker.debian.org/tracker/CVE-2026-37701",
                    distro="Debian",
                ),
                _row(
                    cve="CVE-2026-31002",
                    summary="libxml2: recursive entity expansion can exhaust memory.",
                    package="libxml2",
                    installed="2.12.7+dfsg-3",
                    fixed="",
                    severity="low",
                    severity_label="Low",
                    state="no_fix",
                    epss=0.0021,
                    epss_percentile=0.22,
                    link="https://security-tracker.debian.org/tracker/CVE-2026-31002",
                    distro="Debian",
                ),
            ],
            "totals": {"open": 2, "fixable": 0, "attacked": 1, "no_fix": 2, "restart": 0, "unimportant": 1},
        },
        # Proxmox host: no fix yet
        {
            "target": "pve",
            "rows": [
                _row(
                    cve="CVE-2026-38852",
                    summary="Proxmox VE: crafted API request can read another user's task log.",
                    package="qemu-server",
                    installed="8.3.2",
                    fixed="",
                    severity="medium",
                    severity_label="Medium",
                    state="no_fix",
                    epss=0.021,
                    epss_percentile=0.78,
                    link="https://security-tracker.debian.org/tracker/CVE-2026-38852",
                    distro="Debian",
                ),
            ],
            "totals": {"open": 1, "fixable": 0, "attacked": 0, "no_fix": 1, "restart": 0, "unimportant": 0},
        },
        # Failed host: nothing claimed as fine
        {
            "target": "oldpi",
            "failed": True,
            "rows": [],
            "totals": {"open": 0, "fixable": 0, "attacked": 0, "no_fix": 0, "restart": 0, "unimportant": 0},
        },
        # Windows PC
        {
            "target": "office-pc",
            "os": "windows",
            "os_version": "Windows 11 Pro 10.0.26100",
            "codename": "",
            "windows_build": "10.0.26100",
            "installed_known": True,
            "waiting_only": False,
            "rows": [
                _row(
                    cve="CVE-2026-103566",
                    summary="Windows Hyper-V elevation of privilege vulnerability.",
                    package="Windows",
                    installed="10.0.26100",
                    fixed="KB5135566 (10.0.26100.10248)",
                    severity="high",
                    severity_label="Important",
                    state="waiting",
                    attacked=False,
                    epss=0.0081,
                    epss_percentile=0.57,
                    link="https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-103566",
                ),
                _row(
                    cve="CVE-2026-105519",
                    summary="Microsoft Internet Information Services remote code execution vulnerability.",
                    package="Windows",
                    installed="10.0.26100",
                    fixed="KB5143579 (10.0.26100.10251)",
                    severity="critical",
                    severity_label="Critical",
                    state="waiting",
                    attacked=True,
                    attacked_date="2026-12-19",
                    epss=0.512,
                    epss_percentile=0.97,
                    link="https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519",
                    distro="Microsoft",
                ),
                _row(
                    cve="CVE-2026-105550",
                    summary="Windows Maps information disclosure vulnerability.",
                    package="Windows",
                    installed="10.0.26100",
                    fixed="KB5132061 (10.0.26100.9974)",
                    severity="medium",
                    severity_label="Moderate",
                    state="waiting",
                    attacked=False,
                    epss=0.0019,
                    epss_percentile=0.31,
                    link="https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105550",
                ),
            ],
            "totals": {"open": 3, "fixable": 3, "attacked": 1, "no_fix": 0, "restart": 0, "unimportant": 0},
        },
    ]


def demo_result(hosts, now):
    """Build a stored-result shape for the fake backend from the real demo host ids."""
    import time

    stamp = int(now)
    today = time.localtime(stamp)
    four_ten = int(time.mktime((today.tm_year, today.tm_mon, today.tm_mday, 4, 10, 0, 0, 0, -1)))
    if four_ten > stamp:
        four_ten -= 86400
    samples = _sample_rows()
    by_target = {s["target"]: s for s in samples}
    used = set()
    servers, items = [], []
    host_list = [h for h in (hosts or []) if not h.get("detached")]
    if not any(is_own_host(h) for h in host_list):
        host_list.insert(0, {"id": "local", "name": "This server", "kind": "local"})
    for h in host_list:
        name = str(h.get("name") or h.get("id") or "")
        low = name.lower()
        target = next(
            (k for k in ("uk-vps", "nas", "pve", "oldpi", "office-pc", "mail") if k in low),
            "local" if str(h.get("id")) == "local" or "this server" in low or "vpnbox" in low else "",
        )
        if not target:
            # A managed machine with no sample CVEs: show it as checked with nothing open,
            # never as unknown.
            sid, sname = str(h.get("id") or name), name or "machine"
            win = h.get("kind") == "windows" or h.get("transport") == "app"
            servers.append(
                {
                    "host_id": sid,
                    "name": sname,
                    "os": "windows" if win else "debian",
                    "os_version": "Windows" if win else "13 (trixie)",
                    "codename": "" if win else "trixie",
                    "checked_at": stamp - 600,
                    "ok": True,
                    "error": "",
                    "installed_known": True,
                    "waiting_only": False,
                    "windows_build": "" if not win else "10.0.26100",
                    "eol": None,
                    "uncovered_kernel": False,
                    "uncovered_packages": 0,
                    "not_covered": "",
                    "totals": {
                        "open": 0,
                        "fixable": 0,
                        "attacked": 0,
                        "no_fix": 0,
                        "restart": 0,
                        "unimportant": 0,
                        "undetermined": 0,
                    },
                }
            )
            continue
        used.add(target)
        sample = by_target[target]
        sid, sname = str(h.get("id") or target), name or target
        failed = bool(sample.get("failed"))
        srv = {
            "host_id": sid,
            "name": sname,
            "os": sample.get("os", "debian" if target != "uk-vps" else "ubuntu"),
            "os_version": sample.get("os_version", "13 (trixie)" if target != "uk-vps" else "24.04 LTS"),
            "codename": sample.get("codename", "trixie" if target != "uk-vps" else "noble"),
            "checked_at": stamp - 600,
            "ok": not failed,
            "error": "connection timed out" if failed else str(sample.get("error") or ""),
            "supported": bool(sample.get("supported", True)),
            "not_checked": bool(sample.get("not_checked", False)),
            "not_checked_packages": int(sample.get("not_checked_packages", 0)),
            "installed_known": bool(sample.get("installed_known", not sample.get("waiting_only", False))),
            "waiting_only": bool(sample.get("waiting_only", False)),
            "windows_build": sample.get("windows_build", ""),
            "uncovered_kernel": target == "pve",
            "uncovered_packages": 0,
            "not_covered": "not covered by Debian's list" if target == "pve" else "",
            "eol": {
                "product": "debian",
                "release": "13",
                "label": "13 (Trixie)",
                "date": "2030-06-30",
                "past": False,
            }
            if target not in ("uk-vps", "office-pc", "local")
            else {
                "product": "ubuntu",
                "release": "24.04",
                "label": "24.04 'Noble Numbat' (LTS)",
                "date": "2029-05-31",
                "past": False,
            }
            if target == "uk-vps"
            else None,
            "totals": copy.deepcopy(sample["totals"]),
        }
        servers.append(srv)
        if failed:
            continue
        for row in copy.deepcopy(sample["rows"]):
            row["server_id"], row["server_name"] = sid, sname
            items.append(row)
    # Complete the demo set even before the other demo hosts were seeded.
    for target, sample in by_target.items():
        if target in used:
            continue
        sid = target
        sname = {"local": "This server"}.get(target, target)
        failed = bool(sample.get("failed"))
        servers.append(
            {
                "host_id": sid,
                "name": sname,
                "os": sample.get("os", "debian" if target != "uk-vps" else "ubuntu"),
                "os_version": sample.get("os_version", "13 (trixie)" if target != "uk-vps" else "24.04 LTS"),
                "codename": sample.get("codename", "trixie" if target != "uk-vps" else "noble"),
                "checked_at": stamp - 600,
                "ok": not failed,
                "error": "connection timed out" if failed else str(sample.get("error") or ""),
                "supported": bool(sample.get("supported", True)),
                "not_checked": bool(sample.get("not_checked", False)),
                "not_checked_packages": int(sample.get("not_checked_packages", 0)),
                "installed_known": bool(sample.get("installed_known", not sample.get("waiting_only", False))),
                "waiting_only": bool(sample.get("waiting_only", False)),
                "windows_build": sample.get("windows_build", ""),
                "uncovered_kernel": target == "pve",
                "uncovered_packages": 0,
                "not_covered": "not covered by Debian's list" if target == "pve" else "",
                "eol": None,
                "totals": copy.deepcopy(sample["totals"]),
            }
        )
        if not failed:
            for row in copy.deepcopy(sample["rows"]):
                row["server_id"], row["server_name"] = sid, sname
                items.append(row)
    items.sort(key=row_sort_key)
    lists = {key: {"at": four_ten, "failed_at": 0, "error": "", "ok": True} for key in _LISTS}
    return {
        "schema": 1,
        "ready": True,
        "generated_at": stamp,
        "lists_at": four_ten,
        "lists": lists,
        "notes": [
            "Docker image updates are not covered here.",
            "A CVE is open when the installed version is older than the fixed one, or no fix exists.",
        ],
        "servers": servers,
        "items": items,
    }
