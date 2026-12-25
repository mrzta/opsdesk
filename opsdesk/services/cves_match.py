"""Match stored CVE lists against the stored server statuses.

Only stored facts are used: installed source packages (or the waiting packages
of an older remote script), the running kernel/reboot markers, and the parsed
list data. Nothing here calls a server or the network.
"""

import re
from typing import Any

from opsdesk.services.cves_versions import (
    clean_name,
    clean_text,
    debian_compare,
    kernel_older,
    valid_version,
    version_ge,
    version_lt,
)

STATE_LABELS = {
    "waiting": "an update is waiting",
    "restart": "fixed after a restart",
    "no_fix": "no fix from %s yet",
}
DISTRO_NAME = {"debian": "Debian", "ubuntu": "Ubuntu", "windows": "Microsoft"}
SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "unknown": 1}
DEBIAN_CODENAMES = {
    "10": "buster",
    "11": "bullseye",
    "12": "bookworm",
    "13": "trixie",
    "14": "forky",
}
UBUNTU_CODENAMES = {
    "20.04": "focal",
    "22.04": "jammy",
    "24.04": "noble",
    "24.10": "oracular",
    "25.04": "plucky",
    "25.10": "questing",
    "26.04": "resolute",
}
LIBRARY_SOURCES = re.compile(
    r"^(lib|glibc$|openssl$|gnutls|zlib|systemd$|dbus|krb5|pam$|expat$|curl$|sqlite3$|python3|perl$)"
)
REBOOT_SOURCE_MAP = {
    "libc6": "glibc",
    "libc-bin": "glibc",
    "libc-dev-bin": "glibc",
    "libssl3": "openssl",
    "libssl3t64": "openssl",
    "openssl": "openssl",
    "libgnutls30": "gnutls28",
    "libgnutls30t64": "gnutls28",
    "libsystemd0": "systemd",
    "systemd": "systemd",
    "libdbus-1-3": "dbus",
    "zlib1g": "zlib",
    "libkrb5-3": "krb5",
    "libpam0g": "pam",
    "libexpat1": "expat",
    "libcurl4t64": "curl",
    "libcurl4": "curl",
    "libsqlite3-0": "sqlite3",
}


def _iter_installed(raw):
    packages = raw.get("packages") if isinstance(raw, dict) else raw
    if isinstance(packages, dict):
        packages = list(packages.items())
    for item in packages or []:
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            yield str(item[0]), str(item[1])
        elif isinstance(item, dict):
            yield str(item.get("source") or item.get("name") or ""), str(item.get("version") or "")
        elif isinstance(item, str):
            parts = item.replace("=", "\t").split()
            if len(parts) >= 2:
                yield parts[0], parts[1]


def installed_facts(payload):
    """(installed {source: version}, known, pending {source: current}).

    With several installed versions of one source the oldest counts (the vulnerable
    copy may still be there), except kernels where the newest is the installed one.
    """
    pending: dict[str, str] = {}
    pend = (payload or {}).get("pending") or {}
    for p in pend.get("packages") or []:
        if not isinstance(p, dict):
            continue
        src = clean_name(p.get("source") or p.get("name"))
        ver = str(p.get("current") or p.get("new") or "").strip()
        if src and valid_version(ver) and (not pending.get(src) or debian_compare(ver, pending[src]) < 0):
            pending[src] = ver
    raw = (payload or {}).get("installed")
    known = False
    installed: dict[str, str] = {}
    if isinstance(raw, dict) and int(raw.get("at") or 0) > 0 and not raw.get("error"):
        known = True
        for src, ver in _iter_installed(raw):
            src = clean_name(src)
            ver = str(ver or "").strip()
            if not src or not valid_version(ver):
                continue
            old = installed.get(src)
            if old is None:
                installed[src] = ver
            elif _is_kernel(src):
                if debian_compare(ver, old) > 0:
                    installed[src] = ver
            elif debian_compare(ver, old) < 0:
                installed[src] = ver
    if not known:
        installed = dict(pending)
    return installed, known, pending


def earlier_versions(payload):
    """{source: {version, at}} from the previous installed list, for restart fixes."""
    raw = (payload or {}).get("installed")
    if not isinstance(raw, dict):
        return {}
    earlier = raw.get("earlier")
    out: dict[str, dict[str, Any]] = {}
    if not isinstance(earlier, dict):
        return out
    for src, info in earlier.items():
        name = clean_name(src)
        if not name:
            continue
        if isinstance(info, dict):
            ver = str(info.get("version") or "").strip()
            at = int(info.get("at") or 0)
        elif isinstance(info, (list, tuple)) and len(info) >= 1:
            ver = str(info[0] or "").strip()
            at = int(info[1] or 0) if len(info) > 1 else 0
        else:
            ver, at = str(info or "").strip(), 0
        if valid_version(ver):
            out[name] = {"version": ver, "at": at}
    return out


def _is_kernel(source):
    return source == "linux" or source.startswith(
        (
            "linux-",
            "linux_",
            "proxmox-kernel",
            "pve-kernel",
            "linux-image",
            "raspberrypi-kernel",
            "linux-raspi",
        )
    )


def _is_library(source):
    return bool(LIBRARY_SOURCES.match(source))


def _restart_context(payload):
    host = (payload or {}).get("host") or {}
    reboot = (payload or {}).get("reboot") or {}
    restarts = (payload or {}).get("restarts") or {}
    running = str(host.get("kernel_running") or "")
    newest = str(host.get("kernel_installed_newest") or "")
    kernel_reboot = bool(host.get("kernel_reboot_needed")) or (
        bool(running and newest and running != newest) and kernel_older(running, newest)
    )
    bins = set()
    for name in reboot.get("packages") or []:
        b = str(name or "").strip().lower()
        if b:
            bins.add(b)
            if b in REBOOT_SOURCE_MAP:
                bins.add(REBOOT_SOURCE_MAP[b])
    services = restarts.get("services") or []
    containers = restarts.get("containers") or []
    services_pending = bool(services or containers)
    return {
        "kernel_reboot": kernel_reboot,
        "reboot_required": bool(reboot.get("required")),
        "reboot_names": bins,
        "services_pending": services_pending,
    }


def _library_running(source, ctx, payload, installed_ver="", fixed="", earlier=None):
    """A library CVE counts as "fixed after a restart" only when its fix arrived in the
    update from the known earlier version to the installed one, since the machine or
    service started. An old CVE fixed long ago (or an unknown earlier version) is not listed."""
    if not _is_library(source):
        return False
    if not (
        source in ctx["reboot_names"]
        or source.lower() in ctx["reboot_names"]
        or ctx["services_pending"]
        or (ctx["reboot_required"] and not ctx["reboot_names"])
    ):
        return False
    if not installed_ver or not fixed:
        return False
    history = earlier if earlier is not None else earlier_versions(payload)
    prev = history.get(source) if isinstance(history, dict) else None
    if not isinstance(prev, dict):
        return False
    prev_ver = str(prev.get("version") or "")
    if not valid_version(prev_ver):
        return False
    if not version_lt(prev_ver, fixed) or version_lt(installed_ver, fixed):
        return False
    host = (payload or {}).get("host") or {}
    raw = (payload or {}).get("installed") or {}
    booted_at = int(host.get("booted_at") or 0)
    changed_at = int(raw.get("status_mtime") or 0) or int(raw.get("at") or 0)
    return not (booted_at and changed_at and changed_at < booted_at)


def _codename(os_name, hostinfo):
    code = str(hostinfo.get("codename") or "").strip().lower()
    if code:
        return code
    ver = str(hostinfo.get("os_version") or "").strip()
    if os_name == "debian":
        m = re.match(r"^(\d+)", ver)
        return DEBIAN_CODENAMES.get(m.group(1), "") if m else ""
    if os_name == "ubuntu":
        m = re.match(r"^(\d{2}\.\d{2})", ver)
        return UBUNTU_CODENAMES.get(m.group(1), "") if m else ""
    return ""


def _deb_severity(urgency):
    u = clean_text(urgency, 40).lower()
    if u in ("unimportant", "ignored"):
        return "unimportant", "Unimportant", True
    if u in ("high",):
        return "high", "High", False
    if u in ("medium",):
        return "medium", "Medium", False
    if u in ("low",):
        return "low", "Low", False
    if u in ("critical",):
        return "critical", "Critical", False
    return "unknown", "Unknown", False


def _ubu_severity(sev):
    s = clean_text(sev, 40).lower()
    if s in ("negligible", "unimportant", "ignored", "none"):
        return "unimportant", "Negligible", True
    if s in SEVERITY_RANK and s != "unknown":
        return s, s.capitalize(), False
    return "unknown", "Unknown", False


def _ms_severity(sev, label):
    key = str(sev or "unknown").lower()
    if key == "important":
        key = "high"
    if key == "moderate":
        key = "medium"
    if key not in SEVERITY_RANK:
        key = "unknown"
    return key, clean_text(label, 30) or key.capitalize()


def _row(
    *,
    cve,
    summary,
    package,
    installed,
    fixed,
    severity,
    severity_label,
    state,
    admin,
    link,
    attacked_info,
    epss_pair,
    server_id,
    server_name,
    fixable,
    state_label="",
    note="",
):
    epss = None
    epss_pct = None
    if isinstance(epss_pair, list) and len(epss_pair) >= 2:
        epss, epss_pct = epss_pair[0], epss_pair[1]
    label = state_label or (
        STATE_LABELS[state] % admin if "%s" in STATE_LABELS[state] else STATE_LABELS[state]
    )
    return {
        "cve": cve,
        "summary": summary,
        "package": package,
        "installed": installed,
        "fixed": fixed,
        "severity": severity,
        "severity_label": severity_label,
        "state": state,
        "state_label": label,
        "note": note,
        "fixable": bool(fixable),
        "attacked": cve in attacked_info,
        "attacked_date": (attacked_info.get(cve) or {}).get("date", "") if attacked_info else "",
        "epss": epss,
        "epss_percentile": epss_pct,
        "link": link,
        "server_id": server_id,
        "server_name": server_name,
    }


def _kernel_numbers(ver):
    nums = [int(x) for x in re.findall(r"\d+", str(ver or ""))]
    return tuple(nums)


def _kernel_running_at_least(running, fixed):
    a, b = _kernel_numbers(running), _kernel_numbers(fixed)
    if not a or not b:
        return False
    n = max(len(a), len(b))
    a = list(a) + [0] * (n - len(a))
    b = list(b) + [0] * (n - len(b))
    return a >= b


def _assess_kernel(installed_ver, fixed, payload, ctx):
    """A kernel CVE counts for the running kernel; the newest package gives restart/wait."""
    host = (payload or {}).get("host") or {}
    running = str(host.get("kernel_running") or "").strip()
    installed_fixed = bool(installed_ver) and version_ge(installed_ver, fixed)
    if not running:
        if not installed_fixed:
            return "waiting"
        return "restart" if ctx["kernel_reboot"] else ""
    if not ctx["kernel_reboot"]:
        if _kernel_running_at_least(running, fixed):
            return ""
        return "" if installed_fixed else "waiting"
    if _kernel_running_at_least(running, fixed):
        return ""
    return "restart" if installed_fixed else "waiting"


def _assess_version(source, installed_ver, fixed, payload, ctx, known, earlier=None):
    """Return 'waiting', 'restart' or '' (fixed)."""
    if not fixed:
        return ""
    if _is_kernel(source):
        return _assess_kernel(installed_ver, fixed, payload, ctx)
    if not installed_ver:
        return ""
    if version_lt(installed_ver, fixed):
        return "waiting"
    if version_ge(installed_ver, fixed):
        if known and _library_running(source, ctx, payload, installed_ver, fixed, earlier):
            return "restart"
        return ""
    return "waiting"


WINDOWS_BUILD_RE = re.compile(r"(\d+\.\d+\.\d+(?:\.\d+)?)")


def windows_build_of(payload):
    w = (payload or {}).get("windows") or {}
    info = (payload or {}).get("host") or {}
    for text in (w.get("version"), info.get("os_version"), w.get("build")):
        m = WINDOWS_BUILD_RE.search(str(text or ""))
        if m:
            return ".".join(m.group(1).split(".")[:3])
    return ""


def server_context(host, snap, now=0):
    """A plain server record from one patch host + its latest snapshot."""
    host = host or {}
    payload = (snap or {}).get("payload") or {}
    info = payload.get("host") or {}
    host_id = str(host.get("id") or "")
    os_name = str(info.get("os") or "").strip().lower()
    if host.get("kind") == "windows" or host.get("transport") == "app":
        os_name = "windows"
    name = clean_text(host.get("name") or info.get("hostname") or host_id, 80)
    codename = _codename(os_name, info)
    build = windows_build_of(payload) if os_name == "windows" else ""
    ok = bool(snap and snap.get("ok", True))
    error = ""
    checked_at = int((snap or {}).get("ts") or (snap or {}).get("checked_at") or 0)
    if not snap:
        error = "Not checked yet"
    elif not ok:
        error = clean_text((snap or {}).get("error") or "The check failed", 200)
    installed, known, _pending = installed_facts(payload)
    waiting_only = os_name in ("debian", "ubuntu") and not known
    installed_known = (
        known if os_name in ("debian", "ubuntu") else bool(build) if os_name == "windows" else False
    )
    if os_name not in ("debian", "ubuntu", "windows"):
        reason = (snap or {}).get("payload", {}).get("unsupported_reason")
        error = error or str(reason or "not a supported distribution")
    return {
        "host_id": host_id,
        "name": name or host_id,
        "os": os_name,
        "os_version": clean_text(info.get("os_version"), 80),
        "codename": codename,
        "checked_at": checked_at,
        "ok": ok,
        "error": error,
        "payload": payload,
        "installed_known": installed_known,
        "waiting_only": waiting_only,
        "windows_build": build,
        "proxmox": bool(info.get("proxmox")),
        "kind": str(host.get("kind") or ""),
        "supported": bool(payload.get("supported", True)),
        "unsupported_reason": str(payload.get("unsupported_reason") or ""),
    }


FOREIGN_SOURCE_RE = re.compile(
    r"^(docker-ce|docker-ce-cli|containerd\.io|docker-buildx-plugin|docker-compose-plugin|"
    r"proxmox|pve-|raspberrypi|rpi-|linux-raspi)"
)
PROXMOX_SOURCE_RE = re.compile(r"^(proxmox|pve-|pve$|qemu-server$)")


def _kernel_elsewhere(server, installed):
    payload = server.get("payload") or {}
    host = payload.get("host") or {}
    running = str(host.get("kernel_running") or "").lower()
    if any(x in running for x in ("+rpt", "-rpi", "-raspi", "-pve", ".pve")):
        return True
    if any(x in running for x in ("raspi", "raspberry")):
        return True
    if server.get("proxmox") and any(
        _is_kernel(src) or src.startswith(("proxmox", "pve-")) for src in installed
    ):
        return True
    if any(
        src.startswith(("proxmox-kernel", "pve-kernel", "raspberrypi-kernel", "linux-raspi"))
        for src in installed
    ):
        return True
    return bool(server.get("proxmox"))


def _origin_is_official(origin, os_name):
    text = str(origin or "").strip().lower()
    if not text:
        return False
    if any(
        x in text
        for x in (
            "docker",
            "proxmox",
            "raspberry",
            "launchpad",
            "ppa.",
            "microsoft",
            "nodesource",
            "caddy",
            "cloudsmith",
            "packagecloud",
            "fury",
            "repo.",
            "repos.",
        )
    ):
        return False
    return bool(os_name in text or "debian" in text or "ubuntu" in text)


def _foreign_package_sources(server, installed, known_sources):
    """Installed sources from other origins (docker-ce and such) not covered by the distro list."""
    payload = server.get("payload") or {}
    raw_inst = payload.get("installed")
    raw: dict[str, Any] = raw_inst if isinstance(raw_inst, dict) else {}
    os_name = str(server.get("os") or "").lower()
    stated: set[str] = set()
    for name in raw.get("foreign") or []:
        src = clean_name(name)
        if src:
            stated.add(src)
    origins = raw.get("origins")
    if isinstance(origins, dict):
        for src, origin in origins.items():
            name = clean_name(src)
            if not name:
                continue
            if not _origin_is_official(origin, os_name):
                stated.add(name)
    for item in raw.get("packages") or []:
        if isinstance(item, dict) and item.get("origin"):
            name = clean_name(item.get("source") or item.get("name"))
            if name and not _origin_is_official(item["origin"], os_name):
                stated.add(name)
    out: set[str] = set()
    for src in installed:
        if src in known_sources or _is_kernel(src):
            continue
        if (
            src in stated
            or FOREIGN_SOURCE_RE.match(src)
            or (server.get("proxmox") and PROXMOX_SOURCE_RE.match(src))
        ):
            out.add(src)
    return out


def _uncovered_facts(server, installed, known_sources):
    kernel_elsewhere = _kernel_elsewhere(server, installed)
    foreign = _foreign_package_sources(server, installed, known_sources)
    parts = []
    if kernel_elsewhere:
        parts.append("not covered by Debian's list")
    if foreign:
        parts.append("not covered: %d package%s" % (len(foreign), "" if len(foreign) == 1 else "s"))
    return {
        "uncovered_kernel": bool(kernel_elsewhere),
        "uncovered_packages": len(foreign),
        "not_covered": "; ".join(parts),
    }


def _ubuntu_data(entry, codename):
    """{source: {cve: ...}} from a stored Ubuntu list (wrapped, or bare as older ones were)."""
    if isinstance(entry, dict) and (entry.get("key") == "ubuntu:%s" % codename or "coverage" in entry):
        entry = entry.get("data") or {}
    return entry if isinstance(entry, dict) else {}


def match_server(server, lists, feeds, now):
    """Match one server dict (from CvesService.server_context) to parsed lists."""
    rows: list[dict[str, Any]] = []
    unimportant: set[str] = set()
    undetermined: set[str] = set()
    summary_map: dict[str, str] = {}
    host_id, name = server["host_id"], server["name"]
    os_name, codename = server["os"], server["codename"]
    payload = server.get("payload") or {}
    installed, known, pending = installed_facts(payload)
    earlier = earlier_versions(payload)
    ctx = _restart_context(payload)
    cisa = feeds.get("cisa") or {}
    epss = feeds.get("epss") or {}
    distro = DISTRO_NAME.get(os_name, os_name.capitalize() or "distribution")
    kernel_elsewhere = _kernel_elsewhere(server, installed)

    def add(cve, package, installed_ver, fixed, sev, label, state, link, fixable, state_label="", note=""):
        rows.append(
            _row(
                cve=cve,
                summary=summary_map.get(cve, ""),
                package=package,
                installed=installed_ver,
                fixed=fixed,
                severity=sev,
                severity_label=label,
                state=state,
                admin=distro,
                link=link,
                attacked_info=cisa,
                epss_pair=epss.get(cve),
                server_id=host_id,
                server_name=name,
                fixable=fixable,
                state_label=state_label,
                note=note,
            )
        )

    if os_name == "debian":
        entry = lists.get("debian") or {}
        db = entry.get("data") or {} if isinstance(entry, dict) else {}
        if not isinstance(db, dict):
            db = {}
        for source, installed_ver in installed.items():
            if kernel_elsewhere and _is_kernel(source):
                continue
            if server.get("proxmox") and PROXMOX_SOURCE_RE.match(source):
                continue
            ev = db.get(source)
            if not ev:
                continue
            for cve, entry in ev.items():
                rel = (entry.get("releases") or {}).get(codename)
                if not rel:
                    continue
                sev, label, ignorable = _deb_severity(rel.get("urgency"))
                if ignorable:
                    unimportant.add(cve)
                    continue
                status = str(rel.get("status") or "").lower()
                fixed = str(rel.get("fixed") or "")
                valid_fixed = valid_version(fixed) and fixed != "0"
                summary_map[cve] = entry.get("description") or summary_map.get(cve, "")
                link = "https://security-tracker.debian.org/tracker/%s" % cve
                if status == "resolved":
                    if not valid_fixed:
                        continue  # fixed_version "0": the release was never affected
                    state = _assess_version(source, installed_ver, fixed, payload, ctx, known, earlier)
                    if state:
                        add(cve, source, installed_ver, fixed, sev, label, state, link, state == "waiting")
                elif status == "undetermined":
                    undetermined.add(cve)
                elif status == "open":
                    nodsa = bool(rel.get("nodsa"))
                    reason = ""
                    if nodsa:
                        parts_n = [clean_text(rel.get("nodsa_text"), 160)]
                        why = clean_text(rel.get("nodsa_reason"), 80)
                        if why:
                            parts_n.append("(%s)" % why)
                        reason = " ".join(x for x in parts_n if x)
                    if nodsa:
                        add(
                            cve,
                            source,
                            installed_ver,
                            "",
                            sev,
                            label,
                            "no_fix",
                            link,
                            False,
                            state_label="Debian fixes this later or not at all",
                            note=reason,
                        )
                    else:
                        add(cve, source, installed_ver, "", sev, label, "no_fix", link, False)
    elif os_name == "ubuntu":
        ub = _ubuntu_data((lists.get("ubuntu") or {}).get(codename) or {}, codename)
        for source, installed_ver in installed.items():
            ev = ub.get(source)
            if not ev:
                continue
            for cve, entry in ev.items():
                sev, label, ignorable = _ubu_severity(entry.get("severity"))
                if ignorable:
                    unimportant.add(cve)
                    continue
                fixed = str(entry.get("fixed") or "")
                summary_map[cve] = entry.get("description") or summary_map.get(cve, "")
                link = "https://ubuntu.com/security/%s" % cve
                if not valid_version(fixed):
                    status = str(entry.get("status") or "").lower()
                    if status not in ("needed", "deferred", "ignored"):
                        continue
                    state_label = {
                        "needed": "no fix from Ubuntu yet",
                        "deferred": "Ubuntu fixes this later or not at all",
                        "ignored": "Ubuntu will not fix this",
                    }[status]
                    add(
                        cve,
                        source,
                        installed_ver,
                        "",
                        sev,
                        label,
                        "no_fix",
                        link,
                        False,
                        state_label=state_label,
                    )
                    continue
                state = _assess_version(source, installed_ver, fixed, payload, ctx, known, earlier)
                if state:
                    add(cve, source, installed_ver, fixed, sev, label, state, link, state == "waiting")
    elif os_name == "windows":
        build = server.get("windows_build") or ""
        entry = lists.get("windows") or {}
        if isinstance(entry, dict) and (entry.get("key") == "windows" or "coverage" in entry):
            wd_all = entry.get("data") or {}
        else:
            wd_all = entry
        wd = (wd_all if isinstance(wd_all, dict) else {}).get(build) or {}
        inst = build_tuple_safe(build)
        for cve, entry in wd.items():
            sev, label = _ms_severity(entry.get("severity"), entry.get("severity_label"))
            summary_map[cve] = entry.get("summary") or ""
            link = "https://msrc.microsoft.com/update-guide/vulnerability/%s" % cve
            fixes = [f for f in entry.get("fixes") or [] if isinstance(f, dict) and f.get("fixed")]
            good = sorted(
                (f for f in fixes if build_tuple_safe(f["fixed"]) > inst),
                key=lambda f: (
                    0 if str(f.get("subtype") or "").lower() == "security update" else 1,
                    build_tuple_safe(f["fixed"]),
                ),
            )
            if good:
                fix = good[0]
                kb = fix.get("kb") or ""
                fixed_label = ("%s (%s)" % (kb, fix["fixed"])).strip()
                add(cve, "Windows", build, fixed_label, sev, label, "waiting", link, True)
            elif fixes:
                continue  # installed build already has a fix
            else:
                add(cve, "Windows", build, "", sev, label, "no_fix", link, False)

    rows.sort(key=row_sort_key)
    cves = {r["cve"] for r in rows}
    totals = {
        "open": len(cves),
        "fixable": len({r["cve"] for r in rows if r["state"] == "waiting"}),
        "attacked": len({r["cve"] for r in rows if r["attacked"]}),
        "no_fix": len({r["cve"] for r in rows if r["state"] == "no_fix"}),
        "restart": len({r["cve"] for r in rows if r["state"] == "restart"}),
        "unimportant": len(unimportant - cves),  # one package's low rating never hides another's
        "undetermined": len(undetermined),
    }
    return rows, totals


def build_tuple_safe(build):
    parts = []
    for p in str(build or "").split("."):
        if p.isdigit():
            parts.append(int(p))
        else:
            break
    while len(parts) < 4:
        parts.append(0)
    return tuple(parts[:4])


def row_sort_key(row):
    attacked = 0 if row.get("attacked") else 1
    fixable = 0 if row.get("fixable") else 1
    sev = -SEVERITY_RANK.get(row.get("severity"), 0)
    epss = -(float(row.get("epss")) if row.get("epss") is not None else -1.0)
    return (
        attacked,
        fixable,
        sev,
        epss,
        str(row.get("cve") or ""),
        str(row.get("server_name") or ""),
        str(row.get("package") or ""),
    )


def eol_for(server, eol_products):
    if not isinstance(eol_products, dict):
        return None
    os_name = server.get("os") or ""
    product = "debian" if os_name == "debian" else "ubuntu" if os_name == "ubuntu" else ""
    if server.get("proxmox") and "proxmox-ve" in eol_products:
        product = "proxmox-ve"
    if os_name == "windows":
        product = "windows"
    table = ((eol_products.get(product) or {}).get("data") or {}).get("releases") or {}
    if not table:
        return None
    version = str(server.get("os_version") or "").lower()
    code = str(server.get("codename") or "").lower()
    match = None
    for rel in table.values():
        if not isinstance(rel, dict):
            continue
        rname = str(rel.get("name") or "").lower()
        cname = str(rel.get("codename") or "").lower().split(" ")[0]
        if product in ("debian", "ubuntu") and (
            (code and cname == code) or (rname and re.match(r"^%s(?:\b|[ .])" % re.escape(rname), version))
        ):
            match = rel
            break
    if not match:
        return None
    return {
        "product": product,
        "release": match.get("name", ""),
        "label": match.get("label", ""),
        "date": match.get("eol", ""),
        "past": bool(match.get("is_eol")),
    }


def _list_coverage(entry, kind, codename=""):
    if not isinstance(entry, dict):
        return {}
    if kind == "ubuntu":
        is_wrapper = entry.get("key") == "ubuntu:%s" % codename or "coverage" in entry
    elif kind == "windows":
        is_wrapper = entry.get("key") == "windows" or "coverage" in entry
    else:
        is_wrapper = True
    if not is_wrapper:
        return {}
    coverage = entry.get("coverage")
    return coverage if isinstance(coverage, dict) else {}


def _missing_coverage(server, lists, installed):
    """(missing packages, total packages, whole list covers none of this server)."""
    os_name = server.get("os") or ""
    if not server.get("ok"):
        return 0, 0, False
    if os_name == "debian":
        entry = lists.get("debian") or {}
        coverage = _list_coverage(entry, "debian")
        covered_pkgs = {str(x) for x in coverage.get("packages") or []}
        covered_rels = {str(x) for x in coverage.get("releases") or []}
        total = len(installed)
        if not total:
            return 0, 0, False
        if not server.get("codename") or server.get("codename") not in covered_rels:
            missing = total
        else:
            missing = sum(1 for pkg in installed if pkg not in covered_pkgs)
        return missing, total, missing == total
    if os_name == "ubuntu":
        code = server.get("codename") or ""
        entry = ((lists.get("ubuntu") or {}).get(code) if code else None) or {}
        coverage = _list_coverage(entry, "ubuntu", code)
        covered_pkgs = {str(x) for x in coverage.get("packages") or []}
        total = len(installed)
        if not total:
            return 0, 0, False
        missing = sum(1 for pkg in installed if pkg not in covered_pkgs)
        return missing, total, missing == total
    if os_name == "windows":
        build = server.get("windows_build") or ""
        if not build:
            return 0, 0, False
        entry = lists.get("windows") or {}
        coverage = _list_coverage(entry, "windows")
        covered_builds = {str(x) for x in coverage.get("builds") or []}
        if build not in covered_builds:
            return 1, 1, True
        return 0, 0, False
    return 0, 0, False


def match_one(server, lists, feeds, eol_products, now):
    installed, _known, _pending = installed_facts(server.get("payload") or {})
    known_sources: set[str] = set()
    if server.get("os") == "debian":
        known_sources = set(((lists.get("debian") or {}).get("data") or {}).keys())
    elif server.get("os") == "ubuntu":
        code = server.get("codename") or ""
        entry = (lists.get("ubuntu") or {}).get(code) or {}
        known_sources = set(_ubuntu_data(entry, code).keys())
    uncovered = (
        _uncovered_facts(server, installed, known_sources)
        if server.get("ok")
        else {
            "uncovered_kernel": False,
            "uncovered_packages": 0,
            "not_covered": "",
        }
    )
    base = {
        "host_id": server["host_id"],
        "name": server["name"],
        "os": server["os"],
        "os_version": server.get("os_version", ""),
        "codename": server.get("codename", ""),
        "checked_at": int(server.get("checked_at") or 0),
        "ok": bool(server.get("ok")),
        "error": server.get("error", ""),
        "installed_known": bool(server.get("installed_known")),
        "waiting_only": bool(server.get("waiting_only")),
        "windows_build": server.get("windows_build", ""),
        "kind": server.get("kind", ""),
        "supported": bool(server.get("supported", True)),
        "unsupported_reason": server.get("unsupported_reason", ""),
        "not_checked": False,
        "not_checked_packages": 0,
        "eol": eol_for(server, eol_products),
        **uncovered,
    }
    zero = {
        "open": 0,
        "fixable": 0,
        "attacked": 0,
        "no_fix": 0,
        "restart": 0,
        "unimportant": 0,
        "undetermined": 0,
    }
    rows: list[dict[str, Any]] = []
    totals: dict[str, int] = dict(zero)
    if not server.get("ok"):
        pass
    elif server["os"] not in ("debian", "ubuntu", "windows"):
        if server.get("kind") == "local" and not server.get("supported", True):
            base["error"] = "To check it, add it as a server"
        elif server.get("supported", True) is False:
            base["error"] = (
                base["error"] or server.get("unsupported_reason") or "not a supported distribution"
            )
        else:
            base["error"] = base["error"] or "no CVE list for %s" % (server["os"] or "this system")
    elif server["os"] == "windows" and not server.get("windows_build"):
        base["error"] = "Update the OpsDesk app on this PC to check its CVEs"
    elif server["os"] in ("debian", "ubuntu") and not server.get("codename"):
        base["error"] = "%s release is not known" % server["os"].capitalize()
    else:
        missing, _total, whole = _missing_coverage(server, lists, installed)
        if whole:
            base["not_checked"] = True
            base["error"] = "CVEs not checked yet"
            if server["os"] != "windows":
                base["not_checked_packages"] = missing
                note = "%d package%s not checked yet" % (missing, "" if missing == 1 else "s")
                base["not_covered"] = "; ".join(x for x in (base.get("not_covered") or "", note) if x)
        else:
            rows, totals = match_server(server, lists, feeds, now)
            if missing:
                base["not_checked_packages"] = missing
                note = "%d package%s not checked yet" % (missing, "" if missing == 1 else "s")
                base["not_covered"] = "; ".join(x for x in (base.get("not_covered") or "", note) if x)
    base["totals"] = totals
    return base, rows


def match_all(servers, lists, feeds, eol_products, now):
    out_servers: list[dict[str, Any]] = []
    items: list[dict[str, Any]] = []
    for server in servers:
        base, rows = match_one(server, lists, feeds, eol_products, now)
        out_servers.append(base)
        items.extend(rows)
    items.sort(key=row_sort_key)
    return out_servers, items
