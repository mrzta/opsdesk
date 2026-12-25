# ruff: noqa: S104 - documentation addresses in display data

"""Made-up security facts and CrowdSec blocks for the demo (fake backend).

One server has CrowdSec and lively blocks, one has CrowdSec whose blocker stopped, one has no
CrowdSec and allows password sign-in, and one is all good. Bans, ignores and the two fixes
change this module's memory. Addresses are from the documentation ranges only.
"""

import copy
import time

_DAY = 86400
_state: dict[str, dict] = {}
_ignored: dict[str, set[str]] = {}


def _access_base() -> dict:
    return {
        "items": [
            {
                "group": "network",
                "id": "network:listen:sshd:tcp:22",
                "label": "Port 22 (tcp) is open: sshd",
                "detail": "sshd listens on port 22 (tcp)",
                "risk": "info",
            },
            {
                "group": "network",
                "id": "network:tunnel:wg0",
                "label": "Tunnel interface wg0",
                "detail": "WireGuard interface wg0",
                "risk": "info",
            },
            {
                "group": "keys",
                "id": "keys:root:opsdesk",
                "label": "SSH key for root",
                "detail": "type ssh-ed25519; fingerprint SHA256:demo; "
                "comment opsdesk-vpn-managed-hosts for root",
                "risk": "info",
            },
        ],
        "unknown": [],
    }


def _base() -> dict:
    return {
        "ssh": {"port": 22, "password": False, "root": "no", "password_only": []},
        "accounts": {"extra_uid0": [], "empty_passwords": []},
        "ports": [
            {"address": "0.0.0.0", "port": 22, "proto": "tcp", "program": "sshd", "all_addresses": True},
        ],
        "firewall": "ufw",
        "rpcbind": {"active": False, "needed": False},
        "docker": {"api_open": False, "risky": [], "containers": [], "containers_known": True},
        "auto_updates": True,
        "fail2ban": {"active": True, "jails": ["sshd"], "banned": 1},
        "crowdsec": None,
        "public_address": False,
        "access": _access_base(),
    }


def _cs_lively(now: int) -> dict:
    return {
        "version": "v1.6.8",
        "running": True,
        "blocker": {
            "name": "cs-firewall-bouncer",
            "running": True,
            "last_pull": now - 40,
            "stale": False,
        },
        "own_bans": 3,
        "community": 18420,
        "dropped_packets": 3821,
        "watching": [
            {"source": "/var/log/auth.log", "lines_read": 24180, "last_written": now - 20, "problem": False},
            {
                "source": "/var/log/nginx/access.log",
                "lines_read": 93012,
                "last_written": now - 5,
                "problem": False,
            },
        ],  # fmt: skip
    }


def _cs_stopped(now: int) -> dict:
    return {
        "version": "v1.6.8",
        "running": True,
        "blocker": {
            "name": "cs-firewall-bouncer",
            "running": False,
            "last_pull": now - 4200,
            "stale": True,
        },
        "own_bans": 2,
        "community": 18420,
        "dropped_packets": 0,
        "watching": [
            {"source": "/var/log/auth.log", "lines_read": 1120, "last_written": now - 4000, "problem": False},
        ],
    }


def _initial() -> dict[str, dict]:
    now = int(time.time())
    uk = _base()
    uk["access"]["items"].append(
        {
            "group": "provider",
            "id": "provider:qemu-guest-agent",
            "label": "QEMU guest agent",
            "detail": "Running; units: qemu-guest-agent.service",
            "risk": "provider",
        }
    )
    uk.update(
        {
            "public_address": True,
            "fail2ban": {"active": False, "jails": [], "banned": 0},
            "ports": [
                {"address": "0.0.0.0", "port": 22, "proto": "tcp", "program": "sshd",
                 "all_addresses": True},
                {"address": "0.0.0.0", "port": 443, "proto": "tcp", "program": "nginx",
                 "all_addresses": True},
            ],
            "crowdsec": _cs_lively(now),
        }
    )  # fmt: skip
    nas = _base()
    nas.update(
        {
            "firewall": "ufw",
            "fail2ban": {"active": False, "jails": [], "banned": 0},
            "crowdsec": _cs_stopped(now),
        }
    )
    pve = _base()
    pve.update(
        {
            "ssh": {"port": 22, "password": True, "root": "prohibit-password", "password_only": ["alice"]},
            "accounts": {"extra_uid0": [], "empty_passwords": []},
            "ports": [
                {"address": "0.0.0.0", "port": 22, "proto": "tcp", "program": "sshd",
                 "all_addresses": True},
                {"address": "0.0.0.0", "port": 111, "proto": "tcp", "program": "rpcbind",
                 "all_addresses": True},
                {"address": "0.0.0.0", "port": 111, "proto": "udp", "program": "rpcbind",
                 "all_addresses": True},
            ],
            "firewall": "none",
            "rpcbind": {"active": True, "needed": False},
            "auto_updates": False,
            "fail2ban": {"active": False, "jails": [], "banned": 0},
            "crowdsec": None,
        }
    )  # fmt: skip
    oldpi = _base()
    oldpi["public_address"] = False
    oldpi["fail2ban"] = {"active": True, "jails": ["sshd"], "banned": 0}
    local = _base()
    local["fail2ban"] = {"active": True, "jails": ["sshd"], "banned": 0}
    state = {"uk-vps": uk, "nas": nas, "pve": pve, "oldpi": oldpi, "local": local}
    state["_bans"] = {}
    state["_alerts"] = {}
    state["_undo"] = {}
    return state


def reset() -> None:
    """Start the demo again with fresh blocks and no edits."""
    global _state, _ignored
    _state = _initial()
    _ignored = {}
    _seed_blocks()


def _key(name: str) -> str:
    text = str(name or "").lower()
    for key in ("uk-vps", "nas", "pve", "oldpi"):
        if key in text:
            return key
    return "local"


def _ensure() -> dict[str, dict]:
    global _state
    if not _state:
        _state = _initial()
        _seed_blocks()
    return _state


def _seed_blocks() -> None:
    now = int(time.time())
    st = _ensure()
    st["_bans"]["uk-vps"] = [
        {
            "ip": "192.0.2.10",
            "scope": "Ip",
            "reason": "crowdsecurity/ssh-bf",
            "origin": "crowdsec",
            "until": now + 3600,
            "country": "DE",
            "network": "Example Hosting",
        },
        {
            "ip": "192.0.2.11",
            "scope": "Ip",
            "reason": "crowdsecurity/http-probing",
            "origin": "crowdsec",
            "until": now + 1800,
            "country": "NL",
            "network": "Example Transit",
        },
        {
            "ip": "198.51.100.21",
            "scope": "Ip",
            "reason": "manual-block",
            "origin": "cscli",
            "until": now + 86400,
            "country": "",
            "network": "",
        },
    ]
    st["_bans"]["nas"] = [
        {
            "ip": "198.51.100.40",
            "scope": "Ip",
            "reason": "crowdsecurity/ssh-bf",
            "origin": "crowdsec",
            "until": now + 2400,
            "country": "US",
            "network": "Example AS",
        },
        {
            "ip": "198.51.100.41",
            "scope": "Ip",
            "reason": "crowdsecurity/http-bad-user-agent",
            "origin": "crowdsec",
            "until": now + 1200,
            "country": "US",
            "network": "Example AS",
        },
    ]
    st["_alerts"]["uk-vps"] = [
        {
            "id": 4001,
            "ip": "192.0.2.10",
            "reason": "crowdsecurity/ssh-bf",
            "at": now - 300,
            "country": "DE",
            "network": "Example Hosting",
            "events": 14,
            "banned": True,
            "targets": [],
        },
        {
            "id": 4002,
            "ip": "192.0.2.11",
            "reason": "crowdsecurity/http-probing",
            "at": now - 120,
            "country": "NL",
            "network": "Example Transit",
            "events": 6,
            "banned": True,
            "targets": ["/admin", "/.env", "/wp-login.php"],
        },
        {
            "id": 4003,
            "ip": "192.0.2.12",
            "reason": "crowdsecurity/http-probing",
            "at": now - 86400,
            "country": "NL",
            "network": "Example Transit",
            "events": 3,
            "banned": False,
            "targets": ["/phpmyadmin"],
        },
    ]
    st["_alerts"]["nas"] = []
    _seed_both(st, now)


def _seed_both(st: dict, now: int) -> None:
    """For the Blocked addresses page: one address blocked on both machines, one still trying that
    CrowdSec only reports, and an older one."""

    def alert(ip: str, rule: str, ago: int, events: int, banned: bool, country: str, network: str) -> dict:
        seen = {"id": f"{ip}-{ago}", "ip": ip, "reason": f"crowdsecurity/{rule}", "at": now - ago}
        origin = {"country": country, "network": network, "targets": []}
        return {**seen, **origin, "events": events, "banned": banned}

    def block(ip: str, rule: str, left: int, country: str, network: str) -> dict:
        return {"ip": ip, "scope": "Ip", "reason": f"crowdsecurity/{rule}", "origin": "crowdsec",
                "until": now + left, "country": country, "network": network}  # fmt: skip

    for key, ago in (("uk-vps", 600), ("nas", 1500)):
        st["_bans"][key].append(block("203.0.113.50", "ssh-bf", 9000, "CN", "Example Cloud"))
        st["_alerts"][key].append(alert("203.0.113.50", "ssh-bf", ago, 8, True, "CN", "Example Cloud"))
        # The same address again and again: one row, with the tries added up.
        for n in range(4):
            when = ago + n * 3000
            st["_alerts"][key].append(
                alert("203.0.113.77", "ssh-time-based-bf_user-enum", when, 5, False, "RU", "Example Net")
            )
    v6 = "2001:db8:4f2a:91c::dead:beef"
    st["_bans"]["nas"].append(block(v6, "http-sensitive-files", 5400, "BR", "Example Fibre"))
    st["_alerts"]["uk-vps"].append(
        alert("198.51.100.90", "http-wordpress-scan", 3 * _DAY, 22, True, "FR", "Example Online")
    )


def _totals(alerts: list[dict]) -> dict:
    days: dict[str, int] = {}
    reasons: dict[str, int] = {}
    for a in alerts:
        ts = int(a.get("at") or 0)
        day = time.strftime("%Y-%m-%d", time.gmtime(ts)) if ts else "unknown"
        days[day] = days.get(day, 0) + 1
        reason = str(a.get("reason") or "unknown")
        reasons[reason] = reasons.get(reason, 0) + 1
    return {
        "days": [{"day": k, "count": v} for k, v in sorted(days.items())],
        "reasons": [
            {"reason": k, "count": v} for k, v in sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))[:20]
        ],
    }


def _summary(name: str) -> dict | None:
    st = _ensure()[_key(name)]
    cs = st.get("crowdsec")
    return copy.deepcopy(cs) if isinstance(cs, dict) else None


def _full(name: str) -> dict | None:
    key = _key(name)
    st = _ensure()
    cs = st[key].get("crowdsec")
    if not isinstance(cs, dict):
        return None
    bans = [dict(b) for b in st["_bans"].get(key, [])]
    alerts = [dict(a) for a in st["_alerts"].get(key, [])]
    cs["own_bans"] = len(bans)
    return {
        "present": True,
        **copy.deepcopy(cs),
        "bans": bans,
        "alerts": alerts,
        "totals": _totals(alerts),
        "ban_days": {
            "day": 7,
            "before": 4,
            "countries": [{"country": c, "count": n} for c, n in (("CN", 4), ("NL", 2), ("RU", 1))],
        },
        "checked_at": int(time.time()),
    }


def security_for(name: str) -> dict:
    """The security part of one demo server's check payload."""
    key = _key(name)
    st = _ensure()[key]
    out = copy.deepcopy(st)
    out["crowdsec"] = copy.deepcopy(st.get("crowdsec"))
    if isinstance(out.get("crowdsec"), dict):
        out["crowdsec"]["own_bans"] = len(_ensure()["_bans"].get(key, []))
    return out


def crowdsec_for(name: str) -> dict | None:
    return _full(name)


def lookup(name: str, ip: str) -> dict:
    key = _key(name)
    st = _ensure()
    if not isinstance(st[key].get("crowdsec"), dict):
        return {"ip": ip, "blocked": None, "present": False, "decisions": []}
    bans = [dict(b) for b in st["_bans"].get(key, []) if str(b.get("ip")) == str(ip)]
    return {"ip": ip, "blocked": bool(bans), "present": True, "decisions": bans}


def unban(name: str, ip: str) -> dict:
    key = _key(name)
    st = _ensure()
    if not isinstance(st[key].get("crowdsec"), dict):
        raise ValueError("CrowdSec is not installed on this server")
    before = len(st["_bans"].get(key, []))
    st["_bans"][key] = [b for b in st["_bans"].get(key, []) if str(b.get("ip")) != str(ip)]
    st[key]["crowdsec"]["own_bans"] = len(st["_bans"][key])
    return {"ok": True, "ip": ip, "removed": before - len(st["_bans"][key])}


def ban(name: str, ip: str, hours: int, reason: str) -> dict:
    key = _key(name)
    st = _ensure()
    if not isinstance(st[key].get("crowdsec"), dict):
        raise ValueError("CrowdSec is not installed on this server")
    now = int(time.time())
    st["_bans"].setdefault(key, []).append(
        {
            "ip": ip,
            "scope": "Ip",
            "reason": reason,
            "origin": "cscli",
            "until": now + int(hours) * 3600,
            "country": "",
            "network": "",
        }
    )
    st[key]["crowdsec"]["own_bans"] = len(st["_bans"][key])
    return {"ok": True, "ip": ip, "hours": int(hours), "reason": reason}


def fix_check(name: str, what: str) -> dict:
    key = _key(name)
    st = _ensure()[key]
    if what == "ssh_keys_only":
        ssh = st["ssh"]
        return {
            "ok": True,
            "what": "ssh_keys_only",
            "step": "check",
            "allowed": True,
            "reason": "",
            "changes": ["Turn off password sign-in over SSH"] if ssh.get("password") else [],
            "password_only": list(ssh.get("password_only") or []),
            "account": "root",
            "has_key": True,
            "include_ok": True,
            "marker_ok": True,
            "current_password": bool(ssh.get("password")),
        }
    if what == "rpcbind_off":
        rpc = st["rpcbind"]
        needed = rpc.get("needed")
        allowed = needed is False
        return {
            "ok": True,
            "what": "rpcbind_off",
            "step": "check",
            "allowed": allowed,
            "reason": "" if allowed else "NFS or another service needs rpcbind.",
            "changes": ["Turn off rpcbind and close port 111"] if rpc.get("active") else [],
            "active": rpc.get("active"),
            "needed": needed,
        }
    if what == "firewall_on":
        on = st["firewall"] == "opsdesk"
        new = ["Turn on a firewall that lets in only what answers today: 22 (tcp)", "Install fail2ban"]
        return {"allowed": True, "changes": [] if on else new}
    if what == "fail2ban_on":
        return {"allowed": True, "changes": [] if st["fail2ban"].get("active") else ["Install fail2ban"]}
    if what == "host_tools_remove" or what.startswith("host_tools_remove:"):
        fixed_ids = {
            "provider:qemu-guest-agent",
            "provider:open-vm-tools",
            "provider:hyperv-daemons",
            "provider:waagent",
            "provider:google-guest-agent",
            "provider:google-osconfig-agent",
            "provider:amazon-ssm-agent",
            "provider:oracle-cloud-agent",
        }
        exact = what.split(":", 1)[1] if what.startswith("host_tools_remove:") else ""
        active = [
            it
            for it in st["access"]["items"]
            if it.get("group") == "provider"
            and it.get("id") != "provider:cloud-init"
            and it.get("id") in fixed_ids
            and str(it.get("detail") or "").lower().startswith(("running", "active"))
            and (not exact or it.get("id") == "provider:" + exact)
        ]
        changes = []
        for it in active:
            changes.append("Remove %s and stop and mask its fixed unit names" % it["label"])
        if not changes:
            changes = ["No host tool is active"]
        return {
            "allowed": bool(active),
            "reason": "" if active else "No host tool is active here.",
            "changes": changes,
        }
    if what == "security_auto_updates":
        on = st.get("auto_updates") is True
        return {
            "allowed": True,
            "reason": "",
            "changes": []
            if on
            else [
                "Install unattended-upgrades if Debian/Ubuntu package installation is needed",
                "Turn on security-only automatic updates",
                "Keep automatic reboot off",
            ],
        }
    raise ValueError("unknown security fix")


def fix_apply(name: str, what: str) -> dict:
    key = _key(name)
    st = _ensure()
    server = st[key]
    if what == "ssh_keys_only":
        st["_undo"].setdefault(key, {})["ssh_keys_only"] = copy.deepcopy(server["ssh"])
        server["ssh"]["password"] = False
        if server["ssh"].get("root") == "yes":
            server["ssh"]["root"] = "no"
        return {
            "ok": True,
            "what": "ssh_keys_only",
            "step": "apply",
            "applied": True,
            "message": "Password sign-in is off; the change stays unless it is undone within 3 minutes.",
        }
    if what == "rpcbind_off":
        info = fix_check(name, "rpcbind_off")
        if not info["allowed"]:
            raise ValueError(info["reason"])
        st["_undo"].setdefault(key, {})["rpcbind_off"] = copy.deepcopy(server["rpcbind"])
        server["rpcbind"]["active"] = False
        server["ports"] = [p for p in server["ports"] if int(p.get("port") or 0) != 111]
        return {
            "ok": True,
            "what": "rpcbind_off",
            "step": "apply",
            "applied": True,
            "message": "rpcbind is off and port 111 is closed.",
        }
    if what in ("firewall_on", "fail2ban_on"):
        st["_undo"].setdefault(key, {})[what] = copy.deepcopy([server["firewall"], server["fail2ban"]])
        server["fail2ban"] = {"active": True, "jails": ["sshd", "recidive"], "banned": 0, "ours": True}
        if what == "firewall_on":
            server["firewall"] = "opsdesk"
            server["firewall_ports"] = ["%d/%s" % (p["port"], p["proto"]) for p in server["ports"]]
        return {"message": "The firewall is on." if what == "firewall_on" else "fail2ban is on."}
    if what == "host_tools_remove" or what.startswith("host_tools_remove:"):
        exact = what.split(":", 1)[1] if what.startswith("host_tools_remove:") else ""
        fixed_ids = {
            "provider:qemu-guest-agent",
            "provider:open-vm-tools",
            "provider:hyperv-daemons",
            "provider:waagent",
            "provider:google-guest-agent",
            "provider:google-osconfig-agent",
            "provider:amazon-ssm-agent",
            "provider:oracle-cloud-agent",
        }
        saved = copy.deepcopy(
            [
                it
                for it in server["access"]["items"]
                if it.get("group") == "provider"
                and it.get("id") != "provider:cloud-init"
                and it.get("id") in fixed_ids
                and str(it.get("detail") or "").lower().startswith(("running", "active"))
                and (not exact or it.get("id") == "provider:" + exact)
            ]
        )
        st["_undo"].setdefault(key, {})[what] = saved
        for it in server["access"]["items"]:
            if (
                it.get("group") == "provider"
                and it.get("id") != "provider:cloud-init"
                and it.get("id") in fixed_ids
                and str(it.get("detail") or "").lower().startswith(("running", "active"))
                and (not exact or it.get("id") == "provider:" + exact)
            ):
                it["detail"] = (
                    "Installed, not running; " + str(it.get("detail") or "").split(";", 1)[-1].strip()
                )
        server["access"]["removed"] = [str(it["label"]) for it in saved]
        return {
            "ok": True,
            "what": what,
            "step": "apply",
            "applied": True,
            "message": "Host tools are removed: package, process and unit checks are gone.",
        }
    if what == "security_auto_updates":
        st["_undo"].setdefault(key, {})[what] = server.get("auto_updates")
        server["auto_updates"] = True
        return {
            "ok": True,
            "what": what,
            "step": "apply",
            "applied": True,
            "message": "Security-only unattended upgrades are on; automatic reboot is off.",
        }
    raise ValueError("unknown security fix")


def fix_keep(name: str, what: str) -> dict:
    _ensure()
    return {"ok": True, "what": what, "step": "keep", "kept": True, "message": "The change is kept."}


def fix_undo(name: str, what: str) -> dict:
    key = _key(name)
    st = _ensure()
    server = st[key]
    saved = st["_undo"].get(key, {}).pop(what, None)
    if what == "ssh_keys_only":
        if isinstance(saved, dict):
            server["ssh"] = saved
        return {
            "ok": True,
            "what": what,
            "step": "undo",
            "undone": True,
            "message": "Password sign-in settings are back as they were.",
        }
    if what == "rpcbind_off":
        server["rpcbind"] = saved if isinstance(saved, dict) else {"active": True, "needed": False}
        if not any(int(p.get("port") or 0) == 111 for p in server["ports"]):
            server["ports"].append(
                {
                    "address": "0.0.0.0",
                    "port": 111,
                    "proto": "tcp",
                    "program": "rpcbind",
                    "all_addresses": True,
                }
            )
        return {"ok": True, "what": what, "step": "undo", "undone": True, "message": "rpcbind is back on."}
    if what in ("firewall_on", "fail2ban_on"):
        if saved:
            server["firewall"], server["fail2ban"] = saved
        return {"message": "It is off again."}
    if what == "host_tools_remove" or what.startswith("host_tools_remove:"):
        if isinstance(saved, list):
            server["access"].pop("removed", None)
            for item in saved:
                ident = item.get("id")
                found = next(
                    (it for it in server["access"]["items"] if it.get("id") == ident),
                    None,
                )
                if found is not None:
                    found["detail"] = item["detail"]
                else:
                    server["access"]["items"].append(item)
        return {
            "ok": True,
            "what": what,
            "step": "undo",
            "undone": True,
            "message": "The host tools are installed again and unit state is back as it was.",
        }
    if what == "security_auto_updates":
        if saved is not None:
            server["auto_updates"] = saved
        else:
            server["auto_updates"] = False
        return {
            "ok": True,
            "what": what,
            "step": "undo",
            "undone": True,
            "message": "Automatic security updates are off again.",
        }
    raise ValueError("unknown security fix")


def ignored(host_id: str) -> set[str]:
    _ensure()
    return set(_ignored.get(str(host_id), set()))


def set_ignored(host_id: str, finding: str, on: bool) -> None:
    _ensure()
    key = str(host_id)
    if on:
        _ignored.setdefault(key, set()).add(str(finding))
    else:
        _ignored.get(key, set()).discard(str(finding))
