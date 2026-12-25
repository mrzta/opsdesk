"""Plain security check-up findings for one server or for OpsDesk itself (pure, Flask-free).

`check(facts)` takes the facts the web layer and the helper gathered and returns a list of
{id, tone: bad|warn|ok|unknown, title, detail, why, how, fix?}. A missing fact is `unknown`,
never `ok`; one-click fixes are named by `fix` (core/security_center.py, FIXES);
`undo` marks one that is on.
See docs/ARCHITECTURE.md, "Security check-up".
"""

from typing import Any

RISKY_PORTS = {
    111: (
        "rpcbind",
        "rpcbind is the helper for NFS file sharing; anything that answers it on every address is "
        "exposed to the network.",
        "If NFS is not used, turn rpcbind off with the one-click fix.",
    ),
    3306: (
        "MySQL database",
        "A database should not answer on every address.",
        "Bind it to localhost or a private address.",
    ),
    5432: (
        "PostgreSQL database",
        "A database should not answer on every address.",
        "Bind it to localhost or a private address.",
    ),
    6379: (
        "Redis cache",
        "Redis is usually trusted only on the same machine.",
        "Bind it to localhost or a private address.",
    ),
    9200: (
        "Elasticsearch",
        "Elasticsearch has no password by default and should not answer everywhere.",
        "Bind it to localhost or put a firewall in front.",
    ),
    11211: (
        "Memcached",
        "Memcached has no password and should not answer everywhere.",
        "Bind it to localhost or a private address.",
    ),
    27017: (
        "MongoDB",
        "A database should not answer on every address.",
        "Bind it to localhost or require sign-in.",
    ),
    5900: (
        "VNC remote desktop",
        "VNC gives remote control of a desktop, and older VNC servers are weak.",
        "Tunnel it over SSH or turn it off when unused.",
    ),
    445: (
        "SMB file sharing",
        "SMB file sharing on every address is a frequent target.",
        "Allow it only on the LAN or turn it off.",
    ),
    2049: (
        "NFS file sharing",
        "NFS trusts the addresses it is asked from, so it should not answer everywhere.",
        "Allow it only on trusted addresses or turn it off.",
    ),
}


def _f(fid: str, tone: str, title: str, detail: str, why: str, how: str, fix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": fid,
        "tone": tone,
        "title": title,
        "detail": detail,
        "why": why,
        "how": how,
    }
    if fix:
        out["fix"] = fix
    return out


def _unknown(fid: str, title: str, detail: str, why: str, how: str) -> dict[str, Any]:
    return _f(fid, "unknown", title, detail, why, how)


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _self_findings(facts: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    two_factor = facts.get("two_factor")
    if two_factor is False:
        out.append(
            _f(
                "opsdesk_2fa",
                "warn",
                "Two-factor sign-in is off",
                "The admin account signs in with a password only.",
                "A stolen or guessed password is then enough to manage every server.",
                "Turn on two-factor sign-in in Settings, Security.",
            )
        )
    elif two_factor is True:
        out.append(
            _f(
                "opsdesk_2fa",
                "ok",
                "Two-factor sign-in is on",
                "The admin account asks for a second step after the password.",
                "A stolen password alone cannot open the admin page.",
                "Nothing to do.",
            )
        )
    hardening = facts.get("hardening")
    if isinstance(hardening, dict):
        checks = hardening.get("checks") or []
        if not hardening.get("applicable", False) and not checks:
            return out
        for c in checks:
            if not isinstance(c, dict):
                continue
            cid = str(c.get("id") or "check")
            state = str(c.get("state") or "ok")
            tone = "warn" if state == "warn" else "ok" if state == "ok" else "unknown"
            out.append(
                _f(
                    "hardening_" + cid,
                    tone,
                    str(c.get("label") or "Container check"),
                    str(c.get("detail") or ""),
                    "This keeps the OpsDesk app itself contained if something goes wrong.",
                    str(c.get("detail") or "Nothing to do.") if tone != "ok" else "Nothing to do.",
                )
            )
    elif hardening is None:
        out.append(
            _unknown(
                "hardening_unknown",
                "How OpsDesk is confined could not be checked",
                "The app could not read how its container is confined.",
                "A confined app limits the damage if it is attacked.",
                "Check that the helper is running, then open this page again.",
            )
        )
    return out


def _crowdsec_findings(security: dict[str, Any], now: int = 0) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    cs = security.get("crowdsec")
    if not isinstance(cs, dict):
        return out
    running = cs.get("running")
    if running is False:
        out.append(
            _f(
                "crowdsec_stopped",
                "bad",
                "CrowdSec is not running",
                "The CrowdSec service is stopped, so it is not watching or blocking attacks.",
                "Automated attacks continue without anything blocking them.",
                "Start the CrowdSec service and check why it stopped.",
            )
        )
    elif running is None:
        out.append(
            _unknown(
                "crowdsec_stopped",
                "Whether CrowdSec is running could not be checked",
                "The service manager did not say whether CrowdSec is running.",
                "Stopped CrowdSec would not watch logs or block attacks.",
                "Check that systemctl works on this server and that CrowdSec is installed.",
            )
        )
    blocker = _as_dict(cs.get("blocker"))
    bname = str(blocker.get("name") or "")
    brunning = blocker.get("running")
    stale = blocker.get("stale")
    if not bname:
        out.append(
            _f(
                "crowdsec_blocker",
                "bad",
                "CrowdSec has no firewall blocker",
                "CrowdSec can take decisions, but nothing is applying them to the firewall.",
                "Decisions that are never applied block no one.",
                "Install a CrowdSec firewall bouncer on this server.",
            )
        )
    else:
        if brunning is False:
            out.append(
                _f(
                    "crowdsec_blocker",
                    "bad",
                    "CrowdSec's firewall blocker is not running",
                    "The blocker %s is stopped, so CrowdSec's decisions are not blocking traffic." % bname,
                    "Attacks are seen and recorded but still reach the server.",
                    "Start the firewall blocker and check why it stopped.",
                )
            )
        elif brunning is None:
            out.append(
                _unknown(
                    "crowdsec_blocker",
                    "Whether CrowdSec's blocker is running could not be checked",
                    "The service manager did not report on the firewall blocker %s." % bname,
                    "A stopped blocker lets attacks through.",
                    "Check that systemctl works on this server and that the blocker is installed.",
                )
            )
        if stale:
            last = int(blocker.get("last_pull") or 0)
            detail = (
                "The blocker has not pulled decisions for more than 5 minutes."
                if last
                else "The blocker has never reported pulling decisions."
            )
            out.append(
                _f(
                    "crowdsec_blocker_stale",
                    "bad",
                    "CrowdSec's blocker has not pulled new decisions",
                    detail,
                    "New bans do not reach the firewall while the blocker is out of date.",
                    "Check that the blocker is running and can reach CrowdSec.",
                )
            )
    watching = _as_list(cs.get("watching"))
    for i, w in enumerate(watching[:20]):
        if not isinstance(w, dict) or not w.get("problem"):
            continue
        source = str(w.get("source") or "a watched log")
        out.append(
            _f(
                "crowdsec_watch_%d" % i,
                "warn",
                "CrowdSec stopped reading %s" % source,
                "The watched file is missing or has not been written for 7 days.",
                "Attacks in a log CrowdSec cannot read are not blocked.",
                "Check the file exists and that CrowdSec's log path is right.",
            )
        )
    if (
        running is True
        and bname
        and brunning is True
        and not stale
        and not any(w.get("problem") for w in watching if isinstance(w, dict))
    ):
        out.append(
            _f(
                "crowdsec",
                "ok",
                "CrowdSec is running and blocking",
                "CrowdSec is watching its logs and its blocker is pulling decisions.",
                "Automated attacks are blocked as soon as they are recognised.",
                "Nothing to do.",
            )
        )
    return out


def all_access_items(view: Any) -> list[dict[str, Any]]:
    """Every item in an access watch view, flattening its groups."""
    if not isinstance(view, dict):
        return []
    grouped_val = view.get("items")
    if not isinstance(grouped_val, dict):
        groups_val = view.get("groups")
        grouped_val = groups_val if isinstance(groups_val, dict) else {}
    out: list[dict[str, Any]] = []
    for rows in grouped_val.values():
        if not isinstance(rows, list):
            continue
        for row in rows:
            if isinstance(row, dict):
                out.append(row)
    return out


def unaccepted_access_items(view: Any) -> list[dict[str, Any]]:
    """New, non-volatile provider/check items not yet accepted (still to look at)."""
    return [
        it
        for it in all_access_items(view)
        if it.get("new")
        and not it.get("accepted")
        and not it.get("volatile")
        and str(it.get("risk") or "") in ("provider", "check")
    ]


def _provider_active(detail: Any) -> bool:
    text = str(detail or "").strip().lower()
    if not text:
        return False
    if any(
        x in text
        for x in ("not running", "inactive", "not active", "disabled", "state unknown", "not enabled")
    ):
        return False
    return "running" in text or "active" in text


def active_provider_items(security: Any) -> list[dict[str, Any]]:
    """Provider guest agents or remote tools that are present and running."""
    if not isinstance(security, dict):
        return []
    raw = security.get("access")
    if not isinstance(raw, dict):
        return []
    rows = raw.get("items")
    if not isinstance(rows, list):
        return []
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
    return [
        it
        for it in rows
        if isinstance(it, dict)
        and it.get("group") == "provider"
        and it.get("id") != "provider:cloud-init"
        and it.get("id") in fixed_ids
        and _provider_active(it.get("detail"))
    ]


HOST_TOOL_LOSSES = {
    "provider:qemu-guest-agent": (
        "QEMU guest agent lets the hosting provider run commands in the guest and reset passwords; "
        "without it, panel clean snapshots and password reset stop."
    ),
    "provider:open-vm-tools": (
        "VMware tools let the host run guest commands and coordinate shutdown and snapshots; "
        "without it, VMware panel actions and clean shutdowns may stop."
    ),
    "provider:hyperv-daemons": (
        "The Hyper-V guest daemons let the host exchange guest information, coordinate "
        "snapshots and copy files; "
        "without them, Hyper-V guest integration, clean snapshots and host-to-guest file copy stop."
    ),
    "provider:waagent": (
        "The Windows Azure Linux agent lets Azure run guest actions and manage passwords and settings; "
        "without it, Azure guest commands and password reset from the panel stop."
    ),
    "provider:google-guest-agent": (
        "The Google guest agent lets Google run guest actions and coordinate accounts and host settings; "
        "without it, Google guest commands and panel account operations stop."
    ),
    "provider:google-osconfig-agent": (
        "The Google OS config agent lets the provider apply OS configuration and run managed actions; "
        "without it, Google OS configuration and managed guest actions stop."
    ),
    "provider:amazon-ssm-agent": (
        "The Amazon SSM agent lets AWS run commands and collect guest data; "
        "without it, AWS SSM run commands and managed session access stop."
    ),
    "provider:oracle-cloud-agent": (
        "The Oracle Cloud agent lets Oracle run guest commands and manage OS services; "
        "without it, Oracle Cloud guest commands and OS management stop."
    ),
}


def _access_findings(
    security: dict[str, Any], access: Any, own_proxmox: str = "", local_host: bool = False
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    raw = security.get("access") if isinstance(security, dict) else None
    raw_ok = isinstance(raw, dict)
    checked = bool(
        raw_ok
        and isinstance(access, dict)
        and not access.get("never_checked")
        and int(access.get("seen_at") or 0) > 0
    )
    cloud_items = (
        [
            it
            for it in ((raw.get("items") or []) if isinstance(raw, dict) else [])
            if isinstance(it, dict)
            and it.get("id") == "provider:cloud-init"
            and _provider_active(it.get("detail"))
        ]
        if raw_ok
        else []
    )
    if cloud_items:
        out.append(
            _f(
                "access_cloud_init",
                "ok",
                "cloud-init runs provider instructions at start-up",
                "cloud-init can apply provider setup on this server. Removing it is not offered "
                "unless OpsDesk can prove the network, SSH keys and host name do not depend on it.",
                "Cloud-init may set up networking or access now, even though it is mainly a start-up tool.",
                "Keep cloud-init because OpsDesk cannot prove that network, SSH keys and the host name "
                "are independent.",
            )
        )
    if not checked:
        out.append(
            _unknown(
                "access_new",
                "Ways into this server have not been checked",
                "This server has not sent the list of ways into it yet.",
                "A new key, account or service could be added without OpsDesk noticing.",
                "Update opsdesk-remote on the server (Re-install, then Re-pin), then refresh it.",
            )
        )
    else:
        new_items = unaccepted_access_items(access)
        if new_items:
            names = [str(it.get("label") or it.get("id") or "a new way in")[:100] for it in new_items[:3]]
            more = len(new_items) - len(names)
            title = (
                "One way into this server is new"
                if len(new_items) == 1
                else "%d ways into this server are new" % len(new_items)
            )
            detail = "New: %s%s." % (
                ", ".join(names),
                " and %d more" % more if more > 0 else "",
            )
            out.append(
                _f(
                    "access_new",
                    "warn",
                    title,
                    detail,
                    "Someone or something added a way into this server; it stays unknown until you check it.",
                    "Look at Ways into this server below and say This is mine for the ones you know.",
                )
            )
        else:
            out.append(
                _f(
                    "access_new",
                    "ok",
                    "No new ways into this server",
                    "Every way into this server is known and accepted.",
                    "Nothing new appeared since the last check.",
                    "Nothing to do.",
                )
            )
    active = active_provider_items(security) if raw_ok else []
    names = [str(it.get("label") or it.get("id") or "a host tool")[:100] for it in active[:4]]
    if own_proxmox:
        if active:
            detail = "%s %s running and %s to your own Proxmox %s." % (
                ", ".join(names)
                + ((" and %d more" % (len(active) - len(names))) if len(active) > len(names) else ""),
                "is" if len(active) == 1 else "are",
                "belongs" if len(active) == 1 else "belong",
                own_proxmox,
            )
        else:
            detail = (
                "No provider guest agent or remote control tool is active; anything here belongs to "
                "your own Proxmox %s." % own_proxmox
            )
        out.append(
            _f(
                "access_provider",
                "ok",
                "Host tools belong to your own Proxmox %s" % own_proxmox,
                detail,
                "OpsDesk manages that Proxmox host, so these tools are yours, not a hosting provider's.",
                "Nothing to do.",
            )
        )
    elif local_host:
        detail = "This is the server OpsDesk itself runs on."
        if active:
            detail += " Host tools here: %s." % ", ".join(names)
        out.append(
            _f(
                "access_provider",
                "ok",
                "Host tools are on OpsDesk's own server",
                detail,
                "These tools belong to the machine OpsDesk runs on, not to a separate hosting provider.",
                "Nothing to do.",
            )
        )
    elif not raw_ok:
        out.append(
            _unknown(
                "access_provider",
                "Host tools could not be checked",
                "The server did not send its list of provider tools and guest agents.",
                "A provider tool could be able to run commands or reset passwords unnoticed.",
                "Update opsdesk-remote on the server (Re-install, then Re-pin), then refresh it.",
            )
        )
    elif active:
        more = len(active) - len(names)
        losses = []
        for item in active:
            ident = str(item.get("id") or "")
            sentence = HOST_TOOL_LOSSES.get(ident)
            if sentence:
                losses.append(sentence)
        out.append(
            _f(
                "access_provider",
                "warn",
                "Host tools can control this server",
                (
                    "%s %s running. %s"
                    % (
                        ", ".join(names),
                        "is" if len(active) == 1 else "are",
                        " ".join(losses)
                        if losses
                        else "These let the hosting provider or someone with host access run "
                        "commands on this server.",
                    )
                )
                + (
                    " %d more host tool%s are detected." % (more, "" if more == 1 else "s")
                    if more > 0
                    else ""
                )
                + " The provider can still reach disk and memory from outside.",
                "A guest agent or remote control tool gives the host a way in that does not use SSH.",
                "Remove the tools you do not use, or accept that the provider can manage this server.",
                fix="host_tools_remove",
            )
        )
    else:
        access = security.get("access") if isinstance(security, dict) else None
        rows = access.get("removed") if isinstance(access, dict) else None
        removed = [str(x)[:60] for x in rows[:8]] if isinstance(rows, list) else []
        out.append(
            _f(
                "access_provider",
                "ok",
                "No host tools are running",
                ("OpsDesk removed %s. " % ", ".join(removed) if removed else "")
                + "No provider guest agent or remote control tool is active on this server.",
                "The provider cannot use these tools to run commands or reset passwords here.",
                "Nothing to do.",
            )
        )
        if removed:
            out[-1]["undo"] = "host_tools_remove"
    return out


def check(facts: dict[str, Any]) -> list[dict[str, Any]]:
    """Findings for one server, or for OpsDesk itself when facts['self'] is true."""
    facts = facts or {}
    if facts.get("self"):
        return _self_findings(facts)
    security = facts.get("security")
    if not isinstance(security, dict) or not security:
        return [
            _unknown(
                "security_unknown",
                "The security check-up could not read this server",
                "The server did not send security facts in its last check.",
                "Without them nothing is known about its sign-in or open ports.",
                "Update the opsdesk-remote script on the server (Re-install, then Re-pin), then refresh it.",
            )
        ]
    out: list[dict[str, Any]] = []
    ports = security.get("ports")
    port_rows: list[Any] | None = ports if isinstance(ports, list) else None
    docker = _as_dict(security.get("docker"))
    rpc = _as_dict(security.get("rpcbind"))
    raw_ssh = security.get("ssh")
    ssh: dict[str, Any] | None = raw_ssh if isinstance(raw_ssh, dict) else None
    public = security.get("public_address")
    password_sign_in = bool(ssh and ssh.get("password"))
    password_only = list(ssh.get("password_only") or []) if ssh else []
    if ssh is None:
        out.append(
            _unknown(
                "ssh_unknown",
                "SSH sign-in settings could not be read",
                "The SSH server did not report its settings (missing or unreadable sshd).",
                "Password sign-in and root sign-in can then be on without OpsDesk knowing.",
                "Check that openssh-server is installed on the server and refresh it.",
            )
        )
    else:
        if ssh.get("password"):
            tone = "bad" if public else "warn"
            detail = "The SSH server accepts passwords for sign-in."
            if password_only:
                detail += " Accounts with a password and no SSH key: %s." % ", ".join(password_only[:8])
            if public:
                detail += " This server has a public address directly on it."
            out.append(
                _f(
                    "ssh_password",
                    tone,
                    "Password sign-in is allowed over SSH",
                    detail,
                    "Passwords can be guessed by automated attacks, and a key is much harder to steal.",
                    "Make sure every admin account has an SSH key, then turn off password sign-in with "
                    "the one-click fix.",
                    fix="ssh_keys_only",
                )
            )
        else:
            out.append(
                _f(
                    "ssh_password",
                    "ok",
                    "Password sign-in is off over SSH",
                    "The SSH server only accepts keys.",
                    "Automated password guessing cannot get in.",
                    "Nothing to do.",
                )
            )
        if password_only:
            out.append(
                _f(
                    "ssh_password_only",
                    "warn",
                    "%d account%s sign in with a password only"
                    % (len(password_only), "" if len(password_only) == 1 else "s"),
                    "Accounts with a password and no SSH key: %s." % ", ".join(password_only[:8]),
                    "Turning off password sign-in would lock these accounts out of SSH.",
                    "Give them an SSH key first, then turn off password sign-in.",
                )
            )
        root = str(ssh.get("root") or "")
        if root == "yes" and bool(ssh.get("password")):
            out.append(
                _f(
                    "ssh_root_password",
                    "bad",
                    "Root can sign in with a password over SSH",
                    "PermitRootLogin is yes, so the root account can use a password.",
                    "Root is the most powerful account and is guessed first.",
                    "Set PermitRootLogin to no or prohibit-password, and use a regular account with a key.",
                )
            )
        else:
            out.append(
                _f(
                    "ssh_root_password",
                    "ok",
                    "Root cannot sign in with a password",
                    "The root account does not accept a password over SSH.",
                    "The most powerful account is not exposed to password guessing.",
                    "Nothing to do.",
                )
            )
    fw = str(security.get("firewall") or "unknown")
    if fw == "opsdesk":
        lets_in = {str(x) for x in security.get("firewall_ports") or []}
        shut = sorted(
            {
                "%d (%s)" % (int(p.get("port") or 0), p.get("proto") or "tcp")
                for p in port_rows or []
                if "%s/%s" % (p.get("port"), p.get("proto")) not in lets_in
                and not (p.get("proto") == "udp" and int(p.get("port") or 0) >= 32768)  # chosen at random
            }
        )
        row = _f(
            "firewall",
            "ok",
            "A firewall is active",
            "OpsDesk's firewall lets in %s."
            % (", ".join(x.replace("/", " (") + ")" for x in sorted(lets_in)) or "nothing")
            + (
                " These also listen here but are closed from outside: %s." % ", ".join(shut[:12])
                if shut
                else ""
            ),
            "A firewall stops traffic to services you did not mean to expose.",
            "Nothing to do." if not shut else "Let those in too if they should be reachable from outside.",
            fix="firewall_on" if shut else "",
        )
        row["undo"] = "firewall_on"
        out.append(row)
    elif fw in ("ufw", "firewalld", "rules"):
        out.append(
            _f(
                "firewall",
                "ok",
                "A firewall is active",
                "The firewall is %s."
                % (
                    "ufw"
                    if fw == "ufw"
                    else "firewalld"
                    if fw == "firewalld"
                    else "rule-based (drop by default)"
                ),
                "A firewall stops traffic to services you did not mean to expose.",
                "Nothing to do.",
            )
        )
    elif fw == "none":
        open_ports = []
        if port_rows is not None:
            open_ports = sorted(
                {
                    "%d (%s)" % (int(p.get("port") or 0), p.get("proto") or "tcp")
                    for p in port_rows
                    if p.get("all_addresses")
                }
            )
        detail = "No firewall rules were found on the server."
        if open_ports:
            detail += " These ports answer on every address: %s." % ", ".join(open_ports[:12])
        out.append(
            _f(
                "firewall",
                "warn",
                "No firewall is active on this server",
                detail + " A router in front may still block them.",
                "Without a firewall, any service listening on every address is reachable from the network.",
                "OpsDesk can turn on a firewall that keeps SSH, the VPN and Docker working, with fail2ban to "
                "block repeated wrong sign-ins. It undoes itself if OpsDesk can no longer connect.",
                fix="firewall_on",
            )
        )
    else:
        out.append(
            _unknown(
                "firewall",
                "Whether a firewall is active could not be checked",
                "None of ufw, firewalld or iptables answered on the server.",
                "Without that answer open ports may be unprotected or already blocked.",
                "Check that one of those firewall tools is installed and refresh the server.",
            )
        )
    if port_rows is None:
        out.append(
            _unknown(
                "ports_unknown",
                "Open ports could not be read",
                "The ss tool did not answer on the server.",
                "A risky service could be listening without appearing here.",
                "Install iproute2 (ss) on the server and refresh it.",
            )
        )
    else:
        risky: dict[int, set[str]] = {}
        for p in port_rows:
            if not p.get("all_addresses"):
                continue
            port = int(p.get("port") or 0)
            if port in RISKY_PORTS:
                risky.setdefault(port, set()).add(str(p.get("program") or ""))
        if risky:
            for port, names in sorted(risky.items()):
                label, why, how = RISKY_PORTS[port]
                programs = ", ".join(sorted(n for n in names if n)) or label
                fix = ""
                if port == 111 and rpc.get("active") is not False and rpc.get("needed") is False:
                    fix = "rpcbind_off"
                    how = "Turn rpcbind off with the one-click fix, since nothing on this server needs it."
                out.append(
                    _f(
                        "risky_%d" % port,
                        "warn",
                        "%s (port %d) answers on every address" % (label, port),
                        "Port %d (%s) is listening on all addresses." % (port, programs),
                        why,
                        how,
                        fix=fix,
                    )
                )
        else:
            out.append(
                _f(
                    "risky_services",
                    "ok",
                    "No risky service answers on every address",
                    "None of the risky ports are listening on all addresses.",
                    "Services that are only on localhost or a private address are harder to reach.",
                    "Nothing to do.",
                )
            )
    api_open = docker.get("api_open")
    if api_open is True:
        out.append(
            _f(
                "docker_api",
                "bad",
                "The Docker control API is open on the network",
                "Docker is listening on a TCP port (2375 or 2376).",
                "Anyone who can reach the Docker API can control every container on the server.",
                "Turn off the Docker TCP socket, or firewall it off, and use the local socket instead.",
            )
        )
    elif api_open is False:
        out.append(
            _f(
                "docker_api",
                "ok",
                "The Docker control API is not open on the network",
                "Docker is not listening on a TCP address.",
                "Only local users can control Docker.",
                "Nothing to do.",
            )
        )
    else:
        out.append(
            _unknown(
                "docker_api",
                "Whether the Docker API is open could not be checked",
                "Open ports could not be read, so Docker's TCP port was not checked.",
                "An open Docker API can be used to take over the server.",
                "Check that ss works on the server and refresh it.",
            )
        )
    risky_containers = list(docker.get("risky") or [])
    if risky_containers:
        out.append(
            _f(
                "containers_extra_access",
                "ok",
                "%d container%s have extra access"
                % (len(risky_containers), "" if len(risky_containers) == 1 else "s"),
                "Containers that are privileged or mount the Docker socket: %s."
                % ", ".join(risky_containers[:12]),
                "These can affect the host if they are compromised; many stacks need it.",
                "This is information only: keep them updated and only use it on containers you trust.",
            )
        )
    raw_accounts = security.get("accounts")
    accounts: dict[str, Any] | None = raw_accounts if isinstance(raw_accounts, dict) else None
    if not isinstance(accounts, dict):
        out.append(
            _unknown(
                "accounts_unknown",
                "User accounts could not be checked",
                "The account database could not be read on the server.",
                "An extra administrator or an empty password would go unnoticed.",
                "Check that /etc/passwd can be read by root on the server and refresh it.",
            )
        )
    else:
        extra_uid0 = list(accounts.get("extra_uid0") or [])
        empty = list(accounts.get("empty_passwords") or [])
        if extra_uid0:
            out.append(
                _f(
                    "extra_uid0",
                    "bad",
                    "There are extra administrator accounts",
                    "Accounts with user id 0 besides root: %s." % ", ".join(extra_uid0[:8]),
                    "Every user id 0 account has full administrator rights.",
                    "Remove the extra account or give it a normal user id.",
                )
            )
        if empty:
            out.append(
                _f(
                    "empty_password",
                    "bad",
                    "Some accounts have an empty password",
                    "Accounts with no password: %s." % ", ".join(empty[:8]),
                    "Anyone can sign in to these accounts without a password.",
                    "Set a password or lock the account.",
                )
            )
        if not extra_uid0 and not empty:
            out.append(
                _f(
                    "accounts",
                    "ok",
                    "No extra administrators or empty passwords",
                    "Root is the only user id 0 account and no account has an empty password.",
                    "There is no quiet second administrator or passwordless account.",
                    "Nothing to do.",
                )
            )
    auto = True if facts.get("opsdesk_updates") else security.get("auto_updates")
    if auto is True:
        out.append(
            _f(
                "auto_updates",
                "ok",
                "Security updates install by themselves",
                "Automatic security updates are switched on.",
                "Fixes arrive without waiting for someone to log in.",
                "Nothing to do.",
            )
        )
    elif auto is False:
        out.append(
            _f(
                "auto_updates",
                "warn",
                "Security updates do not install by themselves",
                "Automatic security updates are off on this server.",
                "A known security hole can stay open until someone updates it by hand.",
                "Turn on automatic security updates, or use OpsDesk's update policy.",
                fix="security_auto_updates",
            )
        )
    else:
        out.append(
            _unknown(
                "auto_updates",
                "Whether security updates install by themselves could not be checked",
                "The package settings could not be read on this server.",
                "Updates may be waiting for someone to install them.",
                "Check that apt and unattended-upgrades are present, then refresh the server.",
            )
        )
    pending = facts.get("security_updates_waiting")
    if pending is None:
        pending = facts.get("pending_security")
    if pending is not None:
        n = int(pending or 0)
        if n > 0:
            out.append(
                _f(
                    "security_updates",
                    "warn",
                    "%d security update%s waiting" % (n, "" if n == 1 else "s"),
                    "The server has %d security update%s ready to install." % (n, "" if n == 1 else "s"),
                    "Uninstalled fixes leave known holes open.",
                    "Install them here, or review them first on the server's Updates tab.",
                    fix="security_updates",
                )
            )
        else:
            out.append(
                _f(
                    "security_updates",
                    "ok",
                    "No security updates are waiting",
                    "The last check found no pending security updates.",
                    "The server is not missing an offered security fix.",
                    "Nothing to do.",
                )
            )
    if facts.get("reboot_required") is not None:
        if facts.get("reboot_required"):
            out.append(
                _f(
                    "reboot_needed",
                    "warn",
                    "The server needs a reboot",
                    "Some installed updates only take effect after a restart.",
                    "Until then the old version is still running in memory.",
                    "Reboot when it suits you, from the server's Updates tab.",
                )
            )
        else:
            out.append(
                _f(
                    "reboot_needed",
                    "ok",
                    "No reboot is needed",
                    "No installed update is waiting for a restart.",
                    "Every installed update is already active.",
                    "Nothing to do.",
                )
            )
    f2b = _as_dict(security.get("fail2ban"))
    fail2ban_active = f2b.get("active") is True
    crowdsec_ok = isinstance(security.get("crowdsec"), dict) and bool(
        (security.get("crowdsec") or {}).get("running")
    )
    out += _crowdsec_findings(security, int(facts.get("now") or 0))
    if password_sign_in:
        if not crowdsec_ok and not fail2ban_active:
            out.append(
                _f(
                    "no_blocking",
                    "warn",
                    "Nothing is blocking repeated password guesses",
                    "Password sign-in is on, but neither CrowdSec nor fail2ban is blocking on this server.",
                    "Automated attacks can try passwords over and over.",
                    "OpsDesk can install fail2ban for you, or turn off password sign-in.",
                    fix="fail2ban_on",
                )
            )
        elif crowdsec_ok or fail2ban_active:
            out.append(
                _f(
                    "no_blocking",
                    "ok",
                    "Repeated password guesses are blocked",
                    "CrowdSec or fail2ban is blocking addresses that fail too often.",
                    "Automated password guessing is slowed down or stopped.",
                    "Nothing to do.",
                )
            )
            if f2b.get("ours"):
                out[-1]["undo"] = "fail2ban_on"
    out += _access_findings(
        security,
        facts.get("access"),
        own_proxmox=str(facts.get("own_proxmox") or ""),
        local_host=bool(facts.get("local_host")),
    )
    return out


# Aliases for callers that name the operation after what it returns.
evaluate = check
findings = check
