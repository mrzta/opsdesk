"""Patching service: collection, dry runs, manual runs, policy application
and adopt — Flask-free, over the PatchStore and the helper port.

The pure parsers/policy rendering live in opsdesk/helper.py (with the other
parse_* helpers) and are re-exported here for the web layer and tests.
With the fake backend every op serves canned demo data (labelled "Demo data"
by the app banner) instead of calling the helper; the store still records it.
See docs/PATCHING.md.
"""

import base64
import concurrent.futures
import contextlib
import copy
import datetime
import hashlib
import ipaddress
import json
import logging
import os
import secrets
import threading
import time
from typing import Any, cast

from opsdesk import remote_hosts
from opsdesk.errors import HelperError
from opsdesk.formatting import ago
from opsdesk.helper import (  # noqa: F401 - re-exported pure patching functions
    HANDMADE_20AUTO,
    HANDMADE_52KEEP,
    HANDMADE_DOCKER_SH,
    HANDMADE_DOCKER_TIMER,
    PATCH_ENGINE_PACKAGES,
    patch_changelog_url,
    patch_default_policy,
    patch_dryrun_digest,
    patch_filter_mode,
    patch_health_regressions,
    patch_is_security,
    patch_kernel_older,
    patch_newest_kernel,
    patch_package_risks,
    patch_parse_apt_sources,
    patch_parse_compose_ls,
    patch_parse_compose_ps,
    patch_parse_handmade,
    patch_parse_holds,
    patch_parse_imagetools_digest,
    patch_parse_list_timers,
    patch_parse_needrestart,
    patch_parse_reboot_pkgs,
    patch_parse_simulation,
    patch_parse_uua_log,
    patch_render_apt_conf,
    patch_render_stack_units,
    patch_render_timer_dropin,
    patch_stack_is_aio,
    patch_validate_policy,
)
from opsdesk.jsonstate import file_lock
from opsdesk.logging_setup import best_effort, degraded, warn_once
from opsdesk.patching_store import is_own_host
from opsdesk.services import demo_security, security_checks
from opsdesk.services import drives as drivemod
from opsdesk.services.patch_rules import (  # noqa: F401 - re-exported for the web layer/tests
    _connection_dropped,
    _per_stack_from_form,
    careful_summary,
    demo_restarts,
    host_offset,
    host_tz,
    host_zone,
    next_window_start,
    policy_from_form,
    reboot_debt,
    valid_ssh_port,
)
from opsdesk.services.pythons import Pythons

__all__ = [
    "PATCH_ENGINE_PACKAGES",
    "PatchingService",
    "demo_status_payload",
    "next_window_start",
    "policy_from_form",
] + [n for n in dir() if n.startswith("patch_")]

log = logging.getLogger("opsdesk.patching")


def demo_status_payload(now=None, cleared=False):
    """Canned local-host status for the fake backend (Demo data)."""
    now = int(time.time() if now is None else now)
    pkgs = (
        []
        if cleared
        else [
            {
                "name": "openssl",
                "current": "3.5.1-1",
                "new": "3.5.2-1+b1",
                "security": True,
                "origin": "Debian-Security:stable-security",
                "changelog": "https://tracker.debian.org/pkg/openssl",
            },
            {
                "name": "openssh-server",
                "source": "openssh",
                "current": "1:10.0p1-5",
                "new": "1:10.0p1-7",
                "security": True,
                "origin": "Debian-Security:stable-security",
                "changelog": "https://tracker.debian.org/pkg/openssh",
            },
            {
                "name": "libc6",
                "source": "glibc",
                "current": "2.41-12",
                "new": "2.41-12+deb13u1",
                "security": True,
                "origin": "Debian-Security:stable-security",
                "changelog": "https://tracker.debian.org/pkg/libc6",
            },
            {
                "name": "curl",
                "current": "8.11.1-1",
                "new": "8.11.1-1+deb13u2",
                "security": False,
                "origin": "Debian:stable-updates",
                "changelog": "https://tracker.debian.org/pkg/curl",
            },
        ]
    )
    out = {
        "schema": 1,
        "host": {
            "hostname": "server (demo)",
            "os": "debian",
            "os_version": "13 (trixie)",
            "codename": "trixie",
            "booted_at": now - 5 * 86400,
            "kernel_running": "6.12.38+rpt-rpi-2712",
            "kernel_installed_newest": "6.12.38+rpt-rpi-2712",
            "kernel_reboot_needed": False,
        },
        "collected_at": now,
        "supported": True,
        "unsupported_reason": "",
        "pending": {
            "total": len(pkgs),
            "security": sum(1 for p in pkgs if p["security"]),
            "packages": pkgs,
            "removals": [],
        },
        "holds": [{"name": "docker-ce", "permanent": True}] if not cleared else [],
        "reboot": {
            "required": not cleared,
            "since": now - 9 * 86400 if not cleared else 0,
            "packages": [] if cleared else ["libc6", "openssl"],
        },
        "last_auto_run": {"finished_at": now - 5 * 3600, "result": "ok", "packages_changed": 2},
        "space": {"root_free_mb": 8123, "boot_free_mb": 412, "root_total_mb": 30000, "boot_total_mb": 960},
        "next_scheduled": {},
        "handmade": {"present": True, "files": [HANDMADE_20AUTO, HANDMADE_52KEEP, HANDMADE_DOCKER_SH]},
        "stacks": [],
        "python": {"system": "3.13.5", "latest": "3.15.3", "supported": True},
    }
    out["restarts"] = demo_restarts(out)
    return out


class _SshRemote:
    """Default transport: opsdesk.remote_hosts over SSH (see remote_hosts.py)."""

    def __init__(self, state_dir):
        self.state_dir = state_dir

    def fetch_key(self, address, timeout=8, port=22):
        return remote_hosts.fetch_host_key(address, timeout=timeout, port=port)

    def ensure_keypair(self):
        return remote_hosts.ensure_keypair(self.state_dir)

    def authorized_line(self, pub_text):
        return remote_hosts.authorized_keys_line(pub_text)

    def pin(self, address, entry, port=22):
        remote_hosts.pin_host_key(self.state_dir, address, entry, port=port)

    def hello(self, host, timeout=60):
        return remote_hosts.hello_raw(self.state_dir, host, timeout=timeout)

    def run(self, host, op, mode="", input_obj=None, timeout=180):
        return remote_hosts.run_remote(
            self.state_dir, host, op, mode=mode, input_obj=input_obj, timeout=timeout
        )


def demo_remote_status(now=None):
    """Canned status for the demo remote host uk-vps (fake backend)."""
    now = int(time.time() if now is None else now)
    payload = demo_status_payload(now)
    payload["host"] = {
        "hostname": "uk-vps (demo)",
        "os": "ubuntu",
        "os_version": "24.04 LTS",
        "codename": "noble",
        "booted_at": now - 12 * 86400,
        "kernel_running": "6.8.0-45-generic",
        "kernel_installed_newest": "6.8.0-90-generic",
        "kernel_installed_at": now - 19 * 86400,
        "kernel_reboot_needed": True,
    }
    for p in payload["pending"]["packages"]:
        p["origin"] = p["origin"].replace("Debian-Security:stable-security", "Ubuntu:24.04/noble-security")
    payload["pending"]["packages"].append(
        {
            "name": "linux-image-generic",
            "source": "linux-meta",
            "current": "6.8.0-45.45",
            "new": "6.8.0-90.99",
            "security": True,
            "origin": "Ubuntu:24.04/noble-security",
            "changelog": "",
        }
    )
    payload["pending"]["total"] = len(payload["pending"]["packages"])
    payload["pending"]["security"] = sum(1 for p in payload["pending"]["packages"] if p["security"])
    payload["handmade"] = {"present": False, "files": []}
    payload["reboot"] = {"required": True, "since": now - 9 * 86400, "packages": ["libc6"]}
    payload["restarts"] = demo_restarts(payload)
    return payload


def demo_drives(name):
    """Real drives for the demo's nas (one wearing out) and pve (no smartmontools yet)."""
    fine = {
        "tone": "ok",
        "problems": [],
        "kind": "HDD",
        "size": 4000787030016,
        "model": "WDC WD40EFRX-68N32N0",
    }
    if name == "pve":
        nv = {"dev": "nvme0n1", "model": "Samsung SSD 980 1TB", "size": 1000204886016, "kind": "NVMe"}
        return {"tool": False, "drives": [{**nv, "tone": "unknown", "problems": []}], "pools": []}
    return {
        "tool": True,
        "drives": [
            {**fine, "dev": "sda", "temp": 38, "hours": 41230},
            {**fine, "dev": "sdb", "temp": 41, "hours": 41228, "tone": "warn",
             "problems": ["24 sectors can't be read reliably", "8 damaged sectors were replaced by spares"]},
            {**fine, "dev": "sdc", "kind": "SSD", "model": "CT500MX500SSD1", "size": 500107862016, "temp": 33,
             "hours": 18044, "life": 87},
        ],
        "pools": [{"name": "tank", "type": "ZFS", "detail": "All disks in use, 61% full", "tone": "ok"}],
    }  # fmt: skip


def demo_aio_status(now=None):
    """Canned status for the demo AIO host nas (fake backend): a protected
    Nextcloud AIO stack with newer images, plus one normal stack behind."""
    now = int(time.time() if now is None else now)
    payload = demo_status_payload(now, cleared=True)
    payload["host"] = {
        "hostname": "nas (demo)",
        "os": "debian",
        "os_version": "13 (trixie)",
        "codename": "trixie",
        "booted_at": now - 21 * 86400,
        "macs": ["BC:24:11:00:00:0A"],
        "kernel_running": "6.12.38+rpt-rpi-2712",
        "kernel_installed_newest": "6.12.38+rpt-rpi-2712",
        "kernel_reboot_needed": False,
    }
    payload["handmade"] = {"present": False, "files": []}
    payload["drives"] = demo_drives("nas")
    if isinstance(payload.get("space"), dict):
        payload["space"]["root_free_mb"] = 180
    payload["restarts"] = {
        **demo_restarts(payload),
        "services": ["smbd.service", "ssh.service"],
        "containers": [{"kind": "docker", "name": "nextcloud-aio-apache"}],
    }
    payload["stacks"] = [
        {
            "path": "/srv/stacks/nextcloud",
            "protected": True,
            "protection_reason": "Nextcloud AIO mastercontainer detected",
            "no_auto_update_marker": False,
            "mode": "off",
            "images": [
                {
                    "name": "ghcr.io/nextcloud-releases/aio-mastercontainer:latest",
                    "local_digest": "sha256:aaa111",
                    "registry_digest": "sha256:bbb222",
                    "update_available": True,
                    "checked_at": now - 3600,
                },
                {
                    "name": "nextcloud/aio-apache:latest",
                    "local_digest": "sha256:ccc333",
                    "registry_digest": "sha256:ddd444",
                    "update_available": True,
                    "checked_at": now - 3600,
                },
            ],
            "last_run": {},
        },
        {
            "path": "/srv/stacks/media",
            "protected": False,
            "protection_reason": "",
            "no_auto_update_marker": False,
            "mode": "auto",
            "images": [
                {
                    "name": "jellyfin/jellyfin:latest",
                    "local_digest": "sha256:eee555",
                    "registry_digest": "sha256:fff666",
                    "update_available": True,
                    "checked_at": now - 7200,
                }
            ],
            "last_run": {"finished_at": now - 4 * 3600, "result": "ok"},
        },
    ]
    return payload


def demo_pve_status(now=None):
    """Canned status for the demo Proxmox host (fake backend): up to date, lists guests."""
    payload = demo_status_payload(now, cleared=True)
    payload["host"] = dict(payload["host"], hostname="pve (demo)", proxmox=True, macs=["BC:24:11:00:00:01"])
    payload["stacks"] = []
    payload["drives"] = demo_drives("pve")
    return payload


def demo_windows_status(now=None):
    """Canned hello/status for the demo Windows PC (fake backend)."""
    now = int(time.time() if now is None else now)
    return {
        "schema": 1,
        "collected_at": now,
        "supported": True,
        "unsupported_reason": "",
        "host": {
            "hostname": "OFFICE-PC (demo)",
            "os": "windows",
            "os_version": "Windows 11 Pro 10.0.26100",
            "kernel_running": "",
            "kernel_installed_newest": "",
            "kernel_reboot_needed": False,
            "proxmox": False,
        },
        "windows": {
            "edition": "Windows 11 Pro",
            "version": "10.0.26100",
            "app_version": "1.1.0",
            "user": "Reception",
            "is_admin": False,
            "restart_pending": False,
        },
        "pending": {"total": 0, "security": 0, "packages": [], "removals": []},
        "holds": [],
        "reboot": {"required": False, "since": 0, "packages": []},
        "space": {},
        "handmade": {"present": False, "files": []},
        "stacks": [],
        "last_auto_run": {},
    }


def demo_payload_for(host, now=None, cleared_ids=()):
    """The demo status payload for one fake-backend host."""
    now = int(time.time() if now is None else now)
    name = (host or {}).get("name") or ""
    if host and host.get("kind") == "remote":
        if "nas" in name:
            payload = demo_aio_status(now)
        elif name == "pve":
            payload = demo_pve_status(now)
        else:
            payload = demo_remote_status(now)
        payload["security"] = demo_security.security_for(name)
        return payload
    payload = demo_status_payload(now, cleared=True)
    payload["security"] = demo_security.security_for("local")
    return payload


# Updating one of these on OpsDesk's own server stops Docker, and OpsDesk with it, for a moment.
SELF_RESTARTERS = frozenset({"docker-ce", "containerd.io", "docker.io", "containerd"})
LOST_OWN_RUN = (
    "OpsDesk lost the connection to its own server. The update carries on there; "
    "its result appears in the history shortly."
)
INTERRUPTED = "OpsDesk restarted while this was running. Check the server."


class UpdateRunning(ValueError):
    """A second update for a server that one is already running on."""


class PatchingService:
    def __init__(
        self,
        store,
        helper_client,
        clock,
        backend="system",
        server_name="",
        state_dir="",
        remote=None,
        alerts_file="",
        alerts_state_file="",
        record_event=None,
        actionlog=None,
        access=None,
    ):
        self.store = store
        self._live_runs: set[int] = set()  # update runs this process is still waiting for
        self._own_ip = ("", 0.0)
        store.own_address = self._own_address
        self._collect_failing: set[str] = set()  # hosts failing in the collector (logged once per streak)
        self.helper = helper_client
        self.clock = clock
        self.backend = backend
        self.server_name = server_name
        self.state_dir = state_dir
        self.alerts_file = alerts_file
        self.alerts_state_file = alerts_state_file
        self.actionlog = actionlog
        self.access_watch = access
        self.remote = remote or _SshRemote(state_dir)
        self._demo_cleared = False
        self._demo_cleared_ids = set()
        self._demo_seeded = False
        self._demo_drive_tool = False
        self.bootstrap_installer = None  # callable(host, key_path); default: remote_hosts.bootstrap_install
        self.record_event = record_event  # callable(ts, type, detail) into history.db, or None
        from opsdesk.services.demo_pve import DemoPve

        self.demo_pve = DemoPve()
        from opsdesk.services.pve import ProxmoxSnapshots

        self.pve = ProxmoxSnapshots(self)
        from opsdesk.services.pve_manage import ProxmoxManager

        self.pve_manage = ProxmoxManager(self)
        self._batch = None  # the one "Update all" runner (batch_runner)
        self.monitoring = None  # bound by the container; the overview reads PC off-state from it
        self.cves = None  # bound by the container; rematch after an install without downloading
        self._seed_lock = threading.RLock()
        from opsdesk.services.patch_calendar import Freezes

        self.freezes = Freezes(self)

    # ------------------------------------------------------- risk, restarts
    def enrich_packages(self, payload, packages):
        """Add risk badges to package dicts in place (never touches what the digest covers)."""
        for p in packages:
            p["risks"] = patch_package_risks(p.get("name"))
        return packages

    def host_context(self, payload):
        """Display data for a host's snapshot: annotated pending packages, careful note, debt."""
        pend = (payload or {}).get("pending") or {}
        pkgs = [dict(p) for p in pend.get("packages") or []]
        self.enrich_packages(payload, pkgs)
        return {
            "packages": pkgs,
            "careful": careful_summary(pkgs),
            "debt": reboot_debt(payload, self._now()),
        }

    def _enrich_plan(self, host, plan):
        snap = self.store.latest_snapshot(host["id"])
        payload = (snap or {}).get("payload") or {}
        self.enrich_packages(payload, plan.get("packages") or [])
        plan["careful"] = careful_summary(plan.get("packages"))
        names = {p.get("name") for p in plan.get("packages") or []}
        plan["restarts_opsdesk"] = is_own_host(host) and bool(names & SELF_RESTARTERS)
        rest = plan.get("restarts")
        plan["restarts"] = rest if isinstance(rest, dict) else None
        plan["predicted_reboot"] = [
            p["name"]
            for p in plan.get("packages") or []
            if any(r["key"] in ("kernel", "libc") for r in p["risks"])
        ]
        pv = self.pve.view(host)
        if pv["will_snapshot"]:
            plan["snapshot"] = {
                "will": True,
                "text": "Before installing, OpsDesk takes a Proxmox snapshot of %s on %s%s. "
                "If the snapshot fails, nothing is installed."
                % (
                    pv["guest"].get("name") or host["name"],
                    pv["pve_host"]["name"],
                    " (with RAM)" if pv["link"]["vmstate"] and pv["link"]["kind"] == "qemu" else "",
                ),
            }
        else:
            plan["snapshot"] = {"will": False, "text": "No snapshot is taken. " + pv["reason"]}
        return plan

    def seek_dirs(self):
        import glob as _glob

        return ["/root/.ssh"] + sorted(_glob.glob("/home/*/.ssh"))

    def seek_keys(self):
        return remote_hosts.seek_private_keys(self.seek_dirs())

    def store_bootstrap_key(self, pem_text):
        return remote_hosts.store_bootstrap_key(self.state_dir, pem_text)

    def _remote_script_bytes(self):
        import pathlib

        here = pathlib.Path(__file__).resolve()
        cand = here.parent.parent.parent / "bin" / "opsdesk-remote"
        try:
            return cand.read_bytes()
        except OSError as e:
            warn_once(log, str(cand), "opsdesk-remote script %s unreadable: %s", cand, e)
            return b""

    def _bootstrap_agentless(self, host, key_path):
        if self.bootstrap_installer is not None:
            return self.bootstrap_installer(host, key_path)
        _priv, pub = self.remote.ensure_keypair()
        subnet = self.vpn_subnet()
        return remote_hosts.bootstrap_agentless(
            self.state_dir,
            host,
            key_path,
            remote_hosts.agentless_line(pub, str(subnet or "")),
        )

    def onboard_authorized_line(self):
        """The authorized_keys line the one-command onboarding installs: OpsDesk's key,
        agentless (no forced command), accepted only from the VPN subnet."""
        subnet = str(self.vpn_subnet() or "")
        if self.backend == "fake":
            return remote_hosts.agentless_line(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoOnlyKey " + remote_hosts.KEY_COMMENT, subnet
            )
        _priv, pub = self.remote.ensure_keypair()
        return remote_hosts.agentless_line(pub, subnet)

    def server_vpn_ip(self):
        """This server's address inside the VPN (the first host of its network)."""
        subnet = self.vpn_subnet()
        if subnet is None:
            return ""
        return str(next(subnet.hosts(), "") or "")

    def _own_address(self):
        """server_vpn_ip, remembered for half a minute: every host row is compared with it. When it
        cannot be read the last known one stays, so the guards on this server stay too."""
        ip, at = self._own_ip
        if self.helper is not None and (not at or time.monotonic() - at > 30):
            try:
                ip = self.server_vpn_ip() or ip
            except (HelperError, ValueError, OSError) as e:
                warn_once(log, "own-address", "OpsDesk's own VPN address is not readable: %s", e)
            self._own_ip = (ip, time.monotonic())
        return ip

    def _own_remote(self, host):
        """OpsDesk's own server, reached over SSH like any other."""
        return self._is_remote(host) and is_own_host(host)

    def _own_policy(self, now):
        """The own server starts with security updates only, no reboots and no container updates."""
        if self.store.get_policy("p-self") is None:
            body = {**patch_default_policy(), "name": "This server", "os_updates": "security"}
            body["auto_reboot"] = "never"
            body["stacks"] = {**body["stacks"], "mode": "off"}
            self.store.save_policy(patch_validate_policy(body), now, "p-self")
        return "p-self"

    def _for_host(self, host, policy):
        """The policy as written to the host. On OpsDesk's own server nothing automatic may reboot it
        or update Docker: that is only done by hand."""
        if not self._own_remote(host):
            return policy
        excluded = set(policy.get("excluded_packages") or []) | PATCH_ENGINE_PACKAGES | SELF_RESTARTERS
        return {**policy, "auto_reboot": "never", "excluded_packages": sorted(excluded)}

    def _policy_for_host(self, host, policy):
        """(body to write, paused?) for this host: a freeze pauses managed hosts' own updates."""
        paused = self.freezes.active() is not None and self.freezes.pausable(host)
        if paused:
            from opsdesk.services.patch_calendar import frozen_policy

            policy = frozen_policy(policy)
        return self._for_host(host, policy), paused

    def self_setup(self):
        """What Add device needs for "This server": its address, name and the one command."""
        address = self.server_vpn_ip()
        if not address:
            raise ValueError("OpsDesk could not work out its own VPN address. Set up the VPN first.")
        if self.backend == "fake":
            pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoOnlyKey " + remote_hosts.KEY_COMMENT
        else:
            _priv, pub = self.remote.ensure_keypair()
        # Host networking: a connection to the server's own VPN address leaves from that same address.
        command = remote_hosts.self_command(remote_hosts.agentless_line(pub, address))
        return {"address": address, "name": (self.server_name or "This server")[:60], "command": command}

    # -------------------------------------------------------------- helpers
    def _now(self):
        return int(self.clock.time())

    def _emit(self, etype, detail):
        if self.record_event is None:
            return
        try:  # Activity is best-effort, never breaks a run
            self.record_event(self._now(), etype, detail)
        except Exception as e:  # noqa: BLE001
            log.warning("event %s was not recorded: %s: %s", etype, type(e).__name__, str(e)[:200])

    def _watch_access(self, host, payload):
        """Feed one check's ways into the server to the access watch; never breaks the check."""
        if self.access_watch is None:
            return
        security = (payload or {}).get("security") if isinstance(payload, dict) else None
        access = security.get("access") if isinstance(security, dict) else None
        if not isinstance(access, dict):
            return
        try:
            self.access_watch.ingest(
                str(host["id"]),
                access,
                now=self._now(),
                host_name=str(host.get("name") or ""),
                actionlog=self.actionlog,
            )
        except Exception as e:  # noqa: BLE001 - the watch must never break the check
            degraded(log, "access watch for %s" % host.get("name"), e)

    def proxmox_owner(self, host):
        """Name of the managed Proxmox host this server is a guest of, or ""."""
        if not host:
            return ""
        try:
            link = self.store.guest_link(host["id"])
        except Exception as e:  # noqa: BLE001 - no table yet or unreadable: not linked
            degraded(log, "Proxmox guest link", e)
            return ""
        if not link or link.get("kind") not in ("qemu", "lxc"):
            return ""
        pid = str(link.get("pve_host_id") or "")
        if not pid or pid == str(host["id"]):
            return ""
        pve = self.store.get_host(pid)
        if not pve or pve.get("detached"):
            return ""
        return str(pve.get("name") or pid)

    def ensure_local(self):
        with self._seed_lock:
            host = self.store.ensure_local(self.server_name, self._now())
            if self.backend == "fake" and not self._demo_seeded:
                self._seed_demo_hosts(host)
                self._demo_seeded = True
        return host

    def _seed_demo_hosts(self, local):
        """Fake backend (§9): 6 demo servers plus two Windows PCs, with history for every section."""
        from opsdesk.services import demo_overview as do

        now = self._now()
        first = self.store.latest_snapshot(local["id"]) is None
        if first:
            local_payload = demo_status_payload(now, cleared=True)
            local_payload["security"] = demo_security.security_for("local")
            self.store.record_snapshot(local["id"], local_payload, now=now)
            self._watch_access(local, local_payload)
            self.store.record_run(
                local["id"],
                "os",
                "security",
                "ok",
                summary="2 package(s) updated",
                duration_secs=84,
                checks={"changed": 2},
                now=now - 5 * 3600,
            )
        pol = self.store.default_policy()
        pid = pol["id"] if pol else ""
        demos: list[tuple[Any, ...]] = [
            ("uk-vps", "10.8.0.9", demo_remote_status(now), "SHA256:demoUkVpsKey", now - 20 * 60, "", True),
            ("nas", "10.8.0.10", demo_aio_status(now), "SHA256:demoNasKey", now - 30 * 60, "", True),
            ("oldpi", "10.8.0.11", {}, "SHA256:demoOldpiKey", now - 3 * 3600, "connection timed out", False),
            ("pve", "10.8.0.12", demo_pve_status(now), "SHA256:demoPveKey", now - 10 * 60, "", True),
            ("mail", "10.8.0.13", do.mail_status(now), "SHA256:demoMailKey", now - 15 * 60, "", True),
        ]
        for name, address, payload, fp, ts, error, ok in demos:
            if self.store.host_by_address(address):
                continue
            payload = {**payload, "security": demo_security.security_for(name)}
            h = self.store.add_remote_host(
                name,
                address,
                "root",
                fp,
                "ssh-ed25519",
                pid,
                transport="agent" if name == "oldpi" else "stream",
                now=now,
            )
            self.store.update_host_enrolment(h["id"], "demo-script-hash", "1", True, "", now=now)
            if name in ("uk-vps", "mail"):
                self.store.record_snapshot(h["id"], payload, now=now - 6 * 86400)
            self.store.record_snapshot(h["id"], payload, ok=ok, error=error, now=ts)
            self._watch_access(h, payload)
            if ok:
                self.store.record_run(
                    h["id"],
                    "os",
                    "security",
                    "ok",
                    summary="2 package(s) updated",
                    duration_secs=61,
                    checks={"changed": 2},
                    now=ts - 3600,
                )
            if name == "mail":
                self.store.record_run(
                    h["id"],
                    "os",
                    "security",
                    "failed",
                    summary="dpkg error: package linux-image-generic could not be configured (exit 100)",
                    duration_secs=41,
                    now=now - 10 * 60,
                    finished=now - 10 * 60,
                    checks={"changed": 0},
                )
            if name == "pve":
                self.pve.refresh_inventory(self.store.get_host(h["id"]), payload)
        # One Windows PC with three updates and a restart waiting.
        try:
            snap = self.helper.json("snapshot")
            addr = next(
                (str(c.get("ip")) for c in snap.get("clients") or [] if c.get("name") == "office-pc"),
                "10.8.0.7",
            )
        except Exception:  # noqa: BLE001 - the demo still has a fixed fallback address
            addr = "10.8.0.7"
        if not self.store.app_host_by_address(addr):
            pc = self.store.add_app_host("office-pc", addr, pid, now=now)
            self.store.record_snapshot(pc["id"], demo_windows_status(now), now=now)
        pc = self.store.app_host_by_address(addr)
        if pc and self.store.pc_updates(pc["id"]) is None:
            self.store.save_pc_updates(pc["id"], do.office_pc_record(now), now=now)
        # A second Windows PC that is switched off: its last known state keeps its age.
        laptop = self.store.app_host_by_address("10.8.0.14")
        if not laptop:
            laptop = self.store.add_app_host("office-laptop", "10.8.0.14", pid, now=now)
            self.store.record_snapshot(
                laptop["id"],
                do.windows_status(now - 2 * 86400, "OFFICE-LAPTOP (demo)", "1.1.0"),
                now=now - 2 * 86400,
            )
            self.store.save_pc_updates(laptop["id"], do.laptop_pc_record(now), now=now - 2 * 86400)
            if self.monitoring is not None:
                self.monitoring.mark_not_connected(laptop, now=now)
        if first:
            do.seed_history(self, self.store.hosts(), now)
            if not self.store.freezes():
                today = datetime.date.fromtimestamp(now)
                self.store.add_freeze(
                    (today + datetime.timedelta(days=2)).isoformat(),
                    (today + datetime.timedelta(days=3)).isoformat(),
                    "Demo: quiet days",
                    now=now,
                )

    @staticmethod
    def is_app(host):
        return bool(host) and host.get("transport") == "app"

    def _refuse_app(self, host, what="do that"):
        if self.is_app(host):
            action = "cannot %s" % what if what != "do that" else "cannot run updates"
            raise ValueError(
                "%s is a Windows PC managed by the tray app; OpsDesk %s there yet."
                % (host.get("name") or "This PC", action)
            )

    def _refuse_host_owned(self, host):
        if host.get("updates_owner") == "host":
            raise ValueError(
                "%s updates itself. Let OpsDesk manage its updates first." % (host.get("name") or "This host")
            )

    def hello_from_app(self, device, address, result, now=None):
        """First hello from a PC: give it a patch_hosts row (kind windows, transport app)."""
        now = self._now() if now is None else int(now)
        self.ensure_local()
        name = str(device or "").strip()[:60] or str(address)
        host = self.store.app_host_by_address(str(address))
        created = host is None
        if created:
            pol = self.store.default_policy()
            host = self.store.add_app_host(name, str(address), pol["id"] if pol else "", now=now)
        elif host.get("name") != name:
            self.store.rename_host(host["id"], name, now=now)
            host = self.store.get_host(host["id"])
        hello = result if isinstance(result, dict) else {}
        computer = str(hello.get("computer") or "").strip()[:120]
        edition = str(hello.get("edition") or "").strip()[:120]
        version = str(hello.get("version") or "").strip()[:80]
        app_version = str(hello.get("app_version") or "").strip()[:40]
        user = str(hello.get("user") or "").strip()[:120]
        is_admin = bool(hello.get("is_admin")) if isinstance(hello.get("is_admin"), bool) else False
        restart_pending = (
            bool(hello.get("restart_pending")) if isinstance(hello.get("restart_pending"), bool) else False
        )
        prev = self.store.latest_snapshot(host["id"])
        prev_payload = (prev or {}).get("payload") if prev else {}
        os_version = " ".join(x for x in (edition, version) if x)
        # Keep the monitor's stored payload intact when this is not the first hello.
        if created or not isinstance(prev_payload, dict) or not prev_payload:
            payload = {
                "schema": 1,
                "collected_at": now,
                "supported": True,
                "unsupported_reason": "",
                "host": {
                    "hostname": computer,
                    "os": "windows",
                    "os_version": os_version,
                    "proxmox": False,
                },
                "windows": {
                    "edition": edition,
                    "version": version,
                    "app_version": app_version,
                    "user": user,
                    "is_admin": is_admin,
                    "restart_pending": restart_pending,
                },
                "pending": {"total": 0, "security": 0, "packages": [], "removals": []},
                "holds": [],
                "reboot": {"required": restart_pending, "since": 0, "packages": []},
                "handmade": {"present": False, "files": []},
                "stacks": [],
                "last_auto_run": {},
            }
            self.store.record_snapshot(host["id"], payload, now=now)
        else:
            # A later hello refreshes the Windows build/edition for CVE matching without losing
            # whatever else the stored payload carries.
            payload = copy.deepcopy(prev_payload)
            old_win: dict[str, Any] = payload.get("windows") or {}
            new_win = dict(old_win)
            changed = "windows" not in payload
            fields = {
                "edition": edition,
                "version": version,
                "app_version": app_version,
                "user": user,
                "is_admin": is_admin,
                "restart_pending": restart_pending,
            }
            for key, value in fields.items():
                if isinstance(value, str) and not value:
                    value = str(old_win.get(key) or "")
                elif key in ("is_admin", "restart_pending") and not isinstance(hello.get(key), bool):
                    value = bool(old_win.get(key))
                if new_win.get(key) != value:
                    new_win[key] = value
                    changed = True
            payload["windows"] = new_win
            old_host: dict[str, Any] = payload.get("host") or {}
            new_host = dict(old_host)
            new_os = os_version or str(old_host.get("os_version") or "")
            if new_host.get("os_version") != new_os:
                new_host["os_version"] = new_os
                changed = True
            if not new_host.get("os"):
                new_host["os"] = "windows"
                changed = True
            payload["host"] = new_host
            if changed:
                payload["collected_at"] = now
                self.store.record_snapshot(host["id"], payload, now=now)
        if created:
            self._emit("patch_host_enrolled", "%s connected as a Windows PC (%s)" % (name, address))
            self.store.record_run(
                host["id"], "enrol", "hello", "ok", summary="Windows PC connected to the tray app", now=now
            )
        return self.store.get_host(host["id"]) or host

    def host(self, host_id):
        return self.store.get_host(host_id)

    def policy_of(self, host):
        pol = self.store.host_policy(host)
        return pol["body"] if pol else patch_default_policy()

    def latest(self, host_id):
        return self.store.latest_snapshot(host_id)

    def _stamp_pending(self, payload, prev_payload, now):
        pend = payload.get("pending") or {}
        prev = (prev_payload or {}).get("pending") or {}
        if pend.get("total"):
            # Unknown (0) when an older OpsDesk had seen them already but not written down when.
            pend["pending_since"] = prev.get("pending_since") or (0 if prev.get("total") else now)
        if pend.get("security"):
            pend["pending_since_security"] = prev.get("pending_since_security") or now
        h = payload.get("host") or {}
        if patch_kernel_older(h.get("kernel_running") or "", h.get("kernel_installed_newest") or ""):
            prev_h = (prev_payload or {}).get("host") or {}
            same = prev_h.get("kernel_installed_newest") == h.get("kernel_installed_newest")
            h["kernel_debt_since"] = (prev_h.get("kernel_debt_since") if same else 0) or now
        reb = payload.get("reboot") or {}
        prev_reb = (prev_payload or {}).get("reboot") or {}
        if reb.get("required") and not reb.get("since"):
            reb["since"] = prev_reb.get("since") or now
        return payload

    # ------------------------------------------------------- enrolment (§1)
    def _is_remote(self, host):
        return bool(host) and host.get("kind") == "remote"

    def _remote_op(self, host, op, mode="", input_obj=None, timeout=180):
        if self.is_app(host):
            raise ValueError("%s is a Windows PC managed by the tray app, not over SSH." % host.get("name"))
        return self.remote.run(host, op, mode=mode, input_obj=input_obj or {}, timeout=timeout)

    def vpn_subnet(self):
        info = self.helper.info() or {}
        text = str(info.get("vpn_subnet") or "")
        try:
            return ipaddress.ip_network(text, strict=False)
        except ValueError:
            return None

    def peer_ips(self):
        try:
            snap = self.helper.json("snapshot")
        except Exception as e:  # noqa: BLE001 - enrolment degrades to "unknown"
            degraded(log, "peer list for enrolment", e)
            return set()
        return {str(c.get("ip")) for c in snap.get("clients") or [] if c.get("ip")}

    def check_address(self, address, port=22):
        """Pre-enrolment check: subnet, peer?, host-key fingerprint (on the host's SSH port)."""
        port = valid_ssh_port(port)
        try:
            ip = ipaddress.ip_address(str(address).strip())
        except ValueError:
            raise ValueError("That is not an IP address") from None
        subnet = self.vpn_subnet()
        if subnet is not None and ip not in subnet:
            raise ValueError("%s is outside the VPN subnet %s" % (address, subnet))
        if self.backend == "fake":
            blob = base64.b64encode(("demo-host-key-" + str(address)).encode()).decode()
            entry = {
                "host": str(address),
                "type": "ssh-ed25519",
                "key_b64": blob,
                "fingerprint": remote_hosts.fingerprint_of(blob),
            }
        else:
            # Port 22 keeps the plain call (and its known_hosts entry) exactly as before.
            entry = (
                self.remote.fetch_key(str(address), port=port)
                if port != 22
                else self.remote.fetch_key(str(address))
            )
        return {
            "address": str(address),
            "in_subnet": subnet is not None,
            "subnet": str(subnet or ""),
            "is_peer": str(address) in self.peer_ips(),
            "port": port,
            "key": entry,
        }

    def enrol(
        self,
        address,
        name,
        ssh_user,
        fingerprint_confirmed,
        bootstrap_ref="",
        ssh_port=22,
    ):
        """Enrol after fingerprint comparison + the key line installed on the host."""
        try:
            self.ensure_local()  # seeds the default policy enrolment assigns from
            ssh_port = valid_ssh_port(ssh_port)
            checked = self.check_address(address, ssh_port)
            entry = checked["key"]
            if fingerprint_confirmed != entry["fingerprint"]:
                raise ValueError("The fingerprint you confirmed does not match the host's key")
            now = self._now()
            pol = self.store.default_policy()
            own = str(address) == self.server_vpn_ip()
            if own:
                pol = self.store.get_policy(self._own_policy(now))
            host = {
                "id": "pending",
                "name": (name or address).strip()[:60] or address,
                "kind": "remote",
                "address": str(address),
                "ssh_user": remote_hosts.ssh_user(ssh_user),
                "ssh_port": ssh_port,
                "remote_script_sha256": "",
                "transport": "stream",
            }
            if self.backend == "fake":
                hello = {"version": "1", "sha256": "demo-script-hash", "supported": True, "os": "debian"}
            else:
                if ssh_port != 22:
                    self.remote.pin(str(address), entry, port=ssh_port)
                else:
                    self.remote.pin(str(address), entry)
                if bootstrap_ref:
                    key_path = remote_hosts.resolve_bootstrap_key(
                        self.state_dir, bootstrap_ref, self.seek_dirs()
                    )
                    self._bootstrap_agentless(host, key_path)
                hello = self.remote.hello(host)
        finally:
            remote_hosts.delete_uploaded_key(self.state_dir, bootstrap_ref)
        stored = self.store.add_remote_host(
            host["name"],
            str(address),
            host["ssh_user"],
            entry["fingerprint"],
            entry["type"],
            pol["id"] if pol else "",
            now=now,
            transport=host["transport"],
            ssh_port=ssh_port,
        )
        supported = bool(hello.get("supported", True))
        reason = "" if supported else "unsupported: %s" % (hello.get("os") or "unknown OS")
        if not supported:
            reason = "unsupported OS (%s)" % (hello.get("os") or "unknown")
        self.store.update_host_enrolment(
            stored["id"],
            str(hello.get("sha256") or ""),
            str(hello.get("version") or ""),
            supported,
            reason,
            now=now,
        )
        self._emit("patch_host_enrolled", "%s enrolled (%s)" % (host["name"], address))
        self.store.record_run(
            stored["id"],
            "enrol",
            "hello",
            "ok",
            summary="Enrolled; opsdesk-remote %s pinned" % str(hello.get("sha256") or "")[:12],
            now=now,
        )
        stored = self.store.get_host(stored["id"])
        try:  # enrolment succeeded; first snapshot retries later
            self.collect(stored)
        except Exception as e:  # noqa: BLE001
            log.warning(
                "first snapshot of %s after enrolment failed: %s: %s",
                stored.get("name"),
                type(e).__name__,
                str(e)[:200],
            )
        return self.store.get_host(stored["id"]) or stored

    def join_create(self, name):
        """Create the split-tunnel client a non-peer host will install (Join the VPN)."""
        self.helper.json("add", name, "split")
        return {"ok": True, "name": name}

    def repin(self, host):
        """Re-pin a deliberately updated opsdesk-remote (new SHA-256) after the
        admin re-installs it on the host. Remote hosts only."""
        self._refuse_app(host)
        if not self._is_remote(host):
            raise ValueError("Only remote hosts run opsdesk-remote")
        if self.backend == "fake":
            hello = {"version": "1", "sha256": "demo-script-hash", "supported": True}
        else:
            hello = self.remote.hello(host)
        now = self._now()
        self.store.update_host_enrolment(
            host["id"],
            str(hello.get("sha256") or ""),
            str(hello.get("version") or ""),
            bool(hello.get("supported", True)),
            "",
            now=now,
        )
        self.store.record_run(
            host["id"],
            "policy",
            "repin",
            "ok",
            summary="opsdesk-remote re-pinned (%s)" % str(hello.get("sha256") or "")[:12],
            now=now,
        )
        return self.store.get_host(host["id"]) or host

    MOBILE_NAMES = ("phone", "iphone", "android", "tablet", "ipad")

    def discover(self):
        """Probe every enabled client's VPN IP for SSH (on demand only —
        pages never probe on load). SSH responders are likely Linux hosts
        worth onboarding; the result is stored and shown on the list page."""
        try:
            snap = self.helper.json("snapshot")
        except Exception as e:  # noqa: BLE001
            raise HelperError("could not list VPN clients: %s" % e) from None
        clients = [c for c in snap.get("clients") or [] if c.get("enabled") and c.get("ip")]
        now = self._now()

        def probe(c):
            name, ip = str(c.get("name") or ""), str(c["ip"])
            if self.backend == "fake":
                ok = not any(m in name.lower() for m in self.MOBILE_NAMES)
                blob = base64.b64encode(("demo-host-key-" + ip).encode()).decode() if ok else ""
                return {
                    "ip": ip,
                    "client_name": name,
                    "ssh_ok": ok,
                    "fingerprint": remote_hosts.fingerprint_of(blob) if ok else "",
                    "key_type": "ssh-ed25519" if ok else "",
                }
            try:
                entry = self.remote.fetch_key(ip, timeout=3)
                return {
                    "ip": ip,
                    "client_name": name,
                    "ssh_ok": True,
                    "fingerprint": entry.get("fingerprint") or "",
                    "key_type": entry.get("type") or "",
                }
            except Exception as e:  # noqa: BLE001 - no SSH here; that is the answer
                log.info("SSH probe of %s (%s) failed: %s: %s", name, ip, type(e).__name__, str(e)[:200])
                return {"ip": ip, "client_name": name, "ssh_ok": False, "fingerprint": "", "key_type": ""}

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, max(1, len(clients)))) as pool:
            rows = list(pool.map(probe, clients))
        self.store.record_discovered(rows, now=now)
        return rows

    def discovered_view(self):
        out = []
        for d in self.store.discovered():
            managed = self.store.host_by_address(d["ip"])
            out.append(
                {
                    **d,
                    "managed_id": managed["id"] if managed else "",
                    "managed_name": managed["name"] if managed else "",
                }
            )
        return out

    def remove_host(self, host, typed_name):
        if host.get("kind") == "local":
            raise ValueError("The VPN server itself is always managed and cannot be removed")
        if typed_name != host.get("name"):
            raise ValueError("Type the host name exactly to remove it")
        self.store.detach_host(host["id"], self._now())
        self.store.record_run(
            host["id"], "policy", "remove", "ok", summary="Host removed from management", now=self._now()
        )
        if is_own_host(host):  # "local" is back in every list
            self.rematch_cves()
        from opsdesk.core.insights import forget_cached_report

        forget_cached_report()  # or Home keeps telling about it for a while

    # ---------------------------------------------------------- collection
    def _overlay_stack_policy(self, payload, host):
        policy = self.policy_of(host)
        stacks_policy = policy.get("stacks") or {}
        protected = set(stacks_policy.get("protected") or [])
        per_stack = stacks_policy.get("per_stack") or {}
        default_mode = stacks_policy.get("mode") or "auto"
        for st in payload.get("stacks") or []:
            if st.get("path") in protected and not st.get("protected"):
                st["protected"] = True
                st["protection_reason"] = "marked protected in policy"
                st["mode"] = "off"
            elif not st.get("protected"):
                st["mode"] = per_stack.get(st.get("path"), default_mode)
        return payload

    def collect(self, host, update_first=False):
        """One status collection for any host; stores the snapshot."""
        if self.is_app(host):
            # A Windows PC has no opsdesk-remote; its hello and metrics come from the app.
            return (self.store.latest_snapshot(host["id"]) or {}).get("payload") or {}
        self.settle_run(host)
        now = self._now()
        hid = host["id"]
        prev = self.store.latest_snapshot(hid)
        prev_payload = prev["payload"] if prev else None
        if self.backend == "fake":
            if "oldpi" in (host.get("name") or ""):
                self.store.record_snapshot(
                    hid, prev_payload or {}, ok=False, error="connection timed out", now=now
                )
                raise HelperError("connection timed out")
            payload = demo_payload_for(host, now)
            if self._demo_drive_tool and (payload.get("drives") or {}).get("tool") is False:
                payload["drives"] = demo_drives("")
            if hid in self._demo_cleared_ids and host.get("kind") == "remote":
                payload["pending"] = {"total": 0, "security": 0, "packages": [], "removals": []}
                payload["reboot"] = {"required": False, "since": 0, "packages": []}
            payload = self._overlay_stack_policy(self._stamp_pending(payload, prev_payload, now), host)
            before_cves = (self.store.installed_row(hid) or {}).get("digest") or ""
            self.store.record_snapshot(hid, payload, now=now)
            after_cves = (self.store.installed_row(hid) or {}).get("digest") or ""
            if after_cves and after_cves != before_cves:
                self.rematch_cves()
            self._watch_access(host, payload)
            self.pve.refresh_inventory(host, payload)
            return payload
        try:
            if update_first:
                if self._is_remote(host):
                    self._remote_op(host, "patch-refresh", timeout=600)
                else:
                    self.helper("patch-refresh", timeout=600)
            have_digest = (self.store.installed_row(hid) or {}).get("digest") or ""
            if self._is_remote(host):
                payload = self._remote_op(
                    host, "patch-status", input_obj={"installed_digest": have_digest}, timeout=600
                )
            else:
                payload = self.helper.json(
                    "patch-status", input=json.dumps({"installed_digest": have_digest}).encode()
                )
        except (HelperError, ValueError) as e:
            self.store.record_snapshot(hid, prev_payload or {}, ok=False, error=str(e)[:500], now=now)
            raise
        if payload.get("holds") and self._release_holds(host, now):
            payload["holds"] = []
        payload = self._overlay_stack_policy(self._stamp_pending(payload, prev_payload, now), host)
        before_cves = (self.store.installed_row(hid) or {}).get("digest") or ""
        self.store.record_snapshot(hid, payload, now=now)
        after_cves = (self.store.installed_row(hid) or {}).get("digest") or ""
        if after_cves and after_cves != before_cves:
            self.rematch_cves()
        self._watch_access(host, payload)
        self._note_outside_reboot(host, prev_payload, payload, now)
        self.pve.refresh_inventory(host, payload)
        return payload

    def rematch_cves(self):
        """Match stored CVE lists again (no download) after packages on a host changed."""
        cves = getattr(self, "cves", None)
        if cves is None:
            return
        try:
            cves.rematch()
        except Exception as e:  # noqa: BLE001 - CVE matching must never break a collection or install
            degraded(log, "CVE rematch", e)

    def _release_holds(self, host, now):
        """No package stays held on a managed server: a hold silently stops its security updates."""
        if self.is_app(host) or not self._is_remote(host):
            return False
        try:
            names = self._remote_op(host, "holds-release", timeout=120).get("released") or []
        except (HelperError, ValueError) as e:  # an update is running, say: the next check tries again
            log.warning("holds on %s were not released: %s", host.get("name"), str(e)[:200])
            return False
        if names:
            what = ", ".join(str(n) for n in names[:10])
            self.store.record_run(
                host["id"], "holds", "release", "ok", summary="Can update again: " + what, now=now
            )
        return True

    def keep_python(self, hosts):
        """The latest stable Python on every managed server, one server per pass."""
        if self.backend == "fake" or not self.state_dir:
            return

        def installed(host):
            if self.is_app(host):
                return None
            snap = self.store.latest_snapshot(host["id"]) or {}
            have = (snap.get("payload") or {}).get("python") or {}
            if not self._is_remote(host) or not snap.get("ok", True) or not have.get("supported"):
                return None
            return str(have.get("latest") or "")

        def install(host, release):
            self._remote_op(host, "python-latest", input_obj=release, timeout=420)

        done = Pythons(self.state_dir).keep_current(hosts, installed, install, self._now())
        if not done:
            return
        host, version, error = done
        self.store.record_run(
            host["id"],
            "python",
            "install",
            "failed" if error else "ok",
            summary=error or "Python %s, as python%s" % (version, version.rpartition(".")[0]),
            now=self._now(),
        )
        if not error:
            self.collect(host)

    def drives_setup(self, host):
        """Install smartmontools, then read the drives with it."""
        self._refuse_app(host)
        if self.backend == "fake":
            self._demo_drive_tool = True
        elif self._is_remote(host):
            self._remote_op(host, "drives-setup", timeout=600)
        else:
            self.helper("drives-setup", timeout=600)
        self.collect(host)

    def _note_outside_reboot(self, host, prev_payload, payload, now):
        """A new boot id with no OpsDesk reboot pending: someone rebooted it another way."""
        before = str(((prev_payload or {}).get("host") or {}).get("boot_id") or "")
        after = str((payload.get("host") or {}).get("boot_id") or "")
        if not (before and after and before != after) or self.store.pending_reboots(host["id"]):
            return
        recent = [
            r
            for r in self.store.runs(host["id"], 10)
            if r["kind"] == "reboot"
            and r["action"] in ("now", "scheduled")
            and int(r.get("finished") or 0) >= now - 1800
        ]
        if recent:
            return  # OpsDesk's own reboot, just confirmed by the watcher
        booted = int((payload.get("host") or {}).get("booted_at") or 0)
        when = datetime.datetime.fromtimestamp(booted).strftime("%Y-%m-%d %H:%M") if booted else "unknown"
        self.store.record_run(
            host["id"],
            "reboot",
            "detected",
            "ok",
            summary="Rebooted outside OpsDesk (up since %s)" % when,
            now=now,
        )

    def current_boot_id(self, host):
        """Cheap probe for the 5-minute pass: the host's boot id right now."""
        if self.is_app(host):
            return ""
        if self.backend == "fake":
            snap = self.store.latest_snapshot(host["id"])
            return str((((snap or {}).get("payload") or {}).get("host") or {}).get("boot_id") or "")
        if self._is_remote(host):
            return str(self.remote.hello(host, timeout=15).get("boot_id") or "")
        with open("/proc/sys/kernel/random/boot_id") as f:
            return f.read().strip()

    def collect_all(self):
        """Collector pass: reboot watcher for every host, full status when the
        last snapshot is >25 min old (the 5-minute timer calls this)."""
        self.ensure_local()
        now = self._now()
        results = {}

        def one(host):
            if self.is_app(host):
                results[host["id"]] = "app"
                return
            try:
                self._watch_pending(host)
            except Exception as e:  # noqa: BLE001 - watcher must never kill collection
                results[host["id"]] = "watcher: %s" % e
                log.warning(
                    "reboot watcher for %s failed: %s: %s", host.get("name"), type(e).__name__, str(e)[:200]
                )
                return
            snap = self.store.latest_snapshot(host["id"])
            stale = snap is None or now - int(snap["ts"]) > 25 * 60 or not snap.get("ok", True)
            try:  # an update that outlived our connection: collect() below records the fresh state
                stale = self.settle_run(host) or stale
            except Exception as e:  # noqa: BLE001 - never stops the collection
                log.warning("reading the last update's result failed: %s: %s", type(e).__name__, e)
            if not stale:
                # Between full checks: a quick boot-id probe, so a reboot done elsewhere
                # (or the host vanishing) shows within one pass instead of 30 minutes.
                known = str((((snap or {}).get("payload") or {}).get("host") or {}).get("boot_id") or "")
                try:
                    stale = bool(known) and self.current_boot_id(host) != known
                except Exception:  # noqa: BLE001 - unreachable: a full check records it
                    stale = True
            if stale:
                try:
                    self.collect(host)
                    results[host["id"]] = "ok"
                    if host["id"] in self._collect_failing:
                        self._collect_failing.discard(host["id"])
                        log.warning("patching status of %s is back", host.get("name"))
                except Exception as e:  # noqa: BLE001 - per-host isolation
                    results[host["id"]] = "error: %s" % e
                    if host["id"] not in self._collect_failing:
                        self._collect_failing.add(host["id"])
                        log.warning(
                            "patching status of %s failed (repeats are silent until it recovers): %s: %s",
                            host.get("name"),
                            type(e).__name__,
                            str(e)[:200],
                        )
            else:
                results[host["id"]] = "fresh"
            try:  # weekday auto-reboot is best-effort
                self._maybe_weekday_reboot(host)
            except Exception as e:  # noqa: BLE001
                log.warning(
                    "weekday auto-reboot check for %s failed: %s: %s",
                    host.get("name"),
                    type(e).__name__,
                    str(e)[:200],
                )

        hosts = self.store.hosts()
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, max(1, len(hosts)))) as pool:
            list(pool.map(one, hosts))
        try:
            self.keep_python(hosts)
        except Exception as e:  # noqa: BLE001 - Python must never break collection
            log.warning("keeping Python current failed: %s: %s", type(e).__name__, e)
        try:
            self.freezes.enforce()
        except Exception as e:  # noqa: BLE001 - a freeze step must never break collection
            log.warning("freeze enforcement failed: %s: %s", type(e).__name__, e)
        try:
            self.pve.prune_due()
        except Exception as e:  # noqa: BLE001 - snapshot pruning must never break collection
            log.warning("Proxmox snapshot pruning failed: %s: %s", type(e).__name__, e)
        try:
            self.evaluate_alerts()
        except Exception as e:  # noqa: BLE001 - alerting must never break collection
            log.warning("patching alert evaluation failed: %s: %s", type(e).__name__, e)
        try:
            self.maybe_send_daily_summary()
        except Exception as e:  # noqa: BLE001 - the summary must never break collection
            log.warning("patching daily summary failed: %s: %s", type(e).__name__, e)
        return results

    def _maybe_weekday_reboot(self, host):
        """Automatic reboot 'only on a chosen weekday': when today is that
        weekday, a reboot is required, we are inside the window, and no
        reboot is already pending, schedule one at the next window minute."""
        if self.is_app(host) or self._own_remote(host):
            return
        policy = self.policy_of(host)
        ar = str(policy.get("auto_reboot") or "")
        if not ar.startswith("weekday:") or self.freezes.active() is not None:
            return
        wanted = ar.split(":", 1)[1]
        days = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
        now = self._now()
        snap = self.store.latest_snapshot(host["id"])
        payload = (snap or {}).get("payload") or {}
        off = host_offset(payload)
        zone = host_zone(payload)
        tz = host_tz(off, zone)
        if days[datetime.datetime.fromtimestamp(now, tz).weekday()] != wanted:
            return
        if not ((payload.get("reboot") or {}).get("required") and snap and snap.get("ok", True)):
            return
        if self.store.pending_reboots(host["id"]):
            return
        today = datetime.datetime.fromtimestamp(now, tz).date()
        if any(  # a person cancelled today's restart: it is not planned again today
            r["kind"] == "reboot"
            and r["action"] == "cancel"
            and datetime.datetime.fromtimestamp(r["ts"], tz).date() == today
            for r in self.store.runs(host["id"], 200)
        ):
            return
        win = policy.get("window") or {}
        start = win.get("start") or "03:00"
        hh, mm = (int(x) for x in start.split(":"))
        cand = datetime.datetime.fromtimestamp(now, tz).replace(hour=hh, minute=mm, second=0, microsecond=0)
        at = int(cand.timestamp())
        if at <= now:
            if not self._in_window(policy, now, off, zone):
                return
            at = now + 60
        self.schedule_reboot(host, at, actor="collector")

    def _host_back(self, host, checks=None):
        """True when the host answers again from a new boot (hello/status probe)."""
        if self.is_app(host):
            return False
        checks = checks or {}
        before = str(checks.get("boot_id") or "")
        if self._is_remote(host):
            if self.backend == "fake":
                return "oldpi" not in (host.get("name") or "")
            hello = self.remote.hello(host, timeout=15)
            if before and str(hello.get("boot_id") or "") == before:
                return False  # still the old boot: the reboot hasn't happened yet
            # No boot id to compare: give it time to go down first.
            return bool(before) or self._now() - int(checks.get("issued_at") or 0) >= 45
        status = self.helper.json("patch-status")
        if before and isinstance(status, dict):
            after = str((status.get("host") or {}).get("boot_id") or "")
            if after and after == before:
                return False
        return True

    def restarting(self, host_id):
        """When a restart by hand was sent that has not ended yet, else 0."""
        now = self._now()
        for run in self.store.pending_reboots(host_id):
            checks = run.get("checks") or {}
            if run.get("action") == "now" and now <= int(checks.get("deadline") or run["ts"] + 900):
                return int(checks.get("issued_at") or run["ts"])
        return 0

    def follow_restart(self, host, every=10):
        """Watch a restart until the server is back, so nobody waits for the next five-minute pass."""

        def follow():
            while self.restarting(host["id"]):
                time.sleep(every)
                try:
                    self._watch_pending(host)
                except Exception as e:  # noqa: BLE001 - the five-minute pass goes on watching
                    log.warning(
                        "following the restart of %s failed: %s: %s",
                        host["name"],
                        type(e).__name__,
                        str(e)[:200],
                    )
                    return

        thread = threading.Thread(target=follow, name="follow-restart", daemon=True)
        thread.start()
        return thread

    def _watch_pending(self, host):
        if self.is_app(host):
            return
        now = self._now()
        for run in self.store.pending_reboots(host["id"]):
            checks = run.get("checks") or {}
            expected = int(checks.get("expected_at") or run["ts"])
            deadline = int(checks.get("deadline") or expected + 900)
            scheduled = run.get("action") == "scheduled"
            if scheduled and now < expected:
                continue
            try:
                back = self._host_back(host, checks)
            except Exception:  # noqa: BLE001 - still down (for now)
                back = False
            if back and not any(r["id"] == run["id"] for r in self.store.pending_reboots(host["id"])):
                continue  # another pass saw it first
            if back:
                started = expected if scheduled else int(checks.get("issued_at") or expected)
                downtime = max(0, now - started)
                self.store.update_run(
                    run["id"],
                    "ok",
                    finished=now,
                    duration_secs=downtime,
                    summary="Back after reboot (%ds down)" % downtime,
                    now=now,
                )
                self._emit(
                    "patch_reboot_completed", "%s: back after reboot (%ds down)" % (host["name"], downtime)
                )
                try:  # consumers of this host's shares: remount what went stale
                    self.remount_consumers(host)
                except Exception as e:  # noqa: BLE001
                    log.warning(
                        "remount after %s rebooted failed: %s: %s", host.get("name"), type(e).__name__, e
                    )
                try:  # the reboot itself completed
                    self.collect(host)
                except Exception as e:  # noqa: BLE001
                    log.warning(
                        "status of %s after its reboot failed: %s: %s",
                        host.get("name"),
                        type(e).__name__,
                        str(e)[:200],
                    )
            elif now > deadline:
                self.store.update_run(
                    run["id"],
                    "failed",
                    finished=now,
                    summary="Host did not come back within 15 minutes of the reboot",
                    now=now,
                )
                log.warning("%s did not come back within 15 minutes of its reboot", host["name"])
                self.pve.hold_latest(host, "did not come back after its reboot")
                self._emit("patch_reboot_failed", "%s: did not come back after reboot" % host["name"])

    # -------------------------------------------------------------- actions
    def _excluded_of(self, host):
        return list(self.policy_of(host).get("excluded_packages") or [])

    def dryrun(self, host, mode):
        self._refuse_app(host)
        if mode not in ("security", "all"):
            raise ValueError("mode must be security or all")
        if self.backend == "fake":
            payload = demo_payload_for(host, self._now())
            if host["id"] in self._demo_cleared_ids:
                payload = demo_status_payload(self._now(), cleared=True)
            sim = {
                "packages": payload["pending"]["packages"],
                "removals": payload["pending"].get("removals") or [],
            }
            pkgs = [dict(p) for p in patch_filter_mode(sim, mode)]
            return self._enrich_plan(
                host,
                {
                    "mode": mode,
                    "restarts": demo_restarts(payload),
                    "packages": pkgs,
                    "removals": [],
                    "total": len(pkgs),
                    "security_count": sum(1 for p in pkgs if p["security"]),
                    "digest": patch_dryrun_digest(pkgs, []),
                    "free_root_mb": payload["space"]["root_free_mb"],
                    "free_boot_mb": payload["space"]["boot_free_mb"],
                    "checked_at": self._now(),
                },
            )
        input_obj = {"excluded_packages": self._excluded_of(host)}
        if self._is_remote(host):
            plan = self._remote_op(host, "patch-dryrun", mode=mode, input_obj=input_obj, timeout=600)
        else:
            plan = self.helper.json("patch-dryrun", mode, input=json.dumps(input_obj).encode())
        return self._enrich_plan(host, plan)

    def _update_lock(self, host_id):
        """One update per server at a time, across processes; free again when its process ends."""
        if not self.state_dir:
            return contextlib.nullcontext(True)
        name = hashlib.sha256(str(host_id).encode()).hexdigest()[:16]
        return file_lock(os.path.join(self.state_dir, "run-locks", name + ".lock"), wait=False)

    def run(self, host, mode, digest, engine_ack=False, actor="", watch=None):
        """Run the confirmed update. The run row is recorded *before* dispatch
        (result "running") so an upgrade that restarts OpsDesk itself — apt
        happily upgrades opsdesk-vpn too — still leaves a truthful history.
        `watch` is the live job to show, entered only when this run may start.
        Returns the result dict; raises UpdateRunning when one already runs,
        HelperError (dryrun_changed: prefix when the plan moved) after marking
        the row failed."""
        self._refuse_app(host)
        self._refuse_host_owned(host)
        with self._update_lock(host["id"]) as free:
            if not free:
                raise UpdateRunning("An update is already running on %s." % host.get("name"))
            with watch or contextlib.nullcontext():
                return self._run(host, mode, digest, engine_ack, actor)

    def close_interrupted(self):
        """At web server start: an update left "running" by a process that has ended is over, and its
        outcome is not known. One that another process still waits for holds its server's lock. A run
        with a result kept on the server is settle_run's."""
        closed = 0
        for host in self.store.hosts():
            if self.is_app(host):
                continue  # a Windows update is settled by the PC's next record
            with self._update_lock(host["id"]) as free:
                if not free:
                    continue
                for run in self.store.runs(host["id"], 200):
                    if run["kind"] != "os" or run["result"] != "running" or run["id"] in self._live_runs:
                        continue
                    checks = json.loads(run.get("checks") or "{}") or {}
                    if checks.get("result_id") or checks.get("windows"):
                        continue
                    self._run_failed(host, run["id"], run["action"], checks.get("snap_id"), INTERRUPTED)
                    closed += 1
        return closed

    def _run(self, host, mode, digest, engine_ack, actor):
        if self.backend == "fake":
            plan = self.dryrun(host, mode)
            if not digest or digest != plan["digest"]:
                raise HelperError("dryrun_changed: the update plan changed since you confirmed it")
        # On OpsDesk's own server the host keeps the result, in case this run restarts OpsDesk.
        result_id = secrets.token_hex(16) if self._own_remote(host) and self.backend != "fake" else ""
        run_id = self.store.record_run(
            host["id"],
            "os",
            mode,
            "running",
            summary="Running…",
            dryrun_sha256=digest,
            actor=actor,
            now=self._now(),
            finished=False,
            checks={"result_id": result_id} if result_id else "{}",
        )
        snap_id = None
        self._live_runs.add(run_id)
        try:
            snap_id = self.pve.before_run(host, run_id)
            if result_id or snap_id:  # kept with the run, for whoever finishes it
                checks = {"result_id": result_id, "snap_id": snap_id}
                self.store.update_run(run_id, "running", checks=checks, now=self._now())
            if self.backend == "fake":
                self._demo_cleared = True
                self._demo_cleared_ids.add(host["id"])
                result = {
                    "ok": True,
                    "mode": mode,
                    "changed": [p["name"] for p in plan["packages"]],
                    "removals": [],
                    "duration_secs": 42,
                    "excerpt": "demo run (fake backend)",
                    "pre_post": {"before": {}, "after": {}, "regressions": {"units": [], "containers": []}},
                }
                payload = demo_payload_for(host, self._now())
                payload["pending"] = {"total": 0, "security": 0, "packages": [], "removals": []}
                payload["reboot"] = {"required": False, "since": 0, "packages": []}
                self.store.record_snapshot(host["id"], payload, now=self._now())
            else:
                input_obj = {
                    "digest": digest,
                    "excluded_packages": self._excluded_of(host),
                    "engine_ack": bool(engine_ack),
                }
                if result_id:
                    input_obj["result_id"] = result_id
                if self._is_remote(host):
                    result = self._remote_op(host, "patch-run", mode=mode, input_obj=input_obj, timeout=1800)
                else:
                    result = self.helper.json("patch-run", mode, input=json.dumps(input_obj).encode())
        except (HelperError, ValueError) as e:
            kept = self._kept_result(host, result_id) if result_id else {}
            if kept is None or kept.get("running"):
                raise HelperError(LOST_OWN_RUN) from e  # the row stays "running" until settle_run
            stored = kept.get("result") or {}
            if not stored.get("ok"):
                self._run_failed(host, run_id, mode, snap_id, str(stored.get("error") or e))
                raise
            result = stored["result"]
        finally:
            self._live_runs.discard(run_id)
        self._run_done(host, run_id, snap_id, result)
        return result

    def _run_failed(self, host, run_id, mode, snap_id, error):
        self.store.update_run(
            run_id,
            "dryrun_changed" if error.startswith("dryrun_changed") else "failed",
            finished=self._now(),
            summary=error[:500],
            log_excerpt=error[:2000],
            checks={},
            now=self._now(),
        )
        self._emit("patch_run_failed", "%s: %s update failed — %s" % (host["name"], mode, error[:200]))
        self.pve.after_run(host, snap_id, False, error[:300])

    def _run_done(self, host, run_id, snap_id, result):
        regressions = ((result.get("pre_post") or {}).get("regressions")) or {}
        broken = [*(regressions.get("units") or []), *(regressions.get("containers") or [])]
        self.pve.after_run(
            host,
            snap_id,
            not broken,
            "post-update checks failed: %s" % ", ".join(map(str, broken))[:300] if broken else "",
        )
        summary = "%d package(s) updated" % len(result.get("changed") or [])
        self.store.update_run(
            run_id,
            "ok",
            finished=self._now(),
            duration_secs=result.get("duration_secs"),
            summary=summary,
            log_excerpt=result.get("excerpt", ""),
            checks={**(result.get("pre_post") or {}), "changed": len(result.get("changed") or [])},
            now=self._now(),
        )
        self._emit("patch_run_completed", "%s: %s" % (host["name"], summary))

    def _kept_result(self, host, result_id):
        """{"running", "result"} as the host tells it, or None when it cannot be asked."""
        try:
            return dict(self._remote_op(host, "patch-result", input_obj={"id": result_id}, timeout=60) or {})
        except (HelperError, ValueError) as e:
            log.info("result of the last update on %s not read yet: %s", host.get("name"), str(e)[:200])
            return None

    def settle_run(self, host):
        """Complete an update of OpsDesk's own server that outlived the connection (it can restart
        OpsDesk), from the result the host kept. A completed run is never looked at again. True
        when a run was completed."""
        if not self._own_remote(host) or self.backend == "fake":
            return False
        done = False
        for run in self.store.runs(host["id"], 10):
            if run["kind"] != "os" or run["result"] != "running" or run["id"] in self._live_runs:
                continue
            checks = json.loads(run.get("checks") or "{}") or {}
            if not checks.get("result_id"):
                continue
            kept = self._kept_result(host, checks["result_id"])
            if kept is None or kept.get("running"):
                continue
            stored = kept.get("result")
            if not stored and self._now() - int(run["ts"]) < 180:
                continue  # it may not have started yet
            if stored and stored.get("ok"):
                self._run_done(host, run["id"], checks.get("snap_id"), stored["result"])
            else:
                lost = "The connection was lost and the server kept no result."
                error = (stored or {}).get("error") or lost
                self._run_failed(host, run["id"], run["action"], checks.get("snap_id"), str(error))
            done = True
        return done

    def assign_policy(self, host, policy_id, actor=""):
        """Assign an existing named policy to this host and render it there."""
        self._refuse_app(host)
        pol = self.store.get_policy(policy_id or "")
        if pol is None:
            raise ValueError("No such policy")
        result = self.apply_policy(host, pol["body"], policy_id=policy_id)
        self.store.record_run(
            host["id"],
            "policy",
            "assign",
            "ok",
            summary="Assigned policy %s" % pol["name"],
            actor=actor,
            now=self._now(),
        )
        return result

    def apply_policy(self, host, policy, policy_id=None):
        self._refuse_app(host)
        self._refuse_host_owned(host)
        policy = patch_validate_policy(policy)
        body, paused = self._policy_for_host(host, policy)
        if self.backend == "fake":
            result = {
                "ok": True,
                "written": ["/etc/apt/apt.conf.d/51opsdesk-patching"],
                "removed": [],
                "notes": [],
            }
        elif self._is_remote(host):
            result = self._remote_op(host, "patch-policy-apply", input_obj=body, timeout=300)
        else:
            result = self.helper.json("patch-policy-apply", input=json.dumps(body).encode())
        pid = self.store.save_policy(policy, self._now(), policy_id or host.get("policy_id") or None)
        self.store.set_host_policy(host["id"], pid, self._now())
        self.store.set_host_frozen(host["id"], paused, now=self._now())
        self.store.record_run(
            host["id"],
            "policy",
            "apply",
            "ok",
            summary="Policy %s applied" % policy["name"],
            log_excerpt=json.dumps(result)[:1000],
            now=self._now(),
        )
        return result

    # ---------------------------------------------------------------- adopt
    def adopt_preview(self, host):
        self._refuse_app(host)
        if self.backend == "fake":
            files = {
                HANDMADE_20AUTO: (
                    "Unattended-Upgrade::Allowed-Origins {\n"
                    '\t"${distro_id}:${distro_codename}-security";\n};\n'
                    'Unattended-Upgrade::Automatic-Reboot "false";\n'
                ),
                HANDMADE_52KEEP: 'Unattended-Upgrade::AutocleanInterval "7";\n',
                HANDMADE_DOCKER_SH: (
                    '#!/bin/sh\nfor d in /srv/stacks/*/; do docker compose -f "$d/compose.yaml" pull; done\n'
                ),
                HANDMADE_DOCKER_TIMER: "[Timer]\nOnUnitActiveSec=4h\n",
            }
            markers = ["/srv/stacks/media"]
        elif self._is_remote(host):
            det = self._remote_op(host, "patch-detect", timeout=120)
            files = det.get("files") or {}
            markers = det.get("markers") or []
        else:
            det = self.helper.json("patch-detect")
            files = det.get("files") or {}
            markers = det.get("markers") or []
        preview = patch_parse_handmade(files, markers)
        preview["files"] = files
        preview["markers"] = markers
        return preview

    def adopt_apply(self, host, policy):
        self._refuse_app(host)
        policy = patch_validate_policy(policy)
        body, paused = self._policy_for_host({**host, "updates_owner": "opsdesk"}, policy)
        if self.backend == "fake":
            result = {
                "ok": True,
                "written": ["/etc/apt/apt.conf.d/51opsdesk-patching"],
                "removed": [HANDMADE_20AUTO, HANDMADE_52KEEP, HANDMADE_DOCKER_SH, HANDMADE_DOCKER_TIMER],
                "backup_dir": "/var/backups/opsdesk-patching/demo",
                "docker_timer_note": (
                    "docker-update.timer disabled and its files removed; opsdesk-stack-update.timer installed"
                ),
            }
        elif self._is_remote(host):
            result = self._remote_op(host, "patch-adopt", input_obj=body, timeout=300)
        else:
            result = self.helper.json("patch-adopt", input=json.dumps(body).encode())
        pid = self.store.save_policy(policy, self._now(), host.get("policy_id") or None)
        self.store.set_host_policy(host["id"], pid, self._now())
        self.store.record_run(
            host["id"],
            "adopt",
            "adopt",
            "ok",
            summary="Adopted hand-made update files",
            log_excerpt=json.dumps(result)[:1000],
            now=self._now(),
        )
        self.store.set_updates_owner(host["id"], "opsdesk", self._now())
        self.store.set_host_frozen(host["id"], paused, now=self._now())
        return result

    # --------------------------------------------------------------- stacks
    def stacks_of(self, host):
        snap = self.store.latest_snapshot(host["id"])
        return ((snap or {}).get("payload") or {}).get("stacks") or []

    def stacks_update(self, host, targets=None, actor=""):
        """Update the chosen stacks; with no targets only automatic stacks with a newer image.
        Protected stacks are refused by name before anything runs."""
        self._refuse_app(host)
        self._refuse_host_owned(host)
        stacks = self.stacks_of(host)
        policy = self.policy_of(host)
        stacks_policy = policy.get("stacks") or {}
        protected_paths = {s["path"] for s in stacks if s.get("protected")}
        protected_paths |= set(stacks_policy.get("protected") or [])
        per_stack = stacks_policy.get("per_stack") or {}
        default_mode = stacks_policy.get("mode") or "auto"

        def due(s):
            path = s.get("path") or ""
            if s.get("protected") or s.get("no_auto_update_marker") or path in protected_paths:
                return False
            if per_stack.get(path, default_mode) != "auto":
                return False
            imgs = s.get("images") or []
            return any(isinstance(img, dict) and img.get("update_available") for img in imgs)

        wanted = [s["path"] for s in stacks if due(s)]
        if targets:
            bad = [t for t in targets if t in protected_paths]
            if bad:
                raise ValueError("Protected stacks are never updated: %s" % ", ".join(sorted(bad)))
            wanted = [t for t in targets if t not in protected_paths]
        if not wanted:  # the helper reads an empty list as "every stack"
            return {"ok": True, "stacks": []}
        if self.backend == "fake":
            result = {
                "ok": True,
                "stacks": [
                    {
                        "path": p,
                        "result": "updated",
                        "changed_images": ["demo/image:latest"],
                        "excerpt": "demo",
                    }
                    for p in wanted
                ],
            }
        else:
            input_obj = {
                "targets": wanted,
                "protected": sorted(protected_paths),
                "per_stack": (policy.get("stacks") or {}).get("per_stack") or {},
                "mode": (policy.get("stacks") or {}).get("mode") or "auto",
                "rollback": (policy.get("stacks") or {}).get("rollback") is not False,
            }
            try:
                if self._is_remote(host):
                    result = self._remote_op(host, "stacks-update", input_obj=input_obj, timeout=1200)
                else:
                    result = self.helper.json("stacks-update", input=json.dumps(input_obj).encode())
            except (HelperError, ValueError) as e:
                self.store.record_run(
                    host["id"],
                    "stacks",
                    "all" if not targets else ",".join(targets),
                    "failed",
                    summary=str(e)[:500],
                    log_excerpt=str(e)[:2000],
                    actor=actor,
                    now=self._now(),
                )
                raise
        stacks_result = cast(list, result.get("stacks") or [])
        failed = [s for s in stacks_result if s.get("result") in ("failed", "rolled_back")]
        self.store.record_run(
            host["id"],
            "stacks",
            "all" if not targets else ",".join(targets),
            "failed" if failed else "ok",
            summary=(
                "Failed: %s" % ", ".join(s["path"] for s in failed)
                if failed
                else "%d stack(s) processed" % len(stacks_result)
            ),
            log_excerpt=json.dumps(stacks_result)[:2000],
            actor=actor,
            now=self._now(),
        )
        self._emit(
            "patch_stack_failed" if failed else "patch_stack_completed",
            "%s: stacks %s" % (host["name"], "failed" if failed else "updated"),
        )
        return result

    # --------------------------------------------------------------- reboots
    def _host_offset(self, host):
        snap = self.store.latest_snapshot(host["id"]) if host else None
        return host_offset((snap or {}).get("payload"))

    def _host_zone(self, host):
        snap = self.store.latest_snapshot(host["id"]) if host else None
        return host_zone((snap or {}).get("payload"))

    def _in_window(self, policy, epoch, offset_secs=None, zone=""):
        win = policy.get("window") or {}
        try:
            start = win.get("start") or "03:00"
            end = win.get("end") or "05:00"
            hh, mm = (int(x) for x in start.split(":"))
            eh, em = (int(x) for x in end.split(":"))
        except Exception:
            return False
        dt = datetime.datetime.fromtimestamp(int(epoch), host_tz(offset_secs, zone))
        mins = dt.hour * 60 + dt.minute
        start_m, end_m = hh * 60 + mm, eh * 60 + em
        if start_m > end_m:  # the window crosses midnight (e.g. 23:00-02:00)
            return mins >= start_m or mins <= end_m
        return start_m <= mins <= end_m

    def in_window_now(self, host):
        return self._in_window(
            self.policy_of(host), self._now(), self._host_offset(host), self._host_zone(host)
        )

    # ------------------------------------------------------- rollouts (§16)
    def batch_runner(self, path=None):
        """The single "Update all" runner (its state file lives in the state dir)."""
        if self._batch is None:
            from opsdesk.services.patch_batch import PatchBatch

            self._batch = PatchBatch(self, path or os.path.join(self.state_dir, "patch-batch.json"))
        return self._batch

    def start_rollout_ticker(self, every=60):
        """In the web app process (the one that runs Update all threads): move a soaking or
        waiting rollout on once a minute. The 5-minute collector is a separate short-lived
        process, so it must not start a wave itself."""
        import threading

        if getattr(self, "_ticker", None) is not None:
            return

        def loop():
            failing = False
            while True:
                time.sleep(every)
                try:
                    self.batch_runner().tick()
                    failing = False
                except Exception as e:  # noqa: BLE001 - the ticker must keep running
                    # The traceback once per failing streak, then one throttled line.
                    if failing:
                        degraded(log, "update-all rollout step", e)
                    else:
                        log.warning(
                            "update-all rollout step failed: %s: %s", type(e).__name__, e, exc_info=True
                        )
                    failing = True

        self._ticker = threading.Thread(target=loop, name="patch-rollout", daemon=True)
        self._ticker.start()

    def set_wave(self, host, wave):
        if wave not in ("canary", "main"):
            raise ValueError("Wave must be canary or main.")
        if wave == "canary" and is_own_host(host):
            raise ValueError("This server always goes last, so it cannot be a canary.")
        self.store.set_host_wave(host["id"], wave, now=self._now())

    def alert_wave_stopped(self, why):
        """A canary failed: the main wave did not start. Sent once, to the global destinations."""
        from opsdesk import alerts as alertmod

        self._emit("patch_wave_stopped", "Update all stopped: a canary failed — %s" % why[:300])
        if not self.alerts_file:
            return
        settings = alertmod.load_settings(self.alerts_file)
        if (settings.get("events") or {}).get("patch_wave_stopped", True) is False:
            return
        title, body = alertmod.TITLES["patch_wave_stopped"]
        msg = {
            "key": "patch_wave_stopped",
            "kind": "alert",
            "title": title,
            "message": "%s: %s" % (body % (self.server_name or "this server"), why[:300]),
        }
        alertmod.send_to_destinations(settings, msg)

    def remount_consumers(self, host):
        """After a share provider is back from a reboot: check each consumer's mount and
        remount it when stale. Best effort; every outcome is logged and in Activity."""
        from opsdesk.services.patch_order import _mount_rows

        if self.backend == "fake" or self.is_app(host):
            return []
        out = []
        for m in _mount_rows(self):
            if m.get("source_host_id") != host["id"]:
                continue
            dest = self.store.get_host(m.get("dest_host_id"))
            if not dest or dest.get("detached") or self.is_app(dest):
                continue
            req = {"id": m["id"], "dest_path": m["dest_path"]}
            try:
                if self._is_remote(dest):
                    res = self._remote_op(dest, "mount-remount", input_obj=req, timeout=120)
                else:
                    res = self.helper.json("mount-remount", input=json.dumps(req).encode(), timeout=120)
            except (HelperError, ValueError) as e:
                log.warning("remount of %s on %s failed: %s", m["dest_path"], dest["name"], str(e)[:200])
                self._emit(
                    "mount_remount_failed",
                    "%s: %s not remounted after %s rebooted — %s"
                    % (dest["name"], m["dest_path"], host["name"], str(e)[:200]),
                )
                out.append((dest["name"], "failed"))
                continue
            state = str(res.get("state") or "")
            if res.get("remounted"):
                self._emit(
                    "mount_remounted",
                    "%s: %s remounted after %s rebooted (%s)"
                    % (dest["name"], m["dest_path"], host["name"], state),
                )
            log.info(
                "mount %s on %s after %s rebooted: %s", m["dest_path"], dest["name"], host["name"], state
            )
            out.append((dest["name"], state))
        return out

    def reboot_now(self, host, actor=""):
        self._refuse_app(host)
        now = self._now()
        self._drop_planned_reboots(host)
        if self.backend == "fake":
            self.store.record_run(
                host["id"],
                "reboot",
                "now",
                "ok",
                duration_secs=65,
                summary="Demo: back after reboot (65s down)",
                actor=actor,
                now=now,
                checks={"issued_at": now, "deadline": now + 900},
            )
            return {"ok": True}
        checks = {"issued_at": now, "deadline": now + 900}
        if self._is_remote(host):
            try:  # only to tell the new boot from the old one
                checks["boot_id"] = str(self.remote.hello(host, timeout=20).get("boot_id") or "")
            except Exception as e:  # noqa: BLE001
                log.warning(
                    "boot id of %s before its reboot unavailable: %s: %s",
                    host.get("name"),
                    type(e).__name__,
                    str(e)[:200],
                )
            try:
                self._remote_op(host, "patch-reboot", timeout=60)
            except HelperError as e:
                # The host going away mid-reply is what a reboot looks like.
                if not _connection_dropped(str(e)):
                    raise
        else:
            with contextlib.suppress(Exception):  # only to tell the new boot from the old one
                boot_id = self.current_boot_id(host)
                if boot_id:
                    checks["boot_id"] = boot_id
            self.helper.json("patch-reboot")
        self.store.record_run(
            host["id"],
            "reboot",
            "now",
            "pending_reboot",
            summary="Reboot issued; waiting for the host to come back",
            actor=actor,
            now=now,
            finished=False,
            checks=checks,
        )
        return {"ok": True}

    def _drop_planned_reboots(self, host):
        """Restart now replaces a planned restart: taken off the host before the new one is sent."""
        planned = [r for r in self.store.pending_reboots(host["id"]) if r.get("action") == "scheduled"]
        if not planned:
            return
        if self.backend != "fake":
            if self._is_remote(host):
                self._remote_op(host, "patch-cancel-reboot", timeout=60)
            else:
                self.helper.json("patch-cancel-reboot")
        for run in planned:
            self.store.update_run(
                run["id"],
                "cancelled",
                finished=self._now(),
                summary="Scheduled reboot cancelled: Restart now was used",
            )

    def schedule_reboot(self, host, at_epoch, actor="", any_time=False):
        self._refuse_app(host)
        policy = self.policy_of(host)
        at_epoch = int(at_epoch)
        if at_epoch <= self._now():
            raise ValueError("That time is in the past")
        if not any_time and not self._in_window(
            policy, at_epoch, self._host_offset(host), self._host_zone(host)
        ):
            raise ValueError(
                "That time is outside the host's window (%s–%s)"
                % ((policy.get("window") or {}).get("start"), (policy.get("window") or {}).get("end"))
            )
        now = self._now()
        if self.backend == "fake":
            result = {"ok": True, "scheduled": True, "at": at_epoch}
        elif self._is_remote(host):
            result = self._remote_op(host, "patch-schedule-reboot", input_obj={"at": at_epoch}, timeout=60)
        else:
            result = self.helper.json("patch-schedule-reboot", input=json.dumps({"at": at_epoch}).encode())
        checks = {"issued_at": now, "expected_at": at_epoch, "deadline": at_epoch + 900}
        with best_effort(log, "boot id before a scheduled restart"):
            boot_id = self.current_boot_id(host)
            if boot_id:
                checks["boot_id"] = boot_id
        self.store.record_run(
            host["id"],
            "reboot",
            "scheduled",
            "pending_reboot",
            summary="Reboot scheduled for %s"
            % datetime.datetime.fromtimestamp(at_epoch).strftime("%Y-%m-%d %H:%M"),
            actor=actor,
            now=now,
            finished=False,
            checks=checks,
        )
        return result

    REBOOT_NOTICE_SECS = 30 * 60

    def reboot_notices_due(self):
        """Scheduled reboots starting within 30 minutes that were not announced yet:
        [(host, run)]. The caller sends the notice and marks it (mark_reboot_notified)."""
        now = self._now()
        out = []
        for host in self.store.hosts():
            if host.get("detached") or self.is_app(host):
                continue
            for run in self.store.pending_reboots(host["id"]):
                checks = run.get("checks") or {}
                at = int(checks.get("expected_at") or 0)
                if (
                    run.get("action") == "scheduled"
                    and not checks.get("notified")
                    and 0 < at - now <= self.REBOOT_NOTICE_SECS
                ):
                    out.append((host, run))
        return out

    def mark_reboot_notified(self, run):
        checks = dict(run.get("checks") or {})
        checks["notified"] = self._now()
        self.store.update_run(run["id"], run["result"], checks=checks, now=self._now())

    def postpone_reboot(self, run_id, expected_at, secs=3600, actor=""):
        """Move a scheduled reboot later (the Postpone link). Refused when the reboot already
        moved, ran or was cancelled, so the link works once."""
        run = next((r for r in self.store.pending_reboots() if int(r["id"]) == int(run_id)), None)
        checks = (run or {}).get("checks") or {}
        if (
            not run
            or run.get("action") != "scheduled"
            or int(checks.get("expected_at") or 0) != int(expected_at)
        ):
            raise ValueError(
                "That reboot is no longer scheduled at that time (already postponed, done or cancelled)."
            )
        if int(expected_at) <= self._now():
            raise ValueError("Too late: that reboot has already started.")
        host = self.store.get_host(run["host_id"])
        if not host:
            raise ValueError("That host is no longer managed.")
        self.cancel_reboot(host, actor=actor)
        new_at = int(expected_at) + int(secs)
        self.schedule_reboot(host, new_at, actor=actor, any_time=True)
        self._emit(
            "patch_reboot_postponed",
            "%s: reboot postponed to %s"
            % (host["name"], datetime.datetime.fromtimestamp(new_at).strftime("%H:%M")),
        )
        return host, new_at

    def cancel_reboot(self, host, actor=""):
        self._refuse_app(host)
        if self.backend != "fake":
            if self._is_remote(host):
                self._remote_op(host, "patch-cancel-reboot", timeout=60)
            else:
                self.helper.json("patch-cancel-reboot")
        planned = [r for r in self.store.pending_reboots(host["id"]) if r.get("action") == "scheduled"]
        for run in planned:
            self.store.update_run(
                run["id"], "cancelled", finished=self._now(), summary="Scheduled reboot cancelled"
            )
        if not planned:  # nothing to put in history
            return {"ok": True}
        self.store.record_run(
            host["id"],
            "reboot",
            "cancel",
            "ok",
            summary="Scheduled reboot cancelled",
            actor=actor,
            now=self._now(),
        )
        return {"ok": True}

    # ---------------------------------------------------------------- alerts
    SUMMARY_HOUR = 8

    def daily_summary_text(self):
        """One line per host, worst first, plus a headline: what needs doing today."""
        now = self._now()
        lines, counts = [], {"ok": 0, "attention": 0}
        for host in self.store.hosts():
            if self.is_app(host):
                continue
            snap = self.store.latest_snapshot(host["id"])
            p = (snap or {}).get("payload") or {}
            pend, reb = p.get("pending") or {}, p.get("reboot") or {}
            if snap is None:
                state, rank = "not checked yet", 1
            elif not snap.get("ok", True):
                state, rank = "unreachable since %s" % ago(int(snap["ts"]), now), 0
            elif pend.get("security"):
                state, rank = "%d security update(s) pending" % pend["security"], 0
            elif reb.get("required"):
                state, rank = "needs a reboot", 1
            elif pend.get("total"):
                state, rank = "%d update(s) pending" % pend["total"], 2
            else:
                state, rank = "up to date", 3
            counts["ok" if rank == 3 else "attention"] += 1
            lines.append((rank, host["name"], state))
        lines.sort()
        head = (
            "All %d hosts up to date." % counts["ok"]
            if not counts["attention"]
            else "%d of %d hosts need attention." % (counts["attention"], counts["ok"] + counts["attention"])
        )
        return head, "\n".join("%s: %s" % (n, s) for _, n, s in lines)

    def maybe_send_daily_summary(self):
        """Once a day, after SUMMARY_HOUR local time, to the alert destinations."""
        from opsdesk import alerts as alertmod

        if not self.alerts_file:
            return False
        settings = alertmod.load_settings(self.alerts_file)
        if (settings.get("events") or {}).get("patch_daily_summary", True) is False:
            return False
        if not alertmod.enabled_destinations(settings):
            return False
        now = self._now()
        local = datetime.datetime.fromtimestamp(now)
        today = local.strftime("%Y-%m-%d")
        path = self.alerts_state_file
        if local.hour < self.SUMMARY_HOUR or alertmod.load_state(path).get("patch_summary_day") == today:
            return False
        head, body = self.daily_summary_text()
        msg = {"key": "patch_daily_summary", "kind": "summary", "title": "Patching: " + head, "message": body}
        with alertmod.locked(path):
            state = alertmod.load_state(path)
            if state.get("patch_summary_day") == today:
                return False
            state["patch_summary_day"] = today
            alertmod.queue_messages(state, "patching", [msg])
            alertmod.save_json(path, state)
        results = self._send_queued(settings, now)
        self._emit("patch_daily_summary", head)
        return any(r["ok"] for r in results)

    def evaluate_alerts(self):
        """Patching alert conditions from the DB (never by SSH-ing here),
        through the existing cooldown/resolve engine (opsdesk/alerts.py)."""
        from opsdesk import alerts as alertmod

        if not self.alerts_file:
            return {"messages": 0}
        now = self._now()
        settings = alertmod.load_settings(self.alerts_file)
        ev = settings.get("events") or {}
        unchecked: list[str] = []  # starts of the alert keys whose check could not run this time

        def enabled(base):
            return ev.get(base, True) is not False

        conditions: dict[str, tuple[Any, ...]] = {}
        for host in self.store.hosts():
            if self.is_app(host):
                continue  # Windows updates and patching alerts come later
            policy = self.policy_of(host)
            notify = policy.get("notify") or {}
            if notify.get("mode") == "none":
                continue
            snap = self.store.latest_snapshot(host["id"])
            payload = (snap or {}).get("payload") or {}
            hid, hname = host["id"], host["name"]
            runs = self.store.runs(hid, 5)
            last_os = next((r for r in runs if r["kind"] in ("os", "stacks")), None)
            if last_os and last_os["result"] == "failed":
                conditions["patch_run_failed:%s" % hid] = (True, hname)
            else:
                conditions["patch_run_failed:%s" % hid] = (False, hname)
            pend = payload.get("pending") or {}
            since_sec = pend.get("pending_since_security")
            if (
                pend.get("security")
                and since_sec
                and now - int(since_sec) > int(notify.get("security_stale_days") or 3) * 86400
            ):
                conditions["patch_security_stale:%s" % hid] = (True, hname)
            else:
                conditions["patch_security_stale:%s" % hid] = (False, hname)
            reb = payload.get("reboot") or {}
            if (
                reb.get("required")
                and reb.get("since")
                and now - int(reb["since"]) > int(notify.get("reboot_stale_days") or 7) * 86400
            ):
                conditions["patch_reboot_stale:%s" % hid] = (True, hname)
            else:
                conditions["patch_reboot_stale:%s" % hid] = (False, hname)
            last_reboot = next((r for r in runs if r["kind"] == "reboot"), None)
            down = bool(
                last_reboot
                and last_reboot["result"] == "failed"
                and "did not come back" in (last_reboot.get("summary") or "")
                and snap is not None
                and not snap.get("ok", True)
            )
            conditions["patch_host_down_after_reboot:%s" % hid] = (down, hname)
            last_stack = next((r for r in runs if r["kind"] == "stacks"), None)
            conditions["patch_stack_failed:%s" % hid] = (
                bool(last_stack and last_stack["result"] == "failed"),
                hname,
            )
            regressed = False
            for r in runs:
                try:
                    checks = json.loads(r.get("checks") or "{}")
                except ValueError:
                    checks = {}
                regs = (checks.get("regressions") or {}) if isinstance(checks, dict) else {}
                if regs.get("units") or regs.get("containers"):
                    regressed = True
                    break
            conditions["patch_regression:%s" % hid] = (regressed, hname)
            for t in drivemod.troubles(payload.get("drives")):
                mark = hashlib.sha256((t["tone"] + t["mark"]).encode()).hexdigest()[:8]
                text = "%s in %s. %s" % (t["title"], hname, t["detail"])
                conditions["patch_drive:%s-%s:%s" % (t["key"], mark, hid)] = (True, hname, text)
            raw_sec = payload.get("security")
            sec: dict[str, Any] = raw_sec if isinstance(raw_sec, dict) else {}
            cs = sec.get("crowdsec") if isinstance(sec.get("crowdsec"), dict) else None
            cs_bad = False
            if cs:
                blocker = cs.get("blocker") if isinstance(cs.get("blocker"), dict) else {}
                cs_bad = bool(
                    cs.get("running") is False
                    or blocker.get("running") is False
                    or blocker.get("stale") is True
                )
            ignored = self._ignored_security(hid)
            if any(k in ignored for k in ("crowdsec_stopped", "crowdsec_blocker", "crowdsec_blocker_stale")):
                cs_bad = False
            conditions["crowdsec_stopped:%s" % hid] = (cs_bad, hname)
            if self.access_watch is not None:
                try:
                    view = self.access_watch.view(str(hid))
                    new_items = security_checks.unaccepted_access_items(view)
                    if new_items:
                        labels = [
                            str(it.get("label") or it.get("id") or "a new way in")[:100]
                            for it in new_items[:3]
                        ]
                        more = len(new_items) - len(labels)
                        text = "On %s: %s%s. Open Security to check it and say it is yours." % (
                            hname,
                            ", ".join(labels),
                            " and %d more" % more if more > 0 else "",
                        )
                        conditions["access_new:%s" % hid] = (True, hname, text)
                    else:
                        conditions["access_new:%s" % hid] = (False, hname)
                except Exception as e:  # noqa: BLE001 - must never break the other alerts
                    unchecked.append("access_new:%s" % hid)
                    log.warning("access alert conditions failed: %s: %s", type(e).__name__, e)
        try:  # Proxmox hosts: storage nearly full, guests without a recent backup
            conditions.update(self.pve_manage.alert_conditions(now))
        except Exception as e:  # noqa: BLE001 - must never break the other alerts
            unchecked.append("pve_")
            log.warning("Proxmox alert conditions failed: %s: %s", type(e).__name__, e)
        conditions = {k: v for k, v in conditions.items() if enabled(k.split(":")[0])}
        path = self.alerts_state_file
        with alertmod.locked(path):
            state = alertmod.load_state(path)
            messages, new_cond = alertmod.evaluate(
                conditions,
                state.get("conditions") or {},
                now,
                cooldown=int(settings.get("cooldown_secs") or alertmod.DEFAULT_COOLDOWN),
                server_name=self.server_name,
                caps=False,
            )
            # Per-run summaries (opt-in per policy), for runs finished since last eval.
            # Track the newest run id, not a timestamp: a run recorded in the same second as the
            # previous evaluation must still be delivered.
            last_run_id = state.get("patch_last_run_id")
            if not isinstance(last_run_id, int):
                last_eval = state.get("patch_last_eval")
                since = [last_eval] if isinstance(last_eval, int) else []
                last_run_id = self.store.max_run_id(*since)
            newest_run_id = last_run_id
            summaries = []
            for run in self.store.runs_after_id(last_run_id):
                newest_run_id = max(newest_run_id, int(run["id"]))
                if run["kind"] not in ("os", "stacks", "reboot") or run.get("finished") is None:
                    continue
                if run["result"] not in ("ok", "failed"):
                    continue
                host = self.store.get_host(run["host_id"])
                if not host:
                    continue
                if not (self.policy_of(host).get("notify") or {}).get("summary"):
                    continue
                summaries.append(
                    {
                        "key": "patch_summary:%s" % host["id"],
                        "kind": "alert",
                        "title": "%s: %s run %s" % (host["name"], run["kind"], run["result"]),
                        "message": "%s — %s" % (host["name"], run.get("summary") or ""),
                    }
                )
            state["patch_last_run_id"] = newest_run_id
            # Prune patch keys that are no longer evaluated (toggled off, notify none, host
            # detached) so they cannot stick "active" forever. A check that failed keeps its own.
            state["conditions"] = {
                k: v
                for k, v in new_cond.items()
                if not k.startswith(("patch_", "pve_", "crowdsec_", "access_"))
                or k in conditions
                or (enabled(k.split(":")[0]) and k.startswith(tuple(unchecked)))
            }
            state["patch_last_eval"] = now
            alertmod.queue_messages(state, "patching", messages + summaries)
            alertmod.save_json(path, state)
        deliveries = self._send_queued(settings, now)
        return {"messages": len(messages), "deliveries": deliveries}

    def _send_queued(self, settings, now):
        from opsdesk import alerts as alertmod

        def send(msg):
            hid = msg["key"].rsplit(":", 1)[-1] if ":" in msg["key"] else ""
            return self._deliver(settings, msg, self.store.get_host(hid) if hid else None)

        return alertmod.send_queued(self.alerts_state_file, "patching", send, now)

    def _ignored_security(self, host_id):
        """Finding ids ignored for one server (security.ignore), read from the state file."""
        try:
            import os as _os

            path = _os.path.join(self.state_dir, "security-ignored.json")
            with open(path) as f:
                data = json.load(f)
            ids = data.get(str(host_id)) if isinstance(data, dict) else None
            return set(ids) if isinstance(ids, list) else set()
        except OSError, ValueError:
            return set()

    def _deliver(self, settings, msg, host):
        from opsdesk import alerts as alertmod

        notify = (self.policy_of(host).get("notify") or {}) if host else {}
        if notify.get("mode") == "topic" and notify.get("topic"):
            cfg = dict(settings.get("ntfy") or {})
            cfg["topic"] = notify["topic"]
            if cfg.get("enabled") and cfg.get("server"):
                try:
                    alertmod.send_ntfy(cfg, msg)
                    return [{"destination": "ntfy:%s" % cfg["topic"], "ok": True, "detail": "sent"}]
                except Exception as e:  # noqa: BLE001 - delivery must never break collection
                    log.warning(
                        "ntfy alert (topic %s) failed: %s: %s",
                        cfg.get("topic"),
                        type(e).__name__,
                        str(e)[:200],
                    )
                    return [{"destination": "ntfy", "ok": False, "detail": "%s: %s" % (type(e).__name__, e)}]
            # Topic chosen but ntfy itself is off: fall back to the global
            # destinations rather than dropping the alert on the floor.
        return alertmod.send_to_destinations(settings, msg)
