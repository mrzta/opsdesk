"""Fixtures for the unit tests. They never call sudo or wg: the app's
`helper` function is replaced by FakeHelper, and the root helper script is
imported as a module and pointed at temporary files."""

import importlib
import json
import os
import re
import sys
import time
import types
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

import argon2
import pytest

os.environ.setdefault("OPSDESK_VPN_NEWS", "0")  # the Overview never fetches feeds in tests

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # the opsdesk package lives at the repo root
PASSWORD = "correct horse battery staple"


class FakeHelper:
    """Stands in for `sudo opsdesk-vpn-helper ...`; records every call."""

    def __init__(self):
        self.calls: list[tuple[str, ...]] = []
        self.fail: dict[str, str] = {}
        self.clients = [
            {"name": "phone", "pubkey": "PUB1", "created": 1_700_000_000, "ip": "10.8.0.2", "enabled": True},
            {"name": "nas", "pubkey": "PUB2", "created": 1_700_000_100, "ip": "10.8.0.3", "enabled": False},
        ]
        self.peers = [
            {
                "pubkey": "PUB1",
                "endpoint": "203.0.113.5:51000",
                "allowed": "10.8.0.2/32",
                "handshake": 0,
                "rx": 2048,
                "tx": 10,
            }
        ]
        self.info = {
            "iface": "wg7",
            "vpn_subnet": "10.8.0.0/24",
            "split_allowed": "10.8.0.0/24",
            "split_endpoint": "192.0.2.10:51820",
            "split_keepalive": "25",
            "full_endpoint": "vpn.example.net:51820",
            "full_allowed": "0.0.0.0/0, ::0/0",
            "install_home": "/home/pi",
        }
        self.interface = {"name": "wg7", "up": True, "listen_port": 51820, "error": ""}
        self.status = {
            "active": "active",
            "unit": "wg-quick@wg7",
            "SubState": "exited",
            "interface": "up",
            "port": 51820,
            "configured_port": 51820,
            "peer_count": 1,
            "expected_peers": 1,
            "latest_handshake": 1_700_000_100,
            "traffic_rx": 2048,
            "traffic_tx": 10,
            "Result": "success",
            "since": 1_699_000_000,
        }
        self.restart_result = {"ok": True, "unit": "wg-quick@wg7"}
        self.net = {
            "lan_access": False,
            "lan_subnet": "192.168.1.0/24",
            "default_lan_subnet": "192.168.1.0/24",
            "client_to_client": False,
            "c2c_source": "off",
            "c2c_in_wgconf": False,
            "lan_dev": "eth0",
            "lan_ip": "192.168.1.10",
            "wg_subnet": "10.8.0.0/24",
            "iface": "wg7",
            "docker_user": True,
            "split_clients": [{"name": "nas", "has_lan": False, "allowed": "10.8.0.0/24"}],
        }
        self.net_apply_result = None
        self.net_test_result = {
            "host": "192.168.1.50",
            "port": 445,
            "reachable": True,
            "detail": "connected in 3 ms",
        }
        self.service_check_result = {
            "host": "nas.int.demo.example",
            "port": 445,
            "type": "tcp",
            "expected": 0,
            "reachable": True,
            "ok": True,
            "status": 0,
            "ms": 12,
            "detail": "connected in 12 ms",
        }
        self.net_adopt_result = {
            "ok": True,
            "backup": "wg7.conf.bak-20261212-000000",
            "removed_lines": 2,
            "client_to_client": True,
            "c2c_source": "app",
        }
        self.dns = {
            "dns1": "9.9.9.9",
            "dns2": "",
            "dns_servers": ["9.9.9.9"],
            "clients": [
                {"name": "phone", "dns": ["94.140.14.14"], "needs_update": True},
                {"name": "laptop", "dns": ["9.9.9.9"], "needs_update": False},
            ],
            "split_count": 1,
            "needs_update_count": 1,
        }
        self.dns_check_result = {
            "server": "9.9.9.9",
            "test_name": "example.com",
            "reachable": True,
            "protocol": "udp",
            "ms": 12,
            "rcode": 0,
            "answers": ["93.184.215.14"],
            "detail": "NOERROR via UDP in 12 ms: 93.184.215.14",
            "vpn_address": False,
        }
        self.dns_save_result = {
            "ok": True,
            "dns1": "9.9.9.9",
            "dns2": "",
            "override": False,
            "backup": "server.conf.bak",
            "results": [],
        }
        self.dns_rewrite_result = {
            "ok": True,
            "dns": ["9.9.9.9"],
            "clients_changed": ["phone"],
            "skipped_split": [],
            "backup": "dns-rewrite-20261212-000000-abcdef.tar.gz",
        }
        _now = int(time.time())
        self.dns_bypass = {
            "dns1": "10.8.0.1",
            "dns2": "",
            "dns_servers": ["10.8.0.1"],
            "vpn_dns": "10.8.0.1",
            "clients": [
                {
                    "name": "phone",
                    "ip": "10.8.0.2",
                    "dns": ["10.8.0.1"],
                    "full_tunnel": True,
                    "via_server": True,
                    "stale": False,
                },
                {
                    "name": "nas",
                    "ip": "10.8.0.3",
                    "dns": ["9.9.9.9"],
                    "full_tunnel": True,
                    "via_server": False,
                    "stale": True,
                },
            ],
            "stale_clients": [],
            "stale_count": 0,
        }
        self.server_dns = {
            "nameservers": ["1.1.1.1", "9.9.9.9"],
            "via_local": False,
            "dns_answering": True,
            "dns_detail": "NOERROR via UDP in 1 ms (fake)",
            "symlink": False,
            "detail": "nameserver(s) 1.1.1.1, 9.9.9.9 are not this server's own DNS",
        }
        self.server_dns_apply_result = {
            "ok": True,
            "nameservers": ["127.0.0.1"],
            "via_local": True,
            "backup": "server-resolv-20261212-000000.bak",
            "detail": "NOERROR via UDP in 1 ms (fake)",
        }
        self.dns_fix_result = {
            "ok": True,
            "dns": ["9.9.9.9"],
            "clients_changed": ["phone"],
            "skipped_split": [],
            "backup": "dns-rewrite-20261212-000000-abcdef.tar.gz",
        }
        _pnow = int(time.time())
        _ppkgs = [
            {
                "name": "openssl",
                "current": "3.5.1-1",
                "new": "3.5.2-1+b1",
                "security": True,
                "origin": "Debian-Security:stable-security",
                "changelog": "https://tracker.debian.org/pkg/openssl",
            }
        ]
        self.patch_status = {
            "schema": 1,
            "host": {
                "hostname": "vpnbox",
                "os": "debian",
                "os_version": "13 (trixie)",
                "codename": "trixie",
                "kernel_running": "6.12.38",
                "kernel_installed_newest": "6.12.38",
                "kernel_reboot_needed": False,
            },
            "collected_at": _pnow,
            "supported": True,
            "unsupported_reason": "",
            "pending": {
                "total": 1,
                "security": 1,
                "packages": _ppkgs,
                "removals": [],
            },
            "holds": [{"name": "docker-ce", "permanent": True}],
            "reboot": {"required": True, "since": _pnow - 86400, "packages": ["libc6"]},
            "last_auto_run": {"finished_at": _pnow - 3600, "result": "ok", "packages_changed": 3},
            "space": {
                "root_free_mb": 8123,
                "boot_free_mb": 412,
                "root_total_mb": 30000,
                "boot_total_mb": 960,
            },
            "next_scheduled": {},
            "handmade": {"present": True, "files": ["/etc/apt/apt.conf.d/20auto-upgrades"]},
            "stacks": [],
        }
        self.metrics = {
            "schema": 1,
            "ts": _pnow,
            "host": {
                "name": "vpnbox",
                "os": "Debian 13 (trixie)",
                "vcpus": 4,
                "ram_total": 8_000_000_000,
                "uptime": 432000,
            },
            "cpu": 18.0,
            "mem": {"used": 3_360_000_000, "total": 8_000_000_000, "pct": 42.0},
            "disk": {
                "root": {
                    "mount": "/",
                    "device": "/dev/vda2",
                    "total": 100_000_000_000,
                    "used": 40_000_000_000,
                    "free": 60_000_000_000,
                    "pct": 40.0,
                },
                "worst": {"mount": "/", "pct": 40.0},
                "mounts": [],
            },
            "load": {"one": 0.5, "five": 0.4, "fifteen": 0.3},
            "processes": [
                {"name": "reindex.php", "cpu": 72.0, "mem": 420_000_000},
                {"name": "php-fpm", "cpu": 11.0, "mem": 180_000_000},
                {"name": "nginx", "cpu": 3.0, "mem": 40_000_000},
            ],
            "services": [
                {"name": "nginx", "state": "active"},
                {"name": "docker", "state": "active"},
                {"name": "ssh", "state": "active"},
            ],
        }
        self.patch_dryrun = {
            "mode": "security",
            "packages": _ppkgs,
            "removals": [],
            "total": 1,
            "security_count": 1,
            "digest": "deadbeefcafe",
            "restarts": {
                "source": "needrestart",
                "services_known": True,
                "kernel": {"running": "6.12.38", "expected": "6.12.38", "status": "current"},
                "services": ["ssh.service"],
                "containers": [],
                "sessions": 0,
                "reboot_required": False,
                "reboot_packages": [],
            },
            "free_root_mb": 8123,
            "free_boot_mb": 412,
            "checked_at": _pnow,
        }
        self.patch_run_result = {
            "ok": True,
            "mode": "security",
            "changed": ["openssl"],
            "removals": [],
            "duration_secs": 12,
            "excerpt": "Setting up openssl ...",
        }
        self.patch_detect = {
            "files": {
                "/etc/apt/apt.conf.d/20auto-upgrades": (
                    "Unattended-Upgrade::Allowed-Origins {\n"
                    '\t"${distro_id}:${distro_codename}-security";\n};\n'
                ),
                "/etc/apt/apt.conf.d/52upkeep": 'Unattended-Upgrade::AutocleanInterval "7";\n',
                "/usr/local/sbin/docker-update.sh": ("#!/bin/sh\nfor d in /srv/stacks/*/; do true; done\n"),
                "/etc/systemd/system/docker-update.timer": "[Timer]\nOnUnitActiveSec=4h\n",
            },
            "markers": ["/srv/stacks/media"],
        }
        self.patch_applied = []
        self.ai_settings = {
            "provider": "anthropic",
            "base_url": "",
            "audit_model": "claude-opus-5-5",
            "nightly_model": "claude-opus-5-5",
            "nightly": False,
            "token_budget": 400000,
            "key_set": False,
            "key_last4": "",
        }
        self.ai_key = ""
        self.dns_server = {
            "installed": True,
            "configured": True,
            "running": True,
            "answering": True,
            "detail": "NOERROR via UDP in 1 ms (fake)",
            "vpn_ip": "10.77.0.1",
            "zone": "int.demo.example",
            "upstreams": ["9.9.9.9", "149.112.112.112"],
            "blocking": True,
            "nightly": True,
            "lists": [
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt"
            ],
            "allow": [],
            "presets": [
                {
                    "id": "hagezi-pro",
                    "label": "HaGeZi Multi PRO",
                    "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt",
                }
            ],
            "blocked_count": 237143,
            "list_counts": {},
            "lists_updated": 1_700_000_000,
            "lists_error": "",
            "port53": {"ok": True, "owners": ["dnsmasq"], "conflict": False, "detail": "dnsmasq"},
            "stats": {
                "today": {"day": "2026-12-14", "queries": 4310, "blocked": 820, "pct": 19.0},
                "days": [
                    {"day": "2026-12-%02d" % d, "queries": 9000 + d, "blocked": 1500, "pct": 16.6}
                    for d in range(8, 15)
                ],
                "week": {"queries": 63077, "blocked": 10500, "pct": 16.6},
            },
            "ready": True,
        }
        self.zone_status = {
            "zone": "int.demo.example",
            "enabled": False,
            "ready": True,
            "server": self.dns_server,
            "records": [],
            "desired_auto": [],
            "manual_records": [],
            "drift": {"add": [], "remove": []},
            "vpn_ip": "10.77.0.1",
        }
        self.links_status = {
            "nodes": [],
            "exits": {},
            "fallback": [],
            "home": [],
            "dns": {},
            "lans": [],
            "own": ["192.168.0.0/24"],
        }
        self.cert_status = {
            "present": False,
            "path": "/var/lib/opsdesk-vpn/tls/cert.pem",
            "ok": True,
            "key_present": False,
            "token_configured": False,
            "token_error": "cloudflare token file not found (/etc/opsdesk-vpn/cloudflare.token)",
            "last_renew": {},
            "zone": "int.demo.example",
        }
        self.conf = (
            "[Interface]\nPrivateKey = SECRET\nAddress = 10.8.0.2/24\nDNS = 10.8.0.1\n\n"
            "[Peer]\nPublicKey = SPUB\nPresharedKey = PSK\nEndpoint = vpn.example.net:51820\n"
            "AllowedIPs = 0.0.0.0/0, ::0/0\n"
        )

    backup_preview = {
        "id": "upload-20261212-101500-0a1b2c3d",
        "server": "vpnbox",
        "app_version": "1.3.0",
        "format_version": 1,
        "created": 1_700_000_000,
        "size": 2048,
        "clients": 2,
        "client_names": ["phone", "nas"],
        "clients_now": 3,
        "clients_added": [],
        "clients_removed": ["tv"],
        "areas": ["settings", "state", "wireguard"],
        "files": 9,
        "files_added": [],
        "files_changed": ["wireguard/wg0.conf"],
        "files_removed": ["wireguard/configs/tv.conf"],
        "unchanged": 8,
        "settings_changed": [{"key": "DNS1", "now": "9.9.9.9", "backup": "1.1.1.1"}],
        "server_key_changed": False,
        "skipped": [],
    }

    def __call__(self, *args, binary=False, timeout=150, input=None):
        self.calls.append(args)
        if input is not None:
            self.last_input = input  # the last call that sent something (status reads send nothing)
        from opsdesk.errors import HelperError

        if args[0] in self.fail:
            raise HelperError(self.fail[args[0]])
        if args[0] == "server-ready":
            return json.dumps({"configured": True})
        if args[0] == "server-settings":
            values = {"host": "vpn.example.net", "port": "51820", "subnet": "10.8.0.0/24", "mtu": "1420"}
            return json.dumps({"configured": True, "settings": values, "interfaces": []})
        if args[0] == "ai-settings-get":
            return json.dumps(self.ai_settings)
        if args[0] == "ai-api-key":
            if not self.ai_key:
                raise HelperError("AI API key not saved")
            return json.dumps({"key": self.ai_key})
        if args[0] == "ai-settings-save":
            opts = {}
            for a in args[1:]:
                k, _, v = a.partition("=")
                opts[k] = v
            raw = (input or b"").decode("utf-8", "replace").strip()
            if opts.get("clear_key") == "1":
                self.ai_key = ""
            elif raw:
                self.ai_key = raw
            for k in ("provider", "base_url", "audit_model", "nightly_model"):
                if k in opts:
                    self.ai_settings[k] = opts[k]
            if "nightly" in opts:
                self.ai_settings["nightly"] = opts["nightly"] == "on"
            if "token_budget" in opts:
                self.ai_settings["token_budget"] = int(opts["token_budget"])
            self.ai_settings["key_set"] = bool(self.ai_key)
            self.ai_settings["key_last4"] = self.ai_key[-4:] if len(self.ai_key) > 4 else ""
            return json.dumps({"ok": True, **self.ai_settings})
        snap = {"clients": self.clients, "peers": self.peers, "interface": self.interface}
        if args[0] in ("client-settings", "client-key-prepare", "client-key-confirm"):
            if args[0] == "client-key-confirm" and args[3] != "10.8.0.9":
                raise HelperError("the confirmation did not come through the new connection")
            server = {"endpoint": "vpn.example.net:51820", "public_key": "SERVER"}
            return json.dumps({"addresses": ["10.8.0.2/24"], "allowed": ["10.8.0.0/24"], "server": server})
        if args[0] == "client-allowed":
            return json.dumps({"changed": True, "allowed": args[2].split(",")})
        if args[0] == "net-apply":
            if self.net_apply_result is not None:
                return json.dumps(self.net_apply_result)
            chosen, exact, lan_seen = [], False, False
            for a in args[1:]:
                k, _, v = a.partition("=")
                if k == "lan":
                    self.net["lan_access"] = v == "on"
                    lan_seen = True
                elif k == "c2c":
                    self.net["client_to_client"] = v == "on"
                    self.net["c2c_source"] = "app" if v == "on" else "off"
                elif k == "lan_subnet":
                    self.net["lan_subnet"] = v
                elif k == "client":
                    chosen.append(v)
                elif k == "clients" and v == "exact":
                    exact = True
            # Mirror the helper: exact mode sets every split client's LAN from the ticked
            # list; without it, listed clients only gain LAN; a global LAN-off clears all.
            changed = []
            for c in self.net["split_clients"]:  # type: ignore[attr-defined]
                want_lan = c["name"] in chosen if exact else (c["has_lan"] or c["name"] in chosen)
                if not self.net["lan_access"] and lan_seen:
                    want_lan = False
                if want_lan != c["has_lan"]:
                    c["has_lan"] = want_lan
                    changed.append(c["name"])
            return json.dumps(
                {
                    "ok": True,
                    "before": "lan=off c2c=off",
                    "after": "applied",
                    "clients_changed": changed,
                    "lan_access": self.net["lan_access"],
                    "lan_subnet": self.net["lan_subnet"],
                    "client_to_client": self.net["client_to_client"],
                    "c2c_source": self.net["c2c_source"],
                    "split_clients": self.net["split_clients"],
                }
            )
        out = {
            "list": json.dumps(self.clients),
            "dump": json.dumps(self.peers),
            "snapshot": json.dumps(snap),
            "info": json.dumps(self.info),
            "status": json.dumps(self.status),
            "net-status": json.dumps(self.net),
            "net-test-host": json.dumps(self.net_test_result),
            "net-adopt-c2c": json.dumps(self.net_adopt_result),
            "service-check": json.dumps(self.service_check_result),
            "dns-ask": json.dumps(
                {
                    "name": "example.com",
                    "type": "A",
                    "rows": [
                        {
                            "server": "1.1.1.1",
                            "who": "",
                            "ok": True,
                            "ms": 2,
                            "rcode": 0,
                            "said": "NOERROR",
                            "records": [{"type": "A", "value": "93.184.216.34", "ttl": 300}],
                        }
                    ],
                }
            ),  # fmt: skip
            "dns-status": json.dumps(self.dns),
            "dns-check": json.dumps(self.dns_check_result),
            "dns-save": json.dumps(self.dns_save_result),
            "dns-rewrite": json.dumps(self.dns_rewrite_result),
            "dns-bypass-status": json.dumps(self.dns_bypass),
            "dns-fix-stale": json.dumps(self.dns_fix_result),
            "server-dns-status": json.dumps(self.server_dns),
            "server-dns-apply": json.dumps(self.server_dns_apply_result),
            "metrics": json.dumps(self.metrics),
            "patch-status": json.dumps(self.patch_status),
            "patch-refresh": json.dumps({"ok": True}),
            "patch-dryrun": json.dumps(self.patch_dryrun),
            "patch-run": json.dumps(self.patch_run_result),
            "patch-policy-apply": json.dumps(
                {
                    "ok": True,
                    "written": ["/etc/apt/apt.conf.d/51opsdesk-patching"],
                    "removed": [],
                    "notes": [],
                }
            ),
            "patch-detect": json.dumps(self.patch_detect),
            "patch-adopt": json.dumps(
                {
                    "ok": True,
                    "written": ["/etc/apt/apt.conf.d/51opsdesk-patching"],
                    "removed": ["/etc/apt/apt.conf.d/20auto-upgrades"],
                    "backup_dir": "/var/backups/opsdesk-patching/x",
                }
            ),
            "stacks-status": json.dumps(
                {
                    "stacks": [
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
                                    "checked_at": 1700000000,
                                }
                            ],
                            "last_run": {},
                        }
                    ]
                }
            ),
            "stacks-update": json.dumps(
                {
                    "ok": True,
                    "stacks": [{"path": "/srv/stacks/media", "result": "updated", "changed_images": []}],
                }
            ),
            "patch-reboot": json.dumps({"ok": True, "scheduled": False}),
            "patch-schedule-reboot": json.dumps({"ok": True, "scheduled": True, "at": 1794630000}),
            "patch-cancel-reboot": json.dumps({"ok": True}),
            "cert-settings-save": json.dumps(
                {"ok": True, "email": "ops@example.com", "token_configured": True}
            ),
            "cert-token-test": json.dumps({"ok": True, "detail": "token is valid and active"}),
            "dns-server-status": json.dumps(self.dns_server),
            "dns-server-save": json.dumps(
                {"ok": True, "restarted": True, "blocked": 237143, "list_errors": []}
            ),
            "dns-lists-update": json.dumps(
                {"ok": True, "restarted": True, "blocked": 237150, "list_errors": []}
            ),
            "dns-pause": json.dumps(
                {"ok": True, "restarted": True, "blocked": 237150, "paused_until": 1797300000}
            ),
            "dns-lookup": json.dumps(
                {
                    "name": "ads.example.com",
                    "internal": False,
                    "blocked": True,
                    "blocked_by": ["https://example.org/list"],
                    "matched": "example.com",
                    "allowed_by": "",
                    "answer": {},
                }
            ),
            "zone-status": json.dumps(self.zone_status),
            "zone-enable": json.dumps(
                {"ok": True, "enabled": True, "added": [], "removed": [], "records": []}
            ),
            "zone-disable": json.dumps({"ok": True, "enabled": False}),
            "zone-reconcile": json.dumps({"ok": True, "added": [], "removed": [], "records": []}),
            "zone-add": json.dumps(
                {
                    "ok": True,
                    "record": {"domain": "nas.int.demo.example", "answer": "192.168.0.50", "kind": "A"},
                }
            ),
            "zone-delete": json.dumps(
                {"ok": True, "deleted": {"domain": "nas.int.demo.example", "answer": "192.168.0.50"}}
            ),
            "cert-status": json.dumps(self.cert_status),
            "domains-status": json.dumps(
                {"enabled": True, "domains": [{"zone": "int.demo.example", "main": True, "has_key": True}]}
            ),
            "links-status": json.dumps(self.links_status),
            "domain-add": json.dumps({"ok": True, "zone": "lab.example.test", "has_key": True}),
            "cert-renew": json.dumps(
                {"ok": True, "method": "fake", "cert": "/var/lib/opsdesk-vpn/tls/cert.pem"}
            ),
            "restart": json.dumps(self.restart_result),
            "conf": self.conf,
            "backup-stage": json.dumps(self.backup_preview),
            "backup-preview": json.dumps(
                {**self.backup_preview, "id": next((a[3:] for a in args if a.startswith("id=")), "")}
            ),
            "backup-restore": json.dumps(
                {
                    "ok": True,
                    "pre_restore": "pre-restore-20261212-101600-0a1b2c3d",
                    "clients": 2,
                    "unit": "wg-quick@wg7",
                    "peer_count": 1,
                    "notes": [],
                }
            ),
        }.get(args[0], json.dumps({"ok": True}))
        if args[0] == "backup-create":
            return b"\x1f\x8b fake"
        return out.encode() if binary else out

    def called(self, verb):
        return [c for c in self.calls if c[0] == verb]


class AppHandle:
    """The app under test plus its container, so tests can reach and replace services."""

    def __init__(self, app, monkeypatch):
        self.app = app
        self.patch = monkeypatch.setattr
        self.container = app.extensions["opsdesk"]

    @property
    def helper(self):
        return self.container.helper

    def history_store(self):
        from opsdesk.core.stores import history_store

        return history_store(self.container)

    def __getattr__(self, name):
        if hasattr(self.container, name):
            return getattr(self.container, name)
        for modname in ("opsdesk.web.ctx", "opsdesk.formatting"):
            mod = importlib.import_module(modname)
            if hasattr(mod, name):
                return getattr(mod, name)
        raise AttributeError(name)


@pytest.fixture
def app_mod(tmp_path, monkeypatch):
    """A fresh app (create_app) whose state, log and helper are all temporary."""
    monkeypatch.setenv("OPSDESK_VPN_STATE", str(tmp_path))
    monkeypatch.setenv("OPSDESK_VPN_LOG", str(tmp_path / "actions.log"))
    monkeypatch.syspath_prepend(str(ROOT))
    from opsdesk.config import Config
    from opsdesk.web.factory import create_app

    # Cheap argon2 parameters for the test admin; verify() reads them from the hash.
    fast = argon2.PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
    (tmp_path / "admin.json").write_text(json.dumps({"user": "admin", "hash": fast.hash(PASSWORD)}))
    config = replace(Config.from_env(root=ROOT), snapshot_ttl=0)  # tests change the fake between requests
    app = create_app(config, helper=FakeHelper())
    monkeypatch.setattr(time, "sleep", lambda s: None)  # failed-login delay
    app.config["TESTING"] = True
    with app.app_context():
        yield AppHandle(app, monkeypatch)


@pytest.fixture
def fake(app_mod) -> FakeHelper:
    return app_mod.helper


@pytest.fixture
def client(app_mod):
    return app_mod.app.test_client()


def csrf_of(resp) -> str:
    """The token in a page's form (sign-in, first run, invite)."""
    m = re.search(r'name="csrf" value="([^"]+)"', resp.get_data(as_text=True))
    assert m, "no CSRF field"
    return m.group(1)


def session_csrf(client) -> str:
    """The signed-in browser's token, as the interface reads it."""
    return client.get("/api/v1/session").get_json()["result"]["csrf"]


def signed_in(client) -> bool:
    return client.get("/api/v1/session").status_code == 200


def op(client, op_id, _status=200, **inp):
    """Run an operation through /api/v1 as the interface does; its result, or the error's message."""
    r = client.post("/api/v1/ops/" + op_id, json=inp, headers={"X-CSRF-Token": session_csrf(client)})
    body = r.get_json()
    assert r.status_code == _status, (op_id, r.status_code, body)
    return body["result"] if body["ok"] else body["error"]["message"]


def login(client, password=PASSWORD, user="admin"):
    tok = csrf_of(client.get("/login"))
    return client.post("/login", data={"csrf": tok, "username": user, "password": password})


@pytest.fixture
def authed(client):
    """A logged-in test client; its CSRF token is on .csrf."""
    resp = login(client)
    assert resp.status_code == 302
    client.csrf = session_csrf(client)
    return client


@pytest.fixture
def helper_mod(tmp_path, monkeypatch):
    """opsdesk/helper.py loaded as a fresh module per test."""
    path = ROOT / "opsdesk" / "helper.py"
    # Loaded as a fresh module per test, so each one gets its own patched globals.
    mod = types.ModuleType("opsdesk_vpn_helper")
    mod.__file__ = str(path)
    exec(compile(path.read_text(), str(path), "exec"), mod.__dict__)  # noqa: S102 (our own helper)
    wg = tmp_path / "wireguard"
    (wg / "configs").mkdir(parents=True)
    monkeypatch.setattr(mod, "WGDIR", str(wg))
    monkeypatch.setattr(mod, "CONFDIR", str(wg / "configs"))
    monkeypatch.setattr(mod, "LOCK_FILE", str(tmp_path / "helper.lock"))
    monkeypatch.setattr(mod, "DEFAULTS_FILE", str(tmp_path / "defaults"))
    monkeypatch.setattr(mod, "SERVER_CONF", str(tmp_path / "server.conf"))
    monkeypatch.setattr(mod, "PATCH_APT_STAMP", str(tmp_path / "apt-stamp"))
    monkeypatch.setattr(mod, "ZONE", "int.example.test")
    monkeypatch.setattr(mod, "ZONE_STATE_FILE", str(tmp_path / "dns-zone.json"))
    (tmp_path / "dns-zone.json").write_text('{"enabled": false, "records": [], "zone": "int.example.test"}')
    monkeypatch.setattr(mod, "DNS_DIR", str(tmp_path / "dns"))
    return mod


@contextmanager
def open_app(
    base_tmp: Path,
    name: str,
    *,
    with_admin: bool = True,
    login_authed: bool = True,
    env: dict[str, str] | None = None,
    fake: FakeHelper | None = None,
):
    """Build a fresh isolated (app_mod, fake, client, authed) tuple inside a sub-directory."""
    sub = base_tmp / name
    sub.mkdir(parents=True, exist_ok=True)
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("OPSDESK_VPN_STATE", str(sub))
        mp.setenv("OPSDESK_VPN_LOG", str(sub / "actions.log"))
        for k, v in (env or {}).items():
            if v is None:
                mp.delenv(k, raising=False)
            else:
                mp.setenv(k, v)
        mp.syspath_prepend(str(ROOT))
        from opsdesk.config import Config
        from opsdesk.web.factory import create_app

        if with_admin:
            fast = argon2.PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
            (sub / "admin.json").write_text(json.dumps({"user": "admin", "hash": fast.hash(PASSWORD)}))
        helper = fake if fake is not None else FakeHelper()
        config = replace(Config.from_env(root=ROOT), snapshot_ttl=0)
        app = create_app(config, helper=helper)
        mp.setattr(time, "sleep", lambda s: None)
        app.config["TESTING"] = True
        with app.app_context():
            handle = AppHandle(app, mp)
            client = app.test_client()
            authed = None
            if with_admin and login_authed and config.auth != "none":
                authed_client: Any = app.test_client()
                resp = login(authed_client)
                if resp.status_code == 302:
                    authed_client.csrf = session_csrf(authed_client)
                    authed = authed_client
            yield handle, helper, client, authed


@contextmanager
def open_helper(base_tmp: Path, name: str):
    """Load a fresh isolated opsdesk/helper.py module pointed at base_tmp/name."""
    sub = base_tmp / name
    sub.mkdir(parents=True, exist_ok=True)
    path = ROOT / "opsdesk" / "helper.py"
    with pytest.MonkeyPatch.context() as mp:
        mod = types.ModuleType("opsdesk_vpn_helper")
        mod.__file__ = str(path)
        exec(compile(path.read_text(), str(path), "exec"), mod.__dict__)  # noqa: S102 (our own helper)
        wg = sub / "wireguard"
        (wg / "configs").mkdir(parents=True, exist_ok=True)
        mp.setattr(mod, "WGDIR", str(wg))
        mp.setattr(mod, "CONFDIR", str(wg / "configs"))
        mp.setattr(mod, "LOCK_FILE", str(sub / "helper.lock"))
        mp.setattr(mod, "DEFAULTS_FILE", str(sub / "defaults"))
        mp.setattr(mod, "STATE_DIR", str(sub / "state"))  # and the key for saved credentials
        mp.setattr(mod, "SERVER_CONF", str(sub / "server.conf"))
        mp.setattr(mod, "PATCH_APT_STAMP", str(sub / "apt-stamp"))
        mp.setattr(mod, "ZONE", "int.example.test")
        mp.setattr(mod, "ZONE_STATE_FILE", str(sub / "dns-zone.json"))
        (sub / "dns-zone.json").write_text('{"enabled": false, "records": [], "zone": "int.example.test"}')
        mp.setattr(mod, "DNS_DIR", str(sub / "dns"))
        yield mod, sub, mp
