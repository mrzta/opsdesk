#!/usr/bin/env python3
"""Generate bin/opsdesk-remote from the patching section of opsdesk/helper.py.

The remote script must stand alone on a managed host (there is no opsdesk
package there), so it is generated from the one copy of the patching logic:
everything between the patching banner and the CMDS registration in helper.py,
wrapped with a header (constants + shims) and a JSON-stdin/stdout dispatch.

Usage: packaging/make-remote.py [--check]   (rewrites bin/opsdesk-remote, or
verifies it is up to date with --check; tests use build_remote() directly.)
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
START = "# ---------------------------------------------------------------- patching\n"
END = "\nCMDS.update("

HEADER = '''#!/usr/bin/env python3
"""opsdesk-remote: the patching agent on a managed host (docs/PATCHING.md §1.3).

Installed at /usr/local/lib/opsdesk/opsdesk-remote and run only through the
forced-command SSH key OpsDesk VPN enrols. One JSON object on stdin
{"op": "...", "mode": "...", "input": {...}}, one JSON object on stdout.
Generated from opsdesk/helper.py by packaging/make-remote.py — do not edit
this file directly; edit the patching section in helper.py and regenerate.
"""

import contextlib
import datetime
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time


# Binary/dir constants (env-overridable for tests; production uses defaults).
def _env(name, default):
    return os.environ.get("OPSDESK_REMOTE_" + name, default)


APT_GET = _env("APT_GET", "/usr/bin/apt-get")
APT_MARK = _env("APT_MARK", "/usr/bin/apt-mark")
APT_CACHE = _env("APT_CACHE", "/usr/bin/apt-cache")
DPKG_QUERY = _env("DPKG_QUERY", "/usr/bin/dpkg-query")
DPKG_STATUS = _env("DPKG_STATUS", "/var/lib/dpkg/status")
NEEDRESTART = _env("NEEDRESTART", "/usr/sbin/needrestart")
UNATTENDED_UPGRADE = _env("UNATTENDED_UPGRADE", "/usr/bin/unattended-upgrade")
UNAME = _env("UNAME", "/usr/bin/uname")
SYSTEMCTL = _env("SYSTEMCTL", "/usr/bin/systemctl")
OS_RELEASE = _env("OS_RELEASE", "/etc/os-release")
PATCH_APT_CONF = _env("PATCH_APT_CONF", "/etc/apt/apt.conf.d/51opsdesk-patching")
PATCH_DROPIN_DIR = _env("PATCH_DROPIN_DIR", "/etc/systemd/system")
PATCH_BACKUP_DIR = _env("PATCH_BACKUP_DIR", "/var/backups/opsdesk-patching")
PATCH_LOCK_FILE = _env("PATCH_LOCK_FILE", "/run/opsdesk-patching.lock")
PATCH_RESULT_DIR = _env("PATCH_RESULT_DIR", "/var/lib/opsdesk-patching")
DPKG_LOCK_FILE = _env("DPKG_LOCK_FILE", "/var/lib/dpkg/lock-frontend")
REBOOT_REQUIRED = _env("REBOOT_REQUIRED", "/var/run/reboot-required")
REBOOT_REQUIRED_PKGS = _env("REBOOT_REQUIRED_PKGS", "/var/run/reboot-required.pkgs")
UUA_LOG = _env("UUA_LOG", "/var/log/unattended-upgrades/unattended-upgrades.log")
BOOT_DIR = _env("BOOT_DIR", "/boot")
HANDMADE_20AUTO = _env("HANDMADE_20AUTO", "/etc/apt/apt.conf.d/20auto-upgrades")
HANDMADE_52KEEP = _env("HANDMADE_52KEEP", "/etc/apt/apt.conf.d/52upkeep")
HANDMADE_DOCKER_SH = _env("HANDMADE_DOCKER_SH", "/usr/local/sbin/docker-update.sh")
HANDMADE_DOCKER_TIMER = _env("HANDMADE_DOCKER_TIMER", "/etc/systemd/system/docker-update.timer")
DOCKER = _env("DOCKER", "/usr/bin/docker")
SYSTEMD_RUN = _env("SYSTEMD_RUN", "/usr/bin/systemd-run")
SHUTDOWN = _env("SHUTDOWN", "/usr/sbin/shutdown")
WG_CONF_DIR = _env("WG_CONF_DIR", "/etc/wireguard")
PATCH_STACKS_CONF = _env("PATCH_STACKS_CONF", "/etc/opsdesk-patching/stacks.json")
PATCH_DIGEST_CACHE = _env("PATCH_DIGEST_CACHE", "/var/cache/opsdesk-patching/digests.json")
PATCH_DIGEST_TTL = 6 * 3600
PATCH_INSTALLED_CACHE = _env("PATCH_INSTALLED_CACHE", "/var/cache/opsdesk-patching/installed.json")
PATCH_INSTALLED_TTL = 86400
PATCH_INSTALLED_MAX = 5000
STACK_MARKER = ".no-auto-update"
STACK_ROOTS = (_env("STACK_ROOTS", "/srv/stacks"),)
APT_CONF_DIR = _env("APT_CONF_DIR", "/etc/apt/apt.conf.d")
BOOT_ID_FILE = _env("BOOT_ID_FILE", "/proc/sys/kernel/random/boot_id")
PROC_UPTIME = _env("PROC_UPTIME", "/proc/uptime")
PVESH = _env("PVESH", "/usr/bin/pvesh")
PVE_JOB_DIR = _env("PVE_JOB_DIR", "/run/opsdesk-pve")
SYS_CLASS_NET = _env("SYS_CLASS_NET", "/sys/class/net")
APT_STOCK_UNATTENDED = "50unattended-upgrades"
ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
    "TERM": "dumb",
}
SCRIPT_VERSION = "1"


class _Die(Exception):
    pass


def die(msg, code=2):
    raise _Die(str(msg))


def err_write(text):
    sys.stderr.write(text)


def run(argv, timeout=60):
    return subprocess.run(
        argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, env=ENV, timeout=timeout, cwd="/"
    )


_STDIN = {"data": b"", "pos": 0}


def stdin_read(n):
    data = _STDIN["data"][_STDIN["pos"] : _STDIN["pos"] + n]
    _STDIN["pos"] += len(data)
    return data


def read_kv(path):
    out = {}
    try:
        with open(path) as f:
            for ln in f:
                ln = ln.strip()
                if not ln or ln.startswith("#") or "=" not in ln:
                    continue
                k, v = ln.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return out


'''

FOOTER = """

def _hello():
    kv = read_kv(OS_RELEASE)
    sha = ""
    if globals().get("OPSDESK_SOURCE"):
        sha = hashlib.sha256(globals()["OPSDESK_SOURCE"]).hexdigest()
    else:
        try:
            with open(os.path.abspath(__file__), "rb") as f:
                sha = hashlib.sha256(f.read()).hexdigest()
        except OSError:
            pass
    import socket

    print(
        json.dumps(
            {
                "version": SCRIPT_VERSION,
                "sha256": sha,
                "hostname": socket.gethostname(),
                "os": (kv.get("ID") or "").lower(),
                "os_version": kv.get("VERSION") or kv.get("VERSION_ID") or "",
                "supported": (kv.get("ID") or "").lower() in ("debian", "ubuntu"),
                "boot_id": (_patch_read_text(BOOT_ID_FILE) or "").strip(),
            }
        )
    )


# Operations that edit this host's settings or packages take its one lock. Reads never wait, and neither
# do quick actions that must get through during a long update: restarting something, power, blocking an
# address, cancelling a planned reboot.
_CHANGES = {
    "drives-setup", "holds-release", "python-latest", "patch-refresh", "patch-dryrun", "patch-run",
    "patch-policy-apply", "patch-adopt", "stacks-update",
    "patch-reboot", "patch-schedule-reboot", "pve-snapshot", "pve-snapshot-delete", "pve-rollback",
    "pve-backup", "pve-do", "pve-set", "pve-resize", "pve-config-set", "pve-action",
    "mount-apply-source", "mount-apply-dest", "mount-remount", "mount-remove-source", "mount-remove-dest",
    "vpn-route",
}


def _changes_host(op, data):
    if op == "stack":
        return data.get("do") in ("create", "change", "start", "stop", "remove")
    if op == "docker-clean":
        return not data.get("look")
    if op == "vpn-link":
        return data.get("facts") is not True
    if op == "sec-fix":
        return data.get("step") != "check"
    return op in _CHANGES


def main():
    global PATCH_LOCK_WAIT
    PATCH_LOCK_WAIT = 20  # less than the shortest time OpsDesk waits for an answer
    if sys.argv[1:] == ["--timer"]:
        # opsdesk-stack-update.timer entry: policy in PATCH_STACKS_CONF, update
        # every non-protected stack. Output goes to the journal.
        try:
            with open(PATCH_STACKS_CONF) as f:
                cfg = json.load(f)
        except Exception:
            cfg = {}
        _STDIN["data"] = json.dumps(
            {
                "all": True,
                "protected": cfg.get("protected") or [],
                "per_stack": cfg.get("per_stack") or {},
                "mode": cfg.get("mode") or "auto",
                "rollback": cfg.get("rollback") is not False,
                "scheduled": True,
            }
        ).encode()
        _STDIN["pos"] = 0
        PATCH_LOCK_WAIT = 1800  # nobody is waiting for the timer: let another change finish
        try:
            with _patch_host_lock():
                cmd_stacks_update([])
        except _Die as e:
            print(json.dumps({"error": {"code": "failed", "message": str(e)[:2000]}}))
            return 2
        return 0
    raw = sys.stdin.buffer.read()
    try:
        req = json.loads(raw or b"{}")
    except ValueError:
        print(json.dumps({"error": {"code": "bad_json", "message": "request is not JSON"}}))
        return 2
    _STDIN["data"] = json.dumps(req.get("input") or {}).encode()
    _STDIN["pos"] = 0
    op = str(req.get("op") or "")
    mode = str(req.get("mode") or "")
    held = contextlib.ExitStack()
    try:
        if _changes_host(op, req.get("input") or {}):
            held.enter_context(_patch_host_lock())
        if op == "hello":
            _hello()
        elif op == "metrics":
            extra = (req.get("input") or {}).get("services") or []
            cmd_metrics(["services=" + ",".join(str(x) for x in extra)] if extra else [])
        elif op == "patch-status":
            cmd_patch_status([])
        elif op == "drives-setup":
            cmd_drives_setup([])
        elif op == "holds-release":
            cmd_holds_release([])
        elif op == "python-latest":
            cmd_python_latest([])
        elif op == "patch-refresh":
            cmd_patch_refresh([])
        elif op == "patch-dryrun":
            cmd_patch_dryrun([mode])
        elif op == "patch-run":
            cmd_patch_run([mode])
        elif op == "patch-result":
            cmd_patch_result([])
        elif op == "patch-policy-apply":
            cmd_patch_policy_apply([])
        elif op == "patch-detect":
            cmd_patch_detect([])
        elif op == "patch-adopt":
            cmd_patch_adopt([])
        elif op == "containers":
            cmd_containers([])
        elif op == "update-notes":
            cmd_update_notes([])
        elif op == "container-logs":
            cmd_container_logs([])
        elif op == "container-act":
            cmd_container_act([])
        elif op == "stack":
            cmd_stack([])
        elif op == "docker-clean":
            cmd_docker_clean([])
        elif op == "lan-scan":
            cmd_lan_scan([])
        elif op == "lan-wake":
            cmd_lan_wake([])
        elif op == "unit-restart":
            cmd_unit_restart([])
        elif op == "stacks-status":
            cmd_stacks_status([])
        elif op == "stacks-update":
            cmd_stacks_update([])
        elif op == "patch-reboot":
            cmd_patch_reboot([])
        elif op == "patch-schedule-reboot":
            cmd_patch_schedule_reboot([])
        elif op == "patch-cancel-reboot":
            cmd_patch_cancel_reboot([])
        elif op == "pve-guests":
            cmd_pve_guests([])
        elif op == "pve-snapshot":
            cmd_pve_snapshot([])
        elif op == "pve-snapshot-delete":
            cmd_pve_snapshot_delete([])
        elif op == "pve-rollback":
            cmd_pve_rollback([])
        elif op == "pve-stats":
            cmd_pve_stats([])
        elif op == "pve-power":
            cmd_pve_power([])
        elif op == "pve-backup":
            cmd_pve_backup([])
        elif op == "pve-guest":
            cmd_pve_guest([])
        elif op == "pve-options":
            cmd_pve_options([])
        elif op == "pve-content":
            cmd_pve_content([])
        elif op == "pve-appliances":
            cmd_pve_appliances([])
        elif op == "pve-tasks":
            cmd_pve_tasks([])
        elif op == "pve-task-log":
            cmd_pve_task_log([])
        elif op == "pve-do":
            cmd_pve_do([])
        elif op == "pve-job":
            cmd_pve_job([])
        elif op == "pve-set":
            cmd_pve_set([])
        elif op == "pve-resize":
            cmd_pve_resize([])
        elif op == "pve-schema":
            cmd_pve_schema([])
        elif op == "pve-config":
            cmd_pve_config([])
        elif op == "pve-config-set":
            cmd_pve_config_set([])
        elif op == "pve-action":
            cmd_pve_action([])
        elif op == "pve-firewall":
            cmd_pve_firewall([])
        elif op == "pve-choices":
            cmd_pve_choices([])
        elif op == "mount-browse":
            cmd_mount_browse([])
        elif op == "mount-facts":
            cmd_mount_facts([])
        elif op == "mount-apply-source":
            cmd_mount_apply_source([])
        elif op == "mount-apply-dest":
            cmd_mount_apply_dest([])
        elif op == "mount-check":
            cmd_mount_check([])
        elif op == "vpn-route":
            cmd_vpn_route([])
        elif op == "vpn-link":
            cmd_vpn_link([])
        elif op == "mount-remount":
            cmd_mount_remount([])
        elif op == "mount-remove-source":
            cmd_mount_remove_source([])
        elif op == "mount-remove-dest":
            cmd_mount_remove_dest([])
        elif op == "sec-crowdsec":
            cmd_sec_crowdsec([])
        elif op == "sec-lookup":
            cmd_sec_lookup([])
        elif op == "sec-unban":
            cmd_sec_unban([])
        elif op == "sec-ban":
            cmd_sec_ban([])
        elif op == "sec-fix":
            cmd_sec_fix([])
        else:
            print(json.dumps({"error": {"code": "bad_op", "message": "unknown op: " + op}}))
            return 2
    except _Die as e:
        print(json.dumps({"error": {"code": "failed", "message": str(e)[:2000]}}))
        return 2
    except Exception as e:  # noqa: BLE001 - one JSON error shape, always
        print(json.dumps({"error": {"code": type(e).__name__, "message": str(e)[:2000]}}))
        return 2
    finally:
        held.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
"""


def build_remote(helper_text):
    start = helper_text.index(START)
    end = helper_text.index(END, start)
    section = helper_text[start:end]
    # In helper.py die() raises SystemExit (caught by the status degradation
    # path); on the host it raises _Die. Accept both there.
    section = section.replace("except SystemExit:", "except (_Die, SystemExit):")
    # helper.py targets the bundled Python, whose formatter drops the brackets in
    # `except (A, B):` (valid only from Python 3.14). Managed hosts run their own,
    # older python3, so put them back.
    section = _EXCEPT_TUPLE.sub(r"\1except (\2)\3", section)
    return HEADER + section.rstrip() + "\n" + FOOTER


# The oldest python3 a managed host may have (Debian 11 / Ubuntu 22.04 ship 3.9 / 3.10).
MIN_REMOTE_PYTHON = (3, 9)
_EXCEPT_TUPLE = re.compile(r"^(\s*)except ([A-Za-z_][\w.]*(?:, [A-Za-z_][\w.]*)+)((?: as \w+)?:)", re.M)


def main(argv):
    helper = (ROOT / "opsdesk" / "helper.py").read_text()
    remote_path = ROOT / "bin" / "opsdesk-remote"
    built = build_remote(helper)
    import ast

    ast.parse(built, feature_version=MIN_REMOTE_PYTHON)  # fails loudly on newer-only syntax
    if "--check" in argv:
        current = remote_path.read_text() if remote_path.exists() else ""
        if current != built:
            print("bin/opsdesk-remote is stale; run packaging/make-remote.py")
            return 1
        print("bin/opsdesk-remote is up to date")
        return 0
    remote_path.write_text(built)
    remote_path.chmod(0o755)
    print("wrote %s (%d bytes)" % (remote_path, len(built)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
