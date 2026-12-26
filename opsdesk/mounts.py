"""Mount planning for the Mounts tab (docs/MOUNTS.md).

Pure functions only: path and input validation, the refuse rules, the NFS export
and Samba share lines, the OpsDesk-owned fstab block, and the plan the review
step renders. The helper runs these on the real host (filesystem checks are
handed in as plain facts), the web layer renders the result. Nothing here reads
or writes the filesystem, so every rule is unit-tested without root.
"""

import ipaddress
import os
import re

MOUNT_ID_RE = re.compile(r"^m-[0-9a-f]{8}$")
PROTOCOLS = ("nfs", "cifs")
ACCESS_MODES = ("ro", "rw")
FSTAB_BEGIN = "# BEGIN opsdesk-mount %s\n"
FSTAB_END = "# END opsdesk-mount %s\n"
# Never a source: the app's own state and the system's essential trees.
SYSTEM_PATHS = ("/", "/etc", "/boot", "/proc", "/sys", "/dev", "/root", "/var/lib/opsdesk-vpn")
# Protected destinations: folders that must never be shadowed by a mount, from OPSDESK_VPN_MOUNT_PROTECTED
# (colon-separated). Empty by default: a folder that has files or is already a mount point is refused anyway.
PROTECTED_DESTS = tuple(
    p for p in os.environ.get("OPSDESK_VPN_MOUNT_PROTECTED", "").split(":") if p.startswith("/")
)
# Never a destination either: mounting over these breaks the machine. The source list
# above applies below each path; these top-level folders are refused only exactly.
SYSTEM_DESTS = tuple(p for p in SYSTEM_PATHS if p != "/") + (
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/var/lib/dpkg",
)
TOP_LEVEL_DESTS = ("/", "/var", "/run", "/tmp", "/home", "/srv", "/mnt", "/opt", "/media")  # noqa: S108 - refused paths
MAX_PATH = 4096


class MountError(ValueError):
    """A refused mount request. The message is safe to show to the admin."""


def valid_mount_id(mount_id):
    return bool(MOUNT_ID_RE.match(str(mount_id or "")))


def new_mount_id(hex8):
    """A mount id from 8 hex characters (os.urandom(4).hex() in the helper)."""
    if not re.match(r"^[0-9a-f]{8}$", str(hex8 or "")):
        raise MountError("invalid mount id")
    return "m-" + str(hex8)


def valid_ip(text):
    try:
        return ipaddress.ip_address(str(text or "").strip())
    except ValueError:
        return None


def vpn_ip(text, subnet=""):
    """The address as a string, or MountError: a plain IP, inside the VPN subnet."""
    ip = valid_ip(text)
    if ip is None:
        raise MountError("%s is not an IP address" % (text or "(empty)"))
    if subnet:
        try:
            net = ipaddress.ip_network(str(subnet), strict=False)
        except ValueError:
            raise MountError("the VPN subnet is not valid: %s" % subnet) from None
        if ip not in net:
            raise MountError("%s is outside the VPN subnet %s" % (ip, net))
    return str(ip)


def normalise_path(text):
    """An absolute, normalised path without '..' or NUL, or MountError."""
    p = str(text or "").strip()
    if not p:
        raise MountError("a folder is required")
    if "\x00" in p or "\n" in p:
        raise MountError("the folder contains invalid characters")
    if len(p) > MAX_PATH:
        raise MountError("the folder path is too long")
    if not p.startswith("/"):
        raise MountError("the folder must be an absolute path (start with /)")
    parts = [x for x in p.split("/") if x not in ("", ".")]
    if ".." in parts:
        raise MountError("the folder must not contain '..'")
    return "/" + "/".join(parts)


def under(path, parent):
    """True when path is parent or below it (both normalised)."""
    return path == parent or path.startswith(parent.rstrip("/") + "/")


def check_source_path(path):
    """The refuse rules for a source folder. Existence is the helper's job."""
    p = normalise_path(path)
    if p == "/":
        raise MountError("/ is a system path and cannot be shared")
    for bad in SYSTEM_PATHS:
        if bad != "/" and under(p, bad):
            raise MountError("%s is a system path and cannot be shared" % p)
    return p


def check_dest_path(path, *, existing=False, empty=True, is_mountpoint=False, overwrite_ok=False):
    """The refuse rules for a destination folder. The helper supplies the facts:
    whether it exists, whether it is empty, whether it is already a mount point."""
    p = normalise_path(path)
    for protected in PROTECTED_DESTS:
        if under(p, protected):
            raise MountError(
                "%s is protected (it holds live data on this estate) and must never be mounted over" % p
            )
    if p in TOP_LEVEL_DESTS or any(under(p, s) for s in SYSTEM_DESTS):
        raise MountError("%s is a system folder; mount into a folder of its own, such as /mnt/media" % p)
    if is_mountpoint:
        raise MountError("%s is already a mount point; choose another folder" % p)
    if existing and not empty and not overwrite_ok:
        raise MountError("%s is not empty; tick the box to mount over it" % p)
    return p


def vpn_unit_option(unit):
    """The x-systemd.requires option for the destination's WireGuard unit, or none.
    Empty when the destination has no wg-quick unit (its VPN is brought up some other
    way) or the admin turned "wait for the VPN" off: a requires= on a missing unit
    would make the mount fail instead of waiting."""
    if not unit:
        return []
    iface_from_unit(unit)
    return ["x-systemd.requires=" + unit]


def iface_from_unit(unit):
    """The WireGuard interface named by a systemd unit ("wg-quick@wg0.service" -> "wg0")."""
    m = re.match(r"^wg-quick@([A-Za-z0-9_.-]{1,15})\.service$", str(unit or ""))
    if not m:
        raise MountError("the destination's WireGuard unit is not valid")
    return m.group(1)


def nfs_export_line(path, dest_ip, access, uid=None, gid=None):
    """One export line: ro/rw, synchronous, no subtree checks, root squashed; a chosen
    destination user is mapped with all_squash/anonymous ids."""
    p = check_source_path(path)
    ip = vpn_ip(dest_ip)
    if access not in ACCESS_MODES:
        raise MountError("access must be read-only or read-write")
    opts = ["%s" % access, "sync", "no_subtree_check", "root_squash"]
    if uid is not None:
        opts += ["all_squash", "anonuid=%d" % int(uid), "anongid=%d" % int(gid or uid)]
    return "%s %s(%s)" % (p, ip, ",".join(opts))


def samba_share_name(mount_id):
    if not valid_mount_id(mount_id):
        raise MountError("invalid mount id")
    return "opsdesk-" + mount_id


def samba_share_block(mount_id, path, dest_ip, access, force_user=""):
    """The include file for one Samba share (docs/MOUNTS.md, Samba).

    Share-level settings only: `interfaces`/`bind interfaces only` are global in
    Samba and would reconfigure a Samba server the source already runs. The share is
    limited by `hosts allow` (the destination's VPN address) and its own user; files
    are read and written as the folder's owner (`force user`)."""
    if access not in ACCESS_MODES:
        raise MountError("access must be read-only or read-write")
    p = check_source_path(path)
    ip = vpn_ip(dest_ip)
    if force_user and not re.match(r"^[a-z_][a-z0-9_.-]{0,31}$", str(force_user)):
        raise MountError("invalid owner for the share")
    name = samba_share_name(mount_id)
    return (
        "[%s]\n"
        "   path = %s\n"
        "   browseable = no\n"
        "   read only = %s\n"
        "   hosts allow = %s\n"
        "   hosts deny = 0.0.0.0/0\n"
        "   valid users = %s\n"
        % (name, p, "yes" if access == "ro" else "no", ip, name)
        + ("   force user = %s\n" % force_user if force_user else "")
    )


def nfs_fstab_line(source_ip, source_path, dest_path, access, vpn_unit="wg-quick@wg0.service"):
    """The destination fstab line for an NFS mount (nfs4, automount, nofail)."""
    ip = vpn_ip(source_ip)
    src = check_source_path(source_path)
    dst = normalise_path(dest_path)
    if access not in ACCESS_MODES:
        raise MountError("access must be read-only or read-write")
    opts = ",".join(
        [
            "_netdev",
            "nofail",
            "noatime",
            "x-systemd.automount",
            "x-systemd.mount-timeout=20",
            *vpn_unit_option(vpn_unit),
            access,
        ]
    )
    return "%s:%s %s nfs4 %s 0 0" % (ip, src, dst, opts)


def cifs_fstab_line(
    source_ip, share, dest_path, access, cred_file, uid=0, gid=0, vpn_unit="wg-quick@wg0.service"
):
    """The destination fstab line for a CIFS mount (credentials file, automount, nofail)."""
    ip = vpn_ip(source_ip)
    if not re.match(r"^[A-Za-z0-9_.-]{1,64}$", str(share or "")):
        raise MountError("invalid SMB share name")
    dst = normalise_path(dest_path)
    cred = normalise_path(cred_file)
    if access not in ACCESS_MODES:
        raise MountError("access must be read-only or read-write")
    for v, label in ((uid, "uid"), (gid, "gid")):
        if not isinstance(v, int) or not 0 <= v < 2**32:
            raise MountError("%s must be a user/group id" % label)
    opts = ",".join(
        [
            "_netdev",
            "nofail",
            "credentials=" + cred,
            "uid=%d" % uid,
            "gid=%d" % gid,
            "vers=3.1.1",
            "x-systemd.automount",
            "x-systemd.mount-timeout=20",
            *vpn_unit_option(vpn_unit),
            access,
        ]
    )
    return "//%s/%s %s cifs %s 0 0" % (ip, share, dst, opts)


def fstab_block(mount_id, line):
    if not valid_mount_id(mount_id):
        raise MountError("invalid mount id")
    if "\n" in str(line) or not str(line).strip():
        raise MountError("the fstab line is invalid")
    return FSTAB_BEGIN % mount_id + str(line).rstrip("\n") + "\n" + FSTAB_END % mount_id


def plan(
    *,
    mount_id,
    source,
    dest,
    protocol="nfs",
    access="ro",
    owner=None,
    permanent=True,
    boot_only_vpn=True,
    dest_vpn_unit="wg-quick@wg0.service",
    source_firewall=False,
    dest_path_exists=False,
    dest_path_empty=True,
    dest_is_mountpoint=False,
    overwrite_ok=False,
    rw_ack=False,
    source_packages=(),
    dest_packages=(),
    credentials_file="",
    samba_user="",
):
    """What setting this mount up would change on both machines (docs/MOUNTS.md).
    `source`/`dest` are dicts with host, address, path (and, for Samba, the owner of
    the source folder). Filesystem facts come from the helper. Raises MountError for refusals."""
    if not valid_mount_id(mount_id):
        raise MountError("invalid mount id")
    if protocol not in PROTOCOLS:
        raise MountError("protocol must be NFS or Samba")
    if access not in ACCESS_MODES:
        raise MountError("access must be read-only or read-write")
    if access == "rw" and not rw_ack:
        raise MountError("read-write needs the confirmation naming both machines")
    if not source or not dest or source.get("host") == dest.get("host"):
        raise MountError("the source and destination must be different servers")
    src_path = check_source_path(source.get("path"))
    dst_path = check_dest_path(
        dest.get("path"),
        existing=dest_path_exists,
        empty=dest_path_empty,
        is_mountpoint=dest_is_mountpoint,
        overwrite_ok=overwrite_ok,
    )
    src_ip = vpn_ip(source.get("address"), source.get("subnet", ""))
    dst_ip = vpn_ip(dest.get("address"), dest.get("subnet", ""))
    unit = dest_vpn_unit if boot_only_vpn else ""
    vpn_unit_option(unit)  # validates it
    warnings = []
    if dest_path_exists and not dest_path_empty:
        warnings.append("%s exists and is not empty" % dst_path)
    if protocol == "nfs":
        export = nfs_export_line(src_path, dst_ip, access, (owner or {}).get("uid"), (owner or {}).get("gid"))
        fstab = nfs_fstab_line(src_ip, src_path, dst_path, access, unit)
    else:
        share = samba_share_name(mount_id)
        export = samba_share_block(mount_id, src_path, dst_ip, access, source.get("owner") or "")
        fstab = cifs_fstab_line(
            src_ip,
            share,
            dst_path,
            access,
            credentials_file or "/etc/opsdesk-mounts/%s.cred" % mount_id,
            uid=(owner or {}).get("uid") or 0,
            gid=(owner or {}).get("gid") or 0,
            vpn_unit=unit,
        )
    fw_port = "2049/tcp" if protocol == "nfs" else "445/tcp"
    source_changes = {
        "packages": list(source_packages),
        "writes": ["/etc/exports.d/opsdesk-%s.exports" % mount_id]
        if protocol == "nfs"
        else [
            "/etc/samba/opsdesk.d/opsdesk-%s.conf" % mount_id,
            "/etc/samba/smb.conf (one include line, between OpsDesk markers)",
        ],
        "lines": export.splitlines(),
        "commands": ["systemctl enable --now nfs-server", "exportfs -ra"]
        if protocol == "nfs"
        else [
            "useradd/smbpasswd opsdesk-%s (a share-only user)" % mount_id,
            "testparm -s",
            "systemctl reload smbd",
        ],  # fmt: skip
        "firewall": ("allow %s from %s" % (fw_port, dst_ip)) if source_firewall else "",
        "firewall_note": ""
        if source_firewall
        else "no firewall on the source: no rule added. "
        "A file server installed for this listens on the VPN address only",
        "firewall_tag": "opsdesk-mount-" + mount_id if source_firewall else "",
        "samba_user": samba_user,
    }
    dest_changes = {
        "packages": list(dest_packages),
        "writes": (["/etc/fstab"] if permanent else []),
        "fstab": fstab_block(mount_id, fstab) if permanent else "",
        "fstab_line": fstab,
        "mkdir": [] if dest_path_exists else [dst_path],
        "credentials": credentials_file if protocol == "cifs" else "",
        "commands": ["mount %s" % dst_path],
    }
    notes = []
    if protocol == "nfs" and access == "rw" and (owner or {}).get("uid") == 0:
        notes.append(
            "everything %s writes here belongs to root on %s"
            % (dest.get("name") or dest.get("host"), source.get("name") or source.get("host"))
        )
    if not boot_only_vpn:
        notes.append("does not wait for the VPN at boot: it mounts on first use once the network is up")
    elif not dest_vpn_unit:
        notes.append(
            "%s brings its VPN up without a wg-quick unit: the mount waits for the network, "
            "then mounts on first use" % (dest.get("name") or dest.get("host"))
        )
    if not permanent:
        notes.append("not permanent: gone after reboot")
    return {
        "ok": True,
        "mount": {
            "id": mount_id,
            "protocol": protocol,
            "access": access,
            "source": {"host": source.get("host"), "address": src_ip, "path": src_path},
            "dest": {"host": dest.get("host"), "address": dst_ip, "path": dst_path},
        },
        "source_changes": source_changes,
        "dest_changes": dest_changes,
        "warnings": warnings,
        "notes": notes,
    }
