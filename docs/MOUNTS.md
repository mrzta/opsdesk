# OpsDesk VPN: Mounts tab — design

Status: **phases 1 and 2 implemented.** The Mounts tab lists shares, browses
both servers, renders the exact plan, sets the mount up (source, then
destination, rolling back on failure), checks it on demand and removes it.
Health checks in the collector and alerts (phase 3) are next.

## Why

The estate already exchanges files by hand (`rclone` over SFTP on uk, NFS shares
typed into shells on storage). Mounts makes that a first-class, visible thing:
pick a source folder, pick a destination, choose NFS or Samba, review exactly
what will change on both machines, apply, and see the state on both ends until
you remove it. Everything runs over the VPN only.

## Decisions (locked)

- **Traffic only over WireGuard.** Exports/shares listen on, and allow only,
  the *destination's* VPN address (`10.77.0.x`). Never the public internet,
  never the LAN.
- **NFS is the default** between Linux servers; Samba (CIFS) is for when the
  source or destination needs it (Windows-style clients, macOS).
- **Read-only is the default.** Read-write needs an extra confirmation naming
  both machines.
- **Permanent is the default**, via an OpsDesk-owned block in `/etc/fstab`.
  One-off mounts use the same options but write no fstab block.
- **The app owns only its own fstab block** (markers below) and backs up
  `/etc/fstab` before every change.
- **Removal undoes everything** and never deletes data.

## Data model

Mounts live in `history.db` (table `mounts`, owned by `opsdesk/patching_store.py`
alongside the patch tables):

```sql
CREATE TABLE IF NOT EXISTS mounts (
  id TEXT PRIMARY KEY,                -- 'm-<8 hex>'
  name TEXT NOT NULL DEFAULT '',       -- friendly label (default: source:folder -> dest)
  source_host_id TEXT NOT NULL,        -- patch_hosts.id (the export/share side)
  source_path TEXT NOT NULL,
  dest_host_id TEXT NOT NULL,          -- patch_hosts.id (the mount side)
  dest_path TEXT NOT NULL,
  protocol TEXT NOT NULL,             -- nfs | cifs
  access TEXT NOT NULL,               -- ro | rw
  owner_uid INTEGER,                  -- NULL = root/root on the destination
  owner_gid INTEGER,
  owner_user TEXT NOT NULL DEFAULT '',
  permanent INTEGER NOT NULL DEFAULT 1,
  boot_only_vpn INTEGER NOT NULL DEFAULT 1,
  created INTEGER NOT NULL, updated INTEGER NOT NULL,
  state TEXT NOT NULL DEFAULT 'new',   -- new | mounted | unmounted | stale | error
  state_detail TEXT NOT NULL DEFAULT '',
  checked_at INTEGER NOT NULL DEFAULT 0,
  source_meta TEXT NOT NULL DEFAULT '{}',  -- what apply wrote (paths, lines) for removal
  dest_meta TEXT NOT NULL DEFAULT '{}');
```

`source_meta`/`dest_meta` record exactly what apply wrote on each end
(package list, export file, share file, fstab block, firewall rule tag, whether
the mount point was created by us) so Remove can undo precisely that and nothing
else.

## Where the mount happens, and a walkthrough

A mount is made **on the real machines, never inside the OpsDesk container**. The
folder is shared (NFS or Samba) on the *source* server and mounted (an `/etc/fstab`
line, so it survives reboots) on the *destination* server. Both are managed servers,
reached over SSH, and the traffic runs over the VPN addresses. The container only
orchestrates. If you run OpsDesk in Docker, its own host must also be added as a
managed server (Add device, "Server by hand") to be a source or destination; the
"this server" entry that lives inside the container is refused for mounts, because a
mount there would not exist on the host.

Example: `/mnt/data` on `storage` appears as `/mnt/data` on `homeserver`.

1. Add both servers (Add device, "Server by hand"): each must show as Managed and
   reachable. They need to be VPN devices, so each has a VPN address.
2. On `homeserver`, make sure `/mnt/data` exists and is empty (`sudo mkdir -p /mnt/data`),
   or tick "mount over it" knowingly.
3. Open `homeserver`, Shares. Choose source server `storage`, folder `/mnt/data`,
   destination folder `/mnt/data`, protocol NFS, and read-only unless you need to write.
   Read-write asks you to type both server names.
4. Review the plan (packages to install, export line, fstab line, firewall rule) and apply.
   Remove undoes exactly what Apply did.
5. Check: the Shares list shows the mount's state; on `homeserver`, `ls /mnt/data` shows
   storage's files.

## Hosts

Source and destination are rows of `patch_hosts` (the Patching tab's managed
hosts, including this server as `local`). Both ends must be enrolled and
reachable. The source and destination must differ.

## Helper and remote ops

The same code runs in the root helper (local host, in-process) and in the
generated `bin/opsdesk-remote` script (managed hosts, streamed over SSH), so
mount logic exists once in the patching section of `opsdesk/helper.py`.

| Op | Where | Does |
|---|---|---|
| `mount-browse path=<dir>` | both | Directories only, up to 4 levels below `path`, with sizes. Read-only. |
| `mount-facts path=<dir>` | both | Exists / empty / already a mount point, users, WireGuard interfaces and which have a `wg-quick@` unit, the active firewall (`ufw`, `iptables` or none), the folder's owner. Read-only. |
| `mount-apply-source <spec>` | source | Installs the server packages, writes the export/share, opens the firewall rule, re-exports. Undoes its own steps on failure. |
| `mount-apply-dest <spec>` | dest | Installs the client packages, creates the mount point, writes the fstab block (or mounts once), mounts and checks. Undoes its own steps on failure. |
| `mount-check <spec>` | dest | Touches the mount point (15 s limit, which also triggers the automount) + `findmnt`; returns mounted / stale / error / unmounted, detail and latency. |
| `mount-remove-dest` / `mount-remove-source` | dest, then source | Unmount, fstab block, credentials, the mount point if OpsDesk made it and it is empty; then the export/share, share user and firewall rule. Every name is derived from the mount id. |

The plan itself is built in the app (`opsdesk/mounts.py`) from `mount-facts` of
both hosts. The helper never takes lines from the app: it builds every line it
writes from validated fields with its own copy of the generators, and a test
checks both copies produce the same text.

Every op re-validates its own input (paths absolute and normalised, no `..`,
host VPN IPs inside the VPN subnet, ids matching `^m-[0-9a-f]{8}$`, protocol
and access in their allowed sets). The web layer's validation is for messages,
never the enforcement.

## The plan (shown in the review step)

`mount-plan` returns one object; the review step renders it word for word:

```json
{
  "ok": true,
  "mount": {"id": "m-1a2b3c4d", "protocol": "nfs", "access": "ro",
            "source": {"host": "storage", "address": "10.77.0.10", "path": "/mnt/data/media"},
            "dest": {"host": "uk", "address": "10.77.0.2", "path": "/mnt/media"}},
  "source_changes": {
    "packages": ["nfs-kernel-server"],
    "writes": ["/etc/exports.d/opsdesk-m-1a2b3c4d.exports"],
    "lines": ["/mnt/data/media 10.77.0.2(ro,sync,no_subtree_check,root_squash)"],
    "commands": ["exportfs -ra"],
    "firewall": "allow tcp/2049 from 10.77.0.2 (tagged opsdesk-mount-m-1a2b3c4d)",
    "firewall_note": ""
  },
  "dest_changes": {
    "packages": ["nfs-common"],
    "writes": ["/etc/fstab"],
    "fstab": "# BEGIN opsdesk-mount m-1a2b3c4d\n10.77.0.10:/mnt/data/media /mnt/media nfs4 _netdev,nofail,noatime,x-systemd.automount,x-systemd.mount-timeout=20,x-systemd.requires=wg-quick@wg0.service,ro 0 0\n# END opsdesk-mount m-1a2b3c4d",
    "mkdir": ["/mnt/media"],
    "commands": ["mount /mnt/media"]
  },
  "warnings": ["/mnt/media exists and is not empty"],
  "refusals": []
}
```

## Refuse rules (helper-side, every time)

- Source path is a system path: `/`, `/etc`, `/boot`, `/proc`, `/sys`, `/dev`,
  `/root`, `/var/lib/opsdesk-vpn`, or below one of them.
- Source path does not exist or is not a directory.
- Destination path is already a mount point (`findmnt`), or is under a path
  listed in `OPSDESK_VPN_MOUNT_PROTECTED` (colon-separated, empty by default, set on
  the machine that mounts). A folder with files in it is refused unless the
  "mount over it" tick is set, so `/mnt/data` is a valid destination when it is an
  empty folder.
- Destination exists, is not empty, and the "mount over it" tick is missing.
- Source and destination hosts are the same, or either is not enrolled.
- Protocol not `nfs`/`cifs`, access not `ro`/`rw`.
- Owner uid/gid not from the destination's user list (or root).
- Read-write without the typed confirmation naming both machines (web layer
  collects it; the helper refuses without the ack field).
- The destination VPN address is not a WireGuard peer / not inside the VPN
  subnet.

## fstab management

OpsDesk owns only the lines between its markers:

```
# BEGIN opsdesk-mount m-1a2b3c4d
10.77.0.10:/mnt/data/media /mnt/media nfs4 ...,ro 0 0
# END opsdesk-mount m-1a2b3c4d
```

- Insert, replace or remove exactly that block; any other line is untouched
  byte for byte.
- Before every change, copy `/etc/fstab` to
  `/var/backups/opsdesk-fstab-<YYYYmmdd-HHMMSS>` (mode 0600, keep 10).
- After writing, validate with `findmnt --verify` (falling back to
  `mount -fav` on old util-linux). On failure restore the backup and report.
- NFS options:
  `nfs4 _netdev,nofail,noatime,x-systemd.automount,x-systemd.mount-timeout=20,x-systemd.requires=wg-quick@<iface>.service`
  plus `ro`/`rw`.
- CIFS options:
  `cifs _netdev,nofail,credentials=/etc/opsdesk-mounts/<id>.cred,uid=<uid>,gid=<gid>,vers=3.1.1,x-systemd.automount,x-systemd.mount-timeout=20`
  plus `ro`/`rw`.
- `nofail` plus automount is mandatory: a dead source never blocks the
  destination's boot.
- Not permanent: mount with the same options and no fstab write; the list
  says "gone after reboot".

## NFS (source = server, destination = client)

- Packages: `nfs-kernel-server` on the source, `nfs-common` on the
  destination (listed in the review step, installed with
  `apt-get install -y` and `DEBIAN_FRONTEND=noninteractive`).
- Export file per mount: `/etc/exports.d/opsdesk-<id>.exports`:
  `<path> <dest-vpn-ip>(ro|rw,sync,no_subtree_check,root_squash)`, then
  `exportfs -ra`. With a chosen destination user, add `all_squash,anonuid=<uid>,anongid=<gid>`.
- Firewall (source, only if one is active): allow `tcp/2049` from the
  destination VPN IP, tagged `opsdesk-mount-<id>` so Remove deletes exactly it.
  With ufw: `ufw allow from <ip> to any port 2049 proto tcp`. With iptables
  (INPUT drops by default): a oneshot unit `opsdesk-mount-<id>-fw.service`
  inserts the rule at every boot and deletes it on stop, so nothing has to save
  the host's whole ruleset. With no firewall: add none and say so in the plan.
  A file server this installs listens on the VPN address only (NFS 4 without rpcbind, statd and the old
  mount ports; Samba with `bind interfaces only`). One that was already there is left alone.

## Samba (source = server, destination = client)

- Packages: `samba` on the source, `cifs-utils` on the destination.
- Share file per mount: `/etc/samba/opsdesk.d/opsdesk-<id>.conf`, included from
  `smb.conf` by one `include =` line between OpsDesk markers (Samba's `include`
  takes no wildcards): `[opsdesk-<id>]`, `path =`, `read only = yes|no`,
  `hosts allow = <dest-vpn-ip>`, `hosts deny = 0.0.0.0/0`,
  `valid users = opsdesk-<id>`, `force user = <owner of the folder>`. Not
  `interfaces`/`bind interfaces only`: those are global and would reconfigure a
  Samba server the source already runs. `testparm -s` must pass before reload.
- A dedicated Samba user per mount (`opsdesk-<id>`) with a random 32-byte
  password, set with `smbpasswd -s`.
- Destination credentials file `/etc/opsdesk-mounts/<id>.cred` (root 0600:
  `username=…`, `password=…`), used by the CIFS mount.
- Firewall (source): allow `tcp/445` from the destination VPN IP, same tag.

## Apply order and rollback

1. Plan (nothing changed) → review step → confirm.
2. Source: install packages → write export/share → firewall rule →
   `exportfs -ra` / `systemctl reload smbd`.
3. Destination: install packages → create mount point → write credentials →
   write fstab block (or nothing) → `mount` → `mount-check`.
4. On any failure, roll back in reverse order: unmount the destination,
   remove its fstab block, remove the source's export/share and firewall rule.
   The mount row records what was rolled back and what was left.

Apply and Remove run as background jobs in the app; the mount's page follows
them (state `applying` / `removing`, reloading every 3 s) and shows the steps
each side reported. A job interrupted by an app restart shows as an error after
30 minutes. Remove goes destination first and stops there if that fails: the
share is never pulled from under a mount that is still in place. The Samba
password exists only in transit, from the source op to the destination op; the
database never holds it.

The destination waits for `wg-quick@<iface>.service` at boot only when that unit
exists there (`x-systemd.requires=`); a host whose VPN comes up another way
gets `_netdev` + automount alone, and the plan says so.

## Health and alerts

The patching collector checks every mount every 5 minutes (`mount-check` on
the destination): mounted, readable, latency. A permanent mount down for more
than 10 minutes becomes a `Needs attention` finding and a `mount_down:<id>`
alert (the existing alerts engine). A stale NFS handle gets a **Remount** fix
button. Non-permanent mounts are only shown as "not mounted", never alerted.

## UI

Nav: **Machines → Mounts** (`/mounts`).

- **List** (`/mounts`): one row per mount:
  `storage:/mnt/data/media → uk:/mnt/media`, protocol, `read-only`/`read-write`,
  state badge (mounted / not mounted / stale / error), "in fstab ✓", last
  checked. Actions: Mount now, Unmount, Check, Edit, Remove.
- **New mount** (`/mounts/new`, one screen + review):
  1. Source server (select of managed hosts) → source folder
     (browse live, directories only, 4 levels, sizes; or type it).
  2. Destination server (must differ) → destination folder (default
     `/mnt/<source>-<last part>`), warn + require a tick when non-empty.
  3. Protocol: NFS (default) or Samba, one line of help each.
  4. Access: read-only (default) or read-write.
  5. Who owns files on the destination: root (default) or a user from the
     destination's user list.
  6. Permanent switch (on) → "Mount at boot only when the VPN is up" (on when
     permanent).
  7. **Review**: exactly what changes on each machine (packages, export/share
     line, firewall rule, fstab line, mount point) → "Set up this mount".
- **Detail** (`/mounts/<id>`): both ends' state, the exact fstab line and
  export/share config, a throughput test (read 100 MB), the activity log,
  Edit and Remove.
- Remove is a confirmation sheet; it lists what will be undone on both
  machines and states that data is never deleted.

## Tests

- Parsers and generators: NFS export line (ro/rw, squash with uid/gid), Samba
  share block, fstab block insert/replace/remove (other lines untouched),
  fstab backup rotation.
- Refuse rules: every refusal above.
- Plan output: exact JSON for a storage→uk NFS ro permanent mount.
- Rollback order: destination first, then source; a failure at each step.
- Remote script: `mount-*` ops present and validated, generated script still
  parses as Python 3.9 (`packaging/make-remote.py`).
- Demo backend: two fake hosts, a seeded mount, the full plan → apply flow.

## Phases

1. Design (this document), mount table, pure planning/validation/fstab code,
   helper + remote ops, tests. **Done**: `opsdesk/mounts.py`,
   `opsdesk/mounts_store.py`, `mount-browse` / `mount-facts` (local and in
   `opsdesk-remote`), tests.
2. The UI: list, new (browse/plan/review), detail, remove; demo data.
   **Done**: list, new with live browsing and the plan review, detail, demo
   rows, applying (source, destination, verify, rollback), Check now and
   Remove.
3. Health checks in the collector, alerts, Overview roll-up.
4. First real mount (storage `/mnt/data/media` → uk `/mnt/media`, NFS,
   read-only, permanent), only after the user confirms in the app.
