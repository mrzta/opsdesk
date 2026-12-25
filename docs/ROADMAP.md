# Roadmap

Planned enhancements, not yet scheduled. Each entry says what it is, how it would work and the
decisions still open. Nothing here is implemented.

## Exit nodes: built, what is left

Exit nodes and LANs offered by managed servers are built (`docs/ARCHITECTURE.md`, "Exit nodes and
offered LANs"). Not built: DNS through the exit (names are still looked up by this server, so
geo-aware services may pick servers near it), IPv6 through an exit (blocked, not leaked), and
OpenWrt routers as nodes.

## Apps: names behind a proxy

"Find apps on your servers" sees containers with a web page on a port of their own. Sites served by
name through a proxy container (Caddy, Traefik) are added by address. Not built: reading the
proxy's site names on the server and offering those.

## Patching: filesystem snapshots for hosts outside Proxmox

Proxmox guest snapshots before patching are built (`docs/PATCHING.md` §10). Not built yet: when a
host's root filesystem is btrfs or ZFS, take a read-only root snapshot (`btrfs subvolume snapshot -r`
/ `zfs snapshot`) before patching and offer a rollback (which needs a reboot into the snapshot).

## Patching: deferred details

- Reading `needrestart`'s auto-restart mode from `needrestart.conf`.
- Richer package detail (for example Ubuntu USN data); the external vulnerability feeds were
  removed on purpose, so there are no CVE counts.
