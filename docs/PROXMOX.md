# Proxmox management

A managed Proxmox VE host gets a **Proxmox** view of Devices at `/app/devices/proxmox` (shown while
`proxmox.hosts` lists at least one host; it is also in the palette). Its device page keeps the
Proxmox link and pre-patch snapshots, with links from a
Proxmox host to `/app/devices/proxmox?host=<id>` and from a guest's "Runs on" line to its guest page.
Code: `opsdesk/services/pve_manage.py` (live resources, power, snapshots, backups and managing
guests), `opsdesk/core/proxmox.py` (`proxmox.*` operations),
`frontend/src/views/proxmox/{index,guest,forms,storage,tasks}.tsx`, `data.ts` and `proxmox.css`,
`frontend/src/views/device/proxmox.tsx` (pre-patch snapshots), the fake-backend state in
`opsdesk/services/demo_pve.py`, and host ops in the helper's patching section (`pve-*`, shipped
in `opsdesk-remote`). Snapshots taken automatically before patching are covered in
`docs/PATCHING.md` §10.

## Pages

- **Guests** (`/app/devices/proxmox`): host selector when there are several (`?host=<id>` kept in
  links), state and version. One row of figures per node: CPU, memory, system disk (meters) and
  uptime, with `proxmox.stats` refreshed every 10 s while the page is visible. Guests are a
  table on desktop and cards under 760 px: name (to its page), "VM 102" / "Container 101",
  state, CPU, memory, linked OpsDesk device address, last backup ("2 days ago", or "Never" in
  warning colour) and a `…` button; right-clicking a row opens the same `PopMenu`: Open, Start /
  Shut down / Restart / Pause / Resume / Force stop / Force reset as fit the state, Take
  snapshot, Back up now, Copy and Delete. Search and a Running / Stopped / All filter appear
  with more than six guests. The guest that runs OpsDesk is marked "Runs OpsDesk"; Pause,
  Force reset and Delete are left out, and its page says why. The `+` menu (through `usePlus`)
  offers Container, Virtual machine, Restore a backup, System image (ISO) and Container template.
- **One guest** (`/app/devices/proxmox/<host>/<kind>/<vmid>[/<tab>]`): header with name, state, kind and
  number, link to the linked device, Start or Shut down + Restart, Console for containers, and
  `…` for the rest. Tabs: Overview (CPU, memory, disk, network in/out, uptime, addresses,
  starts with the server, description, tags, backup schedule), Hardware (one form per group —
  name/notes/protection, processor and memory with swap or balloon under More options, disks
  with Grow and "This cannot be made smaller again", network cards with bridge/VLAN and
  address/gateway for containers, CD drive for VMs — each saved with `proxmox.set` and the
  guest's digest; a concurrent change says so and reloads; pending restart keys show "Active
  after a restart: …"), Snapshots (list, take with note and RAM for VMs, typed-name roll back,
  delete; snapshots made in Proxmox are labelled "Made in Proxmox" with no buttons; blockers
  say why snapshots are not possible), Backups (this guest's backups from `proxmox.content`,
  back up now with storage and mode, restore as a copy, restore over this guest when stopped
  after typing its name, delete; a backup whose notes name another guest is marked "From
  another guest: …", and whether a schedule covers it is shown) and Tasks (guest tasks; a click
  opens a log window that refreshes while it runs).
- **Storage** (`/app/devices/proxmox/storage`): one panel per storage with used/total meter and kinds
  in plain words; below are Backups, System images and Container templates with size, date and
  Delete (backups only, through `proxmox.backup_delete`; no delete for the others). Downloads
  of ISOs and container templates use the same windows as the `+` menu.
- **Tasks** (`/app/devices/proxmox/tasks`): the newest 50 node tasks; a click opens its log, following
  it while it runs.

## Windows (`forms.tsx`)

All form windows go through `ask(..., true)`: Container (name, template, cores, memory, disk,
storage; More options for number, swap, bridge, VLAN, automatic or fixed address and gateway,
SSH key, DNS, start with server, start now, privileged off by default; with no template the
appliance list from `proxmox.appliances` has Download in the same window; "No password is set.
Use Console to get in."), Virtual machine (name, Linux, Windows 11, Windows 10 or Server, or
Other setting ostype/UEFI/TPM; ISO; cores, memory, disk, storage; More options for number,
bridge, VLAN, start with server, start now; a Windows line about the VirtIO driver ISO and a
link to `https://<host address>:8006`), Copy (new name, number, storage), Restore (backup,
number, storage), delete (typed name, only while stopped with "Shut down first", red button),
snapshots, roll back, backup now, restore over, power and backup deletion. Sensible defaults
are filled in (next free number, storage with most free space, first bridge, 2 cores, 2048 MB
or 4096 for Windows, 8 GB for containers and 32/64 GB for VMs) and disk/memory over-limit
warnings appear before sending. Detached work closes the window, shows the live `pve:*` job
with its detail line, reloads lists when done and keeps failures visible with a link to Tasks.

## Console

Containers have a **Console** button in the guest header. `/app/terminal?host=<id>&guest=<vmid>`
calls `terminal.open` with `guest=<vmid>`: the host must have a Proxmox listing with that LXC
guest running, and the terminal runs `pct enter <vmid>` (with `sudo -n` for a non-root
`ssh_user`) as session "<guest> on <host>". A "New shell" keeps the guest. The same two-factor
rule as other terminals applies.

## What it shows (server side)

- **Node**: CPU, memory, root disk, load, version and CPU model (`pve-stats`: one
  `/cluster/resources` call plus `/nodes/<node>/status` and `/cluster/tasks`), refreshed while the
  page is open.
- **Storage**: used / total with a meter; over 90% is flagged.
- **Guests**: status, tags and lock, the enrolled host it is (and whether it runs OpsDesk), last
  backup (age, size, storage, how many kept) and whether a Proxmox backup job covers it. A backup
  whose notes name another guest is flagged ("probably an earlier guest with the same ID").
- **Guest detail** (`pve-guest`): configuration (without passwords, SSH keys or cloud-init
  secrets), pending restart settings, addresses only while running (container interfaces or the VM
  guest agent; loopback and link-local left out), disks (size, storage, passthrough, CD drive,
  resizable), network lines (model, MAC, bridge, VLAN, address, gateway, firewall), snapshot
  blockers, snapshots, protection, lock and configuration digest.
- **Create/edit choices** (`pve-options`, `pve-content`, `pve-appliances`): next guest id, used
  ids, bridges, active storages, container templates and ISOs, node cores and memory, storage
  contents and the Proxmox appliance catalog (lxc only).
- **Tasks** (`pve-tasks`, `pve-task-log`): the newest 50 tasks of a node (optionally one guest)
  and the last 400 lines of a task's log with its running state and status.
- Guest inventory, snapshots and backups come from `pve-guests` at each status collection and
  after each action; live numbers refresh while the page is visible. `proxmox.hosts` lists hosts
  with a listing without SSH, and `proxmox.view` shapes one host's page data.

## Actions (recorded on the Proxmox host's history and in Activity)

- **Power**: start, shut down, reboot, stop (force), and for VMs suspend, resume and reset,
  through a confirmation.
- **Snapshots**: take one now (`opsdesk-manual-YYYYMMDD-HHMM`, optional note, optional RAM for
  VMs); roll back (typed guest name) or delete. Rollback and delete only act on snapshots OpsDesk
  made: name pattern and description mark, checked here and again on the host. Snapshots made in
  Proxmox are listed and left alone.
- **Backup now**: `vzdump` of one guest to a storage that takes backups, in snapshot, suspend or
  stop mode, zstd, detached (it shows as a running task until it finishes).
- **Create, clone, restore**: create an LXC container or VM from a template/ISO, clone a guest to
  a new id, or restore a backup (optionally over an existing stopped, unlocked, unprotected guest
  whose name must be typed). Disks grow only; passthrough disks, CD drives and EFI/TPM disks are
  not resized.
- **Settings**: rename, cores, memory, balloon (VMs, never above memory), swap (CTs), onboot,
  description, tags, protection, guest agent (VMs), CD image or `none` on the existing drive
  (else `ide2` when free), and network bridge/VLAN/address/gateway while keeping the MAC, model
  and other options. Changes always carry the configuration digest, so concurrent edits in
  Proxmox are refused.
- **Content and backups**: download a container template from the appliance catalog, download an
  ISO from an https URL, and delete a backup volume (never a protected one).
- **This server**: for the guest that runs OpsDesk itself, shut down / reboot / stop and resume
  need its name typed and run detached on the Proxmox host (`systemd-run`), because the SSH
  session dies with it. Deleting, restoring over, suspending or resetting it is refused, as are
  changing its network or CD drive settings and lowering its memory. A guest linked to another
  enrolled device can be deleted, and the reply says the device stays listed in OpsDesk.
- **Host guards**: every detached change (`pve-do`) is validated on the Proxmox host before it
  starts: id not in use for create/clone/restore without overwrite; delete/restore-overwrite
  require a stopped, unlocked, unprotected guest whose name matches; storages must be active and
  take that content; bridges must exist; volume ids must be listed in the storage; delete never
  passes force or skiplock, and restore passes force only when overwriting. Long changes run
  detached with `systemd-run` and are polled through a keyed `job` (`pve:<host>:<vmid or
  name>`) until done, failed, gone, 5 failed polls in a row or 6 hours; job files live in
  `/run/opsdesk-pve`.
- **Demo backend**: the fake backend keeps the demo guests (nas CT 101, media VM 102), storage,
  content, appliances, tasks and changes in memory; detached jobs finish after about 4 seconds.

## Every setting (server side)

`proxmox.schema` builds the form fields from the host's own `/usr/share/pve-docs/api-viewer/apidoc.js`
(trimmed, and kept until that file changes). `proxmox.config`, `config_set`, `action`, `firewall` and
`choices` read and write a guest; `create_ct` and `create_vm` take the same fields as `extra`.

Proxmox refuses root nothing, so the checks in `opsdesk/helper.py` ("Proxmox settings") are the only
guard: a fixed table of method and path, every key and part checked against the schema, settings that
can run a program on the host never writable (`locked`), and warnings to accept (`accept`) before a
guest gets a folder or device of the host, becomes privileged, gets risky `features` or loses
`protection`. Passwords are passed to `pvesh` on stdin. The guest OpsDesk runs in keeps its disks and
network. The demo runs the same checks against its own small schema (`services/demo_pve_settings.py`).

## Alerts (Alerts settings, on by default)

- `pve_storage_full`: a storage of a Proxmox host is 90% full or more.
- `pve_backup_stale`: on a Proxmox host that has backup storage, guests with no backup in the last
  7 days (by VM ID).
