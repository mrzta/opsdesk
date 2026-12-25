# OpsDesk VPN: patching

OpsDesk keeps every managed host's OS and container updates in one place: what is pending, what
needs a reboot, when each thing last ran and runs next, and the policy that drives each host's own
update timers. Admins can refresh a host, install updates after a dry run, update container stacks,
reboot now or in the host's window, edit and assign policies, adopt hand-made automation, and roll
back a Proxmox guest when an update goes wrong. Problems roll up into Overview → "Needs attention"
and into Alerts.

Constraints that apply throughout:

- Remote hosts are reached only over the WireGuard VPN by their VPN IP, with agentless SSH to one
  versioned script (`opsdesk-remote`). There is no agent installed on a host.
- The web chapter never runs SSH or helper commands while rendering a page: pages read the last
  collected snapshot from `history.db`; collection runs from `docker/jobs.sh` or an explicit
  refresh.
- The fake backend serves canned patching data and is always labelled "Demo data"; the real app
  never fakes data.

---

## 1. Hosts and `opsdesk-remote`

### 1.1 Who is managed

- The **OpsDesk server itself** is always managed locally (`kind: "local"`): the root helper runs
  the same patching operations without SSH. It is seeded into the hosts table on first use and
  cannot be removed. Inside the OpsDesk container the local host cannot update the container's own
  server underneath; the page says so, and the host is added as a managed server over SSH to patch
  it.
- **Other hosts** are enrolled by VPN IP. Debian and Ubuntu with systemd and apt are supported;
  anything else is stored as `unsupported` with the reason from its first `hello` and excluded from
  collection and actions.
- A host that is not a WireGuard peer is offered **Join the VPN** instead of a dead SSH error.

### 1.2 Enrolment and onboarding

- **One-command onboarding** makes a single-use code (`patching.onboard_start`, kept in
  `onboarding.json`, 0600) that expires after 15 minutes and works only for that client's VPN IP.
  The machine fetches `/enrol/<code>`, adds the agentless key line, and posts its SSH host keys
  and OS back; the admin confirms and enrollment finishes (`patching.onboard_finish`), pinning the
  scanned key and collecting first status. `docker/install.sh` / the join helper use the same
  `/enrol` and `/join` endpoints. `curl` pins the certificate's public key.
- **Manual enrolment** (`patching.enrol_check` → `patching.enrol`) fetches the SSH host key,
  shows its SHA-256 fingerprint and key type, and refuses to continue until the admin confirms the
  fingerprint. OpsDesk keeps one app-owned SSH keypair in the state dir (0600 private key; sealed
  at rest, copied to memory only while ssh runs) and installs its public key in a locked
  `authorized_keys` line (`command="/usr/local/lib/opsdesk/opsdesk-remote",no-port-forwarding,...`).
  The admin runs the shown one-liner on the host, or OpsDesk runs it with a bootstrap key supplied
  for that step only. First `hello` records OS, versions, script hash and capabilities.
- **Join the VPN** creates a split-tunnel WireGuard client in the app and installs its profile on
  the host over SSH at the host's LAN address, then re-checks reachability over the VPN IP.

### 1.2a OpsDesk's own server

The container cannot patch the server underneath, so that server can be added over SSH like any other (Add device,
**This server**, `patching.self_start`). The address is the server's own VPN address. The one command adds OpsDesk's
agentless key line to `/root/.ssh/authorized_keys` (once) and prints the host key fingerprints. The line is limited
with `from=` to that same address: with host networking, a connection to the server's own address leaves from it.

- **One machine, one row.** `is_own_host` (`patching_store.py`) is true for the built-in `local` row and for the server
  enrolled at OpsDesk's own address. Once added, `local` is left out of the host list; removing it brings `local` back.
- **Runs survive OpsDesk restarting.** OpsDesk sends a `result_id` with `patch-run`. The script ignores SIGHUP and
  SIGPIPE and, before printing, writes the outcome to a root-only file in `/var/lib/opsdesk-patching`. If the connection
  drops, the run stays "running" and the next collection reads it with `patch-result` and completes the record once.
- **Only by hand.** It starts with its own policy (security updates, no automatic reboot, no container updates). What
  is written to it always excludes Docker and containerd from automatic updates and never reboots. It is never a canary,
  goes last in Update all, is skipped there when Docker or containerd would restart, and is not rebooted by it.
- **Healing and AI** never restart Docker, SSH or WireGuard there, or OpsDesk's own container.

### 1.3 The remote script: `opsdesk-remote`

One versioned, stdlib-only Python script for Python 3.9, shipped at `bin/opsdesk-remote` and
installed (or streamed on stdin) on every managed host. It is generated from the patching section
of `opsdesk/helper.py` by `packaging/make-remote.py` (drift-checked by `scripts/ci.sh`), so the
local helper and remote hosts run the same code. The local host runs the same operations through
the root helper.

- **stdin**: one JSON object `{"op": "...", "mode": "...", "input": {...}}`; **stdout**: one JSON
  object. Errors are `{"error": {"code": "...", "message": "..."}}` with a non-zero exit.
- No shell anywhere: every external program runs from an argv list.
- Read-only ops include `hello`, `patch-status`, `stacks-status`, `metrics`, `pve-stats`,
  `mount-facts`, `mount-browse`, `container-logs`, `lan-scan`, `sec-crowdsec`, `sec-lookup` and
  `sec-fix` with step `check`; writes include `patch-refresh`, `patch-dryrun`, `patch-run`,
  `patch-policy-apply`, `patch-detect`, `patch-adopt`, `stacks-update`, `patch-reboot`,
  `patch-schedule-reboot`, `patch-cancel-reboot`, `pve-*`, `mount-*`, `container-act`,
  `docker-clean`, `unit-restart`, `app-*`, `vpn-link`, `lan-wake`, `drives-status`, `sec-unban`,
  `sec-ban` and `sec-fix` (`apply`, `keep`, `undo`). See the dispatch in `packaging/make-remote.py`
  for the full list.
- **Security ops**: `patch-status` also returns a small `security` object (sign-in, accounts,
  listening ports, firewall, rpcbind need, Docker API and containers, automatic updates, fail2ban
  and a CrowdSec summary; each part misses on its own within 15 s, and a missing tool is unknown,
  never fine). `sec-crowdsec` returns the live own/manual bans, alerts, totals and the blocker
  summary (`cscli` directly, or `docker exec <crowdsec-container> cscli`; no API keys or raw
  output); `sec-lookup` asks whether one address is blocked; `sec-unban` and `sec-ban` change one
  address (`hours` 1–720; private, loopback, link-local, CGNAT, server and VPN addresses are
  refused). `sec-fix` only knows `ssh_keys_only` (a marked 0600 drop-in that turns off password
  sign-in, tested with `sshd -t`, with a 3-minute `systemd-run` undo timer, then `systemctl reload
  ssh` and a fresh `sshd -T`; any failure removes it again) and `rpcbind_off` (refused when
  `needed` is true or unknown; `systemctl disable --now rpcbind.socket rpcbind.service`, then
  confirms port 111 is closed). `sec-unban`, `sec-ban` and the changing `sec-fix` steps take the
  host write lock and are in `MUTATING`.
- **Transport**: newer enrolments use `transport: "stream"`. The app sends the script on stdin for
  every call; nothing is installed on the host. Older `transport: "agent"` hosts have the script
  at `/usr/local/lib/opsdesk/opsdesk-remote` with the forced-command line and a pinned SHA-256:
  every call starts with `hello` and refuses a changed hash until the admin re-installs the script
  and uses **Re-pin** (`patching.repin`) on the device's Updates tab.
- **Locks**: concurrent runs on one host are refused. The app holds a per-host `flock` file in
  the state dir; writes on the host take the host-side lock non-blocking (and patch runs take
  `/run/opsdesk-patching.lock`). Held locks return "already running" with the holder named.
- Secrets never cross in operations; output excerpts stored in the DB and action log are truncated
  and secret-free by construction (apt/docker output only).

**Python** (`python-latest`): see `opsdesk/services/pythons.py`. The 5-minute job brings one server per pass to the
latest stable python-build-standalone release (looked up daily, SHA-256 checked) in `/opt/opsdesk/python/X.Y`, linked as
`/usr/local/bin/pythonX.Y`. `/usr/bin/python3` is the distribution's and is never touched.

### 1.4 Transport rules

- SSH only to WireGuard (VPN-subnet) IPs, `BatchMode=yes`, `StrictHostKeyChecking=yes` with the
  confirmed fingerprint in a dedicated known-hosts file in the state dir (never the user's),
  `ConnectTimeout=10`, and a per-call timeout.
- The app's private key is sealed on disk (`opsdesk.secretbox`); a plain copy exists only in a
  memory-backed directory for the duration of ssh calls.

---

## 2. Policy: schema and rendering

One policy per host, one designated default policy inherited by new hosts. Policies are named and
stored in `patch_policies`; the DB is the source of truth, and files on hosts are renderings of it.

### 2.1 Schema (JSON, as stored)

```json
{
  "name": "Default",
  "os_updates": "all",                 // off | security | all
  "window": {"start": "03:00", "end": "05:00"},
  "auto_reboot": "never",              // never | window | weekday:<mon|tue|...|sun>
  "excluded_packages": [],
  "stacks": {
    "mode": "auto",                    // auto | manual | off
    "interval_hours": 4,               // 1..24
    "root": "/srv/stacks",
    "protected": [],
    "per_stack": {}
  },
  "notify": {
    "mode": "alerts",                  // alerts | topic | none
    "topic": "",
    "summary": false,
    "security_stale_days": 3,
    "reboot_stale_days": 7,
    "reboot_debt_days": 14
  }
}
```

Defaults: all OS updates (`all`), daily window 03:00–05:00 in the host's local time, automatic
reboot `never` (and never for the local server without the explicit warning tick), empty excluded
list, container stacks `auto` every 4 h, thresholds 3/7/14 days. Validation happens server-side
before save: `HH:MM` window with `start < end`; interval 1–24; package/stack names and absolute
stack paths without `..`; a real weekday for `weekday:x`; a topic required exactly when
`notify.mode == "topic"`.

### 2.2 Rendering: apt config

`patch-policy-apply` writes `/etc/apt/apt.conf.d/51opsdesk-patching` (0644, atomic rename, previous
files backed up to `/var/backups/opsdesk-patching/<ts>/` on the host):

- `Origins-Pattern` / `Allowed-Origins` per distro and policy: `security` keeps the distro's
  security pocket only; `all` adds the release and `-updates` pockets; `off` emits no origins
  block.
- Exclusions become `Unattended-Upgrade::Package-Blacklist` entries.
- Reboot: `never` writes `Automatic-Reboot "false"`; `window` writes `"true"` with the window
  start and `WithUsers "false"`; `weekday:<day>` leaves apt reboot off and is handled by the
  collector's weekday reboot scheduling (§3.4).
- Security detection in status parsing uses the same origin rules (§4.1), so "security" in the
  UI matches what a policy would install.

### 2.3 Rendering: OS schedule (timer drop-ins)

`patch-policy-apply` writes drop-ins for `apt-daily.timer` and `apt-daily-upgrade.timer` with
`OnCalendar` reset to the window start and `RandomizedDelaySec` equal to the window length, then
runs `systemctl daemon-reload` and restarts the timers. `off` removes both drop-ins.

### 2.4 Rendering: container stacks

`patch-policy-apply` installs the app-owned pair on the host:

- `/etc/systemd/system/opsdesk-stack-update.service` — oneshot running
  `/usr/local/lib/opsdesk/opsdesk-remote --timer`, which reads
  `/etc/opsdesk-patching/stacks.json` (root, interval, protected list, per-stack modes).
- `/etc/systemd/system/opsdesk-stack-update.timer` — `OnUnitActiveSec=<interval>h`,
  `RandomizedDelaySec=10min`, `Persistent=true`.

`off` skips the stack entirely; `manual` reports updates but the timer never touches it; `auto`
lets the timer run `stacks-update` for that stack. Protected stacks are always off.

### 2.5 Protected stacks

- **Nextcloud AIO** is detected by its mastercontainer image (never by folder name) and protected
  automatically with the reason shown.
- The admin can mark any stack protected. `.no-auto-update` markers and markers found by adopt also
  protect a stack.
- Protection means: never pulled, recreated or restarted by `stacks-update`, the timer or Update
  all. Docker engine packages need the extra in-page tick naming the protected stacks when they are
  un-excluded or included in an update run. Manually un-protecting an AIO stack is not offered;
  user-marked stacks can be un-protected.

### 2.6 Notify

`alerts` routes patching messages to global Alerts destinations; `topic` routes them to that ntfy
topic instead; `none` records events without sending. `summary` sends one message per finished run.
Thresholds drive the stale-security and reboot alerts and coverage.

---

## 3. Running updates

Every action writes an audit entry (`log_action`, action excluded from secrets) and a history row.
Concurrent runs on one host are refused (§1.3).

### 3.1 `patch-run` (manual OS updates)

1. `apt-get update` (also run by explicit refresh; status collection never runs it).
2. `apt-get -s dist-upgrade` is parsed into the plan for the requested mode and hashed; the digest
   must still equal the one the admin confirmed, otherwise the run stops with `dryrun_changed`.
3. Refusals before changes: dpkg locked, host lock held, under 512 MiB free on `/`, or container
   mode (no apt in the OpsDesk image).
4. Policy `excluded_packages` not already held are held with `apt-mark hold` for the
   run only and unheld in `finally`.
5. Install: `unattended-upgrade -v` for security when it exists; otherwise security installs the
   exact confirmed versions with `apt-get install name=version --no-remove`; `all` runs
   `apt-get -y ... dist-upgrade` with `DEBIAN_FRONTEND=noninteractive`. Pre/post health is
   captured (§3.5).
6. Engine packages (Docker engine/containerd) require the explicit consent tick when the run or
   policy change includes them.

### 3.2 `stacks-update` (container updates)

Per stack or all non-protected stacks: record local image digests, `docker compose pull`, then
`docker compose up -d` only when a digest changed. Honours protected stacks and `.no-auto-update`,
prunes dangling images when something changed, and waits out a settle period checking for unhealthy
containers; regressions roll image tags back (when the policy keeps rollback on). Results are stored
per stack as a history row. Protected stacks are refused by name.

### 3.3 Confirmation flow

The interface shows the plan before running: dry-run packages (current → new, security badge,
origin, removals), engine/protected-stack warnings, stack image digest changes, reboot effects and
typed-name confirmations for destructive actions. The server enforces every check (tick, typed name,
digest, window, freeze override); the browser UI is not the enforcement.

### 3.4 Reboots

- Immediate reboot (`patching.reboot_now` / helper `patch-reboot`) is behind a typed-name sheet;
  scheduled reboot (`patching.reboot_schedule` / `patch-schedule-reboot`) uses
  `systemd-run --on-calendar=<ts> /usr/sbin/shutdown -r now` and can be cancelled. Weekday
  automatic reboots use the same mechanism, driven by the collector.
- A pending reboot is watched by the 5-minute collector pass with a lightweight `hello` probe for
  up to 15 minutes. When the host answers, the watcher records downtime, collects fresh status and
  completes the row; not back in 15 minutes marks the run failed, holds a Proxmox snapshot if one
  was taken and raises `patch_host_down_after_reboot`. The local server also waits for WireGuard and
  peers before marking the reboot done.
- Reboots scheduled by OpsDesk send a notice 30 minutes ahead with a signed **Postpone 1 h** link
  (`patch_reboot_notice`, see §12).

### 3.5 Pre/post checks

`patch-run` captures failed systemd units, unhealthy containers and free space before and after.
Anything healthy before and failing after is a regression: recorded on the run, shown on the host
page and raised as `patch_regression`. Pre-existing failures are context only.

### 3.6 Restarts, risk and reboot debt

- **Restarts** (dry run only, read-only): `needrestart -b -r l` (services, containers, kernel
  status) plus `/var/run/reboot-required[.pkgs]` and a predicted reboot from pending packages.
  Without `needrestart` the result says services are unknown; older hosts report "not reported by
  this host's version".
- **Risk badges**: pattern list in `patch_package_risks` (SSH, libc, kernel, init/systemd, network,
  docker/containerd, database, …) marks careful updates; they do not change the plan digest.
- **Reboot debt**: `host.kernel_debt_since` is stamped when an installed kernel is newer than the
  running one; the host page shows days. Policy `notify.reboot_debt_days` (default 14, 0 off, max
  365) drives the Needs-attention warning `patch-<id>:reboot-debt`.
- Status additions: `host.codename`, `host.kernel_installed_at`, package `source`, dry-run
  `restarts`.

---

## 4. Collection

### 4.1 `patch-status` (per host, read-only)

Returns the status JSON (§8). Sources on the host: `apt-get -s dist-upgrade` (never `apt-get
update`; package lists are refreshed first only when older than three hours),
`apt-mark showhold`, reboot flags, running vs newest installed kernel, unattended-upgrades log
summary, stack digests vs registry digests (`docker buildx imagetools inspect` or the registry
API, cached 6 h in `/var/cache/opsdesk-patching/digests.json`), hand-made file detection, Proxmox
and drive facts where applicable, and `opsdesk-remote` self-hash/version. It also returns the
installed source package list (`dpkg-query`, cached until dpkg's status changes or a day): the
request carries the digest OpsDesk already has, so the full list is sent when that digest differs or
is missing (new install, restored database, moved host), while the server's own cache avoids
resending an unchanged list to an older OpsDesk.

Security detection uses the `Inst` line origin:

- Debian: `Debian` with a codename/archive ending `-security`, or `security.debian.org`.
- Ubuntu: a codename ending `-security`, or `security.ubuntu.com`.
- `-updates` and release pockets are not security.

### 4.2 Stacks status

`docker compose ls --format json` and `docker compose config --images` under the configured stack
roots (`/srv/stacks`, `/opt/stacks`, `/root/stacks` plus adopt-discovered roots), with per-image
local digest, registry digest (cached, §4.1) and `update_available`. AIO/protected detection runs
here. `docker compose ps` reports container health for settle/regression checks.

### 4.3 Collector (server-side)

`docker/jobs.sh` runs `python app.py collect-patching` every 5 minutes:

- Pending-reboot watcher and lightweight boot-id probes every pass.
- Full `collect(host)` when a snapshot is missing, older than 25 minutes, failed, or the boot id
  changed: `patch-status` (plus `stacks-status`, PVE inventory and drives facts as the host
  reports them), in parallel across hosts with timeouts. Timeout/SSH failure records an unreachable
  snapshot with the error while pages keep showing the last good data greyed out.
- Stores snapshots and runs, refreshes facts/conditions and prunes data after 90 days, schedules
  weekday reboots, sends reboot notices, enforces freezes (§12) and evaluates patching alerts.
- Explicit refresh (`patching.refresh` / helper `patch-refresh`, 600 s timeout) runs apt update and
  one immediate status collection for that host.

---

## 5. Database (`history.db`)

Tables live in the existing SQLite file and are managed by `opsdesk/patching_store.py` with
versioned migrations in `opsdesk/db.py`; retention prunes snapshots and runs after 90 days.

- `patch_hosts`: id (`local` or `h-<random>`), name, kind, address, ssh user/port/transport,
  pinned host key and remote script hash/version, policy id, supported/reason, detached flag,
  updates owner (`opsdesk` or `host`), wave (`canary`/`main`), frozen flag, timestamps.
- `patch_policies`: id, name, `is_default`, JSON body, updated.
- `patch_snapshots`: host, timestamp, ok/error, JSON payload (§8); latest row wins.
- `patch_runs`: host, timestamps, kind (`os`, `stacks`, `reboot`, `policy`, `adopt`, `enrol`, ...),
  action, result, duration, summary, dry-run digest, pre/post checks, log excerpt, actor.
- `patch_discovered`: SSH candidates found by the on-demand scan of client VPN IPs.
- `patch_pve_inventory`, `patch_guest_links`, `patch_vm_snaps`: Proxmox guests, confirmed links
  and snapshots OpsDesk took (§10).
- `patch_freezes`: start/end dates and reason (§12).

Outside the DB: the app SSH keypair and dedicated known-hosts file, `patch-batch.json` (Update all
state), and the fake-backend seeds.

---

## 6. Adopt (hand-made automation → policy)

`patch-detect` / `patching.adopt` preview what exists on a host: `/etc/apt/apt.conf.d/20auto-upgrades`,
`/etc/apt/apt.conf.d/52upkeep`, `/usr/local/sbin/docker-update.sh` + `docker-update.timer`,
`.no-auto-update` markers, and whether `51opsdesk-patching` is already present. The conversion
table:

| Hand-made input | Becomes |
|---|---|
| `20auto-upgrades` package-list/unattended-upgrade values and origins | `os_updates` (`security`, `all`, or `off`) |
| `Automatic-Reboot`, `-Time` | `auto_reboot` (`never` / `window` with that start) |
| `52upkeep` values | always rendered as `true`/`7`; differing values are reported, not silently kept |
| package blacklists | `excluded_packages` union |
| `docker-update.sh` stack root and timer interval | stack root, `stacks.interval_hours`, `mode: auto` |
| folders with `.no-auto-update` | `stacks.protected` (markers stay) |
| Nextcloud AIO mastercontainer | protected with its reason |

Applying (`patch-adopt`) backs up every replaced file to `/var/backups/opsdesk-patching/<ts>/`,
disables the old `docker-update.timer`, writes the policy rendering, removes the replaced files,
reloads systemd and restarts the drop-ins/timers. It never edits a file it did not write without
this step; if hand-made files reappear, the host page reports them. Reverting is restoring the
backup and re-enabling the old timer.

---

## 7. Alerts and "Needs attention"

Condition keys in `opsdesk/alerts.py` (per-host keys so one host never masks another):

| Key | Fires when |
|---|---|
| `patch_run_failed:<host>` | last `patch_runs` row for the host is `failed` |
| `patch_security_stale:<host>` | security updates pending longer than `security_stale_days` |
| `patch_reboot_stale:<host>` | reboot required longer than `reboot_stale_days` |
| `patch_host_down_after_reboot:<host>` | reboot watcher timed out (§3.4) |
| `patch_stack_failed:<host>` | last stacks run failed |
| `patch_regression:<host>` | last run's post-checks found a regression |
| `patch_drive:<host>` | drive status from `drives_status` warns or is unreadable |
| `patch_wave_stopped` | a canary stopped an Update all rollout (§11) |
| `patch_reboot_notice` | a scheduled OpsDesk reboot is due within 30 minutes (§12) |
| `patch_daily_summary` | optional daily digest of pending updates and reboots |
| `pve_storage_full`, `pve_backup_stale` | Proxmox storage ≥90% full; guests without a backup in 7 days |
| run summaries | each finished run when `notify.summary` |

Destination routing follows the policy's `notify` mode; cooldown/resolve use the existing alert
engine. Insights (`check_patching` in `opsdesk/services/insights.py`) builds Overview findings from
the same DB facts only: unsupported/unreachable hosts, drive problems, last failed run, pending
security updates, reboot debt, reboot required, protected stacks with newer images and adoptable
hand-made files. The check degrades cleanly when patching tables are empty.

---

## 8. Status JSON schema (`patch-status` / `stacks-status` output)

One JSON object; epochs are seconds and the UI formats them. The full shape is produced by
`_patch_status_payload` in `opsdesk/helper.py`; the main fields:

```json
{
  "schema": 1,
  "host": {"hostname": "example", "os": "debian", "os_version": "13 (trixie)",
           "codename": "trixie", "kernel_running": "6.12.38-amd64",
           "kernel_installed_newest": "6.12.38-amd64", "kernel_reboot_needed": false,
           "boot_id": "...", "macs": [], "proxmox": false},
  "collected_at": 1794633600,
  "pending": {"total": 3, "security": 1, "pending_since_security": 1794400000,
              "packages": [{"name": "openssl", "current": "3.5.1-1", "new": "3.5.2-1",
                            "security": true, "origin": "Debian-Security trixie-security",
                            "changelog": "https://tracker.debian.org/pkg/openssl"}],
              "removals": []},
  "holds": [], "reboot": {"required": false, "since": 0, "packages": []},
  "last_auto_run": {}, "space": {"root_free_mb": 8123, "boot_free_mb": 412},
  "handmade": {"present": false, "files": []}, "stacks": [],
  "supported": true, "unsupported_reason": "",
  "script_sha256": "..."
}
```

`pending_since_*`, `kernel_debt_since` and `pending_since_security` are stamped server-side from
the first snapshot showing the condition. `last_auto_run` is parsed from the unattended-upgrades
log. Stack entries carry path, protection, per-image local/registry digests with `checked_at` and
`update_available`. Drive facts (`drives`) and Proxmox facts (`proxmox`, `macs`) are added where
available. `changelog` is built from the origin when a tracker URL is known, else empty.

---

## 9. Fake backend

`OPSDESK_VPN_BACKEND=fake` seeds six servers, two Windows PCs and about 90 days of runs in the
patching tables plus canned helper/remote operations, so every page and section has real data:

1. **Up-to-date local host** — Debian 13, no pending updates or reboot.
2. **Needs-attention host** — Ubuntu 24.04, pending packages including security updates, a restart
   waiting nine days, old kernel and demo drives.
3. **Protected AIO host** — Debian 13, Nextcloud AIO protected stack with newer images, a normal
   stack, old-code services/containers and low disk space for updates.
4. **Unreachable host** — failed check with a connection timeout error.
5. **Up-to-date Proxmox host** — Debian 13, no pending updates.
6. **Mail server** — Debian 13, pending updates and one failed run not put right since.
7. **Windows 11 Pro 24H2 PC** — three updates and a restart waiting.
8. **Switched-off Windows PC** — keeps its last known state with its age (not an alert).

Fixtures (`tests/fixtures/patching/`) cover realistic `apt-get -s` output for Debian/Ubuntu,
`apt-mark showhold`, reboot flags, unattended-upgrades logs, `docker compose` JSON and digest
pairs, shared by parser tests and the fake helper. Demo runs mutate only the sandbox state.

---

## 10. Proxmox snapshots before patching

Code: helper ops `pve-*` in the patching section, `opsdesk/services/pve.py`, store tables in
`opsdesk/patching_store.py`. The Proxmox management page is described in `docs/PROXMOX.md`.

- **Detect**: `patch-status` reports `host.proxmox` and interface MACs. After collection a
  Proxmox host runs `pve-guests` (`/cluster/resources --type vm`, guest configs, snapshots,
  storage); the inventory is stored in `patch_pve_inventory`.
- **Snapshot possible?** `pve_snapshot_blockers` refuses passed-through disks and storage that
  cannot snapshot (lvm, dir/nfs/cifs unless qcow2); CD-ROMs are ignored. A blocked guest is
  patched as before and the page explains why.
- **Link**: enrolled hosts match a guest by MAC or name (`patch_guest_links`, unconfirmed links
  suggested); snapshots happen only after the admin confirms or corrects the link. One guest links
  to one host.
- **Before a run** (manual or Update all): when linked, enabled and unblocked, `pve-snapshot`
  creates `opsdesk-pre-YYYYMMDD-HHMM` (UTC) with a description mark, optional RAM for VMs, and
  waits for the Proxmox task. A failed snapshot stops the run before anything is installed.
- **After**: clean runs keep the snapshot for the soak (default 3 days, 1–30) then delete it;
  failed runs, regressions or a reboot that never comes back hold it until the admin rolls back or
  deletes it. At most 3 snapshots per guest; older non-held ones go first.
- **Rollback/delete**: typed host-name confirmation; `pve-rollback` runs
  `pvesh create .../snapshot/<name>/rollback --start 1` detached with `systemd-run` (the guest may
  be OpsDesk's own server). Only snapshots OpsDesk recorded are ever acted on, and the host side
  re-checks the name pattern and description before acting (tests/test_patch_pve.py).
- Automatic host-run updates (`unattended-upgrades`) are not snapshotted; only runs OpsDesk starts
  are. Deferred: btrfs/ZFS root snapshots on non-Proxmox hosts (`docs/ROADMAP.md`).

---

## 11. Dependency-aware rollouts and canary waves

Code: `opsdesk/services/patch_order.py`, `patch_batch.py`; Update all state in `patch-batch.json`.

- **Graph** (consumer → provider): Proxmox guest → its Proxmox host; share consumer → share
  provider; every other host → this server. Kahn's algorithm orders consumers first, ties by name,
  this server last. A dependency cycle is refused with the chain named; nothing starts.
- **Waves**: `patch_hosts.wave` (`canary` | `main`, set on the host page; the local server cannot
  be a canary). Canaries update (and reboot when asked) first; the job then soaks for 24 hours
  without a thread. The rollout ticker checks canaries every minute (failed/regressed run since the
  rollout started or a failing status stops it). A stop marks remaining hosts skipped, records
  Activity and sends `patch_wave_stopped`; the main wave then runs host by host inside each host's
  policy window (windows may cross midnight). **Start main wave now** skips the soak/windows;
  **Stop** ends the rollout. Without canaries Update all runs at once.
- **Remount**: when a host returns from reboot, each mount it serves is checked on its consumer
  with `mount-remount` (working mounts are left alone; stale ones are unmounted and remounted
  through the automount unit or fstab) and recorded in Activity.

---

## 12. Maintenance calendar, freezes and reboot notice

Code: `opsdesk/services/patch_calendar.py`, `reboot_notices_due` / postpone action in
`opsdesk/core/actions.py`; UI `/app/updates` (Overview, Security, Schedule with the rules, History).

- **Calendar**: next 14 days grouped by day: update windows, freeze days, scheduled reboots
  (flagged inside a freeze), snapshot expiries/soak ends and Update all canary soak ends.
- **Freezes** (`patch_freezes`): inclusive calendar days in server local time, max 90 days, with a
  reason. While active: OpsDesk starts nothing automatically (rollout waves wait, weekday reboots
  skipped); hosts with `updates_owner` not `host` get a frozen policy rendering written by the
  collector (OS updates off, auto reboot never, stacks `auto` → `notify`; `patch_hosts.frozen`
  records it), restored when the freeze ends or is removed. Hosts that cannot be reached retry on
  the next pass. Manual actions (`run`, `stacks_run`, `reboot_now`, a scheduled reboot inside a
  freeze, `update_all`) fail with `frozen` (409) unless an `override` reason is given; the reason is
  action-logged.
- **Reboot notice**: the minute collector finds scheduled reboots due within 30 minutes not yet
  announced (`checks.notified`) and sends "<host> reboots in N min" with a signed `/act/` link
  **Postpone 1 h**. The token carries the run id and expected time and expires at reboot; the
  action cancels and reschedules once outside the window and is refused once the reboot moved, ran
  or was cancelled.

---

## 13. Compliance at a glance

Code: `opsdesk/services/patch_compliance.py`; shown in a server's opened row on Updates.

- **SLA**: the policy's `notify.security_stale_days` (default 3) is "security updates applied
  within N days". A host is *overdue* when `pending.pending_since_security` is older than the SLA,
  *unknown* when it has no current status (unreachable/unsupported/never collected), otherwise
  *within*.
- **Per host**: days since updates were last applied (OpsDesk OS runs or the host's
  `last_auto_run`, whichever is newer) and the oldest pending security update.

---

## 14. Interface and operations today

- **Interface**: `/app/updates` (Overview, Security, Schedule with the next 14 days, pauses and rules,
  History; Update all and progress). `/app/updates?server=<id>` opens one server's row: status, pending
  packages, install with a dry run, and folded under "Policy, restarts and choices" the stacks, policy
  editor and assignment, adopt, reboot controls, wave, snapshots, Proxmox link and compliance.
  `/app/devices/proxmox` is Proxmox management (`docs/PROXMOX.md`); Overview and Alerts show the findings and
  alerts above. All pages render live store records driven by `patching.*`/`devices.detail`
  operations; long runs appear as keyed `job` records.
- **Operations** (`opsdesk/core/patching.py`): `patching.refresh`, `patching.dryrun`,
  `patching.run`, `patching.stacks_run`, `patching.reboot_now`/`reboot_schedule`/`reboot_cancel`,
  `patching.policy_save`/`policy_assign`, `patching.adopt`, `patching.keep_own_updates`,
  `patching.enrol_check`/`enrol`/`repin`/`remove_host`, `patching.discover`,
  `patching.onboard_start`/`status`/`finish`/`report`, `patching.join_start`/`join_client`/
  `join_peer`, `patching.public_address*`, `patching.update_all*`, `patching.wave_set`,
  `patching.freeze_add`/`freeze_delete`, `patching.rollout`, `patching.stacks_fleet`,
  `patching.runs_fleet`, `patching.policies_fleet`, `patching.guest_confirm`, `patching.snapshot_*`, and `patching.drives_setup`.
  Proxmox management operations live in `opsdesk/core/proxmox.py` (`proxmox.*`, see
  `docs/PROXMOX.md`). Every write is action-logged (`patch_*`). Operation reference is
  generated in `docs/CORE.md`.
- **Container touchpoints**: `docker/jobs.sh` runs `collect-patching`; `bin/opsdesk-remote` is
  copied into the image; the Dockerfile supplies `openssh-client` for SSH. apt/docker are detected
  on managed hosts and never dependencies of the OpsDesk container itself.


## 15. Updates overview and Windows PCs

- `patching.overview` is one read-only operation for the whole `/app/updates` page. It reads only
  stored data (`patch_snapshots`, `patch_runs`, policies, freezes, stacks, Proxmox links/snapshots,
  the per-package first-seen table and each PC's stored updates record), never calls a server, and
  returns servers (including Windows PCs), packages grouped across hosts and KB, containers,
  attention, the next seven days, the last ten runs and the last 90 days. Package "waiting since"
  comes from the first stored good snapshot that listed that package version; failed runs stay in
  attention until a later good check with nothing left to install (or a clean stacks check) puts
  them right.
- Windows PCs managed by the tray app send one bounded record to `POST /api/agent/updates` (or an
  `updates` part in `/api/agent/metrics`). It is validated with the same spirit as metrics: at most
  100 waiting and 50 recent updates, all text cleaned of control characters and cut to 200 characters,
  kinds limited to security/quality/feature/driver/defender/other. It is stored per PC in
  `patch_pc_updates`. Older OpsDesk apps count as a PC update when the release check knows a newer
  tray version; Windows Home/Pro end-of-servicing dates live in `opsdesk/services/pc_updates.py`
  with their Microsoft source. A PC that never sent the record says to update the OpsDesk app; a
  switched-off PC keeps its last known state with its age and is not an alert.
- `patch-status` now also stores `restarts` (needrestart services, containers and kernel status) so
  the overview can show what still runs old code without a live server call.
- **Windows updates**: the tray app reads Windows' own update agent (`Microsoft.Update.Session`,
  `IUpdateSearcher`, `UpdateHistory(0, 50)`) as the signed-in user without administrator rights, in its
  own low-priority thread, at most five minutes: 10 minutes after start, every 12 hours, and when asked
  from OpsDesk (`agent.updates_check`). Scheduled reads are skipped on battery below 30 % or a metered
  connection; the record is posted only while managing is on. The record adds `can_install` and
  `install` (state, done, total, error, reboot, started, finished, ids) to the bounded shape above.
  `agent.updates_install` (security / all / chosen, confirmed with exact ids) writes a running `os` run
  (`checks.windows`) and sends one `updates` message with update ids only to the VPN service, the only
  part with administrator rights. The service searches again, takes only waiting ids, refuses driver
  or feature updates unless named, downloads and installs through Windows' own update agent one at a
  time, reports progress through `status.updates`, never restarts the PC, and keeps running if the app
  closes. Progress and the result are folded into the run when the PC posts its record (so a dropped
  VPN delivers the result when the PC returns now). New operations `agent.updates_check`,
  `agent.updates_install` use the same PC rights and two-factor rule (`two_factor_required` when absent).
  Without the VPN service the install operation says updates are installed in Windows' own settings and
  never installs the service. The demo PC installs and leaves a history run; no automatic Windows
  installs happen in this step.
