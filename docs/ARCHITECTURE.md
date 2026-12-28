# OpsDesk VPN: architecture

This describes what exists.

## What it is

A WireGuard server with a simple page, in **one Docker container on a server you own**. You add devices, and for each
device you choose where its internet goes out: through this server, or through an exit node such as Private Internet Access.

- The root helper writes `/etc/wireguard` itself (`cmd_add`, `cmd_on`, `cmd_off`, `cmd_remove` in `opsdesk/helper.py`).
  The server's settings are in `/etc/opsdesk-vpn/server.conf`, written by `server-init` (once) and `server-save`.
- The page at `/app` has the devices, the exit nodes and a Settings window. The Windows and Android apps show the
  same page (`frontend/desktop/`) under `/desktop/`, and each adds its own native VPN page.
- WireGuard only: no other VPN or mesh software.

Before 4.0 OpsDesk also managed servers, containers, updates, files, passwords and more. That code is gone. What it saved
stays on the disk and is not read (see "Where state lives").

## Stack

| Layer | What | Where |
|---|---|---|
| Web app | Python 3.15 (bundled in the image), Flask; Jinja only for sign-in, first run, invites and errors | `opsdesk/web/`, `templates/` |
| WSGI server | gunicorn, **1 worker × 32 threads**, TLS by gunicorn | `gunicorn.conf.py` |
| Core | Flask-free registry of operations the web layer calls; see `docs/CORE.md` | `opsdesk/core/` |
| Privileged work | Root helper, standard library only | `opsdesk/helper.py` |
| Page | Preact + TypeScript, built with Vite, talks only to `/api/v1` | `frontend/` → `static/app/`, and `desktop/internal/desk/page/dist/` for the apps |
| Windows app | Go, WebView2, WireGuardNT | `desktop/` |
| Android app | Kotlin, Compose, WireGuard's tunnel library | `android/` |
| Image | One Docker image; install and start scripts | `Dockerfile`, `docker/` |
| CI/CD | GitHub Actions on GitHub's own machines | `.github/workflows/` |

## Process model

```
browser or app ──HTTPS──▶ gunicorn (user opsdesk-vpn, no capabilities) ──▶ Flask
                                                     │ unix socket
                                                     ▼
                              helper daemon (root) ──▶ opsdesk/helper.py
                              fixed subcommands, checked arguments, one lock for writes
                                                     │
                      wg, ip, iptables, dnsmasq; /etc/wireguard, /etc/opsdesk-vpn
```

The web app runs as the user `opsdesk-vpn` (uid 10001) without capabilities; `docker/entrypoint.sh` drops to it. Everything
privileged goes through the root helper daemon (`opsdesk/helper_server.py`) behind `/run/opsdesk/helper.sock` (0660, the
caller's uid is checked, length-prefixed JSON in `opsdesk/helper_rpc.py`). The state folder is root:opsdesk-vpn mode 1770, so the web
user cannot replace the helper's files. The compose files add a read-only root filesystem, a short capability list and
`no-new-privileges`.

`opsdesk/web/factory.py:create_app()` builds a `Container` (`opsdesk/container.py`) and registers one blueprint per feature.
Blueprints call operations in `opsdesk/core/` through `execute()`; a guard test stops them reaching the helper or stores
directly. The same process sends live changes as server-sent events (`GET /api/stream`).

`docker/jobs.sh` runs the timed work: `collect-history` every minute (traffic, expiry, connecting a lost provider again),
`links-check` every 30 seconds, DNS statistics and block lists, and certificate renewal.

## Exit nodes and offered LANs

An exit node lets VPN devices out to the internet somewhere else. New ones are added in OpsDesk: Private Internet Access, or a
WireGuard file. Servers that OpsDesk linked before 4.0 keep working as exits and can still carry the LAN they are on. State: `links`, `exits` and `exit_home` in `network.json`; keys in `/etc/opsdesk-vpn/links/`.

- **Link**: one more WireGuard interface per node, `opsx<slot>` here and `opsdesk-link` there, *inside* the
  VPN connection the node already has (endpoint = the VPN address, port 51900 + slot). No public port. Both
  ends send keepalives, so a node's firewall needs no opening. Traffic is masqueraded behind the link's
  address, so the node needs no route back to the VPN. Keepalives alone do not show that a link works (each one received
  puts off the other side's), so `links-check` sends every node a packet and WireGuard answers (`link_knock()`).
- **Choosing**: `ip rule` 5180 (`iif wg0 lookup main suppress_prefixlength 0`: the VPN and LANs always win) and
  5181 (`from <device> lookup 51900+slot`). That table ends in `unreachable`, so an exit that is down means no
  internet, never this server's. IPv6 of such a device is blocked.
- **Public VPN providers** (`core/vpn_providers.py`, `services/pia.py`) are links with `provider` set: this server is a customer,
  with the provider's address, key and server (`provider-set`, keys on stdin). They are no device here, new connections from
  them are dropped (`_provider_closed()`), and everything else above applies. Private Internet Access is used through its public
  API, with the account sealed in `vpn-providers.json`. The minute collector connects again when one stops answering
  (`renew_lost()`), with a new key; a refused account is not tried again for six hours.
- **Straight from the device** (4.2): the apps do not send their internet through this server when the exit node is a Private Internet Access
  one. The device posts its public key to `/api/v1/device/exit`; the server registers that key with the provider (`connect_directly()`), takes
  the device off its own exit list and remembers the choice under `direct` in `vpn-providers.json`, only to show it. The answer has the
  provider's key, endpoint, the device's address there, its DNS server and the networks that still come here. The account never leaves the
  server and the private key never leaves the device. Windows runs a second tunnel beside the one to the server
  (`desktop/internal/vpn/machine/exit.go`); Android has one tunnel with two ends (`DirectExit.kt`). When the provider forgets the key, the
  app asks again over the VPN. A provider's WireGuard file holds one key for one connection, so those exits stay with the server. Whoever
  controls the server could still hand out another endpoint: it is trusted for the setup, not for the traffic.
- **DNS**: see "DNS of an exit node" under "DNS for VPN clients". It follows the same list of devices (`exit_ways()`).
- **Order of a change** (`apply_network`): the filter chain first, which closes the exit a device leaves; then the links; then the
  exits' dnsmasqs; then the DNS rules; the 5181 rules last. So a device's traffic never leaves through an exit while its DNS does
  not. Afterwards `conntrack -D -s <device>` ends its old connections, so nothing hangs on the old way.
- **Fallback**: a device in `exit_home` loses its 5181 rule while its exit is silent (`exits_home()`), so it goes
  out through this server; it returns once the exit has answered for 60 s.
- **LANs**: a route in the main table to the first node that answers. `links-check` (docker/jobs.sh, every 30 s)
  hands it over when a node was silent for 75 s. A LAN this server is on itself is never routed to a node.

## The apps

**Windows** (`desktop/`, `desktop/README.md`, `desktop/VPN.md`): one window with two WebView2 views, the shared page on the
server's origin and the app's own VPN page on a private local origin. The page sends one fixed word over the bridge to open
the VPN page; no VPN data or command crosses it. A service with administrator rights makes the connection.

**Android** (`android/`, `docs/ANDROID.md`): the same page in a WebView, a native Compose VPN page, a widget and a tile. It reads
exits with `links.list` and sets this phone's with `links.set_exit`.

A PC's key: `GET /api/agent/vpn/settings` gives the device's profile as fields. `POST /api/agent/vpn/prepare` hands in a public
key the PC made itself; the helper lets that key in on a spare VPN address next to the old key for ten minutes.
`POST /api/agent/vpn/confirm` counts only from that spare address, so only through the new tunnel; then the old key ends and the
server no longer has a private key for the device. A new PC starts with `POST /pc/join` and a one-time code (hash stored, 15
minutes, one use). `server.announce_move` adds `next` to the settings.

App tokens have a scope: `look` (read), `exit` (also choose this device's exit node) or `manage` (also this PC's VPN settings).

## Routes

| Method | Path | Does |
|---|---|---|
| GET | `/`, `/app`, `/app/*` | the page |
| GET/POST | `/api/v1`, `/api/v1/session`, `/api/v1/ops/<id>` | every operation in `docs/CORE.md`, as JSON |
| GET/POST | `/api/v1/files/backup` | download a backup (**all private keys**); upload one to restore |
| GET | `/api/v1/files/clients/<name>/qr.svg`, `/config` | a device's profile (**with its private key**) |
| GET | `/api/stream` | live changes as server-sent events |
| GET/POST | `/api/agent/vpn/*` | the Windows app's VPN settings and key (app token only) |
| GET | `/api/health` | public: up or down, and the version |
| GET/POST | `/login`, `/login/2fa`, `/login/passkey`, `/setup`, `/logout` | sign-in and first run |
| GET/POST | `/i/<token>`, `/open`, `/qr.svg`, `/download` | public invite page |
| POST | `/pc/join` | public: a new PC with its one-time code |
| GET/POST | `/api/v1/device`, `/api/v1/device/exit` | a VPN device about itself, known by its VPN address: its exit node |
| GET | `/manifest.webmanifest`, `/sw.js` | public: installing it as an app |

Everything else needs a session unless `OPSDESK_VPN_AUTH=none`; every POST needs the CSRF token, apart from the token and code
links. `POST /api/v1/ops/<id>` takes a JSON object and `X-CSRF-Token`. Answers are `{ok: true, result}` or
`{ok: false, error: {code, message}}`. Many operations (internal names, domains, certificates, client details) have no button in the page;
they work over `/api/v1`.

## Logs

- **Action log** (`actions.log` in the logs volume): what an admin did.
- **Diagnostic log**: stderr, so `docker compose logs opsdesk`; level `OPSDESK_VPN_LOG_LEVEL`. Every request has an id, on each line and
  in `X-Request-Id`. An unexpected error is logged with its traceback and answered with a generic 500.
- **Central log** (`logs.db`): lines of the server, the page and both apps, 30 days and at most 100,000. The apps send theirs with
  `logs.send`; `logs.list` reads them, signed in only. Keys, tokens, passwords, one-time links and everything after `?` in an address
  are masked on every write (`core/logs.py`). The helper and the jobs write `system.log`, which the collector reads into it.
- Never logged: passwords, tokens, form bodies, helper input, device configs.
- State files are read with `opsdesk/jsonstate.py`: a damaged file is kept beside it as `<name>.damaged-<hash>` and the defaults are
  used. `admin.json` is the exception: damage there stops sign-in instead of starting the first-run setup.

## How it talks to the system

All in `bin/opsdesk-vpn-helper` (runs as root, `PATH` and env fixed, `cwd=/`, no shell):

| Helper cmd | Runs / reads | Output |
|---|---|---|
| `info` | reads `server.conf`, `OPSDESK_VPN_SPLIT_*` env overrides, `ip -4 addr show dev <IPv4dev>` | profile settings (endpoints, AllowedIPs, keepalive, `install_home`) |
| `list` | reads `/etc/wireguard/configs/clients.txt` + `#[disabled] ### begin NAME ###` markers in `wg0.conf` | `[{name, pubkey, created, ip, ip6, enabled}]`; `ip6` is the `SUBNET6` prefix + the IPv4 address in hex, or `""` when IPv6 is off |
| `dump` | `wg show <iface> dump` | per peer `{pubkey, endpoint, allowed, handshake, rx, tx}`; private/preshared keys dropped |
| `snapshot` | `list` and `wg show <iface> dump` in one call | `{clients, peers, interface: {name, up, listen_port, error}}`: what the UI polls; a down interface is reported, not an error |
| `server-settings` / `server-init host= lan= [port=] [subnet=]` / `server-save [host=] [port=] [mtu=] [keepalive=] [allowed=]` | reads or proposes the settings; creates the VPN and starts WireGuard; changes settings live and in every profile | `server-init` refuses when any WireGuard server is here; all three undo everything on a failure |
| `add` / `on` / `off` / `remove` | edits `wg0.conf`, `clients.txt`, `keys/`, `configs/`, then `wg syncconf` | `{ok}`; `add split` then atomically rewrites `configs/NAME.conf` (and the identical copy in `<install_home>/configs`) |
| `conf` | reads `configs/NAME.conf` (refuses symlinks) | profile text |
| `status` | `systemctl is-active`/`show` (via the container shim) + `wg show <iface> dump` + enabled clients | unit props plus real health: `interface`, `port`, `configured_port`, `peer_count`, `expected_peers`, `latest_handshake`, `since` (parsed epoch) |
| `restart` | `systemctl restart wg-quick@<iface>`, then poll `wg show dump` (≤10 s) | `{ok, unit, verified, port, peer_count, expected_peers}`; **fails** unless the interface is back, on its configured port, with every enabled peer loaded |
| `net-status` | reads `network.json`, `wg show` config files, `ip addr`, `iptables -S/-C` | desired state plus applied/source fields: LAN on/off + subnet, client-to-client (`app`/`wg0.conf`/`off`), split clients with/without LAN |
| `net-apply lan=on\|off c2c=on\|off lan_subnet=<cidr> client=<name>...` | flush+rebuild `OPSDESK-FWD` (filter) / `OPSDESK-NAT` (nat); rewrites split clients' `AllowedIPs` (both copies) | `{ok, before, after, clients_changed}`; logs a before/after line. Jump to `OPSDESK-FWD` comes from `DOCKER-USER` when that chain exists, else the top of `FORWARD`; POSTROUTING jumps to `OPSDESK-NAT`. No-arg form re-applies the stored state (used by `docker/entrypoint.sh`) |
| `net-test-host HOST PORT` | TCP connect from the server (3 s timeout) | `{host, port, reachable, detail}`; host must be inside the LAN subnet |
| `net-adopt-c2c` | backs up `wg0.conf` (`wg0.conf.bak-<timestamp>`), removes exactly the hand-made `DOCKER-USER` PostUp/PostDown lines, `wg-quick strip` check, applies the chain | restoring the backup/state on failure. The only place the app ever edits `wg0.conf` |
| `dns-status` | reads `server.conf` + client profiles (full-tunnel only) | current `DNS1/2` and which full clients' `DNS =` differs |
| `dns-check SERVER [NAME]` | minimal DNS query in Python (UDP, TCP fallback, 3 s) | `{reachable, detail, answers, ms, protocol, vpn_address}`; a server at the wg address (...1 of the VPN subnet) is queried there, proving it listens there |
| `dns-save dns1=.. dns2=..\|none override=on\|off test=..` | reachability-checks each server, keeps `server.conf.bak`, rewrites only `DNS1`/`DNS2` atomically | refuses an unanswering server unless `override=on` |
| `dns-rewrite client=<name>...` | rewrites the `DNS =` line of chosen full-tunnel clients (both copies, atomically); split clients reported skipped | `{clients_changed, skipped_split}` |
| `backup-create server=.. version=..` | reads the backed-up files (regular files only, never following symlinks); builds the archive **in memory** | tar.gz bytes on stdout |
| `backup-stage` | reads an archive from **stdin**, validates it, stores it as `backups/upload-<ts>-<hex>.tar.gz` (0600) | preview JSON (no keys): server, created, app version, clients now/in backup, clients added/removed, files added/changed/removed, changed server settings, whether the server key differs |
| `backup-restore id=.. server=.. version=..` | see "Backup and restore" | `{ok, pre_restore, files, clients, unit, port, peer_count, expected_peers, notes}`; on failure exits 1 saying what failed and how the rollback went |
| `backup-discard id=upload-..` | deletes a staged upload | `{ok}` |

Online rule: a client is **online** if enabled and its latest handshake is < 180 s old
(`ONLINE_SECS`). Times are computed on the server (`ago()`/`rel_time`, and `abs_time()` for
hover titles — one format everywhere), sizes too (`human_bytes()`, IEC). Traffic counters
are cumulative since the interface came up; the client records report `interface_since`
(cached 30 s in the app) and the UI labels the figures accordingly. Removing a client
lives on the client page, not in the list rows beside the enable switch.

## Backup and restore

One `.tar.gz` holds the WireGuard folder, the exit nodes' keys, the network settings, the device list, the server settings and the admin account
(**private keys inside**). `master.key` is never in it, so saved Cloudflare and provider passwords have to be entered again on another server.

- `GET /api/v1/files/backup` downloads it; the setup page of a new server takes it back. It is also what moves a server.
- Every file is checked against a strict list of names, sizes and checksums before anything is written; links and unknown names are
  refused. A file from before 4.0 with parts OpsDesk no longer has is accepted, and those parts are left out.
- Restore: an automatic `pre-restore` backup first (the last 5 are kept), then all files at once, then a verified restart. Any failure puts
  the old files back.

## Auth model

- `OPSDESK_VPN_AUTH=password` (default): one admin account in `admin.json`
  (`{user, hash}` Argon2id), set with `opsdesk-vpn-passwd` (in the image, run with `docker exec opsdesk opsdesk-vpn-passwd`). Signed Flask session cookie
  (`opsdeskvpn`, Secure, HttpOnly, SameSite=Lax, 12 h lifetime) carries `user` and a
  password fingerprint, so a password change logs out every session. Login is rate-limited
  in memory (5 failures / 5 min / IP, each repeat lockout twice as long, up to 6 h) with a
  dummy-hash verify against username probing; the failure table is per-process and resets when
  the process restarts (correct because gunicorn runs one worker).
  Optional TOTP two-factor (`services/auth.py`, page `blueprints/signin.py`): the secret and
  SHA-256 hashes of 8 recovery codes sit in `admin.json` (0600); after the password the
  login holds a 5-minute "pending" session until `/login/2fa` accepts a code (±1 step, each
  step usable once; 2FA guesses are also limited account-wide). Each login has an entry in
  `sessions.json` (SHA-256 of the cookie's `sid`, browser, IP, last seen); a cookie whose
  entry is gone is signed out, which is how "Sign out everywhere" works.
  `docker exec opsdesk opsdesk-vpn-passwd --disable-2fa` turns 2FA off and signs everyone out.
- `OPSDESK_VPN_AUTH=none`: every request is treated as signed in; the login page redirects
  to `/`. Not recommended.
- CSRF: per-session random token, checked on every POST (form field `csrf` or
  `X-CSRF-Token` header), constant-time compare.
- Network: gunicorn listens only on the addresses in `OPSDESK_VPN_BIND` (LAN + VPN IP of
  the VPN server); `0.0.0.0`/`::` are refused at start-up. TLS cert is self-signed
  (ECDSA P-256, 20 years). `web/proxy.py` takes the visitor's address from a reverse proxy named in `OPSDESK_TRUSTED_PROXY`,
  and from nothing else.
- Headers on every response: CSP (`'self'` only, no inline script/style), HSTS,
  X-Frame-Options DENY, nosniff, no-referrer, COOP/CORP same-origin, Permissions-Policy,
  `Cache-Control: no-store`.
- Roles: none (single admin). Optional TOTP 2FA (see "Auth model"). The only re-check for a download
  is the one passkeys add (below).

### Passkeys

- Extra to the password, never instead of it. `services/passkeys.py` verifies (no attestation; ES256,
  RS256, Ed25519; user verification required) and holds challenges in memory (200, 5 minutes, each
  works once, bound to a purpose). `core/passkeys.py` has the operations; the two sign-in routes are
  `/login/passkey/options` and `/login/passkey`.
- RP ID and origin come from the canonical https address (`effective_canonical`). Without one, or
  with auth `none`, none can be added or used. Each passkey remembers its RP ID, so changing the
  address retires the old ones. Up to 10, public keys only, in `admin.json`.
- Once any passkey exists, downloading a backup needs `confirmed` (in
  `sessions.json`, set by signing in or `security.confirm`) to be under 10 minutes old. Refusal is 403 `confirm_needed`.
- Recovery: `opsdesk-vpn-passwd --remove-passkeys`.
- **Web interface switch** (`core/web_interface.py`, `web_interface.get`/`set`; a row in Settings): on by
  default. Off (the file `web-interface-off` in the state folder), every page for a browser answers 403 with a short notice:
  `/`, `/app`, `/login`, `/setup` and the page's files. `/api/v1`, the live stream, signing in with
  `Accept: application/json` (what the apps do), one-time links, app tokens and `/api/health` stay. One hook in
  `web/blueprints/auth.py` applies it, after CSRF and the login gate. Port 8090 stays open: the apps talk to it. Switching off needs the password (and a 2FA code
  when on). Recovery: `docker exec opsdesk opsdesk-vpn-passwd --web-on`.

## Where state lives

| Path | Owner | Contents |
|---|---|---|
| Compose `.env` / container environment | root | `HOST_IP`, `VPN_PORT`, `WEB_IP`, `OPSDESK_VPN_*`, `TZ` |
| `/var/lib/opsdesk-vpn/admin.json` | opsdesk-vpn 0600 | admin user + Argon2 hash |
| `/var/lib/opsdesk-vpn/secret_key` | opsdesk-vpn 0600 | Flask session signing key |
| `/var/lib/opsdesk-vpn/clients.json` | opsdesk-vpn 0600 | per-client app metadata: tunnel type `full`/`split`, how it was learnt (`added`, `guessed` by the one-off backfill, `set` in the UI), the public key it belongs to, and an optional `expires_at`/`expired_at` |
| `/var/lib/opsdesk-vpn/invites.json` | opsdesk-vpn 0600 | one-time invite links: client, **SHA-256 of the token only**, created/expires, used time/IP/user agent, revoked time, who made it; records pruned 30 days after they end |
| `/var/lib/opsdesk-vpn/tls/{cert,key}.pem` | opsdesk-vpn | self-signed TLS |
| `/var/lib/opsdesk-vpn/network.json` | root (via helper) 0644 | LAN access, device-to-device access, exit nodes and who uses which, re-applied by `docker/entrypoint.sh` (`net-apply` with no args) |
| `/var/lib/opsdesk-vpn/backups/` | root 0700, files 0600 | staged uploads (`upload-*`, deleted after use or after 1 h) and the last 5 automatic `pre-restore-*` backups (**private keys**) |
| `/var/lib/opsdesk-vpn/history.db` | opsdesk-vpn | SQLite: each device's traffic (minutes 7 days, hours 90 days, days 2 years) and when it was connected |
| `/var/lib/opsdesk-vpn/logs.db` | opsdesk-vpn 0600 | SQLite central log: server, web, Windows and Android lines, kept 30 days and at most 100,000 lines, `ref` unique per app+device; WAL; `schema_migrations` and `kv` (system.log offset/inode). Own masking on every write |
| `/var/lib/opsdesk-vpn/updates.json` (0600) | root | update source settings (token never rendered) and last release check |
| `/var/lib/opsdesk-vpn/master.key` | root 0600 | the 32-byte key that encrypts saved credentials (`opsdesk/secretbox.py`, AES-256-GCM, values `enc:v1:…`): in `updates.json`, `admin.json` (TOTP), `vpn-providers.json` and `cloudflare.token`. Created on first use, never in backups; `OPSDESK_VPN_KEY_FILE` moves it (the state volume). Older plain values are sealed by `core/sealing.py`, a step of the minute collector. ssh gets its key through a memory-only copy. A backup carries the TOTP secret opened, so it restores on another server |
| `/etc/opsdesk-vpn/cloudflare.token`, `/etc/opsdesk-vpn/cert.conf` | root 0600 | Cloudflare API token (`CLOUDFLARE_DNS_API_TOKEN=`) and Let's Encrypt `email=`, written by `cert-settings-save` (token on stdin only, never rendered back) |
| `/etc/opsdesk-vpn/cloudflare.d/<domain>.token` | root 0600 | the Cloudflare key of each internal domain (sealed). The main domain falls back to `cloudflare.token`. Further domains are listed under `extra` in `dns-zone.json`; their certificates are in `tls/zones/` of the state volume, and `gunicorn.conf.py` picks one by the name the browser asks for |
| `/etc/opsdesk-vpn/dnsmasq.conf` | root 0644 | dnsmasq's main config for DNS for VPN clients, written by the helper from OpsDesk's state (zone and blocklist in `/var/lib/opsdesk-vpn/dns/`) |
| `/var/log/opsdesk-vpn/actions.log` | root 0640 | append-only text action log (in the logs volume) |
| `/var/log/opsdesk-vpn/system.log` (+ `.1`) | root:opsdesk-vpn 0640 | server diagnostic log written by the root helper daemon and `docker/jobs.sh`, 1 MB with one older copy (no symlink following); `collect-history` reads new lines into `logs.db` |
| `/usr/lib/opsdesk-vpn/` | root | app code + `venv/` |
| WireGuard and the server settings (read and written only by the helper) | root | `/etc/wireguard/wg0.conf`, `/etc/wireguard/configs/*`, `/etc/opsdesk-vpn/server.conf`, `<install_home>/configs/*` |

In-memory only: login failure table and the status snapshot (lost on restart; correct only
because there is one worker).

Left from before 4.0 and no longer read: `online.json`, `alerts.json`, `insights.json`, `ai-reports/`, `ai.conf`, the password vault, S3, SFTP
and registry connections, and the monitoring and patching tables in `history.db`. Nothing deletes them.

## Invite links

A device can get a one-time link (`InviteStore`, `opsdesk/services/invites.py`).
The admin chooses 1 hour, 24 hours (default) or 7 days; one link per client (making a new
one revokes the old, as does disabling or removing the client). The full URL is shown once,
when it is made; it is never written to disk. `invites.json` (0600, atomic) stores only `sha256(token)` and the record (client,
created, expires, used time/IP/user agent, revoked, who made it); records are pruned 30 days
after they end.

The four public endpoints live in `opsdesk/web/blueprints/invites.py` and are listed in
`auth.PUBLIC_ENDPOINTS`:

- `GET /i/<token>` renders a small standalone page (client and server name, a WireGuard app
  link, one button). It never marks the link used or returns config: chat apps fetch links
  for previews. Used/expired/revoked tokens show a plain message; unknown tokens get the
  normal 404 page.
- `POST /i/<token>/open` (CSRF from that page) marks the link used with the request IP and
  user agent, and stores a 10-minute grant in the browser's session keyed by invite id. A
  second POST says "already used".
- `GET /i/<token>/qr.svg` and `/download` serve the config through the existing helper
  `conf` command, only for a granted browser inside the 10 minutes (so a reload after a
  fumbled scan works). Tokens are looked up by hash with `hmac.compare_digest`.
- Every invite response is `Cache-Control: no-store`, `Referrer-Policy: no-referrer`,
  `X-Robots-Tag: noindex, nofollow`; the page loads no third-party resources. Public
  requests are limited to 30 per 10 minutes per IP (429 after that).

## Device expiry

`clients.json` can hold `expires_at` for a device. Each minute the collector turns off devices that are due (it does not remove them) and
writes an `expire` line in the action log. Turning one on again needs a new expiry, or Never.

## Updates

OpsDesk runs in Docker and is updated with `docker compose pull && docker compose up -d`. It cannot replace itself; it only looks once a day which
version is newest (`updates.check`). The Windows and Android apps install their own releases from GitHub.

## DNS for VPN clients (dnsmasq), internal names and certificate renewal

- **Server**: the helper runs dnsmasq (package `dnsmasq-base`, binary only, in process mode in
  the container) with `/etc/opsdesk-vpn/dnsmasq.conf`, listening on the VPN address and 127.0.0.1 only
  (`bind-dynamic`, so it binds the WireGuard address when the interface appears). The helper
  writes that file plus `/var/lib/opsdesk-vpn/dns/zone.conf` and `blocklist.conf` from
  OpsDesk's own state; nothing else holds a copy, so there is no API, password or drift.
- **Applying** (`dns_apply`): render, `dnsmasq --test`, swap atomically, restart, then a test
  lookup; any failure puts the previous files back and restarts on them.
- **Ad blocking**: settings in `/var/lib/opsdesk-vpn/dns-settings.json` (upstreams, on/off,
  list URLs, allowlist). Lists are fetched over https only (64 MiB cap), reduced to domain
  names (any format: plain, hosts, adblock, dnsmasq) and cached in `dns/lists/`; nothing from
  a list is copied into the config as is. Blocked names get `local=/name/` (NXDOMAIN, covers
  subdomains); allowed names below a blocked one get `server=/name/#`. The daily
  `docker/jobs.sh` dns-lists loop refreshes them; a failed list keeps its last copy.
- **Zone**: any domain you control, chosen when internal names are turned on (saved as
  `zone` in `/var/lib/opsdesk-vpn/dns-zone.json`; installs from before this recover it from
  their `zone.conf`). `local=/<zone>/` so its names are never
  forwarded. Automatic records: the server's hostname and `opsdesk.<zone>` (server VPN
  address) plus `<client>.<zone>` per client (AAAA when IPv6 is on); manual A/AAAA/CNAME
  records (private, inside the zone) from the DNS page. Records live in
  `/var/lib/opsdesk-vpn/dns-zone.json`.
- **Client DNS apply**: sets `DNS1` to the server VPN address (existing dns-save) and
  rewrites selected client configs to `DNS = <vpn_ip>, <zone>` (existing
  dns-rewrite with a search domain). Split-tunnel clients are opt-in per client.
- **DNS of an exit node** (`exit_dns_apply`): dnsmasq can't choose an upstream by who asks, so each exit that a device has chosen gets
  one more dnsmasq: `/run/opsdesk-vpn-dns/exit<slot>.conf`, port 10530 + slot on the VPN address, the same `zone.conf` and
  `blocklist.conf`, a cache of 1000, and each public upstream bound to the link (`server=9.9.9.9@opsx1`). A link that is down
  means no answer, never one from here. An upstream on a private address is asked as it is (state `own`: it looks names up
  from where it stands); a public IPv6 one is left out, because links carry IPv4 only. It restarts when its settings, the shared files (their time is
  in the config) or the link change; `links-check` starts one that died, every 30 s. If it does not start, its devices get no
  names, and the page says so (`exit_dns_state`). Each one loads the blocklist again: dnsmasq processes can't share it, and one
  without it could not block. The `OPSDESK-DNS` chain (nat, PREROUTING) sends port 53 there: first a device's questions to the
  VPN address, then nothing for private addresses, then every question to a public address to this server's DNS, for all
  VPN devices. It only has rules once `dnsmasq.conf` exists. With the host's network, a host firewall that filters `wg0`
  must allow ports 10531-10590 there, as it must port 53. All dnsmasqs write to one query log; `count_dns_log` tells them apart by pid.
- **Setup and upgrade**: `docker/entrypoint.sh` runs `opsdesk-vpn-helper dns-setup` every start.
  The first time it fetches the lists and sets `DNS1` to the VPN address. If AdGuard
  Home was running (earlier versions used it) it is stopped and disabled, left installed, and a marker in
  `dns/adguard-stopped` lets package removal start it again; if the new DNS does not answer,
  AdGuard is started again and setup says why.
- **Certificate**: wildcard `*.<zone>` + `<zone>` via Let's Encrypt DNS-01
  (Cloudflare token in `/etc/opsdesk-vpn/cloudflare.token`, root 0600, passed via env
  file/var, never argv). `cert-status`/`cert-renew` helper commands; the `docker/jobs.sh`
  cert-renew loop runs twice daily and installs the cert as the app's TLS files.

### ACME client

Certificates are issued by lego, bundled by the package at `/usr/lib/opsdesk-vpn/bin/lego`
(the latest upstream release, checksum-verified and fetched on every build by `packaging/fetch-lego.sh`) against
the production Let's Encrypt CA only; there is no staging mode and no system lego/certbot
fallback. Debian's lego 4.9.1 is built without the Cloudflare provider (it lists it, but the code is not
in the binary), hence the bundled upstream build.

## Install and release

- **Docker is the only deployment**: `Dockerfile`, `compose.yaml` (its own network) or `compose.host.yaml` (the host's network).
  `docker/entrypoint.sh` starts WireGuard, puts the firewall rules back, starts dnsmasq, the helper and gunicorn; `docker/jobs.sh` runs the timed
  work; `docker/systemctl` does the few things the helper asks for with `wg-quick`. There is no systemd in the image.
- `docker/install.sh` installs and updates it.
- The image has its own Python (`packaging/python.pin`, checked by SHA-256) and lego (`packaging/fetch-lego.sh`).
- `.github/workflows/checks.yml` checks pull requests. `release.yml` runs the checks and builds and publishes the image and both apps for each
  push to `main`.

## Fake backend (development and tests)

`OPSDESK_VPN_BACKEND=fake` makes the app run the **real helper code** as the current user,
without sudo, against a simulated VPN server instead of the host:

- `devtools/fakesys.py`: fake `wg show <iface> dump`, `systemctl`
  (is-active/show/restart, with counters reset on restart), `ip` and `qrencode`
  (placeholder if the real one is missing). State is real files (`wg0.conf` with
  `### begin/end ###` and `#[disabled]` blocks, `clients.txt`, `configs/*.conf`, home copies)
  plus `state.json` for simulated handshakes/traffic, in a sandbox
  (`OPSDESK_VPN_FAKE_ROOT`, default `.fake/`).
- Seed: 7 peers covering every state (4 online incl. IPv6 and LAN endpoints and two sharing
  a public IP, 1 idle for 3 days, 1 disabled, 1 never connected). Documentation-range
  addresses and `example.net` only.
- `devtools/fake_helper.py` loads `bin/opsdesk-vpn-helper` and redirects only its paths
  (binaries, `/etc/wireguard`, `server.conf`, lock file, state and backup directories;
  "root" is the current user, and `OPSDESK_VPN_FAKE_VERIFY_SECS` shortens restart verification for tests).
- Safety: the app refuses the fake backend on a host that has
  `/etc/opsdesk-vpn/server.conf`, `devtools/` is not shipped in the image, every page
  shows a "Demo data" banner, and without a TLS cert the dev server only binds loopback.
- Run it: `devtools/run-fake.sh [--reset]` → http://127.0.0.1:8099/.

## Tests

`sh scripts/ci.sh` runs every check: ruff, format, mypy, pytest, the `requirements.lock` check, the page's build and shellcheck. The Python tests
use a temporary folder and simulated system commands. The Windows app has `go test ./...` in `desktop/`, the Android app its unit tests in Gradle.
