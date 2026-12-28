# OpsDesk VPN: architecture

This describes what exists, not what is planned. The planned direction is in
[ARCHITECTURE-TARGET.md](ARCHITECTURE-TARGET.md) (see "Direction" at the end).

## What it is

A web admin panel that runs **on the VPN server itself, in Docker** (client devices only
receive the WireGuard profile it generates). It manages:

- **WireGuard** clients, itself: the helper writes `/etc/wireguard` (`cmd_add`, `cmd_on`, `cmd_off`, `cmd_remove`
  in `opsdesk/helper.py`).
  The server's settings are in `/etc/opsdesk-vpn/server.conf` (`SERVER_KEYS` in the helper), written by
  `server-init` (first-time setup, once) and `server-save`.

Everything is WireGuard only: no other VPN or mesh software.

The interface is one page app at `/app` with eight places: **Overview**, **Devices**, **Apps**,
**Updates**, **Network**, **Files**, **Activity** and **Settings** (see "Interface (/app) and /api/v1").
Proxmox has its own place in the menu, shown only when a managed host has a Proxmox guest listing. The Security
check-up is a tab of Updates (`/app/updates/security`, one server at `.../<host_id>`); this app's own
sign-in security is under Settings (`/app/settings/security/opsdesk`).

## Stack

| Layer | What | Where |
|---|---|---|
| Web app | Python 3.15 (bundled in the image), Flask 3.1; Jinja only for sign-in, first run, invites, alert links and errors | `opsdesk/web/`, `templates/` |
| WSGI server | gunicorn 27, **1 worker × 32 threads** (`gthread`), keepalive 75 s, TLS terminated by gunicorn | `gunicorn.conf.py` |
| Core | Flask-free operation registry the web layer calls through; see `docs/CORE.md` (the guard allow-list is empty apart from the wiring in `web/factory.py`) | `opsdesk/core/` |
| Privileged ops | Stdlib-only Python root helper, called in-process | `opsdesk/helper.py` |
| Front end | Preact + TypeScript, built with Vite, talking only to `/api/v1` | `frontend/` → `static/app/` |
| CSS | `frontend/src/style.css`, `theme.css` and `board.css` lay pages out; `depth.css` then `keys.css` give every panel, tile, field, meter and button its raised look, so new pages need no shadows of their own. `frontend/src/scene.tsx` draws the 3D servers and disks as plain SVG. The standalone pages use `static/site.css` | |
| Passwords | argon2-cffi (Argon2id) | `app.py` |
| Packaging | One Docker image built from `Dockerfile`; host install/config scripts in `docker/` | `docker/` |
| Runtime | Container entrypoint starts WireGuard, DNS, gunicorn and background job loops; `docker/systemctl` shims `wg-quick` | `docker/` |
| Deps | `uv` + `uv.lock`; runtime pinned by hash in `requirements.lock` | root |
| CI/CD | GitHub Actions on GitHub's own machines | `.github/workflows/` |

State is a mix of small JSON files and two SQLite databases: `history.db`, which holds
activity history, host monitoring (`opsdesk/monitoring_store.py`), service checks
(`service_checks_store.py`), mounts (`mounts_store.py`) and patching (`patching_store.py`)
records, and `logs.db` for the central log (`opsdesk/logs_store.py`). Everything is listed
under "Where state lives".

### Services: the uptime monitor

`services/service_checks.py` turns the page's form into a check, runs it through the helper's `service-check`
(website, port, ping, DNS; the check travels as JSON on standard input) and stores the answer with
`service_checks_store.py`. The minute collector runs every check that is not paused, in parallel, and asks a failing
one again after two seconds. Kept: every answer for a day, sums per hour for 90 days, outages (start, end, reason)
for a year. The collector turns the start and end of an outage into Activity events and the `service_down` alert;
`service_cert` is said once per certificate. `dns-ask` is the DNS test: one question to several servers at once.

The Apps page (`/app/apps`) lists every check on one card each: one with a `link` (plus `section` and `icon`) is an
app that opens from its card, and its uptime and settings are at `/app/apps/checks/<id>`. `services.find_apps` asks one managed server for its containers and tries the TCP ports others can reach.
Nothing is proxied.

## Process model

```
browser ──HTTPS──▶ gunicorn (opsdesk-vpn, no capabilities) ──▶ Flask app (`app:app`)
                                                     │  injected Helper port (opsdesk/ports.py)
                                                     ▼
          SocketHelper ──unix socket──▶ helper daemon (root) ──▶ opsdesk/helper.py  call(argv)
                                                     │  fixed subcommands, re-validated args,
                                                     │  flock on /run/opsdesk-vpn-helper.lock for writes
                     ┌───────────────┬───────────────┼────────────────┐
                     ▼               ▼               ▼                ▼
              /usr/bin/wg-quick     /usr/bin/wg   /usr/bin/systemctl  files under
              strip                 genkey, sync is-active/show/     /etc/wireguard,
                                                  restart             /etc/opsdesk-vpn
```

Operations sit between the blueprints and the services in `opsdesk/core/`, a Flask-free
registry of typed operations (see `docs/CORE.md`). Blueprints build an `OpContext`, call
`execute()` and render the result; a guard test stops them reaching the helper or stores
directly. Beside the request threads the same process runs the collector and the live
stream hub (`opsdesk/core/stream.py`, served as server-sent events by
`web/blueprints/stream.py`).

In the container the web app runs as the unprivileged `opsdesk-vpn` user (uid 10001) with no
capabilities and `no-new-privileges`; `docker/entrypoint.sh` drops to it with `setpriv`
(`docker/as-web`). Everything privileged is done by a root helper daemon
(`opsdesk/helper_server.py`, `opsdesk-vpn-helper serve`) behind the Unix socket
`/run/opsdesk/helper.sock` (0660 root:opsdesk-vpn, peer uid checked with SO_PEERCRED, length-prefixed
JSON in `opsdesk/helper_rpc.py`); `SocketHelper` in `opsdesk/adapters/helper.py` is the client, and
`InProcessHelper` remains for a root process. The state directory is root:opsdesk-vpn mode 1770, so the
web user cannot replace the helper's own files, and the compose files add `read_only: true`, a short
capability list and `no-new-privileges`. The web process still holds the secrets it needs (SMTP, S3, SSH
key): the split limits what a flaw in it can do to the system, not what it can read. Settings, Security
shows the posture (`security.hardening`, helper command `posture`). It talks to the helper only through the `Helper` port, so tests and the
demo plug in `FakeSandboxHelper` (a child process against `devtools/fakesys.py`). Each
helper call has its own stdin/stdout/stderr (a ContextVar), `die()` becomes
`HelperFailed`. OpsDesk itself updates by pulling the Docker image; the app only checks releases.

Code layout: `opsdesk/config.py` (frozen `Config` from the environment), `ports.py`,
`adapters/`, `services/` (no Flask imports: status snapshot cache, auth and rate
limiter, action log, helper client, `insights`: evaluates the Overview's findings and checklist), `formatting.py`, plus `history.py`, `alerts.py`. `app.py` is a thin entry point: `opsdesk/web/factory.py:create_app()` builds a
`Container` (`opsdesk/container.py`: config, clock, helper, accounts, auth, limiter,
action log, status) and registers one blueprint per feature from
`opsdesk/web/blueprints/`. Blueprints reach services only through `opsdesk/web/ctx.py`;
cross-cutting HTTP behaviour (headers, CSRF, errors) is in `opsdesk/web/security.py`.
Tests inject a fake with `create_app(config, helper=...)`.
`HEALTH_TIMEOUT_SECS` (default 90, read from the environment by the helper) bounds
how long an update waits for the new version to answer before rolling back.

Slow read-only helper views (`SLOW_READS` in `opsdesk/services/helper_client.py`) are remembered:
a repeat view gets the last answer at once and one background call refreshes it after 20 s;
answers are never older than 5 minutes, and any write forgets them. `keepalive = 75` in
`gunicorn.conf.py` keeps browser connections between page changes, so navigations do not pay a
new TCP/TLS connection each time.


## Exit nodes and offered LANs

A managed server can let VPN devices out through its own internet connection (exit) or into a LAN it is on.
The two are independent. State: `links`, `exits` and `exit_home` in `network.json`; keys in `/etc/opsdesk-vpn/links/`.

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
- **DNS**: see "DNS of an exit node" under "DNS for VPN clients". It follows the same list of devices (`exit_ways()`).
- **Order of a change** (`apply_network`): the filter chain first, which closes the exit a device leaves; then the links; then the
  exits' dnsmasqs; then the DNS rules; the 5181 rules last. So a device's traffic never leaves through an exit while its DNS does
  not. Afterwards `conntrack -D -s <device>` ends its old connections, so nothing hangs on the old way.
- **Fallback**: a device in `exit_home` loses its 5181 rule while its exit is silent (`exits_home()`), so it goes
  out through this server; it returns once the exit has answered for 60 s. `core/links.py:link_troubles()` turns
  a silent node into the Overview finding and, after 150 s, the `link_down` alert.
- **LANs**: a route in the main table to the first node that answers. `links-check` (docker/jobs.sh, every 30 s)
  hands it over when a node was silent for 75 s. A LAN this server is on itself is never routed to a node.
- **Node side**: `vpn-link` in opsdesk-remote writes `opsdesk-link.conf` for wg-quick. Its rules live in the
  `OPSDESK-LINK` chain and go with the interface. Private networks it does not offer are closed; ports the node
  publishes itself follow its own rules. A node that sends its own internet through the VPN is refused.

## Containers

`opsdesk/core/docker.py` asks a managed server live (`containers`, `container-logs`, `container-act` in the
helper's patching section); nothing is stored. A log page asks every 3 seconds for the lines after the last one it
has. OpsDesk's own container is recognised by its image title and is never stopped from here.

## Self-healing rules

`services/healing.py` holds the rules (`heal_rules`) and what they did (`heal_tries`), both in history.db. A rule
watches a service check, a container, a systemd unit or a disk, and has one fix: restart the container or unit
(`container-act`, `unit-restart`), or clear images no container uses that can be downloaded again (`docker-clean`).
`app.py heal` runs every 30 seconds from docker/jobs.sh, because a fix can take minutes: it waits the rule's minutes,
tries, and watches for up to two minutes whether the thing is back. The collector asks `verdict` before it sends an
alert: the alert is held while a fix runs, at most ten minutes, and otherwise says what was tried. More than three
fixes in six hours stops the rule from trying and sends the alert. Something stopped by hand in OpsDesk is left alone.

## Home map

`services/homenet.py` (tables `home_nets`, `home_devices` in history.db) and `core/homenet.py` (`home.*`). `lan-scan`
in the helper's patching section says which private network a server is on (none for OpsDesk in bridge mode, and none
on a rented server, by its DMI vendor) and, asked to look, sends every address one packet and reads the neighbour
table: addresses, hardware addresses and names (the router's DNS, and mDNS asked of the device itself), never ports.
`app.py home-look` runs every two minutes from docker/jobs.sh. The network of OpsDesk's own server is looked at by
that server, or by another managed server on it when it can't; a further network only once it is turned on. A network
is its range plus the router's hardware address. The first 24 hours are learning; after that a device nobody has seen
is `known=0`, which is the alert `lan_unknown:<mac>` until "It's mine", or `lan_unknown:several` for more than five
at once. A made-up (private) address with the name of a known one that is gone is the same phone. Names come from you,
then managed servers, VPN devices connected from that address, Proxmox guests, and the device. Makers come from
`vendors.txt`, which the Dockerfile makes from Debian's `ieee-data` with `packaging/make-vendors.py`. `lan-wake` sends
the Wake-on-LAN packet from another server on the same network, and `wake` waits two minutes for an answer.

## Drive health

`drives_status` in the helper's patching section (so it also ships in `opsdesk-remote`) runs with each server
check: `smartctl -j` per real drive, `/proc/mdstat`, `zpool` and `btrfs device stats`. It never wakes a sleeping
drive. `drive_judge` turns the numbers into ok, warn or bad; `opsdesk/services/drives.py` turns those into
Overview items and the `patch_drive` alert, which is said again only when a count grows a lot.

## Notifications (Web Push)

`opsdesk/push.py` is one more alert destination, `push`, with no library beyond `cryptography`. A browser
subscribes with this server's public key (`alerts.push_key`) and hands over its address and key
(`alerts.push_add`); both are sealed in `alerts.json`. Each alert is encrypted per device (RFC 8291) and signed
(VAPID, RFC 8292). Only the known push services are ever called, whatever address a browser sends. A 404 or 410
removes the device. `static/sw.js`, served at `/sw.js`, shows the message; it caches nothing.

**Buttons on an alert** (`opsdesk/core/actions.py` `decorate`, `opsdesk/core/alert_page.py`): each alert that
lasts goes out with signed links, best first: its fix, Snooze 1 hour, Acknowledge. The fix is your self-healing
rule for that check, or else a restart of the one container that check points at, a restart of the failed unit,
or clearing old Docker images on a full disk; an alert with none of these has no such button. Links marked
`quick` (snooze, acknowledge, postpone a reboot) change nothing on a server, so `sw.js` posts them from the
notification itself; any other opens its page at `/act/<token>`, which asks first. `/app/alerts/<id>` offers the
same signed in, with the end of the container's log, which a link never shows. Snooze and acknowledge live with
the alert's state (`alerts-state.json`, or `machine_alert_state` for a server's own alerts); what is tapped while
messages are still being sent is kept (`alerts.save_conditions`).

## Ask OpsDesk

**Explain** (`opsdesk/core/explain.py`, `frontend/src/views/ask/explain.tsx`) is an Ask answer about one thing: an alert, a
finding, an update run, a container's log, a service or an error. The page sends only the kind and its id; the function
registered with `@subject` gathers the facts and `redact_log` cleans them. Answers are kept in `explanations.json` (ids `x-…`),
and follow-up questions work at `/app/ask/x-…`. **Likely cause**: sending an alert leaves the file `alert-causes` in the state
folder; `docker/jobs.sh` then runs `app.py alert-causes`, which looks up the cause with the model for quick jobs and sends the
same phone notification again without a sound. The alert itself never waits for it. At most 12 a day.
**Advice before updating** (`opsdesk/core/update_advice.py`) is such a subject too: the read-only server operation `update-notes`
returns the changelog entries newer than what is installed, and images whose label names a GitHub project get its releases.
**On the Security pages** (`opsdesk/core/security_advice.py`, area `security`) three subjects explain a check (`sec_check`, ref
`<server>/<check>`: listening ports, firewall and what runs behind them), whether new ways into a server look normal (`access_new`,
ref the server: the new items and the 24 hours of updates, apps, terminal and sign-in activity around them) and an address
(`sec_ip`: what each server's CrowdSec knows). Names and comments of keys or services are only ever data, nothing is accepted
by the model ("This is mine" stays the owner's button), and private, VPN and loopback addresses are refused.

`opsdesk/core/ask.py` (operations, stored chats in `asks.json`) and `opsdesk/ai/ask.py` (lookups and prompt) reuse the
audit's loop, provider and redaction. The model gets the audit's read-only tools plus activity, services, containers,
one container's log and one server in detail, at most 16 lookups and 150,000 input tokens a question. It has no tool
that changes anything: `offer_fix` checks that the container, service or old images are really there and stores what a
button would do; `ask.fix` runs exactly that, after a tap, through the same code as an alert's fix. Log lines pass
`redaction.redact_log`. Answers are shown as plain text with lists, never with links or pictures from the model. A
question runs as the job `ask:<turn>`, and every lookup is in the action log.

## Windows PC agent API

The tray app on a Windows PC is the agent: it connects out to `GET /api/agent/stream` (SSE) over
the VPN with a manage-scoped token from that PC's own VPN address (`manage_access.manage_device`).
The server pushes bounded `job` events (`hello`, files, terminal, power) and receives single-use
results at `POST /api/agent/result/<id>`, 1 MiB data pieces at `/api/agent/data/<id>?seq=N`, and
checked metrics at `POST /api/agent/metrics`; `service/agents.py` keeps the live connection, queues,
timeouts and in-memory limits. On the first `hello` the PC becomes a `patch_hosts` row with kind
`windows` and transport `app`, linked to its VPN client by address; Linux-only steps (SSH, updates,
Docker, shares, security fixes, Proxmox) skip it, its metrics are stored like any host's, and a PC
that is off or signed out is "not connected" rather than an alert.

The Windows program is one app (`desktop/`): the full app's window (server origin under `/desktop/`, built from
`frontend/desktop/`) and the VPN page on its own local origin, as two WebView2 views in one native window. The
side menu entry "This PC's VPN" exists only there (a host flag, never on the website); it sends one fixed word
"vpn" over the bridge and the host shows the VPN view right of the side menu, or fills the window with its plain
line and Try again when OpsDesk is not set up or unreachable, and "Sign in to use everything else." with Sign in
when signed out. No VPN data or command crosses that bridge. The full app's page sends its colour scheme id over
the bridge; the VPN page, start page, title bars and saved setting follow it. The VPN service, settings, token, pipe and installer identity stay the VPN app's; the old full app
(desktop-app/) updater and installer are gone, and its settings are taken over on first start. Every push that
changes the app or the shared screens publishes the one installer through `.github/workflows/desktop.yml`.

The app can also be the PC's VPN (`desktop/VPN.md`, `core/pc_vpn.py`). `GET /api/agent/vpn/settings` gives the
device's profile as fields. `POST /api/agent/vpn/prepare` hands in a public key the PC made itself; the helper lets
that key in on a spare VPN address next to the old key for ten minutes (`opsdesk-new-keys.json` in the WireGuard
folder, added when the interface is loaded, never written to its .conf). `POST /api/agent/vpn/confirm` counts only
from that spare address, so only through the new tunnel; then the old key ends and the server no longer has a private
key for the device. A new PC starts with `POST /pc/join` and a one-time code (hash stored, 15 minutes, one use); its
token ends after ten minutes unless the key is confirmed. `server.announce_move` adds `next` to the settings.

## Android app

The Android app (`android/`, `docs/ANDROID.md`, `android/README.md`) uses the same server API and the
same `frontend/desktop/` screens as the Windows app. `npm run build:desktop` builds those screens into
`desktop/internal/desk/page/dist/`; the Gradle `PackScreens` task copies them into the APK as
`assets/desktop/` (a release build fails if they are not built). A WebView at `<server>/desktop/` is
served those assets locally for `/desktop/...` with the same strict CSP; `/login`, `/setup`,
`/static/...`, `/manifest.webmanifest` and `/desktop/...` may load, `/app` is sent back to
`/desktop/`, and other origins are refused except tapped `http`/`https` links opened in the phone's
browser. The page's bridge (`opsdeskHost`/`opsdeskFiles`) reports `kind: "phone"` so the shell says
**This phone** instead of **This PC**; its **VPN** and Settings' **This phone** entries open the app's native Compose pages
over the WebView. The VPN page is the app's first page and owns the WireGuard tunnel (`com.wireguard.android:tunnel`), setup
(`clients.add`, `clients.get_config`, take-over or local `.conf` import), Protection, the local leak
check, app updates and sign-out. It chooses the exit node with `links.list` and `links.set_exit`
(only this phone's device name, one write per choice, `clients.get_config` and `Vpn.replaceSettings`
with reconnect when the server answers `new_config: true`). It works without a sign-in.

A self-signed server certificate is shown as a SHA-256 fingerprint and pinned after confirmation; with
a pin only that leaf certificate (fingerprint and validity) is accepted, with host-name and chain
checks replaced by the pin (the known gap, also described in `docs/ANDROID.md`). The session cookie
and VPN settings are encrypted with an AndroidKeystore key; address, pin, scheme, VPN wish/name and
small flags are plain SharedPreferences, all excluded from backups (`allowBackup="false"`,
`res/xml/no_backup.xml`). The app also has a home-screen widget (toggle, state and, when wide, exit
node picker), a Quick Settings tile, Android notifications for the screens' attention items, and its
own updater from finished `android-v...` releases on GitHub (`opsdesk.releaseServer` /
`opsdesk.releaseRepo`, APK matching `SHA256SUMS`, higher `versionCode` and the same signing key;
Android 12+ installs without a prompt, older Android asks while the app is open). The updater job runs
twice a day in the background; opening the app checks as well (at most every six hours). The Android
release is made by hand (raise `opsdesk.version`, build with screens, upload the APK named
`OpsDesk-VPN-<version>.apk` and `SHA256SUMS`).

## Routes

| Method | Path | Module | Does |
|---|---|---|---|
| GET | `/`, `/app`, `/app/*` | `webapp` | the interface; `/` redirects to `/app` |
| GET/POST | `/api/v1`, `/api/v1/session`, `/api/v1/ops/<id>` | `api_v1` | every operation (`docs/CORE.md`) as JSON |
| GET/POST | `/api/v1/files/backup` | `files` | download a backup (**all private keys**); upload one, at most 32 MiB, to restore |
| GET | `/api/v1/files/clients/<name>/qr.svg`, `/config` | `files` | a client's profile (**contains its private key**) |
| GET/POST | `/api/v1/files/s3/<connection>/<bucket>` | `files` | download an object, upload files |
| GET | `/api/v1/files/s3/<connection>/<bucket>/preview` | `files` | inline preview of a small text or image object |
| GET | `/api/v1/files/sftp/<connection>/download` | `files` | stream one SFTP file to the browser (`Range` too, like the local and S3 downloads) |
| GET | `/api/v1/files/sftp/<connection>/preview` | `files` | inline preview of one small SFTP text or image file |
| POST | `/api/v1/files/sftp/<connection>/upload` | `files` | stream uploaded files to an SFTP folder |
| POST | `/api/v1/files/upload/<id>?offset=N` | `files` | one piece (at most 8 MiB, raw) of an upload started with `files.upload_start` |
| GET | `/sw.js` | `pwa` | the script that shows notifications (public, like the manifest) |
| GET | `/api/stream` | `stream` | live changes as server-sent events |
| GET/POST | `/api/agent/*` | `agent` | Windows PC agent API (manage token only, no cookie/CSRF): stream, result, data, metrics, vpn/settings, vpn/prepare, vpn/confirm |
| GET | `/api/terminal/<id>` | `terminal` | output of one terminal session as server-sent events |
| GET | `/api/health` | `health` | public: up or down, and the version (the updater's health check) |
| GET/POST | `/login`, `/login/2fa`, `/setup`, `/logout` | `auth` | sign-in and first run |
| GET/POST | `/i/<token>`, `/open`, `/qr.svg`, `/download` | `invites` | public invite page (see "Invite links") |
| GET/POST | `/act/<token>` | `actions` | public, rate limited: the signed links in alerts |
| GET/POST | `/enrol/<code>`, `/key`, `/report`, `/join/<code>`, `/join/<code>/peer`, `/pc/join` | `enrol` | public: what a machine calls while it is being added |
| GET | `/manifest.webmanifest` | `pwa` | public: installing it as an app |

Everything else needs a session unless `OPSDESK_VPN_AUTH=none`; every POST needs the CSRF token,
apart from the token and code links. Errors under `/api/` are JSON.

## Interface (/app) and /api/v1

Eight places, one Devices list that merges Clients and Machines, one Add button, and one live state per
object computed on the server. The hub keeps the live records in `frontend/src/store.ts`.

| Place | Views and their paths under `/app` |
|---|---|
| Overview | `/` (the only daily news) |
| Devices | List `/devices`, Map `/devices/map` |
| Proxmox | `/devices/proxmox`: guests, storage and tasks |
| Apps | `/apps` (checks at `/apps/checks/<id>`), Containers, Stacks, Registries (`/apps/...`) |
| Updates | Overview `/updates` (one server: `?server=<device id>`), Security, Schedule (with the rules), History |
| Network | Overview `/network`, VPN (`/network/vpn[/exits|/lan]`), DNS, Domains (Online: `/network/domains/online`) |
| Files | Local, SFTP, S3 |
| Passwords | The vault (`/passwords`) |
| Activity | Timeline `/activity`, Ask and audits `/ask` |
| Settings | `/settings/...` (this app's security check-up: `/settings/security/opsdesk`) |

Old addresses are redirected by one table, `MOVED` in `app.tsx`, so links in messages already sent keep
working.

- **`/api/v1`** (`web/blueprints/api_v1.py`) serves the core registry over HTTP:
  `GET /api/v1` (every exposed operation, as `docs/CORE.md`), `GET /api/v1/session` (user,
  CSRF token, versions), `GET /api/v1/ops/<op_id>?…` (read operations; query strings are
  converted by the input's types) and `POST /api/v1/ops/<op_id>` with a JSON object (any
  operation, `X-CSRF-Token` header). Answers are `{ok: true, result}` or
  `{ok: false, error: {code, message}}` with the operation's status. Not exposed: operations
  whose input the web layer fills from the request (`remote_addr`, `user_agent`,
  `enrol_base`) and file outputs (`backups.create`). The Windows and Android apps use the same API.
- **`frontend/`**: Preact + TypeScript, built by Vite (`sh frontend/build.sh`: `npm ci` from
  `package-lock.json`, type check, build) into `static/app/`, which is not in git.
  The `Dockerfile` and `scripts/ci.sh` run it, so the image carries the built files. Vite's module-preload polyfill is off and nothing is inlined, so the strict
  CSP (`'self'` only) holds.
- **`/app`, `/app/*`** (`web/blueprints/webapp.py`) serve the interface behind the login gate, and `/` redirects there.
  Phones and tablets get `static/app/index.html` (`frontend/src/app.tsx`); a computer gets `static/app/desk/site.html`:
  the Windows app's frame and screens (`frontend/desktop/site.tsx`, built with `vite.site.config.ts`), with the website's
  own Home;
  the page routes on the path (`frontend/src/router.ts`). Without a build it is a
  short 503 page saying how to build.
- **Pages load on demand**: `app.tsx` names each page with `page(() => import(...))` (`lazy.tsx`), so only the
  Overview is in the first file; the rest are fetched a few seconds later. A new page is added the same way,
  and its own CSS is also imported in `main.tsx`, before `style.css`, so the rule order never depends on
  which page was opened first. Use `storage.ts` for localStorage and `decode` (`router.ts`) for addresses.
- **Stopping** (`docker/entrypoint.sh`): the web interface ends its requests, and a job in `docker/jobs.sh` that is
  running (it has `/run/opsdesk-job-NAME`) gets up to 20 seconds; no new one starts.
- **Devices** (`core/devices.py`, `devices.list` / `devices.get`): one record per real thing.
  A managed machine whose address is a VPN client's IP is the same device (id = the client's
  name; a machine without a client is `host-<id>`). The state is computed here only: managed
  `waiting · live · warning · stale · down`, VPN-only `online · offline · never · off`, with a
  tone (`ok · warn · bad · wait · idle`) and metric tones from the machine's own rules. Times
  are timestamps (the browser renders "3 min ago"), so a record changes only when something
  real changed. The stream polls the list every 5 s and sends `device` (the full record) or
  `device_removed` on change; `frontend/src/store.ts` keeps one store from `devices.list` plus
  those events, and refetches on `hello`. An open device page subscribes with `?host=`, so
  live samples are taken and stored, and the state follows them.
- **Overview and attention** (`core/attention.py`, `attention.list`): turns `insights.report`
  findings (active and dismissed) into keyed attention items with timestamps, severity tones and
  fix targets — `/app/devices/<device id>` for findings about a machine or client (mapped on the
  server with `core/devices.py`'s rule) and the current page URL for everything else — plus a
  server-computed `headline` ("All good" or "N things need you"). `StreamHub` uses a shared
  `KeyedPoller` for both `device` / `device_removed` and `attention` / `attention_removed` /
  `attention_headline` events (first poll is the baseline, then only changes travel). The
  Overview at `/app` renders everything from the single store in `frontend/src/store.ts`
  (`devices.list`, `attention.list`, `activity.feed` plus `device`, `attention`,
  `attention_headline`, `rates` and `activity` stream events, refetched on `hello`); the browser
  never counts findings or polls.
- **Network** (`core/network_view.py`; `network.summary`, `network.services`): one `network`
  record for four parts (VPN server, DNS, LAN access, services), each with one server-computed
  state (`key`, `label`, `tone`, `since`, `detail`) and the data its page needs; times are
  timestamps. Service checks are keyed `service` records. The hub sends `network` and `service` /
  `service_removed` through `KeyedPoller` (baseline first, then changes only). The network
  record is also re-read at once when the `tunnel` event flips, and service checks keep
  polling while the WireGuard counters cannot be read. The pages (`/app/network[/vpn|dns|domains]`)
  and the one WireGuard pill in the header render from that record in `store.ts`; writes reuse
  the existing operations (`server.restart`, `network.apply`, `dns.*`, `services.*`) and then
  refetch, with no optimistic state. DNS settings live on the one DNS page.
- **Settings** (`core/settings_view.py`): `settings.summary` is the index's record, one state
  per part. Parts register with `register_part(id, label, path, fn, order)` (the
  certificate and version parts, plus Alerts from `core/alerts_view.py` and Security /
  Integrations from `core/security.py` and `core/integrations_view.py`). It is the live
  `settings` stream record, polled every 30 s. `settings.certificate`
  serves its part; OpsDesk version uses `updates.overview`. Secrets never leave the server
  (`has_token`, S3 connections as id and name only). `/api/v1` refuses inputs that only tests
  set (`client_factory`).
- **Files** (`core/s3_view.py`, `core/s3_files.py`, `core/sftp.py`, `s3client.py`,
  `sftpclient.py`; `s3.*`, `sftp.*`): the `/app/files` page has two clients, **S3** and
  **SFTP**. S3 keeps the existing connection store (`s3-connections.json`) and adds object
  metadata, copy/move, folder move/delete, presigned links, version listing/deletion and
  streaming previews; uploads use multipart above 16 MiB. SFTP stores connections in
  `sftp-connections.json` with password or private-key credentials sealed by `secretbox`, and
  verifies the server host-key fingerprint (returned for confirmation on first connect, then
  pinned) before sending credentials. SFTP browse, upload, download, preview, mkdir, rename,
  copy, chmod and recursive delete stay in the web process and are restricted to each
  connection's root path; file bytes never cross the root-helper RPC. Both clients hide saved
  secrets from reads and action logs. SFTP writes are pipelined (`sftpclient._Writer`: at most 64 unanswered
  32 KiB writes, every reply checked), and a file is renamed from its `.part` name only once its size there
  is right. A copy inside one SFTP server runs `cp` on that server (paths quoted with `shlex.quote`, a
  terminal so Stop hangs it up) after a probe that the account runs commands and sees the same paths;
  otherwise, and on SFTP-only accounts, it reads and writes on two channels through OpsDesk. Files that pass
  through OpsDesk in a form post (small files saved from the editor) wait in `spool/` in the state volume,
  never in `/tmp` (a 64 MB tmpfs in the compose files), after a free-space check (`core/spool.py`); the web
  server clears it when it starts. The page uploads in pieces instead (`core/uploads.py`):
  `files.upload_start`, then 8 MiB pieces posted raw to `/api/v1/files/upload/<id>?offset=N`, then
  `files.upload_finish`. Each piece is written straight to where the file goes, at its offset in a `.part`
  file (local and SFTP, through a writer kept open between pieces) or as an S3 multipart part, and is only
  acknowledged once stored. A piece that can't follow on is refused with what is stored (`have`, 409), so
  after a dropped connection or a restart the browser asks `files.upload_status` and carries on; it tries
  for over three minutes, sends two pieces at once, and up to three files at once (one large one at a time).
  Sessions are in `uploads/` and forgotten, with their `.part` file, after two days. Single-file downloads
  answer `Range` (local through `send_file`, SFTP from an offset, S3 with a ranged GET), so a browser can
  resume one. `files.transfer` (one file between any two stores) runs in the transfer queue too: no size
  limit. Copies and moves (`files.paste`) are planned in the request (name clashes are asked about
  once, before anything is copied) and then run in the transfer queue (`core/transfers.py`), not in a web
  request: at most 2 at once, in threads of the web process, saved in `transfers/` in the state volume.
  When the web server starts it carries on with unfinished ones, from the bytes a `.part` file or S3
  multipart upload already holds. Network errors are tried again after 3, 10, 30 and 60 s, then the
  transfer fails with the reason and `transfers.retry` continues with what is left. A move deletes each
  original only after its copy's size is checked; `transfers.stop` ends it within one 256 KiB chunk and
  removes the `.part` file (or aborts the multipart upload). Each transfer is its own `job` record
  (`transfer:<id>`, with a `transfer` field) on the live stream, and `transfers.list` gives them all to a
  page that opens later. Old `/app/settings/integrations/s3...` links redirect to
  `/app/files/s3...`.
- **Registries** (`core/container_registry.py`, `dockerhub.py`; `registry.*`, `/app/apps/registries`): an
  independent add-on page that talks directly to Docker Hub or a private Docker Registry v2 over
  HTTPS (no local Docker daemon). Connections (`registry-connections.json`, tokens sealed with
  `secretbox`, root-only) are added from the Registries tab and tested before saving; the page lists
  repositories and tags with sizes, architectures, digests, pushes and shared-image warnings,
  creates repositories (Docker Hub), edits repository description/privacy, deletes tags and
  repositories, and previews/deletes old tags while keeping the newest N plus `latest` and tags
  sharing a kept image. Tokens never leave the server or appear in reads/logs. Old
  `/app/settings/integrations/registry...` links redirect to `/app/apps/registries...`.
- **Proxmox** (`core/proxmox.py`, `services/pve_manage.py`; `proxmox.*`, `/app/devices/proxmox`): a
  conditionally shown place in the menu for every managed Proxmox host's guests, storage and tasks
  (`frontend/src/views/proxmox/{index,guest,forms,storage,tasks}.tsx`, `data.ts` and
  `proxmox.css`). Guests are a table on desktop and cards on phones, with live node figures
  refreshed every 10 s while visible, search and state filter when there are more than six, and
  a `PopMenu` on the row (`…` or right-click). One guest page has Overview, Hardware (grouped
  forms saved with the configuration digest), Snapshots, Backups and Tasks; create, copy,
  restore, delete, snapshot, backup and power windows go through `ask(..., true)`. Long detached
  work shows as live `job` events of kind `pve:*` with its detail line, reloads lists when done
  and keeps failures visible with a link to Tasks. The old device-page management section is
  gone: a Proxmox host's Updates tab and device header link to `/app/devices/proxmox?host=<id>`, and a
  guest's "Runs on" line links to its guest page. Container consoles open through
  `terminal.open` with `guest=<vmid>` (`pct enter`) from the guest header.
- **Security and Integrations** (`core/security.py`, `core/container_registry.py`;
  `security.*`, `registry.*`): sign-in security's old routes are core operations
  (`security.view`, `security.start_2fa`, `confirm_2fa`, `cancel_2fa`, `new_recovery_codes`,
  `disable_2fa`, `end_all_sessions`); the setup key/QR and recovery codes are returned once by
  the POST that creates them and never by a read. Registry operations cover connections,
  repositories, tags, repository settings and clean-up, and reads omit tokens; they are surfaced
  by the Registries tab of Apps. AI reuses `ai.settings`, `ai.connect`, `ai.save_settings` and
  `ai.test`. The pages at `/app/settings/security` and `/app/settings/integrations/ai` write
  through those operations and refetch, with in-page confirmation for disruptive actions; the AI
  audit report lives under Activity.
- **Jobs** (`core/jobs.py`): long-running work as keyed `job` records, polled every 2 s:
  an OpsDesk update is read from
  the helper's job status, because the app restarts during it. `StreamHub(keyed=...)` adds
  keyed records without a parameter each.
- **Activity and Alerts** (`core/timeline.py`, `core/alerts_view.py`; `timeline.feed`,
  `timeline.audit_job`, `alerts.view`): `decorate_events` gives every
  history row a `label`, `kind` (actions · alerts · changes), `tone` and the `device` id it is
  about (same device rule as above), on the feed and on the stream's `activity` events, so the
  timeline at `/app/activity` filters by kind, device and time and prepends live rows without
  recomputing anything in the browser. The AI audit is a keyed `job` record (`job` / `job_removed` events, polled only while
  something changes) beside the existing `ai.*` operations. The `alerts` record (event `alerts`)
  holds destinations (secrets only as `has_token` / `has_password`), events, machine defaults,
  retention and the hosts whose rules differ from the defaults or are paused; the
  `/app/settings/alerts` page and the device page's Health tab write through
  `alerts.save`, `machines.save_fleet_rules`, `machines.save_host_rules`, `machines.snooze` and
  `machines.save_retention`, then refetch.
- **Complete device page** (`core/device_detail.py`, `devices.detail`; `frontend/src/device-store.ts`,
  `views/device/{health,updates,proxmox,vpn,shares,activity}.tsx`): `/app/devices/<id>/<tab>`
  shows only the tabs that apply to the device — Overview, Health (plain SVG charts via
  `machines.chart`, active alerts, live processes/services from the watched host's `metrics`
  stream event, disks, and per-device alert rules), Updates (pending packages, dry-run preview
  before install, reboot now/schedule/cancel, policy editor and assignment, keep-own or adopt,
  wave, container stacks, pre-patch snapshots and a link to the Proxmox place, refresh, re-pin
  and remove), VPN access (QR/download routes, one-time invite links, live rates from the stream's
  `rates` event, enable/disable, details/place/rename, tunnel/LAN/expiry/cap, traffic chart via
  `activity.client_history` and remove), Shares (shared/mounted folders, check, detail, remove
  and add via `mounts.{drives,browse,plan,apply}`) and Activity (inline timeline plus link to
  `/app/activity?device=<id>`). Running host reboots, patch/stack updates and mount jobs travel
  as keyed `job` records (`core/jobs.py`), so nothing polls. Private keys stay on the QR and
  `.conf` download routes and never appear in JSON; invite tokens appear once on create.
- Phases: 0 API, build and rules (this section) · 1 shell and Devices with one live state
  (typed `device.*` stream events) · 2 Add · 3 Overview · 4 Network · 5 Activity and Settings ·
  6 switch: `/app` becomes the default, old URLs redirect, old templates and JS are deleted.

## Errors and logging

Two logs, two purposes. The **action log** (`OPSDESK_VPN_LOG`, `actions.log`) records what an
admin did. The **diagnostic log** is stdlib `logging` to stderr, so journald keeps it with the
container log (`docker compose logs opsdesk`). It is set up by `opsdesk/logging_setup.py`, which is
Flask-free and is called by `create_app()`, the `app.py` CLI and the helper's standalone
`main()`.

- Level: `OPSDESK_VPN_LOG_LEVEL` (default `WARNING`). Format:
  `time LEVEL logger [request-id] message`.
- Every web request gets a 16-hex-digit id (`g.request_id`). It is on every log line of that
  request and in the `X-Request-Id` response header, so an error page can be matched to its
  journal lines.
- Error handlers (`security.install`): `HTTPException` gets the friendly page or JSON;
  `HelperError` gets 502 with its (admin-safe) message; anything else is logged with its
  traceback and answered with a generic 500. Under `/api/v1/` every error has the interface's
  shape, `{"ok": false, "error": {"code", "message", "request_id"}, "request_id"}`; older `/api/`
  routes keep `{"error": "Internal server error", "request_id": ...}`. The response never includes
  the exception text. `errors.plain_reason` turns a locked database, a full disk and a timeout
  (also inside a helper error) into a plain message with 503. The public sign-in (`web/gate.py`)
  has its own catch-all that answers plain text with a reference.
- `configure_logging` installs `sys.excepthook` and `threading.excepthook`: a background thread
  that dies is logged with its name and traceback. Threads that do lasting work (the stream
  sampler, the update-all ticker) catch, log and carry on.
- State files are read with `opsdesk/jsonstate.py`: a damaged file is kept beside it as
  `<name>.damaged-<hash>`, logged once, and the defaults are used; writes go through `write_json`
  (same directory, fsync, rename). `admin.json` is the exception: damage there stops sign-in rather
  than falling back to first-run setup.
- `client.report_error` writes an error the interface ran into to the `opsdesk.client` logger:
  one line, fields cut short, control characters removed, codes masked, at most 20 per 10 minutes
  for one browser. It also stores the report in the central log (`logs.db`) with app `web`,
  `windows` or `android`, part `page`, level `error` and the device when known, and marks the
  diagnostic line `no_store` so it is never written there twice as `server`.
- **Central log (`logs.db`, `opsdesk/logs_store.py`, `opsdesk/core/logs.py`)**. One log on the
  server for the server itself (`server`), the website (`web`), the Windows app (`windows`) and
  the Android app (`android`). SQLite next to `history.db`, WAL, owned by the web user and 0600;
  columns `id, at, app, device, version, level, part, text, ref`, index on `at`, and `ref` unique
  per `app+device` so a sender can resend after a lost answer. Kept 30 days and at most 100,000
  lines (whichever is less), pruned in batches. Every write is masked by the one function in
  `core/logs.py`: WireGuard keys, `odk_` tokens, Bearer/Basic values, `password=`/`token=`/`key=`
  values, one-time links and everything after `?` in an address; control characters go, stack
  traces keep `\n`, one entry is at most 2000 characters. A full disk, a locked database or a
  damaged file never breaks a caller or loops a log line about itself.
  - `logs.send` (write, POST `/api/v1/ops/logs.send`): `windows`/`android` apps send up to 200
    lines and 256 KB a call with `ref`, `at`, `level`, `part`, `text`; `at` more than an hour ahead
    becomes now, older than 30 days is dropped but counted as accepted. Result `{accepted,
    repeated}`. 3000 lines per 10 minutes per sender; above that error code `busy` (429). A
    signed-in session (with CSRF) or an app token with scope `exit`/`manage` may send; a `look`
    token is refused (403) and for a token `device` is always the token's own device. The body
    size is limited before it is read and `logs.send` is in `CHANGES_NOTHING` (it changes no
    device state). `logs.list` (read) is signed-in only, never for app tokens: filters `app`,
    `device`, `level` (empty, `warn` = warnings and errors, or `error`), plain-text `q`, `before`
    / `after` id and `limit` (default 100, most 200); newest first with `more`, `apps`, `devices`,
    `kept_days` and `total`.
  - **Server lines**: `logging_setup.py` adds a store handler next to the stderr handler for the
    `opsdesk` logger: WARNING and above plus a few important INFO lines (`started` with version,
    `stopped`, `update found`), through a bounded queue and one daemon thread per process, flushed
    at exit (the `app.py` jobs are short). It does not run in tests or the CLI help, and resets
    its worker and lock after a gunicorn fork without ever blocking a request.
  - **Root helper and jobs**: the root helper daemon never opens `logs.db` (it would become
    root-owned). It and `docker/jobs.sh` append to `/var/log/opsdesk-vpn/system.log`, 1 MB with
    one older `.1` copy, opened without following links because the log folder is group-writable.
    `collect-history` reads new complete lines from it into `logs.db` as app `server` (part
    `helper`/`jobs`, stack trace lines kept), remembering the byte offset and inode and starting
    over at 0 when the file rotates. The demo backend seeds 60 believable lines across all four
    apps from `opsdesk/services/demo_logs.py` using RFC 2606/5737 example names.
- `docker/jobs.sh` logs a job that keeps failing: its first failure, a new exit code, the 3rd and
  10th in a row, every 100th, and when it works again (also appended to `system.log`).
- Degradation stays: pages and the collector still render or skip when a sub-call fails, but the
  fallback now logs a one-line warning (exception type and truncated message) instead of being
  silent.
- Never logged: passwords, tokens, form bodies, helper stdin, client configs (private keys).
- The action log is a plain text file (0600/0640 root in the logs volume), not tamper-evident.
  Helper errors shown to the admin may include a short stderr tail (paths or command output),
  acceptable for a single-admin tool.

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
| `backup-preview id=..` | re-validates a stored upload or automatic backup | the same preview |
| `backup-restore id=.. server=.. version=..` | see "Backup and restore" | `{ok, pre_restore, files, clients, unit, port, peer_count, expected_peers, notes}`; on failure exits 1 saying what failed and how the rollback went |
| `backup-discard id=upload-..` | deletes a staged upload | `{ok}` |

Online rule: a client is **online** if enabled and its latest handshake is < 180 s old
(`ONLINE_SECS`). Times are computed on the server (`ago()`/`rel_time`, and `abs_time()` for
hover titles — one format everywhere), sizes too (`human_bytes()`, IEC). Traffic counters
are cumulative since the interface came up; the client records report `interface_since`
(cached 30 s in the app) and the UI labels the figures accordingly. Removing a client
lives on the client page, not in the list rows beside the enable switch.

## Backup and restore

There is no backup page: everything OpsDesk knows is in its two folders and its state volume (README, "Copies and
moving"). What is left is one file with the VPN, its keys and the sign-in: `GET /api/v1/files/backup` makes it, and
the setup page of a new server restores it (`backups.stage`, `backups.preview`, `backups.restore`).

All file access is in the helper's `backup-*` subcommands; the app only moves bytes (the
upload goes to `backup-stage` on stdin, never as a path) and renders the preview. Archives are
read into memory and written by the helper's own code: nothing is extracted with `tarfile`,
and nothing from an archive reaches a command line. The archive is not encrypted itself: store
downloaded backups somewhere safe.

- **Archive** `opsdesk-vpn-backup-<server>-<YYYYmmdd-HHMMSS>.tar.gz`: `manifest.json` (format
  `opsdesk-vpn-backup` v1, app version, server, created, client count, every file with
  SHA-256, size, mode) and files under fixed areas: `wireguard/` (`/etc/wireguard`),
  `settings/server.conf`, `home-configs/*.conf` (`<install_home>/configs`), `state/`
  (`network.json`, `clients.json`, `admin.json`) and `settings/opsdesk-vpn`
  (legacy `settings/opsdesk-vpn` accepted for old backups). Not included: `secret_key`, `tls/`, the
  action log, `backups/`.
- **Validation** (`read_archive`): gzip tar, at most 32 MiB compressed / 64 MiB unpacked /
  8 MiB per file / 4096 members; regular files and directories only (no symlinks, hard links,
  devices, FIFOs); no absolute paths or `..`; plain file names; only the areas above (state
  and settings only their known names); manifest format/version, exact file list, sizes and
  checksums; `settings/server.conf` and `<iface>.conf` present.
- **Restore** (`backup-restore`, under the helper lock): automatic backup of the current
  state to `backups/pre-restore-*` (rotated to the newest 5), then every file staged in a temp
  file beside its target (owner: root, the home's owner for profile copies, the app user for
  `admin.json`/`clients.json`; mode from the manifest, state/settings fixed), synced and
  renamed into place; files in a restored area that the backup lacks are removed (never
  `admin.json` or the settings file). Then the verified restart (as `restart`) and, if
  `network.json` was restored, the firewall chains are rebuilt. Any failure puts the
  automatic backup's files back the same way, restarts again and reports both.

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
  to `/`. Not recommended; homeserver runs with `password` (the default) since 1.0.0.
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
- Once any passkey exists, downloading a backup or opening a vault needs `confirmed` (in
  `sessions.json`, set by signing in or `security.confirm`) to be under 10 minutes old; vault reads
  renew it. Refusal is 403 `confirm_needed`.
- Recovery: `opsdesk-vpn-passwd --remove-passkeys`.
- **Web interface switch** (`core/web_interface.py`, `web_interface.get`/`set`; a row in the Windows app's Settings): on by
  default. Off (the file `web-interface-off` in the state folder), the `/app` pages answer 403 with a short page; `/api/v1`,
  the live stream, sign-in, invites, alert links, app tokens, `/api/health` and the Online sign-in page stay. One hook in
  `web/blueprints/auth.py` applies it, after CSRF and the login gate. Switching off needs the password (and a 2FA code
  when on). Recovery: `docker exec opsdesk opsdesk-vpn-passwd --web-on`.

## Where state lives

Shared `history.db` schema changes are versioned per component (`history`, `monitoring`,
`services`, `mounts`, `patching`) in `opsdesk/db.py`: `migrate()` records applied versions
in `schema_migrations` and existing databases gain columns/tables in place.

| Path | Owner | Contents |
|---|---|---|
| Compose `.env` / container environment | root | `HOST_IP`, `VPN_PORT`, `WEB_IP`, `OPSDESK_VPN_*`, `TZ` |
| `/var/lib/opsdesk-vpn/admin.json` | opsdesk-vpn 0600 | admin user + Argon2 hash |
| `/var/lib/opsdesk-vpn/secret_key` | opsdesk-vpn 0600 | Flask session signing key |
| `/var/lib/opsdesk-vpn/clients.json` | opsdesk-vpn 0600 | per-client app metadata: tunnel type `full`/`split`, how it was learnt (`added`, `guessed` by the one-off backfill, `set` in the UI), the public key it belongs to, and an optional `expires_at`/`expired_at` |
| `/var/lib/opsdesk-vpn/invites.json` | opsdesk-vpn 0600 | one-time invite links: client, **SHA-256 of the token only**, created/expires, used time/IP/user agent, revoked time, who made it; records pruned 30 days after they end |
| `/var/lib/opsdesk-vpn/tls/{cert,key}.pem` | opsdesk-vpn | self-signed TLS |
| `/var/lib/opsdesk-vpn/network.json` | root (via helper) 0644 | desired Network-tab state (`lan_access`, `lan_subnet`, `client_to_client`), re-applied by `docker/entrypoint.sh` (`net-apply` with no args) |
| `/var/lib/opsdesk-vpn/backups/` | root 0700, files 0600 | staged uploads (`upload-*`, deleted after use or after 1 h) and the last 5 automatic `pre-restore-*` backups (**private keys**) |
| `/var/lib/opsdesk-vpn/history.db` | opsdesk-vpn | SQLite activity history: 1-minute samples (7 d), hourly roll-ups (90 d), daily roll-ups (2 y), events, collector kv state. Created lazily on first collect (1.2 -> 1.4 migration path) |
| `/var/lib/opsdesk-vpn/logs.db` | opsdesk-vpn 0600 | SQLite central log: server, web, Windows and Android lines, kept 30 days and at most 100,000 lines, `ref` unique per app+device; WAL; `schema_migrations` and `kv` (system.log offset/inode). Own masking on every write |
| `/var/lib/opsdesk-vpn/updates.json` (0600) | root | update source settings (token never rendered) and last release check |
| `/var/lib/opsdesk-vpn/insights.json` | root 0600 | dismissed findings `{id: fingerprint}`, when each finding first appeared, and the setup checklist's "done" flag (written atomically) |
| `/var/lib/opsdesk-vpn/alerts.json`, `alerts-state.json` | opsdesk-vpn 0600 | alert destinations (webhook/ntfy/SMTP; secrets never rendered back) and cooldown/last-delivery state |
| `/var/lib/opsdesk-vpn/master.key` | root 0600 | the 32-byte key that encrypts saved credentials (`opsdesk/secretbox.py`, AES-256-GCM, values `enc:v1:…`): in `alerts.json`, `s3-connections.json`, `registry-connections.json`, `updates.json`, `admin.json` (TOTP), `patch-ssh-key`, `ai.conf` and `cloudflare.token`. Created on first use, never in backups; `OPSDESK_VPN_KEY_FILE` moves it (the state volume). Older plain values are sealed by `core/sealing.py`, a step of the minute collector. ssh gets its key through a memory-only copy. A backup carries the TOTP secret opened, so it restores on another server |
| `/etc/opsdesk-vpn/cloudflare.token`, `/etc/opsdesk-vpn/cert.conf` | root 0600 | Cloudflare API token (`CLOUDFLARE_DNS_API_TOKEN=`) and Let's Encrypt `email=`, written by `cert-settings-save` from the Server page (token on stdin only, never rendered back) |
| `/etc/opsdesk-vpn/cloudflare.d/<domain>.token` | root 0600 | the Cloudflare key of each internal domain added on Network, Domains (sealed). The main domain falls back to `cloudflare.token`. Further domains are listed under `extra` in `dns-zone.json`; their certificates are in `tls/zones/` of the state volume, and `gunicorn.conf.py` picks one by the name the browser asks for |
| `/etc/opsdesk-vpn/ai.conf` | root 0600 | AI assistant provider, models, morning summary switch, token budget and the user's API key (written by `ai-settings-save`, key on stdin only, never rendered back) |
| `/var/lib/opsdesk-vpn/ai-reports/` | root 0600 | AI audit reports (`audit-*.json`, newest 50), `progress.json` for the audit page and `state.json` (morning summary time and last day, cached model list) |
| `/etc/opsdesk-vpn/dnsmasq.conf` | root 0644 | dnsmasq's main config for DNS for VPN clients, written by the helper from OpsDesk's state (zone and blocklist in `/var/lib/opsdesk-vpn/dns/`) |
| `/var/log/opsdesk-vpn/actions.log` | root 0640 | append-only text action log (in the logs volume) |
| `/var/log/opsdesk-vpn/system.log` (+ `.1`) | root:opsdesk-vpn 0640 | server diagnostic log written by the root helper daemon and `docker/jobs.sh`, 1 MB with one older copy (no symlink following); `collect-history` reads new lines into `logs.db` |
| `/usr/lib/opsdesk-vpn/` | root | app code + `venv/` |
| WireGuard and the server settings (read and written only by the helper) | root | `/etc/wireguard/wg0.conf`, `/etc/wireguard/configs/*`, `/etc/opsdesk-vpn/server.conf`, `<install_home>/configs/*` |

In-memory only: login failure table and the status snapshot (lost on restart; correct only
because there is one worker).

## Activity history and alerts (1.4)

- **Collector**: `docker/jobs.sh` runs `python app.py collect-history` every 60 s
  takes one shared `snapshot` helper call (plus one `status` for the interface
  up-since/helpers) and stores per-client rx/tx/handshake/online and interface
  up/down into `history.db` via `history.py`. No per-client helper calls.
  Counter drops are resets (delta = current counter), first sight is a
  baseline of zero. Events emitted on transitions: client online/offline,
  added/removed/enabled/disabled, tunnel up/down, and `server_restarted` when
  the interface up-since changes.
- **Retention** (pruned each collect): raw 7 d, hourly 90 d, daily 2 y. Roll-ups
  accumulate deltas at insert time, so pruning raw samples loses nothing.
  Steady-state size is bounded (~1 MiB/client: 7 d of minute samples + 90 d
  hourly + 2 y daily).
- **Views**: the client page gains a stacked rx/tx SVG chart (`ui.traffic_chart`,
  no CDN, `<title>` per bar + a table equivalent in `<details>`) for 24 h/7 d/30 d
  and a 7-day online-period timeline; Overview gains 30-day daily totals (chart +
  table) and top talkers this week; `/activity` lists events newest-first,
  filterable by client and type (tables use `stack-mobile` cards on phones).
- **Alerts** (`alerts.py`, own page/nav item): webhook POST JSON, ntfy
  (server+topic, optional bearer token), SMTP (STARTTLS/TLS/none). Conditions
  are evaluated by the collector each run: tunnel down, tunnel back up
  (instant), chosen client offline > N minutes / back online (instant), low
  disk for the state dir, configured DNS servers not answering (reusing the
  helper `dns-check`). `evaluate()` applies a per-event cooldown and sends one
  "resolved" message when a condition clears. Delivery failures never raise:
  they are recorded as the last-delivery result shown on the Alerts page.
  Settings/state are 0600 JSON in the state directory; the UI shows only
  "saved" for secrets (blank keeps, typing replaces, checkbox clears).
- **Demo backend**: with the fake backend, `history_store()` seeds believable
  history (`History.seed_demo`: 30 d hourly/daily roll-ups, 7 d hourly samples,
  demo events) on first use, so charts/timeline/Activity render immediately.

## Invite links

A client page can make a one-time link (`InviteStore`, `opsdesk/services/invites.py`).
The admin chooses 1 hour, 24 hours (default) or 7 days; one link per client (making a new
one revokes the old, as does disabling or removing the client). The full URL is shown once,
on the next client-page render, via a value in the admin's session; it is never written to
disk. `invites.json` (0600, atomic) stores only `sha256(token)` and the record (client,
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

## Client expiry

A client's metadata (`clients.json`) can hold `expires_at` (epoch) and `expired_at` (set by
the collector when it acted). The client page and the Add client form set it (Never, 1/7/30
days, or a local date and time); `expiry_status()` gives the one wording used by the page,
the list API and the tests ("Temporary · 3 days left", "Expired on …"). Each minute
`collect_history()` reads `clientmeta` only, and for clients that are due and still enabled
calls the helper `off` once, records `expired_at`, an `expire` action log line as user
`opsdesk`, a `client_expired` history event and a one-off "Client expired" alert (on by
default). Disabling rather than removing keeps it reversible; enabling an expired client
requires a new expiry or Never in the same step. Removing a client forgets its expiry.

## Updates (release checks, Docker pulls)

- **Settings/checking (app)**: OpsDesk reads the version label of the newest image on Docker Hub. An owner can enter a feed of their own instead: `updates.json` (0600) then holds the Gitea URL, `owner/repo`, a
  read-only token (never rendered back; blank keeps, typing replaces), pre-release opt-in, the
  last check result and the once-per-version alert marker. Fetching (`_updates_fetch_json`) sends
  the token only to the configured host and strips it on cross-host redirects. Versions compare
  as integer tuples; drafts always excluded, pre-releases unless ticked. Notes come from each
  release body in (installed, latest], falling back to the tagged `CHANGELOG.md`. The collector
  re-checks daily and fires the `update_available` alert once per new version.
- **Installing**: OpsDesk runs in Docker and updates with `docker compose pull && docker compose
  up -d`. The app never installs a package inside the container; Settings → OpsDesk version shows
  the running version, newer releases and that command.
- **Demo backend**: a fake release feed simulates newer versions and release notes.

## AI assistant (phase 1: read-only estate audit)

- **Settings** (`/settings/ai`, `opsdesk/web/blueprints/ai.py`): provider (Anthropic default, OpenCode,
  OpenAI-compatible), the user's own API key, base URL, audit/nightly models, morning summary on/off,
  its time (default 08:00) and token budget. Settings and key live root-only in `/etc/opsdesk-vpn/ai.conf` (0600)
  through helper commands `ai-settings-get`, `ai-settings-save` (key on stdin) and `ai-api-key`; the key is
  never rendered, logged or put on a command line, and the page shows only "saved" and the last 4 characters.
  The morning summary time and last day live in `ai-reports/state.json`.
- **Providers** (`opsdesk/ai/providers.py`): one `chat(model, system, messages, tools)` /
  `list_models()` / `ping(model)` interface. Anthropic uses the official SDK (models listed live,
  undated defaults `claude-opus-5-6` / `claude-sonnet-5-6` / `claude-haiku-5-5`, strict tools,
  adaptive thinking, top-level prompt caching, typed errors mapped to plain messages); OpenCode and
  OpenAI-compatible endpoints use stdlib `urllib` against `{base}/chat/completions` and `/models`.
- **Audit** (`opsdesk/ai/audit.py`, `opsdesk/ai/tools.py`, `opsdesk/services/ai.py`): a background
  job with live progress (the audit page reloads while it runs, and `/ai/audit/status` returns the
  JSON). Read-only tools wrap existing helper/state reads (`vpn_status`, `clients`, `dns_health`,
  `certificate`, `updates`, `machines`, `patching`, `mounts`, `insights`). Every result
  is redacted (`opsdesk/ai/redaction.py`: keys, tokens, passwords, invite links, command lines,
  Endpoint) and capped at ~8 KB before leaving the server; each call is recorded in the action log
  as `ai_tool` with tool name and result size only. Limits: 40 tool calls and a configurable input
  token budget (default 400,000), one audit at a time. Parallel tool results go back in one user
  message; failed tools keep `is_error: true`. The final JSON report is validated (fix links come
  only from a fixed server-side page map), retried once when invalid, and stored with raw text when
  still invalid or refused.
- **Reports** (`/ai/audit`, `/ai/audit/report/<id>`, `.../download`): stored as 0600 JSON under
  `/var/lib/opsdesk-vpn/ai-reports/` (progress.json, state.json and the last 50 reports), rendered
  with severity badges and collapsed evidence, listed newest first, downloadable as Markdown.
- **Morning summary** (`opsdesk/core/morning.py`): once a day at the configured local time (default 08:00,
  or up to 4 hours late, never after the day is over; one per day across container restarts) `collect-history`
  writes the `morning` flag file; `docker/jobs.sh` then runs `app.py morning` in its own loop. Facts are
  gathered in code (events since the last summary grouped and counted with failures first, open alerts,
  needs-attention findings, updates waiting and installed, services down and for how long, exit node
  changes, certificates ending within 14 days, disks that will be full soon), cleaned with `_clean` and
  `encode_result`; the quick model (`nightly_model`) only writes at most 5 short lines and may use the
  read-only lookups at most 6 times. When AI is off, over its limit or fails, the same summary is written
  from the facts in plain code. It is stored as an explanation with id `x-morning-<date>` (the last 30 are
  kept), so `/app/ask/x-morning-<date>` opens it and follow-ups work, and the latest is a panel at the top
  of Activity. It goes to every enabled alert destination with kind `info` (never counted as an alert) and
  logs one `ai_morning` action. The old nightly switch in `ai.conf` now turns the morning summary on.

## Traffic map (removed in 2.17)

The eBPF flow counter ("who talks to what") was removed in 2.17. Old host installs are cleaned up
by `docker/install.sh`'s migration path; `History()` drops the old flow tables from `history.db`.
Backups
made before 2.17 that carry `state/flow-history.db` still restore; that file is skipped.

## Install, packaging and release

- **Docker is the only deployment.** One container (`Dockerfile`, `compose.yaml` for its own
  network, `compose.host.yaml` for the host's network): `docker/entrypoint.sh` restores a Move
  backup if asked, starts WireGuard, settles the interface, puts the firewall rules back, starts
  dnsmasq and gunicorn; `docker/jobs.sh` runs the collector, patching, DNS statistics/list and
  certificate loops; `docker/systemctl` does the few things the helper asks for with `wg-quick`.
  There is no systemd in the image.
- `docker/install.sh` installs, updates, and moves an old host install in, once: it
  saves the old setup, copies the state into the volume, and turns old host units off (or back on
  when the container does not become healthy).
- **Bundled Python**: `packaging/fetch-python.sh` unpacks the CPython pinned in
  `packaging/python.pin` (latest stable, python-build-standalone, SHA-256 verified) into
  `/usr/lib/opsdesk-vpn/python`. The venv, the root helper's shebang and the setup scripts use
  it; the system `python3` is not a dependency.
- **Bundled lego**: `packaging/fetch-lego.sh` fetches the latest upstream lego release (never pinned; the build
  verifies it against the release checksums, CI refreshes it every build) into
  `/usr/lib/opsdesk-vpn/bin/lego`.
- **CI** is on GitHub only; nothing is copied in from another server. `.github/workflows/release.yml` runs for every push to
  `main`: it runs `scripts/ci.sh` (ruff, format, mypy, pytest in parallel, lock check, frontend build, shellcheck), builds the
  image and scans it for secrets (`packaging/scan-image.sh`) and for fixable HIGH/CRITICAL vulnerabilities
  (`packaging/trivy-scan.sh`, exceptions in `.trivyignore`), and builds the Windows and Android apps. It publishes the image to
  `ghcr.io/mrzta/opsdesk:latest` and the apps as releases only when the repository variable `RELEASE_HERE` is `yes` and the
  signing keys are in the environment `release`. `checks.yml` runs for pull requests, and `wireguard.yml` proposes a newer
  WireGuard every week. A failing build stops the release.
- **Version**: one number for the server and the Windows app. `packaging/next-version.py` works it out from the
  commit: `pyproject.toml`'s X.Y.Z, plus one for every commit since it was set. Raising X or Y there publishes both.
  In between, the Windows app is only published (`--desktop`) when something in `desktop/`, `frontend/desktop/` or
  `frontend/src/` changed, so its number is that of the OpsDesk version it last changed in. The image's
  `pyproject.toml` carries the number so the app reports it.

## Patching

Design: `docs/PATCHING.md`. The local host runs the patching ops through the root helper; remote
hosts run the same ops through `opsdesk-remote` (below), so status parsing, policy rendering and
run logic exist once.

- **Helper ops** (`opsdesk/helper.py`, pure parsers with the other `parse_*`):
  `patch-status` (read-only: parsed `apt-get -s dist-upgrade` with per-distro
  security detection, holds, reboot-required flags/packages, running vs
  newest kernel, unattended-upgrades log summary, free space, hand-made file
  detection, container stacks with registry digests), `patch-refresh`
  (`apt-get update` only — status collection never runs it), `patch-dryrun`
  (update + simulation with policy exclusions held for the simulation only;
  returns a digest of the plan), `patch-run` (same plan re-checked against
  the confirmed digest — `dryrun_changed` otherwise — dpkg-lock probe,
  per-host flock, exclusions held for the run, engine-package consent, then
  `unattended-upgrade -v` or apt dist-upgrade noninteractive; captures
  failed-unit/container-health before and after and reports regressions),
  `patch-policy-apply` / `patch-adopt` (write
  `/etc/apt/apt.conf.d/51opsdesk-patching` + `apt-daily{,-upgrade}.timer`
  drop-ins + `/etc/opsdesk-patching/stacks.json` and the
  `opsdesk-stack-update.{service,timer}` units, backing up replaced files to
  `/var/backups/opsdesk-patching/<ts>/`; adopt also removes the hand-made
  `20auto-upgrades`/`52upkeep`/`docker-update.sh` + timer and disables the old
  timer), `stacks-status` / `stacks-update` (digest checks via
  `docker compose` + `buildx imagetools inspect`, cached 6 h; pull then
  `up -d` only on digest change; protected stacks — Nextcloud AIO
  mastercontainer, `.no-auto-update`, policy list — always skipped),
  `patch-reboot` / `patch-schedule-reboot` / `patch-cancel-reboot`
  (`systemctl reboot`, `systemd-run --on-calendar` + `shutdown -r`).
  Mutating ops take the general helper lock; runs additionally take
  `/run/opsdesk-patching.lock`.
- **Remote layer** (`opsdesk/remote_hosts.py`, the shared managed-hosts
  layer): one app-owned keypair (state dir, 0600), a dedicated known_hosts
  file with fingerprint-confirmed keys pinned, WireGuard IPs only, and
  `hello` hash verification before every op. Enrolment is fingerprint-first;
  the key line + `opsdesk-remote` install shown on the add page is run by the
  admin in a terminal (the web app never handles host credentials), and
  Join-the-VPN creates a split-tunnel client in the app for the same reason.
  `bin/opsdesk-remote` is generated from the helper's patching section by
  `packaging/make-remote.py` (drift-checked by `scripts/ci.sh`) and shipped in the image for enrolment to
  copy.
- **Policy** (`patch_validate_policy`): off/security/all, daily window,
  automatic reboot never/window/weekday (weekday writes
  `Automatic-Reboot "false"`; the collector schedules those inside the window
  via the pending-reboot watcher), excluded packages, stacks
  mode/interval/root/protected/per-stack, notify mode/topic/thresholds.
  Rendering puts the window length in `RandomizedDelaySec`.
- **Store** (`opsdesk/patching_store.py`): `patch_hosts`, `patch_policies`,
  `patch_snapshots`, `patch_runs` tables in `history.db`, 90-day retention.
  The local host (`id='local'`) and the default policy are seeded on first use.
- **Service** (`opsdesk/services/patching.py`): collect/collect_all (parallel
  per host; pending-reboot watcher — back within 15 min completes the run,
  otherwise it fails and alerts), dryrun/run, stacks_update (protected
  refused by name), reboot_now/schedule/cancel, apply_policy, adopt,
  enrolment/check/join/remove, and `evaluate_alerts` (per-host conditions
  through the alerts cooldown engine, routed by the policy's notify mode,
  plus opt-in per-run summaries). With the fake backend it serves the four
  demo hosts (§9 of the design) instead of helper/SSH calls.
- **Collector**: `docker/jobs.sh` runs `app.py collect-patching` every 5 min →
  `collect_all()`: watcher every pass, full status when a snapshot is >25 min old or the host's
  boot id changed, then alert evaluation.
- **Pages**: `/app/updates` is a top-level place with four tabs: Overview (`patching.overview`:
  servers and Windows PCs, packages, containers, attention, coming up, lately, 90 days),
  Security (the check-up), Schedule (next 14 days and pauses, then the rules, `patching.policies_fleet`)
  and History (`patching.runs_fleet`). One server is its opened row (`/app/updates?server=<id>`); its
  folded part (`server-tab.tsx`: policy, restarts, stacks, adopt, snapshots, Proxmox link) reads
  `devices.detail` only when unfolded. Everything renders from the DB only.
  Long runs travel as keyed `job` records.
  Every action writes an action-log entry (`patch_*`).
- **Risk and restarts**: dry-run and pending packages get risk badges from the
  pattern list (`patch_package_risks`); restarts come from the dry run.
  See `docs/PATCHING.md`, §3.6.
- **Alerts/attention**: new `patch_*` event types (per-host keys) for failed
  runs, stale security/reboot, host down after reboot, stack failures and
  regressions; the insights `check_patching` roll-up reads the same DB facts.

## Security check-up

`opsdesk/services/security_checks.py` turns one server's facts into findings
`{id, tone: bad|warn|ok|unknown, title, detail, why, how, fix?}`: SSH password/root sign-in,
password-only accounts, firewall, risky services listening on every address (111, 2375, 3306,
5432, 6379, 9200, 11211, 27017, 5900, 445, 2049), the Docker API and privileged or socket-mounted
containers (information only), extra uid 0 and empty-password accounts, automatic security
updates, pending updates/reboot, missing fail2ban/CrowdSec with password sign-in, CrowdSec stopped,
its blocker stopped or stale, and quiet watched logs. OpsDesk's own part checks two-factor and
`security.hardening`. The helper's `security_status()` collects the facts in one new block at the
end of the patching section (so it ships in `opsdesk-remote`), stores them in
`patch-status` → `payload["security"]`, and degrades each part to unknown when a tool is missing.
`opsdesk/core/security_center.py` exposes `security.overview` (one entry per server with findings,
counts per tone, checked time and a CrowdSec summary, plus OpsDesk's own findings),
`security.crowdsec` (live bans/alerts/totals, cached 60 s), `security.lookup`,
`security.fix_check`, and the writes `security.unban`, `security.ban`, `security.fix`,
`security.fix_undo`, `security.ignore` and `security.unignore`; every write is action-logged and
Ask OpsDesk can call the reads only. Bans refuse loopback, private, link-local, CGNAT, the server's
own addresses, the caller's address and the VPN subnet. The two safe fixes are `ssh_keys_only`
(marked `/etc/ssh/sshd_config.d/00-opsdesk.conf`, `sshd -t`, a 3-minute undo timer armed before
`systemctl reload ssh`, then `sshd -T`; the service tests a brand-new SSH connection before keeping
it and otherwise lets the timer revert it) and `rpcbind_off` (only when rpcbind is not needed).
Ignored findings stay listed but do not count or alert. Demo data lives in
`opsdesk/services/demo_security.py` (four servers plus OpsDesk itself). Overview items come only
from bad findings through `services/insights.py` and link to `/app/updates/security/<host_id>`; a new
`crowdsec_stopped` alert says once when CrowdSec stops blocking and again when it recovers. A server
with an older `opsdesk-remote` answers "unknown op" and the app shows the re-install/Re-pin message
instead of an error page. The pages (`frontend/src/views/security/{index,server,crowdsec,data}.tsx`
and `security.css`) show what to fix first across servers and OpsDesk itself, group one server's
checks, preview/apply/undo fixes in a finding window, and only when a server has CrowdSec show its
blocks, alerts and totals, look an address up on every server, and block or unblock one from the +
menu. They reload on visibility and after every action; the Security tab on each managed server's
device page embeds the same server view without its header.

## Outstanding CVEs

`opsdesk/services/cves.py` (with `cves_feeds.py`, `cves_debian.py`, `cves_ubuntu.py`, `cves_msrc.py`,
`cves_http.py`, `cves_match.py`, `cves_jsonstream.py`, `cves_versions.py`, `cves_demo.py`) fetches the free
lists (Debian tracker JSON, Ubuntu CVE OVAL with the USN OVAL as fallback, CISA KEV, EPSS, endoflife.date
and the monthly MSRC CVRF document) daily from `docker/jobs.sh` (`cves-refresh`, under `nice`), and again
at most once an hour when a server check finds packages, a release or a Windows build a stored list was not
filtered for; each list records what it was filtered for and only revalidates when it covers what is wanted
now. Downloaded one list at a time, HTTPS to the allowed hosts only, with size limits, 60 s timeouts,
ETag/If-Modified-Since, retries, XML entities refused and text cleaned. The Ubuntu CVE OVAL is streamed
with `iterparse` (needed, deferred and ignored appear as no fix yet); when it fails the USN list is used and
the page says only CVEs with a fix are known. The helper's patching section adds the installed source
packages (`dpkg-query`, cached daily, max 5000 lines) to `patch-status`; the request carries the digest
OpsDesk holds, so a missing list (new install, restored database, moved host) gets the full list even when
the server's own cache is unchanged. Older `opsdesk-remote` scripts still match only waiting packages and the
page says so. Results are stored under `<state>/cves/` and read by the read-only operation `security.cves`
(filters server, state, attacked; stored results only), sorted attacked first, then fixable, severity and
EPSS. The pages use `frontend/src/views/updates/cves.tsx` (`Outstanding`, `CveCount`), including the bottom
of a server's Security page. One CVE is one row across servers with versions per server; the facts and the
servers table count CVEs an update or restart fixes, the table opens on "You can fix", no-fix CVEs are a
counted filter and attacked ones without a fix always show. No alerts or changes are made from this.

## Mounts

Shares a folder from one managed host to another over the VPN (`docs/MOUNTS.md`). The planning is
pure (`opsdesk/mounts.py`: path and input validation, refuse rules, NFS export and Samba share
lines, the OpsDesk-owned `/etc/fstab` block) and the records live in `history.db`
(`opsdesk/mounts_store.py`). Helper ops `mount-browse`, `mount-facts`, `mount-apply-source`,
`mount-apply-dest`, `mount-check`, `mount-remount` and the remove ops run through the root helper
and `opsdesk-remote` (generated from the same section). The Shares tab on a device page
(`views/device/shares.tsx`, operations `mounts.*`) browses both ends live, previews the exact plan
(packages, export/share lines, firewall rule, fstab block, mount point) and applies, checks or
removes a mount; passwords and rollback data stay inside the helper.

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
- Cloudflare in the demo: `devtools/fake_helper.py` starts a sandbox with the owner key
  (`Home key`) and the read-only key (`Work key`) saved; fake zones and records live in
  `app-state/fake-cloudflare.json`, so every helper process sees the same records, history
  and keys.
- Run it: `devtools/run-fake.sh [--reset]` → http://127.0.0.1:8099/.

## Tests

`sh scripts/ci.sh` runs the local checks: ruff, format, mypy, pytest (2 workers),
the requirements.lock check and shellcheck. CI runs the same script before it builds and releases. `devtools/smoke.py` (real gunicorn on the fake
backend) is a manual check.

- `tests/test_wg_parse.py`: `parse_dump()` on `wg show dump` output (keys dropped, never
  connected, IPv6 endpoints, multiple AllowedIPs, huge counters, malformed lines).
- `tests/test_integration.py`: Flask → real helper → fake system for clients (add full/split,
  validation, disable/enable, typed remove, QR), server (status, restart, counter reset,
  backup confined to the sandbox), action log and demo banner.
- `tests/test_backup_helper.py`: archive contents and manifest, every rejection case (not gzip, damaged,
  absolute path, `..`, symlink, hard link, device, FIFO, unexpected paths, checksum/size/listing
  mismatches, bad or newer manifest, duplicates, size and count limits), preview, restore with
  owners/modes, legacy archives, rollback after a failed restart and after a failed write,
  pre-restore rotation. `tests/test_backup_integration.py`: download → change → upload →
  preview → restore → restore the automatic backup, a rejected upload, a rollback (port the fake
  interface does not listen on) and a pre-1.3 archive, all through the fake backend.
  `tests/test_backup_app.py`: the routes against `FakeHelper`.
- `tests/test_app.py`: Flask test client against a `FakeHelper` (conftest) that returns canned
  JSON; covers auth, CSRF, headers, validation, JSON vs redirect, no-login mode, app shell and health.
- `tests/test_helper.py`: helper functions with patched paths/subprocess (split rewrite, parsing,
  argument validation, lock set).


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
  names, and the Overview says so (`exit_dns_state`, `link_troubles`). Each one loads the blocklist again: dnsmasq processes can't share it, and one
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

## Cloudflare domains and public DNS records

- **Keys**: account keys live sealed (0600) in `/etc/opsdesk-vpn/cloudflare.d/keys/<id>.token`
  with a small `index.json` (id, label, added, checked, status); ids are `k-` plus 8 hex.
  Existing certificate keys stay where they are and are listed read-only as `cert:<domain>`.
  Keys reach the helper only on stdin and never appear in argv, logs, replies, indexes or
  history. Identical keys are tried once.
- **API layer**: `cf_keys`/`_cf_call` in `opsdesk/helper.py` page all lists (zones 50, records
  100, at most 100 pages), report key refusal, not found, rate limiting (with Retry-After),
  Cloudflare's refusal message, unreachable and cut replies as one coded error. `_cf_api`
  refuses a cut reply instead of returning a short list.
- **Records**: `cf-change` sends up to 100 creates, updates and deletes as one all-or-nothing
  batch; update/delete reread the record and refuse with `changed` (and the present record)
  when its compared fields differ. Updates send only differing fields, preserving comments,
  tags and settings. Before every change the helper saves the previous full records in
  `/var/lib/opsdesk-vpn/cloudflare-history.json` (atomic, 0600); a failed save sends nothing,
  a Cloudflare refusal drops the entry and a lost reply keeps it marked `unknown`. The last
  20 changes are listed and one can be undone once with the same `changed` check; undo is
  itself in the history. `cf-export` returns the zone file text.
- **Operations**: `opsdesk/core/cloudflare.py` exposes `cloudflare.keys`, `zones`, `records`,
  `history`, `export` and writes `key_add`, `key_rename`, `key_remove`, `change`, `undo`.
  Zones are cached 5 minutes and records 60 seconds in memory (with `fresh`); each change
  clears that zone's record cache. Key fields are marked secret in the operation schema and
  never logged; Ask OpsDesk has no Cloudflare writes. `devtools/fake_cloudflare.py` replaces
  only `_cf_api` for the fake backend and tests. `dns.zone_update_record` edits an internal
  name in one operation, keeping the old record when the new one is refused.
- **Pages**: `frontend/src/views/network/domains/` (`index.tsx`, `zone.tsx`, `records.tsx`,
  `record-form.tsx`, `names.tsx`, `certificate.tsx`, `keys.tsx`, `data.ts`, `domains.css`).
  `/app/network/domains` joins `cloudflare.zones` and `domains.list` without waiting for the
  slow zones call: internal VPN-only domains show at once, Cloudflare zones fill in with
  their internal domains indented under them, key problems sit one per line above the list,
  search appears over six rows and Refresh sends `fresh=true`; adding is only from the + menu
  (`Domain for your VPN` or `Cloudflare key`). One domain lives at
  `/app/network/domains/<name>/<tab>`, with only the tabs that apply: `records` (a Cloudflare
  zone), `names` and `certificate` (an internal domain). Public records have search, type/mail
  filters, 100-row paging, multi-select proxy/delete in one `cloudflare.change`, row menus and
  right-click, an add/edit window with per-type fields, Now/New differences, a warning box
  for `warn`, only changed fields sent, and a 409 `changed` that keeps the window open with
  the present record as the new `before`; delete names what stops and asks for the name when
  warned. Changes show an Undo line and the `Changes and undo` window reads
  `cloudflare.history`. The header "..." menu downloads the zone file via `cloudflare.export`.
  Internal names edit through `dns.zone_update_record`; the certificate tab keeps renewal,
  key replacement, device names, download and removal. The key window lists account keys
  (rename, replace by adding first, remove without touching Cloudflare) and certificate keys
  read-only. `frontend/src/views/network/domains.tsx` is gone; `dns.tsx` keeps `#dns-internal`
  as a short summary linking to the names tab, and `insights.py` links a domain certificate
  finding to `/app/network/domains/<domain>/certificate`.

## Terminal

`/app/terminal` is a shell on a managed server, one per browser tab. With `guest=<vmid>` on a Proxmox
host it runs `pct enter <vmid>` (through `sudo -n` for a non-root `ssh_user`) in a running LXC container
from the host's last listing, named `<guest> on <host>`; VMs, unknown or stopped guests are refused, and
a "New shell" keeps the guest. `core/terminal.py` starts `ssh -tt` with
OpsDesk's key and pinned host keys on a pseudo-terminal in the web process (`services/terminal.py`); output is
server-sent events, keystrokes are ordinary `terminal.type` operations, so there is no WebSocket and no extra
server. Rules: two-factor sign-in must be on; a session answers only the sign-in that opened it; it ends on sign-out
(checked every 10 s), after 5 minutes without a viewer or an hour without typing; at most 6 at once. Opening and
closing is written to the action log and Activity, what is typed or shown is not. Hosts with `transport=agent` have a
forced-command key and cannot open one. xterm.js is loaded only on that page; `views/terminal/csp.ts` routes its styles
through the CSS object model, so the CSP is unchanged.

## Live host monitoring (Machines)

- **Metrics op**: `opsdesk-remote metrics` (helper `cmd_metrics`, patching section, stdlib only,
  Python 3.9) reads `/proc/stat` (two samples 1 s apart), `/proc/meminfo`, `/proc/loadavg`,
  `os.statvfs` for real mounts (tmpfs/overlay/squashfs/proc/sysfs skipped), the top 8 processes
  by CPU from `/proc/<pid>/stat` + `/proc/<pid>/comm` (names only, never command lines), and
  `systemctl is-active` for auto-detected units (`nginx`, `postgresql`, `php*-fpm`, `docker`,
  `cron`, `ssh`, `wg-quick@*`) plus any extra units passed with `services=`. Output is one JSON
  object under 32 KiB; all lists and strings are capped.
- **Collection**: the existing minute collector (`collect_history` in
  `opsdesk/web/blueprints/activity.py`) calls `MonitoringService.collect_all(timeout=20)`:
  one thread per managed host (the local server is sampled in-process, remote hosts through
  `run_remote`), each with a 20 s timeout. Remote SSH uses the existing pinned-host-key
  transport with OpenSSH connection sharing (`ControlMaster=auto`, `ControlPersist=5m`,
  `ControlPath=<state>/ssh-%C`). Each sample records its fetch time (`fetch_secs`); failure
  keeps the last good payload and records the error and when the host went down.
- **Storage** (`history.db`, tables in `opsdesk/history.py` `MACHINE_SCHEMA`, read/written by
  `opsdesk/monitoring_store.py`): `machine_samples` one row per host per minute (`cpu`, `mem`,
  `disk_root`, `load1`, `load5`, `load15`, indexed on `(host_id, ts)`, kept 48 h);
  `machine_hourly` hourly average and max of each metric, kept 90 days; `machine_latest` one
  row per host with the latest full payload JSON (processes, services, mounts), last good
  time, down-since and fetch time; `machine_rules` per-host and fleet-default (`*`) alert
  rules; `machine_alert_state` active, snoozed and acknowledged conditions with what they said. Pruning runs on every record.
  Views: 1 h uses raw minutes, 24 h uses 5-minute buckets computed from the minute table,
  7 d uses hourly summaries; the fleet average is computed at read time.
- **Pages**: the device page's **Overview** and **Health** tabs (`views/device/overview.tsx`,
  `views/device/health.tsx`) and the Operations readings (`machines.chart` via
  `opsdesk/core/machines.py`) show the header (OS, vCPUs, RAM, state, Live dot, 1 h/24 h/7 d
  range), four tiles with amber/red plus words, a plain SVG chart for the selected metric (host
  line, faint fleet average, dashed threshold), top 8 processes, service chips, active alerts with
  Acknowledge, and per-host alert rules. Fleet defaults and raw/hourly retention live on Settings
  → Alerts; `machines.fleet` and `machines.host` serve the API.
- **Live**: an open device page subscribes to `/api/stream?host=<id>`; the shared sampler takes
  one `metrics` sample every 10 s for each host with a subscriber and stops when nobody watches.
  `frontend/src/device-store.ts` receives the `metrics` SSE event; the page does not poll. Live
  metric fetches run in short-lived daemon workers (one in-flight sample per watched host,
  coalesced), so a slow host never delays WireGuard rates on the shared SSE stream.
- **Alerts**: rules (fleet defaults plus per-host overrides) cover CPU >90% for 3 min, memory
  >90% for 5 min, disk >85% warning / >95% critical, load >2× vCPUs for 5 min, watched service
  failed, and host unreachable for 3 min. Messages name the cause (top process, memory use, disk
  mount/usage/growth, failed unit, unreachable error). Open alerts go once to the configured
  destinations with the buttons in "Buttons on an alert" below. Acknowledged alerts stay quiet
  until they clear and re-fire; snoozed ones until the time is over. Every fired alert opens an
  Activity entry (`machine_alert`), ack adds `machine_ack`, and clearing closes it
  (`machine_alert_resolved`) with the time span and who acknowledged it.
- **Alert pause / overrides**: each host can pause alerts (maintenance window up to 7 days,
  stored in `machine_maintenance`; alerts still track state but send nothing until the pause ends
  or is resumed). Per-host and fleet rules can override notifications: global destinations,
  silent, or a specific ntfy topic. The public acknowledge endpoint is rate limited (30 requests /
  10 minutes per address). `/app/activity?device=<host>` filters the timeline to that host.
- **Retention & storage**: admins set raw-sample retention (1–168 h) and hourly retention
  (1–365 d) in `monitor_settings` on Settings → Alerts, can prune immediately, and see database
  size/row counts and the oldest sample. Pruning uses the configured limits.
- **Live chart & accessibility**: charts are plain SVG with hover titles and a collapsible data
  table where text is needed; visual checks cover 1400/390 px light and dark. Local tests enforce
  inline-style bans and that every CSS text size comes from `--text-*` tokens.

## Direction

The core already exposes typed operations over `/api/v1` and runs beside an unprivileged web
process and a root helper daemon. Still planned: isolating the core as an installed service that
owns state and auth, a state database with migrations, the worker/job split, helper decomposition,
a CLI and the Windows app. See [ARCHITECTURE-TARGET.md](ARCHITECTURE-TARGET.md).

## Sites online (Caddy)

"Online" (Network) puts chosen apps on the internet. Off by default; the switch and the sites are the user's.

- **Path**: visitor -> Caddy in this container (TCP 45000, HTTPS, HTTP/1.1 and 2; UDP 45000 may be WireGuard's) -> the app's
  address over the VPN or LAN. A managed server's address is worked out by `opsdesk/core/online.py`, never taken from the page;
  `host_id` "other" takes a private address.
- **State**: `online.json` (web process: sites, the switch, ids of the DNS records it made) and `/etc/opsdesk-vpn/online/`
  (root: `sites.json`, what was last applied, and certificates of domains that are not internal ones).
- **Helper**: `online-apply` checks everything again (`opsdesk/helper_online.py`), writes the Caddyfile and certificates to
  `/run/opsdesk-online`, validates and reloads; a failure puts the previous sites back. `online-cert` and `online-renew` use lego
  with the Cloudflare key that can edit the domain. `online-start` restores it when the container starts.
- **Caddy** is run by `docker/online.sh` as `opsdesk-online`: no root, no capability, an empty environment. The image builds
  it from source with the newest Go (`packaging/build-caddy.sh`), since the official download can carry known holes. It can read its own
  configuration and certificates and open the gate's socket, nothing else.
- **Gate** (`opsdesk/web/gate.py`): the sign-in in front of private sites. A separate Flask app on `/run/opsdesk-gate/gate.sock`
  with three addresses; requests on that socket can never reach the main app. Needs the password and a two-factor code. Its cookie is
  bound to one site, is not a session of OpsDesk, is removed before the app sees the request, and ends with "Sign out" of that browser.
- **DNS**: a public CNAME (or A) to the VPN's public name, only while public access is on, never over a record OpsDesk did not make.
  VPN devices get the name from OpsDesk's own DNS and go straight there.
- **Log**: `/var/log/opsdesk-vpn/online/access.log`, 8 MB, without paths, headers or cookies: only for the counts on the page.

## Overview carousel

Four slides on the Overview (`frontend/src/views/dash/carousel.tsx`). It never moves by itself.

- **Your servers** and **Your network** come from the live stores.
- **Your daily news** (`daily.latest`, `opsdesk/core/daily.py`): saved once a day in `daily-news.json` when the morning summary is
  written. The figures are counted by OpsDesk: traffic from the hourly roll-ups, addresses from `client_addresses` (public addresses only,
  noted by the minute collector, kept 31 days), bans from CrowdSec's own alerts of the last 48 hours on every server that has it
  (`ban_days` in `sec-crowdsec`), packages from update runs. The lines are the morning summary's, so there is one request to the model;
  it gets the figures in words and no address. Without AI the lines are plain. With the summary switched off it is still written, and sent to nobody.
  `daily.refresh` records a manual request and leaves `morning` for `docker/jobs.sh`; `daily.run_due` writes a last-24-hours copy in the
  background, ignores automatic retry delay for that request, and never sends a morning summary or changes its schedule.
- **World news** (`news.world`, `opsdesk/world_news.py`): the BBC's world feed, read by the server at most every 30 minutes while
  someone has the page open. The browser contacts nobody but OpsDesk until a headline is opened.
- **Countries** (`opsdesk/geo.py`): looked up in a file that is built into the image (`packaging/make-countries.py`, public-domain data). No
  address is sent anywhere. It says where an address is registered, which is not always where the person is.

## Backups

`services/backup_plans.py` and `core/backup_plans.py` (`backup_plans.*`) manage encrypted backups of
Docker stacks, folders on managed Linux servers, and OpsDesk itself, each kept on another physical
disk. Windows PCs (`transport == "app"`) are never offered.

- **Tables**: `backup_places`, `backup_plans`, `backup_runs` and `backup_meta` in `history.db`.
  `backup_plans.view` reads only from the database, so it stays fast; free space and used bytes are
  saved after each run, and unprotected stacks come from the stored server inventory.
- **Recovery key**: 24 random bytes encoded in 8 groups of 5 unambiguous characters (no `0`/`O`/`1`/`I`/`l`),
  made at the first `place_add` and sealed with `secretbox` under purpose `backup_plans.key`. Showing
  it (`backup_plans.key`) or downloading an OpsDesk copy (`GET /api/v1/files/backup-plans/<plan id>/<copy>`)
  requires recent confirmation (`core.passkeys.require_confirmed`). It is never logged, stored in run
  requests, placed in alerts or sent to AI helpers.
- **How work runs**: the web process never runs a backup, check or restore. It inserts a `waiting` row
  in `backup_runs` and touches `$STATE/backup-now`. `docker/jobs.sh` runs `app.py backups` every 300 s
  for due schedules and within 5 s when `$STATE/backup-now` exists. A lock file (`backups.lock`) keeps
  jobs from overlapping; up to two runs proceed at once, at most one per place, with a 12-hour limit.
  Runs still marked `running` when a new job starts become `stopped` with "OpsDesk restarted while it
  ran" and are retried once.
- **Suggested folders** (`backup_plans.suggest`, `op_suggest` in `backup_agent.py`): what the wizard ticks. It looks at the usual
  spots that exist, the mounts of every container and the mounted disks, and weighs them for up to 45 s; it reads names and sizes,
  never contents. Folders listed on their own (`leave`), the places on that server, Docker's storage and caches go into the plan's
  `exclude`. A database file of a running app unticks its folder: that app belongs in a stack backup, which stops it.
- **Relay**: `backup_runner.BackupRunner` opens SSH to source and place and joins their streams so no
  machine holds a key to another and the place runs append-only. Demo mode (`backend == "fake"`) swaps
  in `services/demo_backups.DemoBackupRunner` with seeded places, plans, history and live progress.
- **Stopping a stack**: while a stack is stopped to copy changes or restore in place, host monitoring
  maintenance is set (which also quiets `HealingService`) and is always undone in a `finally` block.
  OpsDesk's own stack can never be stopped for a backup.
- **Alerts**: `backup_failed`, `backup_late` and `backup_check` are all on by default, said once, and
  open `/app/backups/<plan id>`. `backup_failed` fires after the one retry; `backup_late` fires when
  no good copy exists for twice the interval plus 6 hours.
