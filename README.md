# OpsDesk VPN

**Your own WireGuard VPN.** It runs as one Docker container on a server you own, with one simple page, a Windows app and an
Android app.

- **Devices:** add one with a QR code, a file or a one-time link. See who is connected and how much they use. Switch one off, or let it end by itself.
- **Straight to the exit node:** with Private Internet Access, the Windows and Android apps connect there themselves, so your server never
  carries or sees their internet traffic.
- **Exit nodes:** choose for each device where its internet goes out: your server, Private Internet Access with your own account,
  or the WireGuard file of another provider or server.
- **DNS:** ad blocking on every device, and DNS that leaves through the same exit as the rest.
- **Windows app:** the VPN built in, DNS leak protection and an optional kill switch. Updates itself.
- **Android app:** opens like a VPN app, with a widget, a Quick Settings tile and Android Auto outside the VPN. Updates itself.
- **Yours:** no account with anyone, no cloud, no usage tracking.

[![Try it in your browser](https://github.com/codespaces/badge.svg)](https://codespaces.new/mrzta/opsdesk?quickstart=1)

**Try it:** the button starts the page with example devices in GitHub Codespaces. No VPN, nothing to install; it uses your
own free Codespaces hours.

**Get it:** [install the server](#install), then the app for
[Windows](https://opsdesk.tools/download/windows) or [Android](https://github.com/mrzta/opsdesk/releases). iPhone, iPad, Mac and Linux
connect with the free WireGuard app. More on [opsdesk.tools](https://opsdesk.tools/vpn.html), and [what changed](CHANGELOG.md).

OpsDesk VPN is free to use for yourself or your organisation. The source is
open to read, but not to copy: see [LICENSE](LICENSE). WireGuard is a registered trademark of Jason A. Donenfeld.

## In detail

- Each device: connected or not, its last contact, address, traffic and speed, updated live.
- *Full tunnel* (all internet) or *split tunnel* (only the VPN) for each device.
- When an exit node stops answering, the devices that use it have no internet until it is back, or use this server meanwhile if you
  chose that. OpsDesk connects a lost provider again by itself.
- DNS for the devices is built in (dnsmasq, on the VPN address only), with block lists that are renewed daily.
- Sign in with one admin account; optional two-factor codes, recovery codes, passkeys and a list of signed-in browsers.
- The certificate is made by the server itself, or comes from Let's Encrypt through Cloudflare.
- Everything the page does, and more (internal names, domains, certificates), is in the API: [docs/CORE.md](docs/CORE.md).

The bundled Python (3.15, pinned in `packaging/python.pin`) and the ACME client (lego, always the latest release at build time) are built into the image, so the host needs only Docker and Compose.

## Install

Docker and Compose on a 64-bit Linux server (amd64) are all you need. Follow
[docker/README.md](docker/README.md), or let one command install it in `/opt/opsdesk`, update it
and move an existing host install in:

```sh
curl -fsSL https://raw.githubusercontent.com/mrzta/opsdesk/main/docker/install.sh | sudo sh
```

A new server gets its own network and published ports (`compose.yaml`, needs `HOST_IP` in
`.env`). A server that is moved in stays in the host's network (`compose.host.yaml`) so SSH and
other services on its VPN address keep answering. The installer saves the current setup in
`/var/backups/opsdesk-before-docker-<time>.tar.gz` first, copies state into the volume, and turns
old host units off; nothing is deleted.

It ends with **one link**. Install [OpsDesk VPN for Windows](https://github.com/mrzta/opsdesk/releases/latest), open it and
paste the link: the app knows the server's certificate from it, and you create your account. The link also opens in a
browser. Whoever has it can create the account, so keep it to yourself until you did.

**On a rented server with a public address** the VPN is made too, and the app then offers to turn it on. Let TCP port 8090
and UDP port 51820 in, in the firewall on your provider's website.

**On a server in your own network:**

1. **Create the admin account.** The link works once.
2. **Create the VPN** on a new server: check the public address and press *Create the VPN*.
   Moving from another server? Restore its backup on the same page.
3. If the server is behind a router, forward the UDP port to it.

The TLS certificate is self-signed (ECDSA P-256, 20 years). The Windows app remembers it the first time and only speaks up
if it changes; browsers warn. For a trusted one, use Settings if your domain is on Cloudflare, or put your own reverse
proxy in front:

```
opsdesk.example.org {
	reverse_proxy https://192.168.1.10:8090 {
		transport http {
			tls_insecure_skip_verify
		}
	}
}
```

That is Caddy. With nginx, also pass `Host`, `X-Forwarded-For` (`$proxy_add_x_forwarded_for`) and the `Upgrade` and
`Connection` headers, and set `proxy_buffering off`. Put the proxy's address in `.env` as `OPSDESK_TRUSTED_PROXY`, so that
one visitor's wrong passwords do not count for everybody.

The image is `ghcr.io/mrzta/opsdesk:latest`. The same image is on Docker Hub: set
`OPSDESK_IMAGE=ztariq129/opsdesk:latest` in `.env` to use that one.

## Update

```sh
docker compose pull && docker compose up -d
```

Devices reconnect by themselves shortly after. `latest` is the only tag. The container cannot
replace itself from inside; the app only checks releases and tells you when a newer version is
out.

## Configuration

In `.env` next to `compose.yaml` (see `docker/env.example`); run `docker compose up -d` after a
change.

| Variable | Default | Meaning |
|---|---|---|
| `HOST_IP` | (needed with compose.yaml) | This server's address on your network. |
| `HOST_NET_PREFIX` | `24` | Size of that network, if it is not a /24. |
| `VPN_PORT` | `51820` | WireGuard's UDP port. Keep it the same as the port in the page's Settings. |
| `WEB_IP` | `HOST_IP` | The one address the web interface (port 8090) opens on besides the VPN's. |
| `OPSDESK_VPN_PORT` | `8090` | HTTPS port of the web interface. |
| `OPSDESK_VPN_AUTH` | `password` | `password`: sign in with the admin account. `none`: no login (not recommended). |
| `OPSDESK_VPN_SERVER_NAME` | hostname | Name shown in the title. |
| `OPSDESK_VPN_CANONICAL_URL` | worked out | This server's own address, such as `https://opsdesk.example.org:8090`. Passkeys belong to it, so choose a name that stays. |
| `OPSDESK_TRUSTED_PROXY` | (none) | The address or network of your own reverse proxy. OpsDesk then sees each visitor's real address. |
| `OPSDESK_VPN_LOG_LEVEL` | `WARNING` | `DEBUG`, `INFO`, `WARNING` or `ERROR`. |
| `OPSDESK_VPN_BIND` | LAN + VPN address | compose.host.yaml only: addresses the web interface listens on (`0.0.0.0` / `::` are refused). |
| `TZ` | `Etc/UTC` | Time zone for schedules and displayed times. |
| `OPSDESK_VPN_SPLIT_ALLOWED` / `_ENDPOINT` / `_KEEPALIVE` | VPN network / LAN IP:port / `25` | Optional split-tunnel profile overrides. |

On a server with a public address the web interface is on the internet, behind HTTPS and your account: use a long password
and two-factor sign-in. `WEB_IP=127.0.0.1` closes it, and it then opens through the VPN only. For a new server you can
choose that from the start: `curl ... | sudo OPSDESK_PRIVATE=1 sh`.

**No web interface at all:** turn it off in Settings, Web interface. Browsers then get no page and no sign-in form; the
Windows and Android apps (4.1 or newer) do everything over the same port. One-time links for new devices still open. To
turn it on again, use Settings in an app, or run `docker exec opsdesk opsdesk-vpn-passwd --web-on` on the server.

## How it works

| Part | Where | Runs as |
|---|---|---|
| Flask app, gunicorn (1 worker, 32 threads, TLS) | `/usr/lib/opsdesk-vpn/app.py`, `gunicorn.conf.py`, `templates/`, `static/` | root in the container |
| Python virtualenv (from `requirements.lock`) | `/usr/lib/opsdesk-vpn/venv` | |
| Root helper (fixed subcommands, no shell, flock on writes) | `/usr/lib/opsdesk-vpn/opsdesk/helper.py` | called in-process |
| Container setup | `docker/entrypoint.sh`, `docker/jobs.sh`, `docker/systemctl` | |
| Settings | `.env` next to `compose.yaml` | |
| Admin account, session key, TLS cert, history, backups | volume `opsdesk-state` (`/var/lib/opsdesk-vpn`) | |
| Action log | volume `opsdesk-logs` (`/var/log/opsdesk-vpn/actions.log`) | |
| WireGuard server and clients | bind mount `/etc/wireguard` | |
| VPN server settings and the Cloudflare key | bind mount `/etc/opsdesk-vpn` | |

There is no systemd in the container: `docker/entrypoint.sh` starts WireGuard, settles the
interface, reapplies firewall rules and DNS, prints the one-time setup link and starts gunicorn;
`docker/jobs.sh` runs the minute collector, the exit node check, DNS list updates and certificate renewal; `docker/systemctl` maps the helper's `systemctl` calls onto `wg-quick`.

Helper subcommands:

| Subcommand | What it does |
|---|---|
| `info` / `list` / `dump` / `snapshot` | profile settings, clients, WireGuard peer dump, combined snapshot |
| `server-settings` / `server-init` / `server-save` | create the VPN (once), read or change server settings live and in every profile |
| `add NAME full\|split` / `on` / `off` / `remove` | create or change a client, applied live with `wg syncconf` |
| `conf NAME` | prints `configs/NAME.conf` (for the QR code and download) |
| `status` / `restart` | interface health via the `systemctl` shim and `wg show`; restart is verified |
| `backup-*` | create, stage, preview, verify, restore, download and discard backups |
| `net-*`, `link-*`, `exit-*`, `dns-*`, `zone-*`, `cert-*` | network rules, exit nodes, DNS, internal names and certificates |

Client names match `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$`, must not be all digits and must not be
`server`. They are checked in the app and again in the helper.

Security: one admin account (argon2); session cookie `Secure`, `HttpOnly`, `SameSite=Lax`,
12 h lifetime; CSRF on every POST; login rate limiting (5 failures / 5 min / IP, backoff); strict
Content-Security-Policy, HSTS on name origins, COOP/CORP, no-referrer and Permissions-Policy
headers; credentials sealed with AES-256-GCM (`/var/lib/opsdesk-vpn/master.key`, not in backups);
private keys leave the server only inside a client's own QR/config or a backup. No secrets are
stored in this repository.

## Copies and moving

Everything is in two folders and one volume: `/etc/wireguard`, `/etc/opsdesk-vpn` and the volume
`opsdesk-state`, plus `master.key` next to `.env` when there is one. Include them in the backup you already
make of the server. They hold every private key: keep the copy somewhere safe.

Moving servers? Put those on the new machine before the first start. Or take one file with the VPN, its
keys and your sign-in: open `/api/v1/files/backup` while signed in, start OpsDesk on the new machine, and
choose **Restore from a backup** on its setup page. That file has no history.

## Admin password reset

```sh
docker exec opsdesk opsdesk-vpn-passwd                    # user "admin"
docker exec opsdesk opsdesk-vpn-passwd alice              # or another username
docker exec opsdesk opsdesk-vpn-passwd --disable-2fa      # locked out by two-factor sign-in
docker exec opsdesk opsdesk-vpn-passwd --remove-passkeys  # lost a device that had a passkey
docker exec opsdesk opsdesk-vpn-passwd --web-on           # web interface was switched off
```

Changing the password logs out every existing session.

## Logs

```sh
docker compose logs -f opsdesk
docker exec opsdesk tail -f /var/log/opsdesk-vpn/actions.log
```

## Uninstall

```sh
docker compose down
```

That stops and removes the container and leaves the volumes and bind mounts. Add `-v` to also
delete the `opsdesk-state` and `opsdesk-logs` volumes. `/etc/wireguard` and `/etc/opsdesk-vpn`
are never deleted by Compose.

## Development

The toolchain is [uv](https://docs.astral.sh/uv/). `uv.lock` pins everything; `requirements.lock`
is exported from it for the Docker build.

```sh
uv sync                      # create .venv with runtime + dev dependencies
sh scripts/ci.sh             # local checks: lint, format, types, tests, lock, frontend build, shellcheck
devtools/run-fake.sh         # the app on a simulated VPN server: http://127.0.0.1:8099/

# after changing dependencies in pyproject.toml, or to take the newest releases:
uv lock --upgrade
uv export --no-dev --no-emit-project --no-header --format requirements-txt -o requirements.lock
```

The fake backend (`OPSDESK_VPN_BACKEND=fake`, see `devtools/fakesys.py` and
`docs/ARCHITECTURE.md`) runs the real root helper against a sandbox laid out like a VPN server,
with seeded peers. It never runs sudo or touches WireGuard, refuses to start on a real VPN
server, is not shipped in the image, and every page shows a "Demo data" banner.

Every version is built and published by GitHub Actions after `scripts/ci.sh` passes: the image to GitHub's registry
(`ghcr.io/mrzta/opsdesk:latest`), the Windows and Android apps to the release page.

Source and help: https://github.com/mrzta/opsdesk
