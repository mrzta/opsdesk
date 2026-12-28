# OpsDesk VPN

Your own **WireGuard VPN server**, run entirely from the browser. One container, no command line
after the first start.

- **Add a device in seconds:** scan a QR code, download a profile, or send an invite link.
- **See what is going on:** who is online, how much they use, and what changed.
- **Block ads** on every connected device, and give your machines names instead of addresses.
- **Reach your home or office network** from anywhere, or send all traffic through the VPN.
- **Look after your servers:** updates, disk space and health of your other Linux machines.
- **Get alerts** by email, ntfy or webhook.

## Quick start

You need a 64-bit PC or server (amd64) with Linux, Docker and Compose. Save this as `compose.yaml`:

```yaml
name: opsdesk

services:
  opsdesk:
    image: ghcr.io/mrzta/opsdesk:latest
    container_name: opsdesk
    hostname: opsdesk
    restart: unless-stopped
    cap_add: [NET_ADMIN]
    sysctls:
      net.ipv4.ip_forward: 1
    ports:
      - "${VPN_PORT:-51820}:${VPN_PORT:-51820}/udp"
      - "${WEB_IP:-${HOST_IP:?set it in .env}}:8090:8090"
    environment:
      OPSDESK_HOST_IP: ${HOST_IP}/${HOST_NET_PREFIX:-24}
      OPSDESK_WEB_IP: ${WEB_IP:-}
      OPSDESK_PUBLISHED_PORT: ${VPN_PORT:-51820}
      OPSDESK_VPN_PORT: ${OPSDESK_VPN_PORT:-8090}
      OPSDESK_VPN_AUTH: ${OPSDESK_VPN_AUTH:-password}
      OPSDESK_VPN_SERVER_NAME: ${OPSDESK_VPN_SERVER_NAME:-}
      OPSDESK_VPN_CANONICAL_URL: ${OPSDESK_VPN_CANONICAL_URL:-}
      OPSDESK_VPN_LOG_LEVEL: ${OPSDESK_VPN_LOG_LEVEL:-WARNING}
      TZ: ${TZ:-Etc/UTC}
    volumes:
      - state:/var/lib/opsdesk-vpn
      - logs:/var/log/opsdesk-vpn
      - /etc/opsdesk-vpn:/etc/opsdesk-vpn
      - /etc/wireguard:/etc/wireguard

volumes:
  state:
    name: opsdesk-state
  logs:
    name: opsdesk-logs
```

Next to it, make a file called `.env` with this server's own address on your network:

```bash
HOST_IP=192.168.1.10
```

Start it, and show the setup link:

```bash
docker compose up -d
docker compose logs opsdesk
```

1. Open the link and create your admin account. The link works once.
2. Check the public address and press **Create the VPN**.
3. Behind a router? Forward UDP port **51820** to this server.
4. Add your first device.

Your browser warns about the certificate on the first visit, because the server made it itself. If your
domain is on Cloudflare, you can get a trusted one in Settings.

**On a rented server with a public address** the page is on the internet at port 8090, behind HTTPS and your
account; turn on two-factor sign-in in Settings. Let TCP port 8090 and UDP port 51820 in at your provider. To close the
page later, put `WEB_IP=127.0.0.1` in `.env`: it then opens through the VPN only.

## Update

```bash
docker compose pull && docker compose up -d
```

Devices reconnect by themselves within half a minute. `latest` is the only tag.

## Settings

In `.env`. Run `docker compose up -d` after a change.

| Variable | Default | Meaning |
|---|---|---|
| `HOST_IP` | (needed) | This server's address on your network. |
| `HOST_NET_PREFIX` | `24` | The size of that network, if it is not a /24. |
| `VPN_PORT` | `51820` | WireGuard's UDP port. Keep it the same as in the web interface (Network, *VPN server*). |
| `WEB_IP` | `HOST_IP` | The one address the web interface (port 8090) opens on, besides the VPN's. |
| `OPSDESK_VPN_PORT` | `8090` | HTTPS port of the web interface. |
| `OPSDESK_VPN_FILES` | `<state>/files` | The folder the **Files → Local** branch browses (everything stays inside it). Mount a host folder there to expose it. |
| `OPSDESK_VPN_AUTH` | `password` | `password` or `none` (not recommended). |
| `OPSDESK_VPN_SERVER_NAME` | host name | Name shown in the title. |
| `OPSDESK_VPN_CANONICAL_URL` | worked out | This server's own address, such as `https://opsdesk.example.org:8090`. Passkeys belong to it, so choose a name that stays. |
| `OPSDESK_TRUSTED_PROXY` | (none) | The address or network of your own reverse proxy. OpsDesk then sees each visitor's real address. |
| `OPSDESK_VPN_LOG_LEVEL` | `WARNING` | `DEBUG`, `INFO`, `WARNING` or `ERROR`. |
| `OPSDESK_VPN_RESTORE_SHA256` | none | SHA-256 the backup from `OPSDESK_VPN_RESTORE_URL` must match. Needed for an `http://` link. |
| `TZ` | `Etc/UTC` | Your time zone, for example `Europe/London`. |

## Your data

| Where | What |
|---|---|
| `/etc/wireguard` | keys and device profiles |
| `/etc/opsdesk-vpn` | VPN server settings |
| volume `opsdesk-state` | admin account, history, apps and every other setting |

That is all there is: back these up with the rest of the server, together with `master.key` next to `.env` when
there is one. To move, put them on the new machine before the first start.

## Good to know

- **Hardened by default:** the image is built on Chainguard's Wolfi, with no package manager. The web
  interface runs as an unprivileged user with no capabilities and asks a small root helper for each
  privileged step. The container drops every capability but the few WireGuard, the firewall and DNS need,
  cannot gain more (`no-new-privileges`), has a read-only filesystem and a process limit, and is not
  privileged. Settings, Security shows the current state.
- **Key for saved credentials:** a new install keeps it as a Docker secret (`master.key` next to `.env`, set
  by the installer through `compose.secrets.yaml`) instead of the data volume, so volume copies do not
  carry it. Keep that file; a backup still restores everything on another server.
- **Moving in with a link:** set `OPSDESK_VPN_RESTORE_SHA256` too, if you know the backup's SHA-256, and
  the download is refused when it differs. An `http://` link always needs it.
- **Keep the web interface private.** Docker's ports usually pass by firewalls such as `ufw`, so never
  publish port 8090 on all addresses. Only the VPN's UDP port should be reachable from the internet.
- **Reaching this server over the VPN:** turn on LAN access (Network, *LAN access*) and use its normal
  address. The VPN address belongs to OpsDesk.

### Your networks: LAN and VPN

Two different private ranges are involved, and they must not overlap:

- **Your LAN** (for example `192.168.1.0/24`): the network this server is on. Setup lists every private
  network it finds on the server, and **Network, LAN access** shows which one is detected.
- **The VPN network** (for example `10.8.0.0/24`): WireGuard's own addresses for your devices. Setup picks
  a free range for you and warns if one you type overlaps a network on the server. It can't change later.

"Let VPN devices reach my LAN" connects the two; "Let VPN devices reach each other" (off by default)
lets devices talk to one another.

### Mounting a folder from one server onto another

Mounts are made on the real servers, not in the container. Add both servers as managed servers
(Add device, "Server by hand"; for the one OpsDesk's container runs on, use its normal address), then
use the server's **Shares**. To show `/mnt/data` of `storage` as `/mnt/data` on `web`, create an
empty `/mnt/data` on `web`, then choose source `storage:/mnt/data` and destination
`/mnt/data`.

### Using the host's network instead

Choose this if the server itself should answer on the VPN address, for example for SSH, or if devices must
stay connected during updates. OpsDesk then manages WireGuard and firewall rules in the host's network
(still not privileged), and port 53 on the VPN address must be free (Pi-hole, AdGuard Home). The host must
have `net.ipv4.ip_forward=1`, because the container cannot set it there. Use this as your `compose.yaml`:

```yaml
name: opsdesk

services:
  opsdesk:
    image: ${OPSDESK_IMAGE:-ghcr.io/mrzta/opsdesk:latest}
    container_name: opsdesk
    restart: unless-stopped
    stop_grace_period: 30s

    # WireGuard, its firewall rules and DNS work in the host's network, so devices also reach the
    # host and its LAN: open the web interface only over LAN or VPN. Not privileged, only the rights
    # below. IPv4 forwarding is a host setting (docker/install.sh turns it on): /proc/sys is read-only here.
    network_mode: host
    cap_drop: [ALL]
    cap_add:
      - NET_ADMIN # WireGuard and the firewall rules, in the host's network
      - NET_RAW # dnsmasq
      - NET_BIND_SERVICE # DNS on port 53
      - CHOWN # files handed to the web user
      - DAC_OVERRIDE # root reading the web user's files
      - FOWNER
      - SETUID # dnsmasq and the web process drop their rights
      - SETGID
      - SETPCAP
      - KILL # stopping dnsmasq, which runs as another user
    security_opt:
      - no-new-privileges:true
    pids_limit: 512
    # Nothing in the image changes at run time: the root filesystem is read-only; state lives in the volumes.
    read_only: true
    tmpfs:
      - /run:size=16m
      - /tmp:size=64m

    environment:
      # Empty: this machine's LAN address and the VPN's own address.
      OPSDESK_VPN_BIND: ${OPSDESK_VPN_BIND:-}
      OPSDESK_VPN_PORT: ${OPSDESK_VPN_PORT:-8090}
      OPSDESK_VPN_AUTH: ${OPSDESK_VPN_AUTH:-password}
      OPSDESK_VPN_SERVER_NAME: ${OPSDESK_VPN_SERVER_NAME:-}
      OPSDESK_VPN_CANONICAL_URL: ${OPSDESK_VPN_CANONICAL_URL:-}
      OPSDESK_VPN_LOG_LEVEL: ${OPSDESK_VPN_LOG_LEVEL:-WARNING}
      OPSDESK_VPN_RESTORE_URL: ${OPSDESK_VPN_RESTORE_URL:-}
      OPSDESK_VPN_RESTORE_SHA256: ${OPSDESK_VPN_RESTORE_SHA256:-}
      TZ: ${TZ:-Etc/UTC}

    volumes:
      - state:/var/lib/opsdesk-vpn # admin account, history, backups
      - logs:/var/log/opsdesk-vpn
      - /etc/opsdesk-vpn:/etc/opsdesk-vpn # the VPN server's settings
      - /etc/wireguard:/etc/wireguard # keys, devices and their profiles

    logging:
      driver: json-file
      options: { max-size: 10m, max-file: "3" }

volumes:
  state:
    name: ${OPSDESK_STATE_VOLUME:-opsdesk-state}
  logs:
    name: ${OPSDESK_LOGS_VOLUME:-opsdesk-logs}
```

It needs no `HOST_IP`. To change an existing setup from this to its own network, run
`docker compose down` and `sudo ip link delete wg0` first.

## Licence

Copyright © 2026 Zeshan Tariq, OpsDesk. You may use OpsDesk VPN free of charge, for yourself or your organisation. You may not rename it,
present it as your own, or change it and pass it on or sell it without written permission. The full text is in the image at
`/usr/lib/opsdesk-vpn/LICENSE`. Parts made by others keep their own licences.
