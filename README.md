# OpsDesk VPN

**Your own VPN, on a server you rent or own.** One command sets it up; a Windows app and an Android app connect with one
button. With a Private Internet Access account your devices go straight to an exit node in another country, and your own
server never carries that traffic.

**You need:** a Linux server with an Intel or AMD processor (the smallest rented one will do) and about 15 minutes. OpsDesk is
free: no account with us, no cloud, and nothing is sent to us.

## Set it up

**1. On the server,** run this. It asks to install Docker when that is missing, and ends with **one link**.

```sh
curl -fsSL https://raw.githubusercontent.com/mrzta/opsdesk/main/docker/install.sh | sudo sh
```

**2. On the website of your hosting company,** let **TCP port 8090** and **UDP port 51820** in, in the firewall.
Is the server at home? Forward the UDP port in your router instead.

**3. On your Windows PC,** install [OpsDesk VPN for Windows](https://github.com/mrzta/opsdesk/releases/latest), open it, paste the
link and create your account. Keep the link to yourself until then: whoever has it can create the account.

> Windows does not know us yet and warns about an unknown publisher: press **More info**, then **Run anyway**. A PC with Smart App
> Control on may refuse it completely.

**4. On your Android phone,** download `OpsDesk-VPN-….apk` from the newest *OpsDesk VPN for Android* on the
[releases page](https://github.com/mrzta/opsdesk/releases) and open it. Android asks whether your browser may install apps, and Play Protect
may warn, because the app is not in the Play Store. On a Galaxy phone, turn Auto Blocker off meanwhile. Then enter your server's
address and sign in.

**iPhone, iPad, Mac, Linux:** open your server's page, press **+**, and scan the QR code with the free WireGuard app.

No app at hand? The link opens in a browser too. It warns once about the certificate, because the server made it itself: press
*Advanced*, then *Continue*.

## Who sees your traffic

| Your internet goes out through | Your server sees | The exit sees |
|---|---|---|
| **Private Internet Access**, in the Windows or Android app | which exit you chose, nothing you do | where you go, from your home address |
| Private Internet Access, with the plain WireGuard app | where you go | where you go, from your server's address |
| Another provider's WireGuard file, or another server of yours | where you go | where you go, from your server's address |
| **Your server** (no exit chosen) | where you go | |

Your internet provider only sees that you use a VPN. Your server keeps, for up to two years, when each device was online and how much it
used, never which sites; names that it looks up for you are asked at Quad9 unless you choose another DNS server. What websites receive over HTTPS stays between you and them. While an exit does
not answer, its devices have no internet: nothing goes out another way, unless you allowed that for a device.

## What else it does

- **Devices:** add one with a QR code, a file or a one-time link; see who is connected; switch one off, or let it end by itself.
- **DNS:** ad blocking on every device, internal names, and lookups that leave through the same exit as the rest.
- **Windows:** nothing gets past the VPN while it is on, and an optional kill switch for when it drops.
- **Android:** a widget, a Quick Settings tile, and Android Auto outside the VPN.
- **Sign-in:** one admin account, with two-factor codes, passkeys and a list of signed-in browsers. The page can be turned off
  completely in Settings; the apps still work.

## Afterwards

The apps update themselves. The rest is on the server:

| | |
|---|---|
| Update the server | run the command from step 1 again |
| Forgot the password | `docker exec -it opsdesk opsdesk-vpn-passwd` |
| Lost the two-factor codes, or a passkey | `docker exec opsdesk opsdesk-vpn-passwd --disable-2fa`, or `--remove-passkeys` |
| Turned the page off | `docker exec opsdesk opsdesk-vpn-passwd --web-on` |
| Lost a phone | remove it on the page, then *Sign out all* in Settings |
| See what goes on | `docker logs -f opsdesk` |
| Change a setting | edit `/opt/opsdesk/.env`, then `cd /opt/opsdesk && docker compose up -d` |
| Remove everything | `cd /opt/opsdesk && docker compose down -v`, then delete `/opt/opsdesk`, `/etc/opsdesk-vpn` and, if nothing else uses it, `/etc/wireguard` |

**Back up** `/etc/wireguard`, `/etc/opsdesk-vpn`, `/opt/opsdesk` and the volume `opsdesk-state`: they hold every key, so keep the copy safe. To
move to another server, put them there before the first start, or download a backup at `/api/v1/files/backup` while signed in and
choose *Restore from a backup* on the new server's first page.

## Settings

All of them, with what they mean, are in [`docker/env.example`](docker/env.example). The ones you may want:

- **Close the page to the internet:** `WEB_IP=127.0.0.1`. It then opens through the VPN only. For a new server: `… | sudo OPSDESK_PRIVATE=1 sh`.
  Open is fine too, with a long password and two-factor sign-in.
- **A trusted certificate:** in Settings, when your domain is on Cloudflare. Or put your own reverse proxy in front and set
  `OPSDESK_TRUSTED_PROXY`; it must pass on `Host`, `X-Forwarded-For` and WebSocket upgrades, without buffering.
- **The server itself on the VPN address,** for SSH for example: use [`compose.host.yaml`](compose.host.yaml) as `compose.yaml`. Devices then also stay
  connected during an update. Port 53 on the VPN address must be free.

## For developers

One Go program is the whole server: `cmd/opsdesk` starts it, `internal/root` is the only part with rights, `internal/server` the page and
its API, `frontend` the screens. `desktop` is the Windows app (Go) and `android` the Android app (Kotlin). `sh scripts/ci.sh` runs every
check, as GitHub does before each release. How it fits together: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

Ideas and bug reports are welcome as issues; security problems please [in private](SECURITY.md). Free to use for yourself or your
organisation; open to read, but not to copy: see [LICENSE](LICENSE). [What changed](CHANGELOG.md). WireGuard is a registered trademark of Jason A.
Donenfeld.
