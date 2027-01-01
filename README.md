# OpsDesk VPN

**Your own VPN, on a server you rent or own.** One command sets it up; the apps for Windows, Android, Ubuntu and a Linux terminal connect with the
link of an invitation. With a Private Internet Access account your devices go straight to an exit node in another country, and your own server
never carries that traffic.

**You need:** a server you rent (a VPS, the smallest one will do, with Ubuntu 24.04 on Intel or AMD) and about 20 minutes. OpsDesk is free: no
account with us, no cloud, and we get no data.

## Set it up

Never rented a server before? [Every step, with what you see](docs/SETUP.md).

1. **Install it** on your server, as root (or end the line with `| sudo sh`):

   ```sh
   curl -fsSL https://raw.githubusercontent.com/mrzta/opsdesk-vpn/main/docker/install.sh | sh
   ```

   It ends with a link. **Never send it to anyone:** whoever opens it first owns the server.
2. **Make your account.** Open the link. The browser warns once, because your server made its own certificate: its SHA-256 fingerprint has to be
   the check code that the installer showed. Choose a long password and add an authenticator app.
3. **Let two ports in,** at your hosting company or in your router: **TCP 8090** and **UDP 51820**.
4. **Add people.** On the page *People*, press **Invite person** for yourself and for everybody else. Each gets an invitation that works once, by mail or as a link, and up
   to ten devices.
5. **Connect your devices** with that invitation:

   | Device | Get the app | Then |
   |---|---|---|
   | Windows | the file that ends in `-x64.msi`, from the [newest version](https://github.com/mrzta/opsdesk-vpn/releases/latest) | paste the link, press **Next** |
   | Android | the file that ends in `.apk`, same page | press **Scan the code** |
   | Ubuntu 26.04 or newer | [opsdesk-vpn-desktop-amd64.deb](https://github.com/mrzta/opsdesk-vpn/releases/latest/download/opsdesk-vpn-desktop-amd64.deb), then `sudo apt install ./opsdesk-vpn-desktop-amd64.deb` | open **OpsDesk VPN**, paste the link, press **Next** |
   | Debian or Ubuntu without a screen | [`opsdesk-vpn-amd64.deb`](https://github.com/mrzta/opsdesk-vpn/releases/latest/download/opsdesk-vpn-amd64.deb), or [`arm64`](https://github.com/mrzta/opsdesk-vpn/releases/latest/download/opsdesk-vpn-arm64.deb) for a Raspberry Pi: the three lines below | `sudo opsdesk-vpn join`, paste the link |
   | iPhone, Mac, router, anything else | the free WireGuard app | on the web page: *Devices*, **Add device**, **WireGuard app** |

6. **Hide it from your own server too,** if you want: on the page *Exit nodes* press **Add exit node**, fill in your
   [Private Internet Access](https://www.privateinternetaccess.com) account, and choose its devices: the three dots at it, then **Choose devices for it**.

Without a screen, that is three lines. The last one asks for the link of your invitation:

```sh
curl -fLO https://github.com/mrzta/opsdesk-vpn/releases/latest/download/opsdesk-vpn-amd64.deb
sudo apt install ./opsdesk-vpn-amd64.deb
sudo opsdesk-vpn up
```

`opsdesk-vpn help` shows the other commands, like `status`, `exit-node` and `kill-switch`: [all of them](desktop/gtk/README.md#without-a-screen).

## Who sees your traffic

| Your internet goes out through | Your server sees | The exit sees |
|---|---|---|
| **Private Internet Access**, in the Windows, Ubuntu or Android app | which exit you chose, nothing you do | where you go, from your home address |
| Private Internet Access, with the plain WireGuard app | where you go | where you go, from your server's address |
| Another provider's WireGuard file, or another server of yours | where you go | where you go, from your server's address |
| **Your server** (no exit chosen) | where you go, and so can the company you rent it from | |

Your internet provider only sees that you use a VPN. Your server keeps, for up to two years, when each device was online and how much it
used, never which sites; names that it looks up for you are asked at Quad9 unless you choose another DNS server. What websites receive over HTTPS stays between you and them. While an exit does
not answer, its devices have no internet: nothing goes out another way, unless you allowed that for a device.

## What it does

- **Nothing gets past the VPN** while it is on, also when it drops: on [Windows](desktop/README.md#protection), on
  [Ubuntu and Debian](desktop/gtk/README.md#protection), and on Android with *Always-on VPN* and *Block connections without VPN*.
- **Exit nodes:** Private Internet Access, another provider's WireGuard file, or another server of yours, for all devices or for each one.
- **People and devices:** everybody has a name and a password of their own. Switch somebody off, or remove them, and all their devices end at once.
  A device can also be added with a QR code, a file or a one-time link, and can end by itself.
- **Guests:** choose what a person or a device may reach: only the internet, their own devices, the ones you pick, or everything.
- **Names instead of addresses:** your devices reach each other as `lenovo.vpn.example.com`, and a printer or a disk can have a name too.
- **Your network at home, from anywhere:** a Windows or Ubuntu PC there can share the network it is on, once you allow it on the web page.
- **DNS:** ad blocking on every device, with block lists of your choice, and lookups that leave through the same exit as the rest.
- **Mail,** if you want: when an exit node is gone or back, a device was added, somebody signed in, or a new version is out. Invitations too, never a password.
- **Your own account** always needs a code from your phone, can have passkeys, and its page can be closed to the internet: *Settings*, *Web interface*.

## Afterwards

The apps update themselves, the package for a terminal too. To update the server, about once a month, run the line
of step 1 again. Everything else is in [docs/SERVER.md](docs/SERVER.md): a forgotten password, a lost phone, a new device, backups, moving to
another server, and how to stop.

## Settings

All of them, with what they mean, are in [`docker/env.example`](docker/env.example). The ones you may want are in
[docs/SERVER.md](docs/SERVER.md#settings):

- **A name for your server,** like `vpn.example.com`: it gets a certificate from Let's Encrypt by itself, so the page and the invitations open
  without a warning and passkeys work. [How](docs/SERVER.md#a-name-for-your-server).
- **Close the page to the internet:** `WEB_IP=127.0.0.1`, or *Only from inside the VPN* on the page.
- **Another web server on port 443?** Let it pass the page on, as a reverse proxy: set `OPSDESK_TRUSTED_PROXY` and `OPSDESK_VPN_CANONICAL_URL`.
- **The server itself on the VPN address,** for SSH for example: [`compose.host.yaml`](compose.host.yaml).

## For developers

Also here, and of use without the VPN: [cloudflare-ddns](ddns/README.md), a small container that keeps a name at Cloudflare pointing at a server at
home, whose address changes.

One Go program is the whole server: `cmd/opsdesk` starts it, `internal/root` is the only part with rights, `internal/server` the page and
its API, `frontend` the screens. `desktop` is the Windows app, the Ubuntu app and the one for a Linux terminal (Go) and `android` the Android app (Kotlin). `sh scripts/ci.sh` runs every
check, as GitHub does before each release. How it fits together: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

Ideas and bug reports are welcome as issues; security problems please [in private](SECURITY.md). [What changed](CHANGELOG.md).

## Licence

OpsDesk VPN is open source, under the [GNU Affero General Public License](LICENSE), version 3 or later. You may use it, change it, fork it and sell it. Whoever passes on a changed
version, or lets others use one over a network, gives them its source code under the same licence. The name OpsDesk and the logo stay with this project. Should it ever stop, anybody can carry on:
[NOTICE.md](NOTICE.md) says what a fork needs. WireGuard is a registered trademark of Jason A. Donenfeld.
