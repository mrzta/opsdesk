# How OpsDesk VPN fits together

What the code itself does not say: the rules, the reasons, and where things are kept.

## The parts

```
Windows app, Android app, browser ──HTTPS──▶ opsdesk serve     the page and /api/v1; a user without any rights
                                                  │ /run/opsdesk/helper.sock
                                                  ▼
                                             opsdesk start      root, process 1: the root helper and the timed jobs
                                                  │
                             wg, ip, iptables, dnsmasq; /etc/wireguard, /etc/opsdesk-vpn
```

| Folder | What |
|---|---|
| `cmd/opsdesk`, `internal/container` | the one program of the server; start, stop, timed jobs, health check, the VPN of a new server |
| `internal/root` | the root helper: the only code with rights. Fixed commands, every argument checked again, no shell, one lock for all changes |
| `internal/server`, `internal/core` | HTTPS, sign-in and `/api/v1`; the operations behind it |
| `frontend` | the server's web page (Preact) |
| `desktop` | the Windows app (Go, a WinUI 3 window in C#, WireGuardNT) and its service, which makes the connection |
| `android` | the Android app (Kotlin, WireGuard's own library) |

Docker is the only way to run the server: `compose.yaml` gives it a network of its own, `compose.host.yaml` uses the host's, where WireGuard
outlives the container and no device drops during an update. `compose.domain.yaml` adds port 443, for a server with a name. A web interface that ends takes the container with it, and Docker starts it again.

## Nothing leaks

These rules are the point of the product. Every change to routes, firewall or DNS needs a test that tries to leak.

- **An exit that is down means no internet**, never this server's by surprise. `ip rule` 5180 lets networks this server knows win; 5181 sends a
  device to the table of its exit, which ends in `unreachable`; the firewall drops the device's traffic to this server's own card whatever the
  routes say. Only a device in `exit_home` may go out here meanwhile, because its owner chose that.
- **Order of a change** (`applyNetwork`): the filter closes the exit a device leaves; then the links; then the exits' DNS servers; then the DNS
  rules; the routes last. Each step is done even when one before it failed. Then the device's old connections are ended.
- **After a start** nothing from the VPN is passed on until all rules are there.
- **DNS follows the same way.** dnsmasq cannot choose whom to ask by who asks, so each exit in use has one more of it, on port 10530 + slot, whose
  questions are bound to that exit's link. A link that is down means no answer. Port 53 of every device is sent to these, whichever public DNS
  server it asks.
- **Straight from the device:** with a Private Internet Access exit the apps make their own key, the server makes it known there with the account
  (which never leaves the server), and the traffic never touches the server. Who controls the server could still hand out another endpoint: it is
  trusted for the set-up, not for the traffic. A provider's WireGuard file holds one key for one connection, so those exits go through the server.
  Two locks hold that. The apps let nothing go through the server until it is known where the internet goes (a first connection, another server) and
  from the moment such an exit is chosen; only "Your server", or an exit that only the server reaches, opens it. And before a device gets its link the
  server closes: `exit-direct` in the root helper (`exit_direct` in `network.json`) leaves it no internet, no DNS and no exit here, also after a start
  and when the exit is taken away, until another exit is chosen for it.
- **On Windows** the service closes everything but the VPN and the home network while it is on, also for connections that were open before and for
  programs that pick another network card. DNS goes to the VPN only (`desktop/README.md`). A crash, a stopped service, an update, a shutdown and a start of the PC leave
  no gap: rules that need no tunnel stay in Windows until the person disconnects.
- **On Ubuntu and Debian** (the snap with a window, and the package with a command line for a PC without a screen: `desktop/gtk/README.md`) the service (`desktop/internal/vpn/linux`) makes the same rules out of the same plan, in nftables, with policy routes beside them. They stay when it
  crashes, is stopped, at a shutdown and during an update. While the PC starts there are none until it runs.
- **On Android** there is one tunnel, so until the exit is there everything goes to a WireGuard peer that nobody has, DNS too
  (`DirectExit.kt`). While the tunnel starts or switches Android itself can let traffic past it for a moment: only its own "Block connections
  without VPN" closes that, and the app says so.
- **A first connection that never answers** is switched off again after 30 seconds: a closed port must not take the internet away.
- **Android Auto** is the one app outside the VPN, because the car cannot be reached through it; there is a switch for it.

## Links to exit nodes

Each exit is one more WireGuard interface, `opsx<slot>`: a customer connection to a provider, or, from versions before 4, a link inside the VPN to a
server of your own, which can offer its LAN too. Keepalives alone do not show that a link works, so `links-check` sends each a packet every 30
seconds and WireGuard answers. After 75 silent seconds it counts as lost, and after 60 good ones as back. New connections from a provider are dropped.
A provider that forgot the key gets a new one by itself.

## Names

The server can send mail through an account of the owner (`internal/core/mail_ops.go`, `internal/mail`): news of the owner's choice, at first none, and the link of an invitation. It only talks to a
mail server over TLS with a certificate that fits, keeps an account only when a test mail went out with it, and sends a saved password to no other server than the one it was typed for.
The link of a person makes the password when it is opened in a browser, so there is none in a mail or on the disk.

What a device may reach besides the internet is a rule of the owner, for the device or for its person (`internal/core/reach_ops.go`); without one the switches count. The root helper gets it as a
list for each device (`names-set`) and makes the firewall of it (`internal/root/reach.go`): who may begin a connection to whom, the networks behind a PC and behind the server, and what is asked of
the server itself. dnsmasq answers everybody the same, so the questions of a device with a rule go to a small filter first (`internal/dnsfilter`, in the web interface), which knows the names that this
device may hear of. One port for each exit: the firewall alone decides through which exit a question leaves. Without the filter such a device has no names, never those of the others.

Every device has a name, from what it is called on the page (`internal/core/names_ops.go`), and more can be added by hand. The server's DNS answers them, for the devices that ask it, and
the owner chooses their ending (`internal/core/names_ending.go`); before that there are none. An ending that nobody else can have is never asked elsewhere, and in a real domain only the
exact names are answered here (`internal/root/names.go`). Each device hears with its status which names it can use: its person's other devices, and what is in a
network that it reaches. The Windows app needs that for its hosts file, because with an exit node of its own the names are asked there. Android has nothing like that for an app, so a
phone straight at an exit node only lists the addresses.

The firewall lets the devices of one person reach each other, and those of different people only when *All devices reach each other* is on.

## Devices without the server in between

PCs with Windows or Ubuntu reach each other directly where their routers let them, and through the server where not
(`desktop/internal/vpn/mesh`, `internal/core/direct_ops.go`). An app that can do it says so by itself; a no of the person stays. The server
only introduces two devices: the other's public key, where it hears it from, and for two behind the same router where it is on that
network. It does so only when each may reach the other, because what goes directly does not pass the firewall here. So a device that you
let reach yours also learns the address of your internet connection. Phones go through the server.

WireGuard hears an address only from the peer that it is set for, so both devices have to change the way at about the same time. Each says a
word every few seconds while the direct way is used. After 20 seconds without one a PC takes the other device out of its tunnel, so that the
other one hears nothing either and does the same; then the server carries it, and half a minute later both try again. A device that never
answers is tried for five minutes, and after that for two minutes of every ten. On Ubuntu a device that comes directly reaches the
PC's own address in the VPN and nothing behind it, as through the server.

A PC cannot hear that a device was removed while its app is closed or the server is away. So its service holds the list for five minutes
only, and the app says it again every minute: without the app everything goes through the server.

WireGuard itself is part of the Linux of the server, and of a PC with Ubuntu. The image has only the tools for it. The installer loads it, also for
the next start, and says when the server does not update itself. What is in the image is looked at every Monday (`.github/workflows/wireguard.yml`).

## Shared networks

A Windows or Ubuntu PC can offer the network it is on. The server keeps the offer with the device and does nothing else until its owner allows it, for the same
person's devices or for everybody (`internal/core/share_ops.go`); another network, or the app installed again, is a new question. Two PCs can not share networks with the same
addresses: devices could not tell them apart. Then the PC gets a link of its own, `opsx<slot>` inside
the VPN, and the firewall lets only those devices into it, only to that network. On the PC the link ends in a small network stack in a process of its own
([desktop/README.md](../desktop/README.md#share-the-network-this-pc-is-on)): nothing in Windows or Ubuntu is opened or routed.

- **Which devices know the way**: all with the server as their exit. One that goes straight to an exit node hears of new networks with its status and
  sends just those to the server. They are named one size wider, so that at home the direct way stays the first.
- **A phone straight at an exit** has one tunnel, so everything it sends comes from its address at the exit. The server takes that address from this one
  device too (`internal/root/network_outside.go`), for the networks it may reach: its internet and its names are dropped, whatever the routes say.

## Keys and sign-in

- **The apps make their own key,** and only its public half reaches the server: with a name and a password, with an invitation, and with a one-time code. Whoever signs in on the same phone or PC again
  gives the device a new key. That one waits beside the old, without an address, so nothing passes with it; when WireGuard has heard from it, it takes over within a second and the old one is deleted.
  With the same write the root helper notes which keys the device had (`keys/NAME_was`). Only that makes it the same device for the web process, with its person and its rule: nothing that a device or its person
  says counts for it. Switching a device off, or removing it, ends the key that waits.
  Until then the old one works. So neither the server nor a backup has a private key of such a device, and the page has no code or file for it.
  The server still makes the key, and keeps it readable for root only, for a device that is set up with a QR code or a file for the WireGuard app, and for an app from before 4.16.
- With a one-time code (hashed here, 15 minutes, one use) a PC that has a VPN already changes over without a gap: the new key first works beside the old on a spare address, and only a
  request from that address makes it the device's key.
- **People** sign in to the apps with a name and a password that the server made up (16 letters, `people.json`). It is never sent and not kept: both sides prove
  that they know it (SCRAM with SHA-256), and the proofs cover the certificate that the app sees. That gives a device and no session: the page and its API know
  nothing of them. Each PC and phone is recognised by a hash of its own number and gets its device back after a new installation.
- **An invitation** is one link that works once, up to seven days, of which only the hash is kept. The web page shows it as a code to scan as well. An app that has it gets a device for that person
  (`people/join`, `internal/core/invite_ops.go`), or the settings of the device it was made for, and no password is made or changed. If that fails the link still counts. In a browser it gives a
  new password. Its page gives the link to the app: as a code to scan, or on Android with an `intent:` address that names our app, so that no other one can get it. After `#` the link names the server's own certificate, which no browser sends anywhere: who shows the code or sends the link vouches for the server. The mail sends people to the app and not to a browser, unless the server has a certificate that browsers trust.
- **A name** (`OPSDESK_VPN_DOMAIN`, `internal/domain`) gives the server a second certificate, from Let's Encrypt, on a second door: port 443, which answers only to who asks for that name. Port 8090 keeps the
  server's own certificate, so an app that knows it never sees another one. The proof goes over port 443 itself (TLS-ALPN-01), so port 80 stays closed. It renews when a third of the time is left; after a failure
  it waits longer each time, and it never asks more than four times an hour, also when the server starts again and again. Links, mails and passkeys take the name only while its certificate is good, and such a link has no
  `#`. A browser from the internet that comes to the bare address is sent to the name, unless the last renewal failed; apps, private networks and the VPN are not. A wrong name or a failed renewal never stops the VPN.
- One admin account (Argon2id), which opens nothing before it has two-factor codes; passkeys if you want; five wrong passwords lock an address out, each time for longer. A new
  password signs everybody out. A backup asks again for the password and code, or a passkey, when that is more than ten minutes
  ago: before it is downloaded, and before one replaces what is here.
- App tokens may look, choose this device's exit, or manage this PC; nothing else. A device on the VPN may choose its own exit without any
  sign-in: WireGuard ties its address to its key.
- Saved passwords are sealed with `master.key` (AES-256-GCM), which is in no backup of OpsDesk's own.
- Masked before anything is written to the log: keys, tokens, passwords, one-time links and everything after `?` in an address.
- Updates of the Windows app are signed with a key of their own (`desktop/cmd/sign`), checked by the app and again by its service. Android only takes
  an update with the same signing key.

## Where things are kept

| Path | What |
|---|---|
| `/etc/wireguard` | `wg0.conf` with one marked block for each device, `configs/`, `keys/` |
| `/etc/opsdesk-vpn` | `server.conf`, `links/` (keys of the exits), `dnsmasq.conf` |
| `/var/lib/opsdesk-vpn` (volume `opsdesk-state`) | below; the web interface's files are its own, the root helper's are root's |
| `admin.json`, `sessions.json`, `app-tokens.json`, `invites.json` | sign-in; of tokens, sessions and links only the hash |
| `clients.json` | what is known of each device: kind, tunnel, notes, whose it is, when it ends |
| `people.json` | who may sign in to the apps, what checks their password, their mail address (sealed), and what their devices may reach |
| `network.json` | LAN access, exits and who uses which. A damaged one is refused, not read as "no exits" |
| `vpn-providers.json` | the provider account (sealed) |
| `mail.json` | the mail account (its password, name and addresses sealed), what there is news about, and the news that waits |
| `dns-settings.json`, `dns/` | DNS, blocklists |
| `history.db` | traffic and connections for each device (minutes 7 days, hours 90 days, days 2 years) |
| `inside-only`, `web-interface-off` | there when the admin's pages only open from inside the VPN, or not at all |
| `tls/` | the server's own certificate, which the apps know |
| `tls/domain/` | with a name: the certificate that browsers trust and its key, the account at Let's Encrypt, and when it was last asked |
| `backups/` | uploads for an hour, and the last five made before a change |
| `/var/log/opsdesk-vpn` (volume `opsdesk-logs`) | `actions.log`: what an admin did, sign-ins and exits. The rest is in `docker logs` |

A backup holds the VPN with **the private keys of the server and of the devices that did not make their own**, the settings and the admin account. The web page only gives one that is locked with a password of the
person's own (`internal/secretbox/file.go`: Argon2id and AES-256-GCM); the plain file is for programs with the admin's sign-in, at `GET /api/v1/files/backup`. Restoring checks every name, size and checksum first, makes
a backup of what is there, and puts that back when anything fails.

## Checks and releases

`sh scripts/ci.sh` runs what GitHub runs: the screens' types and build, and the tests of the server. `scripts/test-image.sh` builds the image and really
uses it: a new server's VPN, page, DNS, an exit, two attempts to leak, a restart, the host's network.

`desktop/cmd/vmlab/run.sh` shows whether direct connections hold: two PCs and a server as small virtual machines, with the real tunnel of the
Ubuntu app and Ubuntu's own WireGuard. It is not part of GitHub's checks. Run it, and `run.sh idle rare` too, after every change to
`desktop/internal/vpn/mesh` or `desktop/internal/vpn/linux`: what is hardly used is what broke before, and only minutes later.

`cloudflare-ddns` (`ddns/`, `cmd/cloudflare-ddns`, `internal/ddns`) is a program of its own with an image of its own, which only shares this
repository: it keeps a name at Cloudflare pointing at a machine whose address changes, and `.github/workflows/ddns.yml` builds and publishes it.

Every push to `main` publishes the image and the apps for Windows, Android and Ubuntu, all with the same number, also when only one of them changed. All of these checks,
the installed Windows trial and the installed snap have to pass first, or nothing goes out (`.github/workflows/release.yml`). The number is the one in `.github/version`; when that is out
already, it is the next one (`packaging/next-version.sh`), because an app only takes a higher number than its own. One release on GitHub has all apps. Its tag is `desktop-v…`, which
the Windows apps and the servers look for; the Android apps look for `android-v…`, a second release with their file only. The image that
ran in the tests is the one that is published, last of all and just before the apps, and a number that is out never changes again (`packaging/go-live.sh`). The installer takes the compose
files out of the image that it installs, so the two always fit.
