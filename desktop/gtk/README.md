# OpsDesk VPN for Ubuntu

Three programs, all without a C compiler:

- `opsdesk-window` (this folder) is the window and nothing else.
- `opsdesk` (`app`, the code is `../internal/ui/app_linux.go`) is what the person starts. It runs as that person, opens the window, signs in and talks to the server.
- `opsdesk-service` (`../cmd/linuxservice`, `../internal/vpn/linux`) runs as root from the start of the PC and has the VPN: WireGuard in the kernel, policy routes, nftables and
  systemd-resolved. When to do what is in `../internal/vpn/machine`, the same as on Windows. The app asks it on a socket; only root and members of `sudo` may.

Not there yet, compared with Windows: connecting with a file or a code.

A PC without a screen has `opsdesk-vpn` (`../cmd/cli`, the code is `../internal/ui/cli_linux.go`) in place of the first two: see [Without a screen](#without-a-screen).

`sh ../internal/vpn/linux/leaks.sh` tries to get past the VPN in every state, in a container without a network. Run it after every change to the service.

The window is in GTK 4 and libadwaita (Ubuntu 26.04 and newer), a program of its own like the one for Windows (`../window`): the app starts it and tells it what to
show, one JSON message on each line, and it answers with a fixed list of words. `internal/window` makes those views and checks the answers, for both.

- `window.ui` has all pages, `window.go` the actions, `draw.go` puts a view on the pages. A switch moves when the app says so, not when it is pressed.
- The binding (puregotk) needs no C compiler. It **never frees a callback** and only allows some thousands, so there are a few for the whole window: buttons name an
  action instead. It also **keeps a reference to every widget it makes**: put new ones in place with `give`, or memory grows with every view.

## Protection

While the VPN is on, the service's nftables rules let nothing go past it: not when the connection breaks, not for a program that picks another network card, not for containers on this
PC, and no question for names. The rules and the tunnel stay when the service crashes or is stopped, at a shutdown, and while the snap is updated: only Disconnect and removing the app
open this PC. Should the service not come back, `sudo snap remove opsdesk-vpn` or a restart gives the internet back. What they can not cover:

- **While the PC starts,** until the service runs, traffic can go out as without a VPN.
- **Another program with root rights** can change the rules.
- **Devices at home** are reached directly, as on Windows, but never the addresses of the VPN itself. A shared network with the same addresses as a strange Wi-Fi is that Wi-Fi's. With the kill switch they are not, and they do not reach this PC either.

Sharing the network this PC is on runs in a process of its own, with one right left of all that root has (`share_linux.go`).

## Try the window

`demo` plays the app with made-up data. It is not in the snap.

    cd desktop && mkdir -p ../dist
    go build -o ../dist/opsdesk-window ./gtk && go build -o ../dist/opsdesk-demo ./gtk/demo
    ../dist/opsdesk-demo -state connected      # or off, connecting, blocked, login, ask, bare

## Invitations

The page of a person's invitation has a link `opsdesk://join?server=…&name=…`, which opens this app with both filled in. It never has the password, because other
programs can see such a link, and no server is asked before the person presses Next. `internal/desk/invitation` reads it. 
The one-time link itself (`https://…/i/…`) can be pasted instead of the server. The app asks the server about it, which does not use it up, and asks the person first when
nobody vouches for the certificate. Then it uses the link up, shows the password once and connects.
A link that names the server's certificate (`#cert=…`) needs no question: only that one will do, and nothing is sent to another server.

To try it with the snap installed:

    xdg-open 'opsdesk://join?server=vpn.example.com&name=anna'

## Without a screen

`sh packaging/deb.sh` builds `dist/OpsDesk-VPN-<version>-amd64.deb` (`arm64` after it for that one), for Debian 12 and Ubuntu 22.04 or newer. It needs Go and
`dpkg-deb`. The package has the same service, started by systemd, and the command line in place of the window:

    sudo apt install ./dist/OpsDesk-VPN-<version>-amd64.deb
    # or the newest one that is out, which a release also has without the number in its name:
    curl -fLO https://github.com/mrzta/opsdesk-vpn/releases/latest/download/opsdesk-vpn-amd64.deb && sudo apt install ./opsdesk-vpn-amd64.deb
    sudo opsdesk-vpn up                        # the first time it asks for the link of the invitation, so that it is not in the history of the terminal
    opsdesk-vpn status                         # this PC and the other devices; ends with 3 when the VPN is not connected
    sudo opsdesk-vpn set --exit-node=NAME      # where the internet goes out
    journalctl -u opsdesk-vpn                  # what the service says

| Command | What it does |
|---|---|
| `sudo opsdesk-vpn up [LINK]` | connects; the first time with the link of an invitation, of a person or of a device |
| `sudo opsdesk-vpn down` | disconnects: after it nothing is protected, also after a restart |
| `opsdesk-vpn status [--json]` | a table: the address, the name, whose it is and whether it is online, this PC first. Below it only what is wrong, after `#` |
| `opsdesk-vpn ip` | the address of this PC in the VPN |
| `opsdesk-vpn ping NAME` | pings another device by its name, the word of it, or its address |
| `sudo opsdesk-vpn exit-node list` | the exit nodes, and which one is chosen |
| `sudo opsdesk-vpn set --exit-node=NAME` | chooses one; empty is the server itself. Also after `up` |
| `sudo opsdesk-vpn set --auto-update[=false]` | whether it installs new versions by itself |
| `sudo opsdesk-vpn update` | installs the newest version now |
| `sudo opsdesk-vpn logout` | disconnects and deletes this PC's connection |
| `sudo opsdesk-vpn login SERVER [NAME]` | connects with a name and a password, which it asks for |
| `sudo opsdesk-vpn kill-switch on\|off` | reaches nothing but the VPN, also not the devices at home |
| `sudo opsdesk-vpn dns-protection on\|off` | asks for names only inside the VPN; on from the start |
| `sudo opsdesk-vpn leaks` | tries to get past the VPN, as a program on this PC could |

The names of the other devices are used by themselves, whatever they end in: nobody is asked. The words of earlier versions still work
(`join`, `signin`, `exit`, `list`, `names`, `leave`).

It ends with 0 when it worked, 1 when it did not (and says why), 2 for a command it does not know, and 3 for `status` without a connection.
`man opsdesk-vpn` has the same, and Tab completes the commands. To take it away: `sudo apt remove opsdesk-vpn`, or `sudo apt purge opsdesk-vpn`
to delete this PC's connection too.

- **The same rules as the window.** The server is asked about the link first, which uses nothing up; then the person, and only then the link is used. Nothing
  goes to another server than the one the link names. In a script nobody can answer, so nothing happens without `--yes`. `login` takes a name and a
  password instead, and never shows or sends the password.
- **Two services.** `opsdesk-vpn.service` is the service of the snap, as it is. `opsdesk-vpn-follow.service` (`../internal/ui/cli_follow_linux.go`) does what
  the window does while it is open: it asks the server inside the VPN, and tells the service where the internet goes out, which networks are behind the server
  and what the other devices are called. It has no rights in the network. A file lock keeps it and a command from changing the exit node at once.
- **For the whole PC.** The server's address is in `/var/lib/opsdesk-vpn-client/config`, for root, so the commands that need it want `sudo`. The service
  answers root and members of `sudo`, as for the window.
- **An update leaves the VPN on,** `apt remove` opens the PC again and keeps the connection for the next installation, and `apt purge` deletes it with its key.
- **It keeps itself up to date.** Once a day `opsdesk-vpn-update.timer` starts `opsdesk-vpn update`: it reads the list of releases on GitHub, takes the
  package of a newer one, and installs it with `apt` only when the project's key signed that file for that version, as the app for Windows does
  (`desktop/internal/update`). Nothing of the PC is sent. `sudo opsdesk-vpn update off` ends that, `on` brings it back, and `sudo opsdesk-vpn update`
  does it now. What it did: `journalctl -u opsdesk-vpn-update`.
- It refuses to install beside the snap, because both would make the same tunnel. On Debian it brings
  `systemd-resolved`, which then answers the names of the PC.
- The server's own addresses (`ways` in what the server says, `internal/core/ways.go` there): the service keeps them next to the profile
  and tries them as more places of the same server (`places` in `internal/vpn/machine/machine.go`), 15 seconds each, when the name in
  the profile is not found or an address does not answer. What is saved stays the profile's address.
- This PC reaches the other devices without the server in between, where that works (`internal/vpn/mesh`, the same on Windows). Nobody
  switches it on: the app tells the server that it can. `sudo opsdesk-vpn set --direct=false`, or *Connect to your other devices
  directly* in the settings of the window, ends it for this PC. The server names
  two devices to each other when both can and both may reach the other. Each adds the other to its tunnel, at the address that the
  server hears it from, and for two behind the same router also at the one on the network there. It sends nothing that way before the
  other answered. A device that is quiet for 20 seconds is reached through the server again, and so is every device five minutes after the
  app with a window was closed. Two routers that give every connection
  another port never let it work: then nothing changes. `opsdesk-vpn status` says *direct* or *through the server* for each. Not for
  phones yet.
- `sudo opsdesk-vpn set --advertise-routes` offers the network this PC is on to the other devices, and `--advertise-exit-node` offers
  this PC as an exit node: the internet of other devices then leaves from its connection. The owner of the server allows each on the
  server's page, and it then works by itself. `=false` ends it. An exit node carries only addresses on the internet, IPv4, in a
  process without rights (`internal/vpn/share`); it is made for a few devices, not for a whole office.

## The package with the window

`sh packaging/deb.sh amd64 desktop` builds `dist/OpsDesk-VPN-Desktop-<version>-amd64.deb`: the window, the service, and the update of the
package for a terminal. It needs the GTK of Ubuntu 26.04.

    sudo apt install ./OpsDesk-VPN-Desktop-<version>-amd64.deb
    journalctl -u opsdesk-vpn                  # what the service says

- The window is `opsdesk-vpn-desktop`, in the list of apps as OpsDesk VPN. The service is the same as in the package for a terminal.
- Once a day it looks for a new version and installs it. Off and on: `sudo systemctl disable --now opsdesk-vpn-update.timer`, and `enable`.
- It does not go together with the package for a terminal, and refuses to install beside the snap. The program for a terminal is in it
  only to do the update (`/usr/lib/opsdesk-vpn/opsdesk-vpn`), not in the PATH: the two do not share a way to sign in yet.
- Who uses the window has to be an administrator of the PC (in the group `sudo`), as for the terminal.

## The snap

`sh packaging/snap.sh` builds `dist/OpsDesk-VPN-<version>-amd64.snap` with Docker. `.github/workflows/snap.yml` does the same for every change and
installs it; a push to main publishes it in the release with all apps. Installed from a file, it gets its two permissions by hand, once. The app says so too, and the service begins
when it has them (`snap/hooks`):

    sudo snap install --dangerous dist/OpsDesk-VPN-<version>-amd64.snap
    sudo snap connect opsdesk-vpn:network-control
    sudo snap connect opsdesk-vpn:firewall-control
    snap logs opsdesk-vpn.service              # what the service says

## The snap store

After every release `.github/workflows/store.yml` puts the snap into the store, for everybody, and its icon and texts on its page (`packaging/snap-store.sh`). It does nothing until its owner has done this, once:

1. Sign in at [snapcraft.io](https://snapcraft.io) and [register the name](https://snapcraft.io/register-snap) `opsdesk-vpn`.
2. Make the key that uploads this one snap and may do nothing else. On Ubuntu:

       sudo snap install snapcraft --classic
       snapcraft export-login --snaps=opsdesk-vpn --acls=package_access,package_push,package_release,package_update snap-store.txt

3. On GitHub, under Settings, Environments, `release`, add the secret `SNAPCRAFT_STORE_CREDENTIALS` with what is in `snap-store.txt`, and delete that file. It ends after a year: then make a new one.
4. Under Actions, *snap store*, press *Run workflow*. The newest release goes into the store, and every later one by itself.

**The two permissions** come by themselves only when the store allows it. Until then people type the two lines above, without `--dangerous` anywhere. Ask for it on
[forum.snapcraft.io](https://forum.snapcraft.io/c/store-requests/19), in the category *store-requests*:

> **Auto-connection of network-control and firewall-control for opsdesk-vpn**
>
> OpsDesk VPN is a WireGuard client for a VPN server that the user runs: https://github.com/mrzta/opsdesk-vpn. The snap has a desktop app and a small service.
>
> - `network-control`: the service makes a WireGuard interface, gives it addresses and routes, sets policy routing rules and sets the DNS of that link in systemd-resolved.
> - `firewall-control`: the service has one nftables table of its own. While the VPN is on it lets nothing go past it, also when the connection breaks. It is gone after Disconnect.
>
> Without them the app can do nothing at all: it is a VPN client and has no other function. Both are only used by the service, and only after the user connects.

**From a file to the store:** `sudo snap refresh --amend opsdesk-vpn` keeps the connection and the permissions. From then on Ubuntu installs new versions by itself.
