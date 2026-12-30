# OpsDesk VPN for Ubuntu

Three programs, all without a C compiler:

- `opsdesk-window` (this folder) is the window and nothing else.
- `opsdesk` (`app`, the code is `../internal/ui/app_linux.go`) is what the person starts. It runs as that person, opens the window, signs in and talks to the server.
- `opsdesk-service` (`../cmd/linuxservice`, `../internal/vpn/linux`) runs as root from the start of the PC and has the VPN: WireGuard in the kernel, policy routes, nftables and
  systemd-resolved. When to do what is in `../internal/vpn/machine`, the same as on Windows. The app asks it on a socket; only root and members of `sudo` may.

Not there yet, compared with Windows: connecting with a file or a code.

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
