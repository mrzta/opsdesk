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
PC, and no question for names. The rules and the tunnel stay when the service crashes and while the snap is updated. What they can not cover:

- **While the PC starts,** until the service runs, traffic can go out as without a VPN.
- **Another program with root rights** can change the rules.
- **Devices at home** are reached directly, as on Windows. With the kill switch they are not, and they do not reach this PC either.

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

To try it with the snap installed:

    xdg-open 'opsdesk://join?server=vpn.example.com&name=anna'

## The snap

`sh packaging/snap.sh` builds `dist/OpsDesk-VPN-<version>-amd64.snap` with Docker. `.github/workflows/snap.yml` does the same for every change and
installs it; a push to main publishes it in the release with all apps. Installed from a file, it gets its two permissions by hand, once:

    sudo snap install --dangerous dist/OpsDesk-VPN-<version>-amd64.snap
    sudo snap connect opsdesk-vpn:network-control
    sudo snap connect opsdesk-vpn:firewall-control
    sudo snap restart opsdesk-vpn.service
    snap logs opsdesk-vpn.service              # what the service says

To the snap store, with the account that is to own the name:

    sudo snap install snapcraft --classic
    snapcraft login
    snapcraft register opsdesk-vpn             # once
    snapcraft upload --release=edge dist/OpsDesk-VPN-<version>-amd64.snap

The store's reviewers have to allow `network-control` and `firewall-control` to connect by themselves: ask on forum.snapcraft.io, with the reason for each.
