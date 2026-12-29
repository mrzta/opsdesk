# OpsDesk VPN for Ubuntu

**So far this is the window only.** There is no VPN service for Linux yet, so nothing here makes a connection. The snap starts `demo`, which plays the app with
made-up data and says on every page that it is a preview.

The window is in GTK 4 and libadwaita (Ubuntu 26.04 and newer), a program of its own like the one for Windows (`../window`): the app starts it and tells it what to
show, one JSON message on each line, and it answers with a fixed list of words. `internal/window` makes those views and checks the answers, for both.

- `window.ui` has all pages, `window.go` the actions, `draw.go` puts a view on the pages. A switch moves when the app says so, not when it is pressed.
- The binding (puregotk) needs no C compiler. It **never frees a callback** and only allows some thousands, so there are a few for the whole window: buttons name an
  action instead. It also **keeps a reference to every widget it makes**: put new ones in place with `give`, or memory grows with every view.

## Try it

    cd desktop && mkdir -p ../dist
    go build -o ../dist/opsdesk-window ./gtk && go build -o ../dist/opsdesk-demo ./gtk/demo
    ../dist/opsdesk-demo -state connected      # or off, connecting, blocked, login, ask, bare

## Invitations

The page of a person's invitation has a link `opsdesk://join?server=…&name=…`, which opens this app with both filled in. It never has the password, because other
programs can see such a link, and no server is asked before the person presses Next. `internal/desk/invitation` reads it. 
The one-time link itself (`https://…/i/…`) can be pasted instead of the server. The app asks the server about it, which does not use it up, and asks the person first when
nobody vouches for the certificate. The preview stops there.

To try it with the snap installed:

    xdg-open 'opsdesk://join?server=vpn.example.com&name=anna'

## The snap

`sh packaging/snap.sh` builds `dist/OpsDesk-VPN-<version>-amd64.snap` with Docker. `.github/workflows/snap.yml` does the same for every change, and publishes it
from main as the pre-release `linux-v<version>`.

To the snap store, with the account that is to own the name:

    sudo snap install snapcraft --classic
    snapcraft login
    snapcraft register opsdesk-vpn             # once
    snapcraft upload --release=edge dist/OpsDesk-VPN-<version>-amd64.snap

`grade: devel` keeps it in the channels edge and beta. With the VPN service it becomes `stable`; the store's reviewers then have to allow `network-control` and
`firewall-control` to connect by themselves.
