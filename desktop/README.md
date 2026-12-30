# OpsDesk VPN for Windows

The app for 64-bit Windows PCs: it connects this PC, disconnects it and chooses the exit node. Everything else is on the server's web page. It makes the
connection itself, with WireGuard's own Windows library and signed driver; no cryptography is written here. "WireGuard" is a registered trademark of Jason A.
Donenfeld; this app only uses it.

## Install

Run `OpsDesk-VPN-<version>-x64.msi`. Windows asks once for administrator rights, and warns about an unknown publisher, because the file has no
code-signing certificate; `Get-FileHash` shows the SHA-256 to compare with `SHA256SUMS` beside it. It installs for everyone on the PC; the Windows
user who ran it is the one who may use the VPN. Run it again to repair or remove. Removing asks whether the sign-in, settings and VPN profile go too.

Without windows: `msiexec /i OpsDesk-VPN-<version>-x64.msi /qn`, with `STARTWITHWINDOWS=0`, `DESKTOPSHORTCUT=1` or
`INSTALLPARENT="C:\Program Files\Tools\"` for the options; `msiexec /x … /qn` removes it and keeps the saved sign-in and profile.

**Updates** come by themselves unless switched off: the app looks every hour, at your server and else at GitHub. It installs a version by itself when GitHub has
listed that very file for a day, by GitHub's own clock, and still does: should somebody ever publish one in the owner's name, that is the time in which it can be taken back.
*Install* does not wait. It only takes a newer `.msi` whose
signature matches the key built into the app (`internal/update/pubkey.txt`); the service checks a copy of its own once more and installs that. The VPN is
away for some seconds, and nothing goes past it: the program that runs the installer holds the same rules until the new service has its own, or gives up
after about six minutes. If it fails, Windows keeps the old version and the app says why.

## Connect

- **Type the server, then your name and your password.** Whoever runs the server makes them on its web page, under *People*. The app makes a device for
  this PC and is on; the same PC gets its own device back after a new installation.
- **With an invitation**: paste its link where the app asks for the server. That is all: no name and no password. The app only goes on with the server whose certificate the link names.
- **Without a name and password**: a device on the server's page gives an address and a one-time code (15 minutes, one use). Here the app shows a check
  code: compare it with the one that the server's installer showed. Or choose a WireGuard `.conf` file.
- **Another server, or another person**: Settings, *Sign out*, then sign in again.
- **A PC with the WireGuard app**: this app offers to take over the tunnel to the same server. Other tunnels are not touched, WireGuard stays installed.

## Parts, and who may do what

| Part | Runs as | May | May not |
|---|---|---|---|
| App (`internal/ui`, `internal/window`, `internal/desk`) and its window (`window`) | the signed-in user | show the window, talk to the server, ask the service | touch the driver, read the private key |
| Service (`cmd/service`, `internal/vpn`) | Windows | tunnel, settings, keys, firewall, install a signed newer version | run anything it is told, talk to the server beyond "are you there" |
| Server | its owner's | hold the public key, offer settings as fields | see the private key, send commands |

- **Between app and service** is a pipe on this PC, for the user who installed it and administrators: one request each, at most 64 KiB, a fixed list
  of operations, unknown fields refused, none for an address, script or command. The key is in `Program Files\OpsDesk VPN\data`, for Windows and administrators only.
- **More traffic through the VPN** than was agreed to, less than now, or other DNS servers need a yes first.
- **The window** is a program of its own in WinUI 3 (C#, `window`). The app starts it and tells it what to show; it answers with a fixed list of words. It
  decides nothing, nobody else can reach the two pipes between them, and it ends with the app. If it can not open, the tray menu does it all.
- **Signing in** never sends the password: app and server prove to each other that they know it, and both proofs cover the certificate that the app sees
  (`internal/core/person.go`). So nobody can sit in between, although a new server's certificate is trusted by no one. The password is not kept.

**A new key without losing the connection**: the server first takes the new key beside the old one, on a spare address; only a request from that address
makes it the device's key. Each step is written to disk before it is done:

| State | What happens | If it fails, or the PC restarts here |
|---|---|---|
| prepared | new key stored, old tunnel still running | forgotten; the server drops the key in 10 minutes |
| testing | old stopped, new started, 30 seconds for an answer through it | old one started again |
| confirming | the server is asked to confirm | the answer may be lost: undecided |
| undecided | new key and old tunnel in turn, until one answers | goes on after every restart |
| active | the old tunnel no longer starts with Windows | settings that do not work are taken back |

**Everyday**: it starts with Windows, before sign-in; Disconnect is remembered. **Quit** at the icon next to the clock disconnects too: adapter, DNS
servers and rules are gone, and the PC has its own internet back. Closing the window leaves the VPN on, and an app that crashes lifts nothing. After 3 minutes without an answer it looks the server's name up again, and
tries the address the server announced for a move. Windows restarts the service after a crash.

## Share the network this PC is on

The front page shows that network and whether it is shared; behind it is the switch. The server's owner has to allow it, for the same person's devices or for
everybody.

- **Nothing in Windows is opened for it**: no route, no address translation, no forwarding. The server sends what is for that network through a WireGuard link of its own
  inside the VPN. It ends in a small network stack (`internal/vpn/share`), which makes the same connection from this PC. That runs in a process of its own: whatever
  others send there, the service and its firewall rules are not touched.
- **Out of reach through it**: this PC itself, its other networks, and the internet. The internet of the other devices never goes through this PC.
- **Only on that network**: the service knows it by its addresses and by its router's hardware address, which never leaves this PC. Anywhere else, and while
  disconnected, the way is closed.
- **With an exit node** both work at once, and also while "Close the home network too" is on: that closes the network for the programs of this PC.
- TCP, UDP and ping pass. Finding devices by broadcast (the printer appears by itself) does not: use the address, like `192.168.1.20`.

## Who may change the VPN

Only the one Windows account that installed the app, and Windows' administrators: the service listens on a pipe that nobody else can open (on Ubuntu a socket for the people who may administer the
PC). It does not ask again for a single change, so every program that runs in that account can do what the app can: disconnect, use another invitation, or switch the protection off. The app shows all
three, but if you don't trust a program, don't run it in the same account. The service runs no command for anybody.
The one file that it takes is an update of this app, and only one that is signed with the project's key and newer.

## The names of your other devices

*Your devices* on the front page lists them. The service writes them into Windows' hosts file (`internal/vpn/win/hosts_windows.go`), in a part of its own, so no DNS server is asked:
not the exit node, which does not know them, and not your server.

- **Only names with the ending that the server's owner chose**, one word before it, and only addresses of private networks. An ending that is also a domain on the internet needs a yes on
  this PC first; one that many domains share, like `co.uk`, is never taken.
- **Only while the VPN is wanted.** Disconnect, Quit, uninstalling and the next start after a crash take them away; everything else in the file stays as it was, to the byte.
- **A program that guards the hosts file** can refuse the change. Then the page says so, and the addresses work.
- A device answers only what it allows itself: Remote Desktop has to be switched on there, for example.

## Protection

One set of Windows firewall rules (`internal/vpn/machine/rules.go` decides, `internal/vpn/firewall` holds a shortened copy of WireGuard's own). They
hold while you want to be connected, so also when the VPN dropped. New rules are there before old ones go and before a running tunnel stops.

| Rule | When | What |
|---|---|---|
| Nothing past the VPN | all traffic goes through it | also while it is down; devices at home stay in reach |
| DNS | unless switched off | ports 53 and 853 only to the VPN's DNS servers, through the VPN; Windows' own DNS over HTTPS too. With all traffic also when the VPN has none |
| IPv6 | with DNS, when all traffic goes through | refused everywhere, or only through the VPN when the server gives an address |
| The VPN's networks | always the VPN itself; with only some networks, all of them | never over another connection, so no Wi-Fi can pose as it |
| The switch | off unless switched on | the devices at home are closed too; with only some networks: everything while it is down |
| Straight to an exit node | from the choice on, also while it does not answer | the server's tunnel carries the VPN's own networks only: no internet, no DNS |

- **Where the internet goes** is asked at the server before anything goes out (`internal/vpn/machine/exit.go`): on a first connection, with another
  server, and when the settings start to carry all traffic, in one piece or many. Only "Your server", or an exit that only the server reaches, lets it out
  there; a server that does not know the question does not.
- **A file that never worked** is taken back after 30 seconds, so that a closed port does not take the internet away.
- **Only the person opens the PC**: with Disconnect, or by uninstalling. While somebody wants to be connected, the rules that need no tunnel also stay in Windows without the
  service (`firewall.Keep`): after a crash, while it is stopped, during an installer that somebody runs by hand, at a shutdown, and from the moment Windows' own firewall service starts at
  the next start of the PC. Devices at home stay in reach unless "Close the home network too" is on.
- **When the service does not come back**, the PC stays closed. Uninstalling the app opens it, and so does `"%ProgramFiles%\OpsDesk VPN\OpsDeskVPN.exe" --lift` as administrator. If the
  program is gone but not uninstalled: `sc.exe config OpsDeskVPN start= disabled` as administrator, and restart. Windows leaves the rules out when their service does not start with it.
- **Windows refuses the rules**: nothing is shown as on, the menu says so, and it is tried again every second.
- **Check for leaks** tries addresses that belong to nobody (192.0.2.53, 2001:db8::53), as an ordinary program. It asks no outside service.

Not covered:

- A browser with DNS over HTTPS of its own goes around the DNS rule, but inside the VPN. The server answers "does not exist" for
  `use-application-dns.net`, so Firefox uses the system's DNS unless told otherwise.
- Virtual machines, WSL and Hyper-V have their own way to the network, which these rules do not see.
- The first moment of a PC start, until Windows' own firewall service (the Base Filtering Engine) runs.
- A strange Wi-Fi can offer a proxy at a private address, and a program may use it while the devices at home are in reach. Switch on "Close the home
  network too" when you are not at home.
- A network that somebody shares, like `192.168.1.0/24`, is reached directly when the network that this PC is on has the same addresses. In a strange Wi-Fi that is somebody else's: switch on
  "Close the home network too" there.
- Names that a program asks everybody nearby for (mDNS, like `printer.local`) are not DNS, and a stranger on the same Wi-Fi can answer. "Close the home network too" stops that; the older
  ways to ask (LLMNR, NetBIOS) are always closed. A Wi-Fi with a sign-in page needs Disconnect first.
- Whoever can change files as the user who installs can swap the downloaded `.msi` before the question. Only a code-signing certificate closes this.

## Build

GitHub builds it (`.github/workflows/release.yml`). On a Windows PC with Git, the .NET 11 SDK and Visual Studio's C++ build tools:
`powershell -File windows-build.ps1 desktop-vX.Y.Z C:\some\tools\folder`. That puts fixed, checked versions of Go and WiX 7 into the folder,
installs nothing, and runs `build.sh`. The driver is the one that WireGuard's own Windows module pins; GitHub looks for a newer module every Monday.

- `installer/app.wxs` is the source of the `.msi`. Never change its `UpgradeCode`: Windows knows the product by it. There is no `MajorUpgrade`: its own
  `Upgrade` table and `RemoveExistingProducts` after `InstallInitialize` keep a failed update from losing the old version.
- `installer/test.sh <file.msi> [published.msi]` tries it in Wine: install over the published version, start, the driver's signature, remove. Every version must pass.
- With `SIGN_CMD` set, `build.sh` has that program sign the service, the app and the `.msi`.

The licences of all parts are in `internal/payload/licenses` and under About.
