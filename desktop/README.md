# OpsDesk VPN for Windows

The app for 64-bit Windows PCs, installed with `OpsDesk-VPN-<version>-x64.msi`. It is this PC's VPN, and it shows your
server's page. The installer asks for administrator rights once; using the VPN afterwards needs none.

## The window

One window with two WebView2 views:

- **The server's page** (`frontend/desktop/`, built into `desktop/internal/desk/page/dist/`): devices, exit nodes and settings. It opens the
  server's own address under `/desktop/` and signs in there. The Android app packs the same files, so `npm run build:desktop` in
  `frontend/` comes before either build.
- **This PC's VPN** (`desktop/internal/window/`): on and off, the exit node, protection, updates and settings, on a private local
  origin with its own strict CSP. The page's button sends one fixed word to open it; no VPN data or command crosses that bridge.

When OpsDesk is not set up or cannot be reached, the VPN view fills the window and keeps working. The VPN never depends on the
server's page or the window.

Closing the window only hides it; the tray icon keeps the VPN's menu. The app says so when the VPN stops working and when it is back.
The window uses Microsoft Edge WebView2, which is part of Windows 11. Its private browser folder is `%LOCALAPPDATA%\OpsDesk\window`; the
server page's is `%LOCALAPPDATA%\OpsDesk\browser`. If WebView2 is missing or too old, the full tray menu comes back with one line saying why.

Code: tray and window in `desktop/internal/ui/`, the server page's bridge in `desktop/internal/desk/`, icons in `desktop/internal/ui/icons/`.

## The VPN

The app makes the VPN connection itself; the WireGuard app is not needed. It uses WireGuard through
WireGuard's own Windows library and signed driver. How it works and who may do what: [VPN.md](VPN.md).

- **New PC**: in OpsDesk press **Add a device** and choose the code for the Windows app. Type the address and the
  one-time code (15 minutes, one use) into the app. This only works where the PC can open that address. If it
  cannot, choose **Import a file** and pick the WireGuard `.conf` you were given. That is enough: the VPN is on, and
  signing in to a server can come later.
- **New server**: paste the code its installer showed (`OPSDESK1...`) as the one-time code and leave the address empty. It holds the
  VPN's settings, the server's address and its certificate (`docker/first-device` makes it, `internal/vpn/wire/code.go` reads it).
- **PC that uses the WireGuard app**: with a token that may manage this PC, the setup window opens by itself after
  installing. **Not now** is remembered; **Use this app for the VPN...** in the menu
  opens it at any time. While the PC is offline the window waits and goes on by itself. The old tunnel is stopped, the new one tested for 30 seconds, and only then made final. If
  anything fails the old one comes back. WireGuard is not uninstalled; other tunnels are not touched.
- **One window** does all of this: it lists the steps with their state, says what goes through the VPN before you
  start, and asks again only when the server wants more than that. Cancel or closing it keeps the old connection.
- **Menu**: Connect and Disconnect (remembered over a restart), last contact and data used.
- **Protection** in the menu, and in the setup window when it is done. A tick means that it is in place now:
  - **DNS leak protection** (on at first): this PC looks up names only at your server, and does not use IPv6 around the VPN. While
    the VPN is down no name can be looked up; Disconnect gives the normal DNS back.
  - The internet is always closed when the VPN drops and all traffic goes through it. **Close the home network too** (off at first) puts
    printers and other devices at home out of reach as well. When only some networks go through the VPN, this switch is
    **Block the internet when the VPN drops**.
  - **Check for leaks** tries it out and shows one line. Disconnect, stopping the service and uninstalling lift everything.
- The server cannot send more traffic through the VPN than you agreed to without the app asking you first.
- Uninstalling removes the service, its network adapter, key and rules. Windows' shared WireGuard driver
  stays, because the WireGuard app may use it too.

## Download and verify

1. Download the `.msi` and `SHA256SUMS` from the matching `desktop-v*` release.
2. On the PC, open PowerShell and run:

   ```powershell
   Get-FileHash .\OpsDesk-VPN-1.3.0-x64.msi -Algorithm SHA256
   ```

3. Compare the result with the line in `SHA256SUMS`. Do not run the file if the values differ.

Windows may warn that the publisher is unknown because the file has no code-signing certificate. The
warning does not need a security setting to be changed.

## Install, repair and remove

Run the `.msi`: welcome, licence, options (**Start with Windows** on, desktop shortcut off, the folder
inside Program Files), then **Install**, with one question from Windows. The last page offers to open the
app. It installs for everyone on the PC, with one Start menu shortcut and one entry in Installed apps.
The Windows user who ran it is the one who may use the VPN.

**Coming from 1.2.x** (the app that installed itself): run the `.msi` once by hand; the old app cannot
fetch it. At its first start the new app removes the old copy, its shortcut and entries, and keeps the
token, settings and VPN profile.

**Coming from OpsDesk Preview** (the earlier full app): its settings (the server address and window place)
are taken over from `%LOCALAPPDATA%\OpsDesk Preview` before the window starts, a running old copy is closed,
its browser sign-in is moved beside the new window data before the first page starts (only when no new one
exists), and the old per-user app is removed quietly in the background with its own uninstaller, without an
administrator question. Its data folder goes only after the settings were saved in this or an earlier start. A
failure is written to the log and tried again at the next start; nothing is shown twice.

Run the `.msi` again, or choose **Modify** in Installed apps, to **Repair** or **Remove**. A newer version
installed over this one keeps everything; an older one is refused.

Removing takes away the program, the service, its rules and the shortcuts, and switches the VPN off
first. It asks whether to remove the saved sign-in, settings and VPN profile too; they stay unless you
say yes. After removing for good, revoke the connected app in OpsDesk under **Settings, Security**.

Without windows: `msiexec /i OpsDesk-VPN-1.3.0-x64.msi /qn` (options: [installer/README.md](installer/README.md)).

## Connect

Without a token the app opens the same window. Enter the OpsDesk HTTPS address, for example `https://10.8.0.1:8090`, and a
one-time code or a connected app token from **Settings, Security**. For a
self-signed certificate, compare the SHA-256 shown in the window with the certificate details shown by
the browser before choosing **Yes, use it** to pin it.

The tray shows the VPN, the server and the exit node. **About** shows the app and server versions.

## Exit node

**Exit node** in the menu lists **None** and each exit node that is up, with a tick on the current one. It
needs a token that may choose the exit node, made for this PC and used from its VPN address. The tick moves
only when the server confirms the change, and a notification says where your internet leaves now; a failed change is
reported with its reason and never retried. The line **Internet: through ...** always shows the current way, and says when that exit does not answer. If this PC so far
sent only VPN traffic, the app says that its VPN config must be loaded again.

## Updates

There is one update path: the VPN app's. The old full app (OpsDesk Preview) updater and installer are gone.
The app asks OpsDesk what the newest release is at start and once a day. **Check for updates** on Settings
looks right away (the server otherwise looks every hour at the feed its
image was built with: `APP_FEED`), and install through the same path.
**Install updates by itself** is on by default. A release is installed only if the `.msi`'s `.sig` matches
the public key built into the app (`internal/update/pubkey.txt`), its SHA-256 matches and its version is
newer. The download goes over https without the OpsDesk token (system certificates, not the pin). The app
hands the file to the VPN service, which checks it again on its own copy and installs it without a
question. The VPN and its protection rules pause for a few seconds while the service is replaced. If the
installation fails, Windows Installer keeps the old version and the app says why. With an empty `pubkey.txt` updates are off and the menu says so. The screens are
built into the program; updating them without pausing the VPN is planned.

Every push to `main` publishes the app with the number OpsDesk itself has at that commit.
The release workflow signs when the secret `DESKTOP_SIGN_KEY` is set (without it the app does not update itself); `pubkey.txt` explains
how to make the pair.

## Remove

Use **Disconnect...** under Settings, This app. It deletes the token from Windows Credential Manager and the local
settings. Also revoke the connected app under **Settings, Security**. To remove the app itself, use
Windows Settings, Apps (see "Install, repair and remove" above).

## Building

On a Windows PC with Git: `powershell -File windows-build.ps1 desktop-vX.Y.Z C:\some\tools\folder`. It puts Go, Python and
WiX 7 and the .NET it runs on (fixed versions, checked) in that folder, installs nothing, and runs `build.sh` in Git's shell. That builds
the service and the app, fetches WireGuard's driver library from download.wireguard.com, stops unless its
SHA-256 is the one in `build.sh`, and packs them into the `.msi` ([installer/README.md](installer/README.md)).
The page (`frontend/desktop/`) must be in `desktop/internal/desk/page/dist` before the Go build: run `npm run build:desktop` in `frontend/`.
That version and hash are the ones the official `golang.zx2c4.com/wireguard/windows` module (v1.1.1,
`build.bat`) pins for itself; the module is checked by `go.sum`. Every Monday `.github/workflows/wireguard.yml` looks for
a newer WireGuard, builds and tests the app with it, and opens a pull request; merging it publishes nothing by itself. With `SIGN_CMD` set, that program signs the
service, the app and the `.msi`.

**Another brand**: change `brand/brand.json` (every name, `id` and `upgrade_code` must differ, so that two
brands can live on one PC) and add `brand/icon.ico` before building. Names are fixed in the build; nothing on
the PC or the server can change them. `accent` colours the installer's pictures.

**Pictures of the setup window**: `OpsDeskTray.exe --show-setup STATE` draws it with made-up data, touches nothing and
connects to nothing. STATE is `ready`, `offline`, `working`, `wider`, `failed`, `done` or `connect` (a new PC).

## Licences of what is shipped

About shows all texts. They are in `internal/payload/licenses`; the driver's comes from its own zip.

| Part | Licence |
|---|---|
| `wireguard.dll` 1.1 (WireGuardNT, unchanged, signed by WireGuard LLC) | WireGuard's licence for prebuilt binaries, in the zip |
| `golang.zx2c4.com/wireguard/windows`, `golang.zx2c4.com/wireguard`, and the shortened copy in `internal/vpn/firewall` | MIT |
| Go, `golang.org/x/sys`, `golang.org/x/crypto`, `golang.org/x/text` | BSD 3-Clause |
| `github.com/wailsapp/go-webview2` 1.0.23 (the window's link to WebView2) | MIT |

"WireGuard" is a registered trademark of Jason A. Donenfeld. This app uses WireGuard; it is not made or
approved by the WireGuard project.

## Real-PC checks

The VPN part first; do these with another way to reach the PC and the server:

- The window: this PC's VPN stays usable while OpsDesk is not set up, unreachable or signed out; turning it on and off, choosing the exit
  and the kill switch work; closing hides; left click and tray **Open OpsDesk**; a notification opens its place.
- From OpsDesk Preview: settings and sign-in come over, the old per-user app leaves without an administrator
  question, its data folder goes only after the takeover; a failure is logged and tried next start.
- The setup window: each `--show-setup` state at 100% and 200% scaling, dark (also with Windows set to light) and high contrast; Tab, Enter and Esc;
  moved to a screen with another scaling.
- Install over an older version with the WireGuard tunnel stopped: the window opens, says that the PC is offline, and goes on
  when the tunnel is switched on. After the administrator question it is in front, or its taskbar button flashes.
- Cancel and the X during the test: the old connection is back and the app says so.
- The installer: every page, Change folder (also one outside Program Files), Cancel, Repair, Remove, `/qn`
  install and removal, and a downgrade.
- From a 1.2.x copy: the old folder, shortcut, entries and service are gone; token, settings and VPN profile stay.
- A self-update with the VPN on: no question, the new version comes back, the VPN reconnects.
- Take over a running WireGuard tunnel: one administrator question, connection back within a minute, the old
  tunnel stopped and no longer starting with Windows, other tunnels untouched.
- The same with the server's web page stopped during the test, and with the PC switched off during the test:
  the old tunnel comes back by itself.
- Restart: connected before sign-in. Disconnect, restart: stays disconnected.
- Sleep and wake; Wi-Fi to cable to phone hotspot; a changed address behind the server's name.
- The server stopped: no internet, with and without **Close the home network too**. Disconnect, uninstall: internet back each time. With
  only some networks through the VPN: no internet only with **Block the internet when the VPN drops** on (after 3 minutes).
- Nothing through the server with a direct exit: record the server's own network card (`tcpdump -ni eth0 not port 51820`) while a new PC
  connects, chooses an exit, changes it, sleeps, loses it and updates: nothing of this PC's internet or DNS is in it until **Your server** is chosen.
- DNS leak protection: `nslookup example.com 192.168.1.1` (your router) fails at once, normal names resolve without a delay, also with the server stopped and started
  again. **Check for leaks** says the same. An IPv6 network: `curl -6` fails at once, web pages do not wait.
- End the service in Task Manager: it is back within seconds and so are the rules. `netsh wfp show filters` lists none after Disconnect.
- Restart with both on: nothing gets out before the VPN is up, DHCP works, and the VPN finds the server by name.
- Another VPN product, a company's name rules, a Wi-Fi with a sign-in page, WSL and Docker Desktop beside it.
- One-time code on a new PC, at home and from outside; a wrong and a used code; a `.conf` import.
- Exit node change from OpsDesk: a question appears when more traffic would go through the VPN.
- A second Windows user cannot use the VPN menu; Windows 10 and 11; antivirus and SmartScreen reactions.
- Uninstall keeping and removing the saved data: service, adapter and `Program Files` folder gone.
- Windows Start menu launch and tray icon visibility on light and dark taskbars.
- Healthy, warning, critical and offline icons at 16, 20, 24, 32 and 48 pixels.
- First connection, self-signed certificate comparison and pinning.
- Trusted certificate connection and a certificate changed or refused token.
- Menu status and exit-node lines; the notice when the VPN stops working and when it is back.
- Open OpsDesk in its own window with the server's web interface switched off: sign in, sign out, change an exit node.
- Start with Windows, off by default, with the real registry state.
- Disconnect, credential deletion and server-token revocation instructions.
- Quit, and running only one tray copy at a time.
- Exit node: tick, notification with the exit's name, pages that reconnect at once, greyed reason, failure message, the new-config question.
- Update: a signed release installs and restarts; a broken one rolls back;
  Start with Windows still works; SmartScreen or antivirus does not block the new file.
