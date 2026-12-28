# OpsDesk VPN for Windows

The app for 64-bit Windows PCs, installed with `OpsDesk-VPN-<version>-x64.msi`. It only reads from the
server, unless you choose an exit node or switch on managing (below). It is also the PC's VPN: the
installer asks for administrator rights once, and using the VPN afterwards needs none.

## The window

The Windows program is one app. The full server UI is kept in `frontend/desktop/` and built into
`desktop/internal/desk/page/dist/`. Its page supplies the normal side-menu places, including Updates,
Settings and the version row in the footer.

The same `frontend/desktop/` screens are also packed into the Android app (`docs/ANDROID.md`,
`android/README.md`), where they run in a WebView and report `kind: "phone"` instead of `"pc"` so
labels say **This phone**; the Windows-only VPN and This PC views are replaced there by the phone's
native **This phone** page. Building Android needs `npm run build:desktop` in `frontend/` first, just
as the Windows build needs the built `dist`.

The Windows-only VPN and PC pages are kept in `desktop/internal/window/` (`index.html`, `app.js`,
`app.css`, `state.go` and `window_windows.go`). There are no local tabs: in embedded mode one VPN page
contains status, internet facts, the exit node and Protection, while the local This PC section contains
start-up, alerts, management, address/server/token/certificate, app updates, About, Forget and Uninstall.
When the server cannot be reached and the full app is unavailable, every local section stays reachable
as it was before: VPN, Protection, Servers, Updates and Settings.

The local window code is in `desktop/internal/window/`; the main tray and bridge code is in
`desktop/internal/ui/`, the full-app WebView2 bridge is in `desktop/internal/desk/app/`, and the small
remaining settings store is in `desktop/internal/desk/store/`. Icons live in `desktop/internal/ui/icons/`
and `desktop/icons/app.ico` is the source icon for the program and its embedded window icon.

Open the program or its shortcut, or left-click the tray icon (a second start opens the running app's window).
It is one program: the full OpsDesk window (Home, Apps, Updates, Files, Passwords, Network, Activity, machines
and Settings) with **This PC's VPN** as the second place in the side menu. The entry exists only in the Windows
app, never on the website.

The window holds two WebView2 views. The full app's view opens the server's own address under `/desktop/` and
signs in as before. The VPN view is the VPN's own page on its private local origin with its own strict CSP. The
side menu entry sends the one fixed word "vpn"; no VPN data or command crosses that bridge. The host shows the
VPN view in the area right of the side menu and hides it again on any other place. When OpsDesk is not set up or
cannot be reached, the VPN view fills the window with a plain line saying so and a **Try again**; when signed out
it says "Sign in to use everything else." with **Sign in**, and if nobody has ever signed in on this PC while the
VPN is connected, the sign-in page opens directly. Turning the VPN on and off, choosing the exit and the kill
switch always work, also while the full app is still starting. The VPN never depends on the server or the window.

The tray menu keeps the VPN's entries and gets **Open OpsDesk**. Left click opens the window where it was last.
Closing the window only hides it, so notifications of both parts keep coming. Start with Windows stays quiet in
the tray. Notifications of both use one registration in the Windows action centre; each opens its own place.

The window uses Microsoft Edge WebView2, which is part of Windows 11. The VPN page is inside the program and
can reach nothing else: every other address, window, download, frame and permission is refused. It never gets a
token or key. Its private browser folder is `%LOCALAPPDATA%\OpsDesk\window`; the full app's is
`%LOCALAPPDATA%\OpsDesk\browser`. If WebView2 is missing or too old, the full tray menu comes back with one
line saying why, and the items below that say "in the menu" are there.

## The VPN

The app makes the VPN connection itself; the WireGuard app is not needed. It uses WireGuard through
WireGuard's own Windows library and signed driver. How it works and who may do what: [VPN.md](VPN.md).

- **New PC**: in OpsDesk open the PC's page, press + and **Connect with the app**. Type the address and the
  one-time code (15 minutes, one use) into the app. This only works where the PC can open that address. If it
  cannot, choose **Import a file** and pick the WireGuard `.conf` you were given; once the app has a token that
  may manage this PC, the file's key is replaced by one the PC made itself.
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
  - **Kill switch** (off at first): blocks the internet when the VPN drops. Printers and other devices at home may then be out of reach.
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
one-time code or a connected app token from **Settings, Security** (read-only unless you want managing). For a
self-signed certificate, compare the SHA-256 shown in the window with the certificate details shown by
the browser before choosing **Yes, use it** to pin it.

The tray shows server health, open alerts, devices and exit-node use. Its first line says what is wrong
("2 alerts"). Alerts, recent alerts (the last 10), device names and **Open this PC in OpsDesk** open the
matching page in the default browser. **Mute notifications** stops alert pop-ups for 1 hour or until 8:00
tomorrow. **About** shows the app and server versions.

## Exit node

**Exit node** in the menu lists **None** and each exit node that is up, with a tick on the current one. It
needs a token that may choose the exit node, made for this PC and used from its VPN address. The tick moves
only when the server confirms the change, and a notification says where your internet leaves now; a failed change is
reported with its reason and never retried. The line **Internet: through ...** always shows the current way, and says when that exit does not answer. If this PC so far
sent only VPN traffic, the app says that its VPN config must be loaded again.

## Updates

There is one update path: the VPN app's. The old full app (OpsDesk Preview) updater and installer are gone.
The app asks OpsDesk what the newest release is at start and once a day. **Check for updates** on the Updates page
and the version row in the window's sidebar look right away (the server otherwise looks every hour at the feed its
image was built with: `APP_FEED`), and install through the same path.
**Install updates by itself** is on by default. A release is installed only if the `.msi`'s `.sig` matches
the public key built into the app (`internal/update/pubkey.txt`), its SHA-256 matches and its version is
newer. The download goes over https without the OpsDesk token (system certificates, not the pin). The app
hands the file to the VPN service, which checks it again on its own copy and installs it without a
question. The VPN and its protection rules pause for a few seconds while the service is replaced. If the
installation fails, Windows Installer keeps the old version and the app says why. It never updates while a
job or terminal is running. With an empty `pubkey.txt` updates are off and the menu says so. The screens are
built into the program; updating them without pausing the VPN is planned.

Every push to `main` that changes the app publishes it with the number OpsDesk itself has at that commit (`packaging/next-version.py --desktop`).
The release workflow signs when the secret `DESKTOP_SIGN_KEY` is set (without it the app does not update itself); `pubkey.txt` explains
how to make the pair.

## Let OpsDesk manage this PC

Off until you switch it on in the tray and confirm. **Whoever controls OpsDesk can then control this PC**:
read, change and delete your files, run any command in a terminal, lock, restart and shut down.

It needs a connected app token with the **manage** scope, made for this PC (two-factor sign-in must be on).
The PC connects out to OpsDesk over HTTPS; nothing listens here and no firewall change is needed. It works
only while you are signed in, with your own rights: files, terminal, lock, restart and shut down never use
administrator rights. **Windows updates** are the one exception: OpsDesk can ask the VPN service (the only
part with administrator rights) to install updates. The service searches Windows Update itself, installs
only update ids you chose, accepts no driver or feature update unless you ticked it, downloads and installs
through Windows' own update agent, and never restarts the PC. The update work runs in a separate worker
process (a child of the same program file, below normal priority, ended with the service), never inside the
VPN service itself, so a Windows Update fault cannot stop the tunnel or its firewall rules. It runs one
install at a time, keeps going if the app is closed, and reports its progress; if the VPN drops, the result
reaches OpsDesk when the PC comes back. One failed update does not stop the others: the result says per
update what happened and the history shows for example "2 of 3 installed; KB... failed: ..."; Windows'
"succeeded with errors" counts as done with a warning. Without the VPN service, updates are shown but
installed in Windows' own settings; the app never installs the service for that and never asks for
administrator rights by surprise.

Windows Update is read in its own low-priority worker child (also a separate process, so a fault cannot
close the tray icon; at most five minutes): 10 minutes after starting,
every 12 hours, and when OpsDesk asks. It is skipped while on battery below 30 % or on a metered
connection, unless OpsDesk asks. The record is sent only while managing is switched on. The PC says when an
install starts and ends, and asks **Restart to finish** with **Later**; a restart asked for in OpsDesk gets a
2-minute notice and can be cancelled in the window or with Cancel restart in OpsDesk.

While a terminal is open or files are being changed the tray says so, and a terminal opening is always
announced. **Stop managing** cuts the connection, stops running jobs and kills open terminals at once. A new
token or a new certificate pin switches managing off until you confirm again.

Each job is written to `%APPDATA%\OpsDesk\agent.log` (512 KB, one older copy), with paths but without file
contents, terminal text or the token.

Limits: 4 jobs at once, 2 of them terminals; files up to 2 GB; deleting goes to the Recycle Bin and is
refused on drives that have none. Network paths, device names and alternate data streams are refused.
Replacing a file gives it the folder's default permissions.

### What the server sends and receives

Job inputs: `files.list|stat|read|mkdir|delete` `{"path"}`; `files.list` with `"path": ""` lists the
fixed and removable drives (never network drives) as `dir` entries named `C:`, `D:` and so on;
`files.read` may add `"offset"` for a range; `files.write` `{"path","size"?}`;
`files.rename` `{"path","to"}`; `term.open` `{"cols","rows"}`; `power.restart|shutdown` `{"delay"}` (30 to
86400 s); `updates.check` (now); `updates.install` `{"ids"}` (waiting update ids only). Data pieces are numbered from `seq=0`. Results: `files.list` gives `path` (with backslashes),
`truncated` and `entries` (`name`, `type` dir/file/link, `size`, `mtime`); `files.stat` gives one entry
flat with `path`; `files.read|write` give `size` and `sha256`; `term.open` gives `exit_code`. `hello`
gives `computer`, `edition`, `version`, `app_version`, `user`, `is_admin`, `restart_pending`. Metrics
use `host`, `cpu`, `mem`, `disk`, `processes` as for Linux, plus `network` `{"rx_bytes","tx_bytes"}`;
there is no temperature, load or services. `vpn` `{"dns","kill"}` says whether DNS leak protection
and the kill switch are in place, only when the app runs the VPN. The `updates` record (posted to
`/api/agent/updates` or as a part of metrics) has `checked`, `ok`, `error`, `edition`, `build`,
`restart`, `active_hours`, `waiting`, `recent`, `app`, `can_install` and `install` (state, done,
total, error, reboot, started, finished, ids). Hostile texts are cleaned and cut to 200 characters,
with at most 100 waiting and 50 recent updates.

The VPN service's pipe has one more fixed message: `updates` with `update_ids` only. It searches
again, takes only ids that are really waiting, refuses a driver or feature update that was not named,
and answers progress through the normal `status` message.

## Remove

Use **Disconnect...** under Settings, This app. It deletes the token from Windows Credential Manager and the local
settings. Also revoke the connected app under **Settings, Security**. To remove the app itself, use
Windows Settings, Apps (see "Install, repair and remove" above).

## Building

On a Windows PC with Git: `powershell -File windows-build.ps1 desktop-vX.Y.Z C:\some\tools\folder`. It puts Go, Python and
WiX 7 and the .NET it runs on (fixed versions, checked) in that folder, installs nothing, and runs `build.sh` in Git's shell. That builds
the service and the app, fetches WireGuard's driver library from download.wireguard.com, stops unless its
SHA-256 is the one in `build.sh`, and packs them into the `.msi` ([installer/README.md](installer/README.md)).
The screens (`frontend/desktop/`) are built into `desktop/internal/desk/page/dist` before the Go build: the
workflow builds them on the server and hands them to the Windows PC with `packaging/parcel.py` (`SCREENS`);
without `SCREENS`, `npm run build:desktop` in `frontend/` must have put them there already. The same
`dist` is packed into the Android app (`docs/ANDROID.md`), so build it before an Android release APK too.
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

- The combined window: this PC's VPN stays usable while OpsDesk is not set up, unreachable or signed out (VPN view
  fills the window, plain line and Try again or Sign in); while the full app is still starting and the VPN is off
  the VPN page fills the window; turning it on and off, choosing the exit and the kill switch work; on a PC with no
  earlier sign-in and the VPN connected, the sign-in page opens directly. One colour scheme follows the full app's
  choice in the VPN page, the start page, the title bars and after a restart.
  This PC's VPN appears as the second side-menu entry only in the app, opens right of the side menu and hides on
  any other place; closing hides; left click and tray **Open OpsDesk**; both kinds of notification open their place.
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
- Kill switch on, then the server stopped: no internet. Switch it off, Disconnect, uninstall: internet back each time. The same
  with only some networks through the VPN (after 3 minutes).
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
- Menu status, alerts, devices and exit-node lines.
- New-alert notifications in batches of up to three and one aggregated toast above three.
- Balloon click opens the matching alert.
- Open OpsDesk and its pages in the default browser.
- Start with Windows, off by default, with the real registry state.
- Disconnect, credential deletion and server-token revocation instructions.
- Quit, and running only one tray copy at a time.
- Managing: the consent box (No is the default), the greyed line for a "look" token, the terminal notification.
- Terminal: typing, resize, exit; Stop and Quit kill everything it started (check Task Manager).
- Files: list, read, replace, rename; delete lands in the Recycle Bin; a junction is removed without its target.
- Restart and shutdown notice, cancel, lock.
- Windows updates on a real PC: reading the update agent as the signed-in user without administrator
  rights (waiting list and last 50 history events), battery below 30 % and a metered connection skipped
  unless asked, and the record sent only while managing is on.
- Installing security, all or chosen updates through the VPN service: progress searching/downloading/
  installing n of m, a driver or feature update only when ticked, failure shown with Windows' own code,
  one run at a time, the app closed and reopened mid-run, and the result arriving in OpsDesk after the VPN
  drops and returns. Without the VPN service, no install button and the Windows Settings message.
- PC notifications when an install starts and ends; **Restart to finish** with **Later** never restarts
  without a yes at the PC; an OpsDesk restart gives a 2-minute warning and Cancel restart in the window.
- Metrics against Task Manager (CPU, memory, disks, network, top processes).
- Recent alerts, mute, About, Open this PC.
- Exit node: tick, notification with the exit's name, pages that reconnect at once, greyed reason, failure message, the new-config question.
- Update: a signed release installs and restarts; a broken one rolls back;
  Start with Windows still works; SmartScreen or antivirus does not block the new file.
