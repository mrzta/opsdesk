# OpsDesk VPN for Android: how it works

The Android app has two parts:

- **The screens** are the same `frontend/desktop/` screens as the Windows app, running in a WebView
  at `<server>/desktop/`. They talk only to `/api/v1` and are built into the APK as assets.
- **Two native Compose pages** over the screens. **VPN** is the first page: the phone's WireGuard
  tunnel, the exit node choice, protection and the leak check. **This phone** (Settings, This phone)
  has the account, app lock, passkey, Android Auto, notifications and the app update. Both work
  without the server and without a sign-in.

The home-screen widget and Quick Settings tile use the same native VPN state. The app uses the same
`/login` and `/api/v1` as the web interface, so the server needs nothing extra. `android/README.md`
covers installing, building and releasing.

## The packed screens

`frontend/desktop/` is built with `npm run build:desktop` (`tsc --noEmit && vite build -c
vite.desktop.config.ts`, with `base: "/desktop/"`) into `desktop/internal/desk/page/dist/`. That folder
is not in git; `.keep` keeps the directory present.

The Gradle task `PackScreens` (`android/app/build.gradle.kts`) runs for every Android variant and
copies `desktop/internal/desk/page/dist/` into the APK's `assets/desktop/` (excluding `.keep`). A
release build fails if `dist/index.html` is missing or empty and tells you to run `npm ci && npm run
build:desktop` in `frontend/`; a debug build falls back to `desktop/internal/desk/page/dist-placeholder/`.

At runtime `Desk` (`Desk.kt`) creates a WebView and loads `<server>/desktop/` (or the place it was on
before). `Desk.Client.shouldInterceptRequest` serves every `/desktop/...` request from
`assets/desktop/` and never from the network. `/desktop/` and `/desktop/app/...` map to
`index.html` (`/desktop` without the slash is 404); paths with empty segments, dot segments or
backslashes are 404; every asset response has
`Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and the same strict CSP as the Windows app
(`DeskFilesServed.CSP`, in `DeskNav.kt`). Only `GET` and `HEAD` are allowed. Requests to the same origin
outside `/desktop/` (for example `/api/...`, `/api/stream` and `/api/terminal/...`) go to the server;
requests to any other origin are answered 403. `blob:` and `data:` URLs are left to the page.

Navigation is restricted by `DeskNav` (`DeskNav.kt`, the same rules as `desktop/internal/desk/nav/nav.go`):

- `/desktop/` and `/desktop/...` load in the WebView (a page that goes to `/app` or `/app/...` is sent
  back to `/desktop/`).
- `/login`, `/login/...`, `/static/...`, `/manifest.webmanifest` and `/setup` are allowed.
- Everything else is refused unless the person tapped an `http` or `https` link, which opens the
  phone's browser. `javascript:`, `file:`, `intent:` and other schemes are always refused.
- Only the exact server origin (scheme, host and port) is allowed; `%2e`/`%2f`/`%5c`, backslashes and
  NUL bytes in paths are refused.

The WebView has JavaScript and DOM storage on, file and content access off, mixed content never,
third-party cookies off, geolocation off, no multiple windows, no automatic JavaScript windows and no
service workers (`ServiceWorkerController` blocks network loads). JavaScript alerts, confirms and
prompts are cancelled; the screens use their own dialogs. A render-process crash recreates the page
without closing the app or the VPN (`onRenderProcessGone`). The web view must support
`WEB_MESSAGE_LISTENER` and `DOCUMENT_START_SCRIPT`; otherwise `DeskScreen` shows a plain message and
offers the VPN page.

The page also gets a document-start script (`Desk.SCRIPT` in `Desk.kt`). It provides the
`window.chrome.webview` object the screens expect (`postMessage`, `addEventListener`,
`removeEventListener`) over two WebView message listeners, `opsdeskHost` and `opsdeskFiles`. It also
catches downloads made by the page: anchors with `download` (or `/api/v1/files/...` same-origin
links), blobs made with `URL.createObjectURL` (sent in 384 KiB base64 pieces), and forms posted to
`/api/v1/files/...`. `DeskFiles` saves them to the phone's Downloads through MediaStore on Android
10+, or the public Downloads folder with `WRITE_EXTERNAL_STORAGE` on older versions; blobs named as
an APK/APKS/APKM/XAPK/AAB are refused. File chooser requests go to Android's document picker; only
`content:` URIs from other apps are returned. The result is shown as a Toast; the file name is
cleaned and shortened to 120 characters.

### The bridge

`opsdeskHost` and `opsdeskFiles` are added for the exact server origin only, and accepted only from
the main frame when `from.url` is a `/desktop/` path with no dot segments or backslashes
(`DeskNav.mayTalk`). `DeskBridge` (`DeskBridge.kt`) parses one flat JSON object with a hand-written
parser: unknown fields, duplicate fields, wrong types, non-string values (apart from booleans) and
overlong text are refused.

Page to app messages:

- `note` (`id`, `title`, `body`, `open`, `urgent`) and `unote` (`id`) for notifications. `open` is
  `#/` or `#/m/<device id>` only (the same rule as `notify.ts`). At most 10 notes a minute
  (`DeskBridge.Limiter`).
- `busy` (`on`): the page has an open terminal or a transfer/upload running; automatic updates wait.
- `session` (`on`): signed in or out in the screens; the app saves or clears the session cookie.
- `offline` (`on`): the live stream has been down for 30 s; `off: true` makes the app check again.
- `scheme` (`id`): one of the ten colour schemes; remembered for the first frame after a restart.
- `update` (`do`: `state`, `check` or `install`): the version row at the foot of the menu asks the app
  to check or install.
- `vpn` (no field) or `vpn` with `open: "pc"`/`"away"`: open this phone's native page, or close it.

App to page message is `{"host": {...}, "update": {...}}` every time the phone VPN state, native
section or update row changes (`DeskBridge.host`). The host object always has `vpn: true` and
`kind: "phone"`; `up` is whether the tunnel is up; `section` is `"vpn"`, `"pc"` or `""`. The update
object has `version` (`BuildConfig.VERSION_NAME`) and `state`/`next`/`text` exactly as the Windows
version row expects.

`kind: "phone"` in `frontend/desktop/bridge.ts` and `shell.tsx` changes the words, the icons and the
bottom bar, not the screens. The bar has **VPN**, **Devices**, **Docker**, **Updates** and **More**;
More has **Overview** (the Home of the other apps), **VPN server** (the server's network page),
**Proxmox**, **Security**, **Files**, **Passwords**, **Activity** and **Settings**. The host message's
`section` says which native page to open: `"vpn"` is the first page, `"pc"` is Settings' **This phone**
row, `""` is none. The page beneath stays
loaded, with accessibility and focus covered (`Desk.cover`).

## Certificate and sign-in

The address form accepts `https` only; a bare host or IP defaults to port 8090, and a pasted URL
without a port keeps 443 (`Address.normalize`). Plain `http` is refused with a hint to use `https`.
A redirect to another origin is reported as **Moved** and put in the address form; the app never
follows it automatically. The password is only sent to `/login` in the app's own server and is never
stored.

The certificate rule:

- If Android's system trust validates the certificate (including the host name), no pin is stored
  (`pin` is null). The WebView and the native HTTP client use Android's normal checks.
- Otherwise the connection fails before anything is sent; `Tls.look` opens a connection to
  `<address>/api/health` with a trust manager that records the leaf certificate and refuses it. The
  app shows **Is this your server?** (or **The certificate has changed** when a previous pin existed)
  with the SHA-256 fingerprint in uppercase colon-separated form. After **It matches, continue**, the
  fingerprint is saved and the app checks `<address>/login` again before saving the server.
- With a pin, `Api` uses `Tls.Pinned`: it accepts only the leaf certificate with that SHA-256
  fingerprint and checks `checkValidity()`; its `HostnameVerifier` also checks the pinned
  fingerprint instead of the host name. The WebView's `onReceivedSslError` proceeds only for the same
  origin, the stored pin and a leaf certificate that is valid; any other SSL error cancels and sends
  the app back to the certificate screen (or reports that the certificate is no longer valid when no
  new fingerprint can be read). `clearSslPreferences()` is called before loading.
- **Known gap:** a pinned connection checks only the leaf fingerprint and its validity. It does not
  check the chain, the certificate's names/host name or revocation, and a publicly trusted
  certificate leaves `pin` null, so a later change to another publicly trusted certificate is not
  noticed. The app's own update download (`Updater`) uses Android's system trust, not the server pin,
  as on the Windows app.

Sign-in happens in the screens' sign-in page (`/desktop/` loads `/login` or the sign-in screen in the
web app). The page reports `session` to the app. `MainViewModel` keeps a native `Api` for **This
phone** with the newest `opsdeskvpn` cookie read from the WebView's `CookieManager`; `DeskCookies`
seeds the WebView cookie from the encrypted store only when the WebView has none. Native requests set
`X-CSRF-Token` on `/api/` POSTs and `/logout`, do not follow redirects and treat 401 as signed out.
The server session cookie is Secure, HttpOnly, SameSite=Lax and ends after 12 hours without use.
Signing out clears the cookie from the store and the WebView, posts `/logout` best effort, and leaves
this phone's VPN as it is.

## What it keeps

All preferences are app-private and excluded from cloud backup and device transfer
(`android:allowBackup="false"`, `android:fullBackupContent="false"`, `res/xml/no_backup.xml`).

`SessionStore` (`SessionStore.kt`), SharedPreferences file `server`:

- Plain: `address`, `pin`, `scheme`, `asked_notes`, `vpn_client`, `vpn_on`, `update_checked`,
  `update_found`.
- Encrypted: `session` (the session cookie) and `vpn` (the complete WireGuard settings, including its
  private key). Both are sealed with AES-256-GCM (12-byte random IV prepended, Base64 NO_WRAP) using a
  256-bit key in AndroidKeyStore under alias `session`. If the key is gone or the value cannot be
  decrypted, the value reads as null (sign in or set up again). The password is never stored.

`PhonePrefs` (`PhonePrefs.kt`), SharedPreferences file `phone`: `notif_asked`,
`connected_since_ms`, and `exit_for_<client>` (the last known exit node per device name). Exit names
are not secret; `vpn_client` and `vpn_on` are plain too. The WireGuard private key and the cookie are
the encrypted values.

`MainViewModel` also remembers the current page address in memory for the next WebView and saves the
cookie to `SessionStore.server` when the page reports a session; `WidgetExitActivity` saves a renewed
cookie after a widget exit change.

## The VPN page

`PhonePage.kt`, `FirstPage.kt` and the rules in `FirstLogic.kt` (words, speed, attention; tested in
`PhoneRulesTest`). One column, max 760 dp wide, without boxes. The app opens on it; Back leaves the
app. From top to bottom:

1. **OpsDesk VPN** and the button that opens **This phone**.
2. The round button with its ring, the state (**Not set up**, **Not connected**, **Connecting…**,
   **Connected**, errors) and one line about it. A green ring means the server answers.
3. **Going out through** (off: **Will go out through**) opens the exit list: **Your server** first, then
   each exit node and whether it answers, a check on the current one, and what happens when it stops
   answering, from the device's own setting on the server.
4. **Speed**, only while connected, from the tunnel's counters, and **Websites see**.
5. **Protection and settings**: the connection facts, DNS, Always-on VPN and Block connections without
   VPN (read from WireGuard's `GoBackend` on Android 10+ while the tunnel runs), the check for leaks
   (`PhoneLogic.evaluateLeaks`, no external probe), start with Android, set up again, import and remove.
6. **… need attention**, only when something does; it opens the Overview.

Without a VPN on the phone the page offers **Set up from your server** and **Import a WireGuard file**.

### Android Auto

Android Auto can't reach the car through a VPN. `CarRule.kt` adds its app
(`com.google.android.projection.gearhead`) to WireGuard's `ExcludedApplications` each time the VPN
starts, on every path (`Vpn.ready`); the saved settings stay as they are. It does so only when the app is
installed, and leaves settings with `IncludedApplications` alone. The switch **Android Auto works outside
the VPN** is on by default; changing it while the VPN is on connects again. Android's Block connections
without VPN also blocks apps outside the VPN, so it can still stop Android Auto. To check: with the VPN
on, `ip rule` on the phone lists every app's number in the VPN except Android Auto's.

## This phone

Settings, This phone, or the button at the top of the VPN page. It shows, from top to bottom:

1. **Account**: the server's address, who is signed in if known, **Change server** and **Sign out**
   (with its confirmation; sign-out keeps this phone's VPN). The passkey line has **Add a passkey**,
   or one plain sentence why it can't be added and a button that helps: **Change server** for an IP
   address or hand-accepted certificate, **Open fingerprint settings** when no fingerprint or face is
   set up, **Sign in** when not signed in, or **Connect to OpsDesk** before a server is chosen.
2. **Fingerprint or face**: the lock switch (or why it can't be used).
3. **Notifications**: alert notifications, with **Allow notifications** when Android does not show
   them, or **Mute for 1 hour**/**Until tomorrow (8:00)**/**Unmute**. On Android 13+ the request is
   asked once; **Not now** is remembered in `PhonePrefs`.
4. **This app**: version, update status, **Allow installing**/**Install <version>**/**Check for
   updates**, **Install updates by itself**, and **About** (version, what is stored and the WireGuard
   trademark note).
5. **Diagnostics**: **Copy** and **Share** the state of the app and VPN as text, without keys or
   passwords.
6. **OpsDesk server**: server name and version, connection state, certificate (checked by Android or
   its accepted fingerprint), and **Open this phone in OpsDesk** when it is a known device.
7. **Devices**, **Open alerts** and **Recent alerts**, opening their places in the screens.
8. **Remove**: **Forget OpsDesk…** and **Uninstall…**.

Without sign-in the page still works: setup and remove, connect/disconnect, protection, leak check,
updates, change server and about. The exit row explains that you must sign in to choose another exit
node.

### Setting up and importing

`PhoneSetupDialog` offers:

- **Add this phone**: a device name (default from `Build.MODEL` via `Vpn.clientName`: lowercase,
  non-alphanumerics to `-`, at most 15 characters, must contain a letter and not be `server`), a choice
  of **All traffic** (`full`) or **Only the home network** (`split`), then `clients.add` followed by
  `clients.get_config` and `Vpn.setUp`. Turning the VPN on for the first time asks Android's VPN
  permission (`VpnService.prepare`).
- **Or take over an existing device**: loads `devices.list` and lists non-managed devices; choosing
  one asks **Use <name> on this phone?** ("One device works in one place at a time...") and then loads
  `clients.get_config` and calls `Vpn.setUp`. It does not call `clients.add`.
- **Import a WireGuard file (.conf)**: reads at most 64 KiB through Android's document picker, parses
  it with WireGuard's `Config.parse`, shows the file name-derived device name (editable), traffic
  type and DNS servers, then stores the settings locally with `Vpn.setUp`. This is local only: it does
  not create or take over a server device. If the chosen name does not match a server device, the
  exit row says this device cannot choose an exit node.

`Vpn.setUp` stops an active tunnel, saves the encrypted settings, resets the connection clock and
clears the remembered exit for the device. `Vpn.forget` (**Remove from this phone**) stops the tunnel
and clears the local client and settings; the server device stays. It does not call `clients.remove`.

### The exit node

`ExitController` (`PhoneExit.kt`) reads `links.list` and sends `links.set_exit`, using only this
phone's own client name:

- `links.list` is filtered to nodes with `exit: true`, and parsed into node name, alive/lost,
  devices, `exits`, `fallback`, `home`, `dns` and `devices`. `links.set_exit` returns
  `device`, `node` and `new_config`.
- The row shows **Internet goes out through ...** with the server's status: through an exit,
  connecting, blocked because the exit is not answering, "Out through this server (full VPN)",
  "Straight out from the device; only VPN traffic comes here", or "This server". A lost or missing
  exit hides the server's DNS state; a fallback shows "Out through this server until <node> answers
  again". If the node list is empty or the device is not in `links.list.devices`, the row says why it
  cannot choose.
- The picker puts **This server** first, then exit nodes sorted lost/not-yet-answering/name, with the
  current ticked as **In use**. A current exit that is no longer offered is kept as **<name> (gone)**.
- Choosing an exit that would switch a split-tunnel phone to all traffic (the server says the device
  is `full: false`, or the local settings are `SPLIT`), or one that is not reachable, first shows a
  confirmation warning. The warning combines both reasons.
- `links.set_exit` is sent exactly once per choice (`{device, node}`); it is never retried after a
  timeout or network drop. The app then re-reads `links.list` with short retries (up to about 10 s)
  so the screen shows what the server actually chose, not what was tapped.
- If the answer has `new_config: true` (the server rewrote a split client's AllowedIPs to
  `0.0.0.0/0,::/0`), or a later `links.list` shows the device is `full` while the phone's saved
  settings are `SPLIT`, the app fetches `clients.get_config` with retries and calls
  `Vpn.replaceSettings(..., reconnectIfWanted = true)`: while the VPN is on it reconnects with the new
  settings, and if applying fails it restores the previous tunnel and keeps the previous settings.
  The result line says whether the internet now goes out through the node and whether the VPN settings
  were updated, or what failed.
- `links.list` is reloaded when the page resumes and when the picker opens (without the automatic
  settings reload on the picker path); the last known exit name is stored in `PhonePrefs` per client
  so the row and widget can show something before the server answers. The widget's
  `WidgetExitActivity` uses the same `ExitController` and `ExitPickerDialog`, including the split/all
  traffic and unreachable confirmations and result dialog.

The server's `links.set_exit` operation also supports `fallback` (send through this server or block
when the exit is silent); the Android app does not send `fallback`, so the fallback setting stays as
it is on the server and is only displayed.

### VPN tunnel

`Vpn` (`Vpn.kt`) wraps WireGuard's official `com.wireguard.android:tunnel` (`GoBackend`, tunnel name
`opsdesk`). It parses settings with `Config.parse` before storing; errors become plain messages. It
tracks `PhoneVpn` state (client, on, busy, server answered, error, last handshake, connected since,
rx/tx bytes, traffic summary, DNS servers, Always-on and lockdown flags) and updates the tile and
widget on every state change. `look()` asks `GoBackend.getStatistics` for the latest handshake, bytes
and Android flags; `answered` is true when a handshake is newer than 180 s (the server's online
limit). On API 29+ Always-on and Block connections without VPN come from `GoBackend.isAlwaysOn` and
`isLockdownEnabled` while the tunnel is up; failures show "Not known".

`listenForAlwaysOn` sets `GoBackend.setAlwaysOnCallback { switch(true) }`. `RestoreReceiver`
(`BOOT_COMPLETED` and `MY_PACKAGE_REPLACED`) calls `Vpn.restore()`, which starts the tunnel again only
when `vpn_on`/`vpnWanted` is true and Android no longer needs VPN permission. Turning the VPN off
records the wish as off, so a restart stays disconnected. Settings are never exposed to the screens;
`PhoneLogic.parseConfigSummary` only reads non-secret fields (traffic type, DNS, AllowedIPs, MTU,
keepalive, peer count) for display and leak checks.

## Widget and Quick Settings tile

`WidgetVpnProvider` (`WidgetVpnProvider.kt`) is an exported AppWidgetProvider, but `onReceive` only
passes the standard `APPWIDGET_*` actions in its allowlist to `super`. `WidgetActionReceiver` is not
exported and accepts only the package-scoped toggle action `uk.devops.opsdesk.WIDGET_TOGGLE`. The
widget shows:

- State text and dot: **Set up in the app**, **Off**, **Connecting**, **On**, **No answer** (after 15 s
  with no `answered` or a stale/none handshake), or **Turning off**, with accessibility descriptions.
- A button: **Set up** (opens the app), **Turn on**/**Turn off**, or **…** while busy. On Android
  before 12 it asks the app to open the VPN permission when needed. Tapping the state area always
  opens the app.
- A wide layout from 240 dp (`WidgetLogic.WIDE_MIN_WIDTH_DP`): on Android 12+ two RemoteViews sizes
  are supplied (110 dp and 240 dp), on older versions `OPTION_APPWIDGET_MIN_WIDTH` decides. The wide
  layout adds a divider and an exit row showing the last known exit (**Out through <node>**, **Out
  through this server**, or **Exit node: tap to choose**). Tapping it opens the transparent
  `WidgetExitActivity` dialog described above.

The widget has no periodic update (`updatePeriodMillis="0"`); it refreshes from `Vpn` state changes,
`RestoreReceiver`, after widget actions and after the exit dialog changes something. Its layouts use
the day/night widget colours and 48 dp touch targets; the app's adaptive colours are used on Android
12+.

`VpnTile` (`VpnTile.kt`) is the Quick Settings tile. It listens to `Vpn.phone` while the panel is open
and shows active/inactive plus a subtitle on Android 10+ (**Not set up**, **One moment**,
**Problem**, **Connected**, **Connecting**, **Off**). Tapping does nothing while busy; if not set up
or VPN permission is missing it opens the app; otherwise it toggles the tunnel. The app requests
tile updates when the tunnel state changes (`TileService.requestListeningState`).

## Notifications

The screens' `notify.ts` watches attention items while connected to a host and sends `note`/`unote`
messages through the bridge (up to three individual, one "N things need you" above three). `Notes`
(`Notes.kt`) posts them as Android notifications:

- Two channels: **Urgent alerts** (`IMPORTANCE_HIGH`) and **Other updates** (`IMPORTANCE_DEFAULT`),
  both private on the lock screen.
- Text is trimmed and clipped (title 120 characters, body 500); the public lock-screen version says
  only "Urgent alert. Unlock to view." or "New update. Unlock to view."
- Notification IDs are the first four bytes of SHA-256 of the message id (positive, never 0), so a
  new message replaces the old one; `unote` cancels it.
- Notification permission (`POST_NOTIFICATIONS`, Android 13+) is requested once after the first
  successful sign-in (`SessionStore.askedNotes`); **This phone** also has its own notification card
  using `PhonePrefs.notificationPermissionAsked`, and **Not now** remembers that answer.
- Tapping a notification opens `MainActivity` with a validated place (`#/` or `#/m/<device id>`); the
  app sets the WebView's hash or holds it until the page is ready. The intent extra is checked again
  in `DeskBridge.knownPlace`.

## Updates

`Updater` (`Updater.kt`) looks at `BuildConfig.RELEASE_SERVER` (`https://github.com`) and
`BuildConfig.RELEASE_REPO` (`mrzta/opsdesk`), set by `opsdesk.releaseServer` and
`opsdesk.releaseRepo` in `android/gradle.properties`:

- `GET https://api.github.com/repos/<repo>/releases?per_page=50` (a Gitea server: `<server>/api/v1/repos/<repo>/releases?limit=50`) over HTTPS with Android's system trust (no app
  token, no server pin). Only tags starting `android-v` with a three-part numeric version, not draft
  and not pre-release, with assets named exactly `OpsDesk-VPN-<version>.apk` and `SHA256SUMS`, are
  considered. The newest version higher than `BuildConfig.VERSION_NAME` wins; a lower or equal one is
  ignored.
- The APK is downloaded from `<server>/<repo>/releases/download/<tag>/<asset>` (at most 100 MiB) and
  its SHA-256 is compared with the matching line of `SHA256SUMS` (at most 4 MiB; `*` prefix allowed).
  The file is checked with `PackageManager.getPackageArchiveInfo`: same package name and a higher
  `versionCode` (3-part version to `a*1_000_000 + b*1_000 + c`), then handed to `PackageInstaller`.
- On Android 12+ the session asks for no user action (`USER_ACTION_NOT_REQUIRED`); after the one-time
  **Allow installing** permission (`canRequestPackageInstalls`), Android installs it. On older Android
  `STATUS_PENDING_USER_ACTION` is only followed when the app is on screen; if nobody is looking, the
  session is abandoned and the update is offered again when the app is opened. The Android package
  manager still accepts the file only when signed with the same key as the installed app.
- `UpdateJob` (`Background.kt`) is a persisted JobScheduler job with network required, every 12 hours;
  when it runs it checks with `now = true` and installs only if `allowed()` and not `onScreen` and not
  `busy` (screens set `busy` for terminals/transfers). `MainActivity.onStop` schedules a one-off job
  after 60 s if an update is known, allowed and not busy. Opening the app calls `check()` (cached for
  6 hours) and shows `Version` in the menu; checking from the **This app** card or the version row uses
  `now = true`.
- An update keeps the app's SharedPreferences and WebView cookie; `RestoreReceiver` handles
  `MY_PACKAGE_REPLACED` and restores the VPN when it was wanted. `UpdateReceiver` reports failure,
  including a blocked install (Galaxy Auto Blocker hint) and a generic Android failure.

## The log

`AppLog` (`AppLog.kt`; rules and file in `LogRules.kt`, tested in `LogTest.kt`) keeps what the app did in
`noBackupFilesDir/log/lines`, one JSON line each, at most 1 MB; the oldest lines go first. It sends them to the
app's own server with `logs.send` (Activity, Logs), with the same session and certificate check as the rest.

- What: app started, Android's own reasons for the last ends of the app (Android 11+, not those of the WebView's
  helpers), VPN on, off and why, no answer and back, tunnel errors, exit node chosen or failed, update available,
  installed or refused (with Android's status), signed in, signed out, sign-in ended, and crashes.
- A crash is written to `log/crash` in the handler, then Android's own handler runs; it is sent at the next start.
  Only the kinds of fault and the places in the code, never the messages: those can hold addresses and file names.
  R8 does not rename anything (`proguard-rules.pro`), so that the places can be read.
- Never: passwords, codes, cookies, keys, VPN settings, visited addresses, names of Wi-Fi networks and files.
  `LogRules.clean` also takes addresses, paths and keys out of texts that come from Android or Java.
- When: at most once a minute, two seconds after an error (also at most once a minute), and after a failed call after 1, 2,
  4, 8 and then every 15 minutes, or sooner when the VPN server answers again or someone signs in. A failed call is
  not logged. Nothing wakes the phone for it: it goes while the app runs, and at the end of `UpdateJob`.
- Lines go away when the server has them. A 401 stops sending until there is another session; `not_found` (a server
  without a log) for 6 hours. Another server or **Forget OpsDesk** clears the log; signing out keeps it.
- The session cookie the server sends back is not kept, so sending does not make a sign-in last longer.

## Build and release

Build from the repository root:

```sh
cd frontend
npm ci
npm run build:desktop
cd ../android
./gradlew :app:testDebugUnitTest :app:lintRelease :app:assembleRelease
```

Needs JDK 21 or newer (Android Studio brings one) and the Android SDK (`ANDROID_HOME`). The screens
must be built first (`npm run build:desktop` above); a release build fails without them, and a debug
build uses the "Screens not built" placeholder if they are missing. The app uses compile SDK 37
(target SDK 36, min SDK 26), arm64-v8a and x86_64 only, and `versionName` from `opsdesk.version`,
which the release command sets from the commit (the default is in `android/gradle.properties`).

Signing: the release build is signed when `~/.opsdesk-android/signing.properties` exists (or the file
named by `OPSDESK_ANDROID_SIGNING`) with `storeFile` (relative to that properties file), `keyAlias`
and `storePassword` (used for both store and key). Without it the release APK is unsigned. **Keep a
backup of that folder**: Android only installs an update signed with the same key.

`.github/workflows/release.yml` builds, signs and publishes the APK once `RELEASE_HERE` is `yes`. By hand:

1. Check out the newest `main`: the release command takes the version from the commit, the same as the
   server and the Windows app.
2. Build the signed release APK (`app/build/outputs/apk/release/`).
3. On GitHub (`opsdesk.releaseServer`/`opsdesk.releaseRepo`), create a release (not draft, not
   pre-release) with tag `android-v<version>` and title "OpsDesk VPN for Android <version>".
4. Upload the APK as `OpsDesk-VPN-<version>.apk` and a `SHA256SUMS` file with its SHA-256
   (`sha256sum OpsDesk-VPN-<version>.apk > SHA256SUMS`).
5. Try it on a phone first: existing phones update themselves within a day (the background job runs
   twice a day; older Android needs the app open when the install prompt appears).

The updater points at `https://github.com/mrzta/opsdesk`; change `opsdesk.releaseServer` and
`opsdesk.releaseRepo` in `gradle.properties` before building if the repository moves.

## Test plan by hand, on a real phone

Start with a phone signed in to a server that has at least one reachable exit node and one that can
be stopped or is not answering, and set up the phone on the **VPN** page. The exit node comes first.

1. Connect the VPN with the round button; confirm it says **Connected** with a green ring, the tunnel is on in
   Android's VPN settings and the device is online in OpsDesk.
2. With no exit chosen, confirm **Going out through** says **Your server**.
3. Tap the exit row: the list has **Your server** first, then the exit nodes and whether they answer, with a
   check on the current one, and says what happens when it stops answering.
4. Choose a reachable exit node; confirm the row changes only after the server confirms and the
   server's Network page shows the same exit; the VPN stays on.
5. Open a page that shows the public IP in the phone's browser: it is the exit node's; choose **Your
   server** and confirm the IP returns to the server's without disconnecting the VPN.
6. Choose a node marked Not answering or Connecting; confirm the warning; Cancel keeps the current
   exit; repeat and choose it, and confirm the row/result says the internet is blocked or connecting
   as the server reports; return to the reachable exit.
7. On a phone set to **Only the home network** (split), choose an exit node: confirm the
   warning that all internet traffic will go through the VPN; accept, and check Traffic becomes All
   traffic and the VPN reconnects with the browser using the exit.
8. Take the chosen exit node down or switch it off on the server: the row shows "not answering, so
   its internet is blocked" (or "until it answers again" when fallback home is on); restore it and
   confirm the row recovers.
9. Sign out from Settings, **This phone**, **Account**; confirm the question, the exit row
   says "Sign in to choose another" and the VPN stays on; sign in again in the screens and confirm
   exit choices work again.
10. Change this phone's exit from the server's Network page; return to the **VPN** page and confirm the
    row updates, and that a split-to-full change shows the VPN settings were updated while the VPN
    stays on.
11. Place the wide VPN widget on the home screen; its exit row shows the last known exit; tap it,
    choose another exit in the same dialog, and confirm the widget updates. Change the exit on the **VPN**
    page and check whether the widget updates too (it should; note if it does not).
12. Tap the widget's status area to open the app; tap its button to disconnect and reconnect; check
    Off/Connecting/On/No answer/Turning off text, dot, accessibility description and disabled **…**
    while busy.
13. Resize the widget to the small width: no exit row, button still toggles; add the Quick Settings
    tile and check Connected/Connecting/Off/Problem subtitles; tap it to toggle; with VPN permission
    missing it opens the app.
14. Remove the VPN under **Protection and settings**: confirm the server device remains, the page says **Not set up**,
    the widget says **Set up in the app** and the tile says **Not set up**; set up again.
15. Test **Set up on this phone**: add a new device with All traffic and with Only the home network;
    take over an existing device and confirm the warning; import a `.conf` file, check its traffic/DNS
    summary, and confirm it works locally; check an imported name with no server device cannot choose
    an exit.
16. With the VPN on, restart the phone: it returns connected. Disconnect, restart: it stays off.
    Switch between Wi-Fi and mobile data while connected: it reconnects and keeps the exit.
17. Sign in with a wrong password, with a 2FA code and a recovery code, and with a passkey if set up;
    under Settings, **This phone**, **Account** check **Add a passkey** (or the sentence why
    not and its button), then sign out and in again; confirm the screens load at `/desktop/` and the
    bottom bar has VPN, Devices, Docker, Updates and More (Overview, VPN server, Proxmox, Security,
    Files, Passwords, Activity, Settings, status, version).
18. Back from a screen ends on the VPN page, and Back there leaves the app. Back from Settings,
    **This phone** returns to Settings, or to the VPN page when it was opened there.
19. Check Settings shows **This phone** and there is no "This PC" wording anywhere on the phone. In a real
    car: Android Auto connects while the VPN is on, wired and wireless.
20. At 360, 400 and 600 px width (and large font), open Dashboard, VPN/exits, Devices/detail, Docker,
    Updates, Security, Files, Passwords, Activity and Settings: no sideways scroll, controls at least
    44 px, inputs 16 px, long names readable, nothing only by hover/right-click/drag, sheets and
    dialogs above the bottom bar/safe area.
21. Files: choose and upload a file from Android's picker; download a file and see it in Downloads
    with the Toast; download a page-made blob (zip); confirm a blob named `.apk` is refused; cancel a
    picker and confirm nothing is saved.
22. Open a terminal, type, paste/copy, rotate the phone and send the special keys; while it or an
    upload is open check that an available update does not install; close it.
23. Contact the server while signed out/offline: the strip offers **Try again**;
    the **VPN** page still connects, disconnects, checks leaks and shows Protection without sign-in.
24. Open Protection: DNS matches the saved settings; Always-on and Block connections without VPN
    show On/Off on Android 10+ while running (Not known otherwise); **Open VPN settings** opens the
    Android VPN screen.
25. Run **Check for leaks** with the VPN on: DNS, IPv6 and Routes lines and a plain result appear;
    with the VPN off it says to turn it on; turn the VPN off after a check and note whether the old
    report stays on screen.
26. On Android 13+, first sign-in asks for notifications once; deny it and check whether **This
    phone** asks again with its own card; allow it and confirm the card is gone; check the app's
    notification setting in Android.
27. Trigger a test alert/item on the server: an urgent notification appears, lock-screen text stays
    generic, tapping opens Home or the device page, resolving it removes it, and more than three new
    items show one "N things need you" notification; confirm no more than 10 notes a minute.
28. Publish a signed release with a higher version on the release page; the menu version row shows
    Update to <version> and the This app card **Update now**; press it, allow installing apps the first
    time, and confirm the new version installs (on Android 12+ also with the app closed) and keeps
    sign-in and VPN.
29. With airplane mode on, **Check for updates** says it could not reach the release page; a release
    with a bad checksum, an older version, a draft/pre-release or a different signing key is not
    offered/installed; on Android 11 or older confirm only **Update now** while open asks to install.
30. On a self-signed server, check the fingerprint screen (Cancel returns, It matches loads); change
    the server certificate and confirm **The certificate has changed** and no data loads until
    accepted; on a publicly trusted certificate confirm no fingerprint screen appears.
31. End the session elsewhere (sign out everywhere or let 12 hours pass unused): the screens ask to
    sign in, the strip says the VPN works without it, the VPN stays up, and the exit row asks to sign
    in again.
32. Lock the phone, wait, unlock; rotate while on a long screen, terminal or upload; check the bars,
    keyboard and safe areas, and confirm the VPN stays connected throughout.
33. Tap an external link in a screen: it opens in the phone's browser only after the tap; a
    non-tapped redirect to another origin is refused; a link to `/app/...` comes back to `/desktop/`.
34. Force-stop the app while the VPN is on and reopen it: the VPN state appears, the last screen and
    settings remain; check the Android VPN notification/key icon and disconnect from Android's VPN
    settings if needed.
35. On a clean install (or after clearing data) check the signed release APK contains
    `assets/desktop/index.html`, reports the expected version, and that a release build without
    `npm run build:desktop` fails with the build message.

## Server paths in the WebView

`DeskNav.forServer` (`DeskNav.kt`) allows only the paths the packed screens and sign-in need:
`/api/`, `/login` and `/login/...`, `/logout`, `/setup`, `/static/...`, and
`/manifest.webmanifest`. The WebView can therefore load the API and server-owned sign-in/static pages;
it cannot turn an arbitrary same-origin path into a new frame. `/app/...` is rewritten to the packed
`/desktop/app/...` screen, `/desktop/...` stays packed, and non-tapped external links are refused.
This is the Android counterpart of the Windows navigation rules.

## Phone-only platform bridges

`DeskMore*.kt` supplies the WebView capabilities Android otherwise restricts:

- Downloads and page-created blobs go through `DeskFiles` to Downloads; Android file-picker results
  return as `content:` URIs only.
- The native dialogs replace cancelled `window.alert`, `window.confirm`, and `window.prompt` calls.
- Clipboard read/write, the sensitive-clipboard flag, wake lock, printing, Web Share, external
  `mailto:`/`tel:`/`http:`/`https:` links after a tap, and WebAuthn policy are handled by Android
  with strict validation.
- `window.open` keeps same-origin terminal/file work inside the app where possible. Folder uploads,
  passkeys on self-signed/IP servers, and unsupported Android features use the limits or plain
  refusal described elsewhere in this document.

## App-icon shortcuts

The app icon's dynamic menu (`Shortcuts.kt`) has **Turn on/Turn off VPN**, **Exit node**, **Alerts**,
and **VPN**. The VPN toggle opens
permission or setup when needed; Exit node opens the native exit picker; Alerts opens the attention
list; VPN opens the first page. Launchers that do not support Android dynamic shortcuts simply
keep working without it.

## Phone-layout check

The normal check is `node check.mjs [base URL] [pictures]`; add `--phone` to run the real-phone layout
check at 360, 411 and 600 px:

```sh
cd frontend
node desktop/check.mjs --phone https://opsdesk.example.org:8090 phone-check
```

`check-phone.mjs` signs in when test credentials are supplied, visits the screen scenes in
`check-phone-routes.mjs`, takes a screenshot per scene and width, and fails on sideways overflow,
touch targets below 44 px, inputs below 16 px, unlabelled ellipsis, overlapping dialogs/tools, or
bottom navigation not fixed in the safe area. It also checks page/console errors and opening More.
The manual test plan above remains the required proof for actions and confirmations.

## Fingerprint, face and passkeys

- **Lock** (`Unlock.kt`, `UnlockAsk.kt`, `UnlockScreen.kt`): off until chosen, Android 9 and newer. The app is locked when it
  is opened anew and after a minute away. Android's own window asks for a strong fingerprint or face, or the phone's screen
  lock. "Sign in with password instead" signs out, so it is always a way in. The VPN, the tile, the widget's button and the
  icon menu's connect and disconnect work while the app is locked; the exit node window asks first.
- **Passkey** (`Passkey.kt`, `PasskeyPhone.kt`): the app is the page's browser and authenticator, because Android's own way
  needs a file from the server on the public internet, and OpsDesk is never put online. The key is an EC P-256 key in
  Android's key store, needs a strong fingerprint or face for every signature, and stops working when a fingerprint or face
  is added. The page never says who it is: the origin and the server's name come from the app.
- Passkeys need a server address with a name and a certificate that Android trusts by itself. Otherwise the app says why.
- Settings, **This phone**, **Account** shows **Add a passkey** when it can be added, or why not with a helpful button (**Change server** or **Open fingerprint settings**).
- Changing or forgetting the server deletes the passkey on the phone; remove it on the server too, in Settings, Signing in.
