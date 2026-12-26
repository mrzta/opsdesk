# OpsDesk VPN for Android

A companion app for one OpsDesk server. It shows the Windows app's screens (the same
`frontend/desktop/` pages) in a WebView, and opens on a native **VPN** page that connects the phone and
works without a sign-in: connect, exit node, protection and check for leaks. Settings, **This phone** has
the app lock, Android Auto, app updates and sign-out. It also has a home-screen widget and a Quick Settings tile.

The app uses the same `/login` and `/api/v1` as the web interface, so the server needs nothing extra.
WireGuard is the official `com.wireguard.android:tunnel` library. The detailed architecture (packed
screens, bridge, certificate rule, storage, exit node, widget, tile, notifications, updates) and the
real-phone test plan are in [`docs/ANDROID.md`](../docs/ANDROID.md).

## Install or update

1. On the phone, open the repository's release page and download `OpsDesk-VPN-<version>.apk` from the
   newest finished `android-v...` release. Drafts and pre-releases are ignored.
2. Open the file and allow the browser to install apps when Android asks. On a Galaxy phone, Auto
   Blocker (Settings, Security and privacy) has to be off during the installation.
3. Open OpsDesk VPN and enter the server's address. A server with its own self-signed certificate
   shows a fingerprint: compare it with the certificate your browser shows before accepting it.

From 1.1.0 on the app updates itself (1.0.0 needs these steps once more). It looks at the release page
twice a day in the background and when it is opened (the open check is remembered for six hours). The
first time, press **Allow installing** and let it install apps. On Android 12 and newer it then installs
a new version while the app is not on the screen, or at once with **Update now**. Before Android 12,
Android asks each time and the background job cannot prompt: press **Update now** while the app is open.
An update keeps the sign-in and the VPN.

It only takes a finished `android-v...` release with a higher version, whose APK is named
`OpsDesk-VPN-<version>.apk` and matches `SHA256SUMS`, and Android only accepts it when it is signed
with the same key.

The installed app contains the same screens as the Windows app. They sign in and show all places
(Home, Devices, Updates, Docker, Security, Files, Passwords, Activity, Settings); the menu calls the
local place **This phone** instead of **This PC**.

## What it keeps

The server address, the accepted certificate fingerprint, the colour scheme, the session cookie,
this phone's VPN settings, whether the VPN should be on, the last known exit node, and small update
and notification flags. Also a log of what the app did (at most 1 MB), until your server has it. The session cookie and the VPN settings (including its private key) are
encrypted with a key in the phone's keystore; all of it is left out of backups. Never the password.
The server ends a session after 12 hours without use. The exact keys are in `docs/ANDROID.md`.

## Build

Needs JDK 21 or newer (Android Studio brings one), the Android SDK (`ANDROID_HOME`) and Node/npm for
the screens.

Run one release command from either shell:

```sh
cd android
sh build-release.sh
```

PowerShell:

```powershell
cd android
.\build-release.ps1
```

`npm run build:desktop` writes `desktop/internal/desk/page/dist/`, which the Gradle `PackScreens`
task packs into the APK as `assets/desktop/`. The app uses compile SDK 37, target SDK 36 and min SDK 26.
The release version comes from the commit (see Release); its three parts become the version
code. `opsdesk.releaseServer` and `opsdesk.releaseRepo` set where the updater looks for releases.

The release command checks that version against the newest local `android-v...` tag, builds the
screens, runs unit tests and release lint, builds the signed APK, checks `assets/desktop/index.html`,
verifies the APK signature, renames the APK and writes `SHA256SUMS`. It never uploads, tags or commits.

The signing key must be outside the repository. The command uses
`~/.opsdesk-android/signing.properties`, or the file named by `OPSDESK_ANDROID_SIGNING`, with
`storeFile`, `keyAlias` and `storePassword` (`storePassword` is also used for the key). The `storeFile`
path is relative to the properties file. **Keep a backup of that folder**: Android only installs an
update signed with the same key.

## Release

There is no Android release workflow; release by hand:

1. Check out the newest `main`. The version is that of the server and the Windows app for that commit; the
   release command works it out, so there is nothing to raise.
2. Build the signed release APK.
3. On GitHub (`opsdesk.releaseServer` / `opsdesk.releaseRepo`), add a release (not draft, not
   pre-release) with the tag `android-v<version>` and titled "OpsDesk VPN for Android <version>".
4. Upload the APK as `OpsDesk-VPN-<version>.apk` and its `SHA256SUMS`
   (`sha256sum OpsDesk-VPN-<version>.apk > SHA256SUMS`).
5. Try it first. Phones install it by themselves within a day; on Android 11 or older the install
   prompt needs the app open.
