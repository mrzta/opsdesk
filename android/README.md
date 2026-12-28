# OpsDesk VPN for Android

A companion app for one OpsDesk server. It shows the Windows app's screens (the same
`frontend/desktop/` pages) in a WebView, and opens on a native **VPN** page that connects the phone and
works without a sign-in: connect, exit node, protection and check for leaks. Settings, **This phone** has
the app lock, Android Auto, app updates and sign-out. It also has a home-screen widget and a Quick Settings tile.

The app uses the same `/login` and `/api/v1` as the web interface, so the server needs nothing extra.
WireGuard is the official `com.wireguard.android:tunnel` library. What must never leak, and how, is in
[`docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md).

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

The installed app contains the same page as the Windows app: your devices, exit nodes and settings.

## What it keeps

The server address, the accepted certificate fingerprint, the session cookie,
this phone's VPN settings, whether the VPN should be on, the last known exit node, and small update
flags. Also a small log of what the app did, which only leaves the phone when you copy or share the diagnostics. The session cookie and the VPN settings (including its private key) are
encrypted with a key in the phone's keystore; all of it is left out of backups. Never the password.
The server ends a session after 12 hours without use.

## Build and release

GitHub builds, tests and signs the app (`.github/workflows/release.yml`) and publishes it with the server. To build it
yourself you need JDK 21, the Android SDK (`ANDROID_HOME`) and Node: `npm run build:desktop` in `frontend/` makes the
screens that go into the APK, then `./gradlew :app:testDebugUnitTest :app:assembleDebug` here.

Android only installs an update that is signed with the same key: `scripts/release-keys.ps1` says how GitHub gets it.
