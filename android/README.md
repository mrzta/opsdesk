# OpsDesk VPN for Android

The app for one OpsDesk server. It opens on a page of its own that connects the phone and works without a sign-in: on and off, the exit node, protection
and the check for leaks. Behind it are your server's devices, exit nodes and settings, the same page as in the Windows app (`frontend/desktop/`). It
also has a widget and a Quick Settings tile. WireGuard is the official `com.wireguard.android:tunnel` library. What must never leak, and how, is in
[`docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md).

## Install

Download `OpsDesk-VPN-<version>.apk` from the newest `android-v…` release and allow the browser to install apps when Android asks. On a Galaxy phone Auto
Blocker (Settings, Security and privacy) has to be off meanwhile. Then open the link that your server's installer showed, or type its address and
compare the check code with the one the installer showed.

**Updates**: the app looks twice a day and when it is opened. Press **Allow installing** once. From Android 12 on it installs a new version by itself while it
is not on the screen; before that, press **Update now**. It only takes a higher version from this repository that matches `SHA256SUMS`, and Android only
takes one that is signed with the same key.

## What it keeps

The server's address and certificate, the session cookie, this phone's VPN settings and exit node, and a small log of what the app did, which only leaves
the phone when you copy or share the diagnostics. The cookie and the VPN settings, with the private key, are encrypted with a key in the phone's keystore.
All of it is left out of backups. Never the password.

## Build

GitHub builds, tests and signs it (`.github/workflows/release.yml`) and publishes it with the server. To build it yourself you need JDK 21, the Android SDK
(`ANDROID_HOME`) and Node: `npm run build:desktop` in `frontend/` makes the screens, then `./gradlew :app:testDebugUnitTest :app:assembleDebug` here.
`scripts/release-keys.ps1` says how GitHub gets the signing key.
