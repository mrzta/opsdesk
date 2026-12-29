# OpsDesk VPN for Android

It connects the phone to one OpsDesk server: type the server, your name and your password. After that it switches the VPN on and off, chooses the exit node,
and shows its protection and the check for leaks. Everything else is on the server's web page. It also has a widget and a Quick Settings tile. WireGuard is the
official `com.wireguard.android:tunnel` library. What must never leak, and how, is in [`docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md).

## Install

Download `OpsDesk-VPN-<version>.apk` from the [newest release](https://github.com/mrzta/opsdesk-vpn/releases/latest) and allow the browser to install apps when Android asks. On a Galaxy phone Auto
Blocker (Settings, Security and privacy) has to be off meanwhile.

**Updates**: the app looks twice a day and when it is opened. Press **Allow installing** once. From Android 12 on it installs a new version by itself while it
is not on the screen; before that, press **Update now**. It only takes a higher version from this repository that matches `SHA256SUMS`, and Android only
takes one that is signed with the same key.

## Invitations

The one-time link of an invitation (`https://…/i/…`) can be pasted instead of the server. The app asks the server about it, which does not use it up, and asks the person first when
nobody vouches for the certificate. Then it uses the link up, shows the password once and connects. The page of the invitation also has a link
`opsdesk://join?server=…&name=…`, which opens the app with both filled in; it has no password, and no server is asked before the person presses Next (`Invitation.kt`).

Not there, compared with Windows and Ubuntu: sharing the network that the phone is on.

## What it keeps

The server's address and certificate, your name there, this phone's VPN settings and exit node, and a small log of what the app did, which only leaves the
phone when you copy or share the diagnostics. The VPN settings, with the private key, are encrypted with a key in the phone's keystore. All of it is left out
of backups. The password is never kept, and never sent: phone and server prove to each other that they know it (`Person.kt`).

## Build

GitHub builds, tests and signs it (`.github/workflows/release.yml`) and publishes it with the server. To build it yourself you need JDK 21 and the Android SDK
(`ANDROID_HOME`): `./gradlew :app:testDebugUnitTest :app:assembleDebug` here. `scripts/release-keys.ps1` says how GitHub gets the signing key.
