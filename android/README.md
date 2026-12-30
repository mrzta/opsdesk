# OpsDesk VPN for Android

It connects the phone to one OpsDesk server: scan the code that the server's web page shows. After that it switches the VPN on and off, chooses the exit node,
and shows its protection and the check for leaks. Everything else is on the server's web page. It also has a widget and a Quick Settings tile. WireGuard is the
official `com.wireguard.android:tunnel` library. What must never leak, and how, is in [`docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md).

## Install

Download `OpsDesk-VPN-<version>.apk` from the [newest release](https://github.com/mrzta/opsdesk-vpn/releases/latest) and allow the browser to install apps when Android asks. On a Galaxy phone Auto
Blocker (Settings, Security and privacy) has to be off meanwhile.

**Updates**: the app looks twice a day and when it is opened. Press **Allow installing** once. From Android 12 on it installs a new version by itself when GitHub has listed that very file for a day (as on Windows) and while the
app is not on the screen; before that, press **Update now**. It only takes a higher version from this repository that matches `SHA256SUMS`, and Android only
takes one that is signed with the same key. An update ends the app and with it the VPN for some seconds, so by itself it only installs while the VPN is off or Android blocks connections without VPN.

## What lets nothing past the VPN

Only Android can, with **Always-on VPN** and **Block connections without VPN** in its VPN settings: on Android an app that does not run can't hold anything. The first page asks for both until they
are on. Without them traffic goes past the VPN for a moment while it starts, while its settings or its exit node change, and while an update that you started is installed.

The app itself never opens the way: when the server does not answer, also the first time with a new invitation, nothing leaves the phone until it does or until you switch the VPN off. If another
VPN was on and worked before that invitation, the phone goes back to that one after half a minute. It does so by itself only when that starts at once, without looking up a name: on a hostile Wi-Fi
nobody answers for names, and the phone would be without any VPN. Otherwise it asks you.

## Invitations

The code on the server's web page is the one-time link of an invitation, `https://…/i/<token>#cert=<sha256>`, so scanning (`Scan.kt`) and pasting are the same (`Invitation.kt`):

- The app asks the server about the link, which does not use it up, and then the person. A link that something else opened the app with is a question first: no server hears from this
  phone before the person said yes.
- What stands after `#` is the server's own certificate. Only that one will do, also when Android trusts another, and nothing is sent to a server without it. A server behind a proxy makes links
  that name none: those only go to a server that Android trusts.
- Then `/api/v1/people/join` uses the link up and gives this phone its device: no name, no password, and the password of the person stays. A server from before 4.12 does not know that:
  there the app goes the way of a browser, which makes a new password and shows it once.
- The camera is CameraX and the reader is ZXing, both in the app: nothing is asked of Google's services, and no picture is kept.

The page of the invitation also has a link `opsdesk://join?server=…&name=…`, which opens the app with both filled in; it has no password, and no server is asked before the person presses Next.

Not there, compared with Windows and Ubuntu: sharing the network that the phone is on.

## What it keeps

The server's address and certificate, your name there, this phone's VPN settings and exit node, and a small log of what the app did, which only leaves the
phone when you copy or share the diagnostics. The VPN settings, with the private key, are encrypted with a key in the phone's keystore. All of it is left out
of backups. The password is never kept, and never sent: phone and server prove to each other that they know it (`Person.kt`).

## Build

GitHub builds, tests and signs it (`.github/workflows/release.yml`) and publishes it with the server. To build it yourself you need JDK 21 and the Android SDK
(`ANDROID_HOME`): `./gradlew :app:testDebugUnitTest :app:assembleDebug` here. `scripts/release-keys.ps1` says how GitHub gets the signing key.
