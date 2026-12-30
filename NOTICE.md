# Copyright and licence

Copyright (c) 2026 Zeshan Tariq, OpsDesk

OpsDesk VPN is free software: you can use it, change it and pass it on under the terms of the GNU Affero General Public License as published by the
Free Software Foundation, version 3 or, if you like, any later version.

It is passed on in the hope that it is useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE. See the licence for more: it is in LICENSE, and at <https://www.gnu.org/licenses/>.

The source code: https://github.com/mrzta/opsdesk-vpn

Additional permission under section 7 of the GNU Affero General Public License, version 3: if you change this program, or any work that covers it, by
linking or combining it with the Windows App SDK and WinUI, the .NET runtime, WebView2, wireguard.dll or wintun.dll (or changed versions of these), which
their makers pass on under terms of their own, you may still pass on the work that results. The Corresponding Source of such a work does not need to have
the source code of those parts.

Additional terms under section 7 (c) and (e): a changed version must not be presented as the original, and the licence gives no right to use the name
"OpsDesk" or its logo as the name or the logo of something else.

Parts made by others, such as WireGuard, dnsmasq, Caddy and the libraries it uses, keep their own licences. "WireGuard" is a registered trademark of
Jason A. Donenfeld.

## Carrying on without the owner

Nobody has to ask. The licence stays for every version that came out with it, and it can not be taken back. A fork needs:

- **A name and a logo of its own:** `desktop/brand`, `desktop/installer/app.wxs`, `snap/snapcraft.yaml`, the application ID in `android/app/build.gradle.kts` and `static/icon.svg`.
- **Keys of its own.** `scripts/release-keys.ps1` makes them and puts them in GitHub. Apps that people have already only take updates that are signed with the keys of this project, so they
  install the app of the fork once by hand.
- **A place of its own for the image and the releases:** `.github/workflows/release.yml`, `compose.yaml` and `docker/install.sh`.

The server moves with its backup (Settings, *Backup of the VPN*), so nobody has to set up their devices again.
