# The installer

`app.wxs` is the source of the `.msi`. `brand/render.py` fills its `__MARKS__` from
`brand/brand.json` and writes the licence text and the two pictures; `build.sh` does the rest.

[Building](../README.md#building) says how. The result is `OpsDesk-VPN-1.3.0-x64.msi` and `SHA256SUMS`.

It is WiX 7 (free unless it earns you money and you take in US$10,000 a year or more), with these choices:

- no `MajorUpgrade`: the `Upgrade` table and `RemoveExistingProducts` after `InstallInitialize` keep a failed upgrade
  from losing the old version;
- service rights and restart-after-a-crash are set by the service's `--configure` step.

Never change `upgrade_code` in `brand.json` after a release: Windows knows the product by it.

## Silent

`msiexec /i OpsDesk-VPN-1.3.0-x64.msi /qn` installs; `STARTWITHWINDOWS=0`, `DESKTOPSHORTCUT=1` and
`INSTALLPARENT="C:\Program Files\Tools\"` change the options. `msiexec /x ... /qn` removes the
program and keeps the saved sign-in and VPN profile.

`test.sh <file.msi> [published.msi]` tries a finished installer in Wine: install (over the published version), start, the driver's signature, remove. Every version
must pass it before the desktop workflow publishes it.
