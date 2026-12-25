#!/bin/sh
# Try a finished installer in Wine: test.sh <file.msi> [published.msi]. It installs, over the published version when
# that is given, both programs are there and start, it
# goes away again, and the driver library in it carries WireGuard's own signature. Needs wine, xvfb,
# osslsigncode and msitools. Wine can not load the driver, so this says nothing about a real tunnel.
set -eu
work=$(mktemp -d)
# The root of WireGuard's signing certificate, from Microsoft's list of trusted roots. Linux ships only the
# roots for websites. When WireGuard changes to another one, this test fails and a person has to look.
cat /etc/ssl/certs/ca-certificates.crt "$(dirname "$0")/wireguard-signer-root.crt" >"$work/roots.pem"
cp "$1" "$work/new.msi" # msiexec takes a path that starts with / for an option
new=$(basename "$1" | sed 's/.*-\([0-9.]*\)-x64\.msi$/\1/')
old=
if [ -n "${2:-}" ]; then
  cp "$2" "$work/old.msi"
  old=$(basename "$2" | sed 's/.*-\([0-9.]*\)-x64\.msi$/\1/')
fi
cd "$work"
# Debian and Ubuntu keep wineserver out of the PATH.
PATH="$PATH:/usr/lib/wine:/usr/lib/x86_64-linux-gnu/wine"
export HOME="$work" WINEPREFIX="$work/p" WINEDEBUG=-all DISPLAY=:97
Xvfb :97 -screen 0 1100x800x24 >/dev/null 2>&1 &
screen=$!
clean() {
  wineserver -k 2>/dev/null || true
  wineserver -w 2>/dev/null || true
  kill "$screen" 2>/dev/null || true
  rm -rf "$work"
}
trap clean EXIT
fail() { echo "installer test: $*" >&2; exit 1; }

timeout 120 wineboot -i >/dev/null 2>&1 || fail "Wine did not start"
wineserver -w
versions() { wine reg query 'HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall' /s 2>/dev/null | tr -d '\r' | sed -n 's/.*DisplayVersion.* //p' | sort; }
if [ -n "$old" ]; then
  timeout 120 wine msiexec /i old.msi /qn || fail "installing the published version failed"
  versions | grep -qxF "$old" || fail "the published version $old is not listed after installing it"
fi
timeout 120 wine msiexec /i new.msi /qn || fail "installing failed"
versions | grep -qxF "$new" || fail "version $new is not listed after installing it"
if [ -n "$old" ] && versions | grep -qxF "$old"; then fail "version $old is still there beside $new"; fi
app=$(find "$work/p/drive_c/Program Files" -name '*Tray.exe')
[ -n "$app" ] || fail "the app is not there"
folder=$(dirname "$app")
service=$(find "$folder" -name '*.exe' ! -name '*Tray.exe')
[ -n "$service" ] || fail "the VPN service is not there"

dll=$(find "$folder" -name wireguard.dll)
if [ -z "$dll" ]; then fail "the driver library is not there"; fi
osslsigncode verify -CAfile roots.pem -TSA-CAfile roots.pem "$dll" >signature 2>&1 || { cat signature >&2; fail "the driver library's signature is not valid"; }
grep -q 'O=WireGuard LLC' signature || fail "the driver library is not signed by WireGuard"

wine "$app" >/dev/null 2>&1 &
sleep 10
wine tasklist 2>/dev/null | grep -qi "$(basename "$app")" || fail "the app does not stay open"
wineserver -k || true
wineserver -w || true
timeout 120 wine msiexec /x new.msi /qn || fail "removing failed"
[ ! -e "$app" ] || fail "the app is still there after removing it"
echo "installer test: ok, $new${old:+ over $old}"
