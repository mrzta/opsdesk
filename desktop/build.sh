#!/bin/sh
# build.sh [dev|desktop-vX.Y.Z]
#
# Builds the Windows installer (.msi): the VPN service and the app, then the package that holds them.
# Runs on Windows in Git's own shell; windows-build.ps1 gets the tools and starts it. Settings (environment):
#   GO_BIN            the go program (default: go)
#   PYTHON            the Python program (default: python3)
#   DOTNET, WIX       the dotnet program and WiX 7's wix.dll
#   WIREGUARD_NT_ZIP  a driver zip that is already here; it must still have the pinned SHA-256
#   SIGN_CMD          a program that signs the one file it is given, run on the service, the app and
#                     the .msi
#   SCREENS           SHA-256 of the built screens handed over by the check job (otherwise they must
#                     already be in internal/desk/page/dist)
set -eu

cd "$(dirname "$0")"
tag=${1:-dev}
brand=brand
case "$tag" in
  dev)
    version=dev
    ;;
  desktop-v*)
    version=${tag#desktop-v}
    ;;
  *)
    echo "tag must be dev or desktop-vX.Y.Z, got: $tag" >&2
    exit 1
    ;;
esac

PYTHON=${PYTHON:-python3}
if [ ! -f "${DOTNET:-}" ] || [ ! -f "${WIX:-}" ]; then
  echo "DOTNET must be the dotnet program and WIX WiX 7's wix.dll" >&2
  exit 1
fi

# WireGuard's signed driver library, from WireGuard's own site. The version and the hash are the ones
# the official golang.zx2c4.com/wireguard/windows module pins for itself; change them together.
driver_url=https://download.wireguard.com/wireguard-nt/wireguard-nt-1.1.zip
driver_sha256=dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace

payload=internal/payload/files
stage=$(mktemp -d)
clean() {
  rm -f app.winres.json app.manifest.generated app_windows_amd64.syso \
    "$payload/driver-license.txt" "$payload/app-license.txt" screens.tar.gz
  rm -rf "$stage"
}
trap clean EXIT

if [ -n "${SCREENS:-}" ]; then
  "$PYTHON" -I ../packaging/parcel.py get desktop-screens "$SCREENS" .
  mkdir -p internal/desk/page/dist
  tar -xzf screens.tar.gz -C internal/desk/page/dist
  rm screens.tar.gz
fi
if [ ! -f internal/desk/page/dist/index.html ]; then
  echo "the screens are missing: npm run build:desktop in frontend/ puts them in internal/desk/page/dist" >&2
  exit 1
fi

icon=icons/app.ico
if [ -f "$brand/icon.ico" ]; then
  icon=$brand/icon.ico
fi
names=$("$PYTHON" -I brand/render.py "$brand/brand.json" "$version" "$icon" "$stage" | tr -d '\r')
exe=$(printf '%s\n' "$names" | sed -n 1p)
service=$(printf '%s\n' "$names" | sed -n 2p)
package=$(printf '%s\n' "$names" | sed -n 3p)
"$PYTHON" -I fetch-driver.py "$driver_url" "$driver_sha256" "$stage" "${WIREGUARD_NT_ZIP:-}"
cp "$stage/driver-license.txt" "$payload/driver-license.txt"
cp ../LICENSE "$payload/app-license.txt"

GO_BIN=${GO_BIN:-go}
flags="-s -w -X wintray/brand.built=$(base64 <"$brand/brand.json" | tr -d '\n') -X wintray/internal/core.Version=$version"
export GOOS=windows GOARCH=amd64 CGO_ENABLED=0

# Go fetches what it lacks. A connection that drops for a moment must not end the build.
again() {
  for wait in 10 30 60; do
    "$@" && return 0
    echo "that failed; trying again in $wait seconds"
    sleep "$wait"
  done
  "$@"
}
again "$GO_BIN" mod download

# No console: Windows then has none to make when the installer or the service manager starts it.
"$GO_BIN" build -trimpath -buildvcs=false -ldflags "$flags -H windowsgui" -o "$stage/$service" ./cmd/service

again "$GO_BIN" run github.com/tc-hib/go-winres@v0.3.3 make --in app.winres.json --out app --arch amd64

"$GO_BIN" build -trimpath -ldflags "$flags -H windowsgui" -o "$stage/$exe" .
if [ -n "${SIGN_CMD:-}" ]; then
  "$SIGN_CMD" "$stage/$service"
  "$SIGN_CMD" "$stage/$exe"
fi

# The owner of OpsDesk VPN accepted WiX 7's terms (its OSMF EULA) on 2026-12-23.
"$DOTNET" "$WIX" build -nologo -acceptEula wix7 -arch x64 -pdbtype none -intermediatefolder "$stage/obj" \
  -out "$package" "$stage/app.wxs"
if [ -n "${SIGN_CMD:-}" ]; then
  "$SIGN_CMD" "$package"
fi
sha256sum "$package" > SHA256SUMS
