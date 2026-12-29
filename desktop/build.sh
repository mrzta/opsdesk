#!/bin/sh
# build.sh [dev|desktop-vX.Y.Z]: builds the Windows installer (.msi) with the VPN service and the app in it.
# Runs on Windows in Git's own shell; windows-build.ps1 gets the tools and starts it. Settings (environment):
#   GO_BIN            the go program (default: go)
#   DOTNET, WIX       the dotnet program of the .NET SDK, and WiX 7's wix.dll
#   SIGN_CMD          a program that signs the one file it is given, run on the service, the app and the .msi
set -eu
cd "$(dirname "$0")"
fail() { echo "$*" >&2; exit 1; }
tag=${1:-dev}
version=${tag#desktop-v}
product=$version # Windows Installer takes numbers only
if [ "$tag" = dev ]; then product=0.0.1; else
  printf '%s' "$tag" | grep -qxE 'desktop-v(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){2}' || fail "the tag must be dev or desktop-vX.Y.Z, got: $tag"
fi
if [ ! -f "${DOTNET:-}" ] || [ ! -f "${WIX:-}" ]; then fail "DOTNET must be the dotnet program and WIX WiX 7's wix.dll"; fi

payload=internal/payload/files
stage=$(mktemp -d)
trap 'rm -rf "$stage" app_windows_amd64.syso "$payload/driver-license.txt" "$payload/app-license.txt"' EXIT

# Go fetches what it lacks. A connection that drops for a moment must not end the build.
again() {
  for wait in 10 30 60; do
    "$@" && return 0
    echo "that failed; trying again in $wait seconds"
    sleep "$wait"
  done
  "$@"
}
GO_BIN=${GO_BIN:-go}
again "$GO_BIN" mod download

# WireGuard's signed driver library, from WireGuard's own site. Its address and SHA-256 are the ones that WireGuard's
# Windows module pins for itself, and that module is checked against go.sum.
module=$("$GO_BIN" list -m -f '{{.Dir}}' golang.zx2c4.com/wireguard/windows | tr '\\' '/')
driver=$(grep -oE 'https://download\.wireguard\.com/wireguard-nt/[a-z0-9.-]+\.zip,[0-9a-f]{64}' "$module/Makefile") ||
  fail "WireGuard's Windows module no longer says which driver it uses"
again curl -fsSL -o "$stage/driver.zip" "${driver%,*}"
echo "${driver#*,}  $stage/driver.zip" | sha256sum -c - >/dev/null || fail "the driver library is not the pinned one"
"$SYSTEMROOT/System32/tar.exe" -xf "$(cygpath -w "$stage/driver.zip")" -C "$(cygpath -w "$stage")" wireguard-nt/bin/amd64/wireguard.dll 'wireguard-nt/LICENSE*'
cp "$stage"/wireguard-nt/bin/amd64/wireguard.dll "$stage/"
cp "$stage"/wireguard-nt/LICENSE* "$stage/driver-license.txt" # exactly one, or this fails
cp "$stage/driver-license.txt" "$payload/driver-license.txt"
cp ../LICENSE "$payload/app-license.txt"

again "$GO_BIN" run github.com/tc-hib/go-winres@v0.3.3 make --in winres.json --out app --arch amd64 --file-version "$product" --product-version "$product"
# No console: Windows then has none to make when the installer or the service manager starts it.
flags="-s -w -H windowsgui -X wintray/internal/core.Version=$version"
export GOOS=windows GOARCH=amd64 CGO_ENABLED=0
"$GO_BIN" build -trimpath -buildvcs=false -ldflags "$flags" -o "$stage/OpsDeskVPN.exe" ./cmd/service
"$GO_BIN" build -trimpath -ldflags "$flags" -o "$stage/OpsDeskTray.exe" .
# The window: a program of its own, with all that it needs beside it.
again "$DOTNET" publish window/OpsDeskWindow.csproj -c Release -nologo -v quiet -p:Version="$product" -o "$(cygpath -m "$stage")/window"
sign() { [ -z "${SIGN_CMD:-}" ] || "$SIGN_CMD" "$1"; }
sign "$stage/OpsDeskVPN.exe"
sign "$stage/OpsDeskTray.exe"
sign "$stage/window/OpsDeskWindow.exe"

# The owner of OpsDesk VPN accepted WiX 7's terms (its OSMF EULA) on 2026-12-23.
code=$(printf 'OpsDesk VPN %s' "$product" | sha256sum | sed -E 's/^(.{8})(.{4})(.{4})(.{4})(.{12}).*/\U\1-\2-\3-\4-\5/') # every version its own
package="OpsDesk-VPN-$version-x64.msi"
"$DOTNET" "$WIX" build -nologo -acceptEula wix7 -arch x64 -pdbtype none -intermediatefolder "$stage/obj" \
  -d "Version=$product" -d "Product=$code" -d "Stage=$(cygpath -m "$stage")" -out "$package" installer/app.wxs
sign "$package"
