#!/bin/sh
# deb.sh [amd64|arm64]: builds the app for a PC without a screen as a package for Debian and Ubuntu (packaging/deb, desktop/cmd/cli), and leaves
# OpsDesk-VPN-<version>-<arch>.deb in dist/. Needs Go and dpkg-deb.
set -eu
cd "$(dirname "$0")/.."
arch=${1:-amd64}
case $arch in amd64 | arm64) ;; *) echo "amd64 or arm64, not $arch" >&2; exit 1 ;; esac
version=$(cat .github/version)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/root
doc=$root/usr/share/doc/opsdesk-vpn
mkdir -p "$root/DEBIAN" "$root/usr/bin" "$root/usr/lib/opsdesk-vpn" "$root/usr/lib/systemd/system" "$root/usr/share/man/man8" \
  "$root/usr/share/bash-completion/completions" "$doc/licenses" dist

(
  cd desktop
  export CGO_ENABLED=0 GOOS=linux GOARCH="$arch"
  flags="-s -w -X wintray/internal/core.Version=$version"
  go build -trimpath -buildvcs=false -ldflags "$flags" -o "$root/usr/bin/opsdesk-vpn" ./cmd/cli
  go build -trimpath -buildvcs=false -ldflags "$flags" -o "$root/usr/lib/opsdesk-vpn/opsdesk-service" ./cmd/linuxservice
  cp "$(go env GOROOT)/LICENSE" "$doc/licenses/go"
  # of every module that is in one of the programs
  go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' ./cmd/cli ./cmd/linuxservice | sort -u | while read -r m dir; do
    [ -n "$m" ] || continue
    text=$(find "$dir" -maxdepth 1 -iname 'LICENSE*' | sort | head -n 1)
    [ -n "$text" ] || { echo "no licence: $m" >&2; exit 1; }
    install -m 644 "$text" "$doc/licenses/$(echo "$m" | tr / _)"
  done
)

cat NOTICE.md LICENSE > "$doc/copyright"
install -m 644 packaging/deb/opsdesk-vpn.service packaging/deb/opsdesk-vpn-follow.service packaging/deb/opsdesk-vpn-update.service \
  packaging/deb/opsdesk-vpn-update.timer "$root/usr/lib/systemd/system/"
install -m 644 packaging/deb/completion "$root/usr/share/bash-completion/completions/opsdesk-vpn"
sed "s/@VERSION@/$version/" packaging/deb/opsdesk-vpn.8 | gzip -9n > "$root/usr/share/man/man8/opsdesk-vpn.8.gz"
install -m 755 packaging/deb/preinst packaging/deb/postinst packaging/deb/prerm packaging/deb/postrm "$root/DEBIAN/"
find "$root" -type d -exec chmod 755 {} +
find "$root/usr/share" -type f -exec chmod 644 {} +
size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
sed -e "s/@VERSION@/$version/" -e "s/@ARCH@/$arch/" -e "s/@SIZE@/$size/" packaging/deb/control > "$root/DEBIAN/control"

out=dist/OpsDesk-VPN-$version-$arch.deb
dpkg-deb --root-owner-group -Zxz --build "$root" "$work/out.deb" >/dev/null
mv "$work/out.deb" "$out"
chmod 644 "$out"
echo "$out"
