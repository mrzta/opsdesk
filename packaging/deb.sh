#!/bin/sh
# deb.sh [amd64|arm64]: builds the app for a PC without a screen as a package for Debian and Ubuntu (packaging/deb, desktop/cmd/cli), and leaves
# OpsDesk-VPN-<version>-<arch>.deb in dist/. Needs Go and dpkg-deb.
# deb.sh amd64 desktop: the package with the app with a window instead (desktop/gtk), as OpsDesk-VPN-Desktop-<version>-amd64.deb. It has the
# same service and the same update; the program for a terminal is in it only to do that update.
set -eu
cd "$(dirname "$0")/.."
arch=${1:-amd64}
case $arch in amd64 | arm64) ;; *) echo "amd64 or arm64, not $arch" >&2; exit 1 ;; esac
kind=${2:-terminal}
case $kind in terminal) name=opsdesk-vpn file=OpsDesk-VPN ;; desktop) name=opsdesk-vpn-desktop file=OpsDesk-VPN-Desktop ;; *) echo "desktop or nothing, not $kind" >&2; exit 1 ;; esac
version=$(cat .github/version)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/root
doc=$root/usr/share/doc/$name
mkdir -p "$root/DEBIAN" "$root/usr/bin" "$root/usr/lib/opsdesk-vpn" "$root/usr/lib/systemd/system" "$root/usr/share/man/man8" \
  "$root/usr/share/bash-completion/completions" "$doc/licenses" dist

(
  cd desktop
  export CGO_ENABLED=0 GOOS=linux GOARCH="$arch"
  flags="-s -w -X wintray/internal/core.Version=$version"
  programs="./cmd/cli ./cmd/linuxservice"
  if [ "$kind" = desktop ]; then
    programs="$programs ./gtk ./gtk/app"
    go build -trimpath -buildvcs=false -ldflags "$flags" -o "$root/usr/lib/opsdesk-vpn/opsdesk-vpn" ./cmd/cli
    go build -trimpath -buildvcs=false -ldflags "$flags" -o "$root/usr/lib/opsdesk-vpn/opsdesk-window" ./gtk
    go build -trimpath -buildvcs=false -ldflags "$flags" -o "$root/usr/lib/opsdesk-vpn/opsdesk" ./gtk/app
  else
    go build -trimpath -buildvcs=false -ldflags "$flags" -o "$root/usr/bin/opsdesk-vpn" ./cmd/cli
  fi
  go build -trimpath -buildvcs=false -ldflags "$flags" -o "$root/usr/lib/opsdesk-vpn/opsdesk-service" ./cmd/linuxservice
  cp "$(go env GOROOT)/LICENSE" "$doc/licenses/go"
  # of every module that is in one of the programs
  # shellcheck disable=SC2086  # a list
  go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' $programs | sort -u | while read -r m dir; do
    [ -n "$m" ] || continue
    text=$(find "$dir" -maxdepth 1 -iname 'LICENSE*' | sort | head -n 1)
    [ -n "$text" ] || { echo "no licence: $m" >&2; exit 1; }
    install -m 644 "$text" "$doc/licenses/$(echo "$m" | tr / _)"
  done
)

cat NOTICE.md LICENSE > "$doc/copyright"
units=$root/usr/lib/systemd/system
install -m 644 packaging/deb/opsdesk-vpn.service packaging/deb/opsdesk-vpn-update.service packaging/deb/opsdesk-vpn-update.timer "$units/"
if [ "$kind" = desktop ]; then
  # The window is the app: it is in the list of apps, and takes the links of invitations. The program for a terminal is not in the PATH.
  mkdir -p "$root/usr/share/applications" "$root/usr/share/icons/hicolor/512x512/apps"
  ln -s ../lib/opsdesk-vpn/opsdesk "$root/usr/bin/opsdesk-vpn-desktop"
  sed -e 's/^Exec=.*/Exec=opsdesk-vpn-desktop %u/' -e 's/@ICON@/uk.devops.opsdesk/' desktop/gtk/uk.devops.opsdesk.desktop > "$root/usr/share/applications/uk.devops.opsdesk.desktop"
  install -m 644 snap/local/icon.png "$root/usr/share/icons/hicolor/512x512/apps/uk.devops.opsdesk.png"
  sed -i -e 's#/usr/bin/opsdesk-vpn update#/usr/lib/opsdesk-vpn/opsdesk-vpn update#' "$units/opsdesk-vpn-update.service"
  sed -i -e 's# man:opsdesk-vpn(8)##' -e 's#sudo opsdesk-vpn update off, sudo opsdesk-vpn update on#sudo systemctl disable --now opsdesk-vpn-update.timer, and enable#' "$units"/*
  rmdir "$root/usr/share/man/man8" "$root/usr/share/man" "$root/usr/share/bash-completion/completions" "$root/usr/share/bash-completion"
else
  install -m 644 packaging/deb/opsdesk-vpn-follow.service "$units/"
  install -m 644 packaging/deb/completion "$root/usr/share/bash-completion/completions/opsdesk-vpn"
  sed "s/@VERSION@/$version/" packaging/deb/opsdesk-vpn.8 | gzip -9n > "$root/usr/share/man/man8/opsdesk-vpn.8.gz"
fi
install -m 755 packaging/deb/preinst packaging/deb/postinst packaging/deb/prerm packaging/deb/postrm "$root/DEBIAN/"
find "$root" -type d -exec chmod 755 {} +
find "$root/usr/share" -type f -exec chmod 644 {} +
size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
control=packaging/deb/control
[ "$kind" != desktop ] || control=packaging/deb/control-desktop
sed -e "s/@VERSION@/$version/" -e "s/@ARCH@/$arch/" -e "s/@SIZE@/$size/" "$control" > "$root/DEBIAN/control"

out=dist/$file-$version-$arch.deb
dpkg-deb --root-owner-group -Zxz --build "$root" "$work/out.deb" >/dev/null
mv "$work/out.deb" "$out"
chmod 644 "$out"
echo "$out"
