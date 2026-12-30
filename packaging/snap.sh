#!/bin/sh
# snap.sh: builds the Ubuntu app as a snap (snap/snapcraft.yaml) in Canonical's own build image, and leaves OpsDesk-VPN-<version>-amd64.snap
# in dist/. Needs Docker only.
set -eu
cd "$(dirname "$0")/.."
image=ghcr.io/canonical/snapcraft:9_core26@sha256:7cb473a7bb7582e16c4fa4d6cb982c04f679b665c59fb41de02a8ca9b45a6be2
version=$(cat .github/version)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Only what belongs to the source, so that nothing else on this computer can get into the snap.
git ls-files -z --cached --others --exclude-standard | xargs -0 tar -cf "$work/source.tar" --
mkdir -p dist
# The image has the files of the GNOME extension, but not where its own snapcraft looks for them. The two empty folders are where the
# extension looks for libraries that a snap has twice: this one has none, its programs are one file each.
docker run --rm -i -e SNAPCRAFT_BUILD_ENVIRONMENT=host --entrypoint sh "$image" -euc '
  PATH=/usr/libexec/snapcraft:$PATH
  mkdir -p /project/src
  cd /project/src
  tar -xf -
  cp -r /usr/lib/python3*/site-packages/extensions/. /usr/share/snapcraft/extensions/
  mkdir -p /snap/gnome-core26-sdk/current /snap/gtk-common-themes/current
  apt-get update -qq >&2
  snapcraft pack >&2
  cat opsdesk-vpn_*.snap' < "$work/source.tar" > "$work/out.snap"
[ -s "$work/out.snap" ] || { echo "no snap was built" >&2; exit 1; }
mv "$work/out.snap" "dist/OpsDesk-VPN-$version-amd64.snap"
chmod 644 "dist/OpsDesk-VPN-$version-amd64.snap"
echo "dist/OpsDesk-VPN-$version-amd64.snap"
