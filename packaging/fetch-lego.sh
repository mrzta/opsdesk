#!/bin/sh
# Download the newest lego, which gets the certificates, and check it against the checksums of its release. No version
# is pinned, on purpose: every image has the newest. Usage: packaging/fetch-lego.sh DEST
set -eu
base=https://github.com/go-acme/lego/releases
tag=$(curl -fsSL --retry 3 -o /dev/null -w '%{url_effective}' "$base/latest")
v=${tag##*/v}
case "$v" in
  [0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "cannot find the newest lego (got '$v')" >&2; exit 1 ;;
esac
file=lego_v${v}_linux_amd64.tar.gz
cd "$(mktemp -d)"
curl -fsSL --retry 3 -o "$file" "$base/download/v$v/$file" -o sums "$base/download/v$v/lego_${v}_checksums.txt"
grep " $file\$" sums | sha256sum -c -
tar -xzf "$file" --no-same-owner lego
install -D -m 0755 lego "$1"
echo "lego $v"
