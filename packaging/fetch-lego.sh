#!/bin/sh
# Download the latest upstream lego release, verify its SHA-256 against the release's own
# checksums file and install the binary at DEST. There is deliberately no version pin: every
# image build ships the newest lego (Debian's lego is too old and lacks the Cloudflare provider).
# LEGO_VERSION=<x.y.z> forces a version for debugging. Downloads are cached in $LEGO_CACHE.
# Usage: packaging/fetch-lego.sh DEST [amd64]
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DEST=$1
ARCH=${2:-$(dpkg --print-architecture 2>/dev/null || uname -m)}
case "$ARCH" in
  amd64 | x86_64) ;;
  *) echo "unsupported architecture: $ARCH (amd64 only)" >&2; exit 1 ;;
esac
BASE=https://github.com/go-acme/lego/releases
if [ -z "${LEGO_VERSION:-}" ]; then
  tag=$(curl -fsSL --retry 3 -o /dev/null -w '%{url_effective}' "$BASE/latest")
  LEGO_VERSION=${tag##*/v}
fi
case "$LEGO_VERSION" in
  [0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "cannot determine the latest lego version (got '$LEGO_VERSION')" >&2; exit 1 ;;
esac
FILE="lego_v${LEGO_VERSION}_linux_amd64.tar.gz"
CACHE=${LEGO_CACHE:-$HERE/../dist/.cache}
mkdir -p "$CACHE"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
curl -fsSL --retry 3 -o "$TMP/checksums.txt" "$BASE/download/v$LEGO_VERSION/lego_${LEGO_VERSION}_checksums.txt"
SHA=$(awk -v f="$FILE" '$2 == f { print $1 }' "$TMP/checksums.txt")
[ -n "$SHA" ] || { echo "no checksum for $FILE in the release" >&2; exit 1; }
if ! echo "$SHA  $CACHE/$FILE" | sha256sum -c --status 2>/dev/null; then
  curl -fsSL --retry 3 -o "$CACHE/$FILE.part" "$BASE/download/v$LEGO_VERSION/$FILE"
  echo "$SHA  $CACHE/$FILE.part" | sha256sum -c --status || { rm -f "$CACHE/$FILE.part"; echo "checksum mismatch: $FILE" >&2; exit 1; }
  mv "$CACHE/$FILE.part" "$CACHE/$FILE"
fi
tar -xzf "$CACHE/$FILE" -C "$TMP" --no-same-owner lego
install -D -m 0755 "$TMP/lego" "$DEST"
echo "lego $LEGO_VERSION installed at $DEST"
