#!/bin/sh
# shellcheck disable=SC1091,SC2154  # PBS_* come from the sourced python.pin
# Download the pinned CPython build (packaging/python.pin), verify its SHA-256 and unpack it
# so that DEST/bin/python3 exists. Downloads are cached in $PYTHON_CACHE (default dist/.cache).
# Usage: packaging/fetch-python.sh DEST [amd64]
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DEST=$1
ARCH=${2:-$(dpkg --print-architecture 2>/dev/null || uname -m)}
. "$HERE/python.pin"
case "$ARCH" in
  amd64 | x86_64) ARCH=amd64 TRIPLE=x86_64-unknown-linux-gnu SHA=$PBS_SHA256_amd64 ;;
  *) echo "unsupported architecture: $ARCH (amd64 only)" >&2; exit 1 ;;
esac
FILE="cpython-$PYTHON_VERSION+$PBS_RELEASE-$TRIPLE-install_only_stripped.tar.gz"
URL="https://github.com/astral-sh/python-build-standalone/releases/download/$PBS_RELEASE/$(printf %s "$FILE" | sed 's/+/%2B/')"
CACHE=${PYTHON_CACHE:-$HERE/../dist/.cache}
mkdir -p "$CACHE"
if ! echo "$SHA  $CACHE/$FILE" | sha256sum -c --status 2>/dev/null; then
  curl -fsSL --retry 3 -o "$CACHE/$FILE.part" "$URL"
  echo "$SHA  $CACHE/$FILE.part" | sha256sum -c --status || { rm -f "$CACHE/$FILE.part"; echo "checksum mismatch: $FILE" >&2; exit 1; }
  mv "$CACHE/$FILE.part" "$CACHE/$FILE"
fi
rm -rf "$DEST"
mkdir -p "$DEST"
# The archive holds python/{bin,lib,include,share}.
tar -xzf "$CACHE/$FILE" -C "$DEST" --strip-components=1 --no-same-owner
# A server runtime: no test suite, Tk/IDLE, pip/pydoc launchers or build config (pip comes into
# the venv from ensurepip). Bytecode is compiled at run time, never shipped.
rm -rf "$DEST"/lib/python3.*/test "$DEST"/lib/python3.*/idlelib "$DEST"/lib/python3.*/tkinter \
  "$DEST"/lib/python3.*/turtledemo "$DEST"/lib/python3.*/turtle.py "$DEST"/lib/python3.*/lib-dynload/_tkinter.* \
  "$DEST"/lib/python3.*/config-3.* "$DEST"/lib/pkgconfig "$DEST"/include \
  "$DEST"/lib/tcl* "$DEST"/lib/tk* "$DEST"/lib/itcl* "$DEST"/lib/thread* "$DEST"/lib/libtcl* "$DEST"/lib/libtk* \
  "$DEST"/bin/idle* "$DEST"/bin/pydoc* "$DEST"/bin/pip* "$DEST"/bin/python3*-config "$DEST"/share
find "$DEST" -name __pycache__ -type d -prune -exec rm -rf {} +
# Debian permissions: directories 0755, files 0644 (shared libraries too), programs in bin/ 0755.
find "$DEST" -type d -exec chmod 0755 {} +
find "$DEST" -type f -exec chmod 0644 {} +
find "$DEST/bin" -type f -exec chmod 0755 {} +
# Sanity check (only where this machine can run the binary).
if [ "$ARCH" = "$(dpkg --print-architecture 2>/dev/null || echo none)" ]; then
  "$DEST/bin/python3" -I -B -c 'import ssl, sqlite3, sys; assert sys.version.startswith(sys.argv[1])' "$PYTHON_VERSION"
else
  [ -x "$DEST/bin/python3" ] || { echo "no bin/python3 in $FILE" >&2; exit 1; }
fi
