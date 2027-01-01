#!/bin/sh
# Is the WireGuard in an image of the server the newest that its system (Wolfi) has? The image gets the newest when it is built, so one
# that is out for a while falls behind. Needs docker and the internet.
# Usage: packaging/wireguard-check.sh IMAGE   (exit 1 when there is a newer WireGuard)
set -eu
img=$1
docker image inspect "$img" >/dev/null || { echo "no such image: $img"; exit 1; }
# The image has no apk itself (Dockerfile). So its list of packages goes into a new container of the same system, and apk says there for every
# package that is behind: name-version < newer version.
list=$(docker run --rm --network none --entrypoint sh "$img" -c 'cat /usr/lib/apk/db/installed 2>/dev/null || cat /lib/apk/db/installed') ||
  { echo "$img has no list of its packages: nothing is known"; exit 1; }
has=$(printf '%s\n' "$list" | awk '$0 == "P:wireguard-tools" { it = 1 } it && /^V:/ { print "wireguard-tools-" substr($0, 3); exit }')
[ -n "$has" ] || { echo "$img has no wireguard-tools"; exit 1; }
behind=$(printf '%s\n\n' "$list" | docker run --rm -i --user 0 --entrypoint sh cgr.dev/chainguard/wolfi-base:latest -c '
  db=/usr/lib/apk/db/installed
  [ -f $db ] || db=/lib/apk/db/installed
  [ -f $db ] && cat > $db && apk info -e wireguard-tools >/dev/null && apk update >&2 && apk version -l "<"') ||
  { echo "The list of packages could not be compared with the one of Wolfi: nothing is known"; exit 1; }
behind=$(printf '%s\n' "$behind" | grep ' < ' || true)
echo "WireGuard in $img: $has"
if [ -n "$behind" ]; then
  echo "Packages with a newer version:"
  echo "$behind"
fi
if printf '%s\n' "$behind" | grep -q '^wireguard-tools'; then
  echo "There is a newer WireGuard. Publish again to take it: Actions, release, Run workflow, on main."
  exit 1
fi
echo "WireGuard is the newest"
