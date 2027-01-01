#!/bin/sh
# Is the WireGuard in an image of the server the newest that its system (Wolfi) has? The image gets the newest when it is built, so one
# that is out for a while falls behind. Needs docker and the internet.
# Usage: packaging/wireguard-check.sh IMAGE   (exit 1 when there is a newer WireGuard)
set -eu
img=$1
docker image inspect "$img" >/dev/null || { echo "no such image: $img"; exit 1; }
# apk says for every package that is behind: name-version < newer version.
behind=$(docker run --rm --user 0 --entrypoint sh "$img" -c 'apk update -q >/dev/null 2>&1 || exit 9; apk version -l "<"') ||
  { echo "Wolfi's list of packages did not come: nothing is known"; exit 1; }
behind=$(printf '%s\n' "$behind" | grep ' < ' || true)
has=$(docker run --rm --entrypoint sh "$img" -c 'apk info -v 2>/dev/null | grep "^wireguard-tools-"') ||
  { echo "$img has no wireguard-tools"; exit 1; }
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
