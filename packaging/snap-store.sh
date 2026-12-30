#!/bin/sh
# snap-store.sh FILE.snap: puts the Ubuntu app into the snap store, for everybody (its channel "stable"). Needs Docker, and in
# SNAPCRAFT_STORE_CREDENTIALS what "snapcraft export-login" gave the owner of the name: desktop/gtk/README.md.
set -eu
cd "$(dirname "$0")/.."
file=$1
[ -n "${SNAPCRAFT_STORE_CREDENTIALS:-}" ] || { echo "SNAPCRAFT_STORE_CREDENTIALS is missing" >&2; exit 1; }
image=$(sed -n 's/^image=//p' packaging/snap.sh) # the same tools as it was built with
[ -n "$image" ]
code=0
said=$(docker run --rm -i -e SNAPCRAFT_STORE_CREDENTIALS --entrypoint sh "$image" -euc '
  PATH=/usr/libexec/snapcraft:$PATH
  cat > /tmp/app.snap
  snapcraft upload --release=stable /tmp/app.snap 2>&1' < "$file") || code=$?
printf '%s\n' "$said"
case $code:$said in
  0:*) ;;
  *"already been uploaded"* | *"already uploaded"*) echo "the store has this one already" ;;
  *) exit "$code" ;;
esac
