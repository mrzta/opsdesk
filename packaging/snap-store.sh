#!/bin/sh
# snap-store.sh FILE.snap: puts the Ubuntu app into the snap store, for everybody (its channel "stable"), with its icon and texts. Needs Docker, and in
# SNAPCRAFT_STORE_CREDENTIALS what "snapcraft export-login" gave the owner of the name: desktop/gtk/README.md.
set -eu
cd "$(dirname "$0")/.."
file=$1
[ -n "${SNAPCRAFT_STORE_CREDENTIALS:-}" ] || { echo "SNAPCRAFT_STORE_CREDENTIALS is missing" >&2; exit 1; }
image=$(sed -n 's/^image=//p' packaging/snap.sh) # the same tools as it was built with
[ -n "$image" ]
store() { # a snapcraft command, with the file at its end
  docker run --rm -i -e SNAPCRAFT_STORE_CREDENTIALS --entrypoint sh "$image" -euc '
    PATH=/usr/libexec/snapcraft:$PATH
    cat > /tmp/app.snap
    snapcraft "$@" /tmp/app.snap 2>&1' sh "$@" < "$file"
}
code=0
said=$(store upload --release=stable) || code=$?
printf '%s\n' "$said"
case $code:$said in
  0:*) ;;
  *"already been uploaded"* | *"already uploaded"*) echo "the store has this one already" ;;
  *) exit "$code" ;;
esac
# The page of the store does not take these from the snap by itself. The app is there without them too.
store upload-metadata --force || echo "::warning::The store has the app, but its page did not take the icon and the texts"
