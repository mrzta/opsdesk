#!/bin/sh
# The checks, as GitHub runs them for every change and before a release. Needs Go, shellcheck, and Node 20+ with npm.
# With a name (lint, go) only that part. "image" builds the Docker image and starts it for real; it only runs by name, on
# a machine that is thrown away.
set -eu
part=${1:-all}
want() { [ "$part" = all ] || [ "$part" = "$1" ]; }
cd "$(dirname "$0")/.."
step() { printf '\n== %s\n' "$*"; }

if want lint; then
  step "the screens: types and build"
  sh frontend/build.sh
  step "shellcheck"
  shellcheck frontend/build.sh scripts/ci.sh scripts/test-image.sh scripts/authors.sh scripts/scan.sh .githooks/* docker/install.sh docker/uninstall.sh \
    ddns/install.sh desktop/cmd/vmlab/run.sh packaging/*.sh packaging/deb/preinst packaging/deb/postinst packaging/deb/prerm packaging/deb/postrm packaging/deb/try.sh
fi
if want go; then
  step "the server: format, vet, tests"
  unformatted=$(gofmt -l cmd internal)
  [ -z "$unformatted" ] || { printf 'gofmt needed on:\n%s\n' "$unformatted" >&2; exit 1; }
  go vet ./...
  go test -race -count=1 ./...
fi
[ "$part" != image ] || sh scripts/test-image.sh
printf '\nall checks passed\n'
