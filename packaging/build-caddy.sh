#!/bin/sh
# Build the latest Caddy (the web server that puts chosen sites online) from its official source, with the
# newest Go and with the libraries below brought up to date. Its own downloads are only as fixed as the day
# they were made: 2.11.9 carried 8 known HIGH holes in Go and two libraries, and this program faces the
# internet. Go checks every module against the public checksum database.
# Usage: packaging/build-caddy.sh DEST (needs go; runs in the image's "caddy" stage)
set -eu
DEST=$1
TMP=$(mktemp -d)
trap 'chmod -R u+w "$TMP"; rm -rf "$TMP"' EXIT
export GOPATH="$TMP/go" GOCACHE="$TMP/cache" GOTOOLCHAIN=auto CGO_ENABLED=0 GOFLAGS=-p=2 GOMEMLIMIT=1200MiB
mkdir "$TMP/src"
cd "$TMP/src"
cat > main.go <<'GO'
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func main() { caddycmd.Main() }
GO
go mod init opsdesk-caddy 2>/dev/null
go get github.com/caddyserver/caddy/v2@latest 2>/dev/null
go get golang.org/x/net@latest golang.org/x/crypto@latest golang.org/x/text@latest \
  golang.org/x/sys@latest github.com/klauspost/compress@latest 2>/dev/null
go mod tidy 2>/dev/null
go build -trimpath -ldflags='-s -w' -o "$DEST" .
"$DEST" version
