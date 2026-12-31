#!/bin/sh
# The scans, as GitHub runs them for every change and before a release: secrets in the files, and known faults in what the code is
# built from (Go for the server and the desktop apps, npm for the page). Needs Go and npm, and the internet.
# scan.sh staged: only the secrets, and only in what is about to be committed (.githooks/pre-commit).
set -eu
cd "$(dirname "$0")/.."
gitleaks="go run github.com/zricethezav/gitleaks/v8@v8.30.1"
if [ "${1:-}" = staged ]; then
  exec $gitleaks git --staged --pre-commit --no-banner --redact --log-level error .
fi
step() { printf '\n== %s\n' "$*"; }
step "secrets"
$gitleaks dir --no-banner --redact .
# Built for this computer once: it also looks at the code as it is built for Windows, and must not be built for Windows itself.
tools=$(mktemp -d)
trap 'rm -rf "$tools"' EXIT
GOBIN=$tools GOOS='' GOARCH='' go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
step "known faults: the server"
"$tools/govulncheck" ./...
step "known faults: the desktop apps"
(cd desktop && "$tools/govulncheck" ./... && GOOS=windows "$tools/govulncheck" ./...)
step "known faults: the page"
(cd frontend && npm audit --audit-level=moderate)
printf '\nall scans passed\n'
