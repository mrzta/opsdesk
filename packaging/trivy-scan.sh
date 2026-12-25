#!/bin/sh
# Trivy gate for the release: refuse to publish an image with a fixable HIGH or CRITICAL vulnerability
# (operating system packages, the bundled Python, its libraries, the lego binary), or a Dockerfile
# misconfiguration. Trivy runs as a container on the runner host's Docker, so nothing is installed.
# Usage: packaging/trivy-scan.sh IMAGE   (exit 1 and a list of findings on failure)
# Accepted risks go in .trivyignore with a reason; a CVE with no fix yet is not a reason to stop a release.
set -eu
img=$1
cd "$(dirname "$0")/.."
# A fixed version: it gets the Docker socket. Its vulnerability list is still fetched fresh every time.
TRIVY=${TRIVY_IMAGE:-aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36}
trivy() { docker run --rm -i -e TRIVY_DB_REPOSITORY="ghcr.io/aquasecurity/trivy-db,public.ecr.aws/aquasecurity/trivy-db" \
  -e TRIVY_NO_PROGRESS=true -v trivy-cache:/root/.cache/trivy "$@"; }

SOCK="-v /var/run/docker.sock:/var/run/docker.sock"

echo "== Trivy: vulnerabilities in $img (fixable HIGH and CRITICAL stop the release)"
# For the log: everything fixable, lower severities included (never fails).
# shellcheck disable=SC2086
trivy $SOCK "$TRIVY" image --scanners vuln --ignore-unfixed --severity LOW,MEDIUM --exit-code 0 "$img" || true
# The gate (the bundled lego is the latest upstream release, so it is held to the same rule).
# shellcheck disable=SC2086
trivy $SOCK "$TRIVY" image --scanners vuln --ignore-unfixed --severity HIGH,CRITICAL \
  --ignorefile /dev/stdin --exit-code 1 "$img" < .trivyignore

echo "== Trivy: Dockerfile and image configuration"
# The repository is not on the Docker host (this runs in a job container): it goes in on stdin.
tar -c Dockerfile .trivyignore | trivy --entrypoint sh "$TRIVY" -c \
  'mkdir /src && tar -x -C /src && trivy config --severity HIGH,CRITICAL --ignorefile /src/.trivyignore --exit-code 1 /src'
echo "Trivy: nothing to stop the release"
