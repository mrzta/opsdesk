#!/bin/sh
# The checks, run before a commit and again by CI before it publishes the image: lint, format, types,
# tests in parallel, the lock the image installs from, the new interface's build, and shellcheck.
# Needs uv, shellcheck, and Node 20+ with npm.
# With a name (lint, python, parity, root, go) only that part: GitHub runs them side by side. "image" builds the Docker
# image and starts it for real; it only runs by name, on a machine that is thrown away.
set -eu
part=${1:-all}
want() { [ "$part" = all ] || [ "$part" = "$1" ]; }
cd "$(dirname "$0")/.."
step() { printf '\n== %s\n' "$*"; }

if want lint; then
step "lint, format, types"
uv sync --locked --quiet
uv run ruff check .
uv run ruff format --check .
uv run mypy
step "website (frontend/): types and build"
sh frontend/build.sh
fi
if [ "$part" = python ]; then
step "website (frontend/): the pages the tests open"
sh frontend/build.sh
fi
if want python || want parity; then
step "tests"
# Two workers, not one per CPU: several agents and the CI runner share uk (5.9 GB); -n auto
# from each of them at once ran it out of memory (2026-12-14). PYTEST_WORKERS overrides.
PARITY_REPORT=$(mktemp)
export PARITY_REPORT
rc=0
case $part in
  parity) uv run pytest -q -p no:cacheprovider tests/test_parity.py tests/test_parity_tools.py || rc=$? ;;
  python) uv run pytest -q -n "${PYTEST_WORKERS:-2}" -p no:cacheprovider --ignore=tests/test_parity.py --ignore=tests/test_root_parity.py --cov=opsdesk --cov-report=term:skip-covered || rc=$? ;;
  *) uv run pytest -q -n "${PYTEST_WORKERS:-2}" -p no:cacheprovider --cov=opsdesk --cov-report=term:skip-covered || rc=$? ;;
esac
if [ -s "$PARITY_REPORT" ]; then
  printf '\n== Go parity report\n'
  cat "$PARITY_REPORT"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    cat "$PARITY_REPORT" >> "$GITHUB_STEP_SUMMARY"
  fi
fi
rm -f "$PARITY_REPORT"
if [ "$rc" -ne 0 ]; then
  exit "$rc"
fi
fi
if want root; then
step "root helper: the old and the new one side by side"
uv run pytest -q -n 4 -p no:cacheprovider tests/test_root_parity.py
fi
if want go; then
step "Go server (root module): format, vet, race tests, linux/amd64 build"
if command -v go >/dev/null 2>&1; then
  unformatted=$(gofmt -l cmd internal)
  if [ -n "$unformatted" ]; then
    printf 'gofmt needed on:\n%s\n' "$unformatted" >&2
    exit 1
  fi
  go vet ./...
  go test -race -count=1 ./...
  GOOS=linux GOARCH=amd64 go build ./cmd/...
else
  echo "go not installed; skipping Go server checks" >&2
  exit 1
fi
fi
[ "$part" != image ] || sh scripts/test-image.sh
[ "$part" != imageold ] || sh -x scripts/test-old.sh
if want lint; then
step "requirements.lock matches uv.lock (the image installs from it)"
tmp=$(mktemp)
uv export --locked --no-dev --no-emit-project --no-header --format requirements-txt -o "$tmp" >/dev/null
diff -u requirements.lock "$tmp"
rm -f "$tmp"
step "shellcheck"
shellcheck frontend/build.sh devtools/run-fake.sh devtools/screenshot.sh scripts/ci.sh scripts/test-image.sh \
  docker/install.sh docker/systemctl \
  packaging/fetch-python.sh packaging/fetch-lego.sh packaging/scan-image.sh packaging/trivy-scan.sh
fi
printf '\nall checks passed\n'
