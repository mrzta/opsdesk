#!/bin/sh
# End-to-end check: a real agent (built for Linux with the e2e tag) talks to a demo-free
# OpsDesk test server over loopback. Run by hand: sh devtools/agent-e2e.sh
set -eu
cd "$(dirname "$0")/.."
ROOT=$PWD

GO=${GO:-}
if [ -z "$GO" ]; then
  if command -v go >/dev/null 2>&1; then
    GO=go
  elif [ -x "$ROOT/../gow" ]; then
    GO="$ROOT/../gow"
  else
    echo "go not found; set GO to the go command" >&2
    exit 1
  fi
fi

PY=${PYTHON:-}
if [ -z "$PY" ]; then
  if [ -x "$ROOT/.venv/bin/python" ]; then
    PY="$ROOT/.venv/bin/python"
  elif command -v uv >/dev/null 2>&1; then
    PY="uv run python"
  else
    PY=python3
  fi
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/opsdesk-agent-e2e-build.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
(cd desktop && "$GO" build -tags e2e -o "$tmp/agent-e2e" ./cmd/agent-e2e)
# shellcheck disable=SC2086
$PY devtools/agent-e2e.py "$tmp/agent-e2e"
