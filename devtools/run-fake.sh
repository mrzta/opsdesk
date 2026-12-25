#!/bin/sh
# Run OpsDesk VPN locally against the simulated WireGuard server (no root, no WireGuard):
#
#   devtools/run-fake.sh [--reset]       then open http://127.0.0.1:8099/
#
# --reset  throw away the sandbox (.fake/) and seed again
# Env: OPSDESK_VPN_PORT (8099), OPSDESK_VPN_AUTH (none), OPSDESK_VPN_FAKE_ROOT (.fake)
set -eu
cd "$(dirname "$0")/.."
SEED=""
for a in "$@"; do
  case "$a" in
    --reset) SEED="$SEED --force" ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done
export OPSDESK_VPN_BACKEND=fake
export OPSDESK_VPN_FAKE_ROOT="${OPSDESK_VPN_FAKE_ROOT:-$PWD/.fake}"
export OPSDESK_VPN_BIND=127.0.0.1
export OPSDESK_VPN_PORT="${OPSDESK_VPN_PORT:-8099}"
export OPSDESK_VPN_AUTH="${OPSDESK_VPN_AUTH:-none}"
export OPSDESK_VPN_STATE="$OPSDESK_VPN_FAKE_ROOT/app-state"
export OPSDESK_VPN_LOG="$OPSDESK_VPN_FAKE_ROOT/actions.log"
mkdir -p "$OPSDESK_VPN_STATE"
PY=${PYTHON:-$(command -v uv >/dev/null && echo "uv run python" || echo python3)}
# shellcheck disable=SC2086
$PY devtools/fakesys.py seed $SEED
# shellcheck disable=SC2086
$PY devtools/demo_places.py
echo "OpsDesk VPN (fake backend): http://127.0.0.1:$OPSDESK_VPN_PORT/"
# Stops by itself after OPSDESK_VPN_DEMO_IDLE seconds (default 3600) with no requests, so a
# forgotten demo does not hold memory on a shared machine. 0 keeps it running.
IDLE=${OPSDESK_VPN_DEMO_IDLE:-3600}
export OPSDESK_VPN_DEMO_STAMP="$OPSDESK_VPN_FAKE_ROOT/last-request"
touch "$OPSDESK_VPN_DEMO_STAMP"
# shellcheck disable=SC2086
$PY -m gunicorn -c gunicorn.conf.py app:app &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' INT TERM EXIT
if [ "$IDLE" -gt 0 ]; then
  while kill -0 "$pid" 2>/dev/null; do
    sleep 30
    age=$(( $(date +%s) - $(stat -c %Y "$OPSDESK_VPN_DEMO_STAMP") ))
    if [ "$age" -ge "$IDLE" ]; then
      echo "No requests for $IDLE s: stopping the demo (OPSDESK_VPN_DEMO_IDLE=0 keeps it running)."
      kill "$pid"
      break
    fi
  done
fi
wait "$pid" || true
