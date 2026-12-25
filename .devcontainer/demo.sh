#!/bin/sh
# The demo in a browser (GitHub Codespaces): the whole app with example machines. No VPN, nothing real.
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.local/bin:$PATH"
case "$1" in
  setup)
    sudo apt-get update -qq
    sudo apt-get install -y -qq --no-install-recommends wireguard-tools dnsmasq-base >/dev/null
    curl -fsSL https://astral.sh/uv/0.13.15/install.sh | sh
    uv sync --locked --quiet
    sh frontend/build.sh
    ;;
  start)
    # The codespace itself goes to sleep when nobody uses it, so the demo need not.
    OPSDESK_VPN_DEMO_IDLE=0 nohup setsid sh devtools/run-fake.sh > /tmp/opsdesk-demo.log 2>&1 &
    i=0
    until curl -fsS -o /dev/null http://127.0.0.1:8099/api/health; do
      i=$((i + 1))
      if [ "$i" -gt 60 ]; then tail -20 /tmp/opsdesk-demo.log; exit 1; fi
      sleep 1
    done
    echo "OpsDesk VPN is running: open port 8099 under Ports"
    ;;
esac
