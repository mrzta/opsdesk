#!/bin/sh
# Install OpsDesk VPN in Docker, or update it. Run as root on the server:
#   curl -fsSL https://raw.githubusercontent.com/mrzta/opsdesk/main/docker/install.sh | sudo sh
# A WireGuard server from an earlier host install of OpsDesk moves into the container, once:
# same keys, devices, addresses and port, and connected devices stay connected. Nothing is
# deleted; the old host service is only turned off, and turned on again if the container does
# not start.
# A new server gets its own network and published ports (compose.yaml). A server that is moved in
# stays in the host's network (compose.host.yaml), so everything on its VPN address keeps answering.
set -eu
RAW=${OPSDESK_RAW:-https://raw.githubusercontent.com/mrzta/opsdesk/main}
DIR=${OPSDESK_DIR:-/opt/opsdesk}
IMAGE=${OPSDESK_IMAGE:-ghcr.io/mrzta/opsdesk:latest}
OLD_STATE=/var/lib/opsdesk-vpn
UNITS="opsdesk-vpn.service opsdesk-vpn-dns.service opsdesk-vpn-firewall.service opsdesk-vpn-history.timer
  opsdesk-vpn-patch.timer opsdesk-vpn-cert-renew.timer opsdesk-vpn-dns-lists.timer"
die() { echo "$*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run as root: ... | sudo sh"
command -v curl >/dev/null || die "curl is missing: apt install curl"
docker compose version >/dev/null 2>&1 || die "Docker with Compose is missing. Install it first: https://docs.docker.com/engine/install/"

mkdir -p "$DIR"
cd "$DIR"
file=compose.yaml
if [ -f compose.yaml ]; then
  ! grep -q '^ *network_mode: host' compose.yaml || file=compose.host.yaml
elif ls /etc/wireguard/*.conf >/dev/null 2>&1; then
  file=compose.host.yaml
fi
curl -fsSL "$RAW/$file" -o compose.yaml.new
mv compose.yaml.new compose.yaml
if [ ! -f .env ]; then
  curl -fsSL "$RAW/docker/env.example" -o .env.new
  # The key for saved credentials as a Docker secret, outside the data volume and its copies. Only for a
  # new install: an existing one already has its key in the volume, and credentials sealed with it.
  if [ ! -d "$OLD_STATE" ] && ! ls /etc/wireguard/*.conf >/dev/null 2>&1; then
    curl -fsSL "$RAW/compose.secrets.yaml" -o compose.secrets.yaml.new
    mv compose.secrets.yaml.new compose.secrets.yaml
    # A key that is already there is from an install that was cut off: keep it.
    [ -s master.key ] || (umask 077; head -c 32 /dev/urandom > master.key.new && mv master.key.new master.key)
    echo "COMPOSE_FILE=compose.yaml:compose.secrets.yaml" >> .env.new
  fi
  mv .env.new .env
fi
# The host's network mode cannot change the host's sysctl (the container has no privileges): do it here.
if [ "$file" = compose.host.yaml ] && [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" != 1 ]; then
  sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
  [ -d /etc/sysctl.d ] && echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-opsdesk.conf
fi
restore_env=0
if [ -n "${OPSDESK_VPN_RESTORE_URL:-}" ]; then
  case "$OPSDESK_VPN_RESTORE_URL" in # it goes into .env, so nothing that means something there
    *[!A-Za-z0-9:/?#@!\&*+,\;=._~%-]*) die "OPSDESK_VPN_RESTORE_URL has characters a link cannot have." ;;
    http://* | https://*) ;;
    *) die "OPSDESK_VPN_RESTORE_URL must start with https:// or http://" ;;
  esac
  grep -q '^OPSDESK_VPN_RESTORE_URL=' .env || printf 'OPSDESK_VPN_RESTORE_URL="%s"\n' "$OPSDESK_VPN_RESTORE_URL" >> .env
  restore_env=1
fi
if [ "$file" = compose.yaml ] && ! grep -q '^HOST_IP=.' .env; then
  ip=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1)
  [ -n "$ip" ] || die "This server's address was not found. Put HOST_IP=<address> in $DIR/.env and run this again."
  # As a prefix length, so that LAN access knows how big the network is.
  len=$(ip -4 -o addr show 2>/dev/null | sed -n "s|.* inet $ip/\([0-9]*\) .*|\1|p" | head -n1)
  echo "HOST_IP=$ip" >> .env
  echo "HOST_NET_PREFIX=${len:-24}" >> .env
  case "$ip" in
    10.* | 192.168.* | 172.1[6-9].* | 172.2?.* | 172.3[01].*) ;;
    *) # a public address: never put the sign-in page on it
      grep -q '^WEB_IP=.' .env || echo "WEB_IP=127.0.0.1" >> .env ;;
  esac
fi
docker image inspect "$IMAGE" >/dev/null 2>&1 && [ -n "${OPSDESK_IMAGE:-}" ] || docker compose pull -q

first="" moving=""
go_back() { # why
  [ -z "$first" ] || docker compose --progress quiet down >/dev/null 2>&1 || true # so that the next run moves the data again
  [ -n "$moving" ] || die "$1."
  # shellcheck disable=SC2086  # a list
  systemctl enable --now $UNITS >/dev/null 2>&1 || true
  die "$1, so the installed package is running again. Nothing was lost."
}

if [ -z "$(docker ps -aq -f name='^opsdesk$')" ]; then
  first=1
  if [ -d "$OLD_STATE" ] || ls /etc/wireguard/*.conf >/dev/null 2>&1; then
    saved=/var/backups/opsdesk-before-docker-$(date +%Y%m%d-%H%M%S).tar.gz
    mkdir -p /var/backups
    set --
    for p in etc/wireguard etc/opsdesk-vpn etc/default/opsdesk-vpn var/lib/opsdesk-vpn; do [ ! -e "/$p" ] || set -- "$@" "$p"; done
    [ $# -eq 0 ] || { (umask 077; tar -C / -czf "$saved" "$@" 2>/dev/null || [ $? -eq 1 ]); echo "Saved the current setup to $saved"; }
  fi
  if systemctl cat opsdesk-vpn.service >/dev/null 2>&1; then
    moving=1
    echo "Moving OpsDesk into the container (WireGuard keeps running) ..."
    # The web port and DNS move over. Never `apt remove` here: it would take the firewall rules along.
    # shellcheck disable=SC2086  # a list
    systemctl disable --now $UNITS >/dev/null 2>&1 || true
    for k in OPSDESK_VPN_PORT OPSDESK_VPN_AUTH OPSDESK_VPN_SERVER_NAME; do
      v=$(sed -n "s/^$k=//p" /etc/default/opsdesk-vpn 2>/dev/null | tr -d '"' | head -n1)
      [ -z "$v" ] || grep -q "^$k=" .env || echo "$k=\"$v\"" >> .env
    done
  fi
  # Data of the previous host install and its key for saved credentials.
  docker compose --progress quiet up --no-start
  set -- --volumes-from opsdesk
  [ ! -d "$OLD_STATE" ] || set -- "$@" -v "$OLD_STATE:/old:ro"
  docker run --rm --network none --entrypoint sh "$@" "$IMAGE" -ec '
    new=/var/lib/opsdesk-vpn
    if [ -d /old ] && { [ ! -e $new/admin.json ] || [ -e $new/.moving ]; }; then # .moving: an attempt that failed
      touch $new/.moving
      cp -a /old/. $new/
      [ ! -f /etc/opsdesk-vpn/master.key ] || cp -p /etc/opsdesk-vpn/master.key $new/master.key
      rm -f $new/dns/adguard-stopped
    fi' || go_back "The data could not be moved into the container"
fi

echo "Starting ..."
docker compose --progress quiet up -d || go_back "The container did not start"
wait_healthy() {
  for _ in $(seq 60); do
    state=$(docker inspect -f '{{.State.Health.Status}}' opsdesk 2>/dev/null || true)
    [ "$state" != healthy ] || break
    sleep 2
  done
}
wait_healthy
if [ "$state" != healthy ]; then
  docker compose logs --tail 30 opsdesk >&2
  go_back "The container did not start (see above)"
fi
docker exec opsdesk rm -f /var/lib/opsdesk-vpn/.moving
[ "$restore_env" = 0 ] || sed -i '/^OPSDESK_VPN_RESTORE_URL=/d' .env
# The container starts WireGuard from now on.
if [ -f /etc/opsdesk-vpn/server.conf ]; then
  systemctl disable "wg-quick@$(sed -n 's/^INTERFACE=//p' /etc/opsdesk-vpn/server.conf | tr -d '"')" >/dev/null 2>&1 || true
fi
# A new server with a public address: its page is not on the internet, so the first device gets its VPN here.
code=""
if [ -n "$first" ] && [ -z "$moving" ] && [ "$file" = compose.yaml ] && grep -q '^WEB_IP=127.0.0.1' .env; then
  if docker exec opsdesk opsdesk-first-device make "$(sed -n 's/^HOST_IP=//p' .env | tail -n1)"; then
    docker restart opsdesk >/dev/null
    wait_healthy
    code=$(docker exec opsdesk opsdesk-first-device code) || code=""
  fi
fi
port=$(sed -n 's/^OPSDESK_VPN_PORT=//p' .env | tr -d '"' | tail -n1)
link=$(docker compose logs --no-log-prefix opsdesk 2>/dev/null | grep -oE 'https://[^ ]+/setup\?token=[0-9a-f]+' | tail -n1 || true)
if [ -n "$code" ]; then
  echo
  echo "OpsDesk is running, and its VPN is ready for your first device."
  echo "Install the OpsDesk app on your PC (https://opsdesk.tools), choose Connect and paste this code:"
  echo
  echo "$code"
  echo
  echo "The app then opens OpsDesk, where you create your account. Whoever has the code can do that: keep it to yourself."
  echo "To see it again: docker exec opsdesk opsdesk-first-device code"
  echo "Your provider's firewall must let UDP port $(sed -n 's/^VPN_PORT=//p' .env | tail -n1 | grep . || echo 51820) in."
elif docker exec opsdesk test -f /var/lib/opsdesk-vpn/admin.json; then
  web=$(sed -n 's/^WEB_IP=//p' .env | tail -n1)
  [ -n "$web" ] || web=$(sed -n 's/^HOST_IP=//p' .env | tail -n1)
  [ "$file" = compose.yaml ] || web=$(docker exec opsdesk cut -d' ' -f1 /run/opsdesk.bind)
  echo "OpsDesk is running: https://$web:${port:-8090}/"
else
  echo "OpsDesk is running. Create your admin account here (the link works once):"
  echo "  $link"
fi
if [ -z "$code" ] && grep -q '^WEB_IP=127.0.0.1' .env; then
  echo "This server has a public address, so the page opens on the server itself only. On your computer run:"
  echo "  ssh -L ${port:-8090}:127.0.0.1:${port:-8090} root@$(sed -n 's/^HOST_IP=//p' .env | tail -n1)"
  echo "and keep that open. Once your computer is on the VPN, use the VPN address instead."
fi
[ -z "$moving" ] || echo "The old package is off but still installed, in case you want to go back."
echo "Settings: $DIR/.env. To update, run this command again."
