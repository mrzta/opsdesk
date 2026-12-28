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
is_public() { # an address on the internet, not one of a home, office or provider network
  case "$1" in
    "" | 10.* | 127.* | 169.254.* | 192.168.* | 172.1[6-9].* | 172.2?.* | 172.3[01].* | 100.6[4-9].* | 100.[7-9]?.* | 100.1[01]?.* | 100.12[0-7].*) return 1 ;;
  esac
}
[ "$(id -u)" -eq 0 ] || die "run as root: ... | sudo sh"
case $(uname -m) in x86_64 | amd64) ;; *) die "OpsDesk needs a server with an Intel or AMD processor; this one is $(uname -m)." ;; esac
command -v curl >/dev/null || die "curl is missing: apt install curl"
if ! docker compose version >/dev/null 2>&1; then
  get="curl -fsSL https://get.docker.com | sudo sh"
  answer=n
  if (: < /dev/tty) 2>/dev/null; then
    printf 'Docker is missing. Install it now, with the installer from Docker itself (get.docker.com)? [Y/n] ' > /dev/tty
    read -r answer < /dev/tty || answer=n
  fi
  case $answer in "" | [Yy]*) curl -fsSL https://get.docker.com | sh ;; esac
  docker compose version >/dev/null 2>&1 || die "Docker is missing. Install it with:  $get  and then run this command again."
fi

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
  len=$(ip -4 -o addr show 2>/dev/null | awk -v ip="$ip" '{for (i=1; i<=NF; i++) if ($i=="inet") { split($(i+1), a, "/"); if (a[1]==ip) { print a[2]; exit } }}')
  echo "HOST_IP=$ip" >> .env
  echo "HOST_NET_PREFIX=${len:-24}" >> .env
  # The page opens on this address, behind the account and HTTPS. OPSDESK_PRIVATE=1 keeps it off the internet.
  if [ -n "${OPSDESK_PRIVATE:-}" ] && ! grep -q '^WEB_IP=.' .env; then echo "WEB_IP=127.0.0.1" >> .env; fi
fi
# Installers before this one closed the page on a public address. Open it if nobody has an account yet.
if [ "$file" = compose.yaml ] && [ -z "${OPSDESK_PRIVATE:-}" ] && grep -q '^WEB_IP=127.0.0.1$' .env &&
  ! grep -q '^OPSDESK_VPN_AUTH="*none' .env && is_public "$(sed -n 's/^HOST_IP=//p' .env | tail -n1)"; then
  has=0
  docker exec opsdesk test -f /var/lib/opsdesk-vpn/admin.json 2>/dev/null || has=$?
  if [ "$has" = 1 ]; then # exactly "no such file", not a container that is not running
    sed -i '/^WEB_IP=127.0.0.1$/d' .env
    echo "The page now opens on this server's own address, so you can create your account."
  fi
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
docker compose --progress quiet up -d || go_back "The container did not start. Is a port taken? Then choose another in $DIR/.env (OPSDESK_VPN_PORT for the page, VPN_PORT for the VPN) and run this again"
wait_healthy() {
  for _ in $(seq 60); do
    status=$(docker inspect -f '{{.State.Status}}' opsdesk 2>/dev/null || true)
    state=$(docker inspect -f '{{.State.Health.Status}}' opsdesk 2>/dev/null || true)
    [ "$state" != healthy ] || break
    [ "$status" != exited ] && [ "$status" != dead ] || break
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
# A new server with a public address gets its VPN and its first device here, so one link is all that is left.
code="" link="" cert=""
port=$(sed -n 's/^OPSDESK_VPN_PORT=//p' .env | tr -d '"' | tail -n1)
port=${port:-8090}
host=$(sed -n 's/^HOST_IP=//p' .env | tail -n1)
web=$(sed -n 's/^WEB_IP=//p' .env | tail -n1)
web=${web:-$host}
[ "$file" = compose.yaml ] || web=$(docker exec opsdesk cut -d' ' -f1 /run/opsdesk.bind)
STATE=/var/lib/opsdesk-vpn
if ! docker exec opsdesk test -f $STATE/admin.json; then
  if [ -z "$moving" ] && [ "$file" = compose.yaml ] && is_public "$host"; then
    if ! docker exec opsdesk test -f $STATE/first-device && ! docker exec opsdesk test -f /etc/opsdesk-vpn/server.conf; then
      docker exec opsdesk opsdesk first-device make "$host" || true
      docker restart opsdesk >/dev/null # with the new network, and a certificate for its addresses
      wait_healthy
      [ "$state" = healthy ] || { docker compose logs --tail 30 opsdesk >&2; go_back "The container did not restart cleanly"; }
    fi
    ! docker exec opsdesk test -f $STATE/first-device || code=$(docker exec opsdesk opsdesk first-device code) || code=""
  fi
  token=$(docker exec opsdesk cat $STATE/setup-token 2>/dev/null) || token=""
  cert=$(docker exec opsdesk cat $STATE/tls/cert.pem | sed -n '/BEGIN CERT/,/END CERT/p;/END CERT/q' | grep -v -e '-----' | base64 -d | sha256sum | cut -c1-64) || cert=""
  # What comes after # stays out of every request: the app reads the certificate's fingerprint, or the VPN's code, from it.
  [ -z "$token" ] || link="https://$web:$port/setup?token=$token#${code:-cert=$cert}"
fi
udp=$(sed -n 's/^VPN_PORT=//p' .env | tail -n1 | grep . || echo 51820)
if [ -z "$link" ]; then
  echo "OpsDesk is running: https://$web:$port/"
elif [ "$web" = 127.0.0.1 ] && [ -n "$code" ]; then # the page is closed to the internet: the VPN is the way in
  echo
  echo "The server is ready. Its page only opens through the VPN, because WEB_IP is 127.0.0.1 in $DIR/.env."
  echo "Let UDP port $udp in at your provider. Then paste this whole code in the OpsDesk VPN app on your Windows PC"
  echo "(https://github.com/mrzta/opsdesk/releases/latest):"
  echo
  echo "$code"
  echo
  echo "Keep the code to yourself: whoever has it can create your account."
elif [ "$web" = 127.0.0.1 ]; then
  echo "OpsDesk is running, but its page only opens on this server, because WEB_IP is 127.0.0.1 in $DIR/.env."
  echo "Remove that line and run this command again to get a link for your computer."
else
  echo
  echo "The server is ready. This is your link:"
  echo
  echo "$link"
  echo
  echo "On a Windows PC: install OpsDesk VPN (https://github.com/mrzta/opsdesk/releases/latest), open it and paste the whole link."
  echo "Without the app: open the link in a browser. It warns once, because the server made its own certificate."
  echo "Then create your account. Until you do, keep the link to yourself: whoever has it can create it."
  echo
  if is_public "$web"; then
    echo "Does it not open? Let TCP port $port and UDP port $udp in, in the firewall on your provider's website."
  elif outside=$(curl -4 -fsS -m 5 https://checkip.amazonaws.com 2>/dev/null) && is_public "$outside"; then
    # Amazon, Google, Oracle and Azure give a server a private address and pass its public one on.
    echo "Is this a rented server? Then use this link instead, and let TCP port $port and UDP port $udp in, in the"
    echo "firewall on your provider's website:"
    echo
    echo "https://$outside:$port/setup?token=$token#${code:-cert=$cert}"
  fi
  echo
fi
[ -z "$moving" ] || echo "The old package is off but still installed, in case you want to go back."
echo "Settings: $DIR/.env. To update, run this command again."
