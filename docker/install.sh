#!/bin/sh
# Install OpsDesk VPN in Docker, or update it. Run as root on the server:
#   curl -fsSL https://raw.githubusercontent.com/mrzta/opsdesk-vpn/main/docker/install.sh | sh
# A WireGuard server from an earlier host install of OpsDesk moves into the container, once:
# same keys, devices, addresses and port, and connected devices stay connected. Nothing is
# deleted; the old host service is only turned off, and turned on again if the container does
# not start.
# A new server gets its own network and published ports (compose.yaml). A server that is moved in
# stays in the host's network (compose.host.yaml), so everything on its VPN address keeps answering.
set -eu
RAW=${OPSDESK_RAW:-https://raw.githubusercontent.com/mrzta/opsdesk-vpn/main}
DIR=${OPSDESK_DIR:-/opt/opsdesk}
OLD_STATE=/var/lib/opsdesk-vpn
UNITS="opsdesk-vpn.service opsdesk-vpn-dns.service opsdesk-vpn-firewall.service opsdesk-vpn-history.timer
  opsdesk-vpn-patch.timer opsdesk-vpn-cert-renew.timer opsdesk-vpn-dns-lists.timer"
die() { printf '\n%s\n' "$*" >&2; exit 1; }
again="Run the same line again; nothing is lost."
# get takes a file out of the image that is installed, so that the two always fit. An older image has none: then the newest.
get() {
  { { docker run --rm --network none --entrypoint cat "$IMAGE" "/usr/lib/opsdesk-vpn/install/${1##*/}" > "$2.new" 2>/dev/null ||
    curl -fsSL "$RAW/$1" -o "$2.new"; } && mv "$2.new" "$2"; } || die "The download failed. $again"
}
setting() { sed -n "s/^$1=//p" .env 2>/dev/null | tail -n1 | sed "s/[[:space:]]#.*//; s/[\"'[:space:]]//g"; } # what .env says
# use_name puts the name of this server into .env, or takes it away. Docker then opens port 443 as well, or not; in the host's network that takes no file.
use_name() {
  [ -z "$(tail -c1 .env)" ] || echo >> .env
  sed -i '/^OPSDESK_VPN_DOMAIN=/d' .env
  [ -z "$1" ] || echo "OPSDESK_VPN_DOMAIN=$1" >> .env
  had=$(setting COMPOSE_FILE)
  files=$(printf %s "$had" | sed 's/:compose\.domain\.yaml//')
  if [ -n "$1" ] && [ "$file" = compose.yaml ]; then
    if [ -z "$files" ]; then
      files=compose.yaml
      [ ! -f compose.override.yaml ] || files=$files:compose.override.yaml # what Docker takes by itself
    fi
    files=$files:compose.domain.yaml
  fi
  [ "$files" = "$had" ] || { sed -i '/^COMPOSE_FILE=/d' .env; [ -z "$files" ] || echo "COMPOSE_FILE=$files" >> .env; }
}
# use_ddns puts the small container that keeps a name at Cloudflare pointing here (compose.ddns.yaml) among what Docker starts, or takes it out.
use_ddns() {
  [ -z "$(tail -c1 .env)" ] || echo >> .env
  sed -i '/^OPSDESK_DDNS_NAME=/d' .env
  [ -z "$1" ] || echo "OPSDESK_DDNS_NAME=$1" >> .env
  had=$(setting COMPOSE_FILE)
  files=$(printf %s "$had" | sed 's/:compose\.ddns\.yaml//')
  if [ -n "$1" ]; then
    if [ -z "$files" ]; then
      files=compose.yaml
      [ ! -f compose.override.yaml ] || files=$files:compose.override.yaml # what Docker takes by itself
    fi
    files=$files:compose.ddns.yaml
  fi
  [ "$files" = "$had" ] || { sed -i '/^COMPOSE_FILE=/d' .env; [ -z "$files" ] || echo "COMPOSE_FILE=$files" >> .env; }
}
a_name='([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]'
# ask_ddns asks for the name and for the token of Cloudflare, and tries both once before anything is switched on. It leaves the name in ddns,
# or nothing when the person goes without or it did not work.
ask_ddns() { # why it asks, the name to offer
  ddns=""
  printf '\n%s\nDo you have a domain at Cloudflare? Then a name of it can follow this server by itself.\nType that name, like vpn.example.com, and press Enter%s. Or type n to go without: ' \
    "$1" "${2:+, or only press Enter for $2}" > /dev/tty
  read -r typed < /dev/tty || typed=n
  typed=$(printf %s "${typed:-$2}" | tr '[:upper:]' '[:lower:]' | sed 's|^https://||; s|[/.[:space:]]*$||')
  case $typed in "" | n | no) return 0 ;; esac
  printf %s "$typed" | grep -Eqx "$a_name" || { echo "That is not a name like vpn.example.com, so it goes on without. To be asked again: the same line, with OPSDESK_DDNS=1 before sh."; return 0; }
  wrote=""
  if [ ! -s cloudflare.token ]; then
    printf '\nNow a token, so that this server may change that one name. At dash.cloudflare.com: My Profile, API Tokens, Create Token,\nthe template "Edit zone DNS", and under Zone Resources only your domain. Paste it here and press Enter.\nYou see nothing while you paste: ' > /dev/tty
    trap 'stty echo < /dev/tty 2>/dev/null; exit 130' INT TERM
    stty -echo < /dev/tty 2>/dev/null || true
    read -r secret < /dev/tty || secret=""
    stty echo < /dev/tty 2>/dev/null || true
    trap - INT TERM
    echo > /dev/tty
    printf %s "$secret" | grep -Eqx '[A-Za-z0-9_-]{20,200}' || { echo "That is not a token of Cloudflare, so it goes on without. To be asked again: the same line, with OPSDESK_DDNS=1 before sh."; return 0; }
    (umask 077; printf '%s\n' "$secret" > cloudflare.token)
    secret="" wrote=1
  fi
  echo "Asking Cloudflare ..."
  if said=$(docker run --rm --user 0:0 --cap-drop ALL --read-only --entrypoint opsdesk -e OPSDESK_DDNS_NAME="$typed" -e CLOUDFLARE_API_TOKEN_FILE=/run/token \
    -v "$DIR/cloudflare.token:/run/token:ro" "$IMAGE" ddns --once 2>&1); then
    ddns=$typed
    echo "$typed now points at this server, and follows it when its address changes."
    return 0
  fi
  printf '%s\n' "$said" | sed 's/^[0-9-]* [0-9:,]* [A-Z]* opsdesk[^]]*\] //' | grep -v '^usage\|^  ' || true
  case $said in *"usage: opsdesk"*) echo "This version of OpsDesk can not do that yet." ;; esac
  [ -z "$wrote" ] || rm -f cloudflare.token
  echo "So it goes on without the name at Cloudflare. To be asked again: the same line, with OPSDESK_DDNS=1 before sh."
}
is_public() { # an address on the internet, not one of a home, office or provider network
  case "$1" in
    "" | 10.* | 127.* | 169.254.* | 192.168.* | 172.1[6-9].* | 172.2?.* | 172.3[01].* | 100.6[4-9].* | 100.[7-9]?.* | 100.1[01]?.* | 100.12[0-7].*) return 1 ;;
  esac
}
[ "$(id -u)" -eq 0 ] || die "You are signed in as $(id -un), not as root. Run the same line again, but with  | sudo ${OPSDESK_VPN_DOMAIN:+OPSDESK_VPN_DOMAIN=$OPSDESK_VPN_DOMAIN }sh  at the end."
case $(uname -m) in x86_64 | amd64) ;; *) die "OpsDesk needs a server with an Intel or AMD processor (x86), and this one is $(uname -m). Order another one, not ARM." ;; esac
command -v curl >/dev/null || die "curl is missing: apt install curl"
if ! docker compose version >/dev/null 2>&1; then
  answer=n
  if (: < /dev/tty) 2>/dev/null; then
    printf 'OpsDesk runs in Docker, which is not on this server yet. Install it now, with the installer from Docker itself (get.docker.com)?\nPress Enter for yes, or type n: ' > /dev/tty
    read -r answer < /dev/tty || answer=n
  fi
  case $answer in "" | [Yy]*)
    echo "Docker now prints a lot of text, also a warning. That is normal."
    curl -fsSL https://get.docker.com | sh || true
    docker compose version >/dev/null 2>&1 || die "Docker could not be installed. Wait 5 minutes and run the same line again. Still not? Reinstall the server with Ubuntu 24.04 on your hosting company's website, and start again."
    ;;
  esac
  docker compose version >/dev/null 2>&1 || die "Docker is missing. Install it with
  curl -fsSL https://get.docker.com | sh
and then run the same line again."
fi

mkdir -p "$DIR"
cd "$DIR"
# The one that Docker will take too: from this line, from .env, or the newest.
IMAGE=${OPSDESK_IMAGE:-$(setting OPSDESK_IMAGE)}
IMAGE=${IMAGE:-ghcr.io/mrzta/opsdesk:latest}
if [ -z "${OPSDESK_IMAGE:-}" ] || ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "Downloading OpsDesk. This can take a few minutes ..."
  docker pull -q "$IMAGE" >/dev/null || die "The download failed. $again"
fi
file=compose.yaml
if [ -f compose.yaml ]; then
  ! grep -q '^ *network_mode: host' compose.yaml || file=compose.host.yaml
elif ls /etc/wireguard/*.conf >/dev/null 2>&1; then
  file=compose.host.yaml
fi
get "$file" compose.yaml
new=""
if [ ! -f .env ]; then
  new=1
  get docker/env.example .env.new
  # The key for saved credentials as a Docker secret, outside the data volume and its copies. Only for a
  # new install: an existing one already has its key in the volume, and credentials sealed with it.
  if [ ! -d "$OLD_STATE" ] && ! ls /etc/wireguard/*.conf >/dev/null 2>&1; then
    get compose.secrets.yaml compose.secrets.yaml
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
  [ -n "$ip" ] || die "This server's address was not found. Run this with the number of your server, and then the same line again:
  echo HOST_IP=203.0.113.25 >> $DIR/.env"
  # As a prefix length, so that LAN access knows how big the network is.
  len=$(ip -4 -o addr show 2>/dev/null | awk -v ip="$ip" '{for (i=1; i<=NF; i++) if ($i=="inet") { split($(i+1), a, "/"); if (a[1]==ip) { print a[2]; exit } }}')
  echo "HOST_IP=$ip" >> .env
  echo "HOST_NET_PREFIX=${len:-24}" >> .env
fi
# Installers before this one closed the page on a public address. Open it if nobody has an account yet.
if [ "$file" = compose.yaml ] && grep -q '^WEB_IP=127.0.0.1$' .env &&
  ! grep -q '^OPSDESK_VPN_AUTH="*none' .env && is_public "$(sed -n 's/^HOST_IP=//p' .env | tail -n1)"; then
  has=0
  docker exec opsdesk test -f /var/lib/opsdesk-vpn/admin.json 2>/dev/null || has=$?
  if [ "$has" = 1 ]; then # exactly "no such file", not a container that is not running
    sed -i '/^WEB_IP=127.0.0.1$/d' .env
    echo "The page now opens on this server's own address, so you can create your account."
  fi
fi
# The name of this server, from this line or from before. An empty one on this line takes it away.
name=$(setting OPSDESK_VPN_DOMAIN)
if [ -n "${OPSDESK_VPN_DOMAIN+set}" ]; then
  name=$(printf %s "$OPSDESK_VPN_DOMAIN" | tr '[:upper:]' '[:lower:]' | sed 's|^https://||; s|[/.]*$||')
  [ -z "$name" ] || printf %s "$name" | grep -Eqx '([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]' ||
    die "OPSDESK_VPN_DOMAIN has to be a name like vpn.example.com, and not: $OPSDESK_VPN_DOMAIN"
  unset OPSDESK_VPN_DOMAIN # Docker takes it from .env
  if [ -n "$name" ]; then
    case "$(setting WEB_IP)" in 127.* | ::1) die "WEB_IP in $DIR/.env closes the page to everybody but this server, and a name opens it. Remove that line first, or go without a name." ;; esac
    [ "$(setting OPSDESK_VPN_PORT)" != 443 ] || die "The name needs port 443, which is the port of the page now. Remove the line OPSDESK_VPN_PORT=443 from $DIR/.env, and run the same line again."
    [ "$(setting OPSDESK_VPN_AUTH)" != none ] || die "OPSDESK_VPN_AUTH=none in $DIR/.env lets anybody in, and a name leads them there. Remove that line first, or go without a name."
    echo "The certificate for $name comes from Let's Encrypt. Its terms: https://letsencrypt.org/repository/"
    echo "The name becomes public, in the list that has every certificate. Whoever finds it there only finds the sign-in page."
  fi
fi
[ -z "$name" ] || [ "$file" != compose.yaml ] || get compose.domain.yaml compose.domain.yaml
use_name "$name"

# A server at home: its address on the internet changes, and a name at Cloudflare can follow it. It is asked once, at a new server that is
# not on the internet with its own address, and whenever this line has OPSDESK_DDNS=1. With OPSDESK_DDNS= and nothing after it, it stops.
ddns=$(setting OPSDESK_DDNS_NAME)
if grep -q 'compose\.ddns\.yaml' .env && [ -z "$ddns" ]; then ddns=$name; fi # the name of the server itself
can_ask=""
! (: < /dev/tty) 2>/dev/null || can_ask=1
if [ -n "${OPSDESK_DDNS+set}" ]; then
  case $OPSDESK_DDNS in
    "" | 0 | n | no | off)
      [ -z "$ddns" ] || echo "The name at Cloudflare no longer follows this server. Its record stays as it is now."
      ddns=""
      rm -f cloudflare.token
      docker rm -f opsdesk-ddns >/dev/null 2>&1 || true
      ;;
    *)
      [ -n "$can_ask" ] || die "Nobody is there to answer. Run the line in a terminal, or see docs/SERVER.md for how to do it by hand."
      rm -f cloudflare.token # a new one is asked for
      ask_ddns "A name at Cloudflare for this server." "${ddns:-$name}"
      ;;
  esac
  unset OPSDESK_DDNS
elif [ -n "$new" ] && [ -n "$can_ask" ] && [ "$file" = compose.yaml ] && ! is_public "$(setting HOST_IP)"; then
  ask_ddns "Is this server at home, behind a router? Then its address on the internet can change, and devices would lose the way to it." "$name"
fi
if [ -n "$ddns" ] && [ ! -s cloudflare.token ]; then # without it Docker starts nothing at all
  echo "The file $DIR/cloudflare.token is gone, so the name at Cloudflare no longer follows this server. To give a new token: the same line, with OPSDESK_DDNS=1 before sh."
  ddns=""
fi
[ -z "$ddns" ] || get compose.ddns.yaml compose.ddns.yaml
use_ddns "$ddns"

first="" moving=""
before=$(docker inspect -f '{{.Image}}' opsdesk 2>/dev/null) || before="" # the version that runs now
go_back() { # why
  if [ -z "$first" ] && [ -n "$before" ] && [ "$before" != "$(docker image inspect -f '{{.Id}}' "$IMAGE" 2>/dev/null)" ]; then
    OPSDESK_IMAGE=$before docker compose --progress quiet up -d >/dev/null 2>&1 || true
    wait_healthy
    [ "$state" != healthy ] || die "$1
The version from before runs again. Nothing was lost."
  fi
  [ -z "$first" ] || docker compose --progress quiet down >/dev/null 2>&1 || true # so that the next run moves the data again
  [ -n "$moving" ] || die "$1"
  # shellcheck disable=SC2086  # a list
  systemctl enable --now $UNITS >/dev/null 2>&1 || true
  die "$1
The installed package is running again. Nothing was lost."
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
    fi' || go_back "The data could not be moved into the container."
fi

wait_healthy() {
  for _ in $(seq 60); do
    status=$(docker inspect -f '{{.State.Status}}' opsdesk 2>/dev/null || true)
    state=$(docker inspect -f '{{.State.Health.Status}}' opsdesk 2>/dev/null || true)
    [ "$state" != healthy ] || break
    [ "$status" != exited ] && [ "$status" != dead ] || break
    sleep 2
  done
}
echo "Starting ..."
no_name="" started=1
docker compose --progress quiet up -d || started=""
if [ -z "$started" ] && [ -n "$ddns" ]; then # the VPN comes first
  use_ddns ""
  if docker compose --progress quiet up -d; then
    started=1
    echo "What keeps the name at Cloudflare up to date did not start, so OpsDesk goes on without it. To try again: the same line, with OPSDESK_DDNS=1 before sh."
    ddns=""
  else
    use_ddns "$ddns"
  fi
fi
if [ -z "$started" ] && [ -n "$name" ]; then # the VPN comes first
  use_name ""
  if docker compose --progress quiet up -d; then
    started=1
    no_name="Another program on this server has port 443, often a web server like nginx, Apache or Caddy. So OpsDesk goes on without the name $name.
Stop that program, or let it pass the page on (README, under Settings). Then run the same line again, with the name."
    name=""
  else
    use_name "$name"
  fi
fi
[ -n "$started" ] || go_back "OpsDesk did not start (see above). Does it say that a port is in use? Then another program on this server has it. Take another one for the page or for the VPN, with one of these lines, and then run the same line again:
  echo OPSDESK_VPN_PORT=8091 >> $DIR/.env
  echo VPN_PORT=51821 >> $DIR/.env"
wait_healthy
if [ "$state" != healthy ]; then
  docker compose logs --tail 30 opsdesk >&2
  go_back "OpsDesk did not start (see above). Run the same line again. Still not? Report it at https://github.com/mrzta/opsdesk-vpn/issues, without the link if you see one."
fi
docker exec opsdesk rm -f /var/lib/opsdesk-vpn/.moving
[ "$restore_env" = 0 ] || sed -i '/^OPSDESK_VPN_RESTORE_URL=/d' .env
# The container starts WireGuard from now on.
if [ -f /etc/opsdesk-vpn/server.conf ]; then
  systemctl disable "wg-quick@$(sed -n 's/^INTERFACE=//p' /etc/opsdesk-vpn/server.conf | tr -d '"')" >/dev/null 2>&1 || true
fi
# A new server with a public address gets its VPN here, so one link is all that is left.
link="" cert="" token=""
fingerprint() { # of the certificate that the page has now
  cert=$(docker exec opsdesk cat /var/lib/opsdesk-vpn/tls/cert.pem | sed -n '/BEGIN CERT/,/END CERT/p;/END CERT/q' | grep -v -e '-----' | base64 -d | sha256sum | cut -c1-64) || cert=""
}
port=$(setting OPSDESK_VPN_PORT)
port=${port:-8090}
host=$(sed -n 's/^HOST_IP=//p' .env | tail -n1)
web=$(sed -n 's/^WEB_IP=//p' .env | tail -n1)
web=${web:-$host}
[ "$file" = compose.yaml ] || web=$(docker exec opsdesk cut -d' ' -f1 /run/opsdesk.bind)
STATE=/var/lib/opsdesk-vpn
if ! docker exec opsdesk test -f $STATE/admin.json; then
  if [ -z "$moving" ] && [ "$file" = compose.yaml ] && is_public "$host"; then
    if ! docker exec opsdesk test -f /etc/opsdesk-vpn/server.conf; then
      docker exec opsdesk opsdesk make-vpn "$host" || true
      docker restart opsdesk >/dev/null # with the new network, and a certificate for its addresses
      wait_healthy
      [ "$state" = healthy ] || { docker compose logs --tail 30 opsdesk >&2; go_back "OpsDesk did not start again. Run the same line again."; }
    fi
  fi
  token=$(docker exec opsdesk cat $STATE/setup-token 2>/dev/null) || token=""
fi
page=https://$web:$port trusted=""
if [ -n "$name" ]; then
  for i in $(seq 60); do
    code=0
    said=$(docker exec opsdesk opsdesk domain) || code=$?
    [ "$code" = 3 ] || break
    [ "$i" != 1 ] || echo "Getting the certificate for $name. This can take two minutes ..."
    sleep 2
  done
  case $code in
    0) page=$said trusted=1 ;;
    1) no_name="There is no certificate for $name yet, so take the address above for now. $said
OpsDesk tries again by itself. The page says how it goes, under Settings, Web interface." ;;
    *) no_name="There is no certificate for $name yet, so take the address above for now. The page says how it goes, under Settings, Web interface." ;;
  esac
fi
[ -z "$token" ] || link="$page/setup?token=$token"
udp=$(sed -n 's/^VPN_PORT=//p' .env | tail -n1 | grep . || echo 51820)
fingerprint
firewall="on your hosting company's website, under Firewall: let TCP port $port${name:+, TCP port 443} and UDP port $udp in from everywhere. Leave the other rules as they are."
if [ -z "$link" ]; then
  echo
  echo "OpsDesk is running: $page/"
elif [ "$web" = 127.0.0.1 ]; then
  echo "OpsDesk is running, but its page only opens on this server, because WEB_IP is 127.0.0.1 in $DIR/.env."
  echo "Remove that line and run the same line again to get a link for your computer."
else
  echo
  echo "The server is ready. This is your link:"
  echo
  echo "$link"
  echo
  echo "1. To copy it, drag over all of it with the mouse, from https to the last letter, and press Ctrl+C."
  if [ -n "$trusted" ]; then
    echo "2. Open it in the browser on your PC. It opens without a warning. Does the browser warn? Then stop: somebody is in between."
  else
    echo "2. Open it in the browser on your PC. The browser warns once, because the server made its own certificate:"
    echo "   compare it with the check code below, then choose Advanced and Continue."
  fi
  echo "3. Make your account there, and then a person for yourself. You get a server, a name and a password for the app:"
  echo "   https://github.com/mrzta/opsdesk-vpn/releases/latest"
  echo "Never send this link to anyone: whoever opens it first owns the server."
  echo
  if [ -n "$trusted" ] || is_public "$web"; then
    echo "Does the page not open? Then open its door $firewall"
  elif outside=$(curl -4 -fsS -m 5 https://checkip.amazonaws.com 2>/dev/null) && is_public "$outside"; then
    # Amazon, Google, Oracle and Azure give a server a private address and pass its public one on.
    echo "Is this a rented server? Then use this link instead:"
    echo
    echo "https://$outside:$port/setup?token=$token"
    echo
    echo "Does it not answer? Then open its door $firewall"
  fi
  echo
fi
[ -z "$moving" ] || echo "The old package is off but still installed, in case you want to go back."
[ -z "$ddns" ] || { echo "$ddns follows this server at Cloudflare. What it does: docker logs opsdesk-ddns"; echo; }
[ -z "$no_name" ] || { echo "$no_name"; echo; }
[ -z "$cert" ] || [ -n "$trusted" ] || { echo "Check code of this server. The certificate that your browser shows has the same one, as SHA-256; if not, somebody is in between:"; echo "$cert" | tr '[:lower:]' '[:upper:]' | sed 's/../&:/g; s/:$//'; }
echo
echo "To update OpsDesk later, run the same line again. Settings: $DIR/.env"
