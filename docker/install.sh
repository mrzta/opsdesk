#!/bin/sh
# Install OpsDesk VPN in Docker, or update it. Run as root on the server:
#   curl -fsSL https://raw.githubusercontent.com/mrzta/opsdesk-vpn/main/docker/install.sh | sh
# A WireGuard server from an earlier host install of OpsDesk moves into the container, once:
# same keys, devices, addresses and port, and connected devices stay connected. Nothing is
# deleted; the old host service is only turned off, and turned on again if the container does
# not start.
# A new server gets its own network and published ports (compose.yaml). A server that is moved in
# stays in the host's network (compose.host.yaml), so everything on its VPN address keeps answering.
# All of it is in functions, and only the last line starts them: of a download that is cut off nothing runs.
set -eu
RAW=${OPSDESK_RAW:-https://raw.githubusercontent.com/mrzta/opsdesk-vpn/main}
DIR=${OPSDESK_DIR:-/opt/opsdesk}
OLD_STATE=/var/lib/opsdesk-vpn
UNITS="opsdesk-vpn.service opsdesk-vpn-dns.service opsdesk-vpn-firewall.service opsdesk-vpn-history.timer
  opsdesk-vpn-patch.timer opsdesk-vpn-cert-renew.timer opsdesk-vpn-dns-lists.timer"
told=""
die() { told=1; printf '\n%s\n' "$*" >&2; exit 1; }
again="Run the same line again; nothing is lost."
# get takes a file out of the image that is installed, so that the two always fit. An older image has none: then the newest.
get() {
  { { docker run --rm --network none --entrypoint cat "$IMAGE" "/usr/lib/opsdesk-vpn/install/${1##*/}" > "$2.new" 2>/dev/null ||
    curl -fsSL "$RAW/$1" -o "$2.new"; } && mv "$2.new" "$2"; } || die "The download failed. $again"
}
# private makes an empty file that only root can read, before anything is in it. umask is not enough: a folder with an access list of its own ignores it.
private() { rm -f "$1" && true > "$1" && chmod 600 "$1"; }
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
# behind_proxy writes down that the page is at this name behind a reverse proxy, or takes away what this installer wrote for it.
behind_proxy() {
  [ -z "$(tail -c1 .env)" ] || echo >> .env
  sed -i '/^OPSDESK_VPN_CANONICAL_URL=.*# by the installer$/d; /^OPSDESK_TRUSTED_PROXY=.*# by the installer$/d' .env
  [ -z "$1" ] || [ -n "$(setting OPSDESK_VPN_CANONICAL_URL)" ] || echo "OPSDESK_VPN_CANONICAL_URL=https://$1 # by the installer" >> .env
}
wait_healthy() {
  for _ in $(seq 60); do
    status=$(docker inspect -f '{{.State.Status}}' opsdesk 2>/dev/null || true)
    state=$(docker inspect -f '{{.State.Health.Status}}' opsdesk 2>/dev/null || true)
    [ "$state" != healthy ] || break
    [ "$status" != exited ] && [ "$status" != dead ] || break
    # Docker starts one that ends again, after a pause that doubles each time: the eighth is half a minute later.
    [ "$(docker inspect -f '{{.RestartCount}}' opsdesk 2>/dev/null || echo 0)" -lt 8 ] || break
    sleep 2
  done
}
id_of() { docker image inspect -f '{{.Id}}' "$1" 2>/dev/null || true; }
number_of() { docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' "$1" 2>/dev/null | grep -Ex '[0-9]+([.][0-9]+)+' || true; }
# What an install can change stays beside it until the new version works: these files, and which version the name of the image leads to here.
kept="" tag="" stage=""
undo() {
  for f in $kept; do mv -f "$f.before" "$f" || true; done
  kept=""
  [ -z "$tag" ] || docker tag "$tag" "$IMAGE" >/dev/null 2>&1 || true
  tag=""
}
# broke_off is for an end that nobody planned: Ctrl-C, a full disk, a connection to this server that is gone.
broke_off() {
  case $stage in
    files)
      undo
      [ -n "$told" ] || printf '\n%s\n' "The installer stopped before it was done. Nothing was started, and what was there is as it was. $again" >&2
      ;;
    started) go_back "The installer was stopped before OpsDesk worked. Run the same line again." ;;
  esac
}
# save_copy keeps what a new version could change, for root only: the keys, the settings and the accounts. Without the history of the traffic, which
# is a database in use, and without the key for saved passwords, which belongs in no copy. The last three stay.
save_copy() {
  place=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/lib/opsdesk-vpn"}}{{.Source}}{{end}}{{end}}' opsdesk) || place=""
  [ -d "$place" ] || die "$no_copy"
  mkdir -p /var/backups
  number=$(number_of "$before")
  copy=/var/backups/opsdesk-before-update-$(date +%Y%m%d-%H%M%S)${number:+-from-$number}.tar.gz
  set --
  for p in /etc/wireguard /etc/opsdesk-vpn "$PWD" "$place"; do [ ! -e "$p" ] || set -- "$@" "${p#/}"; done
  { private "$copy" && { tar -C / --exclude='*history.db*' --exclude=master.key --exclude='*.before' -czf "$copy" "$@" 2>/dev/null || [ $? -eq 1 ]; }; } || { rm -f "$copy"; die "$no_copy"; }
  printf '%s\n' /var/backups/opsdesk-before-update-*.tar.gz | sort -r | tail -n +4 | while read -r old; do rm -f "$old"; done
  echo "Saved the keys, the settings and the accounts as they are now to $copy"
}
first="" moving="" before="" copy=""
no_copy="A copy of the keys and the settings could not be made in /var/backups, so nothing was changed. Is the disk full? Look with: df -h. Then run the same line again."
go_back() { # why
  stage=""
  trap '' INT TERM HUP
  if [ -z "$first" ]; then
    new=$(id_of "$IMAGE")
    undo # the files that fit what ran before
    docker_image=$IMAGE
    if [ -n "$before" ] && [ "$before" != "$new" ]; then docker_image=$(stay); fi
    OPSDESK_IMAGE=$docker_image docker compose --progress quiet up -d >/dev/null 2>&1 || true
    wait_healthy
    [ "$state" = healthy ] || die "$1
What ran before does not start either.${copy:+ The keys, the settings and the accounts from before are in $copy}"
    [ "$before" != "$new" ] || die "$1
It runs again with the settings from before. Nothing was lost."
    die "$1
The version from before runs again, and stays until you run the same line again. Nothing was lost."
  fi
  docker compose --progress quiet down >/dev/null 2>&1 || true # so that the next run moves the data again
  undo
  [ -n "$moving" ] || die "$1"
  # shellcheck disable=SC2086  # a list
  systemctl enable --now $UNITS >/dev/null 2>&1 || true
  die "$1
The installed package is running again. Nothing was lost."
}
# stay writes the version from before into .env, so that Docker does not take the one that did not start again, also not after a "pull".
# The next run of this installer takes the line out. The version goes by its number, which is always the same one; without a number by its id.
stay() {
  name_of=${IMAGE%@*}
  case ${name_of##*/} in *:*) name_of=${name_of%:*} ;; esac
  number=$(number_of "$before")
  stays=$name_of:$number
  [ -n "$number" ] && docker tag "$before" "$stays" >/dev/null 2>&1 || stays=$before
  { # it has to run again, also when the disk is full
    sed -i '/^OPSDESK_IMAGE=.* # by the installer$/d' .env
    [ -z "$(tail -c1 .env)" ] || echo >> .env
    echo "OPSDESK_IMAGE=$stays # by the installer" >> .env
  } 2>/dev/null || true
  echo "$stays"
}
is_public() { # an address on the internet, not one of a home, office or provider network
  case "$1" in
    "" | 10.* | 127.* | 169.254.* | 192.168.* | 172.1[6-9].* | 172.2?.* | 172.3[01].* | 100.6[4-9].* | 100.[7-9]?.* | 100.1[01]?.* | 100.12[0-7].*) return 1 ;;
  esac
}

# main is the work itself. Its lines stand at the left, because some of them are texts that go over more than one line.
main() {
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
before=$(docker inspect -f '{{.Image}}' opsdesk 2>/dev/null) || before="" # the version that runs now
trap broke_off EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
# An update changes these. They are kept until it has worked, so that a failed one leaves this folder as it was.
stage=files
if [ -f .env ]; then
  chmod 600 .env # the link of a backup can be in it for a while
  [ ! -f master.key ] || chmod 600 master.key
  for f in compose.yaml compose.domain.yaml .env; do
    [ ! -f "$f" ] || { cp -p "$f" "$f.before"; kept="$kept $f"; }
  done
fi
# After an update that did not start the version from before stayed. Now the newest gets another try.
stayed=$(sed -n 's/^OPSDESK_IMAGE=\(.*\) # by the installer$/\1/p' .env 2>/dev/null | tail -n1)
[ -z "$stayed" ] || { sed -i '/^OPSDESK_IMAGE=.* # by the installer$/d' .env; echo "An update did not start here before, so this server stayed on $stayed. The newest version gets another try."; }
# The one that Docker will take too: from this line, from .env, or the newest.
IMAGE=${OPSDESK_IMAGE:-$(setting OPSDESK_IMAGE)}
IMAGE=${IMAGE:-ghcr.io/mrzta/opsdesk:latest}
[ -n "${OPSDESK_IMAGE:-}" ] || [ -z "$(setting OPSDESK_IMAGE)" ] ||
  echo "This server stays on $IMAGE, because $DIR/.env says OPSDESK_IMAGE. For the newest version take that line out, and run the same line again."
if [ -z "${OPSDESK_IMAGE:-}" ] || ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "Downloading OpsDesk. This can take a few minutes ..."
  # Versions that no container uses go first, or each update fills the disk a little more. The one that runs now stays, also after this update.
  docker image prune -f --filter "label=org.opencontainers.image.title=OpsDesk VPN" >/dev/null 2>&1 || true
  tag=$(id_of "$IMAGE")
  docker pull -q "$IMAGE" >/dev/null || die "The download failed. Is the disk full? Look with: df -h. $again"
fi
[ -z "$before" ] || [ "$before" = "$(id_of "$IMAGE")" ] || save_copy
file=compose.yaml
if [ -f compose.yaml ]; then
  ! grep -q '^ *network_mode: host' compose.yaml || file=compose.host.yaml
elif ls /etc/wireguard/*.conf >/dev/null 2>&1; then
  file=compose.host.yaml
fi
get "$file" compose.yaml
if [ ! -f .env ]; then
  get docker/env.example .env.new
  # The key for saved credentials as a Docker secret, outside the data volume and its copies. Only for a
  # new install: an existing one already has its key in the volume, and credentials sealed with it.
  if [ ! -d "$OLD_STATE" ] && ! ls /etc/wireguard/*.conf >/dev/null 2>&1; then
    get compose.secrets.yaml compose.secrets.yaml
    # A key that is already there is from an install that was cut off: keep it.
    [ -s master.key ] || { private master.key.new && head -c 32 /dev/urandom > master.key.new && mv master.key.new master.key; } ||
      die "The key for saved passwords could not be written. Is the disk full? $again"
    echo "COMPOSE_FILE=compose.yaml:compose.secrets.yaml" >> .env.new
  fi
  chmod 600 .env.new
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
# A first install asks for the name, when somebody is there to answer and the line gave none.
if [ -z "${OPSDESK_VPN_DOMAIN+set}" ] && [ "$file" = compose.yaml ] && [ -z "$(docker ps -aq -f name='^opsdesk$')" ] &&
  [ -z "$(setting OPSDESK_VPN_DOMAIN)$(setting OPSDESK_VPN_CANONICAL_URL)" ] && (: < /dev/tty) 2>/dev/null; then
  printf 'Does this server have a name of its own, like vpn.example.com, that leads to it?\nThen the page gets a certificate that every browser trusts: its own, or the one of a reverse proxy that is on this server already.\nType the name, or press Enter to go without one: ' > /dev/tty
  read -r OPSDESK_VPN_DOMAIN < /dev/tty || OPSDESK_VPN_DOMAIN=""
  [ -n "$OPSDESK_VPN_DOMAIN" ] || unset OPSDESK_VPN_DOMAIN
fi
# The name of this server, from this line or from before. An empty one on this line takes it away.
name=$(setting OPSDESK_VPN_DOMAIN)
named=""
if [ -n "${OPSDESK_VPN_DOMAIN+set}" ]; then
  named=1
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
[ -n "$name" ] || [ -z "$named" ] || behind_proxy "" # the line took the name away, so also from behind a proxy

# Before anything is started: what the VPN needs from this server. What is wrong is said all at once, and nothing is started then.
# What is only worth knowing, about the name, is said and the install goes on.
wrong="" notes=""
miss() { wrong="$wrong
- $1"; }
note() { notes="$notes
- $1"; }
listens() { ss -H -l -n "-$1" "sport = :$2" 2>/dev/null | grep -q .; } # u or t, and a port
holds() { ss -H -l -n -p "-$1" "sport = :$2" 2>/dev/null | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | head -n1; }
# WireGuard itself is part of this server's Linux, not of the image: a container has no Linux of its own. It is loaded now, and each time
# the server starts. Where it is built in there is nothing to load.
if modprobe wireguard 2>/dev/null && [ -d /etc/modules-load.d ]; then echo wireguard > /etc/modules-load.d/opsdesk.conf; fi
# So it is also this server's own updates that keep it new.
[ ! -f /var/run/reboot-required ] ||
  note "This server has an update that waits for a restart. When that is a new Linux, the WireGuard in it is not in use yet. Once it suits you: reboot"
if command -v apt-get >/dev/null 2>&1 && ! dpkg -s unattended-upgrades >/dev/null 2>&1; then
  note "This server does not update itself, so its Linux, with WireGuard in it, grows old. To change that: apt-get install -y unattended-upgrades"
fi
if [ "$file" = compose.yaml ] && [ -z "$(docker ps -aq -f name='^opsdesk$')" ]; then
  # WireGuard is part of Linux since version 5.6. A server that is itself a container of the hosting company often has none.
  if ip link add opsdesk-check type wireguard 2>/dev/null; then
    ip link delete opsdesk-check 2>/dev/null || true
  else
    miss "This server's Linux has no WireGuard (version $(uname -r)). Take a server with Ubuntu 24.04 that is a real virtual machine (KVM), not a container (OpenVZ, LXC)."
  fi
  check=$(setting VPN_PORT)
  check=${check:-51820}
  ! listens u "$check" || miss "UDP port $check, for the VPN, is in use by another program$(holds u "$check" | sed 's/^./: &/'). Is that another WireGuard? Stop it, or take another port: echo VPN_PORT=51821 >> $DIR/.env"
  check=$(setting OPSDESK_VPN_PORT)
  check=${check:-8090}
  ! listens t "$check" || miss "TCP port $check, for the page, is in use by another program$(holds t "$check" | sed 's/^./: &/'). Take another port: echo OPSDESK_VPN_PORT=8091 >> $DIR/.env"
  free=$(df -Pk "$(docker info -f '{{.DockerRootDir}}' 2>/dev/null || echo /)" 2>/dev/null | awk 'NR==2 {print $4}')
  [ -z "$free" ] || [ "$free" -ge 1048576 ] || miss "The disk has less than 1 GB free. Make room, or take a bigger server."
fi
if [ -n "$name" ] && [ -n "$named" ]; then
  mine=$(setting HOST_IP)
  is_public "$mine" || mine=$(curl -4 -fsS -m 5 https://checkip.amazonaws.com 2>/dev/null | tr -cd '0-9.') || mine=""
  leads=$(getent ahosts "$name" 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ' ' | sed 's/ $//') || leads=""
  holder=$(holds t 443)
  if [ -z "$leads" ]; then
    note "The name $name is not known yet. Make an A record for it${mine:+ with $mine}, at the company where you have the domain. The certificate comes once that is there."
  elif [ -n "$mine" ] && ! printf ' %s ' "$leads" | grep -qF " $mine "; then
    note "The name $name leads to $leads, and this server is $mine. That is right when a reverse proxy or Cloudflare is in front: the page then comes through it.
  The VPN never does: devices connect to $mine itself. Without anything in front, change the A record to $mine."
  fi
  [ -z "$holder" ] || [ -n "$(docker ps -q -f name='^opsdesk$' -f publish=443)" ] ||
    note "Port 443 on this server belongs to another program: $holder. The page goes behind it, and the end of this says what to add to it."
fi
[ -z "$wrong" ] || die "This server is not ready for the VPN yet:$wrong

Nothing was started. Put that right and run the same line again."
[ -z "$notes" ] || printf 'Before it starts:%s\n\n' "$notes"

# From here on a run that ends before OpsDesk works goes back to what was there. It goes on when the connection to this server breaks off:
# that can be one through the VPN, which starts again now.
if [ -z "$(docker ps -aq -f name='^opsdesk$')" ]; then
  first=1
  if [ -d "$OLD_STATE" ] || ls /etc/wireguard/*.conf >/dev/null 2>&1; then
    saved=/var/backups/opsdesk-before-docker-$(date +%Y%m%d-%H%M%S).tar.gz
    mkdir -p /var/backups
    set --
    for p in etc/wireguard etc/opsdesk-vpn etc/default/opsdesk-vpn var/lib/opsdesk-vpn; do [ ! -e "/$p" ] || set -- "$@" "$p"; done
    if [ $# -gt 0 ]; then
      { private "$saved" && { tar -C / -czf "$saved" "$@" 2>/dev/null || [ $? -eq 1 ]; }; } || { rm -f "$saved"; die "$no_copy"; }
      echo "Saved the current setup to $saved"
    fi
  fi
  stage=started
  trap '' HUP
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
  docker compose --progress quiet up --no-start || go_back "The container could not be made (see above). Is the disk full? Put that right and run the same line again."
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

echo "Starting ..."
no_name="" started=1 behind=""
stage=started
trap '' HUP
docker compose --progress quiet up -d || started=""
if [ -n "$started" ] && [ -n "$name" ] && grep -q '# by the installer$' .env; then
  behind_proxy "" # the name has port 443 for itself now
  docker compose --progress quiet up -d || true
elif [ -z "$started" ] && [ -n "$name" ]; then # the VPN comes first
  # Another program has port 443: mostly a reverse proxy, like nginx, Caddy or Traefik. The page goes behind it, with the proxy's certificate.
  use_name ""
  behind_proxy "$name"
  if docker compose --progress quiet up -d; then
    started=1 behind=$name name=""
    holder=$(ss -ltnpH 'sport = :443' 2>/dev/null | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | head -n1)
    # What comes from this server itself, so also from a proxy on it, reaches the container from the first address of its network.
    gate=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.Gateway}} {{end}}' opsdesk 2>/dev/null | cut -d' ' -f1)
    if [ -n "$gate" ] && [ -z "$(setting OPSDESK_TRUSTED_PROXY)" ]; then
      echo "OPSDESK_TRUSTED_PROXY=$gate # by the installer" >> .env
      docker compose --progress quiet up -d || true
    fi
  else
    behind_proxy ""
    use_name "$name"
  fi
fi
[ -n "$started" ] || go_back "OpsDesk did not start (see above). Does it say that a port is in use? Then another program on this server has it. Take another one for the page or for the VPN, with one of these lines, and then run the same line again:
  echo OPSDESK_VPN_PORT=8091 >> $DIR/.env
  echo VPN_PORT=51821 >> $DIR/.env"
wait_healthy
if [ "$state" != healthy ]; then
  docker compose logs --tail 30 opsdesk >&2 || true
  go_back "OpsDesk did not start (see above). Run the same line again. Still not? Report it at https://github.com/mrzta/opsdesk-vpn/issues, without the link if you see one."
fi
# It works, so this is what stays.
stage=""
for f in $kept; do rm -f "$f.before"; done
kept=""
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
      [ "$state" = healthy ] || { docker compose logs --tail 30 opsdesk >&2 || true; go_back "OpsDesk did not start again. Run the same line again."; }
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
[ -z "$no_name" ] || { echo "$no_name"; echo; }
if [ -n "$behind" ]; then
  echo "Another program on this server has port 443${holder:+: $holder}. OpsDesk takes it for your reverse proxy: the page is at https://$behind/"
  echo "as soon as that program passes it on, with its own certificate. It has to send the page to https://$web:$port, which has a"
  echo "certificate of its own that the proxy does not know. The link above works meanwhile."
  echo
  case $holder in
    nginx*) snippets=nginx ;; caddy*) snippets=caddy ;; *) snippets="nginx caddy" ;;
  esac
  for kind in $snippets; do
    if [ "$kind" = nginx ]; then
      cat <<END
nginx, in the server block of $behind:
    location / {
        proxy_pass https://$web:$port;
        proxy_ssl_verify off;
        proxy_http_version 1.1;
        proxy_buffering off;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-Host \$host;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }

END
    else
      cat <<END
Caddy, in the Caddyfile:
    $behind {
        reverse_proxy https://$web:$port {
            transport http {
                tls_insecure_skip_verify
            }
        }
    }

END
    fi
  done
  echo "A proxy in a container, or on another machine, and everything else about it: https://github.com/mrzta/opsdesk-vpn/blob/main/docs/REVERSE-PROXY.md"
  echo "The VPN itself never goes through the proxy: UDP port $udp stays open to the internet, on this server's own address."
  echo "Was it not a reverse proxy? Stop that program and run the same line again, with the name: OpsDesk then gets the certificate itself."
  echo
fi
[ -z "$cert" ] || [ -n "$trusted" ] || { echo "Check code of this server. The certificate that your browser shows has the same one, as SHA-256; if not, somebody is in between:"; echo "$cert" | tr '[:lower:]' '[:upper:]' | sed 's/../&:/g; s/:$//'; }
echo
[ -z "$copy" ] || echo "Something wrong with this version? What was there before is in $copy, and the way back to it is here:
https://github.com/mrzta/opsdesk-vpn/blob/main/docs/SERVER.md#go-back-to-the-version-from-before"
echo "To update OpsDesk later, run the same line again. Settings: $DIR/.env"
}

main
