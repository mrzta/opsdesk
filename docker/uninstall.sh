#!/bin/sh
# Take OpsDesk VPN off this server again, with everything the installer and the server made. Run as root:
#   curl -fsSL https://raw.githubusercontent.com/mrzta/opsdesk-vpn/main/docker/uninstall.sh | sh
# It asks first. Without a question, for a server that is set up and taken down again and again:
#   curl -fsSL .../docker/uninstall.sh | OPSDESK_UNINSTALL=yes sh
# OPSDESK_KEEP_DATA=1 keeps the keys, the devices and the admin account: the next install is the same VPN again.
# Docker itself stays, and so does what is not from here: another WireGuard tunnel, the package of an older OpsDesk,
# its copy in /var/backups, and cloudflare-ddns. The copies that updates made go with the rest: the keys are in them.
# All of it is in functions, and only the last line starts them: of a download that is cut off nothing runs.
set -eu
DIR=${OPSDESK_DIR:-/opt/opsdesk}
IMAGE=${OPSDESK_IMAGE:-ghcr.io/mrzta/opsdesk}
die() { printf '\n%s\n' "$*" >&2; exit 1; }
setting() { sed -n "s/^$1=//p" "$DIR/.env" 2>/dev/null | tail -n1 | sed "s/[[:space:]]#.*//; s/[\"'[:space:]]//g"; }

main() {
[ "$(id -u)" -eq 0 ] || die "You are signed in as $(id -un), not as root. Run the same line again, but with  | sudo sh  at the end."
case $DIR in /*/*) ;; *) die "OPSDESK_DIR has to be a folder like /opt/opsdesk, and not: $DIR" ;; esac
keep=${OPSDESK_KEEP_DATA:-}
state=$(setting OPSDESK_STATE_VOLUME) logs=$(setting OPSDESK_LOGS_VOLUME)
state=${state:-opsdesk-state} logs=${logs:-opsdesk-logs}
card=$(sed -n 's/^INTERFACE=//p' /etc/opsdesk-vpn/server.conf 2>/dev/null | tr -d '"' | head -n1)
ours="" hostnet=""
[ ! -f /etc/opsdesk-vpn/server.conf ] || ours=1 # else /etc/wireguard is not known to be from here
# Only in the host's network the tunnel is the host's own. With a network of its own, a wg0 on this server is somebody else's.
! grep -qs 'network_mode: *host' "$DIR/compose.yaml" || hostnet=1

if [ "${OPSDESK_UNINSTALL:-}" != yes ]; then
  (: < /dev/tty) 2>/dev/null || die "Nobody is there to ask. To remove it without a question, put OPSDESK_UNINSTALL=yes before sh."
  if [ -n "$keep" ]; then
    echo "This stops OpsDesk VPN and removes its program. The keys, the devices and the admin account stay for the next install." > /dev/tty
  else
    echo "This removes OpsDesk VPN from this server for good: the admin account, every device and every key.
Each device then needs a new invitation. Press Disconnect on the devices first, or they wait for a server that is gone." > /dev/tty
  fi
  printf 'Type yes to go on: ' > /dev/tty
  read -r answer < /dev/tty || answer=""
  [ "$answer" = yes ] || die "Nothing was removed."
fi

# The container first: it takes its own tunnel and firewall rules with it.
if command -v docker >/dev/null 2>&1; then
  if [ -f "$DIR/compose.yaml" ]; then
    (cd "$DIR" && docker compose --progress quiet down --remove-orphans >/dev/null 2>&1) || true
  fi
  docker rm -f opsdesk >/dev/null 2>&1 || true
  [ -n "$keep" ] || docker volume rm "$state" "$logs" >/dev/null 2>&1 || true
  docker images --format '{{.Repository}}:{{.Tag}}' "$IMAGE" 2>/dev/null | grep -v '<none>' | while read -r tag; do docker rmi "$tag" >/dev/null 2>&1 || true; done
fi

# In the host's network the tunnel, the links to other devices and the rules are the host's own, and stay when the container goes.
for link in $(ip -o link show 2>/dev/null | sed -n 's/^[0-9]*: \(opsx[0-9]*\)[:@].*/\1/p') ${hostnet:+${ours:+$card}}; do
  ip link show "$link" >/dev/null 2>&1 && ip -d link show "$link" | grep -q wireguard && ip link delete "$link" 2>/dev/null || true
done
# Its chains all begin with OPSDESK-, for IPv4 and IPv6. First every rule that leads to one, then the chains themselves.
for cmd in iptables ip6tables; do
  command -v $cmd >/dev/null 2>&1 || continue
  for table in filter nat mangle raw; do
    rules=$($cmd -w -t $table -S 2>/dev/null) || continue
    printf '%s\n' "$rules" | grep -e '-j OPSDESK-' | grep -v '^-A OPSDESK-' | sed 's/^-A /-D /' | while read -r rule; do
      # shellcheck disable=SC2086  # the words of one rule, as iptables printed them
      $cmd -w -t $table $rule 2>/dev/null || true
    done
    chains=$(printf '%s\n' "$rules" | sed -n 's/^-N \(OPSDESK-[A-Za-z0-9_-]*\)$/\1/p')
    for chain in $chains; do $cmd -w -t $table -F "$chain" 2>/dev/null || true; done
    for chain in $chains; do $cmd -w -t $table -X "$chain" 2>/dev/null || true; done
  done
done
rm -f /etc/modules-load.d/opsdesk.conf
if [ -f /etc/sysctl.d/99-opsdesk.conf ]; then
  rm -f /etc/sysctl.d/99-opsdesk.conf
  sysctl --system >/dev/null 2>&1 || true
fi

left=""
if [ -z "$keep" ]; then
  rm -rf /etc/opsdesk-vpn "$DIR" /var/backups/opsdesk-before-update-*
  # /etc/wireguard can hold a tunnel that is not from here. Only when ours is the one tunnel in it, all of it goes.
  others=$(find /etc/wireguard -maxdepth 1 -name '*.conf' ! -name "${card:-wg0}.conf" 2>/dev/null | head -n1)
  if [ -z "$ours" ]; then
    : # no server of ours was set up here: the folder is not touched
  elif [ -z "$others" ]; then
    rm -rf /etc/wireguard
  elif [ -d /etc/wireguard ]; then
    rm -rf "/etc/wireguard/$card.conf" /etc/wireguard/configs
    left="/etc/wireguard has another tunnel, $others, so that folder stays. Files of OpsDesk can still be in it."
  fi
else
  # The program's files go; .env and the key of the secrets stay next to the data.
  find "$DIR" -maxdepth 1 -type f ! -name .env ! -name master.key -delete 2>/dev/null || true
fi

if [ -n "$keep" ]; then
  echo "OpsDesk VPN is stopped and its program is removed. Its data is kept: the installer brings the same VPN back."
else
  echo "OpsDesk VPN is removed from this server."
fi
[ -z "$left" ] || echo "$left"
ls /var/backups/opsdesk-before-docker-* >/dev/null 2>&1 && echo "The copies of an older install in /var/backups are still there." || true
}

main
