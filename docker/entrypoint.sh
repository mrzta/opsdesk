#!/bin/sh
# Container entrypoint: WireGuard, its firewall rules and DNS, the first-run admin link, the web UI.
set -eu
STATE=${OPSDESK_VPN_STATE:-/var/lib/opsdesk-vpn}
PORT=${OPSDESK_VPN_PORT:-8090}
HELPER=/usr/lib/opsdesk-vpn/bin/opsdesk-vpn-helper
SERVER_CONF=/etc/opsdesk-vpn/server.conf
HOST_IP=${OPSDESK_HOST_IP:-} HOST_IP=${HOST_IP%%/*} # set when the container has its own network
RESTORE_URL=${OPSDESK_VPN_RESTORE_URL:-}
WEB=opsdesk-vpn # the web interface runs as this user, with no capabilities; only the helper daemon is root
LOGFILE=${OPSDESK_VPN_LOG:-/var/log/opsdesk-vpn/actions.log}
PY=/usr/lib/opsdesk-vpn/venv/bin/python
echo $$ > /run/opsdesk.pid # `systemctl restart opsdesk-vpn` (docker/systemctl) ends this process
install -d -m 0700 /etc/opsdesk-vpn /etc/wireguard
install -d -m 0700 "$STATE" "$STATE/tls"

# What this container was given. A missing right is reported here, plainly, not as a failing command later.
cap_eff=$(sed -n 's/^CapEff:[[:space:]]*//p' /proc/self/status)
if [ -n "$cap_eff" ] && [ $(( 0x$cap_eff & (1 << 12) )) -eq 0 ]; then
  echo "warning: this container lacks the NET_ADMIN capability, so WireGuard and the firewall rules cannot work." >&2
  echo "  Add  cap_add: [NET_ADMIN]  to the service in compose.yaml (the files in the repository have it)." >&2
fi
if [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 1)" = 0 ]; then
  echo "warning: IPv4 forwarding is off, so VPN devices cannot reach anything past this server." >&2
  echo "  Run on the host:  sysctl -w net.ipv4.ip_forward=1  (compose.yaml sets it for its own network)." >&2
fi
if [ "${OPSDESK_VPN_AUTH:-password}" = none ] && [ "${OPSDESK_WEB_IP:-}" != 127.0.0.1 ] && [ "${OPSDESK_WEB_IP:-}" != ::1 ]; then
  echo "refusing to start: OPSDESK_VPN_AUTH=none would put the VPN's admin page, with no sign-in, on the network." >&2
  echo "  Remove it from .env (the default is a password), or set WEB_IP=127.0.0.1 to keep the page on this server only." >&2
  exit 2
fi

# The key that encrypts saved credentials can live outside the state volume: a Docker secret (see compose.yaml).
# A key already in the volume wins, so a server that has saved credentials never loses them.
KEY_SECRET=/run/secrets/opsdesk_master_key
if [ -s "$KEY_SECRET" ] && [ ! -e "$STATE/master.key" ]; then
  if [ "$(wc -c < "$KEY_SECRET")" -eq 32 ]; then
    (umask 077; cat "$KEY_SECRET" > /run/opsdesk-master.key)
    chown "$WEB:$WEB" /run/opsdesk-master.key
    export OPSDESK_VPN_KEY_FILE=/run/opsdesk-master.key
  else
    echo "warning: the opsdesk_master_key secret is not 32 bytes; ignored" >&2
  fi
elif [ -s "$KEY_SECRET" ]; then
  echo "note: $STATE/master.key exists, so the opsdesk_master_key secret is not used (saved credentials are sealed with that key)." >&2
fi
KEY=${OPSDESK_VPN_KEY_FILE:-$STATE/master.key}
if [ ! -e "$KEY" ]; then
  (umask 077; head -c 32 /dev/urandom > "$KEY")
  chown "$WEB:$WEB" "$KEY"
fi

# A new container can restore a backup from the Move wizard before its VPN is created.
if [ -n "$RESTORE_URL" ] && [ ! -f "$STATE/admin.json" ] && [ ! -f "$SERVER_CONF" ]; then
  echo "Restoring a backup into this new server ..."
  restore_file=$(mktemp)
  if "$PY" -I /usr/local/lib/opsdesk-fetch.py "$RESTORE_URL" "$restore_file"; then
    if preview=$("$HELPER" backup-stage < "$restore_file" 2>/dev/null); then
      backup_id=$(printf '%s' "$preview" | "$PY" -c 'import json,sys; print(json.load(sys.stdin).get("id", ""))' 2>/dev/null || true)
      version=$(sed -n 's/^version = "\(.*\)"/\1/p' /usr/lib/opsdesk-vpn/pyproject.toml | head -n1)
      if [ -n "$backup_id" ] && "$HELPER" backup-restore "id=$backup_id" "server=$(hostname | tr -c 'A-Za-z0-9._-' '-')" "version=${version:-unknown}" >/dev/null; then
        echo "Backup restored."
      else
        echo "warning: the backup could not be restored; this server is empty" >&2
      fi
    else
      echo "warning: the download is not a valid backup" >&2
    fi
  else
    echo "warning: could not download the backup from the Move link" >&2
  fi
  rm -f "$restore_file"
fi

lan_ip() { ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1; }
if [ -z "${OPSDESK_VPN_BIND:-}" ]; then
  for _ in $(seq 30); do [ -z "$(lan_ip)" ] || break; sleep 1; done # the network can come up after Docker
fi

if [ -f "$SERVER_CONF" ]; then
  IFACE=$(sed -n 's/^INTERFACE=//p' "$SERVER_CONF" | tr -d '"')
  # A server moved from the host's network can have rules for Docker's chain, which only exists there.
  if [ -n "$HOST_IP" ] && grep -q DOCKER-USER "/etc/wireguard/$IFACE.conf" 2>/dev/null; then
    iptables -N DOCKER-USER 2>/dev/null && iptables -A FORWARD -j DOCKER-USER
  fi
  # In the host's network it is already up when only the container restarted: nobody drops.
  systemctl start "wg-quick@$IFACE" || echo "warning: WireGuard did not start (see above)" >&2
  # The network card's name changes with a new machine, or between the two kinds of Docker network.
  settle_out=$("$HELPER" server-settle 2>&1) || echo "warning: $settle_out" >&2
  # These rules are lost when the host restarts: put them back.
  net_out=$("$HELPER" net-apply 2>&1) || echo "warning: the firewall rules were not applied: $net_out" >&2
  # A failure is reported and the web UI still starts.
  if dns_out=$("$HELPER" dns-setup 2>&1); then
    echo "DNS for VPN clients: answering (ad blocking and internal names)."
  else
    echo "warning: DNS for VPN clients is not running: $dns_out" >&2
    echo "  Port 53 on the VPN address must be free (stop AdGuard Home, Pi-hole or similar on the host)." >&2
  fi
fi

if [ -z "${OPSDESK_VPN_BIND:-}" ]; then # this machine's own address and the VPN's
  OPSDESK_VPN_BIND=$(lan_ip)
  [ -z "${IFACE:-}" ] || OPSDESK_VPN_BIND="$OPSDESK_VPN_BIND $(ip -4 -o addr show dev "$IFACE" 2>/dev/null | sed -n 's/.* inet \([0-9.]*\).*/\1/p' | head -n1)"
  OPSDESK_VPN_BIND=$(echo "$OPSDESK_VPN_BIND" | xargs) # no stray spaces
fi
[ -n "$OPSDESK_VPN_BIND" ] || { echo "No network address found. Set OPSDESK_VPN_BIND in .env." >&2; exit 2; }
export OPSDESK_VPN_BIND
echo "$OPSDESK_VPN_BIND" > /run/opsdesk.bind # for the health check
if [ -n "$HOST_IP" ] && [ -f "$SERVER_CONF" ] && ! grep -qE "^PORT=\"?${OPSDESK_PUBLISHED_PORT:-51820}\"?\$" "$SERVER_CONF"; then
  echo "warning: Docker passes on UDP port ${OPSDESK_PUBLISHED_PORT:-51820}, but the VPN uses another ($(grep ^PORT= "$SERVER_CONF")). Set VPN_PORT to it in .env and run: docker compose up -d" >&2
fi

if [ ! -f "$STATE/tls/cert.pem" ]; then
  HOST=$(hostname)
  SAN="DNS:$HOST"; for a in $HOST_IP ${OPSDESK_WEB_IP:-} $OPSDESK_VPN_BIND; do SAN="$SAN,IP:$a"; done
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7300 -subj "/CN=$HOST" \
    -addext "subjectAltName=$SAN" -keyout "$STATE/tls/key.pem" -out "$STATE/tls/cert.pem" 2>/dev/null
  chmod 0600 "$STATE/tls/key.pem"
fi
if [ ! -f "$STATE/admin.json" ] && [ "${OPSDESK_VPN_AUTH:-password}" != none ]; then
  [ -s "$STATE/setup-token" ] || (umask 077; openssl rand -hex 24 > "$STATE/setup-token")
  echo "Create your admin account (this link works once):"
  for a in ${OPSDESK_WEB_IP:-${HOST_IP:-$OPSDESK_VPN_BIND}}; do echo "  https://$a:$PORT/setup?token=$(cat "$STATE/setup-token")"; done
fi

# The web process owns its files in the state volume; the helper's (network rules, DNS, certificates'
# account, backups) stay root's. The directory is sticky: the web process can add files, not replace root's.
chown "root:$WEB" "$STATE"
chmod 1770 "$STATE"
for f in "$STATE"/* "$STATE"/.[!.]*; do
  [ -e "$f" ] || [ -L "$f" ] || continue
  case ${f##*/} in
    network.json | dns-zone.json | dns | dns-settings.json | acme | cert-renew.json | backups | backup-verifications.json | .moving) ;;
    *) chown -R -h "$WEB:$WEB" "$f" ;;
  esac
done
LOGDIR=$(dirname "$LOGFILE")
install -d -m 1771 -o root -g "$WEB" "$LOGDIR" # Caddy passes through to its own folder in it
touch "$LOGFILE"
chown "root:$WEB" "$LOGFILE"
chmod 0660 "$LOGFILE"
SYSTEMLOG=${OPSDESK_VPN_SYSTEM_LOG:-/var/log/opsdesk-vpn/system.log}
install -d -m 1771 -o root -g "$WEB" "$(dirname "$SYSTEMLOG")"
touch "$SYSTEMLOG"
chown "root:$WEB" "$SYSTEMLOG"
chmod 0640 "$SYSTEMLOG"

# The one root process the web interface talks to, over a socket only it can reach. It is restarted if it stops.
STOPPING=/run/opsdesk-stopping
rm -f "$STOPPING" /run/opsdesk-job-*
(while :; do
  "$HELPER" serve || true
  [ ! -e "$STOPPING" ] || exit 0
  echo "the helper daemon stopped; starting it again" >&2
  sleep 1
done) &
helper_sup=$!
for _ in $(seq 50); do [ -S /run/opsdesk/helper.sock ] && break; sleep 0.2; done
[ -S /run/opsdesk/helper.sock ] || echo "warning: the helper daemon did not start; the web interface will report it" >&2

# The sign-in page for sites put online: a socket only the web interface (owner) and Caddy (group) reach.
install -d -m 0750 -o "$WEB" -g opsdesk-online /run/opsdesk-gate
export OPSDESK_VPN_GATE=/run/opsdesk-gate/gate.sock
online_out=$("$HELPER" online-start 2>&1) || echo "warning: the sites online were not started: $online_out" >&2
opsdesk-online &
online_pid=$!
opsdesk-jobs &
jobs_pid=$!
# No capabilities, no new privileges, no root: a flaw in the web interface gives an attacker this user, not the container.
opsdesk-as-web env HOME=/tmp "$PY" -m gunicorn -c /usr/lib/opsdesk-vpn/gunicorn.conf.py app:app &
web=$!

# Stopping (an update, `docker stop`): the web interface finishes its requests, no new background job
# starts, and one that is running, such as a certificate renewal, gets up to 20 seconds to finish.
trap ': > "$STOPPING"; kill -TERM "$web" 2>/dev/null || true' TERM INT
code=0
wait "$web" || code=$?
if [ -e "$STOPPING" ]; then # the signal ended the first wait, not the web interface
  code=0
  wait "$web" || code=$?
fi
: > "$STOPPING"
n=0
while [ "$n" -lt 20 ]; do
  set -- /run/opsdesk-job-*
  [ -e "$1" ] || break
  [ "$n" -gt 0 ] || echo "stopping: waiting for a background job to finish (${1##*-job-})"
  n=$((n + 1))
  sleep 1
done
kill -TERM "$online_pid" "$jobs_pid" "$helper_sup" 2>/dev/null || true
exit "$code"
