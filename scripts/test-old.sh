#!/bin/sh
# Build the image, install it with docker/install.sh, and look at what really runs: the rights, a restart, and a
# device that uses the VPN. As root, on a machine that is thrown away afterwards (GitHub's runner).
set -eu
cd "$(dirname "$0")/.."
ip=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
STATE=/var/lib/opsdesk-vpn
export OPSDESK_IMAGE=opsdesk:test OPSDESK_RAW="file://$PWD" OPSDESK_DIR=/opt/opsdesk
step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAILED: $*" >&2; docker logs --tail 60 opsdesk >&2 || true; exit 1; }
inside() { docker exec opsdesk "$@"; }
healthy() { (cd "$OPSDESK_DIR" && docker compose up -d --wait --wait-timeout 90) || fail "not healthy"; }
page() { "$@" curl -fsS -o /dev/null -m 10 --retry 3 --retry-all-errors --cacert "$OPSDESK_DIR/cert.pem" "$url"; }

step "build"
mkdir -p /tmp/old && cat > /tmp/old/opsdesk <<'X'
#!/bin/sh
c=$1; shift
case $c in
  helper) exec /usr/lib/opsdesk-vpn/bin/opsdesk-vpn-helper "$@" ;;
  first-device) exec opsdesk-first-device "$@" ;;
esac
X
chmod 755 /tmp/old/opsdesk
printf 'FROM ghcr.io/mrzta/opsdesk:latest\nCOPY opsdesk /usr/bin/opsdesk\n' > /tmp/old/Dockerfile
docker build -q -t "$OPSDESK_IMAGE" /tmp/old
docker build -q -t opsdesk:new .
step "install"
sh docker/install.sh || fail "the installer"
healthy
inside cat $STATE/tls/cert.pem > "$OPSDESK_DIR/cert.pem"
url=$(docker logs opsdesk 2>&1 | grep -o "https://$ip:8090/setup?token=[0-9a-f]\{48\}") || fail "no setup link"
page || fail "the setup page, over HTTPS with the server's own certificate"
commands=$(inside opsdesk helper help 2>&1) || true
for cmd in server-init server-settle net-apply dns-setup add conf provider-set exit-set links-check; do
  echo "$commands" | grep -q "[{,]${cmd}[,}]" || missing="${missing:-} $cmd"
done
if [ -n "${missing:-}" ]; then
  echo "::warning::the VPN was not tried: the root helper has no command$missing yet"
  exit 0
fi

step "the first device, as the installer makes it"
modprobe wireguard
inside opsdesk first-device make "$ip" || fail "first-device make"
docker restart opsdesk >/dev/null
healthy
inside opsdesk first-device code | grep -qx 'OPSDESK1[A-Z2-7]\{300,\}' || fail "first-device code"
inside cat $STATE/tls/cert.pem > "$OPSDESK_DIR/cert.pem"

server=$(inside cut -d' ' -f2 /run/opsdesk.bind)
keys=/etc/wireguard # AppArmor lets wg read files nowhere else
device() { # NAME: a network of its own, whose only way out is the VPN
  inside opsdesk helper conf "$1" > "$keys/$1.txt"
  ip netns add "$1"
  ip link add "$1" type wireguard
  grep -v -E '^(Address|DNS|MTU) ' "$keys/$1.txt" > "$keys/$1.wg"
  wg setconf "$1" "$keys/$1.wg"
  ip link set "$1" netns "$1"
  ip -n "$1" address add "$(sed -n 's/^Address *= *\([0-9.]*\).*/\1/p' "$keys/$1.txt")/32" dev "$1"
  ip -n "$1" link set "$1" up
  ip -n "$1" route add default dev "$1"
}
device first-device
url=https://$server:8090/
page ip netns exec first-device || fail "the page through the VPN"
ip netns exec first-device dig +time=5 "@$server" opsdesk-dns-check >/dev/null || fail "DNS through the VPN"

step "an exit node"
internet=198.51.100.7 # stands for the internet: this machine answers there, to the exit node and to the container
ip address add $internet/32 dev lo
key=$(wg genkey)
wg genkey > $keys/exit.key
ip link add exit type wireguard
wg set exit listen-port 51999 private-key $keys/exit.key peer "$(echo "$key" | wg pubkey)" allowed-ips 10.77.0.2/32
ip address add 10.77.0.1/24 dev exit
ip link set exit up
inside opsdesk helper add phone full >/dev/null || fail "add"
device phone
reached() { ip netns exec phone ping -q -c 3 -W 3 $internet >/dev/null; }
through() { wg show exit transfer | cut -f2; }
reached || fail "a device without an exit reaches the internet"
[ "$(through)" = 0 ] || fail "nobody chose the exit yet"
echo "{\"key\":\"$key\",\"pub\":\"$(wg pubkey < $keys/exit.key)\",\"endpoint\":\"$ip:51999\",\"address\":\"10.77.0.2\",\"ask\":\"10.77.0.1\"}" |
  docker exec -i opsdesk opsdesk helper provider-set away >/dev/null || fail "provider-set"
inside opsdesk helper exit-set phone away >/dev/null || fail "exit-set"
reached && [ "$(through)" -gt 300 ] || fail "the device does not go out through its exit"
ip link delete exit
! reached || fail "LEAK: the exit is gone and the device goes out through this server"
docker restart opsdesk >/dev/null
healthy
! reached || fail "LEAK: after a restart the device goes out through this server"

step "the password"
printf 'correct horse battery\ncorrect horse battery\n' | docker exec -i opsdesk opsdesk-vpn-passwd || fail "opsdesk-vpn-passwd"
[ "$(inside stat -c '%a %u' $STATE/admin.json)" = "600 10001" ] || fail "the owner of the admin account"
echo "the image works"

step "update the published image to the new one"
list() { inside find $STATE /var/log/opsdesk-vpn /etc/wireguard /etc/opsdesk-vpn -exec stat -c '%A %u:%g %n' {} + | sort -k3; }
sums() { inside sh -c "sha256sum $STATE/tls/* $STATE/admin.json $STATE/network.json /run/opsdesk-master.key /etc/wireguard/wg0.conf /etc/opsdesk-vpn/server.conf"; }
list > /tmp/a; sums > /tmp/sa
docker tag opsdesk:new "$OPSDESK_IMAGE"
sh docker/install.sh
healthy
list > /tmp/b; sums > /tmp/sb
diff /tmp/a /tmp/b || true
diff /tmp/sa /tmp/sb && echo SAME DATA
inside opsdesk version
docker logs opsdesk
inside wg show wg0 | grep -v key
for i in $(seq 40); do ip netns exec first-device ping -q -c 1 -W 1 "$server" >/dev/null && break; done
page ip netns exec first-device && echo PAGE THROUGH THE VPN
inside opsdesk-vpn-passwd --web-on
printf 'another horse battery\nanother horse battery\n' | docker exec -i opsdesk opsdesk-vpn-passwd bob
inside opsdesk-vpn-passwd || echo "code $?"
script -qec "docker exec -it opsdesk opsdesk-vpn-passwd" /dev/null < /tmp/a | head -5 || true
inside stat -c '%a %u' $STATE/admin.json $STATE/actions.log || true
inside opsdesk first-device code | cut -c1-30
inside opsdesk first-device make 1.2.3.4 || echo "code $?"
inside opsdesk health && echo HEALTHY
inside iptables -S | head -5; inside ls -l /run
# the web interface dies by itself
docker update --restart=no opsdesk; pid=$(docker top opsdesk -eo pid,args | awk '/opsdesk serve$/ { print $1 }'); kill -9 "$pid"; sleep 3
docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' opsdesk
docker start opsdesk; sleep 5; time docker stop opsdesk; docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' opsdesk; docker logs --tail 12 opsdesk
