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
docker build -q --build-arg VERSION="$(cat .github/version)" -t "$OPSDESK_IMAGE" .
echo "size: $(docker image inspect -f '{{.Size}}' "$OPSDESK_IMAGE" | numfmt --to=si)"
sh packaging/scan-image.sh "$OPSDESK_IMAGE"

docker pull -q ghcr.io/mrzta/opsdesk:latest; echo "size before: $(docker image inspect -f "{{.Size}}" ghcr.io/mrzta/opsdesk:latest | numfmt --to=si)"
docker run --rm --entrypoint sh cgr.dev/chainguard/wolfi-base:latest -c "apk update; apk search wg-quick; apk search wireguard; busybox --list | xargs"
docker run --rm --entrypoint sh "$OPSDESK_IMAGE" -c "ls -la /usr/bin /usr/lib/opsdesk-vpn /usr/lib/opsdesk-vpn/bin; du -xk / 2>/dev/null | sort -n | tail -25"; docker history "$OPSDESK_IMAGE"
step "install"
sh docker/install.sh || fail "the installer"
healthy
inside cat $STATE/tls/cert.pem > "$OPSDESK_DIR/cert.pem"
url=$(docker logs opsdesk 2>&1 | grep -o "https://$ip:8090/setup?token=[0-9a-f]\{48\}") || fail "no setup link"
page || fail "the setup page, over HTTPS with the server's own certificate"
[ "$(inside opsdesk version)" = "$(cat .github/version)" ] || fail "version"
[ -z "$(inside find / -xdev -iname '*python*')" ] || fail "Python is in the image"

step "rights"
pid=$(docker top opsdesk -eo pid,args | awk '/opsdesk serve$/ { print $1 }')
status=$(tr -s '\t ' ' ' < "/proc/$pid/status")
for want in "Uid: 10001 10001 10001 10001" "Gid: 10001 10001 10001 10001" "Groups: " "CapInh: 0\{16\}" "CapPrm: 0\{16\}" \
  "CapEff: 0\{16\}" "CapBnd: 0\{16\}" "CapAmb: 0\{16\}" "NoNewPrivs: 1"; do
  echo "$status" | grep -qx "$want" || fail "the web interface has not: $want"
done
[ "$(inside stat -c '%a %u:%g' /run/opsdesk /run/opsdesk/helper.sock | xargs)" = "750 0:10001 660 0:10001" ] || fail "the helper's socket"
for tool in cat cp cut readlink rm sort stat stty sysctl tail test touch; do # for wg-quick, the installer and the manual
  inside which $tool >/dev/null || fail "$tool is not in the image"
done

step "stop, and start again with the same data"
before=$(inside sha256sum $STATE/tls/cert.pem $STATE/setup-token /run/opsdesk-master.key)
began=$(date +%s)
docker stop -t 30 opsdesk >/dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' opsdesk)" = 0 ] && [ $(($(date +%s) - began)) -lt 25 ] || fail "stopping"
healthy
[ "$(inside sha256sum $STATE/tls/cert.pem $STATE/setup-token /run/opsdesk-master.key)" = "$before" ] || fail "the data changed"

commands=$(inside opsdesk helper help 2>&1) || true
for cmd in server-init server-settle net-apply dns-setup add conf provider-set exit-set links-check; do
  case "$commands" in *[{,]"$cmd"[,}]*) ;; *) missing="${missing:-} $cmd" ;; esac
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

device() { # NAME: a network of its own, whose only way out is the VPN
  inside opsdesk helper conf "$1" > "/tmp/$1.conf"
  address=$(sed -n 's/^Address *= *\([0-9.]*\).*/\1/p' "/tmp/$1.conf")
  ip netns add "$1"
  ip link add "$1" type wireguard
  grep -v -E '^(Address|DNS|MTU) ' "/tmp/$1.conf" > "/tmp/$1.wg"
  wg setconf "$1" "/tmp/$1.wg"
  ip link set "$1" netns "$1"
  ip -n "$1" address add "$address/32" dev "$1"
  ip -n "$1" link set "$1" up
  ip -n "$1" route add default dev "$1"
}
device first-device
url=https://10.8.0.1:8090/
page ip netns exec first-device || fail "the page through the VPN"
ip netns exec first-device dig +time=5 @10.8.0.1 opsdesk-dns-check >/dev/null || fail "DNS through the VPN"

step "an exit node"
internet=198.51.100.7 # stands for the internet: this machine answers there, to the exit node and to the container
ip address add $internet/32 dev lo
key=$(wg genkey)
ip link add exit type wireguard
wg genkey > /tmp/exit.key
wg set exit listen-port 51999 private-key /tmp/exit.key peer "$(echo "$key" | wg pubkey)" allowed-ips 10.77.0.2/32
ip address add 10.77.0.1/24 dev exit
ip link set exit up
inside opsdesk helper add phone full >/dev/null || fail "add"
device phone
reached() { ip netns exec phone ping -q -c 3 -W 3 $internet >/dev/null; }
through() { wg show exit transfer | cut -f2; }
reached || fail "a device without an exit reaches the internet"
[ "$(through)" = 0 ] || fail "nobody chose the exit yet"
echo "{\"key\":\"$key\",\"pub\":\"$(wg pubkey < /tmp/exit.key)\",\"endpoint\":\"$ip:51999\",\"address\":\"10.77.0.2\",\"ask\":\"10.77.0.1\"}" |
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
