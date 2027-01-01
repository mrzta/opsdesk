#!/bin/sh
# Build the image, install it with docker/install.sh, and look at what really runs: the rights, a restart, and a
# device that uses the VPN. As root, on a machine that is thrown away afterwards (GitHub's runner).
set -eu
cd "$(dirname "$0")/.."
ip=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
STATE=/var/lib/opsdesk-vpn
# The installer has to take its files from the image: there is no other place for them here.
export OPSDESK_IMAGE=opsdesk:test OPSDESK_RAW=file:///nowhere OPSDESK_DIR=/opt/opsdesk
step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAILED: $*" >&2; docker logs --tail 60 opsdesk >&2 || true; exit 1; }
inside() { docker exec opsdesk "$@"; }
healthy() { (cd "$OPSDESK_DIR" && docker compose up -d --wait --wait-timeout 90) || fail "not healthy"; }
cut_off() { # SCRIPT: what "curl | sh" runs when the download breaks off. The last one misses only the end of its last line.
  size=$(wc -c < "$1")
  for part in $((size / 10)) $((size / 4)) $((size / 2)) $((size * 3 / 4)) $((size * 9 / 10)) $((size - 3)); do head -c "$part" "$1" | sh >/dev/null 2>&1 || true; done
}
page() { "$@" curl -fsS -o /dev/null -m 10 --retry 3 --retry-all-errors --cacert "$OPSDESK_DIR/cert.pem" "$url"; }

step "build"
# A release publishes this very image. One plain manifest: OpsDesk reads the version from its label.
docker pull -q cgr.dev/chainguard/wolfi-base:latest
base=$(docker image inspect -f '{{index .RepoDigests 0}}' cgr.dev/chainguard/wolfi-base:latest | sed 's/.*@//')
BUILDX_NO_DEFAULT_ATTESTATIONS=1 docker build -q --build-arg VERSION="$(cat .github/version)" --build-arg BASE_DIGEST="$base" \
  --build-arg APP_FEED=https://github.com/mrzta/opsdesk-vpn -t "$OPSDESK_IMAGE" .
echo "size: $(docker image inspect -f '{{.Size}}' "$OPSDESK_IMAGE" | numfmt --to=si)"
sh packaging/scan-image.sh "$OPSDESK_IMAGE"
# The scan finds what it has to find, and an image that it cannot look at is not a clean one.
printf 'FROM opsdesk:test\nRUN printf "ghp%%s%%030d" _ 7 > /root/notes\n' | docker build -q -t opsdesk:bad - >/dev/null
if sh packaging/scan-image.sh opsdesk:bad >/dev/null 2>&1; then fail "the scan did not see a token"; fi
printf 'FROM opsdesk:test\nRUN rm /usr/bin/opsdesk\n' | docker build -q -t opsdesk:bad - >/dev/null
if sh packaging/scan-image.sh opsdesk:bad >/dev/null 2>&1; then fail "the scan says that an image without OpsDesk is clean"; fi
if sh packaging/scan-image.sh opsdesk:none >/dev/null 2>&1; then fail "the scan says that an image that is not there is clean"; fi
docker rmi opsdesk:bad >/dev/null

step "a download that is cut off"
cut_off docker/install.sh
[ ! -e "$OPSDESK_DIR" ] && [ ! -e /etc/modules-load.d/opsdesk.conf ] && [ -z "$(docker ps -aq -f name='^opsdesk$')" ] || fail "half an installer did something"

step "install"
sh docker/install.sh || fail "the installer"
healthy
[ "$(cat /etc/modules-load.d/opsdesk.conf)" = wireguard ] || fail "WireGuard is not loaded when this server starts again"
for file in compose.yaml compose.secrets.yaml; do cmp "$file" "$OPSDESK_DIR/$file" || fail "$file is not the one of this version"; done
inside cat $STATE/tls/cert.pem > "$OPSDESK_DIR/cert.pem"
url=$(docker logs opsdesk 2>&1 | grep -o "https://$ip:8090/setup?token=[0-9a-f]\{48\}") || fail "no setup link"
page || fail "the setup page, over HTTPS with the server's own certificate"
[ "$(inside opsdesk version)" = "$(cat .github/version)" ] || fail "version"
found=$(inside find / -xdev \( -name 'python*' -o -name 'libpython*' -o -name '*.pyc' \))
[ -z "$found" ] || fail "Python is in the image: $found"

step "rights"
pid=$(docker top opsdesk -eo pid,args | awk '/opsdesk serve$/ { print $1 }')
status=$(tr -s '\t ' ' ' < "/proc/$pid/status")
for want in "Uid: 10001 10001 10001 10001" "Gid: 10001 10001 10001 10001" "Groups: " "CapInh: 0\{16\}" "CapPrm: 0\{16\}" \
  "CapEff: 0\{16\}" "CapBnd: 0\{16\}" "CapAmb: 0\{16\}" "NoNewPrivs: 1"; do
  echo "$status" | grep -qx "$want" || fail "the web interface has not: $want"
done
[ "$(inside stat -c '%a %u:%g' /run/opsdesk /run/opsdesk/helper.sock | xargs)" = "750 0:10001 660 0:10001" ] || fail "the helper's socket"
echo "the folder: $(getfacl -cp "$OPSDESK_DIR" 2>&1 | xargs)" # one with an access list of its own ignores the umask
rights=$(stat -c '%a %n' "$OPSDESK_DIR/.env" "$OPSDESK_DIR/master.key" 2>&1 | xargs)
[ "$rights" = "600 $OPSDESK_DIR/.env 600 $OPSDESK_DIR/master.key" ] || fail "others can read the settings or the key: $rights"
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

step "the VPN, as the installer makes it, and a device"
modprobe wireguard
inside opsdesk make-vpn "$ip" || fail "make-vpn"
docker restart opsdesk >/dev/null
healthy
inside opsdesk helper add laptop full >/dev/null || fail "add"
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
device laptop
url=https://$server:8090/
page ip netns exec laptop || fail "the page through the VPN"
ip netns exec laptop dig +time=5 "@$server" opsdesk-dns-check >/dev/null || fail "DNS through the VPN"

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
pc=$(sed -n 's/^Address *= *\([0-9.]*\).*/\1/p' $keys/laptop.txt)
other() { ip netns exec phone ping -q -c 2 -W 2 "$pc" >/dev/null; }
! other || fail "devices reach each other although that is off"
echo "{\"ending\":\"vpn.example.com\",\"names\":{\"laptop\":\"$pc\"},\"own\":{\"printer\":\"192.168.77.20\"},\"reach\":{\"laptop\":[\"?\",\"phone\"],\"phone\":[\"?\",\"laptop\"]}}" | docker exec -i opsdesk opsdesk helper names-set >/dev/null || fail "names-set"
other || fail "the devices of one person do not reach each other"
# shellcheck disable=SC2086  # "+tcp name" is two words
name() { ip netns exec phone dig +short +time=5 "@$server" $1; }
[ "$(name laptop.vpn.example.com)" = "$pc" ] && [ "$(name printer.vpn.example.com)" = 192.168.77.20 ] && [ -z "$(name nobody.vpn.example.com)" ] || fail "the names of the devices"
echo '{"names":{},"reach":{}}' | docker exec -i opsdesk opsdesk helper names-set >/dev/null
! other || fail "the devices still reach each other"
[ -z "$(name laptop.vpn.example.com)" ] && [ "$(name printer.vpn.example.com)" = 192.168.77.20 ] || fail "a name that is gone is still answered"
[ -n "$(name example.com)" ] || fail "the rest of the domain is not asked in the public DNS"
echo '{"ending":"home.lab","alone":true,"names":{"laptop":"10.9.9.9"}}' | docker exec -i opsdesk opsdesk helper names-set >/dev/null
# names-set only tells the DNS to read its files again, and is back before that happened: the answer may come a moment later.
ending() { [ "$(name laptop.home.lab)" = 10.9.9.9 ] && [ -z "$(name laptop.vpn.example.com)" ]; }
ending || { sleep 1; ending; } || { sleep 3; ending; } || fail "another ending"
inside opsdesk helper net-apply c2c=on >/dev/null
other || fail "devices do not reach each other although that is on"
inside opsdesk helper net-apply c2c=off >/dev/null
! other || fail "devices still reach each other after it was switched off"
home=$(ip -4 -o addr show docker0 | sed -n 's/.* inet \([0-9.]*\).*/\1/p') # an address of this machine that is not on the internet
! ip netns exec phone ping -q -c 2 -W 2 "$home" >/dev/null || fail "a device reaches the server's own networks although that is off"
reached() { ip netns exec phone ping -q -c 3 -W 3 $internet >/dev/null; }
through() { wg show exit transfer | cut -f2; }
reached || fail "a device without an exit reaches the internet"
[ "$(through)" = 0 ] || fail "nobody chose the exit yet"
echo "{\"key\":\"$key\",\"pub\":\"$(wg pubkey < $keys/exit.key)\",\"endpoint\":\"$ip:51999\",\"address\":\"10.77.0.2\",\"ask\":\"10.77.0.1\"}" |
  docker exec -i opsdesk opsdesk helper provider-set away >/dev/null || fail "provider-set"
inside opsdesk helper exit-set phone away >/dev/null || fail "exit-set"
reached && [ "$(through)" -gt 300 ] || fail "the device does not go out through its exit"
asks() { ip netns exec phone dig +time=2 +tries=1 "@$1" opsdesk-dns-check >/dev/null; }
asks "$server" || fail "DNS for a device with an exit"
inside opsdesk helper exit-direct phone away >/dev/null || fail "exit-direct"
was=$(through)
! reached && [ "$(through)" -lt $((was + 300)) ] || fail "LEAK: a device with its own link to an exit goes out here"
if asks "$server" || asks 9.9.9.9; then fail "LEAK: names of a device with its own link to an exit are asked here"; fi
page ip netns exec phone || fail "the page for a device with its own link to an exit"
inside opsdesk helper exit-set phone away >/dev/null || fail "exit-set after exit-direct"
reached || fail "the lock stays after another choice"

step "a rule for one device"
rule() { # JSON: for the phone, as the page saves it
  now=$(inside cat $STATE/clients.json)
  echo "$now" | jq ".clients.phone.reach = $1" | docker exec -i opsdesk sh -c "cat > $STATE/clients.json"
  docker restart opsdesk >/dev/null
  healthy
  for d in phone laptop; do
    ip netns exec $d wg setconf $d $keys/$d.wg # it connects again at once, not after its old session has run out
    here=""
    for _ in $(seq 15); do ! ip netns exec $d ping -q -c 1 -W 1 "$server" >/dev/null || { here=1; break; }; done
    [ -n "$here" ] || fail "$d did not come back after a restart"
  done
}
tel=$(sed -n 's/^Address *= *\([0-9.]*\).*/\1/p' $keys/phone.txt)
back() { ip netns exec laptop ping -q -c 2 -W 2 "$tel" >/dev/null; }
inside opsdesk helper exit-set phone >/dev/null || fail "no exit"
inside opsdesk helper net-apply c2c=on lan=on lan_subnet=172.16.0.0/12 >/dev/null || fail "net-apply"
echo '{"ending":"home.lab","alone":true,"names":{}}' | docker exec -i opsdesk opsdesk helper names-set >/dev/null
rule null
other || fail "without a rule the switch counts"
back || fail "without a rule the switch counts, the other way"
ip netns exec phone ping -q -c 2 -W 2 "$home" >/dev/null || fail "without a rule the home network is reached when that is on"
[ "$(name laptop.home.lab)" = "$pc" ] && [ "$(name laptop)" = "$pc" ] || fail "without a rule all names are answered"
rule '{"mode":"none"}'
! other || fail "LEAK: a guest reaches another device"
back || fail "a guest can not answer a device that may reach it"
! ip netns exec phone ping -q -c 2 -W 2 "$home" >/dev/null || fail "LEAK: a guest reaches the home network"
ip netns exec laptop ping -q -c 2 -W 2 "$home" >/dev/null || fail "the others lost the home network"
page ip netns exec phone || fail "a guest does not get the page"
turned=$(echo "$pc" | awk -F. '{ print $3 "." $2 "." $1 ".in-addr.arpa" }') last=${pc##*.}
[ "$(ip netns exec laptop dig +short +time=5 "@$server" -x "$tel" | head -n1)" = phone.home.lab. ] || fail "the others lost the names of addresses"
for ask in "laptop.home.lab" "LapTop.Home.Lab" "laptop" "+tcp laptop.home.lab" "-x $pc" "-t PTR 0$last.$turned" "-t PTR $((last + 256)).$turned" "-t PTR 9.$last.$turned"; do
  # shellcheck disable=SC2086  # words of its own
  got=$(ip netns exec phone dig +short +time=2 +tries=1 "@$server" $ask 2>/dev/null | grep -v '^;' || true)
  [ -z "$got" ] || fail "LEAK: a guest learns the name of another device by asking $ask: $got"
done
[ -n "$(name example.com)" ] && [ -n "$(name '+tcp example.com')" ] || fail "a guest has no DNS"
[ "$(ip netns exec laptop dig +short +time=5 "@$server" phone.home.lab)" = "$tel" ] || fail "the others lost the names"
inside opsdesk helper exit-set phone away >/dev/null || fail "exit-set"
reached || fail "a guest does not go out through its exit"
asks "$server" || fail "a guest with an exit has no DNS"
[ -z "$(name laptop.home.lab)" ] || fail "LEAK: with an exit a guest learns the name of another device"
[ -n "$(ip netns exec laptop dig +short +time=5 -p 10531 "@$server" laptop.home.lab)" ] || fail "this test can not see the DNS of an exit"
for ask in "-p 10531 laptop.home.lab" "-p 10600 example.com" "-p 10600 +tcp example.com"; do
  # shellcheck disable=SC2086  # words of its own
  got=$(ip netns exec phone dig +short +time=2 +tries=1 "@$server" $ask 2>/dev/null | grep -v '^;' || true)
  [ -z "$got" ] || fail "LEAK: a guest gets around its DNS with $ask: $got"
done
[ "$(docker exec opsdesk iptables -t nat -S OPSDESK-DNS | grep -c -- "-s $tel/32 .*:10601\$")" = 4 ] || fail "the names of a guest are not asked at its exit"
inside opsdesk helper exit-direct phone away >/dev/null || fail "exit-direct"
if asks "$server" || asks 9.9.9.9 || reached; then fail "LEAK: a guest with its own link to an exit goes out here"; fi
inside opsdesk helper exit-set phone >/dev/null || fail "no exit"
rule '{"mode":"some","devices":["laptop"]}'
other && [ "$(name laptop.home.lab)" = "$pc" ] || fail "a chosen device is not reached"
! ip netns exec phone ping -q -c 2 -W 2 "$home" >/dev/null || fail "LEAK: chosen was one device, and the home network came along"
rule null
other || fail "the rule stays after it was taken away"
# A connection that is open when the rule comes. The page's own file says the same, so the work of the minute changes nothing.
heard=$keys/heard.txt
: > $heard
ip netns exec laptop timeout 40 nc -4 -l 7000 > $heard &
sleep 1
(for i in $(seq 25); do echo "line $i"; sleep 1; done) | ip netns exec phone timeout 40 nc "$pc" 7000 >/dev/null 2>&1 &
sleep 5
[ "$(wc -l < $heard)" -ge 2 ] || fail "this test has no connection"
now=$(inside cat $STATE/clients.json)
echo "$now" | jq '.clients.phone.reach = {"mode":"none"}' | docker exec -i opsdesk sh -c "cat > $STATE/clients.json"
echo "{\"names\":{\"laptop\":\"$pc\",\"phone\":\"$tel\"},\"reach\":{\"phone\":[]}}" | docker exec -i opsdesk opsdesk helper names-set >/dev/null || fail "names-set"
was=$(wc -l < $heard)
sleep 6
[ "$(wc -l < $heard)" -le $((was + 1)) ] || fail "LEAK: a connection that was open goes on after the rule"
back || fail "the other way ended too"
rule null
inside opsdesk helper exit-set phone away >/dev/null || fail "exit-set"
reached || fail "the exit after the rule"

ip link delete exit
! reached || fail "LEAK: the exit is gone and the device goes out through this server"
docker restart opsdesk >/dev/null
healthy
for _ in $(seq 60); do ! ip netns exec phone ping -q -c 1 -W 1 "$server" >/dev/null || back=1; [ -z "${back:-}" ] || break; done
[ -n "${back:-}" ] || fail "the device did not come back after a restart"
! reached || fail "LEAK: after a restart the device goes out through this server"

step "the password"
word="correct horse battery"
shown=$( (sleep 3; echo "$word"; sleep 2; echo "$word"; sleep 2) | script -qec "docker exec -it opsdesk opsdesk-vpn-passwd" /dev/null) || true
echo "$shown"
echo "$shown" | grep -q "Password set for 'admin'" || fail "opsdesk-vpn-passwd"
! echo "$shown" | grep -q "$word" || fail "the password is shown while it is typed"
[ "$(inside stat -c '%a %u' $STATE/admin.json)" = "600 10001" ] || fail "the owner of the admin account"

step "a name, and a certificate that browsers trust"
# Pebble is the test server of Let's Encrypt itself: it asks for the same proof, on port 443 of this machine.
name=vpn.example.com
ca=$OPSDESK_DIR/pebble
mkdir "$ca"
inside cat /etc/ssl/certs/ca-certificates.crt > "$ca/usual.pem"
openssl storeutl -noout -text -certs "$ca/usual.pem" | grep "ISRG Root X1" >/dev/null || fail "the image does not know Let's Encrypt, so its certificate would count for nothing"
cat > "$ca/config.json" <<END
{"pebble": {"listenAddress": "0.0.0.0:14000", "managementListenAddress": "127.0.0.1:15000", "certificate": "/test/certs/localhost/cert.pem",
 "privateKey": "/test/certs/localhost/key.pem", "httpPort": 5002, "tlsPort": 443, "retryAfter": {"authz": 1, "order": 1},
 "profiles": {"default": {"description": "90 days", "validityPeriod": 7776000}}}}
END
docker run -d --rm --name names --network host ghcr.io/letsencrypt/pebble-challtestsrv:2.10.3@sha256:0152c8cb506e2ecba2900ed47d23932e27e3e6575a7d2c8ef93c7719ee3dea4c \
  -http01 "" -https01 "" -tlsalpn01 "" -doh "" -defaultIPv4 "$ip" -defaultIPv6 "" >/dev/null
docker run -d --rm --name pebble --network host -v "$ca/config.json:/config.json:ro" ghcr.io/letsencrypt/pebble:2.10.3@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef \
  -config /config.json -dnsserver 127.0.0.1:8053 >/dev/null
docker cp -q pebble:/test/certs/pebble.minica.pem "$ca/its-own.pem"
curl -fsS --retry 10 --retry-all-errors --retry-delay 1 --cacert "$ca/its-own.pem" https://localhost:15000/roots/0 > "$ca/root.pem"
cat "$ca/its-own.pem" "$ca/root.pem" > "$ca/both.pem"
cat > "$OPSDESK_DIR/compose.pebble.yaml" <<END
services:
  opsdesk:
    extra_hosts: ["pebble:$ip"]
    environment: {SSL_CERT_FILE: /pebble.pem}
    volumes: ["$ca/both.pem:/pebble.pem:ro"]
END
sed -i 's/^COMPOSE_FILE=.*/&:compose.pebble.yaml/' "$OPSDESK_DIR/.env"
grep -q '^COMPOSE_FILE=.*pebble' "$OPSDESK_DIR/.env" || fail "this test does not reach .env"
echo OPSDESK_VPN_ACME=https://pebble:14000/dir >> "$OPSDESK_DIR/.env"
named() { curl -sS -o /dev/null -m 10 --resolve "$name:443:$ip" --cacert "$ca/root.pem" -w '%{http_code}' "https://$name/login"; }
own() { curl -fsS -o /dev/null -m 10 --retry 3 --retry-all-errors --cacert "$OPSDESK_DIR/cert.pem" "https://$ip:8090/login"; }
docker run -d --rm -p "$ip:443:5000" --name taken registry:2 >/dev/null
said=$(OPSDESK_VPN_DOMAIN=$name sh docker/install.sh 2>&1) || fail "the installer, while another program has port 443: $said"
echo "$said" | grep -q "takes it for your reverse proxy: the page is at https://$name/" || fail "it does not say that port 443 is taken: $said"
echo "$said" | grep -q "proxy_pass https://$ip:8090;" || fail "it does not say what the proxy has to do: $said"
! grep -q "^OPSDESK_VPN_DOMAIN\|compose.domain" "$OPSDESK_DIR/.env" || fail "the name stays, so the next start fails"
written() { grep -q "^OPSDESK_VPN_CANONICAL_URL=https://$name # by the installer$" "$OPSDESK_DIR/.env" && grep -q "^OPSDESK_TRUSTED_PROXY=[0-9.]* # by the installer$" "$OPSDESK_DIR/.env"; }
written || fail "behind the proxy is not written down: $(cat "$OPSDESK_DIR/.env")"
own || fail "the VPN server is gone because port 443 was taken"
# As the proxy on this server asks: the page knows its name, and who really asked.
gate=$(sed -n 's/^OPSDESK_TRUSTED_PROXY=\([0-9.]*\).*/\1/p' "$OPSDESK_DIR/.env")
# shellcheck disable=SC2016  # the container's own variables
[ "$(inside sh -c 'echo $OPSDESK_VPN_CANONICAL_URL $OPSDESK_TRUSTED_PROXY')" = "https://$name $gate" ] || fail "the container does not know that it is behind a proxy"
to=$(curl -sS -o /dev/null -m 10 --cacert "$OPSDESK_DIR/cert.pem" -w '%{redirect_url}' "https://$ip:8090/login")
[ "$to" = "https://$name/login" ] || fail "a visit by the address is not sent to the name: $to"
docker stop taken >/dev/null
said=$(OPSDESK_VPN_DOMAIN=https://VPN.example.com/ sh docker/install.sh 2>&1) || fail "the installer with a name: $said"
echo "$said" | grep -q "OpsDesk is running: https://$name/" || fail "no certificate: $said"
! grep -q "by the installer" "$OPSDESK_DIR/.env" || fail "the server has port 443 itself, and is still behind a proxy"
cmp compose.domain.yaml "$OPSDESK_DIR/compose.domain.yaml" || fail "compose.domain.yaml is not the one of this version"
[ "$(named)" = 200 ] || fail "the page by its name, with the certificate"
own || fail "the server's own certificate is gone, which the apps know"
! curl -ksS -o /dev/null -m 10 "https://$ip/login" 2>/dev/null || fail "port 443 answers who does not know the name"
[ "$(inside stat -c '%a %u' $STATE/tls/domain/cert.pem $STATE/tls/domain/account.pem | xargs)" = "600 10001 600 10001" ] || fail "the keys of the certificate"
was=$(inside sha256sum $STATE/tls/domain/cert.pem)
docker restart opsdesk >/dev/null
healthy
[ "$(named)" = 200 ] && [ "$(inside sha256sum $STATE/tls/domain/cert.pem)" = "$was" ] || fail "after a restart it asks for another one"
OPSDESK_VPN_DOMAIN='' sh docker/install.sh >/dev/null || fail "the installer, to take the name away"
! named >/dev/null 2>&1 || fail "port 443 stays open without the name"
own || fail "the page without the name"
docker stop pebble names >/dev/null
sed -i 's/:compose.pebble.yaml//; /^OPSDESK_VPN_ACME=/d' "$OPSDESK_DIR/.env"
healthy

step "the installer again, with an image from before it held these files"
printf "FROM opsdesk:test\nRUN rm -r /usr/lib/opsdesk-vpn/install\n" | docker build -q -t opsdesk:before - >/dev/null
OPSDESK_IMAGE=opsdesk:before OPSDESK_RAW="file://$PWD" sh docker/install.sh >/dev/null || fail "the installer with an older image"
[ "$(docker inspect -f "{{.Config.Image}}" opsdesk)" = opsdesk:before ] || fail "it does not run the older image"
healthy

step "an update that does not start"
# The next version: it ends at once. The name "opsdesk:next" is for this test what ":latest" is on a server.
# The server takes it from .env, like one of the owner's own.
echo "OPSDESK_IMAGE=opsdesk:next" >> "$OPSDESK_DIR/.env"
docker tag opsdesk:test opsdesk:next
next() { OPSDESK_IMAGE=opsdesk:next OPSDESK_RAW="file://$PWD" sh docker/install.sh; }
runs() { docker inspect -f '{{.Image}}' opsdesk; }
by_hand() { (unset OPSDESK_IMAGE; healthy); } # "docker compose up" by the owner, with only what .env says
next >/dev/null || fail "the update"
good=$(runs) settings=$(md5sum "$OPSDESK_DIR/.env" "$OPSDESK_DIR/compose.yaml")
copies() { find /var/backups -maxdepth 1 -name 'opsdesk-before-update-*' "$@"; }
[ -n "$(copies -perm 600)" ] && [ -z "$(copies ! -perm 600)" ] || fail "no copy from before the update, or one that everybody can read"
newest=$(copies | sort | tail -n1)
[ "$(tar -tzf "$newest" | grep -c 'etc/wireguard/wg0.conf$\|_data/admin.json$')" = 2 ] || fail "the keys or the account are not in the copy"
! tar -tzf "$newest" | grep -q 'master.key\|history.db' || fail "the copy has what does not belong in it"
printf 'FROM opsdesk:test\nENTRYPOINT ["/bin/sh", "-c", "exit 1"]\n' | docker build -q -t opsdesk:next - >/dev/null
if said=$(next 2>&1); then fail "an update that does not start was taken for a good one"; fi
echo "$said" | grep -q "The version from before runs again" || fail "the installer said: $said"
[ "$(runs)" = "$good" ] || fail "the version from before does not run"
by_hand
[ "$(runs)" = "$good" ] || fail "the version that did not start came back with the next docker compose up"
[ -z "$(find "$OPSDESK_DIR" -name '*.before')" ] || fail "files of the installer were left behind"

step "the installer is stopped halfway"
printf 'FROM opsdesk:test\nENTRYPOINT ["/bin/sh", "-c", "sleep 600"]\n' | docker build -q -t opsdesk:next - >/dev/null
OPSDESK_IMAGE=opsdesk:next OPSDESK_RAW="file://$PWD" sh docker/install.sh >/dev/null 2>&1 & # not with next(): the shell around it would get the signal
installer=$!
for _ in $(seq 60); do [ "$(runs)" = "$good" ] || break; sleep 1; done
[ "$(runs)" != "$good" ] || fail "the update did not begin"
kill -HUP $installer # the connection of the person who runs it is gone: it goes on
sleep 3
kill -0 $installer 2>/dev/null || fail "the installer ended with the connection"
kill -TERM $installer
wait $installer && fail "the installer was stopped, and says that all is well"
[ "$(runs)" = "$good" ] || fail "the version from before does not run"
by_hand
[ "$(runs)" = "$good" ] || fail "the version that was stopped came back"

step "a wrong answer changes nothing"
before=$(md5sum "$OPSDESK_DIR/.env" "$OPSDESK_DIR/compose.yaml")
if OPSDESK_VPN_RESTORE_URL='ftp://192.0.2.1/x' OPSDESK_RAW="file://$PWD" sh docker/install.sh >/dev/null 2>&1; then fail "a link that is none was taken"; fi
[ "$(md5sum "$OPSDESK_DIR/.env" "$OPSDESK_DIR/compose.yaml")" = "$before" ] && [ -z "$(find "$OPSDESK_DIR" -name '*.before')" ] || fail "the folder is not as it was"

step "the next version works again"
docker tag opsdesk:test opsdesk:next
next >/dev/null || fail "the update after one that did not start"
by_hand
! grep -q 'by the installer$' "$OPSDESK_DIR/.env" || fail "the server still stays on the version from before"
[ "$(md5sum "$OPSDESK_DIR/.env" "$OPSDESK_DIR/compose.yaml")" = "$settings" ] || fail "the settings are not the ones from before"
sed -i '/^OPSDESK_IMAGE=opsdesk:next$/d' "$OPSDESK_DIR/.env"

step "going live"
for port in 5001 5002; do docker run -d --rm -p "127.0.0.1:$port:5000" --name "registry$port" registry:2 >/dev/null; done
sleep 2
at() { docker buildx imagetools inspect --format '{{.Manifest.Digest}}' "localhost:$1"; }
live() { sh packaging/go-live.sh "$1" "$2" localhost:5001/opsdesk localhost:5002/opsdesk || fail "going live as $2"; }
live opsdesk:test 1.0.0
first=$(at 5001/opsdesk:latest)
[ -n "$first" ] && [ "$(at 5001/opsdesk:1.0.0)" = "$first" ] && [ "$(at 5002/opsdesk:latest)" = "$first" ] || fail "not the same image everywhere"
live opsdesk:before 1.0.0
[ "$(at 5001/opsdesk:latest)" = "$first" ] || fail "a version that is out was replaced"
live opsdesk:before 1.0.1
[ "$(at 5001/opsdesk:latest)" != "$first" ] && [ "$(at 5001/opsdesk:1.0.0)" = "$first" ] || fail "the next version"
docker stop registry5001 registry5002 >/dev/null
! sh packaging/go-live.sh opsdesk:test 1.0.0 localhost:5001/opsdesk 2>/dev/null || fail "went live although the registry does not answer"

step "in the host's network, as on a server that was moved in"
(cd "$OPSDESK_DIR" && docker compose down)
cp compose.host.yaml "$OPSDESK_DIR/compose.yaml"
healthy # with the VPN that is there already
number=$(ip -o link show wg0 | cut -d: -f1)
[ -n "$number" ] || fail "WireGuard is not in the host's network"
docker restart opsdesk >/dev/null
healthy
[ "$(ip -o link show wg0 | cut -d: -f1)" = "$number" ] || fail "WireGuard was started again, so every device dropped"
dig +time=5 "@$(inside cut -d' ' -f2 /run/opsdesk.bind)" opsdesk-dns-check >/dev/null || fail "DNS"
iptables -S OPSDESK-FWD | grep -q -- "-i wg0 -o .* -j ACCEPT" || fail "the firewall rules"
! iptables -S FORWARD | grep -q -- "-i wg0 -j DROP" || fail "everything is still held back"

step "taken off again"
docker tag "$OPSDESK_IMAGE" opsdesk:kept # a release publishes the image that was tested here, so it has to be there afterwards
kept() { [ -f /etc/opsdesk-vpn/server.conf ] && [ -f "$OPSDESK_DIR/.env" ] && docker volume inspect opsdesk-state >/dev/null 2>&1; }
clean() { [ ! -e /etc/modules-load.d/opsdesk.conf ] && [ ! -e /etc/opsdesk-vpn ] && [ ! -e /etc/wireguard ] && [ ! -e "$OPSDESK_DIR" ] && [ -z "$(docker images -q "$OPSDESK_IMAGE")" ] && [ -z "$(copies)" ]; }
if sh docker/uninstall.sh < /dev/null >/dev/null 2>&1; then fail "removed without a yes"; fi
(export OPSDESK_UNINSTALL=yes; cut_off docker/uninstall.sh)
kept && [ -n "$(docker ps -q -f name='^opsdesk$')" ] || fail "half an uninstaller removed something"
OPSDESK_UNINSTALL=yes OPSDESK_KEEP_DATA=1 sh docker/uninstall.sh >/dev/null || fail "uninstall, keeping the data"
[ -z "$(docker ps -aq -f name='^opsdesk$')" ] || fail "the container is still there"
if ip link show wg0 >/dev/null 2>&1; then fail "the tunnel is still on the host: $(ip -d link show wg0)"; fi
if left=$(iptables-save 2>/dev/null | grep OPSDESK-) || left=$(ip6tables-save 2>/dev/null | grep OPSDESK-); then fail "its rules are still on the host: $left"; fi
kept || fail "the data was to be kept"
OPSDESK_UNINSTALL=yes sh docker/uninstall.sh >/dev/null || fail "uninstall"
clean || fail "something of OpsDesk is still on the server"
if docker volume inspect opsdesk-state >/dev/null 2>&1; then fail "the data is still there"; fi
OPSDESK_UNINSTALL=yes sh docker/uninstall.sh >/dev/null || fail "uninstall, with nothing there"

step "a server that is not ready"
blocker() { ip link add blocker type wireguard && wg set blocker listen-port 51820 && ip link set blocker up; }
blocker || fail "this test could not take the VPN's port"
if said=$(OPSDESK_IMAGE=opsdesk:before OPSDESK_RAW="file://$PWD" sh docker/install.sh 2>&1); then fail "installed although the VPN's port is taken: $said"; fi
echo "$said" | grep -q "UDP port 51820, for the VPN, is in use by another program" || fail "it does not say what is wrong: $said"
echo "$said" | grep -q "Nothing was started" || fail "it does not say that nothing was started: $said"
[ -z "$(docker ps -aq -f name='^opsdesk$')" ] || fail "started on a server that was not ready"
ip link delete blocker
OPSDESK_UNINSTALL=yes sh docker/uninstall.sh >/dev/null || fail "uninstall, after an install that did not begin"
docker tag opsdesk:kept "$OPSDESK_IMAGE" && docker rmi opsdesk:kept >/dev/null
docker image inspect "$OPSDESK_IMAGE" >/dev/null || fail "the image that was tested is gone"
echo "the image works"
