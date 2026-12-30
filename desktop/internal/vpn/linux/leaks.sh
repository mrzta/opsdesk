#!/bin/sh
# leaks.sh: runs TestNothingLeaks and TestStopped in a container of its own, so that no network of this computer is touched. The kernel needs WireGuard.
#   lan0 (this PC) -- br0/router "net", which is the home router, the internet, the VPN's server and the exit node at once
#   box: a container on this PC, whose traffic only passes through it
set -eu
cd "$(dirname "$0")/../../.."
if [ -z "${INSIDE:-}" ]; then
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  CGO_ENABLED=0 go test -c -o "$work/test" ./internal/vpn/linux
  cp internal/vpn/linux/leaks.sh "$work/"
  mkdir -p "$work/a/b/c" # for the cd above
  mv "$work/leaks.sh" "$work/a/b/c/"
  printf 'FROM ubuntu:26.04\nRUN apt-get update -qq && apt-get install -y -qq iproute2 wireguard-tools nftables >/dev/null 2>&1\n' | docker build -q -t opsdesk-leaks - >/dev/null
  docker run --rm --network none --privileged -e INSIDE=1 -v "$work:/w" opsdesk-leaks sh /w/a/b/c/leaks.sh
  exit
fi
ip link set lo up
ip netns add net
ip netns add box
ip link add lan0 type veth peer name lan netns net
ip link add box0 type veth peer name eth0 netns box
ip address add 192.168.50.20/24 dev lan0
ip address add 2001:db8:50::20/64 dev lan0 nodad
ip link set lan0 up
ip address add 172.17.0.1/24 dev box0
ip link set box0 up
n() { ip netns exec net "$@"; }
n ip link set lo up
n ip address add 192.168.50.1/24 dev lan
n ip address add 2001:db8:50::1/64 dev lan nodad
n ip link set lan up
for a in 203.0.113.1 203.0.113.2 198.51.100.7; do n ip address add $a/32 dev lo; done
n ip address add 2001:db8:1::7/128 dev lo nodad
ip route add default via 192.168.50.1
ip -6 route add default via 2001:db8:50::1
ip netns exec box ip link set lo up
ip netns exec box ip address add 172.17.0.2/24 dev eth0
ip netns exec box ip link set eth0 up
ip netns exec box ip route add default via 172.17.0.1
echo 1 > /proc/sys/net/ipv4/ip_forward
nft 'add table ip nat; add chain ip nat post { type nat hook postrouting priority 100; }; add rule ip nat post ip saddr 172.17.0.0/24 oifname != "box0" masquerade'
umask 077
tunnel() { # name address (TestServe gives it its key and port: wg itself crashes on a port in Ubuntu 26.04)
  wg genkey > "/tmp/$1"
  n ip link add "$1" type wireguard
  n ip address add "$2" dev "$1"
  n ip link set "$1" up
}
tunnel wgs 10.8.0.1/24
tunnel wgx 10.9.0.1/24
SERVE=1 ip netns exec net /w/test -test.run TestServe >/tmp/serve 2>&1 &
sleep 1
grep -q serving /tmp/serve || { cat /tmp/serve; exit 1; }
SERVER_PUB=$(wg pubkey < /tmp/wgs) EXIT_PUB=$(wg pubkey < /tmp/wgx) OPSDESK_NETNS=1 /w/test -test.v -test.run 'TestNothingLeaks|TestStopped|TestNames'
