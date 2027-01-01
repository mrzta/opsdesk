#!/bin/sh
# try.sh: the VPN service as systemd starts it, with the protections of opsdesk-vpn.service, does all that it has to do. For a machine that is thrown
# away afterwards (.github/workflows/snap.yml), with the package installed. Its server does not exist: nothing is asked of any, and no device answers.
set -eu
fail() { echo "FAILED: $*" >&2; exit 1; }
dir=/var/lib/opsdesk-vpn-client
over=/run/systemd/system/opsdesk-vpn-update.service.d
after() { # the names of this machine are asked in that VPN, so it has to go whatever happens
  code=$?
  [ "$code" = 0 ] || journalctl -u opsdesk-vpn -n 40 --no-pager >&2 || true
  systemctl stop opsdesk-vpn.service || true
  rm -rf "$dir/data/state.json" "$over"
  /usr/lib/opsdesk-vpn/opsdesk-service --clear || true
  systemctl daemon-reload
  systemctl start opsdesk-vpn.service opsdesk-vpn-follow.service || true
}
trap after EXIT
eventually() { # WHAT COMMAND...
  what=$1
  shift
  for _ in $(seq 20); do ! "$@" >/dev/null 2>&1 || return 0; sleep 1; done
  fail "$what"
}

systemctl stop opsdesk-vpn-follow.service opsdesk-vpn.service
modprobe -r wireguard 2>/dev/null || true # the service is not allowed to load it: the kernel has to do that
key=$(wg genkey) peer=$(wg genkey | wg pubkey) share=$(wg genkey)
umask 077
mkdir -p "$dir/data"
cat > "$dir/data/state.json" <<JSON
{"phase": "active", "want": true,
 "current": {"private": "$key", "settings": {"addresses": ["10.123.0.2/32"], "dns": ["10.123.0.1"], "allowed": ["10.123.0.0/24"],
   "server": {"endpoint": "192.0.2.1:51820", "public_key": "$peer"}}},
 "names": {"laptop.internal": "10.123.0.3"},
 "share": {"exit": true, "private": "$share", "public": "$(echo "$share" | wg pubkey)", "net": "", "router": "",
   "link": {"public_key": "$peer", "endpoint": "10.123.0.1:51999", "address": "198.18.240.6"}}}
JSON
systemctl start opsdesk-vpn.service

eventually "the tunnel" sh -c 'ip -d link show opsdesk0 | grep -q wireguard && ip -4 address show opsdesk0 | grep -q 10.123.0.2'
eventually "the key of the tunnel" sh -c 'wg show opsdesk0 endpoints | grep -q 192.0.2.1:51820'
eventually "the routes" sh -c 'ip rule | grep -q ^5180:'
eventually "the rules" nft list table inet opsdesk_vpn
eventually "the DNS server, over D-Bus" sh -c 'resolvectl dns opsdesk0 | grep -q 10.123.0.1'
eventually "the names in /etc/hosts" grep -q '^10.123.0.3 laptop.internal' /etc/hosts
# Another program changes the list, and puts a new file there. The service has to go on with that one: the names go out of it at the end.
cp -p /etc/hosts /etc/hosts.new
mv /etc/hosts.new /etc/hosts
main=$(systemctl show -p MainPID --value opsdesk-vpn.service)
eventually "what shares a network, as nobody" pgrep -u nobody -P "$main"
grep -q '^CapEff:[[:space:]]*0000000000002000$' "/proc/$(pgrep -u nobody -P "$main")/status" || fail "what shares a network has more rights than it needs"
rights=$(sed -n 's/^CapBnd:[[:space:]]*//p' "/proc/$main/status")
[ "$rights" = 00000000000030e0 ] || fail "the service has other rights than its unit says: $rights"

# The app asks it for an update, and the service asks systemd. The unit that would do it does nothing here.
mkdir -p "$over"
printf '[Service]\nExecStart=\nExecStart=/bin/true\n' > "$over/try.conf"
systemctl daemon-reload
ran() { systemctl show -p ExecMainStartTimestampMonotonic --value opsdesk-vpn-update.service; }
before=$(ran)
python3 - "$dir/run/service.sock" <<'PY'
import json, socket, struct, sys
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
text = json.dumps({"op": "install_update"}).encode()
s.sendall(struct.pack(">I", len(text)) + text)
size = struct.unpack(">I", s.recv(4, socket.MSG_WAITALL))[0]
said = json.loads(s.recv(size, socket.MSG_WAITALL)).get("error")
sys.exit(said and "the update did not start: " + said)
PY
sleep 2
[ "$(ran)" != "$before" ] || fail "the service asked for an update, and none started"

opsdesk-vpn down
eventually "no tunnel after Disconnect" sh -c '! ip link show opsdesk0'
! pgrep -u nobody -P "$main" >/dev/null || fail "what shared a network still runs"
! grep -q 'laptop.internal' /etc/hosts || fail "the names are still in /etc/hosts"
[ "$(systemctl show -p NRestarts --value opsdesk-vpn.service)" = 0 ] || fail "the service ended by itself meanwhile"
echo "The service does its work with the rights that its unit leaves it."
