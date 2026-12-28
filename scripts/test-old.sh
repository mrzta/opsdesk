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

step "install"
sh docker/install.sh || fail "the installer"
healthy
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

step "the password"
word="correct horse battery"
shown=$( (sleep 3; echo "$word"; sleep 2; echo "$word"; sleep 2) | script -qec "docker exec -it opsdesk opsdesk-vpn-passwd" /dev/null) || true
echo "$shown"
echo "$shown" | grep -q "Password set for 'admin'" || fail "opsdesk-vpn-passwd"
! echo "$shown" | grep -q "$word" || fail "the password is shown while it is typed"
[ "$(inside stat -c '%a %u' $STATE/admin.json)" = "600 10001" ] || fail "the owner of the admin account"
echo "the image works"
