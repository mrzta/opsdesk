#!/bin/sh
# Install cloudflare-ddns, or update it. Run as root on the machine whose address changes:
#   curl -fsSL https://raw.githubusercontent.com/mrzta/opsdesk-vpn/main/ddns/install.sh | sudo sh
# It asks for the name to keep up to date and for the API token of Cloudflare, tries both once, and then starts the container so that it
# always comes back: after a crash, and after a restart of the machine. Run the same line again to update it, or with DDNS_ASK=1 before sh
# to give another name or token. Without a terminal: DDNS_NAME=home.example.com, and the token in $DIR/cloudflare.token or in
# CLOUDFLARE_API_TOKEN. To remove it: docker rm -f cloudflare-ddns, and delete the folder.
set -eu
IMAGE=${DDNS_IMAGE:-ghcr.io/mrzta/cloudflare-ddns:latest}
DIR=${DDNS_DIR:-/opt/cloudflare-ddns}
NAME=cloudflare-ddns
again="Run the same line again to try once more."

die() {
  echo "$*" >&2
  exit 1
}
[ "$(id -u)" -eq 0 ] || die "You are signed in as $(id -un), not as root. Run the same line again, but with  | sudo sh  at the end."
docker version >/dev/null 2>&1 || die "Docker is missing or does not run. Install it with this line, and then run the same line again:
  curl -fsSL https://get.docker.com | sh"
tty=""
! (: < /dev/tty) 2>/dev/null || tty=1
(umask 077; mkdir -p "$DIR")
cd "$DIR"
[ -f settings ] || : > settings
setting() { sed -n "s/^$1=//p" settings | tail -n1; }
a_name='([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]'
good_names() { printf %s "$1" | grep -Eqx "$a_name(,$a_name)*"; }

# The name.
name=${DDNS_NAME:-$(setting DDNS_NAME)}
if [ -n "${DDNS_ASK:-}" ] || [ -z "$name" ]; then
  [ -n "$tty" ] || die "Nobody is there to answer. Give the name with DDNS_NAME=home.example.com before sh."
  printf 'Which name of your domain at Cloudflare has to point at this machine?\nType it, like home.example.com, and press Enter%s: ' "${name:+, or only press Enter for $name}" > /dev/tty
  read -r typed < /dev/tty || typed=""
  name=${typed:-$name}
fi
name=$(printf %s "$name" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]' | sed 's|^https\{0,1\}://||; s|[/.]*$||')
good_names "$name" || die "That is not a name like home.example.com. $again"

# The token. It is only ever in a file that root alone can read, never in a command or in the settings of the container.
wrote=""
if [ -n "${CLOUDFLARE_API_TOKEN:-}" ]; then
  secret=$CLOUDFLARE_API_TOKEN
elif [ -n "${DDNS_ASK:-}" ] || [ ! -s cloudflare.token ]; then
  [ -n "$tty" ] || die "Nobody is there to answer. Put the token in the file $DIR/cloudflare.token and run the same line again."
  printf '\nNow a token, so that this machine may change that name. At dash.cloudflare.com: My Profile, API Tokens, Create Token,\nthe template "Edit zone DNS", and under Zone Resources only your domain. Paste it here and press Enter.\nYou see nothing while you paste%s: ' \
    "$([ ! -s cloudflare.token ] || echo ". Only press Enter to keep the token of now")" > /dev/tty
  trap 'stty echo < /dev/tty 2>/dev/null; exit 130' INT TERM
  stty -echo < /dev/tty 2>/dev/null || true
  read -r secret < /dev/tty || secret=""
  stty echo < /dev/tty 2>/dev/null || true
  trap - INT TERM
  echo > /dev/tty
else
  secret=""
fi
secret=$(printf %s "$secret" | tr -d '[:space:]')
if [ -n "$secret" ]; then
  printf %s "$secret" | grep -Eqx '[A-Za-z0-9_-]{20,200}' || die "That is not an API token of Cloudflare: it is one long word of letters and numbers. $again"
  [ ! -f cloudflare.token ] || cp -p cloudflare.token cloudflare.token.before
  (umask 077; printf '%s\n' "$secret" > cloudflare.token)
  secret="" wrote=1
fi
unset CLOUDFLARE_API_TOKEN
[ -s cloudflare.token ] || die "There is no token. $again"
chmod 600 cloudflare.token

echo "Getting cloudflare-ddns ..."
docker pull -q "$IMAGE" >/dev/null || die "The image $IMAGE could not be fetched. Is this machine on the internet? $again"

# Root in name only, so that it can read the token: it has none of root's rights, and can write nothing.
run() { docker run "$@" --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 0:0 --pids-limit 32 --memory 32m \
  -e DDNS_NAME="$name" -e DDNS_IPV6="${DDNS_IPV6-$(setting DDNS_IPV6)}" -e DDNS_EVERY="${DDNS_EVERY-$(setting DDNS_EVERY)}" \
  -e CLOUDFLARE_API_TOKEN_FILE=/run/cloudflare.token -v "$DIR/cloudflare.token:/run/cloudflare.token:ro" "$IMAGE"; }

# Once, before anything is changed here: a wrong name or token does not take a container away that works.
echo "Asking Cloudflare ..."
if ! run --rm --once; then
  if [ -n "$wrote" ]; then
    rm -f cloudflare.token
    [ ! -f cloudflare.token.before ] || mv cloudflare.token.before cloudflare.token
  fi
  die "
So nothing was changed on this machine. Is the name one of the domain that the token is for, and may the token edit its DNS? $again"
fi
rm -f cloudflare.token.before
{
  echo "DDNS_NAME=$name"
  echo "DDNS_IPV6=${DDNS_IPV6-$(setting DDNS_IPV6)}"
  echo "DDNS_EVERY=${DDNS_EVERY-$(setting DDNS_EVERY)}"
} > settings.new
mv settings.new settings

docker rm -f "$NAME" >/dev/null 2>&1 || true
run -d --name "$NAME" --restart always --log-opt max-size=1m --log-opt max-file=2 >/dev/null || die "The container did not start (see above). $again"
sleep 2
[ "$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" = true ] || { docker logs --tail 20 "$NAME" >&2 || true; die "The container stopped again (see above). $again"; }
echo
echo "$name now points at this machine, and follows it when its address changes."
echo "It starts by itself, also after a restart of this machine. What it does: docker logs $NAME"
echo "To update it, run the same line again. For another name or token, with DDNS_ASK=1 before sh. Its files: $DIR"
