#!/bin/sh
# Install cloudflare-ddns, change its list of names, or update it. Run as root on the machine whose address changes:
#   curl -fsSL https://raw.githubusercontent.com/mrzta/opsdesk-vpn/main/ddns/install.sh | sudo sh
# It shows the list of names that follow this machine, and asks what to add or take off. Every name has its own API token of Cloudflare,
# so the names can be in zones of several accounts. A new name is tried once at Cloudflare before it is on the list. Then it starts the
# container so that it always comes back: after a crash, and after a restart of the machine.
#
# The list is $DIR/domains, with the tokens sealed in it. The key for them is in another place, $KEY, so that the folder alone, in a backup
# or on a screen, gives no token away. Who is root on this machine can read both: nothing keeps a token from root.
#
# Without a terminal it asks nothing and only updates. To add a name then, with its token in a file that only you can read:
#   ... | sudo DDNS_NAME=home.example.com CLOUDFLARE_API_TOKEN_FILE=/root/cloudflare.token sh
# CLOUDFLARE_API_TOKEN=... works too, but every user of the machine can see the words of a command, and sudo writes them in its log.
# To remove all of it: docker rm -f cloudflare-ddns, and delete $DIR and the folder of $KEY.
# All of it is in functions, and only the last line starts them: of a download that is cut off nothing runs.
set -eu
umask 077
IMAGE=${DDNS_IMAGE:-ghcr.io/mrzta/cloudflare-ddns:latest}
DIR=${DDNS_DIR:-/opt/cloudflare-ddns}
KEY=${DDNS_KEY:-/etc/cloudflare-ddns/key}
LIST=$DIR/domains
NAME=cloudflare-ddns
again="Run the same line again to try once more."

die() {
  echo "$*" >&2
  exit 1
}
say() { if [ -n "$tty" ]; then printf '%s\n' "$*" > /dev/tty; else printf '%s\n' "$*"; fi; }
setting() { sed -n "s/^$1=//p" "$DIR/settings" | tail -n1; }

# Root in name only, so that it can read the list and the key: it has none of root's rights, and can write nothing.
box="--read-only --cap-drop ALL --security-opt no-new-privileges:true --user 0:0 --pids-limit 32 --memory 32m -e DDNS_LIST=/run/ddns/domains -e DDNS_KEY_FILE=/run/ddns/key"
a_name='([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]'
names() { awk '!/^#/ && NF == 2 { print $1 }' "$LIST"; }
tidy() { printf %s "$1" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]' | sed 's|^https\{0,1\}://||; s|[/.]*$||'; }

# add puts a name on the list with a token (as it is, or "" for the token of the name that is last on the list). The token is sealed, and
# the name is tried once at Cloudflare: one that does not work is not on the list.
add() { # name, token
  name=$(tidy "$1")
  printf %s "$name" | grep -Eqx "$a_name" || { say "That is not a name like home.example.com."; return 1; }
  if [ -n "$2" ]; then
    printf %s "$2" | grep -Eqx '[A-Za-z0-9_-]{20,200}' || { say "That is not an API token of Cloudflare: it is one long word of letters and numbers."; return 1; }
    # The token goes in as text to read, never as a word of a command: those show to every user of the machine.
    # shellcheck disable=SC2086  # a list
    token=$(printf '%s\n' "$2" | docker run --rm -i $box -v "$KEY:/run/ddns/key:ro" "$IMAGE" seal) || { say "The token could not be sealed (see above)."; return 1; }
  else
    token=$(awk '!/^#/ && NF == 2 { t = $2 } END { print t }' "$LIST")
    [ -n "$token" ] || { say "There is no token for it."; return 1; }
  fi
  say "Asking Cloudflare ..."
  printf '%s %s\n' "$name" "$token" > "$DIR/.try"
  tried=0
  # shellcheck disable=SC2086  # a list
  docker run --rm $box -v "$DIR/.try:/run/ddns/domains:ro" -v "$KEY:/run/ddns/key:ro" "$IMAGE" --once || tried=$?
  rm -f "$DIR/.try"
  if [ "$tried" != 0 ]; then
    say "So $name is not on the list. Is it a name of the domain that the token is for, and may the token edit its DNS?"
    return 1
  fi
  # With "&&": who calls this looks at how it ends, and then a shell goes on after an error. On a full disk half a list would take the place of the whole.
  if awk -v n="$name" '$1 != n' "$LIST" > "$LIST.new" && printf '%s %s\n' "$name" "$token" >> "$LIST.new" && mv "$LIST.new" "$LIST"; then
    say "$name is on the list."
  else
    rm -f "$LIST.new"
    say "The list could not be written, so it is as it was."
    return 1
  fi
}

back() { # why
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  if docker rename "$before" "$NAME" 2>/dev/null && docker start "$NAME" >/dev/null; then die "$1
What ran before runs again."; fi
  die "$1"
}

main() {
[ "$(id -u)" -eq 0 ] || die "You are signed in as $(id -un), not as root. Run the same line again, but with  | sudo sh  at the end."
docker version >/dev/null 2>&1 || die "Docker is missing or does not run. Install it with this line, and then run the same line again:
  curl -fsSL https://get.docker.com | sh"
tty=""
! (: < /dev/tty) 2>/dev/null || tty=1
mkdir -p "$DIR" "$(dirname "$KEY")"
chmod 700 "$DIR" "$(dirname "$KEY")"
[ -f "$LIST" ] || : > "$LIST"
if [ ! -s "$KEY" ]; then # never half a key, so that one is not taken for a whole one later
  head -c 32 /dev/urandom | base64 > "$KEY.new"
  mv "$KEY.new" "$KEY"
fi
chmod 600 "$LIST" "$KEY"
[ -f "$DIR/settings" ] || : > "$DIR/settings"

echo "Getting cloudflare-ddns ..."
docker pull -q "$IMAGE" >/dev/null || die "The image $IMAGE could not be fetched. Is this machine on the internet? $again"

# From the line: for a script, or a first time without a terminal.
if [ -n "${DDNS_NAME:-}" ]; then
  given=${CLOUDFLARE_API_TOKEN:-}
  unset CLOUDFLARE_API_TOKEN
  if [ -n "${CLOUDFLARE_API_TOKEN_FILE:-}" ]; then
    given=$(tr -d '[:space:]' < "$CLOUDFLARE_API_TOKEN_FILE") && [ -n "$given" ] || die "There is no token in $CLOUDFLARE_API_TOKEN_FILE."
  fi
  [ -n "$given" ] || [ -n "$(names)" ] || die "There is no token for $DDNS_NAME: put it in a file, give that with CLOUDFLARE_API_TOKEN_FILE=... before sh, or run the line in a terminal."
  for one in $(printf %s "$DDNS_NAME" | tr ',' ' '); do
    add "$one" "$given" || die "$again"
  done
  given=""
elif [ -n "$tty" ] && [ "${DDNS_ASK:-1}" != 0 ]; then
  while :; do
    {
      echo
      if [ -z "$(names)" ]; then
        echo "Which name of your domain at Cloudflare has to point at this machine?"
        printf 'Type it, like home.example.com, and press Enter: '
      else
        echo "These names follow this machine:"
        names | awk '{ printf "  %d. %s\n", NR, $0 }'
        printf 'Type another name to add it, or the number of one to take it off the list. Is the list right? Then only press Enter: '
      fi
    } > /dev/tty
    read -r typed < /dev/tty || typed=""
    typed=$(printf %s "$typed" | tr -d '[:space:]')
    case $typed in
      "") break ;;
      *[!0-9]*)
        typed=$(tidy "$typed")
        printf %s "$typed" | grep -Eqx "$a_name" || { say "That is not a name like home.example.com."; continue; }
        last=$(names | tail -n1)
        {
          printf '\nNow the token that may change %s. At dash.cloudflare.com: My Profile, API Tokens, Create Token,\n' "$typed"
          printf 'the template "Edit zone DNS", and under Zone Resources only that domain. Paste it here and press Enter.\n'
          [ -z "$last" ] || printf 'Is it the same token as for %s? Then only press Enter.\n' "$last"
          printf 'You see nothing while you paste: '
        } > /dev/tty
        trap 'stty echo < /dev/tty 2>/dev/null; exit 130' INT TERM
        stty -echo < /dev/tty 2>/dev/null || true
        read -r secret < /dev/tty || secret=""
        stty echo < /dev/tty 2>/dev/null || true
        trap - INT TERM
        echo > /dev/tty
        secret=$(printf %s "$secret" | tr -d '[:space:]')
        if [ -z "$secret" ] && [ -z "$last" ]; then say "Nothing was pasted."; else add "$typed" "$secret" || true; fi
        secret=""
        ;;
      *)
        gone=$(names | sed -n "${typed}p")
        if [ -z "$gone" ]; then
          say "There is no number $typed on the list."
        else
          awk -v n="$gone" '$1 != n' "$LIST" > "$LIST.new"
          mv "$LIST.new" "$LIST"
          say "$gone is off the list. Its record at Cloudflare stays as it is now."
        fi
        ;;
    esac
  done
fi

if [ -z "$(names)" ]; then
  docker rm -f "$NAME" "$NAME-before" >/dev/null 2>&1 || true
  [ -n "$tty" ] || die "There is no name on the list yet. Run the line in a terminal, or with DDNS_NAME=home.example.com CLOUDFLARE_API_TOKEN_FILE=... before sh."
  echo "There is no name on the list, so nothing runs. Run the same line again to add one."
  exit 0
fi
{
  echo "DDNS_IPV6=${DDNS_IPV6-$(setting DDNS_IPV6)}"
  echo "DDNS_EVERY=${DDNS_EVERY-$(setting DDNS_EVERY)}"
} > "$DIR/settings.new"
mv "$DIR/settings.new" "$DIR/settings"

# What ran until now waits under another name, and comes back when the new one does not run: a timer can do this while nobody looks.
before=$NAME-before
if docker inspect "$NAME" >/dev/null 2>&1; then
  docker rm -f "$before" >/dev/null 2>&1 || true
  docker rename "$NAME" "$before"
fi
docker stop "$before" >/dev/null 2>&1 || true
# shellcheck disable=SC2086  # a list
docker run -d --name "$NAME" --restart always --log-opt max-size=1m --log-opt max-file=2 $box \
  -e DDNS_IPV6="$(setting DDNS_IPV6)" -e DDNS_EVERY="$(setting DDNS_EVERY)" \
  -v "$LIST:/run/ddns/domains:ro" -v "$KEY:/run/ddns/key:ro" "$IMAGE" >/dev/null || back "The container did not start (see above). $again"
sleep 2
# One that ends and is started again counts as running too, so the number of times counts as well.
[ "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$NAME" 2>/dev/null)" = "true 0" ] || { docker logs --tail 20 "$NAME" >&2 || true; back "The container stopped again (see above). $again"; }
docker rm -f "$before" >/dev/null 2>&1 || true
echo
echo "These names follow this machine, also when its address changes:"
names | sed 's/^/  /'
echo "It starts by itself, also after a restart of this machine. What it does: docker logs $NAME"
echo "To change the list or to update, run the same line again. Its files: $DIR"
}

main
