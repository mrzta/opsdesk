#!/bin/sh
# Refuse to publish an image that carries secrets: tokens, private keys, app state,
# credentials files, git history, or secrets in its environment/build history.
# It looks at the files of the image from outside, with the tools of this machine, so nothing in the image can make it see less.
# What it cannot look at counts as bad, never as clean.
# Usage: packaging/scan-image.sh IMAGE   (exit 1 and a list of findings on failure)
set -eu
export LC_ALL=C # a program is no text in any language, and is searched too
img=$1
fail=0
stop() { echo "$img could not be searched, so nothing is known about it: $*" >&2; exit 1; }
# grep ends with 1 when it found nothing, and with 2 when it could not look.
search() { code=0; grep "$@" || code=$?; [ "$code" -le 1 ] || stop "grep ended with $code"; }

work=$(mktemp -d)
box=""
trap '[ -z "$box" ] || docker rm -v "$box" >/dev/null || true; chmod -R u+rwX "$work"; rm -rf "$work"' EXIT
docker image inspect "$img" >/dev/null || stop "there is no such image"
box=$(docker create "$img") || stop "no container could be made of it"
mkdir "$work/files"
docker export "$box" > "$work/tar" || stop "its files did not come"
tar -xf "$work/tar" -C "$work/files" --no-same-owner --exclude='dev/*' || stop "its files could not be unpacked"
cd "$work/files"
[ -s usr/bin/opsdesk ] && [ -d usr/lib/opsdesk-vpn/static ] || stop "OpsDesk is not in it"

places=""
for p in usr/lib/opsdesk-vpn usr/bin/opsdesk root etc/opsdesk-vpn; do [ ! -e "$p" ] || places="$places $p"; done
state=""
for p in var/lib/opsdesk-vpn etc/opsdesk-vpn; do [ ! -e "$p" ] || state="$state $p"; done
# Real tokens and key material (a key header followed by base64), not placeholders.
# shellcheck disable=SC2086  # lists
found=$(
  search -rlE "dckr_pat_[A-Za-z0-9_-]{20}|ghp_[A-Za-z0-9]{30}|glpat-[A-Za-z0-9_-]{20}|xox[bp]-[0-9]|AKIA[0-9A-Z]{16}" $places
  search -rlzE "PRIVATE KEY-----[[:space:]]+[A-Za-z0-9+/]{40}" $places
  [ -z "$state" ] || find $state -mindepth 1 || stop "find did not work"
  names=$(find . \( -name "*.pem" -o -name "*.key" -o -name ".env" -o -name "admin.json" -o -name "secret_key" -o -name "master.key" \
    -o -name "setup-token" -o -name "adguard.conf" -o -name ".git" -o -name "id_rsa" -o -name "id_ed25519" \)) || stop "find did not work"
  printf '%s\n' "$names" | search -vE "^$|^\./(etc/ssl|usr/share|usr/lib/ssl)/"
)
if [ -n "$found" ]; then echo "secret-looking files in $img:"; echo "$found"; fail=1; fi
# The owner's own servers, domains and accounts do not belong in an image anyone can pull.
own=$(search -rliE "dev-ops[.]uk|zeshan|tariq@|hurricane|duckdns[.]org" usr/bin/opsdesk usr/lib/opsdesk-vpn/static)
if [ -n "$own" ]; then echo "own server or domain names in $img:"; echo "$own"; fail=1; fi

env=$(docker inspect "$img" --format '{{range .Config.Env}}{{println .}}{{end}}') || stop "its environment did not come"
env=$(printf '%s\n' "$env" | search -iE "token|passw|secret|_key=")
if [ -n "$env" ]; then echo "secret-looking environment in $img:"; echo "$env" | sed 's/=.*/=…/'; fail=1; fi
hist=$(docker history --no-trunc --format '{{.CreatedBy}}' "$img") || stop "its build history did not come"
hist=$(printf '%s\n' "$hist" | search -iE "dckr_pat_|DOCKERHUB_TOKEN|password=|token=")
if [ -n "$hist" ]; then echo "secret-looking build history in $img"; fail=1; fi
labels=$(docker inspect "$img" --format '{{json .Config.Labels}}') || stop "its labels did not come"
labels=$(printf '%s\n' "$labels" | search -iE "dev-ops[.]uk|zeshan")
if [ -n "$labels" ]; then echo "own names in the labels of $img"; fail=1; fi
[ "$fail" = 0 ] && echo "no secrets in $img"
exit "$fail"
