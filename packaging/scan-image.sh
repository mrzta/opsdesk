#!/bin/sh
# Refuse to publish an image that carries secrets: tokens, private keys, app state,
# credentials files, git history, or secrets in its environment/build history.
# Usage: packaging/scan-image.sh IMAGE   (exit 1 and a list of findings on failure)
set -eu
img=$1
fail=0
# A missing image has no findings either: that must not count as clean.
docker image inspect "$img" >/dev/null || { echo "no such image: $img"; exit 1; }
found=$(docker run --rm --entrypoint sh "$img" -c '
  apps="/usr/lib/opsdesk-vpn/opsdesk /usr/lib/opsdesk-vpn/bin /usr/lib/opsdesk-vpn/templates /usr/lib/opsdesk-vpn/static /usr/lib/opsdesk-vpn/app.py /usr/lib/opsdesk-vpn/gunicorn.conf.py /usr/lib/opsdesk-vpn/pyproject.toml /root /etc/opsdesk-vpn"
  # Real tokens and key material (a key header followed by base64), not placeholders.
  grep -rIlE "dckr_pat_[A-Za-z0-9_-]{20}|ghp_[A-Za-z0-9]{30}|glpat-[A-Za-z0-9_-]{20}|xox[bp]-[0-9]|AKIA[0-9A-Z]{16}" $apps 2>/dev/null
  grep -rIlzE "PRIVATE KEY-----[[:space:]]+[A-Za-z0-9+/]{40}" $apps 2>/dev/null
  find /var/lib/opsdesk-vpn /etc/opsdesk-vpn -mindepth 1 2>/dev/null
  find / -xdev \( -name "*.pem" -o -name "*.key" -o -name ".env" -o -name "admin.json" -o -name "secret_key" -o -name "master.key" \
       -o -name "setup-token" -o -name "adguard.conf" -o -name ".git" -o -name "id_rsa" -o -name "id_ed25519" \) 2>/dev/null \
    | grep -vE "^/(proc|sys|etc/ssl|usr/share|usr/lib/ssl)/|^/usr/lib/opsdesk-vpn/(python|venv)/"
' || true)
if [ -n "$found" ]; then echo "secret-looking files in $img:"; echo "$found"; fail=1; fi
env_hits=$(docker inspect "$img" --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -iE "token|passw|secret|_key=" || true)
if [ -n "$env_hits" ]; then echo "secret-looking environment in $img:"; echo "$env_hits" | sed 's/=.*/=…/'; fail=1; fi
hist=$(docker history --no-trunc --format '{{.CreatedBy}}' "$img" | grep -iE "dckr_pat_|DOCKERHUB_TOKEN|password=|token=" || true)
if [ -n "$hist" ]; then echo "secret-looking build history in $img"; fail=1; fi
# The owner's own servers, domains and accounts do not belong in an image anyone can pull.
own=$(docker run --rm --entrypoint sh "$img" -c 'cd /usr/lib/opsdesk-vpn && grep -rIliE "dev-ops[.]uk|zeshan|tariq@|hurricane|duckdns[.]org" opsdesk bin/opsdesk* templates static app.py gunicorn.conf.py pyproject.toml /usr/local/bin /usr/local/lib/opsdesk* 2>/dev/null' || true)
if [ -n "$own" ]; then echo "own server or domain names in $img:"; echo "$own"; fail=1; fi
labels=$(docker inspect "$img" --format '{{json .Config.Labels}}' | grep -iE "dev-ops[.]uk|zeshan" || true)
if [ -n "$labels" ]; then echo "own names in the labels of $img"; fail=1; fi
[ "$fail" = 0 ] && echo "no secrets in $img"
exit "$fail"
