#!/bin/sh
# Keep Caddy running while public access is on: the helper writes its configuration when it is, and
# removes it when it is not. Caddy has its own user, no root and no capability: it can read its own
# configuration and certificates, reach the sign-in page's socket, and nothing else of OpsDesk.
set -u
RUN=/run/opsdesk-online
CONF=$RUN/Caddyfile
CADDY=/usr/lib/opsdesk-vpn/bin/caddy
while [ ! -e /run/opsdesk-stopping ]; do
  if [ ! -e "$CONF" ]; then sleep 2; continue; fi
  # OPSDESK_* and secrets in this container's environment stay out of its reach: env -i
  env -i PATH=/usr/bin:/bin HOME=$RUN/home XDG_DATA_HOME=$RUN/home XDG_CONFIG_HOME=$RUN/home GOMEMLIMIT=128MiB \
    setpriv --reuid=opsdesk-online --regid=opsdesk-online --clear-groups --inh-caps=-all --bounding-set=-all --no-new-privs \
    "$CADDY" run --config "$CONF" --adapter caddyfile
  [ ! -e "$CONF" ] || [ -e /run/opsdesk-stopping ] || echo "the public web server stopped; starting it again" >&2
  sleep 2
done
