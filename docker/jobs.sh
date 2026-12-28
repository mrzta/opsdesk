#!/bin/sh
# Background jobs for the container (replacing the old host timers). Each has its own loop, so a
# slow one never delays the minute collector, and a time limit. Their JSON results are dropped;
# errors go to the container's log.
set -u
APP=/usr/lib/opsdesk-vpn
STATE=${OPSDESK_VPN_STATE:-/var/lib/opsdesk-vpn}
HELPER=$APP/bin/opsdesk-vpn-helper
cd "$APP" || exit 1
PY=$APP/venv/bin/python

# A line for the container log and the server's central log (system.log, read by collect-history).
say() {
  echo "$*" >&2
  printf '%s\n' "$*" | "$PY" -m opsdesk.logging_setup >/dev/null 2>&1 || true
}

# The collectors are the web application's own code: they run as its user, without capabilities.
every() { # NAME FIRST_DELAY INTERVAL TIMEOUT COMMAND...
  name=$1 first=$2 interval=$3 limit=$4
  shift 4
  fails=0 last_rc=0
  sleep "$first"
  while :; do
    rc=0
    : > "/run/opsdesk-job-$name" # the entrypoint waits for a job that is running when the container stops
    [ ! -e /run/opsdesk-stopping ] || { rm -f "/run/opsdesk-job-$name"; return; }
    timeout "$limit" "$@" >/dev/null || rc=$?
    rm -f "/run/opsdesk-job-$name"
    [ "$rc" != 124 ] || say "job $name stopped: it took over $limit s"
    failed "$name" "$rc"
    sleep "$interval"
  done
}

# A job that fails again and again must show in the log, without a line every minute: the first
# failure, a new exit code, the 3rd and 10th in a row and then every 100th, and when it works again.
failed() { # NAME RC (uses and updates fails/last_rc of the calling loop)
  if [ "$2" = 0 ]; then
    [ "$fails" = 0 ] || say "job $1 works again after $fails failed runs in a row"
    fails=0 last_rc=0
    return
  fi
  fails=$((fails + 1))
  if [ "$2" != "$last_rc" ] || [ "$fails" = 3 ] || [ "$fails" = 10 ] || [ $((fails % 100)) = 0 ]; then
    say "job $1 failed (exit code $2), $fails time(s) in a row"
  fi
  last_rc=$2
}

cert_renew() { # every internal domain that has a Cloudflare key, and the domains of sites online
  rc=0
  [ ! -f /etc/opsdesk-vpn/online/sites.json ] || "$HELPER" online-renew || rc=$?
  set -- /etc/opsdesk-vpn/cloudflare.d/*.token
  [ -f "$1" ] || { [ -f /etc/opsdesk-vpn/cloudflare.token ] && [ -f /etc/opsdesk-vpn/cert.conf ]; } || return "$rc"
  "$HELPER" cert-renew || rc=$?
  return "$rc"
}
alert_causes() { # only when the collector just sent an alert: a start of Python each minute costs memory
  [ -e "$STATE/alert-causes" ] || return 0
  rm -f "$STATE/alert-causes"
  opsdesk-as-web "$APP/venv/bin/python" app.py alert-causes
}
morning() { # only when the collector saw the morning summary is due: a start of Python each 5 s costs memory
  [ -e "$STATE/morning" ] || return 0
  rm -f "$STATE/morning"
  opsdesk-as-web "$APP/venv/bin/python" app.py morning
}
backup_now() { # when a backup, check or restore was just queued: start it within 5 s
  [ -e "$STATE/backup-now" ] || return 0
  rm -f "$STATE/backup-now"
  opsdesk-as-web "$APP/venv/bin/python" app.py backups
}
if [ "${1:-}" = alert-causes ]; then alert_causes; exit; fi
if [ "${1:-}" = morning ]; then morning; exit; fi
if [ "${1:-}" = backup-now ]; then backup_now; exit; fi
if [ "${1:-}" = cert-renew ]; then cert_renew; exit; fi

# Like every(), but checks a trigger file in-shell before forking timeout or creating a job marker.
watch() { # NAME FLAG FIRST_DELAY INTERVAL TIMEOUT COMMAND...
  name=$1 flag=$2 first=$3 interval=$4 limit=$5
  shift 5
  fails=0 last_rc=0
  sleep "$first"
  while :; do
    [ ! -e /run/opsdesk-stopping ] || return
    if [ -e "$flag" ]; then
      rc=0
      : > "/run/opsdesk-job-$name"
      [ ! -e /run/opsdesk-stopping ] || { rm -f "/run/opsdesk-job-$name"; return; }
      timeout "$limit" "$@" >/dev/null || rc=$?
      rm -f "/run/opsdesk-job-$name"
      [ "$rc" != 124 ] || say "job $name stopped: it took over $limit s"
      failed "$name" "$rc"
    fi
    sleep "$interval"
  done
}

# The collector gets long enough for slow mail or webhooks; its loop never runs two at once.
every collect 20 60 600 opsdesk-as-web "$APP/venv/bin/python" app.py collect-history &
every server-updates 60 300 600 opsdesk-as-web "$APP/venv/bin/python" app.py collect-patching &
every cves 240 300 3600 nice -n 15 opsdesk-as-web "$APP/venv/bin/python" app.py cves-refresh &
every backups 120 300 43200 opsdesk-as-web "$APP/venv/bin/python" app.py backups &
watch backup-now "$STATE/backup-now" 25 5 43200 "$0" backup-now &
every heal 45 30 900 opsdesk-as-web "$APP/venv/bin/python" app.py heal &
watch alert-causes "$STATE/alert-causes" 25 5 300 "$0" alert-causes &
watch morning "$STATE/morning" 25 5 300 "$0" morning &
every home-look 90 120 110 opsdesk-as-web "$APP/venv/bin/python" app.py home-look &
every links-check 30 30 25 "$HELPER" links-check &
every dns-stats 60 60 30 "$HELPER" dns-stats-collect &
every dns-lists 3600 86400 900 "$HELPER" dns-lists-update scheduled &
every cert-renew 600 43200 1800 "$0" cert-renew &
wait
