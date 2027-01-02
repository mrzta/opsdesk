#!/bin/sh
# Do direct connections hold? Two PCs and a server, as three small virtual machines on one wire, with Ubuntu's own Linux and its WireGuard:
#   sh desktop/cmd/vmlab/run.sh                  the short ones, two minutes
#   sh desktop/cmd/vmlab/run.sh idle rare        ten minutes: what is hardly used is what broke before
# Needs Ubuntu with Go, qemu-system-x86, cpio, kmod and zstd. Not root, and nothing of this PC's network is touched.
# The kernel and the logs are in $VMLAB, or ~/.cache/opsdesk-vmlab.
set -eu
cd "$(dirname "$0")/../.."
lab=${VMLAB:-${XDG_CACHE_HOME:-$HOME/.cache}/opsdesk-vmlab}
[ $# -gt 0 ] || set -- start some clocks spy stop restart away

what() { # SCENARIO: how long it takes, the longest that the other PC may be out of reach, both in seconds, and what happens
  case $1 in
    start) echo "60 3 probe=1" ;;                      # both change to the direct way
    clocks) echo "60 3 probe=1 skew_b=15 local=1" ;;   # two PCs behind one router, one with a clock that is 15 seconds off
    spy) echo "60 99 spy=1" ;;                         # one asks the other for an address that is not in the VPN
    some) echo "60 3 probe=1 some=1" ;;                # only the devices are in the VPN, and not the whole internet
    stop) echo "90 30 probe=1 stop_b=35" ;;            # one of the two does not want it any more
    # The tunnel of one starts again, on another port. The firewall of the other one lets nothing in from there before it has sent something
    # to it, as most routers do, so they go back to the server first. With "some=1" there is no such firewall, and it takes 3 seconds.
    restart) echo "120 30 probe=1 restart_b=35" ;;
    away) echo "120 35 probe=1 away=a" ;;              # one has no network for 25 seconds
    rare) echo "600 0 probe=7" ;;                      # used now and then
    idle) echo "600 0" ;;                              # not used at all
    *) echo "There is no scenario $1. There are: start some clocks spy stop restart away rare idle" >&2; return 1 ;;
  esac
}
for s in "$@"; do what "$s" >/dev/null; done

mkdir -p "$lab"
if [ ! -s "$lab/vmlinuz" ]; then
  echo "Getting Ubuntu's Linux, once ..."
  new=$(mktemp -d "$lab/getXXXXXX")
  version=$(apt-cache depends linux-image-virtual | sed -n 's/.*Depends: linux-image-\([0-9].*\)/\1/p' | head -n1)
  (cd "$new" && apt-get download -q "linux-image-$version" "linux-modules-$version" >/dev/null && for deb in *.deb; do dpkg-deb -x "$deb" x; done)
  root=$new/x
  [ -d "$root/lib/modules" ] || root=$new/x/usr
  depmod -b "$root" "$version"
  mkdir "$new/mods"
  n=100
  for m in wireguard nf_tables nft_ct nft_reject_inet nft_limit virtio_net; do
    modprobe -d "$root" -S "$version" --show-depends "$m" | sed -n 's/^insmod \([^ ]*\).*/\1/p'
  done | awk '!seen[$0]++' | while read -r file; do # each after what it needs
    n=$((n + 1))
    case $file in *.zst) zstd -dqc "$file" > "$new/mods/$n-$(basename "$file" .zst)" ;; *) cp "$file" "$new/mods/$n-$(basename "$file")" ;; esac
  done
  rm -rf "$lab/mods"
  mv "$new/mods" "$lab/mods"
  cp "$new/x/boot/vmlinuz-$version" "$lab/vmlinuz.new" && mv "$lab/vmlinuz.new" "$lab/vmlinuz"
  rm -rf "$new"
fi

disk=$(mktemp -d "$lab/diskXXXXXX")
machines=""
# shellcheck disable=SC2086  # a list
trap 'kill $machines 2>/dev/null || true; rm -rf "$disk"' EXIT
trap 'exit 130' INT TERM HUP
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "-s -w" -o "$disk/root/init" ./cmd/vmlab
cp -R "$lab/mods" "$disk/root/mods"
(cd "$disk/root" && find . | cpio -o -H newc 2>/dev/null | gzip -1 > "$disk/initrd.gz")

port=$((20000 + $$ % 4000 * 10)) # two runs at the same time are not on one wire
for s in "$@"; do
  port=$((port + 1))
  read -r seconds _ options <<END
$(what "$s")
END
  rm -rf "${lab:?}/$s"
  mkdir "$lab/$s"
  n=0
  for role in s a b; do
    n=$((n + 1))
    qemu-system-x86_64 -machine q35 -accel tcg,thread=single -cpu max -m 256 -nographic -no-reboot -kernel "$lab/vmlinuz" -initrd "$disk/initrd.gz" \
      -append "console=ttyS0 quiet panic=-1 role=$role seconds=$seconds $options" \
      -netdev "socket,id=n0,mcast=230.1.2.3:$port,localaddr=127.0.0.1" -device "virtio-net-pci,netdev=n0,mac=52:54:00:00:$((port % 90 + 10)):0$n" \
      > "$lab/$s/$role.log" 2>&1 < /dev/null &
    machines="$machines $!"
  done
done
echo "Running: $* ..."
wait
machines=""

failed=0
for s in "$@"; do
  read -r seconds most _ <<END
$(what "$s")
END
  for role in a b; do
    # A loss in the last seconds does not count: the other PC may have ended already.
    tr -d '\r' < "$lab/$s/$role.log" | awk -v name="$s, $role" -v seconds="$seconds" -v most="$most" '
      / DIRECT=true/ { direct++ }
      / DIRECT=false/ { back++ }
      / PROBE lost/ && $1 < seconds - 10 { lost = 1 }
      / PROBE works again/ { lost = 0; if ($(NF - 1) > worst) worst = $(NF - 1) }
      / the rule is away/ { away = 1 }
      / SPY without the rule: secret/ { got = 1 }
      / FAILED / || /Kernel panic/ || / SEEN by/ && !away { bad = bad "; " $0 }
      / END$/ { end = 1 }
      END {
        if (!end) bad = bad "; it did not run to the end"
        if (!direct) bad = bad "; never direct"
        if (name == "spy, a" && !got) bad = bad "; without the rule it got nowhere either, so this says nothing"
        if (lost) bad = bad "; the other one stayed out of reach"
        if (worst > most) bad = bad "; more than " most " s"
        if (most == 0 && back) bad = bad "; it did not stay direct"
        printf "%-4s %-11s out of reach for %.1f s at most%s\n", bad ? "BAD" : "ok", name, worst, bad
        exit bad != ""
      }' || failed=1
  done
done
echo "The logs are in $lab"
exit $failed
