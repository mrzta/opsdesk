package linux

import (
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Resolved is systemd-resolved, which answers all programs on Ubuntu.
type Resolved struct{}

const (
	resolve1 = "org.freedesktop.resolve1"
	manager  = resolve1 + ".Manager."
)

func call(method string, args ...any) error {
	b, err := dbus.SystemBus()
	if err != nil {
		return err
	}
	awake(b)
	return b.Object(resolve1, "/org/freedesktop/resolve1").Call(manager+method, 0, args...).Err
}

// systemd-resolved can run without its name on D-Bus: when it started before D-Bus knew that it may have the name, which is so on a
// Debian where it came in the same installation as this app. It does not ask again. Every call then waits 25 seconds and fails, no
// tunnel starts, and to the person it looks as if the VPN hangs. Starting it again gives it its name.
var woke struct {
	sync.Mutex
	at time.Time
}

// awake starts a systemd-resolved without its name again, at most once a minute. What it can not do stays as it was: the call says why.
func awake(b *dbus.Conn) {
	woke.Lock()
	defer woke.Unlock()
	has := func() bool {
		var has bool
		return b.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, resolve1).Store(&has) != nil || has // no answer is not a no
	}
	restart := func() error {
		return b.Object("org.freedesktop.systemd1", "/org/freedesktop/systemd1").
			Call("org.freedesktop.systemd1.Manager.RestartUnit", 0, "systemd-resolved.service", "replace").Err
	}
	if wake(has, restart, &woke.at, time.Now, func() { time.Sleep(100 * time.Millisecond) }) {
		logLine("systemd-resolved ran without its name on D-Bus, so it was started again")
	}
}

// wake is awake without D-Bus. true: it was started again, and has its name now.
func wake(has func() bool, restart func() error, last *time.Time, now func() time.Time, wait func()) bool {
	if has() || now().Sub(*last) < time.Minute {
		return false
	}
	*last = now()
	if restart() != nil {
		return false
	}
	for range 100 { // ten seconds: it is there in one
		if has() {
			return true
		}
		wait()
	}
	return false
}

// ResolverThere says whether systemd-resolved answers. Without it no tunnel starts: its names could not be asked through the VPN alone.
func ResolverThere() error {
	b, err := dbus.SystemBus()
	if err != nil {
		return err
	}
	awake(b)
	return b.Object(resolve1, "/org/freedesktop/resolve1").Call("org.freedesktop.DBus.Peer.Ping", 0).Err
}

// Set gives a link its servers. The domain "." as a route makes that every name is asked there and nowhere else.
func (Resolved) Set(link int, servers []netip.Addr, all bool) error {
	type server struct {
		Family int32
		IP     []byte
	}
	type domain struct {
		Name  string
		Route bool
	}
	var list []server
	for _, s := range servers {
		family := int32(unix.AF_INET)
		if s.Is6() {
			family = unix.AF_INET6
		}
		list = append(list, server{family, s.AsSlice()})
	}
	if err := call("SetLinkDNS", int32(link), list); err != nil {
		return err
	}
	if !all {
		return nil
	}
	if err := call("SetLinkDomains", int32(link), []domain{{".", true}}); err != nil {
		return err
	}
	return call("SetLinkDefaultRoute", int32(link), true)
}

func (Resolved) Flush() { _ = call("FlushCaches") }

// systemUplinks are the servers that resolved knows from this PC's networks, and else the routers themselves, which mostly answer too.
func systemUplinks() (out []netip.Addr) {
	add := func(a netip.Addr) {
		for _, x := range out {
			if x == a {
				return
			}
		}
		if a.IsValid() && !a.IsLoopback() && !a.IsUnspecified() {
			out = append(out, a)
		}
	}
	if text, err := os.ReadFile("/run/systemd/resolve/resolv.conf"); err == nil {
		for line := range strings.Lines(string(text)) {
			if f := strings.Fields(line); len(f) > 1 && f[0] == "nameserver" {
				if a, err := netip.ParseAddr(f[1]); err == nil {
					add(a)
				}
			}
		}
	}
	routes, _ := netlink.RouteList(nil, unix.AF_INET)
	for _, r := range routes {
		if a, ok := netip.AddrFromSlice(r.Gw.To4()); ok && (r.Dst == nil || r.Dst.IP.IsUnspecified()) {
			add(a)
		}
	}
	return out
}
