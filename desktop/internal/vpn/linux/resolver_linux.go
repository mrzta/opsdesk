package linux

import (
	"net/netip"
	"os"
	"strings"

	"github.com/godbus/dbus/v5"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Resolved is systemd-resolved, which answers all programs on Ubuntu.
type Resolved struct{}

const manager = "org.freedesktop.resolve1.Manager."

func call(method string, args ...any) error {
	b, err := dbus.SystemBus()
	if err != nil {
		return err
	}
	return b.Object("org.freedesktop.resolve1", "/org/freedesktop/resolve1").Call(manager+method, 0, args...).Err
}

// ResolverThere says whether systemd-resolved answers. Without it no tunnel starts: its names could not be asked through the VPN alone.
func ResolverThere() error {
	b, err := dbus.SystemBus()
	if err == nil {
		err = b.Object("org.freedesktop.resolve1", "/org/freedesktop/resolve1").Call("org.freedesktop.DBus.Peer.Ping", 0).Err
	}
	return err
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
