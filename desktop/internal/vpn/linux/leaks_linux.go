package linux

import (
	"errors"
	"net"
	"net/netip"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"

	"wintray/internal/vpn/machine"
	"wintray/internal/vpn/wire"
)

// serverHere is the server's own address inside the VPN that is on now, or "": the first one of this PC's network there.
func serverHere() string {
	link, err := netlink.LinkByName(Adapter)
	if err != nil {
		return ""
	}
	list, err := netlink.AddrList(link, unix.AF_INET)
	if err != nil || len(list) == 0 {
		return ""
	}
	a, ok := netip.AddrFromSlice(list[0].IP.To4())
	if !ok || !a.IsPrivate() {
		return ""
	}
	first := netip.PrefixFrom(a, 24).Masked().Addr().Next()
	if first == a {
		return ""
	}
	return first.String()
}

// elsewhere finds a WireGuard link that is not ours with this server.
func elsewhere(server string) (*machine.OldTunnel, error) {
	w, err := wgctrl.New()
	if err != nil {
		return nil, nil // without WireGuard there is none
	}
	defer w.Close()
	all, err := w.Devices()
	if err != nil {
		return nil, nil
	}
	for _, d := range all {
		for _, p := range d.Peers {
			if d.Name != Adapter && d.Name != ExitAdapter && p.PublicKey.String() == server {
				return &machine.OldTunnel{Service: d.Name}, nil
			}
		}
	}
	return nil, nil
}

// refused sends one packet as an ordinary program does, and says whether the rules held it back: then the kernel says so at once. The
// addresses belong to nobody. One rule covers TCP and UDP.
func refused(network, to, device string) bool {
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		if device == "" {
			return nil
		}
		var err error
		outer := c.Control(func(fd uintptr) { err = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, device) })
		return errors.Join(outer, err)
	}}
	c, err := d.Dial(network, to)
	if err != nil {
		return errors.Is(err, unix.ENETUNREACH) // no way there at all
	}
	defer c.Close()
	_, err = c.Write([]byte{0})
	return errors.Is(err, unix.EPERM)
}

// ways are the other network cards with a way out.
func ways(family int) (out []string) {
	routes, _ := netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	for _, r := range routes {
		if r.Dst != nil && !r.Dst.IP.IsUnspecified() || r.Gw == nil {
			continue
		}
		if link, err := netlink.LinkByIndex(r.LinkIndex); err == nil {
			out = append(out, link.Attrs().Name)
		}
	}
	return out
}

// FindLeaks tries to get past the VPN.
func (e *Engine) FindLeaks() wire.Leaks {
	out := wire.Leaks{DNSBlocked: true, IPv6Blocked: true, DNS: e.asked()}
	type result struct {
		what *bool
		bad  bool
		set  bool
	}
	results := make(chan result)
	n := 0
	try := func(what *bool, set bool, network, to, device string) {
		n++
		go func() { results <- result{what, !refused(network, to, device), set} }()
	}
	try(&out.DNSBlocked, false, "udp4", "192.0.2.53:53", "")
	for _, card := range ways(unix.AF_INET) {
		try(&out.DNSBlocked, false, "udp4", "192.0.2.53:53", card)
		try(&out.Around, true, "udp4", "192.0.2.53:443", card)
	}
	for _, card := range ways(unix.AF_INET6) {
		try(&out.IPv6Blocked, false, "udp6", "[2001:db8::53]:443", card)
	}
	for range n {
		if r := <-results; r.bad {
			*r.what = r.set
		}
	}
	return out
}

// asked is the DNS server that names go to.
func (e *Engine) asked() string {
	e.mu.Lock()
	servers := e.servers
	if e.out && len(e.exitServers) > 0 {
		servers = e.exitServers
	}
	on := e.on
	e.mu.Unlock()
	if on && len(servers) > 0 {
		return servers[0].String()
	}
	if up := uplinks(); len(up) > 0 {
		return up[0].String()
	}
	return ""
}
