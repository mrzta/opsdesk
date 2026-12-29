package linux

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"wintray/internal/vpn/share"
)

// home is what is known of the network that this PC is on, as on Windows: looked at when an address changes and every few seconds,
// apart from the machine, because a router that does not answer takes its time.
type home struct {
	mu      sync.Mutex
	link    int
	net     netip.Prefix
	gateway netip.Addr
	router  string // the hardware address behind it
	missed  int
	own     netip.Addr     // this PC's address on it
	mine    []netip.Addr   // all of them
	others  []netip.Prefix // the networks of its other cards
}

// watch runs until stop.
func (h *home) watch(stop <-chan struct{}) {
	changes := make(chan netlink.AddrUpdate, 16)
	if netlink.AddrSubscribe(changes, stop) != nil {
		changes = nil // every few seconds is enough then
	}
	for event := true; ; {
		h.look(event, true)
		event = false
		select {
		case <-stop:
			return
		case u, ok := <-changes:
			if !ok {
				changes = nil
				continue
			}
			h.mu.Lock()
			event = u.LinkIndex == h.link && u.LinkAddress.IP.To4() != nil // those of containers and of the VPN are no other home
			h.mu.Unlock()
		case <-time.After(5 * time.Second):
		}
	}
}

// look reads it all again. After an event the router has to answer again too: the network can be another one with the same addresses.
// Without ask only the addresses are looked at, which needs no rights.
func (h *home) look(event, ask bool) {
	var mine []netip.Addr
	var others []netip.Prefix
	nets := map[int][]netip.Prefix{} // with this PC's address in each
	list, _ := netlink.AddrList(nil, unix.AF_INET)
	for _, a := range list {
		ip, ok := netip.AddrFromSlice(a.IP.To4())
		if !ok {
			continue
		}
		bits, _ := a.Mask.Size()
		p := netip.PrefixFrom(ip, bits)
		mine, others = append(mine, ip), append(others, p.Masked())
		nets[a.LinkIndex] = append(nets[a.LinkIndex], p)
	}
	var own, gateway netip.Addr
	var network netip.Prefix
	card, best := 0, 0
	routes, _ := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	for _, r := range routes {
		at, ok := netip.AddrFromSlice(r.Gw.To4())
		if !ok || r.Dst != nil && !r.Dst.IP.IsUnspecified() || card != 0 && r.Priority >= best {
			continue
		}
		l, err := netlink.LinkByIndex(r.LinkIndex)
		if err != nil || l.Attrs().EncapType != "ether" || l.Attrs().OperState == netlink.OperDown { // other VPNs are no home
			continue
		}
		for _, p := range nets[r.LinkIndex] {
			if p.Contains(at) {
				card, best, own, gateway, network = r.LinkIndex, r.Priority, p.Addr(), at, p.Masked()
				break
			}
		}
	}
	h.mu.Lock()
	h.own, h.mine, h.others = own, mine, others
	if event || network != h.net || gateway != h.gateway || card != h.link { // until its router has answered it is no known network
		event = true
		h.link, h.net, h.gateway, h.router, h.missed = card, network, gateway, "", 0
	}
	h.mu.Unlock()
	if !network.IsValid() || !ask {
		return
	}
	router := hardware(card, gateway, own, event)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.missed++; router != "" {
		h.missed = 0
	}
	if router != "" || h.missed > 3 { // one lost question is not another network
		h.router = router
	}
}

func (h *home) now() share.Home {
	h.mu.Lock()
	defer h.mu.Unlock()
	return share.Home{Own: h.own, Mine: h.mine, Others: h.others}
}

// Home is the network this PC is on, and its router.
func (e *Engine) Home() (network, router string) {
	e.home.mu.Lock()
	defer e.home.mu.Unlock()
	if !e.home.net.IsValid() {
		return "", ""
	}
	return e.home.net.String(), e.home.router
}

// hardware is the hardware address of a device on this network, "" when it does not answer. The kernel asks for it when something is
// sent there. again: what it knows from before does not count.
func hardware(card int, of, from netip.Addr, again bool) string {
	known := func() (mac string, sure bool) {
		list, _ := netlink.NeighList(card, unix.AF_INET)
		for _, n := range list {
			if ip, ok := netip.AddrFromSlice(n.IP.To4()); ok && ip == of && len(n.HardwareAddr) > 0 && n.State&(netlink.NUD_FAILED|netlink.NUD_INCOMPLETE) == 0 {
				return n.HardwareAddr.String(), n.State&(netlink.NUD_REACHABLE|netlink.NUD_PERMANENT) != 0
			}
		}
		return "", false
	}
	mac, sure := known()
	if sure && !again {
		return mac
	}
	if again {
		_ = netlink.NeighDel(&netlink.Neigh{LinkIndex: card, Family: unix.AF_INET, IP: of.AsSlice()})
	}
	d := net.Dialer{LocalAddr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(from, 0)), Control: nearby}
	c, err := d.Dial("udp4", netip.AddrPortFrom(of, 9).String()) // the port that throws everything away
	if err != nil {
		return ""
	}
	defer c.Close()
	_, _ = c.Write([]byte{0})
	for range 40 {
		if mac, _ = known(); mac != "" {
			return mac
		}
		time.Sleep(50 * time.Millisecond)
	}
	return ""
}
