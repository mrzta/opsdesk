package win

import (
	"errors"
	"math/bits"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"wintray/internal/vpn/firewall"
)

// Leaks is what this PC really does, seen from an ordinary program. Nobody outside is told anything:
// the addresses that are tried belong to no one, and the DNS servers of this PC's other networks are
// only asked for the root of all names.
type Leaks struct {
	DNSBlocked  bool   // a program cannot ask another DNS server
	Around      bool   // a program that picks another network card reaches the internet past the VPN
	IPv6Blocked bool   // a program cannot use IPv6 outside the VPN
	IPv6Unknown bool   // IPv6 could not be checked outside the VPN
	DNS         string // the server Windows asks first, "" when it has none
	NameRules   bool   // Windows was told to look some names up elsewhere, by other software or a company
}

// refused reports whether Windows' firewall said no to a connection at once.
func refused(network, to string) bool {
	c, err := net.DialTimeout(network, to, 1500*time.Millisecond)
	if err == nil {
		_ = c.Close()
	}
	return errors.Is(err, windows.WSAEACCES)
}

// FindLeaks takes up to two seconds. ours are the VPN's DNS servers, which may answer.
func FindLeaks(ours []string) Leaks {
	tcp4 := make(chan bool, 1)
	go func() { tcp4 <- refused("tcp4", "192.0.2.53:53") }()
	out := Leaks{NameRules: nameRules()}
	type ipv6Result struct{ blocked, unknown bool }
	six := make(chan ipv6Result, 1)
	go func() {
		b, u := checkIPv6()
		six <- ipv6Result{b, u}
	}()

	past := make(chan bool, 1)
	go func() { past <- aroundIPv4() }()

	list, _ := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagDefault)
	best := ^uint32(0)
	var others []string
	for _, a := range list {
		if a.OperStatus != winipcfg.IfOperStatusUp || a.IfType == winipcfg.IfTypeSoftwareLoopback {
			continue
		}
		for d := a.FirstDNSServerAddress; d != nil; d = d.Next {
			ip, ok := netip.AddrFromSlice(d.Address.IP())
			metric := a.Ipv4Metric
			if ip = ip.Unmap(); ip.Is6() {
				metric = a.Ipv6Metric
			}
			if !ok || siteLocal.Contains(ip) {
				continue
			}
			if metric < best {
				best, out.DNS = metric, ip.String()
			}
			if x := ip.String(); !ip.IsLinkLocalUnicast() && !slices.Contains(ours, x) && !slices.Contains(others, x) {
				others = append(others, x)
			}
		}
	}
	others = others[:min(len(others), 8)]
	leaks := make(chan bool, len(others))
	for _, x := range others {
		go func() { leaks <- firewall.Answers(net.JoinHostPort(x, "53")) }()
	}
	// One rule covers TCP and UDP, so a refused TCP connection shows that it is in place.
	got6 := <-six
	out.DNSBlocked, out.IPv6Blocked, out.IPv6Unknown = <-tcp4, got6.blocked, got6.unknown
	out.Around = <-past
	for range others {
		if <-leaks {
			out.DNSBlocked = false
		}
	}
	return out
}

// aroundIPv4 tries an address that belongs to no one over every other network card with a way out. Whatever
// Windows' firewall does not refuse at once could leave.
func aroundIPv4() bool {
	const unicastIf = 31 // IP_UNICAST_IF, in network byte order
	list, _ := winipcfg.GetAdaptersAddresses(windows.AF_INET, winipcfg.GAAFlagIncludeGateways)
	var cards []uint32
	for _, a := range list {
		if a.OperStatus == winipcfg.IfOperStatusUp && a.FirstGatewayAddress != nil && !ownAdapter(a) {
			cards = append(cards, a.IfIndex)
		}
	}
	open := make(chan bool, len(cards))
	for _, x := range cards {
		go func() {
			d := net.Dialer{Timeout: 1500 * time.Millisecond, Control: func(_, _ string, c syscall.RawConn) error {
				var err error
				outer := c.Control(func(fd uintptr) {
					err = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, unicastIf, int(int32(bits.ReverseBytes32(x))))
				})
				return errors.Join(outer, err)
			}}
			c, err := d.Dial("tcp4", "192.0.2.53:443")
			if err == nil {
				_ = c.Close()
			}
			open <- !errors.Is(err, windows.WSAEACCES)
		}()
	}
	out := false
	for range cards {
		out = <-open || out
	}
	return out
}

const (
	ipv6ProbeBlocked = iota
	ipv6ProbeLeaked
	ipv6ProbeUnknown
)

// probeIPv6 tries to reach an unroutable IPv6 address over one non-VPN adapter so a full tunnel
// route does not hide an open adapter (or trigger a false leak when the VPN carries IPv6).
func probeIPv6(ifIndex uint32) int {
	const ipv6UnicastIf = 31 // IPV6_UNICAST_IF
	var bindErr error
	d := net.Dialer{Timeout: 1500 * time.Millisecond, Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		outer := c.Control(func(fd uintptr) {
			err = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipv6UnicastIf, int(int32(ifIndex)))
		})
		bindErr = errors.Join(outer, err)
		return bindErr
	}}
	c, err := d.Dial("tcp6", "[2001:db8::53]:443")
	if err == nil {
		_ = c.Close()
		return ipv6ProbeLeaked
	}
	if bindErr != nil {
		return ipv6ProbeUnknown
	}
	if errors.Is(err, windows.WSAEACCES) {
		return ipv6ProbeBlocked
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return ipv6ProbeLeaked
	}
	return ipv6ProbeUnknown
}

func hasGlobalIPv6(a *winipcfg.IPAdapterAddresses) bool {
	for u := a.FirstUnicastAddress; u != nil; u = u.Next {
		if ip, ok := netip.AddrFromSlice(u.Address.IP()); ok {
			if ip = ip.Unmap(); ip.Is6() && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				return true
			}
		}
	}
	return false
}

// checkIPv6 tests every non-VPN adapter that has a global IPv6 address. When the adapters cannot
// be listed or an adapter cannot be probed, unknown is true instead of reporting blocked or leaked.
func checkIPv6() (blocked, unknown bool) {
	list, err := winipcfg.GetAdaptersAddresses(windows.AF_INET6, winipcfg.GAAFlagDefault)
	if err != nil {
		return false, true
	}
	var ifs []uint32
	for _, a := range list {
		if a.OperStatus != winipcfg.IfOperStatusUp || a.IfType == winipcfg.IfTypeSoftwareLoopback || ownAdapter(a) {
			continue
		}
		if !hasGlobalIPv6(a) {
			continue
		}
		if a.IPv6IfIndex == 0 {
			unknown = true
			continue
		}
		if !slices.Contains(ifs, a.IPv6IfIndex) {
			ifs = append(ifs, a.IPv6IfIndex)
		}
	}
	if len(ifs) == 0 {
		return !unknown, unknown
	}
	results := make(chan int, len(ifs))
	for _, ifIndex := range ifs {
		go func(idx uint32) {
			results <- probeIPv6(idx)
		}(ifIndex)
	}
	leaked := false
	for range ifs {
		switch <-results {
		case ipv6ProbeLeaked:
			leaked = true
		case ipv6ProbeUnknown:
			unknown = true
		}
	}
	if leaked {
		return false, false
	}
	if unknown {
		return false, true
	}
	return true, false
}

func nameRules() bool {
	for _, path := range []string{`SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`,
		`SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.READ)
		if err != nil {
			continue
		}
		names, _ := k.ReadSubKeyNames(1)
		k.Close()
		if len(names) > 0 {
			return true
		}
	}
	return false
}
