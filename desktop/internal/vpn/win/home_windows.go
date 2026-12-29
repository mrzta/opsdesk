package win

import (
	"encoding/hex"
	"net/netip"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"wintray/internal/vpn/share"
)

// home is what is known of the network that this PC is on. It is looked at when an address changes and every few seconds,
// apart from the machine: a router that does not answer takes its time.
type home struct {
	mu      sync.Mutex
	net     netip.Prefix
	gateway netip.Addr
	router  string // the hardware address behind it
	missed  int
	own     netip.Addr     // this PC's address on it
	mine    []netip.Addr   // all of them
	others  []netip.Prefix // the networks of its other cards
}

const (
	ethernet = 6
	wifi     = 71
)

// watch runs until stop.
func (h *home) watch(stop <-chan struct{}) {
	changed := make(chan struct{}, 1)
	call, err := winipcfg.RegisterUnicastAddressChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibUnicastIPAddressRow) {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	if err == nil {
		defer func() { _ = call.Unregister() }()
	}
	for event := true; ; {
		h.look(event)
		select {
		case <-stop:
			return
		case <-changed:
			event = true
		case <-time.After(5 * time.Second):
			event = false
		}
	}
}

// look reads it all again. After an event the router has to answer again too: the network can be another one with the same addresses.
func (h *home) look(event bool) {
	list, err := winipcfg.GetAdaptersAddresses(windows.AF_INET, winipcfg.GAAFlagIncludeGateways)
	if err != nil {
		list = nil
	}
	var mine []netip.Addr
	var others []netip.Prefix
	var own, gateway netip.Addr
	var network netip.Prefix
	best := ^uint32(0)
	for _, a := range list {
		if a.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			ip, ok := netip.AddrFromSlice(u.Address.IP())
			if ip = ip.Unmap(); !ok || !ip.Is4() {
				continue
			}
			mine = append(mine, ip)
			if u.OnLinkPrefixLength <= 32 {
				others = append(others, netip.PrefixFrom(ip, int(u.OnLinkPrefixLength)).Masked())
			}
			if a.FirstGatewayAddress == nil || a.IfType != ethernet && a.IfType != wifi || a.Ipv4Metric >= best || ownAdapter(a) {
				continue
			}
			at, ok := netip.AddrFromSlice(a.FirstGatewayAddress.Address.IP())
			if at = at.Unmap(); ok && at.Is4() && u.OnLinkPrefixLength <= 32 {
				best, own, gateway = a.Ipv4Metric, ip, at
				network = netip.PrefixFrom(ip, int(u.OnLinkPrefixLength)).Masked()
			}
		}
	}
	h.mu.Lock()
	h.own, h.mine, h.others = own, mine, others
	if event || network != h.net || gateway != h.gateway { // until its router has answered it is no known network
		h.net, h.gateway, h.router, h.missed = network, gateway, "", 0
	}
	h.mu.Unlock()
	if !network.IsValid() {
		return
	}
	router := hardware(gateway, own)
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

var (
	iphlpapi        = windows.NewLazySystemDLL("iphlpapi.dll")
	sendARP         = iphlpapi.NewProc("SendARP")
	icmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	icmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
	icmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho2Ex")
)

func number(a netip.Addr) uintptr {
	b := a.As4()
	return uintptr(*(*uint32)(unsafe.Pointer(&b)))
}

// hardware asks for the hardware address of a device on this network, "" when it does not answer.
func hardware(of, from netip.Addr) string {
	var mac [8]byte
	size := uint32(len(mac))
	r, _, _ := sendARP.Call(number(of), number(from), uintptr(unsafe.Pointer(&mac)), uintptr(unsafe.Pointer(&size)))
	if r != 0 || size == 0 || int(size) > len(mac) {
		return ""
	}
	return hex.EncodeToString(mac[:size])
}

// ping asks a device once.
func ping(from, to netip.Addr) bool {
	h, _, _ := icmpCreateFile.Call()
	if windows.Handle(h) == windows.InvalidHandle {
		return false
	}
	defer icmpCloseHandle.Call(h)
	data := [8]byte{}
	var reply struct { // ICMP_ECHO_REPLY, and room for the data and an error behind it
		Address, Status uint32
		Rest            [128]byte
	}
	n, _, _ := icmpSendEcho.Call(h, 0, 0, 0, number(from), number(to), uintptr(unsafe.Pointer(&data)), uintptr(len(data)), 0,
		uintptr(unsafe.Pointer(&reply)), unsafe.Sizeof(reply), 2000)
	return n > 0 && reply.Status == 0 && reply.Address == uint32(number(to))
}
