package ui

import (
	"net"

	"wintray/brand"
)

// serverInVPN is the server's own address inside the VPN that is on now, or "".
func serverInVPN() string {
	adapter, err := net.InterfaceByName(brand.This.Adapter)
	if err != nil {
		return ""
	}
	addrs, err := adapter.Addrs()
	if err != nil {
		return ""
	}
	return firstOf(addrs)
}

// firstOf is the first address of the network this PC has in the VPN: an OpsDesk server always takes that one.
func firstOf(addrs []net.Addr) string {
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := n.IP.To4()
		if ip == nil || !ip.IsPrivate() {
			continue
		}
		mask := n.Mask
		if ones, _ := mask.Size(); ones > 30 { // a file can name only this PC; the server's network is a /24 then
			mask = net.CIDRMask(24, 32)
		}
		first := ip.Mask(mask)
		first[3]++
		if !first.Equal(ip) {
			return first.String()
		}
	}
	return ""
}
