package root

import (
	"net/netip"
	"strconv"
)

func atoi(text string) int { n, _ := strconv.Atoi(text); return n }

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, text := range list {
		out[i] = netip.MustParsePrefix(text)
	}
	return out
}

// The addresses that are not on the internet, and the few inside them that are.
var (
	notPublic = prefixes("0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
		"192.0.0.170/31", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"240.0.0.0/4", "::1/128", "::/128", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32",
		"2002::/16", "3fff::/20", "fc00::/7", "fe80::/10")
	stillPublic = prefixes("192.0.0.9/32", "192.0.0.10/32", "2001:1::1/128", "2001:1::2/128", "2001:3::/32",
		"2001:4:112::/48", "2001:20::/28", "2001:30::/28")
	carrier = netip.MustParsePrefix("100.64.0.0/10") // shared by a provider's customers: neither public nor private
)

func within(p netip.Prefix, list []netip.Prefix) bool {
	for _, n := range list {
		if n.Bits() <= p.Bits() && n.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// privateNet: every address of the network is one that is never on the internet.
func privateNet(p netip.Prefix) bool { return within(p, notPublic) && !within(p, stillPublic) }

func one(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	return netip.PrefixFrom(a, a.BitLen())
}

func private(a netip.Addr) bool { return privateNet(one(a)) }

func public(a netip.Addr) bool { return !private(a) && !carrier.Contains(a.Unmap()) }
