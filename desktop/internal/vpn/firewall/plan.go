// Package firewall holds DNS leaks, IPv6 and the kill switch back with Windows' own firewall
// engine. plan.go says which rules there are, without Windows, so that they can be tested;
// rules_windows.go hands them over. The idea, the order and the neighbour discovery rules come from
// WireGuard's package tunnel/firewall (MIT, see COPYING).
package firewall

import (
	"net/netip"

	"wintray/internal/vpn/machine"
)

const (
	icmp6 = 58
	tcp   = 6
	udp   = 17
)

// Rule is one line. Within one kind of condition any may match; all kinds must. Of the rules that
// match, the one with the highest weight decides. No rule: Windows decides as always.
type Rule struct {
	Name     string
	Weight   uint8 // 0 to 15
	Permit   bool
	Out, In  bool // connections this PC makes, and those that are made to it
	V4, V6   bool
	Service  bool   // only the VPN service itself
	Resolver bool   // only Windows' own DNS client
	Adapter  uint64 // only over this adapter
	Loopback bool   // only inside this PC
	Protocol []uint8
	Local    []uint16 // ports; for ICMP the type
	Remote   []uint16 // ports; for ICMP the code
	To       []netip.Prefix
}

func addresses(list []string) (out []netip.Prefix) {
	for _, x := range list {
		if a, err := netip.ParseAddr(x); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		} else if p, err := netip.ParsePrefix(x); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}

// Plan turns the wanted rules into lines. tunnel is the VPN's adapter and exit the one straight to an exit
// node, 0 while there is none.
func Plan(r machine.Rules, tunnel, exit uint64) []Rule {
	if r.None() {
		return nil
	}
	var out []Rule
	add := func(weight uint8, permit bool, x Rule) {
		x.Weight, x.Permit = weight, permit
		if !x.V4 && !x.V6 {
			x.V4, x.V6 = true, true
		}
		if !x.Out && !x.In {
			x.Out, x.In = true, true
		}
		out = append(out, x)
	}
	both := []uint8{udp, tcp}

	// The service looks up and reaches the server, over any connection.
	add(15, true, Rule{Name: "Allow the VPN service", Service: true})

	names := tunnel
	if r.Exit {
		names = exit
	}
	if len(r.DNS) > 0 && names != 0 {
		add(14, true, Rule{Name: "Allow the VPN's DNS", Adapter: names, Protocol: both, Remote: []uint16{53, 443, 853}, To: addresses(r.DNS)})
	}
	if len(r.Around) > 0 && !r.Only {
		add(14, true, Rule{Name: "Allow the chosen DNS", Protocol: both, Remote: []uint16{53}, To: addresses(r.Around)})
	}
	if r.GuardsDNS() {
		add(13, false, Rule{Name: "Block other DNS", Protocol: both, Remote: []uint16{53, 853}})
		add(13, false, Rule{Name: "Block Windows' own DNS over HTTPS", Out: true, Resolver: true, Protocol: both, Remote: []uint16{443}})
	}
	if r.Names || r.Exit { // the old ways to ask everybody nearby for a name: any stranger can answer. mDNS stays for printers, as long as those are reached.
		add(13, false, Rule{Name: "Block names asked of everybody", Protocol: both, Remote: []uint16{137, 138, 5355}})
	}

	// What every connection needs to stay alive.
	add(12, true, Rule{Name: "Allow inside this PC", Loopback: true})
	add(12, true, Rule{Name: "Allow DHCP", Out: true, V4: true, Protocol: []uint8{udp}, Local: []uint16{68}, Remote: []uint16{67},
		To: addresses([]string{"255.255.255.255"})})
	add(12, true, Rule{Name: "Allow DHCP answers", In: true, V4: true, Protocol: []uint8{udp}, Local: []uint16{68}, Remote: []uint16{67}})
	link := addresses([]string{"fe80::/10"})
	add(12, true, Rule{Name: "Allow DHCPv6", Out: true, V6: true, Protocol: []uint8{udp}, Local: []uint16{546}, Remote: []uint16{547},
		To: addresses([]string{"ff02::1:2", "ff05::1:3"})})
	add(12, true, Rule{Name: "Allow DHCPv6 answers", In: true, V6: true, Protocol: []uint8{udp}, Local: []uint16{546}, Remote: []uint16{547}, To: link})
	for _, n := range []struct {
		kind    uint16
		out, in bool
		to      []netip.Prefix
	}{
		{133, true, false, addresses([]string{"ff02::2"})}, // is there a router?
		{134, false, true, link},                           // a router answers
		{135, true, true, nil},                             // who has this address?
		{136, true, true, nil},                             // the answer
		{137, false, true, link},                           // a better way
	} {
		add(12, true, Rule{Name: "Allow neighbour discovery", V6: true, Out: n.out, In: n.in, Protocol: []uint8{icmp6},
			Local: []uint16{n.kind}, Remote: []uint16{0}, To: n.to})
	}

	if r.NoIPv6 { // also into the VPN, where nobody would answer: programs go to IPv4 at once
		add(11, false, Rule{Name: "Block IPv6", V6: true})
	}
	switch own := addresses(r.Own); {
	case !r.Exit && tunnel != 0:
		add(10, true, Rule{Name: "Allow the VPN", Adapter: tunnel})
	case tunnel != 0 && len(own) > 0: // also while the server's tunnel still has the routes for everything
		add(10, true, Rule{Name: "Allow the VPN's own networks", Adapter: tunnel, To: own})
	}
	if r.Exit && exit != 0 {
		add(10, true, Rule{Name: "Allow the exit node", Adapter: exit})
	}
	if len(r.Ranges) > 0 {
		add(9, false, Rule{Name: "Block the VPN's networks elsewhere", To: addresses(r.Ranges)}) // both ways: nobody calls from there either
	}
	if r.IPv6In {
		add(8, false, Rule{Name: "Block IPv6 outside the VPN", V6: true})
	}
	if r.Only && r.Home { // only private addresses: a network that calls itself anything else gets nothing
		add(5, true, Rule{Name: "Allow devices at home", V4: true, To: addresses([]string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
			"169.254.0.0/16", "224.0.0.0/4", "255.255.255.255"})})
	}
	if r.Only {
		add(0, false, Rule{Name: "Block everything else"})
	}
	return out
}

// Floor is the part of the plan that needs no tunnel, and so the part that can stay in Windows while no service runs:
// after a crash, while it is stopped, and when the PC starts. Every line of it is in Plan too, so the two never disagree.
func Floor(r machine.Rules) []Rule { return Plan(r, 0, 0) }

// FloorMost is how many rules Windows is asked to forget before new ones are kept: one line makes up to four.
const FloorMost = 256

// Replaces says whether the rules in place must go: new ones were made, or none are wanted any
// more. Only when Windows refused the new ones do the old ones stay.
func Replaces(made bool, err error) bool { return made || err == nil }
