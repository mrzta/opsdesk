package machine

import (
	"errors"
	"net/netip"
	"slices"

	"wintray/internal/vpn/wire"
)

// Rules are the Windows firewall rules that hold while the person wants to be connected: DNS leak
// protection, IPv6, the VPN's own networks and the kill switch in one set, so they never fight.
// The zero value is no rules. The VPN service itself is never held back: it has to find the server.
type Rules struct {
	DNS    []string // the only DNS servers that may be asked, and only through the VPN
	Around []string // the same, for servers the settings place outside the VPN's networks
	Names  bool     // names are asked nowhere else, also when the VPN has no server for them
	NoIPv6 bool     // IPv6 is refused everywhere
	IPv6In bool     // IPv6 goes only through the VPN
	Ranges []string // these networks are reached only through the VPN: its own at least
	Only   bool     // nothing goes out except through the VPN
	Home   bool     // but the devices of the network this PC is on are, by their private addresses
	Exit   bool     // the internet and the DNS servers are reached through the tunnel to the exit node, there or not
	Own    []string // with Exit: all that goes through the tunnel to the server
}

// GuardsDNS reports whether DNS servers are held back.
func (r Rules) GuardsDNS() bool { return len(r.DNS)+len(r.Around) > 0 || r.Names || r.Exit }

// None reports whether nothing is held back.
func (r Rules) None() bool {
	return !r.GuardsDNS() && !r.NoIPv6 && !r.IPv6In && len(r.Ranges) == 0 && !r.Only
}

func (r Rules) same(o Rules) bool {
	return slices.Equal(r.DNS, o.DNS) && slices.Equal(r.Around, o.Around) && slices.Equal(r.Ranges, o.Ranges) && slices.Equal(r.Own, o.Own) &&
		r.Names == o.Names && r.NoIPv6 == o.NoIPv6 && r.IPv6In == o.IPv6In && r.Only == o.Only && r.Exit == o.Exit && r.Home == o.Home
}

// RulesFor says what holds for a tunnel the person wants. up means the server answers. While all traffic
// belongs in the tunnel nothing goes past it, whatever the two switches say: not a connection from before, not
// a program that picks another network card, and not while the server is silent. Only the devices at home are
// reached outside, and not even those with the kill switch.
func RulesFor(s wire.Settings, leaks, kill, up bool) Rules {
	var r Rules
	full := s.Full()
	r.Only, r.Home = full || kill && !up, full && !kill
	if r.Ranges = slices.Clone(s.Allowed); full { // a strange network can use the same addresses: it is no device at home then
		r.Ranges = vpnItself(s)
	}
	if !leaks {
		return r
	}
	for _, d := range s.DNS {
		if s.Inside(d) {
			r.DNS = append(r.DNS, d)
		} else {
			r.Around = append(r.Around, d)
		}
	}
	if full {
		r.Names = true // a home router is a device at home, but no DNS server for this PC
		r.IPv6In = slices.ContainsFunc(s.Addresses, func(a string) bool {
			p, err := netip.ParsePrefix(a)
			return err == nil && p.Addr().Is6()
		})
		r.NoIPv6 = !r.IPv6In
	}
	return r
}

// vpnItself is the network of the VPN, as far as the settings say it: around this PC's own address in it. Never an address of the internet.
func vpnItself(s wire.Settings) (out []string) {
	for _, a := range s.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			if n := netip.PrefixFrom(p.Addr(), min(p.Bits(), p.Addr().BitLen()-8)).Masked().String(); wire.Private(n) {
				out = append(out, n)
			}
		}
	}
	return out
}

// wanted is what should hold now. A first switch-over (nothing of our own yet) holds nothing back, as the old
// connection may have to come back: only while the old one is stopped for the test nothing goes past the VPN.
func (m *Machine) wanted() Rules {
	if m.s.Current == nil && m.s.Old != nil && m.target != nil && m.target.Full() &&
		(m.s.Phase == Testing || m.s.Phase == Confirming || m.s.Phase == Undecided && m.trying) {
		return m.exitRules(&ExitProfile{}, *m.target)
	}
	if !m.s.Want || m.s.Current == nil {
		return Rules{}
	}
	s := m.settings()
	if e := m.exitOf(s); e != nil {
		return m.exitRules(e, s)
	}
	return RulesFor(s, !m.s.LeaksAllowed, m.s.Block, m.connected())
}

// Hold is what another program has to keep closed while the service itself is replaced: all that the service closes, with
// no tunnel to go through. Nothing when the person does not want to be connected.
func Hold(s State) Rules { return (&Machine{s: s}).wanted() }

// protect puts the wanted rules in place. again is for a new adapter, which the rules name. When
// Windows refuses them the ones before stay, nothing is shown as on, and every tick tries again.
func (m *Machine) protect(again bool) {
	want := m.wanted()
	if !again && m.problem == "" && want.same(m.rules) {
		return
	}
	if err := m.Engine.Protect(want); err != nil {
		var pp interface{ IsProtectionProblem() bool }
		if errors.As(err, &pp) {
			// The rules are in place but for one: say so, and do not set them again on every tick.
			if text := err.Error(); text != m.partly {
				m.partly = text
				m.Log("[warn] the protection rules are in place, except one: %s", text)
			}
			m.problem, m.rules = "", want
			return
		}
		if text := err.Error(); text != m.problem {
			m.problem = text
			m.Log("the protection rules could not be set: %s", text)
		}
		return
	}
	if m.problem != "" {
		m.Log("the protection rules are in place again")
	}
	m.problem, m.partly, m.rules = "", "", want
}

func (m *Machine) protection() *wire.Protection {
	p := &wire.Protection{DNS: !m.s.LeaksAllowed, Kill: m.s.Block, Problem: m.problem}
	if p.Problem == "" {
		p.Problem = m.partly
	}
	if m.s.Current == nil {
		return p
	}
	s, held := m.s.Current.Settings, m.problem == "" && m.s.Want
	p.Servers, p.Partial = s.DNS, !s.Full()
	if e := m.goes(); e != nil {
		p.Servers, p.Partial, p.DNS = e.Exit.DNS, false, true
	}
	p.DNSHeld = held && m.partly == "" && m.rules.GuardsDNS()
	p.IPv6Held = held && (m.rules.NoIPv6 || m.rules.IPv6In)
	p.KillHeld = held && m.s.Block
	p.Blocking = held && m.s.Block && m.rules.Only && !m.connected()
	return p
}
