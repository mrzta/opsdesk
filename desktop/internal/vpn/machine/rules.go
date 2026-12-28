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
	NoIPv6 bool     // IPv6 is refused everywhere
	IPv6In bool     // IPv6 goes only through the VPN
	Ranges []string // these networks are reached only through the VPN
	Only   bool     // nothing goes out except through the VPN
	Home   bool     // but the devices of the network this PC is on are, by their private addresses
	Exit   bool     // the DNS servers are reached through the tunnel to the exit node
}

func (r Rules) guardsDNS() bool { return len(r.DNS)+len(r.Around) > 0 }

// None reports whether nothing is held back.
func (r Rules) None() bool {
	return !r.guardsDNS() && !r.NoIPv6 && !r.IPv6In && len(r.Ranges) == 0 && !r.Only
}

func (r Rules) same(o Rules) bool {
	return slices.Equal(r.DNS, o.DNS) && slices.Equal(r.Around, o.Around) && slices.Equal(r.Ranges, o.Ranges) &&
		r.NoIPv6 == o.NoIPv6 && r.IPv6In == o.IPv6In && r.Only == o.Only && r.Exit == o.Exit && r.Home == o.Home
}

// RulesFor says what holds for a tunnel the person wants. up means the server answers. While all traffic
// belongs in the tunnel nothing goes past it, whatever the two switches say: not a connection from before, not
// a program that picks another network card, and not while the server is silent. Only the devices at home are
// reached outside, and not even those with the kill switch.
func RulesFor(s wire.Settings, leaks, kill, up bool) Rules {
	var r Rules
	full := s.Full()
	r.Only, r.Home = full || kill && !up, full && !kill
	if !full {
		r.Ranges = slices.Clone(s.Allowed)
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
		r.IPv6In = slices.ContainsFunc(s.Addresses, func(a string) bool {
			p, err := netip.ParsePrefix(a)
			return err == nil && p.Addr().Is6()
		})
		r.NoIPv6 = !r.IPv6In
	}
	return r
}

// wanted is what should hold now. A first switch-over (nothing of our own yet) holds nothing back:
// the old connection may have to come back.
func (m *Machine) wanted() Rules {
	if !m.s.Want || m.s.Current == nil {
		return Rules{}
	}
	if m.s.Exit != nil {
		return m.exitRules()
	}
	s := m.s.Current.Settings
	if m.target != nil {
		s = *m.target
	}
	return RulesFor(s, !m.s.LeaksAllowed, m.s.Block, m.connected())
}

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
	if m.s.Exit != nil {
		p.Servers, p.Partial, p.DNS = m.s.Exit.Exit.DNS, false, true
	}
	p.DNSHeld = held && m.partly == "" && m.rules.guardsDNS()
	p.IPv6Held = held && (m.rules.NoIPv6 || m.rules.IPv6In)
	p.KillHeld = held && m.s.Block
	p.Blocking = held && m.s.Block && m.rules.Only && !m.connected()
	return p
}
