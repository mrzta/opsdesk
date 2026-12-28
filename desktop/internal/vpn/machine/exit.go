package machine

import (
	"errors"
	"net/netip"
	"slices"
	"time"

	"wintray/internal/vpn/wire"
)

// ExitProfile is this PC's own connection to an exit node, with its key. Without a key that connection is still to be
// made, and without a name it is not even known yet where the internet goes. Until it is there nothing goes out:
// the server is never used instead.
type ExitProfile struct {
	Private string    `json:"private"`
	Exit    wire.Exit `json:"exit"`
}

// knows is whether this is the server that this PC is connected to already, or a place that server moves to.
func (m *Machine) knows(p wire.Place) bool {
	return m.s.Current != nil && slices.ContainsFunc(m.places(), func(x wire.Place) bool { return x.PublicKey == p.PublicKey })
}

// exitOf is where the internet goes with these settings; nil: out through the server. A server that is new here has
// not said so yet. Settings for some networks only do not carry the internet.
func (m *Machine) exitOf(s wire.Settings) *ExitProfile {
	e := m.s.Exit
	if !m.knows(s.Server) {
		e = &ExitProfile{}
	}
	if e != nil && e.Exit.Name == "" && !s.Full() {
		return nil
	}
	return e
}

// settings are those of the tunnel that was started last.
func (m *Machine) settings() wire.Settings {
	if m.target != nil {
		return *m.target
	}
	return m.s.Current.Settings
}

// goes is where the internet goes now, as exitOf.
func (m *Machine) goes() *ExitProfile {
	if m.s.Current == nil {
		return nil
	}
	return m.exitOf(m.settings())
}

// own are the networks that the tunnel to the server carries beside an exit node: those the server named with it, and
// before that only the VPN itself. Never an address of the internet, whoever named it.
func (e *ExitProfile) own(s wire.Settings) []string {
	out := slices.Clone(e.Exit.Networks)
	if !s.Full() {
		out = slices.Clone(s.Allowed)
	}
	for _, a := range s.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil && s.Full() && len(e.Exit.Networks) == 0 {
			out = append(out, netip.PrefixFrom(p.Addr(), min(p.Bits(), p.Addr().BitLen()-8)).Masked().String())
		}
	}
	n := wire.Settings{Allowed: out}
	if at, err := netip.ParseAddrPort(s.Check); err == nil && !n.Inside(at.Addr().String()) {
		out = append(out, netip.PrefixFrom(at.Addr(), at.Addr().BitLen()).String())
	}
	if out = slices.DeleteFunc(out, func(r string) bool { return !wire.Private(r) }); len(out) == 0 { // a tunnel has to carry something
		p, _ := netip.ParsePrefix(s.Addresses[0])
		out = []string{netip.PrefixFrom(p.Addr(), p.Addr().BitLen()).String()}
	}
	return out
}

// Profile is the exit as a tunnel.
func (e ExitProfile) Profile() Profile {
	return Profile{Private: e.Private, Settings: e.Exit.Tunnel()}
}

type exitState struct {
	key   string // made, not used yet
	on    bool   // its tunnel is there
	lost  bool   // it did not answer the last time
	since time.Time
	next  time.Time // not again before
}

const (
	exitFirst = 15 * time.Second // for the first answer
	exitRest  = 40 * time.Second // off, so that the server is reached without it and can make the key known again
	exitMTU   = 1280             // the server's tunnel runs inside the exit's
)

// ExitSilent is said while an exit node does not answer.
const ExitSilent = "The exit node does not answer, so the internet is on hold. The app connects again by itself. Disconnect gives this PC its normal internet " +
	"back, without the VPN."

// beside leaves the server only its own networks, unless the internet goes out there.
func (m *Machine) beside(p Profile) Profile {
	if e := m.exitOf(p.Settings); e != nil {
		p.Settings.Allowed, p.Settings.DNS, p.Settings.MTU, p.Settings.Check = e.own(p.Settings), nil, exitMTU, ""
	}
	return p
}

func (m *Machine) exitAnswers() bool {
	if !m.exit.on {
		return false
	}
	at, _, _ := m.Engine.ExitStats()
	return !at.IsZero() && !at.Before(m.exit.since) && m.Now().Sub(at) < StaleAfter
}

// tendExit starts, watches and stops the tunnel to the exit node. While that is wanted and does not answer,
// nothing goes out: not past it and not through the server.
func (m *Machine) tendExit() {
	now, e := m.Now(), m.goes()
	if e == nil || e.Private == "" || !m.s.Want {
		if m.exit.on {
			m.exit.on = false
			m.Engine.ExitDown()
			m.protect(true)
		}
		m.exit.lost = false
		if m.message == ExitSilent {
			m.message = ""
		}
		return
	}
	if !m.exit.on {
		if now.Before(m.exit.next) {
			return
		}
		m.protect(false)
		m.exit.since = now
		if err := m.Engine.ExitUp(*e); err != nil {
			m.exit.next = now.Add(5 * time.Second)
			m.Log("the connection to the exit node did not start: %v", err)
			return
		}
		m.exit.on = true
		m.protect(true)
		return
	}
	if m.exitAnswers() {
		m.exit.lost = false
		if m.message == ExitSilent {
			m.message = ""
		}
		return
	}
	at, _, _ := m.Engine.ExitStats()
	m.exit.on, m.exit.next = false, now // it did answer: the PC slept, or its network changed. Again at once.
	if at.IsZero() || at.Before(m.exit.since) {
		if now.Sub(m.exit.since) < exitFirst {
			m.exit.on = true
			return
		}
		if !m.exit.lost {
			m.say(ExitSilent)
		}
		m.exit.lost, m.exit.next = true, now.Add(exitRest)
	}
	m.protect(false) // hold everything before its routes go
	m.Engine.ExitDown()
	m.protect(true)
}

// setExit saves the exit node and uses it at once. nil: out through the server. One with only a name was just chosen:
// until its connection is made nothing goes out, except over the exit node that works now.
func (m *Machine) setExit(e *wire.Exit) error {
	next, before := m.s, m.s.Exit
	switch {
	case e == nil:
		if before == nil {
			return nil
		}
		next.Exit = nil
	case e.PublicKey == "":
		if e.Name == "" || len(e.Name) > 100 {
			return errors.New("the exit node's name is not valid")
		}
		if before != nil && (before.Exit.Name == e.Name || m.exitAnswers()) {
			return nil
		}
		next.Exit = &ExitProfile{Exit: wire.Exit{Name: e.Name}}
		if before != nil {
			next.Exit.Exit.Networks = before.Exit.Networks
		}
		e = &next.Exit.Exit
	default:
		if err := e.Validate(); err != nil {
			return err
		}
		if m.exit.key == "" {
			return errors.New("There is no key for the exit node yet.")
		}
		next.Exit = &ExitProfile{Private: m.exit.key, Exit: *e}
	}
	if err := m.Store.Save(next); err != nil {
		m.Log("the state could not be saved: %v", err)
		return errors.New("The VPN settings could not be saved.")
	}
	m.s, m.exit.key = next, ""
	m.protect(false) // the rules of the new way hold before the old one stops
	if m.exit.on {
		m.exit.on = false
		m.Engine.ExitDown()
	}
	m.exit.next, m.exit.lost = time.Time{}, false
	// Only made again: the way to the server stays as it is.
	if m.s.Want && (before == nil || e == nil || !slices.Equal(before.Exit.Networks, e.Networks)) {
		m.start(*m.s.Current)
	}
	m.tendExit()
	return nil
}

// exitRules hold while the internet goes straight to an exit node or waits for one, whatever the two switches say: a
// program that picks another network card, a route from somebody else's network and IPv6 all stay in, and the tunnel
// to the server takes nothing but its own networks. Only the devices at home are reached outside, and not even
// those with the kill switch.
func (m *Machine) exitRules(e *ExitProfile, s wire.Settings) Rules {
	own := e.own(s)
	return Rules{Exit: true, Own: own, Ranges: own[:min(1, len(own))], DNS: slices.Clone(e.Exit.DNS), NoIPv6: true, Only: true, Home: !m.s.Block}
}
