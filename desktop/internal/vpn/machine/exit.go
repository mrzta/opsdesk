package machine

import (
	"errors"
	"net/netip"
	"slices"
	"time"

	"wintray/internal/vpn/wire"
)

// ExitProfile is this PC's own connection to an exit node, with its key.
type ExitProfile struct {
	Private string    `json:"private"`
	Exit    wire.Exit `json:"exit"`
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

const exitSilent = "The exit node does not answer, so the internet is on hold. The app connects again by itself. Disconnect gives this PC its normal internet back."

// beside leaves the server only its own networks while the internet goes straight to an exit node.
func (m *Machine) beside(p Profile) Profile {
	if m.s.Exit == nil {
		return p
	}
	s := p.Settings
	if s.Full() {
		s.Allowed = slices.Clone(m.s.Exit.Exit.Networks)
		if at, err := netip.ParseAddrPort(s.Check); err == nil && !s.Inside(at.Addr().String()) {
			s.Allowed = append(s.Allowed, netip.PrefixFrom(at.Addr(), at.Addr().BitLen()).String())
		}
	}
	s.DNS, s.MTU = nil, exitMTU
	p.Settings = s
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
	now := m.Now()
	if m.s.Exit == nil || !m.s.Want || m.s.Current == nil {
		if m.exit.on {
			m.exit.on = false
			m.Engine.ExitDown()
			m.protect(true)
		}
		m.exit.lost = false
		if m.message == exitSilent {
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
		if err := m.Engine.ExitUp(*m.s.Exit); err != nil {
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
		if m.message == exitSilent {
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
			m.say(exitSilent)
		}
		m.exit.lost, m.exit.next = true, now.Add(exitRest)
	}
	m.protect(false) // hold everything before its routes go
	m.Engine.ExitDown()
	m.protect(true)
}

// setExit saves the exit node and uses it at once. nil: out through the server.
func (m *Machine) setExit(e *wire.Exit) error {
	next, before := m.s, m.s.Exit
	if e == nil {
		if before == nil {
			return nil
		}
		next.Exit = nil
	} else {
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

// exitRules hold while the internet goes straight to an exit node, whatever the two switches say: a program that
// picks another network card, a route from somebody else's network and IPv6 all stay in. Only the devices at
// home are reached outside, and not even those with the kill switch.
func (m *Machine) exitRules() Rules {
	e := m.s.Exit.Exit
	return Rules{Exit: true, Ranges: e.Networks[:1], DNS: slices.Clone(e.DNS), NoIPv6: true, Only: true, Home: !m.s.Block}
}
