package machine

import (
	"errors"
	"net/netip"
	"slices"
	"time"

	"wintray/internal/vpn/wire"
)

// ShareProfile is the network that this PC lets other devices of the VPN reach. It is known by its router too: many
// networks have the same addresses, and only the one that the person was on when they said so is shared.
// A PC that is an exit node has one too, with or without a network: the internet of other devices leaves from it.
type ShareProfile struct {
	Exit    bool            `json:"exit,omitempty"`
	Private string          `json:"private"`
	Public  string          `json:"public"`
	Net     string          `json:"net"`
	Router  string          `json:"router"`
	Link    *wire.ShareLink `json:"link,omitempty"` // nil: nobody has allowed it yet
}

type shareState struct {
	on    bool
	home  bool      // it runs with the shared network, and not only as an exit node
	since time.Time // the tunnel to the server it runs in
	at    time.Time
	next  time.Time // not again before
}

// setShare begins with the network this PC is on (no link), takes the server's answer (a link, empty: not allowed), or ends it.
func (m *Machine) setShare(on bool, link *wire.ShareLink) error {
	next, was := m.s, m.s.Share
	switch {
	case !on && was != nil && was.Exit: // it stays an exit node
		now := *was
		now.Net, now.Router = "", ""
		next.Share = &now
	case !on:
		next.Share = nil
	case link == nil:
		network, router := m.Engine.Home()
		if err := wire.Shareable(network); err != nil {
			return err
		}
		if router == "" {
			return errors.New("The router of this network does not answer, so this PC could not tell this network from another one. Try again in a minute.")
		}
		if was != nil && was.Net == network && was.Router == router {
			return nil
		}
		if was != nil && was.Exit { // the way there stays: it carries the internet
			now := *was
			now.Net, now.Router = network, router
			next.Share = &now
			break
		}
		private, public, err := m.Engine.NewKey()
		if err != nil {
			return err
		}
		next.Share = &ShareProfile{Private: private, Public: public, Net: network, Router: router}
	case was == nil:
		return errors.New("This PC does not share its network.")
	default:
		now := *was
		if now.Link = link; *link == (wire.ShareLink{}) {
			now.Link = nil
		} else if err := link.Validate(); err != nil {
			return err
		}
		if now.Link == was.Link || now.Link != nil && was.Link != nil && *now.Link == *was.Link {
			return nil
		}
		next.Share = &now
	}
	if err := m.Store.Save(next); err != nil {
		m.Log("the state could not be saved: %v", err)
		return errors.New("The choice could not be saved.")
	}
	m.s = next
	m.endShare()
	m.share.next = time.Time{}
	m.tendShare()
	return nil
}

// setExitNode offers this PC as an exit node for the other devices, or ends that. The server's answer comes as for a network.
func (m *Machine) setExitNode(on bool) error {
	next, was := m.s, m.s.Share
	switch {
	case on == (was != nil && was.Exit):
		return nil
	case on && was == nil:
		private, public, err := m.Engine.NewKey()
		if err != nil {
			return err
		}
		next.Share = &ShareProfile{Private: private, Public: public, Exit: true}
	case !on && was.Net == "":
		next.Share = nil
	default:
		now := *was
		now.Exit = on
		next.Share = &now
	}
	if err := m.Store.Save(next); err != nil {
		m.Log("the state could not be saved: %v", err)
		return errors.New("The choice could not be saved.")
	}
	m.s = next
	m.endShare()
	m.share.next = time.Time{}
	m.tendShare()
	return nil
}

// setNetworks takes the networks behind the server that this PC may reach beside its exit node. The internet goes on.
func (m *Machine) setNetworks(networks []string) error {
	e := m.s.Exit
	if m.s.Phase != Active || e == nil || e.Private == "" || slices.Equal(e.Exit.Networks, networks) {
		return nil
	}
	now, next := *e, m.s
	now.Exit.Networks = slices.Clone(networks)
	if err := now.Exit.Validate(); err != nil {
		return err
	}
	next.Exit = &now
	if err := m.Store.Save(next); err != nil {
		m.Log("the state could not be saved: %v", err)
		return errors.New("The VPN settings could not be saved.")
	}
	m.s = next
	if m.protect(false); m.s.Want {
		m.start(*m.s.Current)
	}
	return nil
}

func (m *Machine) endShare() {
	if m.share.on {
		m.share.on = false
		m.Engine.ShareDown()
	}
}

// atHome is whether this PC is on the network that it shares.
func (m *Machine) atHome() bool {
	network, router := m.Engine.Home()
	return m.s.Share != nil && m.s.Share.Net != "" && network == m.s.Share.Net && router == m.s.Share.Router
}

// tendShare keeps the way to the shared network open while that is wanted, allowed and possible, and at no other time.
func (m *Machine) tendShare() {
	now, s := m.Now(), m.s.Share
	home := m.atHome()
	if s == nil || s.Link == nil || !m.s.Want || !m.running || m.s.Phase != Active || m.s.Current == nil || !home && !s.Exit {
		m.endShare()
		return
	}
	_, running := m.Engine.ShareStats()
	silent := !running || now.Sub(m.share.at) > StaleAfter && !m.shareAnswers()
	if m.share.on && m.share.since.Equal(m.since) && m.share.home == home && !silent {
		return
	}
	m.endShare()
	if now.Before(m.share.next) {
		return
	}
	m.share.since, m.share.at, m.share.next, m.share.home = m.since, now, now.Add(10*time.Second), home
	up := *s
	if !home { // an exit node somewhere else: the network there is not the one that it shares
		up.Net, up.Router = "", ""
	}
	if err := m.Engine.ShareUp(up, m.address()); err != nil {
		m.Log("the network could not be shared, trying again: %v", err)
		return
	}
	m.share.on = true
}

// address is this PC's own in the VPN.
func (m *Machine) address() string {
	for _, a := range m.settings().Addresses {
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
			return p.Addr().String()
		}
	}
	return ""
}

func (m *Machine) shareAnswers() bool {
	at, _ := m.Engine.ShareStats()
	return m.share.on && !at.IsZero() && m.Now().Sub(at) < StaleAfter
}

func (m *Machine) shareStatus() *wire.ShareStatus {
	s := m.s.Share
	if s == nil {
		return nil
	}
	return &wire.ShareStatus{Net: s.Net, Exit: s.Exit, Key: s.Public, Link: s.Link, Active: m.shareAnswers(), Away: s.Net != "" && !m.atHome()}
}
