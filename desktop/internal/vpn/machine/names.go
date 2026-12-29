package machine

import (
	"errors"
	"maps"
	"time"

	"wintray/internal/vpn/wire"
)

// namesState is what Windows' own list of names has from this app.
type namesState struct {
	there   map[string]string
	known   bool // what is there; not after a start: a crash can have left some
	next    time.Time
	problem string
	ask     string // an ending that the person has to agree to first
}

// setNames takes the names of the person's other devices from the server. They were checked. With an ending that is also a public
// domain they wait for the person's yes, and so nobody can move a website of the internet unseen.
func (m *Machine) setNames(names map[string]string, ending string, agreed bool) error {
	next := m.s
	public := false
	if len(names) > 0 {
		public, _ = wire.Ending(ending)
	}
	switch {
	case public && agreed:
		next.Ending = ending
	case public && ending != m.s.Ending:
		m.names.ask, names = ending, nil
	}
	if len(names) > 0 || !public {
		m.names.ask = ""
	}
	if maps.Equal(names, m.s.Names) && next.Ending == m.s.Ending {
		return nil
	}
	next.Names = maps.Clone(names)
	if err := m.Store.Save(next); err != nil {
		m.Log("the state could not be saved: %v", err)
		return errors.New("The names could not be saved.")
	}
	m.s, m.names.next = next, time.Time{}
	return nil
}

// tendNames has the names in Windows' list while the person wants the VPN, and at no other time.
func (m *Machine) tendNames() {
	var want map[string]string
	if m.s.Want && m.s.Phase == Active && m.s.Current != nil {
		want = m.s.Names
	}
	if m.names.known && maps.Equal(want, m.names.there) || m.Now().Before(m.names.next) {
		return
	}
	if err := m.Engine.Names(want); err != nil {
		if m.names.problem != err.Error() {
			m.Log("the names of the other devices: %v", err)
		}
		m.names.problem, m.names.next = err.Error(), m.Now().Add(time.Minute)
		return
	}
	m.names = namesState{there: maps.Clone(want), known: true, ask: m.names.ask}
}
