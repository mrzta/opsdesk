package machine

import (
	"errors"
	"maps"
	"time"
)

// namesState is what Windows' own list of names has from this app.
type namesState struct {
	there   map[string]string
	known   bool // what is there; not after a start: a crash can have left some
	next    time.Time
	problem string
}

// setNames takes the names of the person's other devices from the server. They were checked: none of the internet's.
func (m *Machine) setNames(names map[string]string) error {
	if maps.Equal(names, m.s.Names) {
		return nil
	}
	next := m.s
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
	m.names = namesState{there: maps.Clone(want), known: true}
}
