package machine

import (
	"time"

	"wintray/internal/vpn/wire"
)

// Direct is an engine that can reach other devices of the VPN without the server in between. It is told all of them each time, and
// says which ones it reaches so now. A device that does not answer that way is reached through the server, as before.
type Direct interface {
	Peers(want []wire.Peer) (direct []string, err error)
}

type peersState struct {
	want   []wire.Peer // not kept: whoever follows the server says them again
	direct []string
	next   time.Time
	said   string
}

// tendPeers keeps those ways up to date while the VPN runs, every few seconds.
func (m *Machine) tendPeers() {
	d, can := m.Engine.(Direct)
	if !can {
		return
	}
	now := m.Now()
	if !m.s.Want || !m.running || m.s.Phase != Active || m.s.Current == nil {
		m.peers.direct, m.peers.next = nil, time.Time{} // a tunnel that starts has none of them
		return
	}
	if now.Before(m.peers.next) {
		return
	}
	m.peers.next = now.Add(3 * time.Second)
	direct, err := d.Peers(m.peers.want)
	said := ""
	if err != nil {
		said = err.Error()
	}
	if said != m.peers.said && said != "" {
		m.Log("other devices are reached through the server only: %v", err)
	}
	m.peers.direct, m.peers.said = direct, said
}
