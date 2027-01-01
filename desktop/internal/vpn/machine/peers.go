package machine

import (
	"net/netip"
	"slices"
	"time"

	"wintray/internal/vpn/wire"
)

// Direct is an engine that can reach other devices of the VPN without the server in between. It is told all of them each time, and
// says which ones it reaches so now, and where this PC itself is on its own network. A device that does not answer that way is reached
// through the server, as before.
type Direct interface {
	Peers(want []wire.Peer) (direct []string, here netip.AddrPort, err error)
}

type peersState struct {
	want   []wire.Peer // not kept: whoever follows the server says them again
	direct []string
	here   string // where another device on the same network finds this PC's tunnel; "": not known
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
		m.peers.direct, m.peers.here, m.peers.next = nil, "", time.Time{} // a tunnel that starts has none of them
		return
	}
	if now.Before(m.peers.next) {
		return
	}
	m.peers.next = now.Add(3 * time.Second)
	direct, here, err := d.Peers(m.near())
	m.peers.here = ""
	if here.Port() != 0 && here.Addr().Is4() && here.Addr().IsPrivate() {
		m.peers.here = here.String()
	}
	said := ""
	if err != nil {
		said = err.Error()
	}
	if said != m.peers.said && said != "" {
		m.Log("other devices are reached through the server only: %v", err)
	}
	m.peers.direct, m.peers.said = direct, said
}

// near are the devices to try, each with a place on the same network only when that is on the network that this PC is on: the same
// numbers somewhere else are somebody else's.
func (m *Machine) near() []wire.Peer {
	out := slices.Clone(m.peers.want)
	at, _ := m.Engine.Home()
	home, err := netip.ParsePrefix(at)
	for i, p := range out {
		if local, no := netip.ParseAddrPort(p.Local); err != nil || no != nil || !home.Contains(local.Addr()) {
			out[i].Local = ""
		}
	}
	return out
}
