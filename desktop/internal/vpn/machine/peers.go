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

// toldFor is how long the devices hold that the service was told. Whoever follows the server says them again every minute. When nobody
// does, as with the app closed or the server away, this PC goes back to the server: it could not hear that a device was removed there.
const toldFor = 5 * time.Minute

type peersState struct {
	want   []wire.Peer // not kept on disk
	told   time.Time
	direct []string
	here   string // where another device on the same network finds this PC's tunnel; "": not known
	next   time.Time
	said   string
}

// setPeers takes the devices that the server named.
func (m *Machine) setPeers(peers []wire.Peer) {
	good := wire.GoodPeers(peers)
	if n := len(peers) - len(good); n > 0 && !slices.Equal(good, m.peers.want) {
		m.Log("%d devices are reached through the server only: there are too many, or the server named them in a way that this app does not know", n)
	}
	if m.s.DirectOff {
		good = nil
	}
	m.peers.want, m.peers.told, m.peers.next = good, m.Now(), time.Time{}
	m.tendPeers()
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
	if now.Sub(m.peers.told) > toldFor {
		m.peers.want = nil
	}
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
