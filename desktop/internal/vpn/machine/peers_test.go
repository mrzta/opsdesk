package machine

import (
	"net/netip"
	"testing"
	"time"

	"wintray/internal/vpn/wire"
)

// A place on the same network is used only on that network: the same numbers somewhere else are somebody else's.
func TestAPlaceOnTheSameNetwork(t *testing.T) {
	w := &world{}
	m := &Machine{Engine: w}
	m.peers.want = []wire.Peer{{Address: "10.8.0.3", Local: "192.168.1.9:40000"}, {Address: "10.8.0.4", Local: "192.168.7.9:40000"}, {Address: "10.8.0.5"}}
	w.home[0] = "192.168.1.0/24"
	if got := m.near(); got[0].Local != "192.168.1.9:40000" || got[1].Local != "" || got[2].Local != "" {
		t.Errorf("%+v", got)
	}
	w.home[0] = ""
	if got := m.near(); got[0].Local != "" {
		t.Errorf("on no network: %+v", got)
	}
	if m.peers.want[0].Local == "" {
		t.Error("what the server said is changed")
	}
}

// reaching is an engine that can do it, and remembers what it was told last.
type reaching struct {
	*world
	told []wire.Peer
}

func (r *reaching) Peers(want []wire.Peer) ([]string, netip.AddrPort, error) {
	r.told = want
	return nil, netip.MustParseAddrPort("192.168.1.5:40000"), nil
}

func nasPeer() wire.Peer {
	return wire.Peer{Address: "10.8.0.3", PublicKey: "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Endpoint: "198.51.101.9:51820"}
}

// The service holds the other devices only while somebody says them again: it cannot hear itself that one was removed on the server.
func TestDevicesAreForgotten(t *testing.T) {
	w := connected(t)
	r := &reaching{world: w}
	w.m.Engine = r
	tell := func() *wire.Status {
		t.Helper()
		out := w.m.Handle(wire.Request{Op: wire.OpPeers, Peers: []wire.Peer{{Address: "nonsense"}, nasPeer()}})
		if out.Error != "" || len(out.Status.Peers) != 1 || out.Status.Peers[0] != nasPeer() || out.Status.PeersOld {
			t.Fatalf("one bad device keeps the other from being told: %+v", out)
		}
		return out.Status
	}
	tell()
	w.run(time.Minute + 5*time.Second)
	if s := w.must(wire.OpStatus, nil); !s.PeersOld || len(r.told) != 1 {
		t.Fatalf("it does not ask for them again: %+v", s)
	}
	for range 10 { // said every minute
		tell()
		w.run(time.Minute)
	}
	if len(r.told) != 1 {
		t.Fatal("forgotten although they are said")
	}
	w.run(toldFor)
	if s := w.must(wire.OpStatus, nil); len(r.told) != 0 || len(s.Peers) != 0 || s.PeersOld {
		t.Errorf("nobody says them any more, and they are still reached: %+v %+v", r.told, s)
	}
	// Those of one VPN are not taken along to another.
	tell()
	w.must(wire.OpForget, nil)
	if len(w.m.peers.want) != 0 {
		t.Error("kept after the connection was deleted")
	}
}

// A no holds against whoever still has the list from before, and after a restart.
func TestNoDirectConnections(t *testing.T) {
	w := connected(t)
	r := &reaching{world: w}
	w.m.Engine = r
	peers := wire.Request{Op: wire.OpPeers, Peers: []wire.Peer{nasPeer()}}
	w.m.Handle(peers)
	if out := w.m.Handle(wire.Request{Op: wire.OpDirect}); out.Error != "" || !out.Status.DirectOff || len(out.Status.Peers) != 0 || len(r.told) != 0 {
		t.Fatalf("%+v %+v", out, r.told)
	}
	if out := w.m.Handle(peers); out.Error != "" || len(out.Status.Peers) != 0 {
		t.Errorf("the list from before is taken: %+v", out.Status)
	}
	w.restart()
	w.m.Engine = r
	if out := w.m.Handle(peers); !out.Status.DirectOff || len(out.Status.Peers) != 0 {
		t.Errorf("forgotten after a restart: %+v", out.Status)
	}
	w.m.Handle(wire.Request{Op: wire.OpDirect, On: true})
	if out := w.m.Handle(peers); out.Status.DirectOff || len(out.Status.Peers) != 1 {
		t.Errorf("on again: %+v", out.Status)
	}
}
