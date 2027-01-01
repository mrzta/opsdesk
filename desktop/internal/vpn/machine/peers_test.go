package machine

import (
	"testing"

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
