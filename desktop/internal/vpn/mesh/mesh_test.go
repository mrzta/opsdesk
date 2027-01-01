package mesh

import (
	"encoding/base64"
	"net/netip"
	"testing"
	"time"

	"wintray/internal/vpn/wire"
)

func text(k Key) string { return base64.StdEncoding.EncodeToString(k[:]) }

// Nothing goes to another device directly before it answered there, and nothing any more once it is quiet.
func TestOtherDevicesWithoutTheServer(t *testing.T) {
	a, server := Key{1}, Key{9}
	nas := wire.Peer{Address: "10.8.0.3", PublicKey: text(a), Endpoint: "198.51.101.9:51820"}
	at, now := netip.MustParseAddrPort(nas.Endpoint), time.Now()
	theServer := Have{Key: server, Routed: true}
	var p Plan

	// New: it is added, and carries nothing.
	change, direct := p.Look([]wire.Peer{nas}, []Have{theServer}, server, now)
	if len(change) != 1 || len(direct) != 0 || change[0] != (Change{Key: a, Add: true, Endpoint: at}) {
		t.Fatalf("%+v %v", change, direct)
	}
	// It does not answer: nothing changes, however long.
	silent := Have{Key: a, Endpoint: at}
	for i := range 5 {
		if change, direct = p.Look([]wire.Peer{nas}, []Have{theServer, silent}, server, now.Add(time.Duration(i)*time.Minute)); len(change)+len(direct) != 0 {
			t.Fatalf("without an answer: %+v %v", change, direct)
		}
	}
	// It answers: its address goes there.
	now = now.Add(10 * time.Minute)
	live := Have{Key: a, Endpoint: at, Handshake: now, Received: 92}
	change, direct = p.Look([]wire.Peer{nas}, []Have{theServer, live}, server, now)
	if len(change) != 1 || change[0] != (Change{Key: a, Route: netip.MustParseAddr("10.8.0.3")}) || len(direct) != 1 || direct[0] != "10.8.0.3" {
		t.Fatalf("%+v %v", change, direct)
	}
	live.Routed = true
	// It keeps saying something: nothing to do.
	for i := range 6 {
		live.Received += 32
		if change, direct = p.Look([]wire.Peer{nas}, []Have{theServer, live}, server, now.Add(time.Duration(i)*20*time.Second)); len(change) != 0 || len(direct) != 1 {
			t.Fatalf("while it answers: %+v %v", change, direct)
		}
	}
	now = now.Add(100 * time.Second)
	// Quiet for too long, and at another address by now: back through the server, and tried at the new place.
	moved := nas
	moved.Endpoint = "198.51.101.9:40001"
	change, direct = p.Look([]wire.Peer{moved}, []Have{theServer, live}, server, now.Add(quiet+time.Second))
	if len(change) != 1 || !change[0].Unroute || change[0].Route.IsValid() || len(direct) != 0 || change[0].Endpoint.Port() != 40001 {
		t.Fatalf("quiet: %+v %v", change, direct)
	}
	// While it answers its address is its own business: WireGuard follows it.
	live.Received += 32
	if change, _ = p.Look([]wire.Peer{moved}, []Have{theServer, live}, server, now.Add(quiet+2*time.Second)); len(change) != 0 {
		t.Errorf("it answers, and its address is changed: %+v", change)
	}
	// Not wanted any more: it goes, and the server stays.
	change, direct = p.Look(nil, []Have{theServer, live}, server, now)
	if len(change) != 1 || change[0] != (Change{Key: a, Remove: true}) || len(direct) != 0 || !p.Empty() {
		t.Fatalf("%+v %v", change, direct)
	}
	if change, _ = p.Look([]wire.Peer{{Address: "10.8.0.1", PublicKey: text(server), Endpoint: nas.Endpoint}}, []Have{theServer}, server, now); len(change) != 0 {
		t.Errorf("the server is touched: %+v", change)
	}
}

// Two devices behind the same router: both their places are tried, in turn, and both devices try the same one at the same time.
func TestADeviceOnTheSameNetwork(t *testing.T) {
	a, server := Key{1}, Key{9}
	nas := wire.Peer{Address: "10.8.0.3", PublicKey: text(a), Endpoint: "198.51.101.9:51820", Local: "192.168.1.9:40000"}
	var p Plan
	start := time.Unix(30*1000, 0)
	have, tried := Have{Key: a}, map[string]int{}
	for i := range 20 { // a minute, every three seconds
		now := start.Add(time.Duration(i) * 3 * time.Second)
		change, _ := p.Look([]wire.Peer{nas}, []Have{have}, server, now)
		for _, c := range change {
			if c.Endpoint.IsValid() {
				have.Endpoint = c.Endpoint
				tried[c.Endpoint.String()]++
			}
		}
	}
	if tried[nas.Local] != 2 || tried[nas.Endpoint] != 2 {
		t.Fatalf("%v", tried)
	}
	// It answers at home: it stays there.
	have.Endpoint, have.Handshake, have.Received = netip.MustParseAddrPort(nas.Local), start.Add(time.Minute), 92
	change, direct := p.Look([]wire.Peer{nas}, []Have{have}, server, start.Add(time.Minute+try))
	if len(direct) != 1 || len(change) != 1 || change[0].Endpoint.IsValid() || !change[0].Route.IsValid() {
		t.Errorf("%+v %v", change, direct)
	}
}
