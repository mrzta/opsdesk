package mesh

import (
	"encoding/base64"
	"net/netip"
	"testing"
	"time"

	"wintray/internal/vpn/wire"
)

func text(k Key) string { return base64.StdEncoding.EncodeToString(k[:]) }

var (
	nasKey, server = Key{1}, Key{9}
	theServer      = Have{Key: server, Routed: true}
	nas            = wire.Peer{Address: "10.8.0.3", PublicKey: text(nasKey), Endpoint: "198.51.101.9:51820"}
	nasAt, nasIP   = netip.MustParseAddrPort(nas.Endpoint), netip.MustParseAddr("10.8.0.3")
	noon           = time.Unix(1_800_000_000, 0) // the start of a round
)

// world is the tunnel of a plan: it does what the plan says, and knows what it was told.
type world struct {
	plan   Plan
	peers  map[Key]Have
	routed int // how often an address went to its device
	words  int
}

// look is one look at it, with the server as the only peer that was there before.
func (w *world) look(t *testing.T, now time.Time, want ...wire.Peer) []string {
	t.Helper()
	have := []Have{theServer}
	for _, h := range w.peers {
		have = append(have, h)
	}
	change, direct := w.plan.Look(want, have, server, now)
	for _, c := range change {
		h, known := w.peers[c.Key]
		switch {
		case c.Key == server:
			t.Fatalf("the server is touched: %+v", c)
		case c.Add == known:
			t.Fatalf("known: %v, and %+v", known, c)
		case c.Add:
			h = Have{Key: c.Key}
			if w.peers == nil {
				w.peers = map[Key]Have{}
			}
		}
		if c.Endpoint.IsValid() {
			h.Endpoint = c.Endpoint
		}
		if c.Route.IsValid() {
			h.Routed = true
			w.routed++
		}
		if c.Say {
			w.words++
		}
		if w.peers[c.Key] = h; c.Remove {
			delete(w.peers, c.Key)
		}
	}
	return direct
}

// hear is a word from the device.
func (w *world) hear(now time.Time) {
	h := w.peers[nasKey]
	h.Received += 32
	h.Handshake = now
	w.peers[nasKey] = h
}

// Nothing goes to another device directly before it answered there, and nothing any more once it is quiet.
func TestOtherDevicesWithoutTheServer(t *testing.T) {
	var w world
	now := noon
	if direct := w.look(t, now, nas); len(direct) != 0 || w.peers[nasKey] != (Have{Key: nasKey, Endpoint: nasAt}) {
		t.Fatalf("new: %v %+v", direct, w.peers)
	}
	for range 30 { // it does not answer
		now = now.Add(3 * time.Second)
		if direct := w.look(t, now, nas); len(direct) != 0 || w.routed != 0 || w.words != 0 {
			t.Fatalf("without an answer: %v %+v", direct, w)
		}
	}
	w.hear(now)
	if direct := w.look(t, now, nas); len(direct) != 1 || direct[0] != "10.8.0.3" || !w.peers[nasKey].Routed {
		t.Fatalf("it answers: %v %+v", direct, w.peers)
	}
	// It says something every six seconds, for an hour: the way stays, and it hears this PC as often.
	w.words = 0
	for i := range 1200 {
		if now = now.Add(3 * time.Second); i%2 == 0 {
			w.hear(now)
		}
		if direct := w.look(t, now, nas); len(direct) != 1 || w.routed != 1 {
			t.Fatalf("after %d looks: %v %+v", i, direct, w)
		}
	}
	if w.words < 590 {
		t.Errorf("said only %d words in an hour", w.words)
	}
	// While it answers its address is its own business: WireGuard follows it.
	moved := nas
	moved.Endpoint = "198.51.101.9:40001"
	if w.look(t, now, moved); w.peers[nasKey].Endpoint != nasAt {
		t.Errorf("it answers, and its address is changed: %+v", w.peers)
	}
	// Two of its words are lost: nothing happens.
	w.hear(now)
	w.look(t, now, moved)
	if direct := w.look(t, now.Add(quiet-time.Second), moved); len(direct) != 1 {
		t.Errorf("given up too early")
	}
	// Quiet for too long: this PC does not listen there any more, so that the other one notices it too.
	now = now.Add(quiet + time.Second)
	if direct := w.look(t, now, moved); len(direct) != 0 || len(w.peers) != 0 {
		t.Fatalf("quiet: %v %+v", direct, w.peers)
	}
	if w.look(t, now.Add(pause-time.Second), moved); len(w.peers) != 0 {
		t.Error("tried again before the other one can have noticed")
	}
	if w.look(t, now.Add(pause), moved); w.peers[nasKey].Endpoint.Port() != 40001 {
		t.Errorf("not tried again, at the new place: %+v", w.peers)
	}
	// Not wanted any more: it goes, and the server stays.
	if w.look(t, now.Add(pause)); len(w.peers) != 0 {
		t.Errorf("%+v", w.peers)
	}
	if w.look(t, now.Add(pause)); !w.plan.Empty() {
		t.Error("it is still looked after")
	}
	w.look(t, now, wire.Peer{Address: "10.8.0.1", PublicKey: text(server), Endpoint: nas.Endpoint})
}

// A device that must go is taken away until it is gone: one failure is not the end of it. And before anything else is changed.
func TestADeviceThatMustGo(t *testing.T) {
	var p Plan
	other := wire.Peer{Address: "10.8.0.4", PublicKey: text(Key{2}), Endpoint: "198.51.101.7:1"}
	p.Look([]wire.Peer{nas}, nil, server, noon)
	still := Have{Key: nasKey, Handshake: noon, Received: 92, Routed: true}
	for i := range 3 {
		change, _ := p.Look([]wire.Peer{other}, []Have{still}, server, noon.Add(time.Duration(i)*time.Second))
		if len(change) == 0 || change[0] != (Change{Key: nasKey, Remove: true}) {
			t.Fatalf("time %d: %+v", i, change)
		}
	}
}

// A device that never answers is tried for a while, then only now and then, at a time that both devices know. As soon as it is
// somewhere else it is tried at once.
func TestADeviceThatDoesNotAnswer(t *testing.T) {
	var w world
	tried := 0
	look := func(from, to time.Duration, peer wire.Peer) {
		tried = 0
		for at := from; at < to; at += 3 * time.Second {
			if w.look(t, noon.Add(at), peer); len(w.peers) > 0 {
				tried += 3
			}
		}
	}
	start := 3 * time.Minute // not the start of a round
	if look(start, start+patience, nas); tried < 297 {
		t.Errorf("at first it is tried for %d seconds", tried)
	}
	if look(start+patience+3*time.Second, round, nas); tried != 0 {
		t.Errorf("then it is still tried for %d seconds", tried)
	}
	if look(round, 2*round, nas); tried != 120 {
		t.Errorf("in the next round it is tried for %d seconds", tried)
	}
	moved := nas
	moved.Endpoint = "198.51.101.9:40001"
	if look(2*round+5*time.Minute, 2*round+6*time.Minute, moved); tried != 60 {
		t.Errorf("somewhere else it is tried for %d seconds", tried)
	}
}

// Two devices behind the same router: both their places are tried, in turn, and both devices try the same one at the same time.
func TestADeviceOnTheSameNetwork(t *testing.T) {
	home := nas
	home.Local = "192.168.1.9:40000"
	var w world
	var tried []string
	for i := range 20 { // a minute, every three seconds
		if w.look(t, noon.Add(time.Duration(i)*3*time.Second), home); len(tried) == 0 || tried[len(tried)-1] != w.peers[nasKey].Endpoint.String() {
			tried = append(tried, w.peers[nasKey].Endpoint.String())
		}
	}
	if len(tried) != 4 || tried[0] != home.Local || tried[1] != home.Endpoint || tried[2] != home.Local || tried[3] != home.Endpoint {
		t.Fatalf("%v", tried)
	}
	// It answers at home: it stays there.
	now := noon.Add(time.Minute)
	w.look(t, now, home)
	w.hear(now)
	for i := range 15 {
		w.hear(now.Add(time.Duration(i) * 3 * time.Second))
		if direct := w.look(t, now.Add(time.Duration(i)*3*time.Second), home); len(direct) != 1 || w.peers[nasKey].Endpoint.String() != home.Local {
			t.Fatalf("%v %+v", direct, w.peers)
		}
	}
}
