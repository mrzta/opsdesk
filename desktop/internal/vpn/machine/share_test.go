package machine

import (
	"slices"
	"testing"
	"time"

	"wintray/internal/vpn/wire"
)

// A PC shares the network it is on: only when the person says so, only once the server allows it, and only there.
func TestShare(t *testing.T) {
	w := connected(t)
	on := func(r *wire.Request) { r.On = true }
	allowed := func(r *wire.Request) {
		r.On, r.Link = true, &wire.ShareLink{PublicKey: serverKey, Endpoint: "10.8.0.1:51901", Address: "198.18.240.6"}
	}
	is := func(when string, up, away bool) {
		t.Helper()
		w.run(12 * time.Second)
		s := w.must(wire.OpStatus, nil).Share
		if (w.shared != nil) != up || s == nil || s.Active != up || s.Away != away {
			t.Fatalf("%s: %+v %+v", when, w.shared, s)
		}
	}
	for _, bad := range []([2]string){{}, {"192.168.1.0/24", ""}, {"203.0.113.0/24", "aa"}, {"10.0.0.0/8", "aa"}, {"192.168.1.8/31", "aa"}} {
		if w.home = bad; w.do(wire.OpShare, on).Error == "" {
			t.Errorf("shares %v", bad)
		}
	}
	w.home = [2]string{"192.168.1.0/24", "aa"}
	if w.do(wire.OpShare, allowed).Error == "" {
		t.Error("the server allows what nobody shares")
	}
	if s := w.must(wire.OpShare, on); s.LAN != "192.168.1.0/24" || s.Share.Net != s.LAN || s.Share.Key == "" || s.Share.Link != nil {
		t.Fatalf("%+v", s.Share)
	}
	is("not allowed yet", false, false)
	for _, bad := range []wire.ShareLink{{PublicKey: "x", Endpoint: "10.8.0.1:51901", Address: "198.18.240.6"},
		{PublicKey: serverKey, Endpoint: "8.8.8.8:51901", Address: "198.18.240.6"}, {PublicKey: serverKey, Endpoint: "10.8.0.1:51901"}} {
		if w.do(wire.OpShare, func(r *wire.Request) { r.On, r.Link = true, &bad }).Error == "" {
			t.Errorf("took %+v", bad)
		}
	}
	w.must(wire.OpShare, allowed)
	is("allowed", true, false)
	if w.shareHere != ownAddr || w.shared.Link.Endpoint != "10.8.0.1:51901" {
		t.Errorf("%s %+v", w.shareHere, w.shared)
	}
	before := w.shares
	w.must(wire.OpShare, on)
	w.must(wire.OpShare, allowed)
	if is("said again", true, false); w.shares != before {
		t.Error("the same said again cuts everybody off")
	}

	w.shared = nil // it crashed
	is("started again", true, false)
	w.home = [2]string{"192.168.1.0/24", "bb"} // a café with the same addresses
	is("somewhere else", false, true)
	w.home = [2]string{"192.168.1.0/24", "aa"}
	is("back", true, false)
	w.must(wire.OpDown, nil)
	is("disconnected", false, false)
	w.must(wire.OpUp, nil)
	is("connected again", true, false)

	// With an exit node both go on, and all of this PC's internet goes there; a network that is new behind the server does not touch the internet.
	w.must(wire.OpApply, func(r *wire.Request) {
		changed(func(s *wire.Settings) { s.Allowed = []string{"0.0.0.0/0", "::/0"} })(r)
		r.Widen = true
	})
	w.run(3 * time.Second)
	w.must(wire.OpExitKey, nil)
	w.must(wire.OpExit, toExit)
	is("with an exit node", true, false)
	exit, more := w.exit, []string{"10.8.0.0/24", "192.168.40.0/23"}
	if s := w.must(wire.OpNetworks, func(r *wire.Request) { r.Networks = more }); !slices.Equal(s.Networks, more) || !slices.Equal(w.up.Settings.Allowed, more) || w.exit != exit {
		t.Errorf("%+v %+v", s.Networks, w.up.Settings.Allowed)
	}
	is("other networks", true, false)
	if w.do(wire.OpNetworks, func(r *wire.Request) { r.Networks = []string{"10.8.0.0/24", "0.0.0.0/0"} }).Error == "" {
		t.Error("the server takes the internet")
	}

	// A restart keeps it, a no from the server closes it, and off is off.
	w.shared = nil
	w.restart()
	is("after a restart", true, false)
	w.must(wire.OpShare, func(r *wire.Request) { r.On, r.Link = true, &wire.ShareLink{} })
	is("no longer allowed", false, false)
	w.must(wire.OpShare, allowed)
	if s := w.must(wire.OpShare, nil); s.Share != nil || w.shared != nil {
		t.Errorf("%+v %+v", s.Share, w.shared)
	}
	w.must(wire.OpShare, on)
	w.must(wire.OpShare, allowed)
	w.m.Stop()
	if w.shared != nil {
		t.Error("the service stopped, and the network is still shared")
	}
}

// A PC that is an exit node: with or without a network that it shares, and also when it is somewhere else.
func TestExitNode(t *testing.T) {
	w := connected(t)
	on := func(r *wire.Request) { r.On = true }
	allowed := func(r *wire.Request) {
		r.On, r.Link = true, &wire.ShareLink{PublicKey: serverKey, Endpoint: "10.8.0.1:51901", Address: "198.18.240.6"}
	}
	w.home = [2]string{"192.168.1.0/24", "aa"}
	s := w.must(wire.OpExitNode, on).Share
	if s == nil || !s.Exit || s.Net != "" || s.Key == "" || s.Link != nil || s.Away {
		t.Fatalf("%+v", s)
	}
	key := s.Key
	if w.run(12 * time.Second); w.shared != nil {
		t.Fatal("it carries the internet before anybody allowed it")
	}
	w.must(wire.OpShare, allowed)
	if w.run(12 * time.Second); w.shared == nil || !w.shared.Exit || w.shared.Net != "" {
		t.Fatalf("allowed: %+v", w.shared)
	}
	// It shares its network too: the same way there, with the same key.
	if s = w.must(wire.OpShare, on).Share; s.Key != key || s.Net != "192.168.1.0/24" || !s.Exit || s.Link == nil {
		t.Fatalf("%+v", s)
	}
	if w.run(12 * time.Second); w.shared == nil || w.shared.Net != "192.168.1.0/24" || !w.shared.Exit {
		t.Fatalf("with a network: %+v", w.shared)
	}
	// In a café with the same addresses it is an exit node still, and shares nothing of that place.
	w.home = [2]string{"192.168.1.0/24", "bb"}
	if w.run(12 * time.Second); w.shared == nil || w.shared.Net != "" || !w.shared.Exit {
		t.Fatalf("somewhere else: %+v", w.shared)
	}
	if s = w.must(wire.OpStatus, nil).Share; !s.Away || !s.Active {
		t.Errorf("%+v", s)
	}
	w.home = [2]string{"192.168.1.0/24", "aa"}
	if w.run(12 * time.Second); w.shared == nil || w.shared.Net == "" {
		t.Fatalf("back: %+v", w.shared)
	}
	// The network off: an exit node still. The exit node off too: nothing is left.
	if s = w.must(wire.OpShare, nil).Share; s == nil || !s.Exit || s.Net != "" || s.Key != key {
		t.Fatalf("%+v", s)
	}
	w.must(wire.OpShare, on)
	if s = w.must(wire.OpExitNode, nil).Share; s == nil || s.Exit || s.Net == "" {
		t.Fatalf("%+v", s)
	}
	if w.run(12 * time.Second); w.shared == nil || w.shared.Exit {
		t.Fatalf("only the network: %+v", w.shared)
	}
	w.must(wire.OpExitNode, on)
	w.must(wire.OpShare, nil)
	if s = w.must(wire.OpExitNode, nil).Share; s != nil || w.shared != nil {
		t.Errorf("%+v %+v", s, w.shared)
	}
}
