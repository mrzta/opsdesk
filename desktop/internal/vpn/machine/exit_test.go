package machine

import (
	"slices"
	"testing"
	"time"

	"wintray/internal/vpn/wire"
)

func toExit(r *wire.Request) {
	r.Exit = &wire.Exit{Name: "PIA-Belgium", PublicKey: otherKey, Endpoint: "203.0.113.9:1337", Address: "10.20.30.41",
		DNS: []string{"10.0.0.243"}, Networks: []string{"10.8.0.0/24", "192.168.6.0/23"}}
}

// The internet goes straight to the exit node; the server keeps only its own networks and never a name.
func TestStraightToTheExit(t *testing.T) {
	w := connected(t)
	w.must(wire.OpApply, func(r *wire.Request) {
		changed(func(s *wire.Settings) { s.Allowed = []string{"0.0.0.0/0", "::/0"} })(r)
		r.Widen = true
	})
	w.run(3 * time.Second)
	if r := w.do(wire.OpExit, toExit); r.Error == "" {
		t.Fatal("an exit node without a key was taken")
	}
	choose := func() {
		t.Helper()
		w.must(wire.OpExitKey, nil)
		w.must(wire.OpExit, toExit)
	}
	w.guarded, w.exitDead = true, true
	choose()
	straight := func(home bool) {
		t.Helper()
		if s := w.up.Settings; !slices.Equal(s.Allowed, []string{"10.8.0.0/24", "192.168.6.0/23"}) || s.DNS != nil || s.Full() {
			t.Fatalf("the server still gets %+v", s)
		}
		if r := w.rules; !r.Exit || !r.Only || r.Home != home || !slices.Equal(r.DNS, []string{"10.0.0.243"}) || !r.NoIPv6 {
			t.Fatalf("rules %+v", r)
		}
	}
	straight(true) // from the first moment
	w.exitDead = false
	w.run(2 * time.Second)
	straight(true)
	if s := w.must(wire.OpStatus, nil); s.Exit != "PIA-Belgium" || !s.Connected || s.Rx != 30 || s.Protection.Partial ||
		!slices.Equal(s.Protection.Servers, []string{"10.0.0.243"}) {
		t.Fatalf("%+v %+v", s, s.Protection)
	}

	// Neither switch opens anything; the kill switch closes the network at home too.
	w.must(wire.OpLeaks, nil)
	straight(true)
	w.must(wire.OpBlock, func(r *wire.Request) { r.On = true })
	straight(false)
	w.must(wire.OpBlock, nil)

	// Also after a restart, and while the server itself is silent.
	w.exit = nil
	w.restart()
	w.silent = true
	w.run(2 * time.Minute)
	straight(true)
	if s := w.must(wire.OpStatus, nil); !s.Connected || s.Message != "" {
		t.Fatalf("%+v", s)
	}
	w.silent = false

	// Gone: everything is held, and the server is reached without it so that it can make a new key known.
	w.exitDead = true
	w.run(20 * time.Second)
	straight(true)
	if s := w.must(wire.OpStatus, nil); s.Connected || !s.ExitLost || w.exit != nil || s.Message != exitSilent {
		t.Fatalf("%+v", s)
	}
	w.exitDead = false
	before := w.up
	choose()
	w.run(2 * time.Second)
	if s := w.must(wire.OpStatus, nil); !s.Connected || s.ExitLost || s.Message != "" || w.up != before {
		t.Fatalf("not renewed, or the way to the server was cut: %+v", s)
	}
	if w.gap {
		t.Fatal("the rules were gone for a moment")
	}

	w.guarded = false
	w.must(wire.OpDown, nil)
	if w.exit != nil || w.up != nil || !w.rules.None() {
		t.Fatal("Disconnect left something")
	}
	w.must(wire.OpUp, nil)
	w.run(2 * time.Second)
	straight(true)
	w.must(wire.OpExit, nil)
	w.run(2 * time.Second)
	if w.exit != nil || !w.up.Settings.Full() || w.rules.Exit || !w.rules.Only || !w.rules.Home {
		t.Fatalf("not through the server again: %+v %+v", w.up, w.rules)
	}
}
