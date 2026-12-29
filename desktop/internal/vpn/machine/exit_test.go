package machine

import (
	"slices"
	"strings"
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
	if s := w.must(wire.OpStatus, nil); s.Connected || !s.ExitLost || w.exit != nil || s.Message != ExitSilent {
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

// Everything that can happen between the first connection and "Your server": the internet and the names never go
// through the server, not even between two steps, and what is shown says so.
func TestNeverThroughTheServer(t *testing.T) {
	all := func(r *wire.Request) { r.Settings.Allowed = []string{"0.0.0.0/0", "::/0"} }
	chosen := func(name string) func(*wire.Request) {
		return func(r *wire.Request) { r.Exit = &wire.Exit{Name: name} }
	}
	made := func(name string) func(*wire.Request) {
		return func(r *wire.Request) { toExit(r); r.Exit.Name = name }
	}
	var w *world
	shows := func(t *testing.T, exit string, connected, waiting, lost bool) {
		t.Helper()
		s := w.must(wire.OpStatus, nil)
		if s.Exit != exit || s.Connected != connected || s.Waiting != waiting || s.ExitLost != lost || s.Protection.Partial || !s.Protection.DNSHeld {
			t.Fatalf("%s: shown as %+v %+v", w.never, s, s.Protection)
		}
	}
	// However this PC got here, it does not know yet where its internet goes.
	for name, start := range map[string]func(*testing.T){
		"a new PC": func(t *testing.T) {
			w = newWorld(t, false)
			w.never = "the test of a new PC"
			w.must(wire.OpNewKey, nil)
			w.must(wire.OpSwitch, func(r *wire.Request) { settings(r); all(r) })
			w.run(3 * time.Second)
			if !w.rules.None() {
				t.Fatal("the internet is held before there is a VPN")
			}
			w.confirmed = true
			w.must(wire.OpConfirm, nil)
		},
		"a PC with the WireGuard app": func(t *testing.T) {
			w = newWorld(t, true)
			w.never = "the test on a PC with the WireGuard app"
			w.must(wire.OpNewKey, nil)
			w.must(wire.OpSwitch, func(r *wire.Request) { settings(r); all(r) })
			for range 3 {
				if w.run(time.Second); !w.oldRuns && (!w.rules.Only || !w.rules.GuardsDNS()) {
					t.Fatal("the internet goes past the VPN during the test")
				}
			}
			w.confirmed = true
			w.must(wire.OpConfirm, nil)
		},
		"a file": func(t *testing.T) {
			w = newWorld(t, false)
			w.never = "a file"
			w.must(wire.OpImport, func(r *wire.Request) { changed(func(*wire.Settings) {})(r); all(r); r.PrivateKey = otherKey })
		},
		"another server": func(t *testing.T) {
			w = connected(t)
			w.must(wire.OpApply, func(r *wire.Request) { changed(func(*wire.Settings) {})(r); all(r); r.Widen = true })
			w.must(wire.OpExit, nil) // this one was known to be the way out
			w.run(3 * time.Second)
			w.confirmed = false
			w.must(wire.OpNewKey, nil)
			w.must(wire.OpSwitch, func(r *wire.Request) { settings(r); all(r); r.Settings.Server.PublicKey = otherKey; r.Widen = true })
			w.run(time.Second)
			w.never = "the test of another server"
			w.run(3 * time.Second)
			w.confirmed = true
			w.must(wire.OpConfirm, nil)
		},
		"all traffic since now": func(t *testing.T) {
			w = connected(t)
			w.must(wire.OpExit, nil) // only the own networks so far, and nobody asked about the internet
			w.never = "all traffic since now"
			w.must(wire.OpApply, func(r *wire.Request) { changed(func(*wire.Settings) {})(r); all(r); r.Widen = true })
		},
	} {
		t.Run(name, func(t *testing.T) {
			start(t)
			w.never = name + ", not known yet"
			w.run(5 * time.Second)
			shows(t, "", false, true, false)
			if s := w.must(wire.OpStatus, nil); s.Handshake == 0 {
				t.Fatal("the app can not see that it may ask the server")
			}
			if !slices.Contains(w.up.Settings.Allowed, "10.8.0.0/24") || !w.up.Settings.Inside("10.8.0.1") {
				t.Fatalf("the server itself is out of reach: %v", w.up.Settings.Allowed)
			}
			w.restart()
			w.run(2 * time.Second)
			shows(t, "", false, true, false)
			w.silent = true // for longer than a new address is looked for
			w.run(5 * time.Minute)
			if s := w.must(wire.OpStatus, nil); s.Message != NoAnswer {
				t.Fatalf("nothing is said: %q", s.Message)
			}
			w.silent = false
			w.run(2 * time.Second)

			w.never = "just chosen"
			if r := w.do(wire.OpExit, chosen("")); r.Error == "" {
				t.Fatal("an exit without a name")
			}
			w.must(wire.OpExit, chosen("PIA-Belgium"))
			shows(t, "PIA-Belgium", false, false, true)
			w.restart()
			w.run(time.Minute)
			shows(t, "PIA-Belgium", false, false, true)
			w.must(wire.OpDown, nil)
			w.must(wire.OpUp, nil)
			w.run(time.Second)
			shows(t, "PIA-Belgium", false, false, true)

			w.never = "connected straight"
			w.must(wire.OpExitKey, nil)
			w.must(wire.OpExit, toExit)
			w.run(2 * time.Second)
			shows(t, "PIA-Belgium", true, false, false)

			w.never = "another one is chosen, which works later"
			exit := w.exit
			w.must(wire.OpExit, chosen("PIA-Paris"))
			if w.exit != exit {
				t.Fatal("the one that works went before the next was there")
			}
			w.must(wire.OpExitKey, nil)
			w.must(wire.OpExit, made("PIA-Paris"))
			w.run(2 * time.Second)
			shows(t, "PIA-Paris", true, false, false)

			w.never = "the exit does not answer after sleep, and another one is chosen"
			w.exitDead = true
			w.now = w.now.Add(8 * time.Hour)
			w.run(time.Minute)
			shows(t, "PIA-Paris", false, false, true)
			w.must(wire.OpExit, chosen("PIA-Belgium"))
			w.run(time.Minute)
			shows(t, "PIA-Belgium", false, false, true)
			w.exitDead = false
			w.must(wire.OpExitKey, nil)
			w.must(wire.OpExit, toExit)

			w.never = "new settings, a new key and an update of the app"
			w.must(wire.OpApply, func(r *wire.Request) {
				changed(func(s *wire.Settings) { s.MTU, s.Server = 1300, w.up.Settings.Server })(r)
				all(r)
			})
			w.run(3 * time.Second)
			server := w.up.Settings.Server
			w.confirmed = false
			w.must(wire.OpNewKey, nil)
			w.must(wire.OpSwitch, func(r *wire.Request) { settings(r); all(r); r.Settings.Server = server; r.Widen = true })
			w.run(3 * time.Second)
			w.confirmed = true
			w.must(wire.OpConfirm, nil)
			w.run(3 * time.Second)
			shows(t, "PIA-Belgium", true, false, false)
			w.m.Stop()
			w.restart()
			w.run(3 * time.Second)
			shows(t, "PIA-Belgium", true, false, false)
			w.refused = true // Windows takes no rules: the routes alone hold it
			w.do(wire.OpBlock, func(r *wire.Request) { r.On = true })
			w.run(3 * time.Second)
			w.refused = false
			w.run(time.Second)

			w.never = ""
			w.must(wire.OpExit, nil)
			w.run(2 * time.Second)
			if s := w.must(wire.OpStatus, nil); !s.Connected || s.Exit != "" || s.Waiting || !w.up.Settings.Full() || w.rules.Exit {
				t.Fatalf("not through the server although that was chosen: %+v", s)
			}
			w.restart()
			w.run(2 * time.Second)
			if s := w.must(wire.OpStatus, nil); !s.Connected || !w.up.Settings.Full() {
				t.Fatalf("the choice was forgotten: %+v", s)
			}
			w.never = "from the server to an exit node"
			w.must(wire.OpExit, chosen("PIA-Belgium"))
			w.run(time.Second)
			shows(t, "PIA-Belgium", false, false, true)
		})
	}
}

// A file may list all of the internet in pieces. That is everything as well: it asks where to, and beside the exit
// node the server gets its own networks only.
func TestAllTrafficInPieces(t *testing.T) {
	for name, allowed := range map[string][]string{
		"quarters":                     {"0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"},
		"public networks, never named": {"10.8.0.0/24", "8.0.0.0/8"},
	} {
		w := newWorld(t, false)
		w.must(wire.OpImport, func(r *wire.Request) {
			changed(func(s *wire.Settings) { s.Allowed = allowed })(r)
			r.PrivateKey = otherKey
		})
		if w.run(3 * time.Second); name == "quarters" {
			w.never = name
			if s := w.must(wire.OpStatus, nil); !s.Waiting || s.Connected || s.Protection.Partial {
				t.Fatalf("%s: %+v", name, s)
			}
		}
		w.must(wire.OpExitKey, nil)
		w.must(wire.OpExit, func(r *wire.Request) { toExit(r); r.Exit.Networks = []string{"10.8.0.0/24"} })
		w.never = name + ", straight to the exit"
		w.run(3 * time.Second)
		if s := w.up.Settings; !slices.Equal(s.Allowed, []string{"10.8.0.0/24"}) || s.Validate() != nil || !slices.Equal(w.rules.Own, s.Allowed) {
			t.Fatalf("%s: the server still gets %v, rules %v", name, s.Allowed, w.rules.Own)
		}
	}
	// Nothing private at all: only this PC's own address, so that the tunnel can start.
	s := wire.Settings{Addresses: []string{"2001:db8::2/64"}, Allowed: []string{"0.0.0.0/0", "::/0"}, Check: "192.0.2.1:80",
		Server: wire.Place{Endpoint: "vpn.example.com:51820", PublicKey: serverKey}}
	p := (&Machine{}).beside(Profile{Settings: s})
	if err := p.Settings.Validate(); err != nil || !slices.Equal(p.Settings.Allowed, []string{"2001:db8::2/128"}) {
		t.Fatalf("%v: %v", err, p.Settings.Allowed)
	}
}

// A file whose server never answers takes nothing away: after half a minute, or a restart, the PC is as it was.
func TestAFileThatNeverWorks(t *testing.T) {
	in := func(r *wire.Request) {
		changed(func(s *wire.Settings) { s.Allowed = []string{"0.0.0.0/0", "::/0"} })(r)
		r.PrivateKey = otherKey
	}
	for _, how := range []string{"half a minute", "a restart", "disconnected and tried again"} {
		w := newWorld(t, false)
		w.silent = true
		w.must(wire.OpImport, in)
		w.run(20 * time.Second)
		if s := w.must(wire.OpStatus, nil); s.Phase != Active || w.up == nil {
			t.Fatalf("%s: no time to answer: %+v", how, s)
		}
		switch how {
		case "a restart":
			w.restart()
		case "disconnected and tried again":
			w.must(wire.OpDown, nil)
			w.run(time.Minute)
			w.must(wire.OpUp, nil)
		}
		if w.run(5 * time.Second); w.up == nil {
			t.Fatalf("%s: no time to answer", how)
		}
		w.run(30 * time.Second)
		if s := w.must(wire.OpStatus, nil); s.Phase != Idle || s.Want || w.up != nil || !w.rules.None() || strings.Contains(string(w.disk), otherKey) {
			t.Fatalf("%s: %+v, rules %+v, on disk %s", how, s, w.rules, w.disk)
		}
		w.silent = false
		w.must(wire.OpImport, in) // Try again does the whole of it
		w.run(2 * time.Second)
		w.silent = true // once it worked it stays
		w.run(10 * time.Minute)
		if s := w.must(wire.OpStatus, nil); s.Phase != Active || w.up == nil || !w.rules.Only {
			t.Fatalf("%s: a VPN that worked was given up: %+v", how, s)
		}
	}
}

// A new server takes the place of a VPN only once it answers. Until then that one is kept, over a restart too, with its exit
// node and as it was: on or off. Nothing goes through the old server that may not, and nothing goes out in between.
func TestTheVPNBeforeStaysUntilTheNewOneWorks(t *testing.T) {
	fresh := func(r *wire.Request) {
		changed(func(s *wire.Settings) {
			s.Allowed, s.Server = []string{"0.0.0.0/0", "::/0"}, wire.Place{Endpoint: "192.0.2.77:51820", PublicKey: otherKey}
		})(r)
		r.PrivateKey, r.Replace = otherKey, true
	}
	for _, how := range []string{"no answer", "a restart", "no driver", "two files", "off"} {
		w := connected(t)
		w.must(wire.OpBlock, func(r *wire.Request) { r.On = true })
		if how == "off" {
			w.must(wire.OpDown, nil)
		}
		w.run(3 * time.Second)
		was, on := string(w.disk), how != "off"
		w.dead, w.guarded = "192.0.2.77:51820", on
		if how == "no driver" {
			w.upFails = true
		}
		w.must(wire.OpImport, fresh)
		switch w.run(10 * time.Second); how {
		case "a restart":
			w.guarded = false
			w.restart()
			w.guarded = true
		case "two files":
			w.must(wire.OpImport, fresh)
		}
		w.run(25 * time.Second)
		w.upFails = false
		w.run(15 * time.Second)
		s := w.must(wire.OpStatus, nil)
		if string(w.disk) != was || s.Phase != Active || s.Want != on || s.Connected != on || !s.GaveUp || (w.up != nil) != on || !s.Block {
			t.Fatalf("%s: not as it was: %+v\n%s\n%s", how, s, was, w.disk)
		}
		if w.gap {
			t.Fatalf("%s: a moment without rules", how)
		}
		w.dead = ""
		w.must(wire.OpImport, fresh)
		w.run(3 * time.Second)
		if s = w.must(wire.OpStatus, nil); s.Handshake == 0 || s.GaveUp || s.Server != "192.0.2.77:51820" || strings.Contains(string(w.disk), "before") || strings.Contains(string(w.disk), "vpn.example.com") {
			t.Fatalf("%s: the old one is still there: %+v %s", how, s, w.disk)
		}
	}
}
