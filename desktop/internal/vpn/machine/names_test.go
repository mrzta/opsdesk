package machine

import (
	"maps"
	"testing"
	"time"

	"wintray/internal/vpn/wire"
)

// The names are in Windows' list while the VPN is wanted, and never after it, whatever way it ends.
func TestNames(t *testing.T) {
	w := connected(t)
	two := map[string]string{"lenovo.internal": "10.8.0.2", "printer.internal": "192.168.1.20"}
	set := func(names map[string]string) wire.Response {
		return w.do(wire.OpNames, func(r *wire.Request) { r.Names, r.Ending = names, "internal" })
	}
	for name, address := range map[string]string{"google.com": "10.8.0.3", "bank.internal": "8.8.8.8", "lenovo": "10.8.0.3", "a.b.internal": "10.8.0.3",
		"x.internal": "10.8.0.3 google.com", "x.internal\n": "10.8.0.3", ".internal": "10.8.0.3", "X.internal": "10.8.0.3", "y.internal": "fd00::1"} {
		if set(map[string]string{name: address}).Error == "" || len(w.names) > 0 {
			t.Errorf("took %q at %q", name, address)
		}
	}
	is := func(when string, want map[string]string) {
		t.Helper()
		w.run(2 * time.Second)
		if !maps.Equal(w.names, want) {
			t.Fatalf("%s: %v, not %v", when, w.names, want)
		}
	}
	for _, bad := range []string{"", "com", "co.uk", "local", "a b"} {
		if w.do(wire.OpNames, func(r *wire.Request) {
			r.Names, r.Ending = map[string]string{"google." + bad: "10.8.0.3"}, bad
		}).Error == "" || len(w.names) > 0 {
			t.Errorf("took the ending %q", bad)
		}
	}
	if s := set(two).Status; !maps.Equal(s.Names, two) {
		t.Fatalf("%+v", s)
	}
	is("told", two)
	w.must(wire.OpDown, nil)
	is("disconnected", nil)
	w.must(wire.OpUp, nil)
	is("connected again", two)
	w.names = map[string]string{"old.internal": "10.8.0.9"} // as a crash can leave it
	w.restart()
	is("after a crash", two)
	w.m.Stop()
	if w.names != nil {
		t.Error("the service stopped, and the names are still there")
	}
	w.restart()
	w.must(wire.OpDown, nil)
	w.names = two
	w.restart()
	is("a crash, and then not wanted", nil)
	w.must(wire.OpUp, nil)
	w.namesFail = true
	one := map[string]string{"lenovo.internal": "10.8.0.2"}
	if s := set(one).Status; s.NamesProblem == "" {
		t.Error("Windows says no, and nobody hears of it")
	}
	w.namesFail = false
	w.run(time.Minute)
	is("tried again", one)
	if s := w.must(wire.OpStatus, nil); s.NamesProblem != "" {
		t.Error(s.NamesProblem)
	}
	w.must(wire.OpForget, nil)
	is("forgotten", nil)
}

// An ending that is a domain on the internet too is taken as every other: nobody is asked, and the names are there at once.
func TestNamesInAPublicDomain(t *testing.T) {
	w := connected(t)
	set := func(ending string) *wire.Status {
		return w.must(wire.OpNames, func(r *wire.Request) {
			r.Names, r.Ending = map[string]string{"lenovo." + ending: "10.8.0.2"}, ending
		})
	}
	is := func(when, ending string) {
		t.Helper()
		w.run(2 * time.Second)
		if (ending == "") != (len(w.names) == 0) || ending != "" && w.names["lenovo."+ending] != "10.8.0.2" {
			t.Fatalf("%s: %v", when, w.names)
		}
	}
	set("home.lab")
	is("one that nobody can have", "home.lab")
	set("vpn.example.com")
	is("a domain", "vpn.example.com")
	w.restart()
	set("vpn.example.com")
	is("after a restart", "vpn.example.com")
	set("int.example.org") // the owner of the server changes it
	is("another domain", "int.example.org")
	w.must(wire.OpNames, func(r *wire.Request) { r.Names = map[string]string{} })
	is("no names any more", "")
}

// The server's own addresses: the tunnel goes on at one of them when its name is not found, or when one does not answer.
func TestTheServerWithoutItsName(t *testing.T) {
	w := connected(t)
	four, six := "203.0.113.5:51820", "[2001:db8::5]:51820"
	tell := func(ways ...string) wire.Response {
		return w.do(wire.OpNames, func(r *wire.Request) { r.Ending, r.Ways = "internal", ways })
	}
	for _, bad := range [][]string{{"vpn.example.com:51820"}, {"203.0.113.5"}, {"203.0.113.5:0"}, {"127.0.0.1:51820"}, {four, four}, {"[fe80::1%eth0]:51820"},
		{four, six, "203.0.113.6:1", "203.0.113.7:1", "203.0.113.8:1"}} {
		if r := tell(bad...); r.Error == "" || len(r.Status.Ways) != 0 {
			t.Errorf("took %q", bad)
		}
	}
	up := w.up
	if r := tell(four, six); r.Error != "" || len(r.Status.Ways) != 2 || w.up != up {
		t.Fatalf("%q %v, and the tunnel started again: %v", r.Error, r.Status.Ways, w.up != up)
	}
	if r := tell(); r.Error != "" || len(r.Status.Ways) != 2 {
		t.Fatalf("a server that says none takes them away: %v", r.Status.Ways)
	}
	at := func(when, want string, within time.Duration) {
		t.Helper()
		for range int(within / time.Second) {
			w.run(time.Second)
			if s := w.must(wire.OpStatus, nil); s.Connected && w.up != nil && w.up.Settings.Server.Endpoint == want {
				return
			}
		}
		t.Fatalf("%s: not at %s after %v: %+v", when, want, within, w.up)
	}
	w.dead, w.noName = "vpn.example.com:51820", true
	at("the name is not found", four, time.Minute)
	if key := w.up.Settings.Server.PublicKey; key != up.Settings.Server.PublicKey {
		t.Errorf("another server: %s", key)
	}
	w.dead = four
	at("IPv4 does not answer", six, 2*time.Minute)
	w.dead, w.noName = six, false
	at("the name is back", "vpn.example.com:51820", 2*time.Minute)
	// What is saved is the address of the profile: the others are only tried.
	if s := w.must(wire.OpStatus, nil); s.Server != "vpn.example.com:51820" {
		t.Errorf("%+v", s)
	}
}
