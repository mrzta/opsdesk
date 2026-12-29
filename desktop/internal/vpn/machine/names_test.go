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
			r.Names, r.Ending, r.Widen = map[string]string{"google." + bad: "10.8.0.3"}, bad, true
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

// An ending that is a domain on the internet too needs the person's yes on this PC, once. Before it no name is there, and none of the
// ending before.
func TestNamesInAPublicDomain(t *testing.T) {
	w := connected(t)
	set := func(ending string, agreed bool) *wire.Status {
		return w.must(wire.OpNames, func(r *wire.Request) {
			r.Names, r.Ending, r.Widen = map[string]string{"lenovo." + ending: "10.8.0.2"}, ending, agreed
		})
	}
	is := func(when, ending, ask string) {
		t.Helper()
		w.run(2 * time.Second)
		s := w.must(wire.OpStatus, nil)
		if s.NamesAsk != ask || (ending == "") != (len(w.names) == 0) || ending != "" && w.names["lenovo."+ending] != "10.8.0.2" {
			t.Fatalf("%s: %v, asks for %q", when, w.names, s.NamesAsk)
		}
	}
	set("home.lab", false)
	is("one that nobody can have", "home.lab", "")
	set("vpn.example.com", false)
	is("a domain", "", "vpn.example.com")
	set("vpn.example.com", false)
	is("asked again", "", "vpn.example.com")
	set("vpn.example.com", true)
	is("agreed", "vpn.example.com", "")
	w.restart()
	set("vpn.example.com", false)
	is("after a restart it still counts", "vpn.example.com", "")
	set("bank.example.org", false) // the server changes it: agreed was the other one
	is("another domain", "", "bank.example.org")
	w.must(wire.OpNames, func(r *wire.Request) { r.Names = map[string]string{} })
	is("no names any more", "", "")
}
