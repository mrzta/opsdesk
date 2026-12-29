package ui

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"wintray/internal/core"
	"wintray/internal/vpn/machine"
	"wintray/internal/vpn/wire"
	webwindow "wintray/internal/window"
)

type memoryVault map[string]string

func (v memoryVault) Load(at string) (string, error) { return v[at], nil }
func (v memoryVault) Save(at, secret string) error   { v[at] = secret; return nil }
func (v memoryVault) Delete(at string) error         { delete(v, at); return nil }

// servers is the tunnel of a PC in memory. Only the servers in alive answer.
type servers struct {
	machine.Engine
	now   time.Time
	alive map[string]bool
	up    string // "" while no tunnel runs
	saved machine.State
	rules machine.Rules
}

func (s *servers) Up(p machine.Profile) error {
	s.up = p.Settings.Server.Endpoint
	return nil
}
func (s *servers) Names(map[string]string) error { return nil }
func (s *servers) Home() (string, string)        { return "", "" }
func (s *servers) Down() error                   { s.up = ""; return nil }
func (s *servers) Stats() (at time.Time, rx, tx uint64) {
	if s.alive[s.up] {
		at = s.now
	}
	return at, 0, 0
}
func (s *servers) Lookup() error                           { return nil }
func (s *servers) Protect(r machine.Rules) error           { s.rules = r; return nil }
func (s *servers) ExitDown()                               {}
func (s *servers) ExitStats() (time.Time, uint64, uint64)  { return time.Time{}, 0, 0 }
func (s *servers) Load() (machine.State, error)            { return s.saved, nil }
func (s *servers) Save(st machine.State) error             { s.saved = st; return nil }
func (s *servers) Find(string) (*machine.OldTunnel, error) { return nil, nil }
func (s *servers) Stop(machine.OldTunnel) error            { return nil }
func (s *servers) Start(machine.OldTunnel) error           { return nil }
func (s *servers) Manual(machine.OldTunnel) error          { return nil }
func (s *servers) file(endpoint string) (r wire.Request) {
	key := strings.Repeat("A", 42) + "E="
	return wire.Request{Op: wire.OpImport, PrivateKey: key, Settings: &wire.Settings{Addresses: []string{"10.8.0.2/32"},
		Allowed: []string{"10.8.0.0/24"}, DNS: []string{"10.8.0.1"}, Server: wire.Place{Endpoint: endpoint, PublicKey: key}}}
}

// One day the old server is dead, and the person chooses the file of a new one: the window and the service together.
func TestFromADeadServerToANewOne(t *testing.T) {
	const old, fresh = "192.0.2.1:51820", "192.0.2.2:51820"
	for _, on := range []bool{true, false} {
		pc := &servers{now: time.Unix(1_800_000_000, 0), alive: map[string]bool{old: true}}
		m := &machine.Machine{Engine: pc, Official: pc, Store: pc, Now: func() time.Time { return pc.now }, Log: t.Logf}
		if err := m.Start(); err != nil {
			t.Fatal(err)
		}
		ask := func(r wire.Request) (wire.Response, error) {
			out := m.Handle(r)
			if out.Error != "" {
				return out, errors.New(out.Error)
			}
			return out, nil
		}
		wait := func() { m.Tick(); pc.now = pc.now.Add(time.Second) }
		do := func(endpoint string, replace bool) vpnResult {
			r := pc.file(endpoint)
			r.Replace = replace
			return bring(ask, r, func() {}, wait)
		}
		if res := do(old, false); res.err != nil {
			t.Fatal(res.err)
		}
		wait()
		if !on {
			_, _ = ask(wire.Request{Op: wire.OpDown})
		}
		pc.alive[old] = false
		for range 600 {
			wait()
		}
		was := pc.up
		if res := do(fresh, false); !errors.Is(res.err, errReplace) || pc.up != was {
			t.Fatalf("on %v: not asked first: %v", on, res.err)
		}
		// The new one does not answer either: the PC keeps what it had, as it was.
		if res := do(fresh, true); res.err == nil || res.old != oldKept || pc.up != was {
			t.Fatalf("on %v: %+v, tunnel to %q", on, res, pc.up)
		}
		if st := m.Handle(wire.Request{Op: wire.OpStatus}).Status; st.Server != old || st.Want != on || pc.saved.Before != nil {
			t.Fatalf("on %v: the old one is not as it was: %+v", on, st)
		}
		// It does: nothing of the old one is left.
		pc.alive[fresh] = true
		res := do(fresh, true)
		wait()
		if res.err != nil || res.status.Server != fresh || pc.up != fresh || pc.saved.Before != nil {
			t.Fatalf("on %v: %+v, tunnel to %q", on, res, pc.up)
		}
	}
}

// The sign-in for a server that was only there in the VPN before goes; one that answers, or that the new VPN names, stays.
func TestTheServerOfTheVPNBeforeIsGone(t *testing.T) {
	here, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer here.Close()
	s := &wire.Settings{DNS: []string{"10.8.0.1"}, Check: "10.8.0.1"}
	for _, stays := range []string{"", "https://10.8.0.1:8090", "https://vpn.example.com:8090", "https://192.0.2.1:8090", "https://" + here.Addr().String()} {
		if gone(stays, s) {
			t.Errorf("%q is forgotten", stays)
		}
	}
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	vault := memoryVault{"https://10.9.0.1:8090": "token"}
	state := &appState{vault: vault, settings: core.Settings{Address: "https://10.9.0.1:8090", PinSHA256: "x", NoStartup: true}}
	if err := saveServer(state, core.Settings{}, true); err != nil || len(vault) != 0 || state.settings != (core.Settings{NoStartup: true}) {
		t.Fatalf("the old server is still known: %v %v %+v", err, vault, state.settings)
	}
	if hasToken(state) {
		t.Error("still signed in")
	}
}

// Quitting gives the PC its own internet back, also when the server is dead and everything is on hold. A server that dies, or
// an app that is only gone, lifts nothing: that takes the person.
func TestQuitLetsGoOfEverything(t *testing.T) {
	const old = "192.0.2.1:51820"
	pc := &servers{now: time.Unix(1_800_000_000, 0), alive: map[string]bool{old: true}}
	m := &machine.Machine{Engine: pc, Official: pc, Store: pc, Now: func() time.Time { return pc.now }, Log: t.Logf}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	ask := func(r wire.Request) (wire.Response, error) {
		out := m.Handle(r)
		if out.Error != "" {
			return out, errors.New(out.Error)
		}
		return out, nil
	}
	wait := func() { m.Tick(); pc.now = pc.now.Add(time.Second) }
	r := pc.file(old)
	r.Settings.Allowed = []string{"0.0.0.0/0", "::/0"}
	if res := bring(ask, r, func() {}, wait); res.err != nil {
		t.Fatal(res.err)
	}
	wait()
	_, _ = ask(wire.Request{Op: wire.OpBlock, On: true})
	pc.alive[old] = false
	for range 1000 {
		wait()
	}
	st := m.Handle(wire.Request{Op: wire.OpStatus}).Status
	if pc.up == "" || pc.rules.None() || QuitLabel(st) != "Quit and disconnect" {
		t.Fatalf("a dead server let the internet past: tunnel %q, rules %+v", pc.up, pc.rules)
	}
	if err := letGo(ask); err != nil || pc.up != "" || !pc.rules.None() {
		t.Fatalf("something is held after quitting: %v, tunnel %q, rules %+v", err, pc.up, pc.rules)
	}
	for range 100 {
		wait()
	}
	if st = m.Handle(wire.Request{Op: wire.OpStatus}).Status; pc.up != "" || !pc.rules.None() || !st.There() || QuitLabel(st) != "Quit" {
		t.Fatalf("it came back by itself: tunnel %q, %+v", pc.up, st)
	}
	if err := letGo(func(wire.Request) (wire.Response, error) { return wire.Response{}, errors.New("no service") }); err != nil {
		t.Errorf("without the service the app cannot be left: %v", err)
	}
	busy := func(q wire.Request) (wire.Response, error) {
		if q.Op == wire.OpStatus {
			return wire.Response{Status: &wire.Status{Want: true}}, nil
		}
		return wire.Response{}, errors.New("busy")
	}
	if letGo(busy) == nil {
		t.Error("left although the VPN is still on")
	}
}

// Typing the name of the server that this PC is connected to already changes nothing; another server is a question.
func TestTheServerThatWasTyped(t *testing.T) {
	names := map[string][]string{"vpn.example.com": {"192.0.2.1"}, "192.0.2.1": {"192.0.2.1"}, "new.example.com": {"192.0.2.2"}, "10.8.0.1": {"10.8.0.1"}}
	lookup := func(_ context.Context, name string) ([]string, error) { return names[name], nil }
	for origin, same := range map[string]bool{"https://vpn.example.com:8090": true, "https://192.0.2.1:8090": true, "https://10.8.0.1:8090": true,
		"https://unknown.example.com": true, "https://new.example.com:8090": false} {
		if sameServer("vpn.example.com:51820", origin, "10.8.0.1", lookup) != same {
			t.Errorf("%s: not %v", origin, same)
		}
	}
	if sameServer("dead.example.com:51820", "https://new.example.com:8090", "", lookup) {
		t.Error("a dead server's name that is gone hides the new one")
	}
}

// What is typed wrong on the page that connects this PC is said there, and a step back is always possible.
func TestTypingOnTheLoginPage(t *testing.T) {
	state := &appState{}
	for typed, says := range map[string]string{"": "Enter the address", "http://vpn.example.com": "https://", "vpn example": "does not look like",
		"https://vpn.example.com:8090/setup?token=": "without a path"} {
		if loginServer(state, typed); state.login.Busy || state.login.Who || !strings.Contains(state.login.Problem, says) {
			t.Errorf("%q: %+v", typed, state.login)
		}
	}
	const link = "https://203.0.113.9:8090/setup?token=abc"
	if setupLink(" https://203.0.113.9:8090/set\r\nup?token=abc ") != link || setupLink("https://203.0.113.9:8090/setup") != "" || setupLink("file:///setup?token=abc") != "" {
		t.Error("a new server's link")
	}
	if loginPerson(state, "anna", "x"); state.login.Busy {
		t.Error("signs in to no server")
	}
	state.login = login{at: "https://192.0.2.1", Login: webwindow.Login{Open: true, Who: true}}
	if loginPerson(state, " ", "x"); state.login.Busy || state.login.Problem == "" {
		t.Errorf("nobody signs in: %+v", state.login)
	}
	if loginBack(state); state.login.Who || !state.login.Open || state.login.Problem != "" {
		t.Errorf("not back at the server: %+v", state.login)
	}
	if loginBack(state); state.login.Open {
		t.Error("the page stays")
	}
}
