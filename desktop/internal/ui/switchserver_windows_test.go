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
)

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
func (s *servers) Down() error { s.up = ""; return nil }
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
	syncDeskAddress(state, state.settings.Address)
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

// Settings from the page count only while the app waits for them, and only once.
func TestThePagesAnswerCountsOnce(t *testing.T) {
	const conf = "[Interface]\nPrivateKey = AgIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\nAddress = 10.8.0.2/32\n[Peer]\n" +
		"PublicKey = AgIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n"
	waiting := func() *setupRun {
		return &setupRun{join: true, m: setupModel{Kind: fromFile, Code: true, At: stepInstalled, Page: pageLooking}}
	}
	for name, r := range map[string]*setupRun{"nobody asked": {m: setupModel{Page: pageLooking}}, "it is on another page": {join: true, m: setupModel{Page: pageAsk}},
		"it has them": {join: true, conf: &wire.Settings{}, m: setupModel{Page: pageLooking}}} {
		was := *r
		if r.given(&appState{}, conf, ""); r.private != "" || r.m.Page != was.m.Page || r.conf != was.conf {
			t.Errorf("%s, and the settings are taken: %+v", name, r)
		}
	}
	for _, bad := range []string{"", "nonsense", strings.Replace(conf, "Endpoint", "Endpunkt", 1)} {
		r := waiting()
		if r.given(&appState{}, bad, ""); r.conf != nil || r.m.Page != pageFailed || r.m.Problem == "" || r.m.Press(btnMain) != actWork {
			t.Errorf("%q: %+v", bad, r.m)
		}
	}
	r, state := waiting(), &appState{}
	state.vpn.changing.Store(true) // so that nothing is started here
	if r.given(state, conf, ""); r.conf == nil || r.private == "" || r.m.Route == nil {
		t.Errorf("not taken: %+v", r.m)
	}
}
